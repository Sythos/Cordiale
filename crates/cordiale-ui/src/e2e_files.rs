//! Files of the locked query windows (Grappa protocol 58).
//!
//! A file picked in a locked window never goes through the plain upload. The
//! worker reads it, removes the metadata of images and videos, seals it with
//! AES-256-GCM under a new key and nonce, and uploads the ciphertext with
//! `POST /api/uploads/encrypted`. The descriptor (URL, key, nonce, hash, name,
//! type, size, category, expiry) then goes to the peer inside an Olm message,
//! and the other devices of the account get it through the copy path.
//!
//! Every failure ends in a status message and nothing else: the plain upload
//! is never a fallback, and the original file never leaves the device.
//!
//! A click on the link of a file row decrypts the file here. The descriptor
//! comes from the sealed history of a locked entry, and it is checked against
//! the configured server before the download starts.
//!
//! The downloads share a fixed memory budget, and one file downloads only
//! once at a time. The end of the session or the close of the media viewer
//! stops them.

use std::io::Write;

use super::*;

use cordiale_core::e2e_file::{self, FileDescriptor};
use cordiale_core::metadata_strip::strip_image_metadata;

/// The first protocol version with `POST /api/uploads/encrypted`.
pub(crate) const ENCRYPTED_UPLOAD_PROTOCOL: u32 = 58;

/// True when the server of this session has the encrypted upload door. A
/// server whose version is not known does not count: the file stays here.
pub(crate) fn encrypted_upload_supported(protocol: Option<u32>) -> bool {
    protocol.is_some_and(|version| version >= ENCRYPTED_UPLOAD_PROTOCOL)
}

/// A file that is cleaned and sealed, ready for the upload.
pub(crate) struct Prepared {
    /// The name that goes in the descriptor, already cleaned.
    pub(crate) name: String,
    pub(crate) mime: &'static str,
    pub(crate) category: UploadCategory,
    pub(crate) sealed: e2e_file::Sealed,
}

/// Cleans and seals a file that is read whole. The server cap by category
/// applies to the plain file. Images lose their metadata first: an image
/// that cannot be cleaned is refused, never sent as it is. The error is the
/// status key to show.
pub(crate) fn clean_and_seal(
    name: &str,
    mime: &'static str,
    category: UploadCategory,
    bytes: Vec<u8>,
    cap: Option<u64>,
) -> Result<Prepared, &'static str> {
    if cap.is_some_and(|cap| bytes.len() as u64 > cap) {
        return Err("attach-too-large");
    }
    let bytes = if category == UploadCategory::Image {
        strip_image_metadata(mime, &bytes).map_err(|_| "e2e-file-strip-failed")?
    } else {
        bytes
    };
    let sealed = e2e_file::seal(&bytes).map_err(|_| "e2e-file-failed")?;
    Ok(Prepared {
        name: e2e_file::clean_name(name),
        mime,
        category,
        sealed,
    })
}

/// Reads, cleans and seals the reviewed file. A changed file is refused. A
/// video is encoded again into a new MP4 (no metadata is copied to it); a
/// build without the video encoder refuses the video. Run it on a blocking
/// thread.
fn prepare(
    reviewed: &reviewed_file::ReviewedFile,
    mime: &'static str,
    category: UploadCategory,
    cap: Option<u64>,
    cancel: &std::sync::atomic::AtomicBool,
    progress: &dyn Fn(u8),
) -> Result<Prepared, &'static str> {
    let name = reviewed
        .path()
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Read the private snapshot, not the picked file.
    let path = reviewed.source();
    let read_failed = |err: std::io::Error| {
        persistence::log_line(&format!("encrypted attachment read failed: {err}"));
        "attach-read-failed"
    };
    if !reviewed.is_unchanged() {
        return Err("attach-source-changed");
    }
    if category == UploadCategory::Video {
        if !video_processing::is_available() {
            return Err("e2e-file-strip-unavailable");
        }
        let folder = temp_files::private_subdir().map_err(read_failed)?;
        let shrunk = video_processing::shrink(path, folder, cancel, progress);
        let video = shrunk.map_err(|error| {
            persistence::log_line(&format!("encrypted video processing stopped: {error:?}"));
            match error {
                ShrinkError::Unavailable => "e2e-file-strip-unavailable",
                ShrinkError::Cancelled => "attach-failed",
                _ => "e2e-file-strip-failed",
            }
        })?;
        if !reviewed.is_unchanged() {
            return Err("attach-source-changed");
        }
        let bytes = std::fs::read(&video.path).map_err(read_failed)?;
        let shrunk_name = video_processing::shrunk_filename(&name);
        return clean_and_seal(&shrunk_name, video.mime, category, bytes, cap);
    }
    let len = std::fs::metadata(path).map_err(read_failed)?.len();
    if cap.is_some_and(|cap| len > cap) {
        return Err("attach-too-large");
    }
    let bytes = std::fs::read(path).map_err(read_failed)?;
    if !reviewed.is_unchanged() {
        return Err("attach-source-changed");
    }
    clean_and_seal(&name, mime, category, bytes, cap)
}

/// Status key for an encrypted upload that the server did not take. A server
/// without the route (404, 405 or 501) is a server without the flow.
pub(crate) fn encrypted_upload_error_status(status: Option<u16>) -> &'static str {
    match status {
        Some(404 | 405 | 501) => "e2e-file-unsupported-server",
        Some(413) => "attach-rejected-size",
        Some(507) => "attach-no-space",
        _ => "e2e-file-failed",
    }
}

/// The expiry of an upload answer as the UTC text of a descriptor, or `None`
/// when the server gave no time that can be read.
pub(crate) fn descriptor_expiry(expires_at: &str) -> Option<String> {
    let time = chrono::DateTime::parse_from_rfc3339(expires_at).ok()?;
    Some(
        time.with_timezone(&chrono::Utc)
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
    )
}

/// Where a file goes and how: taken when the file is accepted, so that it
/// does not depend on the window that is open when the upload ends.
struct FileJob {
    client: GrappaClient,
    token: String,
    network: String,
    nick: String,
    ui: slint::Weak<AppWindow>,
    expire: Option<i64>,
    worker: mpsc::UnboundedSender<WorkerCommand>,
    shrink_notices: SharedShrinkNoticeTracker,
}

/// Starts the encrypted upload of a file picked in the locked window of
/// `nick`. The checks run here; the work runs in its own task.
pub(crate) fn handle_attach_locked(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    (network, nick): (String, String),
    reviewed: reviewed_file::ReviewedFile,
    options: UploadOptions,
    worker: &mpsc::UnboundedSender<WorkerCommand>,
    shrink_notices: Arc<Mutex<ShrinkNoticeTracker>>,
) {
    let filename = reviewed
        .path()
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    // A generated file is removed when the last reader drops this owner, also
    // on a failure below. A file the user picked is never removed.
    let owned = temp_files::Owned::new(reviewed.path().to_path_buf());
    let fail = |kind: &'static str| set_attach_status(ui, kind, filename.clone());
    // The locked window of a channel takes text only: no message could carry
    // the file, so nothing is uploaded.
    if cordiale_core::slash::is_channel(&nick) {
        fail("e2e-file-text-only");
        return;
    }
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        fail("e2e-not-ready");
        return;
    };
    if !state.e2e.can_use_engine(&network) {
        fail("e2e-not-ready");
        return;
    }
    // A server without the encrypted door never gets the file, and the plain
    // door is not tried.
    if !encrypted_upload_supported(state.conn.server_protocol_version) {
        fail("e2e-file-unsupported-server");
        return;
    }
    let Some((mime, category)) = mime_for_filename(&filename) else {
        fail("attach-unsupported-type");
        return;
    };
    let cap = state
        .prefs
        .upload_limits
        .as_ref()
        .map(|limits| upload_cap(limits, category));
    // Too many files already wait: the new one is refused, not queued.
    let Ok(queued) = UPLOAD_QUEUE.try_acquire() else {
        fail("attach-failed");
        return;
    };
    let _ = ui.upgrade_in_event_loop(|ui| {
        ui.set_status_kind("".into());
        ui.set_status_message("".into());
    });
    let job = FileJob {
        client,
        token,
        network,
        nick,
        ui: ui.clone(),
        expire: options.expire,
        worker: worker.clone(),
        shrink_notices,
    };
    let work = prepare_and_upload(
        job,
        (reviewed, filename),
        (mime, category, cap),
        state.conn.shrink_cancel.clone(),
        queued,
    );
    tokio::spawn(async move {
        let _owned = owned;
        work.await;
    });
}

/// Waits for an upload slot, prepares the file, uploads the ciphertext and
/// hands the descriptor back to the worker, which sends it through the engine.
async fn prepare_and_upload(
    job: FileJob,
    (reviewed, filename): (reviewed_file::ReviewedFile, String),
    (mime, category, cap): (&'static str, UploadCategory, Option<u64>),
    cancel: Arc<CancelFlag>,
    _queued: tokio::sync::SemaphorePermit<'static>,
) {
    let mut started_notice = None;
    let work = async {
        let Ok(_slot) = UPLOAD_SLOTS.acquire().await else {
            return;
        };
        let notice = (category == UploadCategory::Video)
            .then(|| begin_shrink_notice(&job.ui, &job.shrink_notices, filename.clone()));
        started_notice = notice.clone();
        let progress_ui = job.ui.clone();
        let progress_notice = notice.clone();
        let progress_name = filename.clone();
        let task_cancel = cancel.clone();
        let Some(task) = temp_files::SCRATCH.begin_task() else {
            return;
        };
        let prepared = tokio::task::spawn_blocking(move || {
            let _task = task;
            prepare(
                &reviewed,
                mime,
                category,
                cap,
                &task_cancel.flag,
                &|percent| {
                    if let Some(notice) = &progress_notice {
                        update_shrink_notice(
                            &progress_ui,
                            notice,
                            format!("{progress_name} ({percent}%)"),
                        );
                    }
                },
            )
        })
        .await;
        let prepared = match prepared {
            Ok(result) => result,
            Err(err) => {
                persistence::log_line(&format!("encrypted attachment task failed: {err}"));
                Err("e2e-file-failed")
            }
        };
        let status = |kind: &'static str| (kind, filename.clone());
        let mut prepared = match prepared {
            Ok(prepared) => {
                if let Some(notice) = &notice {
                    finish_shrink_notice(&job.ui, notice, None);
                }
                prepared
            }
            Err(kind) => {
                match &notice {
                    Some(notice) => finish_shrink_notice(&job.ui, notice, Some(status(kind))),
                    None => set_session_attach_status(&job.ui, &cancel, kind, filename.clone()),
                }
                return;
            }
        };
        if cancel.is_cancelled() {
            return;
        }
        let ciphertext = std::mem::take(&mut prepared.sealed.ciphertext);
        let uploaded = match job
            .client
            .upload_encrypted_file(&job.token, ciphertext, job.expire)
            .await
        {
            Ok(uploaded) => uploaded,
            Err(err) => {
                // The log gets the kind of the failure: never a name or a key.
                persistence::log_line(&format!(
                    "encrypted attachment upload failed: status={:?}",
                    err.status()
                ));
                let kind =
                    encrypted_upload_error_status(err.status().map(|status| status.as_u16()));
                set_session_attach_status(&job.ui, &cancel, kind, filename);
                return;
            }
        };
        let Some(expires_at) = descriptor_expiry(&uploaded.expires_at) else {
            set_session_attach_status(&job.ui, &cancel, "e2e-file-failed", filename);
            return;
        };
        let descriptor = FileDescriptor::for_sealed(
            &prepared.sealed,
            &uploaded.url,
            &expires_at,
            (&prepared.name, prepared.mime, prepared.category),
        );
        // The peer accepts only an upload of this server: check what is about
        // to be sent with the same rules. The download limit does not apply.
        if descriptor
            .validate_upload(job.client.base_url(), chrono::Utc::now().timestamp())
            .is_err()
        {
            persistence::log_line("encrypted attachment answer was not an upload of this server");
            set_session_attach_status(&job.ui, &cancel, "e2e-file-failed", filename);
            return;
        }
        persistence::log_line(&format!(
            "encrypted attachment uploaded: slug={}",
            uploaded.slug
        ));
        let _ = job.worker.send(WorkerCommand::E2eFileReady {
            network: job.network.clone(),
            nick: job.nick.clone(),
            descriptor: Box::new(descriptor),
            session: cancel.clone(),
        });
    };
    if run_unless_cancelled(&cancel, work).await.is_none() {
        persistence::log_line("encrypted attachment upload cancelled");
        // The dropped work cannot close its own progress notice.
        if let Some(notice) = &started_notice {
            finish_shrink_notice(&job.ui, notice, None);
        }
    }
}

/// Sends the descriptor of an uploaded file through the engine of the locked
/// window. A descriptor with bad fields is refused. The send is the same as
/// the one of a text: the other devices get a copy, and a peer without keys
/// gets the file when its keys come.
pub(crate) async fn send_prepared(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    (network, nick): (String, String),
    descriptor: FileDescriptor,
    session: &Arc<CancelFlag>,
) {
    // Before any engine is used: the upload must belong to this session.
    if session.is_cancelled() || !Arc::ptr_eq(session, &state.conn.shrink_cancel) {
        persistence::log_line("encrypted attachment of an ended session dropped");
        return;
    }
    if descriptor.check_shape().is_err() {
        set_attach_status(ui, "e2e-file-failed", descriptor.name);
        return;
    }
    let stored = e2e_file::file_text(&descriptor);
    handle_send_locked(state, ui, network, nick, stored).await;
}

/// Where the decrypted file goes.
#[derive(Debug, PartialEq, Eq)]
enum OpenWith {
    /// The image viewer, with this file extension.
    Image(&'static str),
    /// The text viewer.
    Text,
    /// The save dialog: no preview.
    Save,
}

/// How a decrypted file is shown, by its MIME type. Only the types that the
/// viewer can draw safely are previewed; any other type is saved, never run.
fn open_with(mime: &str) -> OpenWith {
    match mime {
        "image/jpeg" => OpenWith::Image("jpg"),
        "image/png" | "image/apng" => OpenWith::Image("png"),
        "image/gif" => OpenWith::Image("gif"),
        "image/webp" => OpenWith::Image("webp"),
        "text/plain" | "text/markdown" => OpenWith::Text,
        _ => OpenWith::Save,
    }
}

/// Like [`open_with`], but a text over the size limit of the text viewer goes
/// to the save dialog: the viewer would show only a part of it.
fn open_for_size(mime: &str, len: usize) -> OpenWith {
    match open_with(mime) {
        OpenWith::Text if len > cordiale_core::media::MAX_TEXT_BYTES => OpenWith::Save,
        other => other,
    }
}

/// Status key for a descriptor or a download that was refused.
fn open_error_status(error: e2e_file::FileError) -> &'static str {
    match error {
        e2e_file::FileError::Expired => "e2e-file-expired",
        e2e_file::FileError::TooLarge => "e2e-file-too-large",
        _ => "e2e-file-invalid",
    }
}

/// Limits of the downloads that are in progress.
#[derive(Debug, Clone, Copy)]
struct DownloadLimits {
    /// Most downloads at once.
    active: usize,
    /// Most bytes that all downloads hold together.
    memory: u64,
}

/// The memory budget is enough for one file of the largest size.
const DOWNLOAD_LIMITS: DownloadLimits = DownloadLimits {
    active: 4,
    memory: download_memory(e2e_file::MAX_DOWNLOAD_BYTES),
};

/// The memory that one download holds: the ciphertext and the plain file.
const fn download_memory(size: u64) -> u64 {
    size.saturating_add(16).saturating_mul(2)
}

/// Why a download did not start.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// The same file is already in progress.
    Duplicate,
    /// There is no free slot or not enough free memory in the budget.
    Busy,
}

/// The downloads in progress: the URL and the memory of each one.
struct Downloads {
    limits: DownloadLimits,
    active: std::sync::Mutex<Vec<(String, u64)>>,
}

static DOWNLOADS: Downloads = Downloads::new(DOWNLOAD_LIMITS);

impl Downloads {
    const fn new(limits: DownloadLimits) -> Self {
        Downloads {
            limits,
            active: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn active(&self) -> std::sync::MutexGuard<'_, Vec<(String, u64)>> {
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Takes a place for a file of `size` plain bytes, before any buffer.
    fn reserve(&'static self, url: &str, size: u64) -> Result<DownloadSlot, Refusal> {
        let memory = download_memory(size);
        let mut active = self.active();
        if active.iter().any(|(held, _)| held == url) {
            return Err(Refusal::Duplicate);
        }
        let used: u64 = active.iter().map(|(_, held)| held).sum();
        if active.len() >= self.limits.active || memory > self.limits.memory.saturating_sub(used) {
            return Err(Refusal::Busy);
        }
        active.push((url.to_string(), memory));
        Ok(DownloadSlot {
            downloads: self,
            url: url.to_string(),
        })
    }
}

/// The place of one download. It is free again when this drops, so it lives
/// as long as the bytes of the file.
struct DownloadSlot {
    downloads: &'static Downloads,
    url: String,
}

impl Drop for DownloadSlot {
    fn drop(&mut self) {
        self.downloads.active().retain(|(url, _)| *url != self.url);
    }
}

/// Downloads the ciphertext. `None` when the request became stale: the read
/// stops and its buffer is freed.
async fn fetch_unless_stale(
    client: &cordiale_core::client::GrappaClient,
    file: &e2e_file::ValidFile,
    session: &FileRequest,
) -> Option<Result<Vec<u8>, cordiale_core::client::GrappaClientError>> {
    tokio::select! {
        biased;
        () = session.stale() => None,
        result = client.fetch_encrypted_file(file) => Some(result),
    }
}

/// Checks the descriptor of a clicked file row, downloads the ciphertext,
/// checks its hash, decrypts it and shows the result. The checks come first:
/// nothing is fetched for a descriptor that fails them.
pub(crate) fn open_e2e_file(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    descriptor: FileDescriptor,
) {
    let Some(client) = state.conn.client.clone() else {
        set_attach_status(ui, "e2e-not-ready", descriptor.name);
        return;
    };
    let valid = match descriptor.validate(client.base_url(), chrono::Utc::now().timestamp()) {
        Ok(valid) => valid,
        Err(error) => {
            persistence::log_line(&format!("encrypted file refused: {error}"));
            set_attach_status(ui, open_error_status(error), descriptor.name);
            return;
        }
    };
    let slot = match DOWNLOADS.reserve(valid.url.as_str(), valid.size) {
        Ok(slot) => slot,
        // The first click is still at work.
        Err(Refusal::Duplicate) => return,
        Err(Refusal::Busy) => {
            set_attach_status(ui, "e2e-file-busy", valid.name);
            return;
        }
    };
    let ui = ui.clone();
    // The flag of this session: a disconnect or a new sign-in cancels it, and
    // the request stops.
    // A logout also bumps the epoch at once, before the worker sees the
    // disconnect, so the request of the old account stops too.
    let session = Arc::new(FileRequest::new(Arc::clone(&state.conn.shrink_cancel)));
    tokio::spawn(async move {
        let name = valid.name.clone();
        let ciphertext = match fetch_unless_stale(&client, &valid, &session).await {
            None => return,
            Some(Ok(bytes)) => bytes,
            Some(Err(err)) => {
                persistence::log_line(&format!(
                    "encrypted file download failed: status={:?}",
                    err.status()
                ));
                let kind = match err.status().map(|status| status.as_u16()) {
                    Some(404 | 410) => "e2e-file-expired",
                    _ => "e2e-file-open-failed",
                };
                if !session.is_cancelled() {
                    set_attach_status(&ui, kind, name);
                }
                return;
            }
        };
        if session.is_cancelled() {
            return;
        }
        let plain = match valid.open(&ciphertext) {
            Ok(plain) => plain,
            Err(error) => {
                persistence::log_line(&format!("encrypted file refused: {error}"));
                if !session.is_cancelled() {
                    set_attach_status(&ui, open_error_status(error), name);
                }
                return;
            }
        };
        drop(ciphertext);
        show_decrypted(&ui, &valid, plain, session, slot);
    });
}

/// Counts the logouts and account switches. The UI thread bumps it at the
/// start of a logout, so it does not wait for the serial worker.
static SESSION_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Wakes the pending requests after a change of the epoch.
static EPOCH_CHANGED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Makes every pending request for an encrypted file stale and stops it. Call
/// it before the screen changes at a logout or an account switch, and when the
/// user closes the media viewer.
pub(crate) fn invalidate_pending_files() {
    SESSION_EPOCH.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    EPOCH_CHANGED.notify_waiters();
}

/// A request for an encrypted file: the flag of its session and the epoch at
/// its start.
pub(crate) struct FileRequest {
    flag: Arc<CancelFlag>,
    counter: &'static std::sync::atomic::AtomicU64,
    epoch: u64,
}

impl FileRequest {
    fn new(flag: Arc<CancelFlag>) -> Self {
        Self::with_counter(flag, &SESSION_EPOCH)
    }

    fn with_counter(flag: Arc<CancelFlag>, counter: &'static std::sync::atomic::AtomicU64) -> Self {
        FileRequest {
            flag,
            counter,
            epoch: counter.load(std::sync::atomic::Ordering::SeqCst),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.flag.is_cancelled()
            || self.epoch != self.counter.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Ends when the request becomes stale.
    async fn stale(&self) {
        loop {
            let mut changed = std::pin::pin!(EPOCH_CHANGED.notified());
            // Listen first, then look: a change in between is seen.
            changed.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            tokio::select! {
                () = self.flag.cancelled() => return,
                () = changed => {}
            }
        }
    }
}

/// True when the session that started the request has ended. The result is
/// then dropped, and the temporary file of the result, if any, is removed.
fn drop_if_stale(session: &FileRequest, temp: Option<&std::path::Path>) -> bool {
    let stale = session.is_cancelled();
    if stale {
        if let Some(path) = temp {
            temp_files::discard(path);
        }
    }
    stale
}

/// Shows a decrypted file by its type. A result of an ended session is
/// dropped. `slot` stays taken while the plain bytes wait for the screen, for
/// the save dialog or for the save.
fn show_decrypted(
    ui: &slint::Weak<AppWindow>,
    file: &e2e_file::ValidFile,
    plain: Vec<u8>,
    session: Arc<FileRequest>,
    slot: DownloadSlot,
) {
    if drop_if_stale(&session, None) {
        return;
    }
    let (name, url) = (file.name.clone(), file.url.to_string());
    match open_for_size(&file.mime, plain.len()) {
        OpenWith::Image(extension) => {
            let written = temp_files::write_private("e2e-media", &format!(".{extension}"), &plain);
            let _ = ui.upgrade_in_event_loop(move |ui| {
                let _slot = slot;
                if drop_if_stale(&session, written.as_deref().ok()) {
                    return;
                }
                release_media_viewer(&ui);
                ui.set_media_url(url.into());
                ui.set_media_title(name.into());
                ui.set_media_zoom(false);
                ui.set_media_open(true);
                let loaded = written
                    .as_ref()
                    .ok()
                    .and_then(|path| slint::Image::load_from_path(path).ok());
                if let Ok(path) = &written {
                    temp_files::discard(path);
                }
                match loaded {
                    Some(image) => {
                        media_save::remember(extension, plain);
                        ui.set_media_image(image);
                        ui.set_media_kind("image".into());
                    }
                    None => {
                        ui.set_media_error("unsupported image".into());
                        ui.set_media_kind("failed".into());
                    }
                }
            });
        }
        OpenWith::Text => {
            // Only a text that fits the viewer comes here: a larger one goes
            // to the save dialog, so the whole file stays reachable.
            let shown = String::from_utf8_lossy(&plain).into_owned();
            let _ = ui.upgrade_in_event_loop(move |ui| {
                let _slot = slot;
                if drop_if_stale(&session, None) {
                    return;
                }
                release_media_viewer(&ui);
                ui.set_media_url(url.into());
                ui.set_media_title(name.into());
                ui.set_media_zoom(false);
                ui.set_media_text(shown.into());
                ui.set_media_truncated(false);
                ui.set_media_kind("text".into());
                ui.set_media_open(true);
            });
        }
        OpenWith::Save => {
            // The dialog runs on the UI thread, as the Download button does.
            let _ = ui.upgrade_in_event_loop(move |ui| {
                if drop_if_stale(&session, None) {
                    return;
                }
                let Some(path) = rfd::FileDialog::new().set_file_name(&name).save_file() else {
                    return;
                };
                let ui = ui.as_weak();
                start_save(
                    path,
                    plain,
                    slot,
                    session,
                    |file, bytes| file.write_all(bytes),
                    safe_save::publish,
                    move |session| {
                        let _ = ui.upgrade_in_event_loop(move |ui| {
                            if drop_if_stale(&session, None) {
                                return;
                            }
                            ui.set_status_attach_name(name.into());
                            ui.set_status_kind("e2e-file-save-failed".into());
                        });
                    },
                );
            });
        }
    }
}

/// Saves a decrypted file at the picked path on a worker thread, so a slow
/// folder does not block the window. An ended session does not replace the
/// file and gets no result. `failed` runs on the worker thread. `slot` stays
/// taken as long as the thread holds the plain bytes.
///
/// A save waits for the earlier saves to the same path, so an older save never
/// replaces a newer one.
///
/// The exit waits for this task, and removes its temporary file when the wait
/// ends first. `None` when the exit already started.
fn start_save(
    path: std::path::PathBuf,
    plain: Vec<u8>,
    slot: impl Send + 'static,
    session: Arc<FileRequest>,
    write: impl FnOnce(&mut std::fs::File, &[u8]) -> std::io::Result<()> + Send + 'static,
    rename: impl FnOnce(tempfile::TempPath, &std::path::Path) -> std::io::Result<()> + Send + 'static,
    failed: impl FnOnce(Arc<FileRequest>) + Send + 'static,
) -> Option<std::thread::JoinHandle<()>> {
    let task = temp_files::SCRATCH.begin_task()?;
    // Taken on the caller thread, which keeps the order of the requests.
    let mut turn = safe_save::SAVES.join(&path);
    Some(std::thread::spawn(move || {
        let _task = task;
        let _slot = slot;
        turn.wait();
        let wanted = || !session.is_cancelled();
        let saved =
            safe_save::replace_file(&temp_files::SCRATCH, &path, &plain, wanted, write, rename);
        if let Err(err) = saved {
            persistence::log_line(&format!("encrypted file not saved: {err}"));
            if !session.is_cancelled() {
                failed(session);
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordiale_core::e2e_file::FileError;

    const SERVER: &str = "https://irc.example";

    #[test]
    fn a_result_of_the_active_session_is_kept_with_its_temporary_file() {
        let session = FileRequest::new(Arc::default());
        // Own directory: the shared private directory can be removed by
        // another test that runs at the same time.
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("e2e-media.png");
        std::fs::write(&path, b"plain").unwrap();
        assert!(!drop_if_stale(&session, Some(&path)));
        assert!(path.exists());
    }

    #[test]
    fn a_result_after_a_disconnect_is_dropped_and_its_file_is_removed() {
        // A disconnect cancels the flag of the session.
        let session = FileRequest::new(Arc::default());
        session.flag.cancel();
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("e2e-media.png");
        std::fs::write(&path, b"plain").unwrap();
        assert!(drop_if_stale(&session, Some(&path)));
        assert!(!path.exists());
    }

    #[test]
    fn a_result_after_an_account_switch_is_dropped() {
        // `cancel_video_shrinks` cancels the old flag and gives the next
        // session a new one: the request keeps the old flag.
        let first = std::sync::Arc::new(CancelFlag::default());
        let request = FileRequest::new(std::sync::Arc::clone(&first));
        first.cancel();
        let second = FileRequest::new(std::sync::Arc::new(CancelFlag::default()));
        assert!(drop_if_stale(&request, None));
        assert!(!drop_if_stale(&second, None));
    }

    #[test]
    fn a_logout_makes_a_pending_request_stale_before_the_worker_acts() {
        // The worker waits on a REST call: nobody cancels the flag. The UI
        // bumps the epoch at the logout, then the result arrives late.
        // Own counter: the global one is shared with parallel tests.
        let counter: &'static std::sync::atomic::AtomicU64 =
            Box::leak(Box::new(std::sync::atomic::AtomicU64::new(0)));
        let held = FileRequest::with_counter(Arc::default(), counter);
        assert!(!held.flag.is_cancelled());
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("e2e-media.png");
        std::fs::write(&path, b"plain").unwrap();
        assert!(drop_if_stale(&held, Some(&path)));
        assert!(!path.exists());
        // A request of the next session is valid.
        let next = FileRequest::with_counter(Arc::default(), counter);
        assert!(!drop_if_stale(&next, None));
    }

    /// A save of "content" over a file that holds "earlier".
    struct SaveCase {
        dir: tempfile::TempDir,
        path: std::path::PathBuf,
        counter: &'static std::sync::atomic::AtomicU64,
        session: Arc<FileRequest>,
    }

    impl SaveCase {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join("notes.pdf");
            std::fs::write(&path, b"earlier").expect("earlier file");
            // Own counter: the global one is shared with parallel tests.
            let counter: &'static std::sync::atomic::AtomicU64 =
                Box::leak(Box::new(std::sync::atomic::AtomicU64::new(0)));
            let session = Arc::new(FileRequest::with_counter(Arc::default(), counter));
            SaveCase {
                dir,
                path,
                counter,
                session,
            }
        }

        /// Starts a save whose write waits until the returned sender is used.
        /// The second receiver gets a message for a reported failure.
        fn start_held(
            &self,
            fail: bool,
        ) -> (
            std::sync::mpsc::Sender<()>,
            std::sync::mpsc::Receiver<()>,
            std::thread::JoinHandle<()>,
        ) {
            let (release, held) = std::sync::mpsc::channel();
            let (report, reported) = std::sync::mpsc::channel();
            let save = start_save(
                self.path.clone(),
                b"content".to_vec(),
                (),
                Arc::clone(&self.session),
                move |file, bytes| {
                    held.recv().expect("release");
                    file.write_all(bytes)?;
                    if fail {
                        return Err(std::io::Error::other("disk full"));
                    }
                    Ok(())
                },
                safe_save::publish,
                move |_| report.send(()).expect("report"),
            )
            .expect("save task");
            (release, reported, save)
        }

        fn assert_only_file_holds(&self, content: &[u8]) {
            assert_eq!(std::fs::read(&self.path).expect("read"), content);
            assert_eq!(std::fs::read_dir(self.dir.path()).expect("list").count(), 1);
        }
    }

    #[test]
    fn a_slow_save_does_not_block_the_caller() {
        let case = SaveCase::new();
        // The call returns while the write still waits.
        let (release, reported, save) = case.start_held(false);
        assert_eq!(std::fs::read(&case.path).expect("read"), b"earlier");
        release.send(()).expect("release");
        save.join().expect("save thread");
        case.assert_only_file_holds(b"content");
        assert!(reported.try_recv().is_err());
    }

    /// Starts a save of `content` that does not wait in its write. The
    /// receiver gets a message when the write starts.
    fn start_next(
        path: &std::path::Path,
        session: &Arc<FileRequest>,
        content: &[u8],
    ) -> (std::sync::mpsc::Receiver<()>, std::thread::JoinHandle<()>) {
        let (started, writing) = std::sync::mpsc::channel();
        let save = start_save(
            path.to_path_buf(),
            content.to_vec(),
            (),
            Arc::clone(session),
            move |file, bytes| {
                let _ = started.send(());
                file.write_all(bytes)
            },
            safe_save::publish,
            |_| panic!("no failure"),
        )
        .expect("save task");
        (writing, save)
    }

    #[test]
    fn saves_to_the_same_path_keep_their_order() {
        let case = SaveCase::new();
        let (release, _reported, first) = case.start_held(false);
        let (writing, second) = start_next(&case.path, &case.session, b"newer");
        // The second save waits for the first one.
        assert!(writing
            .recv_timeout(std::time::Duration::from_millis(100))
            .is_err());
        release.send(()).expect("release");
        first.join().expect("first save");
        second.join().expect("second save");
        case.assert_only_file_holds(b"newer");
    }

    #[test]
    fn a_failed_save_does_not_stop_the_next_one() {
        let case = SaveCase::new();
        let (release, reported, first) = case.start_held(true);
        let (_writing, second) = start_next(&case.path, &case.session, b"newer");
        release.send(()).expect("release");
        first.join().expect("first save");
        second.join().expect("second save");
        assert!(reported.try_recv().is_ok());
        case.assert_only_file_holds(b"newer");
    }

    #[test]
    fn a_save_to_another_path_does_not_wait() {
        let case = SaveCase::new();
        let (release, _reported, first) = case.start_held(false);
        let other = case.dir.path().join("other.pdf");
        let (_writing, second) = start_next(&other, &case.session, b"other");
        // Ends while the first save still waits.
        second.join().expect("second save");
        assert_eq!(std::fs::read(&other).expect("read"), b"other");
        release.send(()).expect("release");
        first.join().expect("first save");
    }

    #[test]
    fn a_save_keeps_its_download_slot_until_it_ends() {
        let case = SaveCase::new();
        let downloads = downloads(1, 1_000);
        let slot = downloads.reserve("a", 7).expect("slot");
        let (release, held) = std::sync::mpsc::channel::<()>();
        let save = start_save(
            case.path.clone(),
            b"content".to_vec(),
            slot,
            Arc::clone(&case.session),
            move |file, bytes| {
                held.recv().expect("release");
                file.write_all(bytes)
            },
            safe_save::publish,
            |_| {},
        )
        .expect("save task");
        assert_eq!(downloads.reserve("b", 1).err(), Some(Refusal::Busy));
        release.send(()).expect("release");
        save.join().expect("save thread");
        assert!(downloads.active().is_empty());
    }

    #[test]
    fn a_failed_save_of_the_active_session_is_reported() {
        let case = SaveCase::new();
        let (release, reported, save) = case.start_held(true);
        release.send(()).expect("release");
        save.join().expect("save thread");
        case.assert_only_file_holds(b"earlier");
        assert!(reported.try_recv().is_ok());
    }

    #[test]
    fn a_cancelled_session_does_not_replace_the_file() {
        let case = SaveCase::new();
        let (release, reported, save) = case.start_held(false);
        case.session.flag.cancel();
        release.send(()).expect("release");
        save.join().expect("save thread");
        case.assert_only_file_holds(b"earlier");
        assert!(reported.try_recv().is_err());
    }

    #[test]
    fn a_logout_during_a_failing_save_reports_nothing() {
        let case = SaveCase::new();
        let (release, reported, save) = case.start_held(true);
        case.counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        release.send(()).expect("release");
        save.join().expect("save thread");
        case.assert_only_file_holds(b"earlier");
        assert!(reported.try_recv().is_err());
    }

    #[test]
    fn only_a_server_with_protocol_58_takes_encrypted_files() {
        assert!(!encrypted_upload_supported(None));
        assert!(!encrypted_upload_supported(Some(0)));
        assert!(!encrypted_upload_supported(Some(57)));
        assert!(encrypted_upload_supported(Some(58)));
        assert!(encrypted_upload_supported(Some(59)));
    }

    /// A PNG with a text chunk that holds a private marker.
    fn png_with_marker(marker: &[u8]) -> Vec<u8> {
        fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
            let mut out = u32::try_from(data.len()).unwrap().to_be_bytes().to_vec();
            out.extend_from_slice(kind);
            out.extend_from_slice(data);
            out.extend_from_slice(&[0; 4]);
            out
        }
        let mut file = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        file.extend(chunk(b"IHDR", &[0; 13]));
        file.extend(chunk(b"tEXt", marker));
        file.extend(chunk(b"IDAT", &[1, 2, 3]));
        file.extend(chunk(b"IEND", &[]));
        file
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    #[test]
    fn an_image_is_cleaned_before_it_is_sealed() {
        let marker = b"Comment\0gps-52.5N-13.4E";
        let original = png_with_marker(marker);
        let prepared = clean_and_seal(
            "photo.png",
            "image/png",
            UploadCategory::Image,
            original.clone(),
            None,
        )
        .expect("prepared");
        assert!(!contains(&prepared.sealed.ciphertext, marker));
        // The receiver gets the cleaned image: the pixel data stay, the text
        // chunk is gone.
        let descriptor = FileDescriptor::for_sealed(
            &prepared.sealed,
            "https://irc.example/uploads/abc",
            "2099-01-01T00:00:00Z",
            (&prepared.name, prepared.mime, prepared.category),
        );
        let valid = descriptor.validate(SERVER, 1_000).expect("valid");
        let plain = valid.open(&prepared.sealed.ciphertext).expect("open");
        assert!(!contains(&plain, b"gps-52.5N-13.4E"));
        assert!(contains(&plain, b"IDAT"));
        assert!(plain.len() < original.len());
    }

    #[test]
    fn an_image_that_cannot_be_cleaned_is_not_sent() {
        for (mime, bytes) in [
            ("image/png", b"not a png at all".to_vec()),
            ("image/jpeg", vec![0xFF, 0xD8, 0xFF]),
            ("image/gif", b"GIF89a".to_vec()),
            ("image/webp", b"RIFF".to_vec()),
        ] {
            let result = clean_and_seal("x", mime, UploadCategory::Image, bytes, None);
            assert_eq!(result.err(), Some("e2e-file-strip-failed"), "{mime}");
        }
    }

    /// Runs `prepare` on a file that is not a real video.
    fn prepare_broken_video() -> Result<Prepared, &'static str> {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("clip.mp4");
        std::fs::write(&path, b"this is not a video").unwrap();
        let cancel = std::sync::atomic::AtomicBool::new(false);
        prepare(
            &reviewed_file::ReviewedFile::unreviewed(path),
            "video/mp4",
            UploadCategory::Video,
            None,
            &cancel,
            &|_| {},
        )
    }

    #[test]
    fn an_encrypted_video_that_cannot_be_encoded_is_not_sent() {
        // Without the feature the encoder is missing. With it, the encoder
        // runs and rejects the broken file. Both ways nothing is sealed.
        let expected = if video_processing::is_available() {
            "e2e-file-strip-failed"
        } else {
            "e2e-file-strip-unavailable"
        };
        assert_eq!(prepare_broken_video().err(), Some(expected));
    }

    #[test]
    fn an_encrypted_document_does_not_need_the_video_encoder() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("a.txt");
        std::fs::write(&path, b"plain text").unwrap();
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let prepared = prepare(
            &reviewed_file::ReviewedFile::unreviewed(path),
            "text/plain",
            UploadCategory::Document,
            None,
            &cancel,
            &|_| {},
        )
        .expect("prepared");
        assert_eq!(prepared.sealed.plain_len, 10);
    }

    #[test]
    fn a_document_keeps_its_bytes_and_still_gets_a_new_key_each_time() {
        let bytes = b"%PDF-1.7 body".to_vec();
        let first = clean_and_seal(
            "a.pdf",
            "application/pdf",
            UploadCategory::Document,
            bytes.clone(),
            None,
        )
        .expect("first");
        let second = clean_and_seal(
            "a.pdf",
            "application/pdf",
            UploadCategory::Document,
            bytes.clone(),
            None,
        )
        .expect("second");
        assert_eq!(first.sealed.plain_len, bytes.len() as u64);
        assert_ne!(first.sealed.key.as_slice(), second.sealed.key.as_slice());
        assert_ne!(first.sealed.ciphertext, second.sealed.ciphertext);
        assert!(!contains(&first.sealed.ciphertext, b"%PDF"));
    }

    #[test]
    fn a_document_that_changed_after_the_preview_seals_the_reviewed_bytes() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("a.pdf");
        std::fs::write(&path, b"%PDF-1.7 reviewed").expect("write");
        let reviewed = reviewed_file::ReviewedFile::capture(path.clone()).expect("capture");
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let prepared = prepare(
            &reviewed,
            "application/pdf",
            UploadCategory::Document,
            None,
            &cancel,
            &|_| {},
        )
        .expect("unchanged file");
        assert_eq!(prepared.sealed.plain_len, 17);
        std::fs::write(&path, b"%PDF-1.7 another file").expect("replace");
        // The snapshot keeps the bytes of the preview.
        let sealed = prepare(
            &reviewed,
            "application/pdf",
            UploadCategory::Document,
            None,
            &cancel,
            &|_| {},
        )
        .expect("snapshot");
        assert_eq!(sealed.sealed.plain_len, 17);
    }

    #[test]
    fn the_server_cap_applies_to_the_plain_file() {
        let result = clean_and_seal(
            "a.txt",
            "text/plain",
            UploadCategory::Document,
            vec![0; 11],
            Some(10),
        );
        assert_eq!(result.err(), Some("attach-too-large"));
        let ok = clean_and_seal(
            "a.txt",
            "text/plain",
            UploadCategory::Document,
            vec![0; 10],
            Some(10),
        );
        assert!(ok.is_ok());
    }

    #[test]
    fn the_name_in_the_descriptor_is_cleaned() {
        let prepared = clean_and_seal(
            "dir/evil\u{202E}gpj.exe",
            "text/plain",
            UploadCategory::Document,
            vec![1],
            None,
        )
        .expect("prepared");
        assert_eq!(prepared.name, "direvilgpj.exe");
    }

    #[test]
    fn a_missing_door_is_an_unsupported_server_and_other_errors_stay_errors() {
        for status in [404, 405, 501] {
            assert_eq!(
                encrypted_upload_error_status(Some(status)),
                "e2e-file-unsupported-server"
            );
        }
        assert_eq!(
            encrypted_upload_error_status(Some(413)),
            "attach-rejected-size"
        );
        assert_eq!(encrypted_upload_error_status(Some(507)), "attach-no-space");
        assert_eq!(encrypted_upload_error_status(Some(500)), "e2e-file-failed");
        assert_eq!(encrypted_upload_error_status(None), "e2e-file-failed");
    }

    #[test]
    fn the_upload_expiry_becomes_utc_text() {
        assert_eq!(
            descriptor_expiry("2026-11-10T12:00:00.123456+01:00").as_deref(),
            Some("2026-11-10T11:00:00Z")
        );
        assert_eq!(
            descriptor_expiry("2026-11-10T12:00:00Z").as_deref(),
            Some("2026-11-10T12:00:00Z")
        );
        assert_eq!(descriptor_expiry("soon"), None);
        assert_eq!(descriptor_expiry(""), None);
    }

    #[test]
    fn only_safe_types_get_a_preview() {
        assert_eq!(open_with("image/jpeg"), OpenWith::Image("jpg"));
        assert_eq!(open_with("image/png"), OpenWith::Image("png"));
        assert_eq!(open_with("text/plain"), OpenWith::Text);
        for mime in [
            "image/svg+xml",
            "text/html",
            "application/pdf",
            "application/x-msdownload",
            "video/mp4",
        ] {
            assert_eq!(open_with(mime), OpenWith::Save, "{mime}");
        }
    }

    #[test]
    fn a_text_over_the_viewer_limit_goes_to_the_save_dialog() {
        let limit = cordiale_core::media::MAX_TEXT_BYTES;
        assert_eq!(open_for_size("text/plain", limit), OpenWith::Text);
        assert_eq!(open_for_size("text/markdown", limit + 1), OpenWith::Save);
        assert_eq!(
            open_for_size("image/png", limit + 1),
            OpenWith::Image("png")
        );
    }

    #[test]
    fn an_expired_descriptor_gets_the_expired_text() {
        assert_eq!(open_error_status(FileError::Expired), "e2e-file-expired");
        assert_eq!(open_error_status(FileError::TooLarge), "e2e-file-too-large");
        for error in [
            FileError::BadUrl,
            FileError::BadKey,
            FileError::BadIv,
            FileError::BadHash,
            FileError::HashMismatch,
            FileError::DecryptFailed,
            FileError::Malformed,
        ] {
            assert_eq!(open_error_status(error), "e2e-file-invalid");
        }
    }

    /// Own limits for each test: the global ones are shared by parallel tests.
    fn downloads(active: usize, memory: u64) -> &'static Downloads {
        Box::leak(Box::new(Downloads::new(DownloadLimits { active, memory })))
    }

    #[test]
    fn a_file_in_progress_does_not_start_again() {
        let downloads = downloads(4, 1_000);
        let slot = downloads.reserve("a", 10).expect("first click");
        assert_eq!(downloads.reserve("a", 10).err(), Some(Refusal::Duplicate));
        drop(slot);
        assert!(downloads.reserve("a", 10).is_ok());
    }

    #[test]
    fn many_files_stay_inside_the_slots_and_the_memory_budget() {
        // Two files of 10 bytes fill the memory.
        let memory = downloads(4, 2 * download_memory(10));
        let _first = memory.reserve("a", 10).expect("first");
        let second = memory.reserve("b", 10).expect("second");
        assert_eq!(memory.reserve("c", 0).err(), Some(Refusal::Busy));
        drop(second);
        assert_eq!(memory.reserve("c", 11).err(), Some(Refusal::Busy));
        assert!(memory.reserve("c", 10).is_ok());

        let slots = downloads(1, u64::MAX);
        let _only = slots.reserve("a", 1).expect("first");
        assert_eq!(slots.reserve("b", 1).err(), Some(Refusal::Busy));
    }

    #[test]
    fn the_largest_file_fits_in_the_budget() {
        assert!(download_memory(e2e_file::MAX_DOWNLOAD_BYTES) <= DOWNLOAD_LIMITS.memory);
    }

    /// A server that answers each download with `body` after `delay`, and a
    /// checked descriptor of a file of `plain` on it.
    async fn mock_download(
        plain: &[u8],
        body: Option<Vec<u8>>,
        delay: std::time::Duration,
    ) -> (
        wiremock::MockServer,
        cordiale_core::client::GrappaClient,
        e2e_file::ValidFile,
    ) {
        let server = wiremock::MockServer::start().await;
        let sealed = e2e_file::seal(plain).expect("seal");
        let body = body.unwrap_or_else(|| sealed.ciphertext.clone());
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_bytes(body)
                    .set_delay(delay),
            )
            .mount(&server)
            .await;
        let valid = FileDescriptor::for_sealed(
            &sealed,
            &format!("{}/uploads/abc", server.uri()),
            "2099-01-01T00:00:00Z",
            ("a.txt", "text/plain", UploadCategory::Document),
        )
        .validate(&server.uri(), 1_000)
        .expect("valid");
        let client = cordiale_core::client::GrappaClient::new(server.uri());
        (server, client, valid)
    }

    /// Longer than each test is allowed to wait.
    const SLOW: std::time::Duration = std::time::Duration::from_secs(60);
    const SOON: std::time::Duration = std::time::Duration::from_secs(10);

    #[tokio::test]
    async fn a_cancelled_session_stops_a_slow_download_and_frees_its_slot() {
        let (_server, client, valid) = mock_download(b"slow", None, SLOW).await;
        let downloads = downloads(1, 1_000);
        let slot = downloads
            .reserve(valid.url.as_str(), valid.size)
            .expect("slot");
        let flag = Arc::new(CancelFlag::default());
        let session = FileRequest::new(Arc::clone(&flag));
        let task = tokio::spawn(async move {
            let _slot = slot;
            fetch_unless_stale(&client, &valid, &session)
                .await
                .is_none()
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        flag.cancel();
        let stopped = tokio::time::timeout(SOON, task).await.expect("in time");
        assert!(stopped.expect("task"));
        assert!(downloads.active().is_empty());
    }

    #[tokio::test]
    async fn a_logout_or_a_closed_viewer_stops_a_slow_download() {
        let (_server, client, valid) = mock_download(b"slow", None, SLOW).await;
        // The epoch of the other tests must not change: own counter.
        let counter: &'static std::sync::atomic::AtomicU64 =
            Box::leak(Box::new(std::sync::atomic::AtomicU64::new(0)));
        let session = FileRequest::with_counter(Arc::default(), counter);
        let task = tokio::spawn(async move {
            fetch_unless_stale(&client, &valid, &session)
                .await
                .is_none()
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // What `invalidate_pending_files` does, on the own counter.
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        EPOCH_CHANGED.notify_waiters();
        let stopped = tokio::time::timeout(SOON, task).await.expect("in time");
        assert!(stopped.expect("task"));
    }

    #[tokio::test]
    async fn a_slow_download_of_the_active_session_completes() {
        let delay = std::time::Duration::from_millis(100);
        let (_server, client, valid) = mock_download(b"hello", None, delay).await;
        let session = FileRequest::with_counter(Arc::default(), Box::leak(Box::default()));
        let bytes = fetch_unless_stale(&client, &valid, &session)
            .await
            .expect("not stale")
            .expect("download");
        assert_eq!(valid.open(&bytes).expect("open"), b"hello");
    }

    #[tokio::test]
    async fn a_response_larger_than_declared_is_refused() {
        let delay = std::time::Duration::from_millis(100);
        let (_server, client, valid) = mock_download(b"hello", Some(vec![0; 500]), delay).await;
        let session = FileRequest::with_counter(Arc::default(), Box::leak(Box::default()));
        let result = fetch_unless_stale(&client, &valid, &session)
            .await
            .expect("not stale");
        assert!(matches!(
            result,
            Err(cordiale_core::client::GrappaClientError::TooLarge { .. })
        ));
    }

    #[test]
    fn a_locked_row_shows_a_file_as_a_link_and_never_as_raw_text() {
        use cordiale_core::e2e_store::E2eMessage;
        let prepared = clean_and_seal(
            "notes.txt",
            "text/plain",
            UploadCategory::Document,
            b"hello".to_vec(),
            None,
        )
        .expect("prepared");
        let descriptor = FileDescriptor::for_sealed(
            &prepared.sealed,
            "https://irc.example/uploads/abc",
            "2099-01-01T00:00:00Z",
            (&prepared.name, prepared.mime, prepared.category),
        );
        let message = |text: String| E2eMessage {
            id: "m".to_string(),
            conversation_id: "c".to_string(),
            sender_device: "dev".to_string(),
            sent_at: 1_000,
            text,
            encrypted: true,
            captures: Vec::new(),
        };
        let row = e2e_runtime::locked_row_with_drop(
            &message(e2e_file::file_text(&descriptor)),
            "me",
            "bob",
            None,
        );
        assert!(row
            .text
            .starts_with("📄 notes.txt (text/plain, 5 B) https://irc.example/"));
        assert!(!row.text.contains('\u{1}'));
        assert!(!row.text.contains(&descriptor.key));
        let links = cordiale_core::media::find_links(&row.text);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].href, "https://irc.example/uploads/abc");
        let bad = e2e_runtime::locked_row_with_drop(
            &message(format!("{}{{}}\u{1}", e2e_file::FILE_OPEN)),
            "me",
            "bob",
            None,
        );
        assert_eq!(bad.text, e2e_runtime::INVALID_FILE_ROW_TEXT);
    }
}
