//! The uploads of the Settings images: the network avatar and the theme
//! wallpaper. The file read and the request run in their own task, so the
//! worker keeps handling session events and commands.

use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};

use tokio::task::JoinHandle;

use super::*;

/// The size limit of `POST /themes/background`: `@max_bytes` in the server
/// module `Grappa.Themes.BackgroundImage`. The server refuses a larger file
/// with 413.
const WALLPAPER_UPLOAD_CAP: u64 = 8 * 1024 * 1024;

#[derive(Debug)]
enum ImageUploadError {
    TooLarge,
    Read(std::io::Error),
    Send(GrappaClientError),
}

/// Reads at most one byte more than `cap`, so a file that grows during the
/// read stops there.
fn read_bounded(source: impl Read, cap: Option<u64>) -> Result<Vec<u8>, ImageUploadError> {
    let limit = cap.map_or(u64::MAX, |cap| cap.saturating_add(1));
    let mut bytes = Vec::new();
    source
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(ImageUploadError::Read)?;
    if cap.is_some_and(|cap| bytes.len() as u64 > cap) {
        return Err(ImageUploadError::TooLarge);
    }
    Ok(bytes)
}

/// Checks the size before the read, then reads with the same limit.
fn read_image_file(path: &Path, cap: Option<u64>) -> Result<Vec<u8>, ImageUploadError> {
    let meta = std::fs::metadata(path).map_err(ImageUploadError::Read)?;
    // A pipe or a device can block the read with no end.
    if !meta.is_file() {
        return Err(ImageUploadError::Read(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    if cap.is_some_and(|cap| meta.len() > cap) {
        return Err(ImageUploadError::TooLarge);
    }
    let file = std::fs::File::open(path).map_err(ImageUploadError::Read)?;
    read_bounded(file, cap)
}

/// The upload of one kind of image that can still apply its result.
#[derive(Default)]
pub(crate) struct PendingImage(Option<Arc<CancelFlag>>);

impl PendingImage {
    /// Cancels the earlier upload and gives the flag of the new one.
    fn start(&mut self) -> Arc<CancelFlag> {
        self.cancel();
        let flag = Arc::new(CancelFlag::default());
        self.0 = Some(flag.clone());
        flag
    }

    /// Returns `true` when there was an upload to cancel.
    pub(crate) fn cancel(&mut self) -> bool {
        self.0.take().map(|flag| flag.cancel()).is_some()
    }
}

/// What an upload belongs to. Its result applies only while all of it is
/// still current.
struct ImageBinding {
    /// The account session (see `begin_prefs_session`).
    session: u64,
    /// Set on logout, on a new sign-in and on exit.
    session_cancel: Arc<CancelFlag>,
    /// Set when the network or the editor of this upload is left.
    own_cancel: Arc<CancelFlag>,
}

impl ImageBinding {
    fn new(state: &WorkerState, own_cancel: Arc<CancelFlag>) -> Self {
        Self {
            session: current_prefs_session(),
            session_cancel: state.conn.shrink_cancel.clone(),
            own_cancel,
        }
    }

    fn is_current(&self, current_session: u64) -> bool {
        self.session == current_session
            && !self.session_cancel.is_cancelled()
            && !self.own_cancel.is_cancelled()
    }
}

/// Reads on a blocking thread, then sends. Gives `None` when the upload was
/// cancelled.
async fn run_image_upload<T, F>(
    binding: &ImageBinding,
    read: impl FnOnce() -> Result<Vec<u8>, ImageUploadError> + Send + 'static,
    send: impl FnOnce(Vec<u8>) -> F,
) -> Option<Result<T, ImageUploadError>>
where
    F: Future<Output = Result<T, GrappaClientError>>,
{
    let work = async move {
        let bytes = tokio::task::spawn_blocking(read)
            .await
            .map_err(|err| ImageUploadError::Read(std::io::Error::other(err)))??;
        send(bytes).await.map_err(ImageUploadError::Send)
    };
    run_unless_cancelled(
        &binding.session_cancel,
        run_unless_cancelled(&binding.own_cancel, work),
    )
    .await
    .flatten()
}

/// Uploads a picked image as the own avatar of the source network. The
/// checks and their messages are the paperclip's: the avatar rides the same
/// image allowlist and cap.
pub(crate) fn start_avatar_upload(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    source: ProfileSource,
    path: PathBuf,
) -> Option<JoinHandle<()>> {
    let filename = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return None;
    };
    if !profile_request_applies(state, &source) {
        set_attach_status(ui, "profile-failed", filename);
        return None;
    }
    let Some((mime, UploadCategory::Image)) = mime_for_filename(&filename) else {
        set_attach_status(ui, "attach-unsupported-type", filename);
        return None;
    };
    let cap = state
        .prefs
        .upload_limits
        .as_ref()
        .map(|limits| upload_cap(limits, UploadCategory::Image));
    let own_cancel = state.conn.avatar_upload.start();
    let binding = ImageBinding::new(state, own_cancel);
    set_attach_status(ui, "attach-uploading", filename.clone());
    let ui = ui.clone();
    let avatar_revision = state.conn.avatar_revision.clone();
    Some(tokio::spawn(async move {
        let outcome = run_image_upload(
            &binding,
            move || read_image_file(&path, cap),
            |bytes| async {
                client
                    .upload_network_avatar(&token, &source.network, &filename, mime, bytes)
                    .await
                    .map(|credential| has_avatar(&credential))
            },
        )
        .await;
        let Some(outcome) = outcome else {
            return;
        };
        if let Err(err) = &outcome {
            persistence::log_line(&format!("avatar upload failed: {err:?}"));
        }
        let _ = ui.upgrade_in_event_loop(move |ui| {
            apply_avatar_outcome(
                &ui,
                &binding,
                current_prefs_session(),
                &source,
                filename,
                outcome,
                &avatar_revision,
            );
        });
    }))
}

fn apply_avatar_outcome(
    ui: &AppWindow,
    binding: &ImageBinding,
    current_session: u64,
    source: &ProfileSource,
    filename: String,
    outcome: Result<bool, ImageUploadError>,
    avatar_revision: &AtomicU64,
) {
    if !binding.is_current(current_session) || ui.get_settings_network() != source.network.as_str()
    {
        return;
    }
    let kind = match outcome {
        Ok(avatar) => {
            apply_profile_avatar(ui, source, avatar);
            avatar_revision.fetch_add(1, Ordering::Relaxed);
            "avatar-saved"
        }
        Err(ImageUploadError::TooLarge) => "attach-too-large",
        Err(ImageUploadError::Read(_)) => "attach-read-failed",
        Err(ImageUploadError::Send(err)) => {
            attachment_error_status(err.status().map(|status| status.as_u16()))
        }
    };
    ui.set_status_attach_name(filename.into());
    ui.set_status_kind(kind.into());
}

/// Cancels the avatar upload and removes its progress text.
pub(crate) fn cancel_avatar_upload(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    if state.conn.avatar_upload.cancel() {
        let _ = ui.upgrade_in_event_loop(|ui| {
            if ui.get_status_kind() == "attach-uploading" {
                ui.set_status_kind("".into());
            }
        });
    }
}

/// Uploads a picked wallpaper to Grappa, which re-encodes it, and selects
/// it in the editor.
pub(crate) fn start_wallpaper_upload(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    path: PathBuf,
) -> Option<JoinHandle<()>> {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return None;
    };
    let filename = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "wallpaper".to_string());
    let extension = path
        .extension()
        .map(|extension| extension.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mime = match extension.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "bmp" => "image/bmp",
        _ => "application/octet-stream",
    };
    let own_cancel = state.conn.wallpaper_upload.start();
    let binding = ImageBinding::new(state, own_cancel);
    let ui = ui.clone();
    Some(tokio::spawn(async move {
        let outcome = run_image_upload(
            &binding,
            move || read_image_file(&path, Some(WALLPAPER_UPLOAD_CAP)),
            |bytes| client.upload_theme_background(&token, &filename, mime, bytes),
        )
        .await;
        let Some(outcome) = outcome else {
            return;
        };
        if let Err(err) = &outcome {
            persistence::log_line(&format!("wallpaper upload failed: {err:?}"));
        }
        let _ = ui.upgrade_in_event_loop(move |ui| {
            apply_wallpaper_outcome(&ui, &binding, current_prefs_session(), filename, outcome);
        });
    }))
}

fn apply_wallpaper_outcome(
    ui: &AppWindow,
    binding: &ImageBinding,
    current_session: u64,
    filename: String,
    outcome: Result<String, ImageUploadError>,
) {
    if !binding.is_current(current_session) {
        return;
    }
    let failed = |reason: String| {
        ui.set_status_command_hint(reason.into());
        ui.set_status_kind("theme-background-failed".into());
    };
    let refused = |kind: &str| {
        ui.set_status_attach_name(filename.as_str().into());
        ui.set_status_kind(kind.into());
    };
    match outcome {
        Ok(image_id) => {
            ui.set_editor_image_id(image_id.into());
            ui.set_editor_background_index(1);
        }
        Err(ImageUploadError::TooLarge) => refused("attach-too-large"),
        Err(ImageUploadError::Read(err)) => failed(err.to_string()),
        Err(ImageUploadError::Send(err)) => match err.status().map(|status| status.as_u16()) {
            Some(413) => refused("attach-rejected-size"),
            Some(status) => failed(status.to_string()),
            None => failed("network error".to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::set_headless_software_platform;
    use slint::ComponentHandle;
    use std::time::Duration;

    fn binding() -> ImageBinding {
        ImageBinding {
            session: 7,
            session_cancel: Arc::default(),
            own_cancel: Arc::default(),
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime")
    }

    /// A server that answers one request with `status` and no body.
    fn server(status: u16) -> String {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut data = Vec::new();
            let mut chunk = [0u8; 1024];
            // The end of the multipart body ends with its boundary.
            while let Ok(read) = stream.read(&mut chunk) {
                data.extend_from_slice(&chunk[..read]);
                if read == 0 || data.ends_with(b"--\r\n") {
                    break;
                }
            }
            let _ = stream.write_all(
                format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
        });
        url
    }

    /// A signed-in state whose server takes connections and never answers.
    fn silent_state() -> (WorkerState, std::net::TcpListener) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let mut state = WorkerState::new();
        state.conn.client = Some(GrappaClient::new(url));
        state.conn.token = Some("test-token".to_string());
        state.conn.identifier = Some("alice".to_string());
        state.prefs.settings_network = Some("libera".to_string());
        (state, listener)
    }

    /// The source of the profile form for `libera` in `state`.
    fn libera(state: &WorkerState) -> ProfileSource {
        ProfileSource {
            session: current_identity_session(state),
            network: "libera".to_string(),
        }
    }

    fn image(len: usize) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("me.png");
        std::fs::write(&path, vec![0; len]).expect("write");
        (dir, path)
    }

    #[test]
    fn a_file_over_the_limit_is_refused_and_a_file_at_the_limit_is_read() {
        let (_dir, path) = image(9);
        assert!(matches!(
            read_image_file(&path, Some(8)),
            Err(ImageUploadError::TooLarge)
        ));
        assert_eq!(read_image_file(&path, Some(9)).expect("read").len(), 9);
    }

    #[test]
    fn a_wallpaper_over_the_server_limit_is_not_sent() {
        set_headless_software_platform();
        let ui = AppWindow::new().unwrap();
        let runtime = runtime();
        let _guard = runtime.enter();
        let (mut state, listener) = silent_state();
        let (_dir, path) = image(0);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_len(WALLPAPER_UPLOAD_CAP + 1))
            .expect("grow");
        // A sent file would wait for the silent server until the timeout.
        let upload = start_wallpaper_upload(&mut state, &ui.as_weak(), path).expect("upload");
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), upload)
                .await
                .expect("refused")
                .expect("task");
        });
        listener.set_nonblocking(true).expect("nonblocking");
        assert!(listener.accept().is_err());
    }

    #[test]
    fn a_source_that_grows_stops_at_the_limit() {
        // An endless source: the read returns only because it is bounded.
        assert!(matches!(
            read_bounded(std::io::repeat(0), Some(1024)),
            Err(ImageUploadError::TooLarge)
        ));
    }

    #[test]
    fn a_slow_read_does_not_stop_the_runtime_thread() {
        runtime().block_on(async {
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let upload = tokio::spawn(async move {
                run_image_upload(
                    &binding(),
                    move || {
                        wait.recv_timeout(Duration::from_secs(10))
                            .map(|()| vec![1])
                            .map_err(|err| ImageUploadError::Read(std::io::Error::other(err)))
                    },
                    |bytes| async move { Ok(bytes.len()) },
                )
                .await
            });
            // This runs on the only runtime thread while the read waits.
            tokio::task::yield_now().await;
            release.send(()).expect("release");
            assert!(matches!(upload.await.expect("task"), Some(Ok(1))));
        });
    }

    #[test]
    fn a_server_rejection_is_reported() {
        runtime().block_on(async {
            let client = GrappaClient::new(server(413));
            let outcome = run_image_upload(
                &binding(),
                || Ok(vec![1, 2, 3]),
                |bytes| client.upload_theme_background("t", "w.png", "image/png", bytes),
            )
            .await;
            let Some(Err(ImageUploadError::Send(err))) = outcome else {
                panic!("expected a refused upload");
            };
            assert_eq!(err.status().map(|status| status.as_u16()), Some(413));
        });
    }

    #[test]
    fn a_result_of_an_old_network_or_session_is_ignored() {
        set_headless_software_platform();
        let ui = AppWindow::new().unwrap();
        ui.set_settings_network("oftc".into());
        ui.set_profile_network("oftc".into());
        ui.set_profile_session("account".into());
        let current = binding();
        let revision = AtomicU64::new(0);
        let source = |network: &str| ProfileSource {
            session: "account".to_string(),
            network: network.to_string(),
        };
        let (libera, oftc) = (source("libera"), source("oftc"));
        let name = "me.png".into();
        apply_avatar_outcome(&ui, &current, 7, &libera, name, Ok(true), &revision);
        assert!(!ui.get_profile_has_avatar());
        // A later session: logout or another account.
        let name = "me.png".into();
        apply_avatar_outcome(&ui, &current, 8, &oftc, name, Ok(true), &revision);
        assert!(!ui.get_profile_has_avatar());
        apply_wallpaper_outcome(&ui, &current, 8, "w.png".into(), Ok("abc".to_string()));
        assert_eq!(ui.get_editor_image_id(), "");
        // The result of the current network and session applies.
        let name = "me.png".into();
        apply_avatar_outcome(&ui, &current, 7, &oftc, name, Ok(true), &revision);
        assert!(ui.get_profile_has_avatar());
        // Only the upload that applies changes the revision.
        assert_eq!(revision.load(Ordering::Relaxed), 1);
        apply_wallpaper_outcome(&ui, &current, 7, "w.png".into(), Ok("abc".to_string()));
        assert_eq!(ui.get_editor_image_id(), "abc");
    }

    #[test]
    fn a_network_change_stops_the_avatar_upload() {
        set_headless_software_platform();
        let ui = AppWindow::new().unwrap();
        let runtime = runtime();
        let _guard = runtime.enter();
        let (mut state, _listener) = silent_state();
        let (_dir, path) = image(3);
        // The call returns while the server is silent.
        let source = libera(&state);
        let upload = start_avatar_upload(&mut state, &ui.as_weak(), source, path).expect("upload");
        cancel_avatar_upload(&mut state, &ui.as_weak());
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), upload)
                .await
                .expect("cancelled")
                .expect("task");
        });
    }

    #[test]
    fn logout_stops_both_uploads() {
        set_headless_software_platform();
        let ui = AppWindow::new().unwrap();
        let runtime = runtime();
        let _guard = runtime.enter();
        let (mut state, _listener) = silent_state();
        let (_dir, path) = image(3);
        let source = libera(&state);
        let avatar = start_avatar_upload(&mut state, &ui.as_weak(), source, path.clone())
            .expect("avatar upload");
        let wallpaper =
            start_wallpaper_upload(&mut state, &ui.as_weak(), path).expect("wallpaper upload");
        // What `Disconnect` and a new sign-in do.
        cancel_video_shrinks(&mut state);
        runtime.block_on(async {
            for upload in [avatar, wallpaper] {
                tokio::time::timeout(Duration::from_secs(10), upload)
                    .await
                    .expect("cancelled")
                    .expect("task");
            }
        });
    }
}
