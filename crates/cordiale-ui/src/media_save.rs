//! Saving the image shown in the media viewer, and sharing its link.
//!
//! The viewer keeps the bytes of the open image in memory, so Download needs
//! no second request. The bytes are never logged.

use std::cell::RefCell;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The media file that the viewer shows now.
struct OpenImage {
    extension: String,
    bytes: Arc<[u8]>,
    /// The folder of the last successful download of this item.
    saved_dir: Option<PathBuf>,
}

static OPEN_IMAGE: Mutex<Option<OpenImage>> = Mutex::new(None);

/// How a Download, Share or folder request ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    Failed,
    /// The host has no Downloads folder.
    NoFolder,
}

/// Keeps the bytes of the file that the viewer shows (an image, a video or
/// a sound). A file that the player holds is shared, not copied.
pub fn remember(extension: &str, bytes: impl Into<Arc<[u8]>>) {
    let extension = safe_extension(extension);
    let bytes = bytes.into();
    if let Ok(mut open) = OPEN_IMAGE.lock() {
        *open = Some(OpenImage {
            extension,
            bytes,
            saved_dir: None,
        });
    }
}

/// The file type without any character that is not a letter or a digit.
fn safe_extension(extension: &str) -> String {
    let clean: String = extension
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    if clean.is_empty() {
        "png".to_string()
    } else {
        clean
    }
}

/// Drops the bytes of the open image.
pub fn forget() {
    if let Ok(mut open) = OPEN_IMAGE.lock() {
        *open = None;
    }
}

/// A file name for the saved image. The viewer title is the last part of the
/// link; it keeps its own file type when it has one of the known types.
pub fn file_name(title: &str, extension: &str) -> String {
    let clean: String = title
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        .collect();
    let clean = clean.trim().trim_matches('.');
    let has_type = Path::new(clean)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(extension));
    match (clean.is_empty(), has_type) {
        (true, _) => format!("image.{extension}"),
        (false, true) => clean.to_string(),
        (false, false) => {
            let stem = Path::new(clean)
                .file_stem()
                .and_then(|stem| stem.to_str())
                .filter(|stem| !stem.is_empty() && Path::new(clean).extension().is_some())
                .unwrap_or(clean);
            format!("{stem}.{extension}")
        }
    }
}

/// The base name for a file with no usable title, by the kind of its type.
fn fallback_stem(extension: &str) -> &'static str {
    match extension {
        "mp3" | "ogg" | "oga" | "opus" | "wav" | "flac" | "m4a" | "aac" => "audio",
        "mp4" | "webm" | "mov" | "mkv" | "m4v" | "avi" | "ogv" => "video",
        _ => "image",
    }
}

/// Puts the content in a new file. Tests replace it to fail part way.
pub type WriteBytes = fn(&mut File, &[u8]) -> std::io::Result<()>;

/// Creates `target` and writes `bytes` in it. A failed write removes the file.
/// A file that was already there stays as it is.
pub fn create_and_write(target: &Path, bytes: &[u8], write: WriteBytes) -> std::io::Result<()> {
    let mut file = File::create_new(target)?;
    let result = write(&mut file, bytes);
    drop(file);
    if result.is_err() {
        if let Err(err) = std::fs::remove_file(target) {
            cordiale_core::persistence::log_line(&format!("partial media not removed: {err}"));
        }
    }
    result
}

/// Writes `bytes` in `dir` under `name`, or under `name (1)`, `name (2)` and
/// so on when the name is taken. An earlier file is never replaced.
///
/// The content goes first to a file in a private temporary folder in `dir`,
/// so a failed write never leaves a partial file under the final name.
fn write_unique(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    write: WriteBytes,
) -> std::io::Result<PathBuf> {
    let path = Path::new(name);
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("file");
    let extension = path.extension().and_then(|ext| ext.to_str());

    // The folder is private, not the file: the saved file keeps the usual
    // permissions of a new file.
    let mut builder = tempfile::Builder::new();
    builder.prefix(".cordiale-save-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let private = builder.tempdir_in(dir)?;
    let staged = private.path().join("media");
    write(&mut File::create_new(&staged)?, bytes)?;
    let mut staged = Some(tempfile::TempPath::try_from_path(staged)?);

    for attempt in 0..1000_u32 {
        let candidate = match (attempt, extension) {
            (0, _) => name.to_string(),
            (n, Some(ext)) => format!("{stem} ({n}).{ext}"),
            (n, None) => format!("{stem} ({n})"),
        };
        let target = dir.join(candidate);
        if let Some(file) = staged.take() {
            match file.persist_noclobber(&target) {
                Ok(()) => return Ok(target),
                Err(err) if err.error.kind() == std::io::ErrorKind::AlreadyExists => {
                    staged = Some(err.path);
                    continue;
                }
                // Removes the staged file, so the direct write can use its space.
                Err(err) => drop(err),
            }
        }
        // Some file systems cannot publish a file without a replace risk.
        match create_and_write(&target, bytes, write) {
            Ok(()) => return Ok(target),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "no free file name",
    ))
}

/// Saves the open media file in `dir` and remembers the folder.
pub fn save_to_dir(dir: &Path, title: &str) -> Outcome {
    save_to_dir_with(dir, title, |file, bytes| file.write_all(bytes))
}

/// [`save_to_dir`] with a chosen way to write the content.
pub fn save_to_dir_with(dir: &Path, title: &str, write: WriteBytes) -> Outcome {
    let Ok(mut open) = OPEN_IMAGE.lock() else {
        return Outcome::Failed;
    };
    let Some(item) = open.as_mut() else {
        return Outcome::Failed;
    };
    let mut name = file_name(title, &item.extension);
    if name == format!("image.{}", item.extension) {
        name = format!("{}.{}", fallback_stem(&item.extension), item.extension);
    }
    match write_unique(dir, &name, &item.bytes, write) {
        Ok(_) => {
            item.saved_dir = Some(dir.to_path_buf());
            Outcome::Done
        }
        Err(err) => {
            cordiale_core::persistence::log_line(&format!("media not saved: {err}"));
            Outcome::Failed
        }
    }
}

/// Saves the open media file in the host's Downloads folder, without a dialog.
pub fn download(title: &str) -> Outcome {
    let Some(dir) = cordiale_core::persistence::downloads_dir() else {
        return Outcome::NoFolder;
    };
    if let Err(err) = std::fs::create_dir_all(&dir) {
        cordiale_core::persistence::log_line(&format!("downloads folder not created: {err}"));
        return Outcome::Failed;
    }
    save_to_dir(&dir, title)
}

/// The folder of the last successful download of the open item.
pub fn saved_dir() -> Option<PathBuf> {
    OPEN_IMAGE
        .lock()
        .ok()
        .and_then(|open| open.as_ref().and_then(|item| item.saved_dir.clone()))
}

/// Opens the folder of the last download with `opener`, which says whether
/// it worked. Fails when the open item has no download.
pub fn open_download_folder(opener: impl FnOnce(&Path) -> bool) -> Outcome {
    match saved_dir() {
        Some(dir) if opener(&dir) => Outcome::Done,
        _ => Outcome::Failed,
    }
}

thread_local! {
    /// The clipboard stays open after a copy. On Linux the copied text lives
    /// only while a `Clipboard` exists, so a dropped one would lose the link.
    static CLIPBOARD: RefCell<Option<arboard::Clipboard>> = const { RefCell::new(None) };
}

/// What the Share action hands over.
#[derive(Debug, PartialEq, Eq)]
pub enum ShareMode {
    File,
    Link,
}

/// The Share path for a platform. Cordiale has no file share on any platform,
/// so every platform gets the link.
pub fn share_mode(file_share_available: bool) -> ShareMode {
    if file_share_available {
        ShareMode::File
    } else {
        ShareMode::Link
    }
}

/// Whether the platform can share the image file. No platform can yet.
pub fn file_share_available() -> bool {
    false
}

/// Shares the image through the path that the platform supports.
pub fn share(url: &str) -> Outcome {
    match share_mode(file_share_available()) {
        ShareMode::File | ShareMode::Link => share_link(url),
    }
}

/// Shares the image link: the link goes to the clipboard.
pub fn share_link(url: &str) -> Outcome {
    if url.is_empty() {
        return Outcome::Failed;
    }
    CLIPBOARD.with(|slot| {
        let mut slot = slot.borrow_mut();
        let copied = match slot.as_mut() {
            Some(clipboard) => clipboard.set_text(url.to_string()),
            None => {
                let mut clipboard = match arboard::Clipboard::new() {
                    Ok(clipboard) => clipboard,
                    Err(err) => return copy_failed(&err),
                };
                let copied = clipboard.set_text(url.to_string());
                *slot = Some(clipboard);
                copied
            }
        };
        match copied {
            Ok(()) => Outcome::Done,
            Err(err) => {
                *slot = None;
                copy_failed(&err)
            }
        }
    })
}

fn copy_failed(err: &arboard::Error) -> Outcome {
    cordiale_core::persistence::log_line(&format!("image link not copied: {err}"));
    Outcome::Failed
}

/// The status key that reports an outcome.
pub fn status_key(outcome: &Outcome, saving: bool) -> Option<&'static str> {
    match (outcome, saving) {
        (Outcome::Done, true) => Some("media-saved"),
        (Outcome::Failed, true) => Some("media-save-failed"),
        (Outcome::NoFolder, true) => Some("media-no-downloads"),
        (Outcome::Done, false) => Some("media-link-copied"),
        (Outcome::Failed | Outcome::NoFolder, false) => Some("media-link-failed"),
    }
}
