//! The file the user saw in the upload preview.
//!
//! The preview shows the file at one moment. The upload reads it later, so a
//! change to the file in between must not go up unseen. The capture copies
//! the file into a private snapshot before anything else reads it. The
//! preview and the upload read the snapshot, not the original. A change to
//! the original after the capture has no effect on what goes up.
//!
//! Each upload owns its snapshot, so two uploads of the same path do not
//! share or remove each other's copy. The snapshot is deleted when the last
//! owner drops it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use crate::temp_files::SCRATCH;

/// What identifies the private snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fingerprint {
    len: u64,
    modified: Option<SystemTime>,
}

impl Fingerprint {
    fn of(path: &Path) -> std::io::Result<Self> {
        let meta = std::fs::metadata(path)?;
        Ok(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

/// The private copy of a reviewed file.
#[derive(Debug)]
struct Snapshot {
    copy: tempfile::TempPath,
    fingerprint: Fingerprint,
}

/// A file to upload, with the private copy the user reviewed (when there was
/// a preview).
#[derive(Clone, Debug)]
pub(crate) struct ReviewedFile {
    path: PathBuf,
    snapshot: Option<Arc<Snapshot>>,
}

impl ReviewedFile {
    /// Copies the file into a private snapshot. Call it before the preview
    /// reads the file. Gives an error when the file cannot be read.
    pub(crate) fn capture(path: PathBuf) -> std::io::Result<Self> {
        let mut source = std::fs::File::open(&path)?;
        // A new file with a random name, readable by the owner only. It keeps
        // the extension of the original, because the file type depends on it.
        let mut builder = tempfile::Builder::new();
        builder.prefix("cordiale-review-");
        let suffix = path
            .extension()
            .map(|extension| format!(".{}", extension.to_string_lossy()));
        if let Some(suffix) = &suffix {
            builder.suffix(suffix);
        }
        let mut copy = SCRATCH.create(|dir| builder.tempfile_in(dir))?;
        SCRATCH.copy(&mut source, &mut copy)?;
        let copy = copy.into_temp_path();
        let fingerprint = Fingerprint::of(&copy)?;
        Ok(Self {
            path,
            snapshot: Some(Arc::new(Snapshot { copy, fingerprint })),
        })
    }

    /// A file that no preview showed: nothing to copy.
    pub(crate) fn unreviewed(path: PathBuf) -> Self {
        Self {
            path,
            snapshot: None,
        }
    }

    /// The file the user picked. Use it for the name and for the identity of
    /// the file, never to read the content.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The file to read: the private snapshot, or the picked file when there
    /// was no preview.
    pub(crate) fn source(&self) -> &Path {
        self.snapshot
            .as_ref()
            .map_or(self.path.as_path(), |snapshot| snapshot.copy.as_ref())
    }

    /// `true` when the file to read is the reviewed one, or when it was not
    /// reviewed. A snapshot that cannot be read is a changed file.
    pub(crate) fn is_unchanged(&self) -> bool {
        match &self.snapshot {
            None => true,
            Some(snapshot) => {
                Fingerprint::of(&snapshot.copy).is_ok_and(|now| now == snapshot.fingerprint)
            }
        }
    }
}
