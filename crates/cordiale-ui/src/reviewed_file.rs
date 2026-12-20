//! The file the user saw in the upload preview.
//!
//! The preview shows the file at one moment. The upload reads it later, so a
//! change to the file in between must not go up unseen. The preview captures
//! the size and the change time of the file, before it reads the file. The
//! capture travels with the upload. Each read checks it again and refuses a
//! file that changed. The user then attaches the file again.
//!
//! Each upload owns its capture, so two uploads of the same path do not
//! share or remove each other's check.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// What identifies the file as the preview showed it.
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

/// A file to upload, with the version the user reviewed (when there was a
/// preview).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReviewedFile {
    path: PathBuf,
    reviewed: Option<Fingerprint>,
}

impl ReviewedFile {
    /// Captures the file as it is now. Call it before the preview reads the
    /// file. Gives an error when the file cannot be read.
    pub(crate) fn capture(path: PathBuf) -> std::io::Result<Self> {
        let reviewed = Some(Fingerprint::of(&path)?);
        Ok(Self { path, reviewed })
    }

    /// A file that no preview showed: nothing to compare with.
    pub(crate) fn unreviewed(path: PathBuf) -> Self {
        Self {
            path,
            reviewed: None,
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// `true` when the file is the reviewed one, or when it was not
    /// reviewed. A file that cannot be read is a changed file.
    pub(crate) fn is_unchanged(&self) -> bool {
        match self.reviewed {
            None => true,
            Some(expected) => Fingerprint::of(&self.path).is_ok_and(|now| now == expected),
        }
    }
}
