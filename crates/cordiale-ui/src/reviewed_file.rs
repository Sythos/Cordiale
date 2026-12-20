//! The file the user saw in the upload preview.
//!
//! The preview shows the file at one moment. The upload reads it later, so a
//! change to the file in between must not go up unseen. The preview records
//! the size and the change time of the file. Each read checks them again and
//! refuses a file that changed. The user then attaches the file again.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

/// What identifies the file as the preview showed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fingerprint {
    len: u64,
    modified: Option<SystemTime>,
}

impl Fingerprint {
    pub(crate) fn of(path: &Path) -> std::io::Result<Self> {
        let meta = std::fs::metadata(path)?;
        Ok(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

/// The reviewed files that wait for their upload, by path.
static REVIEWED: Mutex<Option<HashMap<PathBuf, Fingerprint>>> = Mutex::new(None);

fn reviewed() -> MutexGuard<'static, Option<HashMap<PathBuf, Fingerprint>>> {
    REVIEWED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Records the file as the preview shows it now. Gives `false` when the file
/// cannot be read.
pub(crate) fn remember(path: &Path) -> bool {
    let Ok(print) = Fingerprint::of(path) else {
        return false;
    };
    reviewed()
        .get_or_insert_with(HashMap::new)
        .insert(path.to_path_buf(), print);
    true
}

/// Drops the record of the file: the upload was cancelled or never reviewed.
pub(crate) fn forget(path: &Path) {
    if let Some(map) = reviewed().as_mut() {
        map.remove(path);
    }
}

/// `true` when the file is the one that was reviewed, or when no review was
/// recorded for it. The record stays.
pub(crate) fn is_unchanged(path: &Path) -> bool {
    let Some(expected) = reviewed().as_ref().and_then(|map| map.get(path).copied()) else {
        return true;
    };
    Fingerprint::of(path).is_ok_and(|now| now == expected)
}

/// Same check, and the record is dropped: call it right before the read.
pub(crate) fn take_is_unchanged(path: &Path) -> bool {
    let unchanged = is_unchanged(path);
    forget(path);
    unchanged
}
