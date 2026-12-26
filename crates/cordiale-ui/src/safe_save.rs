//! Saving content at a path that the user picked, also over an earlier file.
//!
//! The content goes first to a private temporary file in the folder of the
//! target. The rename over the target happens only after the whole content is
//! on the device, so a failure keeps the earlier file and leaves no partial
//! file. The temporary file is tracked, so that the exit removes it when the
//! save does not end in time. Saves to the same path run one after the other,
//! in the order of their requests.

use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Mutex, MutexGuard};

use tempfile::{NamedTempFile, TempPath};

use crate::temp_files::Scratch;

/// The queues of the saves of this process.
pub(crate) static SAVES: SaveQueue = SaveQueue::new();

/// One queue for each target path. Two paths are equal only when they are
/// written in the same way.
pub(crate) struct SaveQueue(Mutex<Waiting>);

struct Waiting {
    next_id: u64,
    /// For each target, the last request and the signal of its end.
    last: BTreeMap<PathBuf, (u64, Receiver<()>)>,
}

/// The place of one save in the queue of its target. The drop ends the turn.
pub(crate) struct Turn<'a> {
    queue: &'a SaveQueue,
    target: PathBuf,
    id: u64,
    before: Option<Receiver<()>>,
    /// Its drop wakes the next save.
    _ended: Sender<()>,
}

impl SaveQueue {
    const fn new() -> Self {
        Self(Mutex::new(Waiting {
            next_id: 0,
            last: BTreeMap::new(),
        }))
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Takes the next place for `target`. It does not block, so call it in the
    /// order of the requests.
    pub(crate) fn join(&self, target: &Path) -> Turn<'_> {
        let (ended, end) = std::sync::mpsc::channel();
        let mut waiting = self.waiting();
        waiting.next_id += 1;
        let id = waiting.next_id;
        let before = waiting
            .last
            .insert(target.to_path_buf(), (id, end))
            .map(|(_, end)| end);
        Turn {
            queue: self,
            target: target.to_path_buf(),
            id,
            before,
            _ended: ended,
        }
    }
}

impl Turn<'_> {
    /// Blocks until the earlier saves to the same target end.
    pub(crate) fn wait(&mut self) {
        if let Some(before) = self.before.take() {
            // The error of the dropped sender is the signal.
            let _ = before.recv();
        }
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut waiting = self.queue.waiting();
        if waiting.last.get(&self.target).map(|(id, _)| *id) == Some(self.id) {
            waiting.last.remove(&self.target);
        }
    }
}

/// Renames the complete temporary file over the target in one step. A failure
/// removes the temporary file.
pub(crate) fn publish(temp: TempPath, target: &Path) -> io::Result<()> {
    temp.persist(target).map_err(|err| err.error)
}

/// Replaces `target` with `bytes`. `wanted` says whether the save must still
/// happen: it is asked before the temporary file exists and again before the
/// rename. An unwanted save changes nothing and is not an error. The exit of
/// `scratch` removes the temporary file, and after it no content is written.
///
/// Tests replace `write` and `rename` to fail or to wait. Both the write and
/// the flush can be slow, so the UI thread must not call this.
pub(crate) fn replace_file(
    scratch: &Scratch,
    target: &Path,
    bytes: &[u8],
    wanted: impl Fn() -> bool,
    write: impl FnOnce(&mut File, &[u8]) -> io::Result<()>,
    rename: impl FnOnce(TempPath, &Path) -> io::Result<()>,
) -> io::Result<()> {
    if !wanted() {
        return Ok(());
    }
    let dir = target
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // Private on Unix (0600). Dropping it removes the file.
    let temp = tempfile::Builder::new()
        .prefix(".cordiale-save-")
        .tempfile_in(dir)?;
    // Tracked while the file is still empty.
    let Some(_tracked) = scratch.track(temp.path()) else {
        return Ok(());
    };
    // `temp` moves, so that the file is gone before its tracking ends.
    fill_and_rename(temp, target, bytes, wanted, write, rename)
}

/// Writes the content in `temp` and renames it over `target`.
fn fill_and_rename(
    mut temp: NamedTempFile,
    target: &Path,
    bytes: &[u8],
    wanted: impl Fn() -> bool,
    write: impl FnOnce(&mut File, &[u8]) -> io::Result<()>,
    rename: impl FnOnce(TempPath, &Path) -> io::Result<()>,
) -> io::Result<()> {
    write(temp.as_file_mut(), bytes)?;
    temp.as_file().sync_all()?;
    // Closes the file before the rename.
    let temp = temp.into_temp_path();
    if !wanted() {
        return Ok(());
    }
    rename(temp, target)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::temp_files::SCRATCH;

    fn write_all(file: &mut File, bytes: &[u8]) -> io::Result<()> {
        file.write_all(bytes)
    }

    fn write_part_then_fail(file: &mut File, bytes: &[u8]) -> io::Result<()> {
        file.write_all(&bytes[..2])?;
        Err(io::Error::other("disk full"))
    }

    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("list")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_new_file_gets_the_full_content() {
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("notes.pdf");
        replace_file(&SCRATCH, &target, b"content", || true, write_all, publish).expect("save");
        assert_eq!(std::fs::read(&target).expect("read"), b"content");
        assert_eq!(names_in(dir.path()), ["notes.pdf"]);
    }

    #[test]
    fn an_existing_file_is_replaced() {
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("notes.pdf");
        std::fs::write(&target, b"a longer earlier content").expect("earlier file");
        replace_file(&SCRATCH, &target, b"new", || true, write_all, publish).expect("save");
        assert_eq!(std::fs::read(&target).expect("read"), b"new");
        assert_eq!(names_in(dir.path()), ["notes.pdf"]);
    }

    #[test]
    fn a_write_error_after_partial_data_keeps_the_earlier_file() {
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("notes.pdf");
        std::fs::write(&target, b"earlier").expect("earlier file");
        replace_file(
            &SCRATCH,
            &target,
            b"content",
            || true,
            write_part_then_fail,
            publish,
        )
        .expect_err("write error");
        assert_eq!(std::fs::read(&target).expect("read"), b"earlier");
        assert_eq!(names_in(dir.path()), ["notes.pdf"]);
    }

    #[test]
    fn a_write_error_leaves_no_new_file() {
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("notes.pdf");
        replace_file(
            &SCRATCH,
            &target,
            b"content",
            || true,
            write_part_then_fail,
            publish,
        )
        .expect_err("write error");
        assert!(names_in(dir.path()).is_empty());
    }

    #[test]
    fn a_rename_error_keeps_the_earlier_file() {
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("notes.pdf");
        std::fs::write(&target, b"earlier").expect("earlier file");
        replace_file(
            &SCRATCH,
            &target,
            b"content",
            || true,
            write_all,
            |_temp, _target| Err(io::Error::other("rename refused")),
        )
        .expect_err("rename error");
        assert_eq!(std::fs::read(&target).expect("read"), b"earlier");
        assert_eq!(names_in(dir.path()), ["notes.pdf"]);
    }

    #[test]
    fn a_target_that_cannot_be_replaced_leaves_no_temporary_file() {
        // The real rename fails: the target is a folder.
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("folder");
        std::fs::create_dir(&target).expect("folder");
        std::fs::write(target.join("keep"), b"keep").expect("content");
        replace_file(&SCRATCH, &target, b"content", || true, write_all, publish)
            .expect_err("rename error");
        assert_eq!(names_in(dir.path()), ["folder"]);
    }

    // Unix only: Windows can list a removed file until its writer closes it.
    #[cfg(unix)]
    #[test]
    fn the_exit_removes_the_staging_file_of_a_save_that_does_not_end() {
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("notes.pdf");
        std::fs::write(&target, b"earlier").expect("earlier file");
        let scratch = Scratch::under(dir.path());
        let _task = scratch.begin_task().expect("task");
        replace_file(
            &scratch,
            &target,
            b"content",
            || true,
            |file, bytes| {
                file.write_all(bytes)?;
                // The exit gives up on this save while it still runs.
                assert!(!scratch.close(std::time::Duration::from_secs(1)));
                assert_eq!(names_in(dir.path()), ["notes.pdf"]);
                Ok(())
            },
            publish,
        )
        .expect_err("no temporary file to rename");
        assert_eq!(std::fs::read(&target).expect("read"), b"earlier");
    }

    #[test]
    fn a_save_after_the_exit_started_writes_nothing() {
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("notes.pdf");
        let scratch = Scratch::under(dir.path());
        scratch.stop();
        replace_file(
            &scratch,
            &target,
            b"content",
            || true,
            |_file, _bytes| panic!("no content after the exit started"),
            publish,
        )
        .expect("not an error");
        assert!(names_in(dir.path()).is_empty());
    }
}
