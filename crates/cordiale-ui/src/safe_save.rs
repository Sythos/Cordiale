//! Saving content at a path that the user picked, also over an earlier file.
//!
//! The content goes first to a private temporary file in the folder of the
//! target. The rename over the target happens only after the whole content is
//! on the device, so a failure keeps the earlier file and leaves no partial
//! file.

use std::fs::File;
use std::io;
use std::path::Path;

use tempfile::TempPath;

/// Renames the complete temporary file over the target in one step. A failure
/// removes the temporary file.
pub(crate) fn publish(temp: TempPath, target: &Path) -> io::Result<()> {
    temp.persist(target).map_err(|err| err.error)
}

/// Replaces `target` with `bytes`. `wanted` says whether the save must still
/// happen: it is asked before the temporary file exists and again before the
/// rename. An unwanted save changes nothing and is not an error.
///
/// Tests replace `write` and `rename` to fail or to wait. Both the write and
/// the flush can be slow, so the UI thread must not call this.
pub(crate) fn replace_file(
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
    let mut temp = tempfile::Builder::new()
        .prefix(".cordiale-save-")
        .tempfile_in(dir)?;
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
        replace_file(&target, b"content", || true, write_all, publish).expect("save");
        assert_eq!(std::fs::read(&target).expect("read"), b"content");
        assert_eq!(names_in(dir.path()), ["notes.pdf"]);
    }

    #[test]
    fn an_existing_file_is_replaced() {
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("notes.pdf");
        std::fs::write(&target, b"a longer earlier content").expect("earlier file");
        replace_file(&target, b"new", || true, write_all, publish).expect("save");
        assert_eq!(std::fs::read(&target).expect("read"), b"new");
        assert_eq!(names_in(dir.path()), ["notes.pdf"]);
    }

    #[test]
    fn a_write_error_after_partial_data_keeps_the_earlier_file() {
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("notes.pdf");
        std::fs::write(&target, b"earlier").expect("earlier file");
        replace_file(&target, b"content", || true, write_part_then_fail, publish)
            .expect_err("write error");
        assert_eq!(std::fs::read(&target).expect("read"), b"earlier");
        assert_eq!(names_in(dir.path()), ["notes.pdf"]);
    }

    #[test]
    fn a_write_error_leaves_no_new_file() {
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("notes.pdf");
        replace_file(&target, b"content", || true, write_part_then_fail, publish)
            .expect_err("write error");
        assert!(names_in(dir.path()).is_empty());
    }

    #[test]
    fn a_rename_error_keeps_the_earlier_file() {
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("notes.pdf");
        std::fs::write(&target, b"earlier").expect("earlier file");
        replace_file(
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
        replace_file(&target, b"content", || true, write_all, publish).expect_err("rename error");
        assert_eq!(names_in(dir.path()), ["folder"]);
    }
}
