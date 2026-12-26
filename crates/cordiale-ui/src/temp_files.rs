//! Private temporary files for media, avatars, wallpapers and uploads.
//!
//! The shared OS temporary folder is not safe for predictable names: another
//! local process can plant a symbolic link there. Every file goes into one
//! folder that this process creates itself, with access limited to the
//! current user on Unix, and gets a unique name that is created exclusively.
//!
//! At exit, [`Scratch::close`] refuses new files and tasks, waits for the
//! active tasks and removes the folder. It also removes the tracked files
//! that a task still holds outside that folder.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// The private folder of this process.
pub(crate) static SCRATCH: Scratch = Scratch::new();

/// A name part that differs between calls and between processes.
fn unique_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{:x}-{nanos:x}-{count:x}", std::process::id())
}

/// A folder builder with access limited to the current user on Unix.
#[cfg(unix)]
fn private_dir_builder() -> std::fs::DirBuilder {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    builder
}

/// A folder builder; the Windows temporary folder is already per user.
#[cfg(not(unix))]
fn private_dir_builder() -> std::fs::DirBuilder {
    std::fs::DirBuilder::new()
}

/// Creates a new folder in `parent` that did not exist before. The creation
/// fails when the name is taken, also when it is a symbolic link, so the
/// caller owns the folder. Access is limited to the current user on Unix.
fn create_private_dir(parent: &Path) -> std::io::Result<PathBuf> {
    let mut last_error = None;
    for _ in 0..16 {
        let path = parent.join(format!("cordiale-{}", unique_token()));
        match private_dir_builder().create(&path) {
            Ok(()) => return Ok(path),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => last_error = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_error.unwrap_or_else(|| std::io::Error::other("no free folder name")))
}

/// Opens a new file in `dir` for writing. The name starts with `prefix` and
/// ends with `suffix`. The exclusive open fails if the path exists, also when
/// it is a symbolic link, so it never follows a link. A taken name gets a new try.
fn create_in(dir: &Path, prefix: &str, suffix: &str) -> std::io::Result<(std::fs::File, PathBuf)> {
    let mut last_error = None;
    for _ in 0..16 {
        let path = dir.join(format!("{prefix}-{}{suffix}", unique_token()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => last_error = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_error.unwrap_or_else(|| std::io::Error::other("no free file name")))
}

/// Writes `bytes` to a new file with a unique name in `dir`.
fn write_in(dir: &Path, prefix: &str, suffix: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let (mut file, path) = create_in(dir, prefix, suffix)?;
    if let Err(err) = file.write_all(bytes) {
        drop(file);
        let _ = std::fs::remove_file(&path);
        return Err(err);
    }
    Ok(path)
}

struct State {
    dir: Option<PathBuf>,
    tasks: usize,
    closing: bool,
    /// Private files of running tasks outside the folder.
    tracked: Vec<PathBuf>,
}

/// A private folder, with the tasks that write files in it.
pub(crate) struct Scratch {
    /// Where the folder goes, `None` for the system temporary folder.
    parent: Option<PathBuf>,
    state: Mutex<State>,
    idle: Condvar,
}

/// A running file task. [`Scratch::close`] waits until it drops.
pub(crate) struct Task<'a>(&'a Scratch);

impl Drop for Task<'_> {
    fn drop(&mut self) {
        self.0.state().tasks -= 1;
        self.0.idle.notify_all();
    }
}

/// A tracked file outside the folder. The drop ends the tracking.
pub(crate) struct Tracked<'a>(&'a Scratch, PathBuf);

impl Drop for Tracked<'_> {
    fn drop(&mut self) {
        self.0.state().tracked.retain(|path| *path != self.1);
    }
}

/// Removes one file. `true` when the file is gone.
fn remove_file(path: &Path) -> bool {
    std::fs::remove_file(path).is_ok() || !path.exists()
}

/// Removes `paths` with `remove`. A stalled drive can also block a removal, so
/// each one runs on its own thread. The wait for all results together takes at
/// most `limit`.
fn remove_within(paths: Vec<PathBuf>, limit: Duration, remove: fn(&Path) -> bool) -> bool {
    let count = paths.len();
    let (done, results) = std::sync::mpsc::channel();
    for path in paths {
        let done = done.clone();
        std::thread::spawn(move || {
            let _ = done.send(remove(&path));
        });
    }
    let deadline = Instant::now() + limit;
    let removed = (0..count).filter(|_| {
        let left = deadline.saturating_duration_since(Instant::now());
        results.recv_timeout(left) == Ok(true)
    });
    removed.count() == count
}

impl Scratch {
    const fn new() -> Self {
        Self {
            parent: None,
            state: Mutex::new(State {
                dir: None,
                tasks: 0,
                closing: false,
                tracked: Vec::new(),
            }),
            idle: Condvar::new(),
        }
    }

    /// A separate folder under `parent`, for a test.
    #[cfg(test)]
    pub(crate) fn under(parent: &Path) -> Self {
        Self {
            parent: Some(parent.to_path_buf()),
            ..Self::new()
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `true` after the exit started.
    pub(crate) fn is_closing(&self) -> bool {
        self.state().closing
    }

    /// Refuses new tasks and new files. Running copies stop.
    pub(crate) fn stop(&self) {
        self.state().closing = true;
    }

    /// Registers a file task. `None` after the exit started.
    pub(crate) fn begin_task(&self) -> Option<Task<'_>> {
        let mut state = self.state();
        if state.closing {
            return None;
        }
        state.tasks += 1;
        Some(Task(self))
    }

    /// Tracks a private file that a task writes outside the folder, so that
    /// `close` removes it when the task does not end in time. `None` after the
    /// exit started: the file must then stay without content.
    pub(crate) fn track(&self, path: &Path) -> Option<Tracked<'_>> {
        let mut state = self.state();
        if state.closing {
            return None;
        }
        state.tracked.push(path.to_path_buf());
        Some(Tracked(self, path.to_path_buf()))
    }

    /// Runs `make` in the private folder, which is created on first use and
    /// again if the system removed it. The lock stays held, so that `close`
    /// cannot remove the folder while a file appears in it.
    pub(crate) fn create<T>(
        &self,
        make: impl FnOnce(&Path) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        let mut state = self.state();
        if state.closing {
            return Err(closing_error());
        }
        let dir = match &state.dir {
            Some(dir) if dir.is_dir() => dir.clone(),
            _ => {
                let parent = self.parent.clone().unwrap_or_else(std::env::temp_dir);
                let dir = create_private_dir(&parent)?;
                state.dir = Some(dir.clone());
                dir
            }
        };
        make(&dir)
    }

    /// `std::io::copy` that stops with an error when the exit starts.
    pub(crate) fn copy(
        &self,
        source: &mut impl Read,
        target: &mut impl Write,
    ) -> std::io::Result<u64> {
        let mut buffer = vec![0; 64 * 1024];
        let mut total = 0;
        loop {
            if self.is_closing() {
                return Err(closing_error());
            }
            let read = match source.read(&mut buffer) {
                Ok(0) => return Ok(total),
                Ok(read) => read,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            };
            target.write_all(&buffer[..read])?;
            total += read as u64;
        }
    }

    /// Stops, waits at most `limit` for the tasks and removes the folder with
    /// everything in it, then the tracked files that are left. The limit covers
    /// a read that never returns, for example on a lost network drive. Gives
    /// `false` when a task still ran or a file or the folder stayed.
    pub(crate) fn close(&self, limit: Duration) -> bool {
        self.stop();
        let (mut state, timeout) = self
            .idle
            .wait_timeout_while(self.state(), limit, |state| state.tasks > 0)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = match &state.dir {
            Some(dir) => std::fs::remove_dir_all(dir).is_ok() || !dir.exists(),
            None => true,
        };
        let tracked = std::mem::take(&mut state.tracked);
        drop(state);
        remove_within(tracked, limit, remove_file) && removed && !timeout.timed_out()
    }

    /// Writes `bytes` to a new private file named `<prefix>-<unique><suffix>`.
    fn write_private(&self, prefix: &str, suffix: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
        self.create(|dir| write_in(dir, prefix, suffix, bytes))
    }

    /// Returns a new empty private sub-folder.
    fn private_subdir(&self) -> std::io::Result<PathBuf> {
        self.create(create_private_dir)
    }

    /// Removes `path` when this folder holds it.
    fn discard_generated(&self, path: &Path) {
        if let Some(root) = &self.state().dir {
            discard_under(root, path);
        }
    }
}

fn closing_error() -> std::io::Error {
    std::io::Error::other("the application is closing")
}

/// Writes `bytes` to a new private file named `<prefix>-<unique><suffix>`.
pub fn write_private(prefix: &str, suffix: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    SCRATCH.write_private(prefix, suffix, bytes)
}

/// Returns a new empty private sub-folder, for a file that must keep its name.
pub fn private_subdir() -> std::io::Result<PathBuf> {
    SCRATCH.private_subdir()
}

/// Removes a private file once its consumer has released it.
pub fn discard(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Removes `path` when it is a file this process generated under `root`, and
/// its sub-folder when that is empty. A path outside `root` is never touched,
/// so a file the user picked stays intact.
fn discard_under(root: &Path, path: &Path) {
    if !path.starts_with(root) || path == root {
        return;
    }
    let _ = std::fs::remove_file(path);
    if let Some(parent) = path.parent() {
        if parent != root && parent.starts_with(root) {
            // Fails when the folder still holds a file, which stays.
            let _ = std::fs::remove_dir(parent);
        }
    }
}

/// Removes a generated file and its sub-folder; a file the user picked is
/// left alone.
pub fn discard_generated(path: &Path) {
    SCRATCH.discard_generated(path);
}

/// Owns a file until the last reader drops it. A generated file is removed
/// on drop; the file of a user is never removed.
pub struct Owned(PathBuf);

impl Owned {
    pub fn new(path: PathBuf) -> Self {
        Self(path)
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        discard_generated(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> PathBuf {
        create_private_dir(&std::env::temp_dir()).expect("scratch folder")
    }

    #[test]
    fn names_are_unique_and_files_are_written() {
        let dir = scratch();
        let first = write_in(&dir, "media", ".png", b"one").unwrap();
        let second = write_in(&dir, "media", ".png", b"two").unwrap();
        assert_ne!(first, second);
        assert_eq!(std::fs::read(&first).unwrap(), b"one");
        assert_eq!(std::fs::read(&second).unwrap(), b"two");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_path_is_never_reused() {
        let dir = scratch();
        let (file, path) = create_in(&dir, "media", ".png").unwrap();
        drop(file);
        std::fs::write(&path, b"keep").unwrap();
        // The exclusive open refuses a path that exists.
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        let err = options.open(&path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_link_is_not_followed() {
        let dir = scratch();
        let target = dir.join("victim");
        std::fs::write(&target, b"safe").unwrap();
        let link = dir.join("planted");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut options = std::fs::OpenOptions::new();
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.write(true).create_new(true).mode(0o600);
        }
        assert!(options.open(&link).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"safe");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn folder_and_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
        let path = write_in(&dir, "media", ".png", b"x").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discard_and_close_remove_files() {
        let parent = scratch();
        let neighbor = parent.join("neighbor.txt");
        std::fs::write(&neighbor, b"not ours").unwrap();
        let files = Scratch::under(&parent);
        let path = files.write_private("test", ".bin", b"data").unwrap();
        discard(&path);
        assert!(!path.exists());
        // A delayed upload reads the pasted file until its owner drops it.
        let folder = files.private_subdir().unwrap();
        let pasted = folder.join("paste.txt");
        std::fs::write(&pasted, b"line one\nline two").unwrap();
        files.discard_generated(&pasted);
        assert!(!pasted.exists());
        assert!(!folder.exists());
        let kept = files.write_private("test", ".bin", b"data").unwrap();
        assert!(files.close(Duration::from_secs(1)));
        assert!(!kept.exists());
        assert!(files.write_private("test", ".bin", b"data").is_err());
        assert!(files.begin_task().is_none());
        assert_eq!(std::fs::read(&neighbor).unwrap(), b"not ours");
        assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&parent);
    }

    #[test]
    fn owner_removes_a_generated_file_on_drop() {
        let folder = private_subdir().unwrap();
        let pasted = folder.join("paste.txt");
        std::fs::write(&pasted, b"line one\nline two").unwrap();
        let owner = Owned::new(pasted.clone());
        assert!(pasted.exists());
        drop(owner);
        assert!(!pasted.exists());
        assert!(!folder.exists());
    }

    #[test]
    fn each_operation_gets_its_own_private_folder() {
        let parent = scratch();
        let files = Scratch::under(&parent);
        let first = files.private_subdir().unwrap();
        let second = files.private_subdir().unwrap();
        assert_ne!(first, second);
        assert_eq!(first.parent(), second.parent());
        let private = first.parent().and_then(Path::parent);
        assert_eq!(private, Some(parent.as_path()));
        let _ = std::fs::remove_dir_all(&parent);
    }

    /// A source that never ends and gives one byte at a time.
    struct SlowSource(std::sync::mpsc::Sender<()>);

    impl Read for SlowSource {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(Duration::from_millis(5));
            let _ = self.0.send(());
            buffer[0] = b'x';
            Ok(1)
        }
    }

    #[test]
    fn close_during_a_slow_copy_leaves_no_file() {
        let parent = scratch();
        let files = Scratch::under(&parent);
        let (started, wait_for_start) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let task = files.begin_task().expect("task");
            let files = &files;
            let copy = scope.spawn(move || {
                let _task = task;
                let mut target = files.create(|dir| tempfile::NamedTempFile::new_in(dir))?;
                files.copy(&mut SlowSource(started), &mut target)
            });
            wait_for_start.recv().expect("the copy starts");
            assert!(files.close(Duration::from_secs(30)));
            assert!(copy.join().expect("copy thread").is_err());
        });
        assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&parent);
    }

    #[test]
    fn close_does_not_wait_for_a_stalled_task_forever() {
        let parent = scratch();
        let files = Scratch::under(&parent);
        let task = files.begin_task().expect("task");
        files.write_private("test", ".bin", b"data").unwrap();
        assert!(!files.close(Duration::from_millis(10)));
        assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 0);
        drop(task);
        let _ = std::fs::remove_dir_all(&parent);
    }

    #[test]
    fn close_removes_the_tracked_file_of_a_stalled_task() {
        let parent = scratch();
        let files = Scratch::under(&parent);
        let task = files.begin_task().expect("task");
        let ended = parent.join("ended");
        std::fs::write(&ended, b"data").unwrap();
        drop(files.track(&ended).expect("tracked"));
        let stalled = parent.join("stalled");
        std::fs::write(&stalled, b"data").unwrap();
        let tracked = files.track(&stalled).expect("tracked");
        assert!(!files.close(Duration::from_secs(1)));
        assert!(!stalled.exists());
        // The tracking of this file ended before the exit.
        assert!(ended.exists());
        assert!(files.track(&ended).is_none());
        drop((tracked, task));
        let _ = std::fs::remove_dir_all(&parent);
    }

    #[test]
    fn stalled_removals_share_one_time_limit() {
        fn stall(_path: &Path) -> bool {
            std::thread::sleep(Duration::from_secs(60));
            true
        }
        let paths = (0..10).map(|n| PathBuf::from(n.to_string())).collect();
        let start = Instant::now();
        assert!(!remove_within(paths, Duration::from_millis(500), stall));
        // One limit for each file gives 5 seconds.
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn cancelled_paste_is_removed_with_its_folder() {
        let root = scratch();
        let folder = create_private_dir(&root).unwrap();
        let pasted = folder.join("image.png");
        std::fs::write(&pasted, b"png").unwrap();
        discard_under(&root, &pasted);
        assert!(!pasted.exists());
        assert!(!folder.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn file_outside_the_private_folder_stays() {
        let root = scratch();
        let other = scratch();
        let picked = other.join("photo.png");
        std::fs::write(&picked, b"mine").unwrap();
        discard_under(&root, &picked);
        assert_eq!(std::fs::read(&picked).unwrap(), b"mine");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&other);
    }
}
