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
//!
//! The copies run on a `CopyQueue`, which limits how many run at once. A
//! cancel flag stops a copy that nobody waits for.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use crate::temp_files;

/// How many copy jobs may run at once. More than one, so that a copy that
/// hangs on a slow disk does not stop the next one.
pub(crate) const MAX_ACTIVE_COPIES: usize = 2;

/// The bytes read between two looks at the cancel flag.
const COPY_CHUNK: usize = 256 * 1024;

type CopyJob = Box<dyn FnOnce() + Send>;

/// Runs the jobs that read attachment files, `MAX_ACTIVE_COPIES` at most.
/// Only one more job waits and the newest one wins: there is one upload
/// confirmation, so an older waiting job has no reader any more.
pub(crate) struct CopyQueue {
    state: Mutex<QueueState>,
}

struct QueueState {
    active: usize,
    waiting: Option<CopyJob>,
}

impl CopyQueue {
    pub(crate) const fn new() -> Self {
        Self {
            state: Mutex::new(QueueState {
                active: 0,
                waiting: None,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `job` on a background thread, now or when a running job ends. It
    /// takes the place of a job that still waits, which never runs.
    pub(crate) fn submit(&'static self, job: impl FnOnce() + Send + 'static) {
        let mut state = self.lock();
        if state.active >= MAX_ACTIVE_COPIES {
            state.waiting = Some(Box::new(job));
            return;
        }
        state.active += 1;
        drop(state);
        let first: CopyJob = Box::new(job);
        std::thread::spawn(move || self.run(first));
    }

    fn run(&self, mut job: CopyJob) {
        loop {
            // A job that panics (a broken file) must not keep its place.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
            let mut state = self.lock();
            match state.waiting.take() {
                Some(next) => job = next,
                None => {
                    state.active -= 1;
                    return;
                }
            }
        }
    }
}

/// Copies `source` to `copy` in chunks. It stops with an `Interrupted` error
/// when it sees that `cancel` is set.
fn copy_unless_cancelled(
    source: &mut impl Read,
    copy: &mut impl Write,
    cancel: &AtomicBool,
) -> std::io::Result<()> {
    let mut chunk = vec![0; COPY_CHUNK];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        match source.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(read) => copy.write_all(&chunk[..read])?,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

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
    /// A capture that nothing cancels.
    #[cfg(test)]
    pub(crate) fn capture(path: PathBuf) -> std::io::Result<Self> {
        Self::capture_unless_cancelled(path, &AtomicBool::new(false))
    }

    /// Copies the file into a private snapshot. Call it before the preview
    /// reads the file. Gives an error when the file cannot be read, or when
    /// `cancel` is set before the copy ends. A partial copy is deleted.
    pub(crate) fn capture_unless_cancelled(
        path: PathBuf,
        cancel: &AtomicBool,
    ) -> std::io::Result<Self> {
        if cancel.load(Ordering::Relaxed) {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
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
        // In the private folder, so that quitting the app removes it too.
        let folder = temp_files::private_dir()
            .ok_or_else(|| std::io::Error::other("no private temporary folder"))?;
        let mut copy = builder.tempfile_in(folder)?;
        copy_unless_cancelled(&mut source, &mut copy, cancel)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;
    use std::time::Duration;

    const LARGE: u64 = 8 * 1024 * 1024;

    fn large_file(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        let file = std::fs::File::create(&path).expect("create");
        file.set_len(LARGE).expect("size");
        path
    }

    /// Sets the cancel flag after its first chunk, like a user who cancels
    /// while the copy runs.
    struct CancelledWhileRead<'a> {
        source: std::fs::File,
        cancel: &'a AtomicBool,
    }

    impl Read for CancelledWhileRead<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let read = self.source.read(buffer)?;
            self.cancel.store(true, Ordering::Relaxed);
            Ok(read)
        }
    }

    #[test]
    fn a_cancel_stops_the_copy_of_a_large_file() {
        let dir = tempfile::tempdir().expect("test folder");
        let cancel = AtomicBool::new(false);
        let mut source = CancelledWhileRead {
            source: std::fs::File::open(large_file(dir.path(), "a.mp4")).expect("open"),
            cancel: &cancel,
        };
        let mut copy = Vec::new();
        let err = copy_unless_cancelled(&mut source, &mut copy, &cancel).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
        assert!(!copy.is_empty());
        assert!(copy.len() <= COPY_CHUNK);
    }

    #[test]
    fn a_cancelled_capture_gives_no_snapshot() {
        let dir = tempfile::tempdir().expect("test folder");
        let path = large_file(dir.path(), "a.mp4");
        let err = ReviewedFile::capture_unless_cancelled(path, &AtomicBool::new(true)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
    }

    #[test]
    fn the_queue_limits_active_copies_and_keeps_the_newest_request() {
        static QUEUE: CopyQueue = CopyQueue::new();
        static ACTIVE: AtomicUsize = AtomicUsize::new(0);
        static PEAK: AtomicUsize = AtomicUsize::new(0);
        let dir = tempfile::tempdir().expect("test folder");
        let (started_tx, started) = mpsc::channel();
        let (done_tx, done) = mpsc::channel();
        let mut gates = Vec::new();
        for index in 0..6 {
            let path = large_file(dir.path(), &format!("{index}.mp4"));
            let started = started_tx.clone();
            let done = done_tx.clone();
            let (gate_tx, gate) = mpsc::channel::<()>();
            gates.push(gate_tx);
            QUEUE.submit(move || {
                let active = ACTIVE.fetch_add(1, Ordering::SeqCst) + 1;
                PEAK.fetch_max(active, Ordering::SeqCst);
                let captured = ReviewedFile::capture(path);
                started.send(index).expect("started");
                let _ = gate.recv();
                ACTIVE.fetch_sub(1, Ordering::SeqCst);
                done.send(captured.is_ok()).expect("done");
            });
        }
        let wait = Duration::from_secs(30);
        let mut running: Vec<usize> = (0..MAX_ACTIVE_COPIES)
            .map(|_| started.recv_timeout(wait).expect("a copy starts"))
            .collect();
        running.sort_unstable();
        assert_eq!(running, [0, 1]);
        assert!(started.try_recv().is_err());
        drop(gates);
        // Only the newest waiting request runs; the others never start.
        assert_eq!(started.recv_timeout(wait), Ok(5));
        for _ in 0..=MAX_ACTIVE_COPIES {
            assert_eq!(done.recv_timeout(wait), Ok(true));
        }
        assert!(started.try_recv().is_err());
        assert!(PEAK.load(Ordering::SeqCst) <= MAX_ACTIVE_COPIES);
    }
}
