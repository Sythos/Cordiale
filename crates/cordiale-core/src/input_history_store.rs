// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)

//! Local storage for the input history of the compose box and of the
//! Services console. The file stays on the device. Each list belongs to one
//! account, one network and one channel or one Services console.
//!
//! [`InputHistoryWriter`] makes the changes on a background thread, so the
//! caller does not wait for the disk.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::persistence::{
    create_private_dir_all, data_dir, log_line, set_aside_corrupt, write_atomic,
};

/// The most entries kept for one list.
pub const INPUT_HISTORY_LIMIT: usize = 16;

const FILE_NAME: &str = "input_history.json";

/// Commands, or words of a command, that can carry a password or another
/// secret.
const SECRET_WORDS: &[&str] = &[
    "identify",
    "id",
    "login",
    "logon",
    "auth",
    "authenticate",
    "password",
    "pass",
    "passwd",
    "register",
    "recover",
    "resetpass",
    "sendpass",
    "confirm",
    "verify",
    "group",
    "ghost",
    "regain",
    "release",
    "oper",
];

/// Names and short aliases of the network services.
const SERVICE_NAMES: &[&str] = &[
    "nickserv", "chanserv", "memoserv", "hostserv", "botserv", "operserv", "authserv", "userserv",
    "global", "services", "ns", "cs", "ms", "hs", "bs", "os", "q", "x",
];

/// Commands that send text to a target given as the first argument.
const TARGET_COMMANDS: &[&str] = &["msg", "query", "notice", "squery", "m", "privmsg"];

/// Commands that send a raw line to the server.
const RAW_COMMANDS: &[&str] = &["quote", "raw"];

/// True when `text` is a command that sends a raw line to the server. A
/// double slash line is text, not a command.
pub fn is_raw_command(text: &str) -> bool {
    let Some(command) = text.trim().strip_prefix('/') else {
        return false;
    };
    command.split_whitespace().next().is_some_and(|first| {
        RAW_COMMANDS
            .iter()
            .any(|raw| first.eq_ignore_ascii_case(raw))
    })
}

/// True when `text` is a command that can carry a password or another
/// secret. A pairing link, a pairing code and a channel key are secrets too.
/// A raw command can carry any of them, so every raw command counts.
/// Such an entry never goes to the history file. Plain text is never
/// a secret here: only a line that starts with a slash can be a command.
pub fn contains_secret(text: &str) -> bool {
    let Some(command) = text.trim().strip_prefix('/') else {
        return false;
    };
    if command.starts_with('/') {
        // A double slash sends the line as text.
        return false;
    }
    if is_raw_command(text) {
        return true;
    }
    let words: Vec<String> = command
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    // A colon can start the last IRC parameter.
    let is_secret_word = |word: &String| SECRET_WORDS.contains(&word.trim_start_matches(':'));
    let Some(first) = words.first() else {
        return false;
    };
    let rest = &words[1..];
    if is_secret_word(first) {
        return true;
    }
    if SERVICE_NAMES.contains(&first.as_str()) {
        return rest.iter().any(is_secret_word);
    }
    if TARGET_COMMANDS.contains(&first.as_str()) {
        let to_service = rest
            .first()
            .is_some_and(|target| SERVICE_NAMES.contains(&target.as_str()));
        return to_service && rest.iter().skip(1).any(is_secret_word);
    }
    match first.as_str() {
        // `/e2e join <link>` and `/e2e code <nn>` pair a device.
        "e2e" => matches!(rest, [step, _, ..] if step == "join" || step == "code"),
        // The second argument is the channel key.
        "join" | "j" => rest.len() > 1,
        // `/mode +k <key>` and `/mode <target> +k <key>` set a channel key.
        "mode" => sets_channel_key(rest),
        // An alias definition holds a command line that runs later.
        "alias" => {
            rest.len() > 1
                && contains_secret(&format!("/{}", rest[1..].join(" ").trim_start_matches('/')))
        }
        _ => false,
    }
}

/// True when the mode words set a channel key: a `+` flag word that holds
/// `k`, followed by at least one more word. A `-k` change has no key.
fn sets_channel_key(words: &[String]) -> bool {
    let mut adding = false;
    let mut flag_seen = false;
    for (index, word) in words.iter().enumerate() {
        if !word.starts_with(['+', '-']) {
            if flag_seen {
                break;
            }
            continue;
        }
        flag_seen = true;
        for letter in word.chars() {
            match letter {
                '+' => adding = true,
                '-' => adding = false,
                'k' if adding => return words.len() > index + 1,
                _ => {}
            }
        }
    }
    false
}

/// True when `text` is a command that starts with the name of one of the
/// user aliases. An alias expands later, so its arguments can hold a secret
/// that this module cannot see. Such a line never goes to the history file.
pub fn starts_with_alias<S: AsRef<str>>(text: &str, aliases: &[S]) -> bool {
    let Some(command) = text.trim().strip_prefix('/') else {
        return false;
    };
    let Some(first) = command.split_whitespace().next() else {
        return false;
    };
    aliases.iter().any(|alias| {
        alias
            .as_ref()
            .trim_start_matches('/')
            .eq_ignore_ascii_case(first)
    })
}

/// True when the user aliases let the input history keep `text`. `None` means
/// that the list is not known: then no command goes to the history, because
/// an alias can replace any command name. Plain text always passes.
pub fn aliases_allow_history<S: AsRef<str>>(text: &str, aliases: Option<&[S]>) -> bool {
    let Some(command) = text.trim().strip_prefix('/') else {
        return true;
    };
    if command.starts_with('/') {
        return true;
    }
    let Some(aliases) = aliases else {
        return false;
    };
    if starts_with_alias(text, aliases) {
        return false;
    }
    // An alias definition can use another alias.
    let mut words = command.split_whitespace();
    if words
        .next()
        .is_some_and(|verb| verb.eq_ignore_ascii_case("alias"))
    {
        let expansion = words.skip(1).collect::<Vec<_>>().join(" ");
        let expansion = format!("/{}", expansion.trim_start_matches('/'));
        return aliases_allow_history(&expansion, Some(aliases));
    }
    true
}

/// The saved entries of one list, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredList {
    pub account: String,
    pub network: String,
    pub channel: String,
    pub entries: Vec<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct StoredFile {
    #[serde(default)]
    lists: Vec<StoredList>,
}

/// The history file at one path.
#[derive(Debug, Clone)]
pub struct InputHistoryStore {
    path: PathBuf,
}

impl InputHistoryStore {
    /// A store at `path`.
    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    /// The store in the data folder of the app, when the app has one.
    pub fn in_data_dir() -> Option<Self> {
        data_dir().map(|dir| Self::at(dir.join(FILE_NAME)))
    }

    /// Reads the saved lists. A missing file gives no lists. An entry that is
    /// empty or that carries a secret is dropped, and a list keeps only its
    /// newest entries.
    ///
    /// A file that cannot be read is an error and stays as it is. A file that
    /// is not valid JSON is an error too: it is moved aside as `.corrupt`,
    /// and stays where it is when the move fails.
    pub fn load(&self) -> io::Result<Vec<StoredList>> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let file = match serde_json::from_slice::<StoredFile>(&bytes) {
            Ok(file) => file,
            Err(error) => {
                set_aside_corrupt(&self.path, FILE_NAME, &error);
                // No detail here: the parser message can quote the content.
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the file is not valid JSON",
                ));
            }
        };
        let lists = file
            .lists
            .into_iter()
            .filter(|list| !list.account.is_empty())
            .map(|mut list| {
                list.entries
                    .retain(|entry| !entry.trim().is_empty() && !contains_secret(entry));
                let extra = list.entries.len().saturating_sub(INPUT_HISTORY_LIMIT);
                list.entries.drain(..extra);
                list
            })
            .filter(|list| !list.entries.is_empty())
            .collect();
        Ok(lists)
    }

    /// Writes the file again when it holds content that [`Self::load`] drops,
    /// so an old secret does not stay on the device. Nothing is written when
    /// the read fails. Call this before a writer uses the file.
    pub fn remove_dropped_entries(&self) -> io::Result<()> {
        let file = StoredFile {
            lists: self.load()?,
        };
        let stored = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if serde_json::to_vec(&file).map_err(io::Error::other)? == stored {
            return Ok(());
        }
        self.save(&file.lists)
    }

    /// Replaces the file with `lists`. No list removes the file.
    pub fn save(&self, lists: &[StoredList]) -> io::Result<()> {
        if lists.is_empty() {
            return self.remove();
        }
        let file = StoredFile {
            lists: lists.to_vec(),
        };
        let bytes = serde_json::to_vec(&file).map_err(io::Error::other)?;
        if let Some(parent) = self.path.parent() {
            create_private_dir_all(parent)?;
        }
        write_atomic(&self.path, &bytes)
    }

    /// Replaces the saved entries of one list. No entry removes the list.
    /// Only the newest entries stay, and the lists of other accounts and
    /// channels stay as they are. Nothing is written when the read fails.
    pub fn replace_list(
        &self,
        account: &str,
        network: &str,
        channel: &str,
        entries: &[String],
    ) -> io::Result<()> {
        if account.is_empty() {
            return Ok(());
        }
        let mut lists = self.load()?;
        Change::replace(account, network, channel, entries).apply(&mut lists);
        self.save(&lists)
    }

    /// Removes every saved list of one account (used on sign-out). Nothing is
    /// removed when the read fails.
    pub fn forget_account(&self, account: &str) -> io::Result<()> {
        let mut lists = self.load()?;
        Change::Forget(account.to_string()).apply(&mut lists);
        self.save(&lists)
    }

    /// The saved entries of one list, oldest first.
    pub fn entries(&self, account: &str, network: &str, channel: &str) -> io::Result<Vec<String>> {
        Ok(self
            .load()?
            .into_iter()
            .find(|list| {
                list.account == account && list.network == network && list.channel == channel
            })
            .map(|list| list.entries)
            .unwrap_or_default())
    }

    /// Deletes the file. A missing file is not an error.
    pub fn remove(&self) -> io::Result<()> {
        match fs::remove_file(&self.path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    /// The path of the file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Where an [`InputHistoryWriter`] reads and writes the lists.
pub trait HistoryStorage: Send + Sync + 'static {
    /// Reads the saved lists. After an error, nothing must replace them.
    fn load(&self) -> io::Result<Vec<StoredList>>;
    /// Replaces the saved lists.
    fn save(&self, lists: &[StoredList]) -> io::Result<()>;
}

impl HistoryStorage for InputHistoryStore {
    fn load(&self) -> io::Result<Vec<StoredList>> {
        InputHistoryStore::load(self)
    }

    fn save(&self, lists: &[StoredList]) -> io::Result<()> {
        InputHistoryStore::save(self, lists)
    }
}

/// One change of the saved lists.
#[derive(Clone)]
enum Change {
    /// New entries of one list. No entry removes the list.
    Replace(StoredList),
    /// Removes every list of one account.
    Forget(String),
}

impl Change {
    /// The new entries of one list, without secrets and within the limit.
    fn replace(account: &str, network: &str, channel: &str, entries: &[String]) -> Self {
        let extra = entries.len().saturating_sub(INPUT_HISTORY_LIMIT);
        Self::Replace(StoredList {
            account: account.to_string(),
            network: network.to_string(),
            channel: channel.to_string(),
            entries: entries[extra..]
                .iter()
                .filter(|entry| !entry.trim().is_empty() && !contains_secret(entry))
                .cloned()
                .collect(),
        })
    }

    fn apply(&self, lists: &mut Vec<StoredList>) {
        match self {
            Self::Replace(new) => {
                lists.retain(|list| !same_list(list, new));
                if !new.entries.is_empty() {
                    lists.push(new.clone());
                }
            }
            Self::Forget(account) => lists.retain(|list| &list.account != account),
        }
    }

    /// True when `old` has no effect if this change comes after it.
    fn supersedes(&self, old: &Self) -> bool {
        match (self, old) {
            (Self::Replace(new), Self::Replace(old)) => same_list(new, old),
            (Self::Forget(account), Self::Replace(old)) => account == &old.account,
            (Self::Forget(account), Self::Forget(old)) => account == old,
            (Self::Replace(_), Self::Forget(_)) => false,
        }
    }
}

fn same_list(a: &StoredList, b: &StoredList) -> bool {
    a.account == b.account && a.network == b.network && a.channel == b.channel
}

/// Adds `change` at the end of `queue` and drops the changes it supersedes,
/// so a slow disk cannot make the queue grow with each message.
fn push_change(queue: &mut Vec<Change>, change: Change) {
    queue.retain(|old| !change.supersedes(old));
    queue.push(change);
}

#[derive(Default)]
struct Queue {
    /// Accepted changes that wait for the writer, oldest first.
    pending: Vec<Change>,
    /// The changes of the write in progress.
    writing: Vec<Change>,
    /// Count of the requests for a write.
    submitted: u64,
    /// Count of the requests that a finished write covers.
    attempted: u64,
    /// True when the last write failed.
    failed: bool,
    /// True when no handle of the writer exists.
    closed: bool,
}

struct Shared {
    storage: Box<dyn HistoryStorage>,
    /// No thread holds this lock during a disk operation.
    queue: Mutex<Queue>,
    signal: Condvar,
}

impl Shared {
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The loop of the writer thread. It ends after the last handle drops and
    /// every accepted change has had a write.
    fn run(&self) {
        let mut queue = self.queue();
        loop {
            queue = self
                .signal
                .wait_while(queue, |queue| {
                    queue.submitted == queue.attempted && !queue.closed
                })
                .unwrap_or_else(PoisonError::into_inner);
            if queue.submitted == queue.attempted {
                return;
            }
            let target = queue.submitted;
            queue.writing = std::mem::take(&mut queue.pending);
            let changes = queue.writing.clone();
            drop(queue);

            // A failed read writes nothing, so the saved lists stay.
            let result = self.storage.load().and_then(|mut lists| {
                for change in &changes {
                    change.apply(&mut lists);
                }
                self.storage.save(&lists)
            });

            // The log is a file too: write it before the lock, so a slow disk
            // does not block `submit` or `flush`.
            if let Err(error) = &result {
                log_line(&format!("input history not saved: {error}"));
            }

            queue = self.queue();
            let mut unsaved = std::mem::take(&mut queue.writing);
            queue.failed = result.is_err();
            if result.is_err() {
                // Keep the changes for the next write, before the newer ones.
                for change in std::mem::take(&mut queue.pending) {
                    push_change(&mut unsaved, change);
                }
                queue.pending = unsaved;
            }
            queue.attempted = target;
            self.signal.notify_all();
        }
    }
}

/// Stops the writer thread when the last handle drops.
struct Handle(Arc<Shared>);

impl Drop for Handle {
    fn drop(&mut self) {
        self.0.queue().closed = true;
        self.0.signal.notify_all();
    }
}

/// Changes the saved lists on one background thread, in the order of the
/// calls. Clones share the thread and the queue.
#[derive(Clone)]
pub struct InputHistoryWriter {
    handle: Arc<Handle>,
}

impl InputHistoryWriter {
    /// Starts the writer thread for `storage`.
    pub fn new(storage: impl HistoryStorage) -> Self {
        let shared = Arc::new(Shared {
            storage: Box::new(storage),
            queue: Mutex::default(),
            signal: Condvar::new(),
        });
        let for_thread = Arc::clone(&shared);
        thread::spawn(move || for_thread.run());
        Self {
            handle: Arc::new(Handle(shared)),
        }
    }

    /// Queues the new entries of one list. See
    /// [`InputHistoryStore::replace_list`].
    pub fn replace_list(&self, account: &str, network: &str, channel: &str, entries: &[String]) {
        if !account.is_empty() {
            self.submit(Change::replace(account, network, channel, entries));
        }
    }

    /// Queues the removal of every list of one account.
    pub fn forget_account(&self, account: &str) {
        self.submit(Change::Forget(account.to_string()));
    }

    fn submit(&self, change: Change) {
        let shared = &self.handle.0;
        let mut queue = shared.queue();
        push_change(&mut queue.pending, change);
        queue.submitted += 1;
        shared.signal.notify_all();
    }

    /// The saved lists with every accepted change. This reads the storage.
    pub fn load(&self) -> io::Result<Vec<StoredList>> {
        let shared = &self.handle.0;
        let changes: Vec<Change> = {
            let queue = shared.queue();
            queue
                .writing
                .iter()
                .chain(&queue.pending)
                .cloned()
                .collect()
        };
        let mut lists = shared.storage.load()?;
        for change in &changes {
            change.apply(&mut lists);
        }
        Ok(lists)
    }

    /// The entries of one list, oldest first. This reads the storage.
    pub fn entries(&self, account: &str, network: &str, channel: &str) -> io::Result<Vec<String>> {
        Ok(self
            .load()?
            .into_iter()
            .find(|list| {
                list.account == account && list.network == network && list.channel == channel
            })
            .map(|list| list.entries)
            .unwrap_or_default())
    }

    /// Waits at most `timeout` for the write of every accepted change. A
    /// failed write gets one more attempt. False means that some change is
    /// not saved.
    pub fn flush(&self, timeout: Duration) -> bool {
        let shared = &self.handle.0;
        let mut queue = shared.queue();
        if !queue.pending.is_empty() && queue.submitted == queue.attempted {
            queue.submitted += 1;
            shared.signal.notify_all();
        }
        let target = queue.submitted;
        let (queue, _) = shared
            .signal
            .wait_timeout_while(queue, timeout, |queue| queue.attempted < target)
            .unwrap_or_else(PoisonError::into_inner);
        queue.attempted >= target && !queue.failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A history file path in a new folder. The folder is removed when the
    /// first value is dropped.
    fn scratch_path(name: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::Builder::new()
            .prefix(&format!("cordiale-input-history-{name}-"))
            .tempdir()
            .expect("scratch dir");
        let path = dir.path().join(FILE_NAME);
        (dir, path)
    }

    fn list(account: &str, channel: &str, entries: &[&str]) -> StoredList {
        StoredList {
            account: account.into(),
            network: "libera".into(),
            channel: channel.into(),
            entries: entries.iter().map(|entry| entry.to_string()).collect(),
        }
    }

    #[test]
    fn saved_lists_load_again() {
        let (_dir, path) = scratch_path("roundtrip");
        let store = InputHistoryStore::at(path);
        let lists = vec![
            list("a", "#rust", &["one", "two"]),
            list("b", "#go", &["x"]),
        ];
        store.save(&lists).expect("save");
        assert_eq!(store.load().expect("load"), lists);
    }

    #[test]
    fn a_missing_file_gives_no_lists() {
        let (_dir, path) = scratch_path("missing");
        let store = InputHistoryStore::at(path);
        assert!(store.load().expect("load").is_empty());
        store.forget_account("a").expect("forget");
        assert!(!store.path().exists());
    }

    /// Writes a damaged history of two profiles and returns its bytes.
    fn write_damaged(store: &InputHistoryStore) -> Vec<u8> {
        store
            .save(&[list("a", "#rust", &["one"]), list("b", "#go", &["two"])])
            .expect("save");
        let mut bytes = fs::read(store.path()).expect("read");
        bytes.pop();
        fs::write(store.path(), &bytes).expect("write");
        bytes
    }

    #[test]
    fn a_damaged_file_is_set_aside_and_no_profile_is_lost() {
        let (_dir, path) = scratch_path("damaged");
        let store = InputHistoryStore::at(path.clone());
        let kept = path.with_file_name("input_history.json.corrupt");
        type Mutation = fn(&InputHistoryStore) -> io::Result<()>;
        let mutations: [Mutation; 2] = [
            |store| store.forget_account("a"),
            |store| store.replace_list("a", "libera", "#rust", &["new".to_string()]),
        ];
        for mutate in mutations {
            let bytes = write_damaged(&store);
            let error = mutate(&store).expect_err("a parse error");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(!path.exists());
            assert_eq!(fs::read(&kept).expect("kept"), bytes);
        }
    }

    #[test]
    fn a_damaged_file_stays_when_it_cannot_be_set_aside() {
        let (_dir, path) = scratch_path("blocked");
        let store = InputHistoryStore::at(path.clone());
        // A full folder blocks the move to `input_history.json.corrupt`.
        let blocker = path.with_file_name("input_history.json.corrupt");
        fs::create_dir_all(blocker.join("full")).expect("blocker");
        let bytes = write_damaged(&store);
        assert!(store.forget_account("a").is_err());
        assert!(store
            .replace_list("a", "libera", "#rust", &["new".to_string()])
            .is_err());
        assert_eq!(fs::read(&path).expect("original"), bytes);
    }

    #[cfg(unix)]
    #[test]
    fn a_read_error_does_not_delete_or_replace_the_file() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, path) = scratch_path("unreadable");
        let store = InputHistoryStore::at(path.clone());
        store
            .save(&[list("a", "#rust", &["one"]), list("b", "#go", &["two"])])
            .expect("save");
        let bytes = fs::read(&path).expect("read");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).expect("lock");
        // A privileged user can read the file anyway.
        if fs::read(&path).is_ok() {
            return;
        }
        assert!(store.load().is_err());
        assert!(store.remove_dropped_entries().is_err());
        assert!(store.entries("a", "libera", "#rust").is_err());
        assert!(store.forget_account("a").is_err());
        assert!(store
            .replace_list("a", "libera", "#rust", &["new".to_string()])
            .is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("unlock");
        assert_eq!(fs::read(&path).expect("read"), bytes);
    }

    #[test]
    fn load_applies_the_limit_and_drops_secrets() {
        let (_dir, path) = scratch_path("limit");
        let store = InputHistoryStore::at(path.clone());
        let many: Vec<String> = (0..20).map(|index| format!("entry {index}")).collect();
        let mut stored = list("a", "#rust", &[]);
        stored.entries = many;
        stored.entries.push("/ns identify hunter2".into());
        stored.entries.push("  ".into());
        let bytes = serde_json::to_vec(&StoredFile {
            lists: vec![stored],
        })
        .expect("json");
        fs::write(&path, bytes).expect("write");
        let loaded = store.load().expect("load");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].entries.len(), INPUT_HISTORY_LIMIT);
        assert_eq!(
            loaded[0].entries.last().map(String::as_str),
            Some("entry 19")
        );
        assert_eq!(loaded[0].entries[0], "entry 4");
    }

    #[test]
    fn old_raw_commands_are_removed_from_the_file() {
        let (_dir, path) = scratch_path("raw");
        let store = InputHistoryStore::at(path.clone());
        store
            .save(&[
                list("a", "#rust", &["one", "/raw JOIN #room fake-key"]),
                list("a", "#go", &["/QUOTE  MODE #room +k fake-key"]),
                list("b", "#rust", &["//raw is text"]),
            ])
            .expect("save");
        store.remove_dropped_entries().expect("rewrite");
        let text = fs::read_to_string(&path).expect("read");
        assert!(!text.contains("fake-key"));
        assert_eq!(
            store.load().expect("load"),
            [
                list("a", "#rust", &["one"]),
                list("b", "#rust", &["//raw is text"])
            ]
        );
        // A file with raw commands only is removed.
        store
            .save(&[list("a", "#rust", &["/raw PASS fake-password"])])
            .expect("save");
        store.remove_dropped_entries().expect("rewrite");
        assert!(!path.exists());
        store
            .remove_dropped_entries()
            .expect("a missing file is fine");
    }

    #[test]
    fn saving_no_list_removes_the_file() {
        let (_dir, path) = scratch_path("remove");
        let store = InputHistoryStore::at(path);
        store.save(&[list("a", "#rust", &["one"])]).expect("save");
        assert!(store.path().exists());
        store.save(&[]).expect("save");
        assert!(!store.path().exists());
        store.remove().expect("a missing file is fine");
    }

    #[test]
    fn one_list_is_replaced_and_one_account_is_forgotten() {
        let (_dir, path) = scratch_path("replace");
        let store = InputHistoryStore::at(path);
        let entry = |text: &str| vec![text.to_string()];
        store
            .replace_list("a", "libera", "#rust", &entry("one"))
            .expect("a");
        store
            .replace_list("b", "libera", "#rust", &entry("two"))
            .expect("b");
        store
            .replace_list("a", "libera", "#rust", &entry("three"))
            .expect("a again");
        let saved = |account: &str, network: &str| {
            store.entries(account, network, "#rust").expect("entries")
        };
        assert_eq!(saved("a", "libera"), entry("three"));
        assert_eq!(saved("b", "libera"), entry("two"));
        assert!(saved("a", "oftc").is_empty());
        store.forget_account("a").expect("forget");
        assert!(saved("a", "libera").is_empty());
        assert_eq!(saved("b", "libera"), entry("two"));
        store.forget_account("b").expect("forget");
        assert!(!store.path().exists());
    }

    #[test]
    fn replace_list_keeps_the_newest_entries_and_no_secret() {
        let (_dir, path) = scratch_path("replace-limit");
        let store = InputHistoryStore::at(path);
        let mut entries: Vec<String> = (0..17).map(|index| format!("entry {index}")).collect();
        entries.push("/msg NickServ identify pw".into());
        store
            .replace_list("a", "libera", "#rust", &entries)
            .expect("save");
        let saved = store.entries("a", "libera", "#rust").expect("entries");
        assert!(saved.iter().all(|entry| !entry.contains("identify")));
        assert!(saved.len() <= INPUT_HISTORY_LIMIT);
        assert_eq!(saved.last().map(String::as_str), Some("entry 16"));
    }

    #[test]
    fn secret_commands_are_found() {
        for text in [
            "/identify pw",
            "/ns IDENTIFY pw",
            "/msg NickServ identify pw",
            "/msg nickserv set password pw",
            "/query ChanServ register #x pw",
            "/oper name pw",
            "/quote pass pw",
            "/nickserv ghost nick pw",
            "  /pass pw",
            "/e2e join abc.def",
            "/E2E Join abc.def",
            "/e2e code 42",
            "/join #rust key",
            "/j #rust key",
            "/mode +k key",
            "/mode #rust +k key",
            "/MODE #rust +nk key",
            "/mode #rust +lk 5 key",
            "/msg NickServ :IDENTIFY fake-password",
            "/raw JOIN #room fake-key",
            "  /RAW   JOIN   #room   fake-key",
            "/quote MODE #room +k fake-key",
            "/Quote PRIVMSG NickServ :IDENTIFY fake-password",
            "/ quote PASS :fake-password",
            "/raw WHOIS alice",
        ] {
            assert!(contains_secret(text), "{text}");
        }
        for text in [
            "hello identify me",
            "/msg alice identify yourself",
            "/msg NickServ help",
            "/join #rust",
            "/e2e pair",
            "/e2e join",
            "/e2e devices",
            "//identify",
            "//raw JOIN #room fake-key",
            "  //quote PASS fake-password",
            "/rawr JOIN",
            "raw JOIN #room fake-key",
            "/",
            "",
            "/mode #rust +k",
            "/mode #rust -k key",
            "/mode #rust +nt",
            "/mode +i",
        ] {
            assert!(!contains_secret(text), "{text}");
        }
    }

    #[test]
    fn alias_lines_are_found() {
        let aliases = ["signin", "/Go"];
        assert!(starts_with_alias("/signin pw", &aliases));
        assert!(starts_with_alias("  /SIGNIN", &aliases));
        assert!(starts_with_alias("/go now", &aliases));
        assert!(!starts_with_alias("signin pw", &aliases));
        assert!(!starts_with_alias("//signin pw", &aliases));
        assert!(!starts_with_alias("/join #rust", &aliases));
        assert!(!starts_with_alias("/", &aliases));
        assert!(!starts_with_alias("/signin pw", &[] as &[&str]));
    }

    #[test]
    fn unknown_aliases_keep_commands_out_of_history() {
        let unknown: Option<&[&str]> = None;
        assert!(!aliases_allow_history("/signin pw", unknown));
        assert!(!aliases_allow_history("  /join #rust", unknown));
        assert!(aliases_allow_history("hello", unknown));
        assert!(aliases_allow_history("//signin pw", unknown));

        let aliases = ["SignIn"];
        let known = Some(&aliases[..]);
        assert!(!aliases_allow_history("/signin pw", known));
        assert!(!aliases_allow_history("/alias x /signin pw", known));
        assert!(aliases_allow_history("/alias x whois $1", known));
        assert!(aliases_allow_history("/join #rust", known));
    }

    #[test]
    fn alias_definitions_with_a_secret_are_secret() {
        assert!(contains_secret("/alias x msg nickserv identify $1"));
        assert!(contains_secret("/ALIAS x /ns identify $1"));
        assert!(!contains_secret("/alias x whois $1"));
        assert!(!contains_secret("/alias x"));
    }

    /// Storage in memory. Each save waits for one message on `gate` and fails
    /// when the message is false. A closed gate lets every save pass.
    struct GatedStorage {
        gate: Mutex<std::sync::mpsc::Receiver<bool>>,
        saved: Saved,
    }

    impl HistoryStorage for GatedStorage {
        fn load(&self) -> io::Result<Vec<StoredList>> {
            Ok(self.saved.lock().expect("saved").clone())
        }

        fn save(&self, lists: &[StoredList]) -> io::Result<()> {
            if !self.gate.lock().expect("gate").recv().unwrap_or(true) {
                return Err(io::Error::other("locked file"));
            }
            *self.saved.lock().expect("saved") = lists.to_vec();
            Ok(())
        }
    }

    type Saved = Arc<Mutex<Vec<StoredList>>>;

    fn gated_writer() -> (InputHistoryWriter, std::sync::mpsc::Sender<bool>, Saved) {
        let (gate, receiver) = std::sync::mpsc::channel();
        let saved = Saved::default();
        let writer = InputHistoryWriter::new(GatedStorage {
            gate: Mutex::new(receiver),
            saved: Arc::clone(&saved),
        });
        (writer, gate, saved)
    }

    const LONG: Duration = Duration::from_secs(30);

    #[test]
    fn a_delayed_storage_does_not_delay_the_caller() {
        let (writer, gate, saved) = gated_writer();
        let mut entries = Vec::new();
        for index in 0..20 {
            entries.push(format!("entry {index}"));
            writer.replace_list("a", "libera", "#rust", &entries);
        }
        // Every call returned while no save can finish.
        assert!(saved.lock().expect("saved").is_empty());
        assert!(!writer.flush(Duration::from_millis(20)));
        let queued = writer.entries("a", "libera", "#rust").expect("entries");
        assert_eq!(queued, entries[4..]);
        drop(gate);
        assert!(writer.flush(LONG));
        assert_eq!(saved.lock().expect("saved")[0].entries, entries[4..]);
    }

    #[test]
    fn a_removal_stays_after_the_earlier_writes() {
        let (writer, gate, saved) = gated_writer();
        let entry = |text: &str| vec![text.to_string()];
        writer.replace_list("a", "libera", "#rust", &entry("one"));
        writer.replace_list("b", "libera", "#rust", &entry("two"));
        writer.forget_account("a");
        drop(gate);
        assert!(writer.flush(LONG));
        assert_eq!(
            *saved.lock().expect("saved"),
            [list("b", "#rust", &["two"])]
        );
    }

    #[test]
    fn a_failed_write_keeps_the_changes_for_the_next_one() {
        let (writer, gate, saved) = gated_writer();
        writer.replace_list("a", "libera", "#rust", &["one".to_string()]);
        gate.send(false).expect("gate");
        drop(gate);
        // The first flush can see the failed write or make the next attempt.
        writer.flush(LONG);
        assert!(writer.flush(LONG));
        assert_eq!(
            *saved.lock().expect("saved"),
            [list("a", "#rust", &["one"])]
        );
    }
}
