// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)

//! Local storage for the input history of the compose box and of the
//! Services console. The file stays on the device. Each list belongs to one
//! account, one network and one channel or one Services console.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::persistence::{create_private_dir_all, data_dir, set_aside_corrupt, write_atomic};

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

/// True when `text` is a command that can carry a password or another
/// secret. A pairing link, a pairing code and a channel key are secrets too.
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
    let words: Vec<String> = command
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    let is_secret_word = |word: &String| SECRET_WORDS.contains(&word.as_str());
    let Some(first) = words.first() else {
        return false;
    };
    let rest = &words[1..];
    if is_secret_word(first) {
        return true;
    }
    if SERVICE_NAMES.contains(&first.as_str()) || RAW_COMMANDS.contains(&first.as_str()) {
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
        lists.retain(|list| {
            !(list.account == account && list.network == network && list.channel == channel)
        });
        let extra = entries.len().saturating_sub(INPUT_HISTORY_LIMIT);
        let entries: Vec<String> = entries[extra..]
            .iter()
            .filter(|entry| !entry.trim().is_empty() && !contains_secret(entry))
            .cloned()
            .collect();
        if !entries.is_empty() {
            lists.push(StoredList {
                account: account.to_string(),
                network: network.to_string(),
                channel: channel.to_string(),
                entries,
            });
        }
        self.save(&lists)
    }

    /// Removes every saved list of one account (used on sign-out). Nothing is
    /// removed when the read fails.
    pub fn forget_account(&self, account: &str) -> io::Result<()> {
        let mut lists = self.load()?;
        lists.retain(|list| list.account != account);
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
}
