// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)

//! Per-channel input history for the compose box: Up and Down recall the
//! last submitted entries. The entries are saved on the device, separate for
//! each account, network and channel. They are separate from the unsent
//! drafts. A background writer saves them, so a send does not wait for the
//! disk. A raw command stays in memory only, until the session ends.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use cordiale_core::input_history_store::{
    contains_secret, is_raw_command, InputHistoryStore, InputHistoryWriter,
};
use cordiale_core::persistence;

// The most entries kept for one list.
pub(crate) use cordiale_core::input_history_store::INPUT_HISTORY_LIMIT;

/// The longest wait for the writer when an account ends or the app quits.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// The one writer of the history file. The Services console uses it too, so
/// all changes keep their order. `None` when the app has no data folder.
pub(crate) fn shared_writer() -> Option<InputHistoryWriter> {
    static WRITER: OnceLock<Option<InputHistoryWriter>> = OnceLock::new();
    WRITER
        .get_or_init(|| InputHistoryStore::in_data_dir().map(open_writer))
        .clone()
}

/// Removes the entries that must not stay in the file of `store`, then starts
/// its writer.
pub(crate) fn open_writer(store: InputHistoryStore) -> InputHistoryWriter {
    if let Err(error) = store.remove_dropped_entries() {
        persistence::log_line(&format!("input history not cleaned: {error}"));
    }
    InputHistoryWriter::new(store)
}

#[derive(Default)]
struct ChannelHistory {
    /// Submitted entries, oldest first.
    entries: Vec<String>,
    /// Index of the recalled entry while the user navigates.
    cursor: Option<usize>,
    /// The unsent text from before the first recall.
    saved: String,
}

/// `(account, network, channel)`.
type FullKey = (String, String, String);

#[derive(Default)]
pub(crate) struct InputHistory {
    /// The account whose lists `record` and `navigate` use.
    account: String,
    channels: HashMap<FullKey, ChannelHistory>,
    /// Saves the lists. `None` keeps them in memory only.
    writer: Option<InputHistoryWriter>,
    /// True while the saved lists cannot be read. Nothing is saved then, so
    /// a short list in memory does not replace a saved one.
    unread: bool,
}

impl InputHistory {
    /// A history that loads its lists from the data folder and saves every
    /// change there.
    pub(crate) fn persistent() -> Self {
        match shared_writer() {
            Some(writer) => Self::with_writer(writer),
            None => Self::default(),
        }
    }

    /// A history that loads its lists through `writer` and saves every change
    /// through it.
    pub(crate) fn with_writer(writer: InputHistoryWriter) -> Self {
        let mut history = Self {
            writer: Some(writer),
            ..Self::default()
        };
        history.restore();
        history
    }

    /// Reads the saved lists of every account into memory. Saved entries are
    /// older than the entries that are already in memory.
    fn restore(&mut self) {
        let Some(writer) = &self.writer else {
            return;
        };
        let lists = writer.load();
        self.unread = lists.is_err();
        match lists {
            Ok(lists) => {
                for list in lists {
                    let key = (list.account, list.network, list.channel);
                    let history = self.channels.entry(key).or_default();
                    let mut entries = list.entries;
                    entries.append(&mut history.entries);
                    let extra = entries.len().saturating_sub(INPUT_HISTORY_LIMIT);
                    entries.drain(..extra);
                    history.entries = entries;
                    history.cursor = None;
                }
            }
            Err(error) => persistence::log_line(&format!("input history not read: {error}")),
        }
    }

    /// Selects the account of the lists that `record` and `navigate` use.
    /// An empty id means no account. A change of account ends any recall.
    pub(crate) fn bind_account(&mut self, account: &str) {
        if self.account != account {
            self.account = account.to_string();
            for history in self.channels.values_mut() {
                history.cursor = None;
                history.saved.clear();
            }
        }
    }

    /// Ends the session of the account: drops every cursor, unsent draft and
    /// raw command. A saved history keeps its lists, so the next account finds
    /// its own entries without a disk read. It reads again only after a failed
    /// read. A history in memory only drops them.
    pub(crate) fn clear(&mut self) {
        self.account.clear();
        if self.writer.is_none() {
            self.channels.clear();
        }
        for history in self.channels.values_mut() {
            history.entries.retain(|entry| !is_raw_command(entry));
            history.cursor = None;
            history.saved.clear();
        }
        if self.unread {
            self.restore();
        }
    }

    /// Removes the lists of `account` from memory and from the device.
    pub(crate) fn sign_out(&mut self, account: &str) {
        self.channels.retain(|key, _| key.0 != account);
        if let Some(writer) = &self.writer {
            writer.forget_account(account);
        }
    }

    /// Waits a limited time until the accepted changes are on the device.
    pub(crate) fn flush(&self) {
        if let Some(writer) = &self.writer {
            if !writer.flush(FLUSH_TIMEOUT) {
                persistence::log_line("input history not saved before the time limit");
            }
        }
    }

    fn full_key(&self, key: &(String, String)) -> FullKey {
        (self.account.clone(), key.0.clone(), key.1.clone())
    }

    /// Adds a submitted entry. An empty entry is ignored, and so is a
    /// command that can carry a password or another secret. A raw command is
    /// the exception: it stays in memory, and the writer does not save it.
    pub(crate) fn record(&mut self, key: &(String, String), text: &str) {
        if text.trim().is_empty() || (contains_secret(text) && !is_raw_command(text)) {
            return;
        }
        if self.unread {
            self.restore();
        }
        let full_key = self.full_key(key);
        let history = self.channels.entry(full_key).or_default();
        history.entries.push(text.to_string());
        if history.entries.len() > INPUT_HISTORY_LIMIT {
            history.entries.remove(0);
        }
        history.cursor = None;
        history.saved.clear();
        if let Some(writer) = self.writer.as_ref().filter(|_| !self.unread) {
            writer.replace_list(&self.account, &key.0, &key.1, &history.entries);
        }
    }

    /// Returns the text to show after Up (`older`) or Down, or `None` when
    /// the field must stay as it is. `current` is the text in the field.
    pub(crate) fn navigate(
        &mut self,
        key: &(String, String),
        older: bool,
        current: &str,
    ) -> Option<String> {
        let full_key = self.full_key(key);
        let history = self.channels.get_mut(&full_key)?;
        // The field no longer shows the recalled entry: the user edited it
        // (or the window changed), so navigation ends and the text is the
        // current draft.
        if let Some(cursor) = history.cursor {
            if history.entries.get(cursor).map(String::as_str) != Some(current) {
                history.cursor = None;
            }
        }
        match (history.cursor, older) {
            (None, true) => {
                let last = history.entries.len().checked_sub(1)?;
                history.saved = current.to_string();
                history.cursor = Some(last);
                Some(history.entries[last].clone())
            }
            (Some(cursor), true) => {
                let older_index = cursor.checked_sub(1)?;
                history.cursor = Some(older_index);
                Some(history.entries[older_index].clone())
            }
            (Some(cursor), false) if cursor + 1 < history.entries.len() => {
                history.cursor = Some(cursor + 1);
                Some(history.entries[cursor + 1].clone())
            }
            (Some(_), false) => {
                history.cursor = None;
                Some(std::mem::take(&mut history.saved))
            }
            (None, false) => None,
        }
    }
}
