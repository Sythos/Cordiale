// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)

//! Per-channel input history for the compose box: Up and Down recall the
//! last submitted entries. The entries are saved on the device, separate for
//! each account, network and channel. They are separate from the unsent
//! drafts.

use std::collections::HashMap;

use cordiale_core::input_history_store::{contains_secret, InputHistoryStore};
use cordiale_core::persistence;

// The most entries kept for one list.
pub(crate) use cordiale_core::input_history_store::INPUT_HISTORY_LIMIT;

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
    /// Where the lists are saved. `None` keeps them in memory only.
    store: Option<InputHistoryStore>,
    /// True while the saved lists cannot be read. Nothing is saved then, so
    /// a short list in memory does not replace a saved one.
    unread: bool,
}

impl InputHistory {
    /// A history that loads its lists from the data folder and saves every
    /// change there.
    pub(crate) fn persistent() -> Self {
        match InputHistoryStore::in_data_dir() {
            Some(store) => Self::with_store(store),
            None => Self::default(),
        }
    }

    /// A history that loads its lists from `store` and saves every change
    /// there.
    pub(crate) fn with_store(store: InputHistoryStore) -> Self {
        let mut history = Self {
            store: Some(store),
            ..Self::default()
        };
        history.restore();
        history
    }

    /// Reads the saved lists of every account into memory. Saved entries are
    /// older than the entries that are already in memory.
    fn restore(&mut self) {
        let Some(store) = &self.store else {
            return;
        };
        let lists = store.load();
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
    /// unsaved entry. The saved lists load again, so the next account finds
    /// its own entries. The saved file stays as it is.
    pub(crate) fn clear(&mut self) {
        self.account.clear();
        self.channels.clear();
        self.restore();
    }

    /// Removes the lists of `account` from memory and from the device.
    pub(crate) fn sign_out(&mut self, account: &str) {
        self.channels.retain(|key, _| key.0 != account);
        if let Some(store) = &self.store {
            if let Err(error) = store.forget_account(account) {
                persistence::log_line(&format!("input history not removed: {error}"));
            }
        }
    }

    fn full_key(&self, key: &(String, String)) -> FullKey {
        (self.account.clone(), key.0.clone(), key.1.clone())
    }

    /// Adds a submitted entry. An empty entry is ignored, and so is a
    /// command that can carry a password or another secret.
    pub(crate) fn record(&mut self, key: &(String, String), text: &str) {
        if text.trim().is_empty() || contains_secret(text) {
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
        if let Some(store) = self.store.as_ref().filter(|_| !self.unread) {
            if let Err(error) = store.replace_list(&self.account, &key.0, &key.1, &history.entries)
            {
                persistence::log_line(&format!("input history not saved: {error}"));
            }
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
