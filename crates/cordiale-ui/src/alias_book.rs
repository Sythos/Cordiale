// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)

//! The one snapshot of the account's command aliases. The compose box uses it
//! to decide what the input history keeps, and the worker expands the same
//! line with it. A load applies only to the session and to the revision that
//! started it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub(crate) type Aliases = Arc<HashMap<String, String>>;

#[derive(Default)]
struct Snapshot {
    session: u64,
    revision: u64,
    /// Alias changes that the worker did not finish yet.
    pending_changes: usize,
    /// `None` while the list is loading, after a failed load and after a
    /// change.
    aliases: Option<Aliases>,
}

/// The session and the revision of one load.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AliasLoad {
    session: u64,
    revision: u64,
}

/// A handle to the snapshot. The UI thread and the worker share it.
#[derive(Clone, Default)]
pub(crate) struct AliasBook(Arc<Mutex<Snapshot>>);

impl AliasBook {
    fn lock(&self) -> MutexGuard<'_, Snapshot> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The list, when it is loaded and no change is pending.
    pub(crate) fn current(&self) -> Option<Aliases> {
        let snapshot = self.lock();
        snapshot
            .aliases
            .clone()
            .filter(|_| snapshot.pending_changes == 0)
    }

    /// Forgets the list of the earlier session. Its late loads do not apply.
    pub(crate) fn start_session(&self) {
        let mut snapshot = self.lock();
        snapshot.session += 1;
        snapshot.pending_changes = 0;
        snapshot.aliases = None;
    }

    /// Call before the request that reads the list.
    pub(crate) fn begin_load(&self) -> AliasLoad {
        let snapshot = self.lock();
        AliasLoad {
            session: snapshot.session,
            revision: snapshot.revision,
        }
    }

    /// Stores the result of `load`, unless it is out of date.
    pub(crate) fn publish(&self, load: AliasLoad, aliases: Aliases) {
        let mut snapshot = self.lock();
        if snapshot.session == load.session && snapshot.revision == load.revision {
            snapshot.aliases = Some(aliases);
        }
    }

    /// Drops the list and every load that started before this call.
    pub(crate) fn invalidate(&self) {
        let mut snapshot = self.lock();
        snapshot.revision += 1;
        snapshot.aliases = None;
    }

    /// An alias change is on its way to the worker.
    pub(crate) fn begin_change(&self) {
        self.invalidate();
        self.lock().pending_changes += 1;
    }

    /// The worker finished one alias change.
    pub(crate) fn end_change(&self) {
        let mut snapshot = self.lock();
        snapshot.pending_changes = snapshot.pending_changes.saturating_sub(1);
    }
}

/// True when `line` runs `/alias` or `/unalias`, directly or through one of
/// the known aliases.
pub(crate) fn changes_aliases(line: &str, aliases: Option<&Aliases>) -> bool {
    let expanded = aliases
        .and_then(|aliases| cordiale_core::slash::expand_aliases(line, aliases, Some("")).ok());
    let line = expanded.as_deref().unwrap_or(line);
    line.trim()
        .strip_prefix('/')
        .and_then(|command| command.split_whitespace().next())
        .is_some_and(|verb| {
            verb.eq_ignore_ascii_case("alias") || verb.eq_ignore_ascii_case("unalias")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(name: &str) -> Aliases {
        Arc::new(HashMap::from([(name.to_string(), "whois $1".to_string())]))
    }

    #[test]
    fn a_late_load_of_an_old_session_does_not_apply() {
        let book = AliasBook::default();
        let old = book.begin_load();
        book.start_session();
        book.publish(old, list("a"));
        assert_eq!(book.current(), None);
        book.publish(book.begin_load(), list("b"));
        assert_eq!(book.current(), Some(list("b")));
        book.start_session();
        assert_eq!(book.current(), None);
    }

    #[test]
    fn a_change_hides_the_list_until_the_worker_finishes_it() {
        let book = AliasBook::default();
        let old = book.begin_load();
        book.publish(old, list("a"));
        book.begin_change();
        book.begin_change();
        book.publish(old, list("a"));
        assert_eq!(book.current(), None);
        book.publish(book.begin_load(), list("b"));
        book.end_change();
        assert_eq!(book.current(), None);
        book.end_change();
        assert_eq!(book.current(), Some(list("b")));
    }

    #[test]
    fn alias_changes_are_found() {
        let aliases = Arc::new(HashMap::from([("def".to_string(), "alias $*".to_string())]));
        assert!(changes_aliases("/ALIAS x whois", None));
        assert!(changes_aliases("/unalias x", None));
        assert!(changes_aliases("/Def x whois", Some(&aliases)));
        assert!(!changes_aliases("//alias x", None));
        assert!(!changes_aliases("alias x", None));
        assert!(!changes_aliases("/join #rust", Some(&aliases)));
    }
}
