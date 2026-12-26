// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)

//! The push refs of the requests that ended without a reply. A late reply to
//! one of them is dropped. The list has a count limit and a time limit, so it
//! does not grow during a long session.
//!
//! A ref that left the list cannot answer a new request: the session never
//! uses a ref again, and a new session starts with empty lists.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// The most requests of one type that wait for a reply. At the limit, the
/// oldest one ends as a timeout.
pub(crate) const PENDING_REF_LIMIT: usize = 256;

/// The most ended refs of one type. At the limit, the oldest one leaves.
pub(crate) const EXPIRED_REF_LIMIT: usize = 256;

/// How long an ended ref stays.
pub(crate) const EXPIRED_REF_TTL: Duration = Duration::from_secs(300);

/// The ended refs of one request type, the oldest first. Old refs leave at
/// the next `insert` or `take`.
#[derive(Default)]
pub(crate) struct ExpiredRefs<const LIMIT: usize = EXPIRED_REF_LIMIT> {
    refs: VecDeque<(String, Instant)>,
}

impl<const LIMIT: usize> ExpiredRefs<LIMIT> {
    pub(crate) fn insert(&mut self, message_ref: String, now: Instant) {
        self.prune(now);
        if self.refs.len() >= LIMIT {
            self.refs.pop_front();
        }
        self.refs.push_back((message_ref, now));
    }

    /// Removes `message_ref` for its late reply. Returns whether it was here.
    pub(crate) fn take(&mut self, message_ref: &str, now: Instant) -> bool {
        self.prune(now);
        let found = self.refs.iter().position(|(ended, _)| ended == message_ref);
        if let Some(index) = found {
            self.refs.remove(index);
        }
        found.is_some()
    }

    pub(crate) fn clear(&mut self) {
        self.refs.clear();
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.refs.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.refs.is_empty()
    }

    fn prune(&mut self, now: Instant) {
        self.refs
            .retain(|(_, ended_at)| now < *ended_at + EXPIRED_REF_TTL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_keeps_only_the_latest_refs() {
        let now = Instant::now();
        let mut expired: ExpiredRefs = ExpiredRefs::default();
        for index in 0..EXPIRED_REF_LIMIT * 8 {
            expired.insert(format!("t{index}"), now);
        }
        assert_eq!(expired.len(), EXPIRED_REF_LIMIT);
        assert!(!expired.take("t0", now));
        assert!(expired.take(&format!("t{}", EXPIRED_REF_LIMIT * 8 - 1), now));
    }

    #[test]
    fn a_ref_leaves_after_its_time_or_its_reply() {
        let now = Instant::now();
        let mut expired: ExpiredRefs = ExpiredRefs::default();
        expired.insert("t1".to_string(), now);
        expired.insert("t2".to_string(), now);

        let before = now + EXPIRED_REF_TTL - Duration::from_millis(1);
        assert!(expired.take("t1", before));
        assert!(!expired.take("t1", before));

        assert!(!expired.take("t2", now + EXPIRED_REF_TTL));
        assert!(expired.is_empty());
    }
}
