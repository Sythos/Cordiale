// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)

//! The WHOIS details of the query side column. The worker asks for them when
//! the active query changes, with the `rail` source, and keeps them per
//! account, network and peer nick.

use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use cordiale_core::isupport::CaseMapping;

use super::expired_refs::ExpiredRefs;
use super::*;

///How long received details stay current. A later selection asks again.
pub(crate) const SIDE_WHOIS_FRESH: Duration = Duration::from_secs(300);

/// How long a request without details stops a new one: no reply, a refusal,
/// or a reply that tells nothing about the peer.
pub(crate) const SIDE_WHOIS_RETRY: Duration = Duration::from_secs(30);

/// The upper bound of each list that the column keeps: peers, requests in
/// flight, ended refs and manual requests.
const SIDE_WHOIS_LIMIT: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PeerKey {
    account: String,
    network: String,
    /// The nick under the case mapping of the network.
    nick: String,
}

enum Entry {
    /// `message_ref` is `None` while a manual request answers for the column.
    Pending {
        message_ref: Option<String>,
        deadline: Instant,
    },
    Ready {
        bundle: Box<WhoisBundle>,
        at: Instant,
    },
    Unavailable {
        at: Instant,
    },
}

impl Entry {
    /// Whether a new selection of the peer needs no new request.
    fn is_current(&self, now: Instant) -> bool {
        match self {
            Self::Pending { deadline, .. } => now < *deadline,
            Self::Ready { at, .. } => now.duration_since(*at) < SIDE_WHOIS_FRESH,
            Self::Unavailable { at } => now.duration_since(*at) < SIDE_WHOIS_RETRY,
        }
    }

    /// The order of eviction: settled entries first, then the oldest.
    fn eviction_order(&self) -> (bool, Instant) {
        match self {
            Self::Pending { deadline, .. } => (true, *deadline),
            Self::Ready { at, .. } | Self::Unavailable { at } => (false, *at),
        }
    }
}

/// A `rail` request that waits for its command reply.
struct Request {
    key: PeerKey,
    deadline: Instant,
}

/// Whether a reply tells anything about the peer. An unknown nick gives a
/// bundle with only the 401 line.
fn has_details(bundle: &WhoisBundle) -> bool {
    whois_bundle_view(bundle)
        .rows
        .iter()
        .any(|(label, value)| !label.is_empty() || !value.starts_with("401 "))
}

/// The peer of the active query.
#[derive(Clone)]
struct Target {
    key: PeerKey,
    nick: String,
}

/// What the side column shows. `network` and `nick` name the peer, so the
/// column never shows the details under another query.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SideWhoisView {
    pub(crate) network: String,
    pub(crate) nick: String,
    /// `loading`, `ready`, `unavailable`, or empty without a query.
    pub(crate) state: &'static str,
    pub(crate) rows: Vec<(String, String)>,
}

#[derive(Default)]
pub(crate) struct SideWhois {
    active: Option<Target>,
    entries: HashMap<PeerKey, Entry>,
    /// The refs of the `rail` requests that still wait for their reply.
    refs: HashMap<String, Request>,
    /// The latest refs that got no reply in time: a late reply is dropped.
    expired: ExpiredRefs<SIDE_WHOIS_LIMIT>,
    /// The manual requests in flight, by network and nick. The senders only
    /// read the worker state, so the list has its own lock.
    manual: Mutex<Vec<(String, String, Instant)>>,
    /// The last view sent to the window; `None` before the first one.
    shown: Option<SideWhoisView>,
}

impl SideWhois {
    fn manual(&self) -> MutexGuard<'_, Vec<(String, String, Instant)>> {
        self.manual
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Records a manual request. The server keeps one request per nick and
    /// answers with the source of the last one, so no `rail` request may
    /// follow it, or its popup does not open.
    pub(crate) fn note_manual(&self, network: &str, nick: &str, now: Instant) {
        let mut manual = self.manual();
        manual.retain(|(_, _, deadline)| now < *deadline);
        if manual.len() >= SIDE_WHOIS_LIMIT {
            manual.remove(0);
        }
        manual.push((
            network.to_string(),
            nick.to_string(),
            now + COMMAND_REPLY_TIMEOUT,
        ));
    }

    fn manual_deadline(
        &self,
        network: &str,
        nick: &str,
        casemapping: CaseMapping,
        now: Instant,
    ) -> Option<Instant> {
        self.manual()
            .iter()
            .filter(|(known_network, known_nick, deadline)| {
                known_network == network && casemapping.nick_eq(known_nick, nick) && now < *deadline
            })
            .map(|(_, _, deadline)| *deadline)
            .max()
    }

    /// The view of the active query.
    pub(crate) fn view(&self) -> SideWhoisView {
        let Some(target) = &self.active else {
            return SideWhoisView::default();
        };
        let (state, rows) = match self.entries.get(&target.key) {
            Some(Entry::Pending { .. }) => ("loading", Vec::new()),
            Some(Entry::Ready { bundle, .. }) => ("ready", whois_bundle_view(bundle).rows),
            Some(Entry::Unavailable { .. }) | None => ("unavailable", Vec::new()),
        };
        SideWhoisView {
            network: target.key.network.clone(),
            nick: target.nick.clone(),
            state,
            rows,
        }
    }

    /// Keeps the details of a reply for its own peer.
    pub(crate) fn accept(
        &mut self,
        account: &str,
        bundle: WhoisBundle,
        casemapping: CaseMapping,
        now: Instant,
    ) {
        self.manual().retain(|(network, nick, _)| {
            network != &bundle.network || !casemapping.nick_eq(nick, &bundle.target)
        });
        let key = PeerKey {
            account: account.to_string(),
            network: bundle.network.clone(),
            nick: casemapping.fold(&bundle.target),
        };
        let entry = if has_details(&bundle) {
            Entry::Ready {
                bundle: Box::new(bundle),
                at: now,
            }
        } else {
            Entry::Unavailable { at: now }
        };
        self.store(key, entry, now);
    }

    /// Keeps the entry of a peer. Old entries leave, but never the one of the
    /// active query: the column still shows it.
    fn store(&mut self, key: PeerKey, entry: Entry, now: Instant) {
        let active = self.active.as_ref().map(|target| &target.key);
        self.entries
            .retain(|known, entry| Some(known) == active || entry.is_current(now));
        if !self.entries.contains_key(&key) && self.entries.len() >= SIDE_WHOIS_LIMIT {
            let oldest = self
                .entries
                .iter()
                .filter(|(known, _)| Some(*known) != active)
                .min_by_key(|(_, entry)| entry.eviction_order())
                .map(|(known, _)| known.clone());
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, entry);
    }

    /// Records a `rail` request that went out.
    fn track(&mut self, key: PeerKey, message_ref: String, now: Instant) {
        if self.refs.len() >= SIDE_WHOIS_LIMIT {
            let oldest = self
                .refs
                .iter()
                .min_by_key(|(_, request)| request.deadline)
                .map(|(message_ref, _)| message_ref.clone());
            if let Some(oldest) = oldest {
                self.refs.remove(&oldest);
                self.end_ref(oldest, now);
            }
        }
        let deadline = now + COMMAND_REPLY_TIMEOUT;
        self.refs.insert(
            message_ref.clone(),
            Request {
                key: key.clone(),
                deadline,
            },
        );
        let entry = Entry::Pending {
            message_ref: Some(message_ref),
            deadline,
        };
        self.store(key, entry, now);
    }

    fn end_ref(&mut self, message_ref: String, now: Instant) {
        self.expired.insert(message_ref, now);
    }

    /// Adds an avatar that the server cached after the reply.
    pub(crate) fn add_avatar(
        &mut self,
        network: &str,
        nick: &str,
        avatar_url: &str,
        casemapping: CaseMapping,
    ) {
        for entry in self.entries.values_mut() {
            if let Entry::Ready { bundle, .. } = entry {
                if bundle.network == network && casemapping.nick_eq(&bundle.target, nick) {
                    bundle.avatar_url = Some(avatar_url.to_string());
                }
            }
        }
    }

    /// Takes the command reply of a `rail` request. Returns whether the ref
    /// belongs to one: its outcome shows only in the side column.
    pub(crate) fn take_reply(&mut self, message_ref: &str, accepted: bool, now: Instant) -> bool {
        let Some(Request { key, .. }) = self.refs.remove(message_ref) else {
            // A late reply changes nothing.
            return self.expired.take(message_ref, now);
        };
        if !accepted && self.waits_for(&key, message_ref) {
            self.store(key, Entry::Unavailable { at: now }, now);
        }
        true
    }

    /// The session could not send the request `message_ref`.
    pub(crate) fn fail(&mut self, message_ref: &str) {
        if let Some(Request { key, .. }) = self.refs.remove(message_ref) {
            if self.waits_for(&key, message_ref) {
                self.entries.remove(&key);
            }
        }
    }

    fn waits_for(&self, key: &PeerKey, message_ref: &str) -> bool {
        matches!(
            self.entries.get(key),
            Some(Entry::Pending { message_ref: Some(pending), .. }) if pending == message_ref
        )
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let entries = self.entries.values().filter_map(|entry| match entry {
            Entry::Pending { deadline, .. } => Some(*deadline),
            _ => None,
        });
        entries
            .chain(self.refs.values().map(|request| request.deadline))
            .min()
    }

    /// Ends the requests that got no details in time.
    pub(crate) fn expire(&mut self, now: Instant) {
        for entry in self.entries.values_mut() {
            if matches!(entry, Entry::Pending { deadline, .. } if *deadline <= now) {
                *entry = Entry::Unavailable { at: now };
            }
        }
        let ended: Vec<String> = self
            .refs
            .iter()
            .filter(|(_, request)| request.deadline <= now)
            .map(|(message_ref, _)| message_ref.clone())
            .collect();
        for message_ref in ended {
            self.refs.remove(&message_ref);
            self.end_ref(message_ref, now);
        }
        self.manual().retain(|(_, _, deadline)| now < *deadline);
    }

    /// The socket dropped, and the pending replies with it.
    pub(crate) fn lose_connection(&mut self) {
        self.entries
            .retain(|_, entry| !matches!(entry, Entry::Pending { .. }));
        self.refs.clear();
        self.manual().clear();
    }

    /// The session ended: no ref of it stays.
    pub(crate) fn forget_refs(&mut self) {
        self.refs.clear();
        self.expired.clear();
    }

    /// The session joined again: the next sync treats the active query as
    /// newly selected.
    pub(crate) fn reselect(&mut self) {
        self.active = None;
    }
}

/// The network and the current peer nick of the active query.
fn active_peer(state: &WorkerState) -> Option<(String, String)> {
    if !state.windows.current_query {
        return None;
    }
    if let Some(locked) = open_locked_window(state) {
        return Some(locked);
    }
    let (network, window) = state.windows.current_channel.as_ref()?;
    Some((network.clone(), query_send_target(state, network, window)))
}

/// Follows the active query: asks for the details of a newly selected peer
/// when the kept ones are not current, and updates the side column when its
/// content changes. Repeated calls for one query send nothing.
pub(crate) fn sync_side_whois(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    sync_side_whois_at(state, ui, Instant::now());
}

pub(crate) fn sync_side_whois_at(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    now: Instant,
) {
    let target =
        active_peer(state)
            .zip(state.conn.identifier.clone())
            .map(|((network, nick), account)| {
                let nick_key = network_casemapping(state, &network).fold(&nick);
                Target {
                    key: PeerKey {
                        account,
                        network,
                        nick: nick_key,
                    },
                    nick,
                }
            });
    let previous = state.panels.side_whois.active.as_ref().map(|old| &old.key);
    let changed = previous != target.as_ref().map(|new| &new.key);
    state.panels.side_whois.active = target.clone();
    if let Some(target) = target.filter(|_| changed) {
        let current = state
            .panels
            .side_whois
            .entries
            .get(&target.key)
            .is_some_and(|entry| entry.is_current(now));
        if !current {
            request_side_whois(state, target, now);
        }
    }
    let view = state.panels.side_whois.view();
    if state.panels.side_whois.shown.as_ref() != Some(&view) {
        push_side_whois(ui, view.clone());
        state.panels.side_whois.shown = Some(view);
    }
}

/// Sends the `rail` request. Its outcome never reaches the status bar.
fn request_side_whois(state: &mut WorkerState, target: Target, now: Instant) {
    let network = &target.key.network;
    let casemapping = network_casemapping(state, network);
    state.panels.side_whois.entries.remove(&target.key);
    if let Some(deadline) =
        state
            .panels
            .side_whois
            .manual_deadline(network, &target.nick, casemapping, now)
    {
        let entry = Entry::Pending {
            message_ref: None,
            deadline,
        };
        state.panels.side_whois.store(target.key, entry, now);
        return;
    }
    let (Some(session), Some(&network_id)) =
        (&state.conn.session, state.networks.network_ids.get(network))
    else {
        return;
    };
    let sent = session.send_request(
        format!("grappa:user:{}", target.key.account),
        "whois",
        side_whois_payload(network_id, &target.nick),
    );
    // A request that did not go out leaves no entry: the column shows the
    // details as unavailable, and the next selection tries again.
    if let Ok(message_ref) = sent {
        state.panels.side_whois.track(target.key, message_ref, now);
    }
}

pub(crate) fn side_whois_payload(network_id: i64, nick: &str) -> Value {
    serde_json::json!({
        "network_id": network_id,
        "nick": nick,
        "server": Value::Null,
        "source": "rail",
    })
}

fn push_side_whois(ui: &slint::Weak<AppWindow>, view: SideWhoisView) {
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| apply_side_whois(&ui, view));
}

pub(crate) fn apply_side_whois(ui: &AppWindow, view: SideWhoisView) {
    let rows: Vec<ReplyRow> = view
        .rows
        .into_iter()
        .map(|(label, value)| ReplyRow {
            jump: false,
            label: label.into(),
            value: value.into(),
        })
        .collect();
    ui.set_side_whois_network(view.network.into());
    ui.set_side_whois_nick(view.nick.into());
    ui.set_side_whois_state(view.state.into());
    ui.set_side_whois_rows(Rc::new(slint::VecModel::from(rows)).into());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(network: &str, nick: &str, realname: &str) -> WhoisBundle {
        let payload = serde_json::json!({
            "kind": "whois_bundle", "network": network, "target": nick, "source": "rail",
            "user": null, "host": null, "realname": realname, "server": null,
            "server_info": null, "is_operator": false, "oper_text": null,
            "idle_seconds": null, "signon": null, "channels": null, "using_ssl": false,
            "is_registered": false, "is_admin": false, "is_services_admin": false,
            "is_helper": false, "is_chanop": false, "is_agent": false, "is_java": false,
            "umodes": null, "away_message": null, "actually_host": null,
            "actually_ip": null, "account": null, "secure": false, "secure_cipher": null,
            "certfp": null, "extra_lines": null
        });
        parse_whois_bundle(&payload, "grappa:user:vjt", "vjt").expect("valid bundle")
    }

    fn select(state: &mut WorkerState, network: &str, nick: &str, now: Instant) {
        state.windows.current_query = true;
        state.windows.current_channel = Some((network.to_string(), nick.to_string()));
        sync_side_whois_at(state, &slint::Weak::default(), now);
    }

    fn signed_in() -> WorkerState {
        let mut state = WorkerState::new();
        state.conn.identifier = Some("vjt".to_string());
        state
    }

    /// Stands for a `rail` request that went out.
    fn pend(state: &mut WorkerState, message_ref: &str, now: Instant) {
        let side = &mut state.panels.side_whois;
        let key = side.active.as_ref().expect("a query").key.clone();
        side.track(key, message_ref.to_string(), now);
    }

    fn accept(state: &mut WorkerState, bundle: WhoisBundle, now: Instant) {
        state
            .panels
            .side_whois
            .accept("vjt", bundle, CaseMapping::Rfc1459, now);
    }

    fn realname(value: &str) -> Vec<(String, String)> {
        vec![("whois-realname".to_string(), value.to_string())]
    }

    #[test]
    fn the_request_names_the_peer_with_the_rail_source() {
        assert_eq!(
            side_whois_payload(7, "alice"),
            serde_json::json!({"network_id": 7, "nick": "alice", "server": null, "source": "rail"})
        );
    }

    #[test]
    fn one_nick_on_two_networks_keeps_two_sets_of_details() {
        let now = Instant::now();
        let mut state = signed_in();
        select(&mut state, "libera", "alice", now);
        pend(&mut state, "w1", now);
        select(&mut state, "azzurra", "alice", now);
        pend(&mut state, "w2", now);

        // The late reply of the first query changes only its own cache.
        accept(&mut state, bundle("libera", "Alice", "on libera"), now);
        let view = state.panels.side_whois.view();
        assert_eq!(
            (view.network.as_str(), view.state, view.rows),
            ("azzurra", "loading", Vec::new())
        );

        accept(&mut state, bundle("azzurra", "alice", "on azzurra"), now);
        assert_eq!(state.panels.side_whois.view().rows, realname("on azzurra"));

        select(&mut state, "libera", "ALICE", now);
        let view = state.panels.side_whois.view();
        assert_eq!(
            (view.nick.as_str(), view.state, view.rows),
            ("ALICE", "ready", realname("on libera"))
        );
    }

    #[test]
    fn a_query_switch_hides_the_previous_peer_before_the_reply() {
        let now = Instant::now();
        let mut state = signed_in();
        select(&mut state, "libera", "alice", now);
        accept(&mut state, bundle("libera", "alice", "Alice"), now);
        select(&mut state, "libera", "bob", now);
        pend(&mut state, "w1", now);
        accept(&mut state, bundle("libera", "alice", "Alice again"), now);
        let view = state.panels.side_whois.view();
        assert_eq!(
            (view.nick.as_str(), view.state, view.rows),
            ("bob", "loading", Vec::new())
        );

        state.windows.current_query = false;
        sync_side_whois_at(&mut state, &slint::Weak::default(), now);
        assert_eq!(state.panels.side_whois.view(), SideWhoisView::default());
    }

    #[test]
    fn current_details_stop_a_new_request() {
        let now = Instant::now();
        let mut state = signed_in();
        select(&mut state, "libera", "alice", now);
        pend(&mut state, "w1", now);
        select(&mut state, "libera", "bob", now);
        // A quick return finds the request still pending.
        select(&mut state, "libera", "alice", now);
        assert!(state
            .panels
            .side_whois
            .waits_for(&state.panels.side_whois.active.as_ref().unwrap().key, "w1"));

        accept(&mut state, bundle("libera", "alice", "Alice"), now);
        select(&mut state, "libera", "bob", now);
        select(&mut state, "libera", "alice", now + Duration::from_secs(1));
        assert_eq!(state.panels.side_whois.view().state, "ready");

        // Old details leave the column: without a session nothing new comes.
        select(&mut state, "libera", "bob", now);
        select(&mut state, "libera", "alice", now + SIDE_WHOIS_FRESH);
        let view = state.panels.side_whois.view();
        assert_eq!((view.state, view.rows), ("unavailable", Vec::new()));
    }

    #[test]
    fn a_missing_or_refused_reply_shows_as_unavailable() {
        let now = Instant::now();
        let mut state = signed_in();
        select(&mut state, "libera", "alice", now);
        pend(&mut state, "w1", now);
        assert_eq!(
            state.panels.side_whois.next_deadline(),
            Some(now + COMMAND_REPLY_TIMEOUT)
        );
        // An `ok` reply is not the details.
        assert!(state.panels.side_whois.take_reply("w1", true, now));
        assert_eq!(state.panels.side_whois.view().state, "loading");
        state.panels.side_whois.expire(now + COMMAND_REPLY_TIMEOUT);
        assert_eq!(state.panels.side_whois.view().state, "unavailable");

        pend(&mut state, "w2", now);
        assert!(state.panels.side_whois.take_reply("w2", false, now));
        assert_eq!(state.panels.side_whois.view().state, "unavailable");
        assert!(!state.panels.side_whois.take_reply("other", false, now));

        pend(&mut state, "w3", now);
        state.panels.side_whois.lose_connection();
        assert_eq!(state.panels.side_whois.view().state, "unavailable");
        assert_eq!(state.panels.side_whois.next_deadline(), None);
    }

    #[test]
    fn many_expired_requests_stay_bounded_and_drop_late_replies() {
        let now = Instant::now();
        let mut state = signed_in();
        let count = SIDE_WHOIS_LIMIT * 4;
        for index in 0..count {
            select(&mut state, "libera", &format!("peer{index}"), now);
            pend(&mut state, &format!("w{index}"), now);
            state
                .panels
                .side_whois
                .note_manual("libera", &format!("manual{index}"), now);
        }
        let side = &mut state.panels.side_whois;
        assert_eq!(side.refs.len(), SIDE_WHOIS_LIMIT);
        assert_eq!(side.entries.len(), SIDE_WHOIS_LIMIT);
        assert_eq!(side.manual().len(), SIDE_WHOIS_LIMIT);

        side.expire(now + COMMAND_REPLY_TIMEOUT);
        assert!(side.refs.is_empty());
        assert!(side.manual().is_empty());
        assert_eq!(side.expired.len(), SIDE_WHOIS_LIMIT);
        assert_eq!(side.next_deadline(), None);

        // A late reply does not touch a new request for the same peer.
        let later = now + COMMAND_REPLY_TIMEOUT + SIDE_WHOIS_RETRY;
        pend(&mut state, "new", later);
        let side = &mut state.panels.side_whois;
        assert_eq!(side.entries.len(), 1);
        assert!(side.take_reply(&format!("w{}", count - 1), false, later));
        assert_eq!(side.view().state, "loading");
        assert_eq!(side.next_deadline(), Some(later + COMMAND_REPLY_TIMEOUT));
    }

    #[test]
    fn an_old_request_keeps_the_shown_details_of_the_active_query() {
        let now = Instant::now();
        let mut state = signed_in();
        select(&mut state, "libera", "alice", now);
        accept(&mut state, bundle("libera", "alice", "Alice"), now);
        let later = now + SIDE_WHOIS_FRESH;
        accept(&mut state, bundle("libera", "bob", "Bob"), later);
        assert_eq!(state.panels.side_whois.view().rows, realname("Alice"));
    }

    #[test]
    fn an_unknown_nick_has_no_details() {
        let now = Instant::now();
        let mut state = signed_in();
        select(&mut state, "libera", "ghost", now);
        let mut unknown = bundle("libera", "ghost", "");
        unknown.extra_lines = Some(vec![(401, "No such nick/channel".to_string())]);
        accept(&mut state, unknown, now);
        assert_eq!(state.panels.side_whois.view().state, "unavailable");

        // Such a reply stops a new request only for the short time.
        let side = &state.panels.side_whois;
        let entry = &side.entries[&side.active.as_ref().expect("a query").key];
        assert!(entry.is_current(now + Duration::from_secs(1)));
        assert!(!entry.is_current(now + SIDE_WHOIS_RETRY));
    }

    #[test]
    fn a_pending_manual_request_answers_for_the_column() {
        let now = Instant::now();
        let mut state = signed_in();
        state.panels.side_whois.note_manual("libera", "Alice", now);
        select(&mut state, "libera", "alice", now);
        assert_eq!(state.panels.side_whois.view().state, "loading");
        assert!(state.panels.side_whois.refs.is_empty());
        accept(&mut state, bundle("libera", "alice", "Alice"), now);
        assert_eq!(state.panels.side_whois.view().rows, realname("Alice"));
        assert!(state.panels.side_whois.manual().is_empty());
    }
}
