// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)

//! The keyword watchlist follows the server: each `add`, `del` and `list`
//! push is tracked, and only an `ok` reply changes the local patterns. A
//! request without a reply expires, and its late reply is ignored. A request
//! goes out on the connection that accepted it, before its deadline, or not
//! at all.

use std::time::{Duration, Instant};

use cordiale_core::session::CommandFailure;

use super::expired_refs::{ExpiredRefs, PENDING_REF_LIMIT};
use super::*;

/// How long a `watchlist` push waits for its reply.
pub(crate) const WATCHLIST_REPLY_TIMEOUT: Duration = Duration::from_secs(15);

/// Why the server did not confirm a watchlist request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WatchlistFailure {
    NoReply,
    ConnectionLost,
    Refused,
}

impl WatchlistFailure {
    /// The key of the message in the watchlist settings.
    fn panel_key(self) -> &'static str {
        match self {
            Self::NoReply => "no-reply",
            Self::ConnectionLost => "connection-lost",
            Self::Refused => "refused",
        }
    }
}

/// What a `phx_reply` to a watchlist request means.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WatchlistReply {
    /// The list of the server after the request.
    Accepted(Vec<String>),
    /// An error, or a reply without a list: the local list stays.
    Refused,
    /// The request expired, or a newer reply is already applied.
    Ignored,
}

struct PendingRequest {
    /// Send order, so an older list never replaces a newer one.
    order: u64,
    deadline: Instant,
}

/// The watchlist requests of one session, keyed by their push ref.
#[derive(Default)]
pub(crate) struct WatchlistRequests {
    pending: HashMap<String, PendingRequest>,
    /// Refs that expired: their late replies are dropped.
    expired: ExpiredRefs,
    sent: u64,
    applied: u64,
    /// A dropped connection lost a request, and the status bar does not
    /// say it yet.
    unreported_loss: bool,
}

impl WatchlistRequests {
    /// Tracks a new request. At the limit, the oldest request ends as a
    /// timeout, and the result is `true`.
    pub(crate) fn track(&mut self, message_ref: String, deadline: Instant, now: Instant) -> bool {
        let mut ended = false;
        if self.pending.len() >= PENDING_REF_LIMIT {
            let oldest = self
                .pending
                .iter()
                .min_by_key(|(_, request)| request.order)
                .map(|(message_ref, _)| message_ref.clone());
            if let Some(oldest) = oldest {
                self.pending.remove(&oldest);
                self.expired.insert(oldest, now);
                ended = true;
            }
        }
        self.sent += 1;
        self.pending.insert(
            message_ref,
            PendingRequest {
                order: self.sent,
                deadline,
            },
        );
        ended
    }

    /// Drops the request that the session could not send. Returns whether it
    /// still waited, so that each request has one report.
    pub(crate) fn fail(&mut self, message_ref: &str) -> bool {
        self.pending.remove(message_ref).is_some()
    }

    /// Reads the reply with `message_ref`. `None` when the ref is not a
    /// watchlist request.
    pub(crate) fn take_reply(
        &mut self,
        message_ref: &str,
        payload: &Value,
        now: Instant,
    ) -> Option<WatchlistReply> {
        if self.expired.take(message_ref, now) {
            return Some(WatchlistReply::Ignored);
        }
        let request = self.pending.remove(message_ref)?;
        let Some(patterns) = watch_patterns_from_reply(payload) else {
            return Some(WatchlistReply::Refused);
        };
        if request.order <= self.applied {
            return Some(WatchlistReply::Ignored);
        }
        self.applied = request.order;
        Some(WatchlistReply::Accepted(patterns))
    }

    /// When the oldest pending request expires.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.pending.values().map(|request| request.deadline).min()
    }

    /// Drops the requests whose deadline passed. Returns whether any did.
    pub(crate) fn expire(&mut self, now: Instant) -> bool {
        let due: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, request)| request.deadline <= now)
            .map(|(message_ref, _)| message_ref.clone())
            .collect();
        let any = !due.is_empty();
        for message_ref in due {
            self.pending.remove(&message_ref);
            self.expired.insert(message_ref, now);
        }
        any
    }

    /// Drops every pending request after a lost connection. Returns whether
    /// there was one.
    pub(crate) fn lose_connection(&mut self) -> bool {
        let any = !self.pending.is_empty();
        let now = Instant::now();
        for (message_ref, _) in self.pending.drain() {
            self.expired.insert(message_ref, now);
        }
        self.unreported_loss |= any;
        any
    }

    /// The session ended: no ref of it stays.
    pub(crate) fn forget_refs(&mut self) {
        self.pending.clear();
        self.expired.clear();
    }

    /// Whether a lost request still needs its status message; true once.
    pub(crate) fn take_unreported_loss(&mut self) -> bool {
        std::mem::take(&mut self.unreported_loss)
    }
}

/// Shows `failure` in the watchlist settings, or clears the message.
pub(crate) fn show_watchlist_error(ui: &slint::Weak<AppWindow>, failure: Option<WatchlistFailure>) {
    let key = failure.map_or("", WatchlistFailure::panel_key);
    let _ = ui.upgrade_in_event_loop(move |ui| ui.set_settings_watch_error(key.into()));
}

/// Shows the confirmed list of the signed-in account and unlocks its actions.
pub(crate) fn show_watch_patterns(ui: &AppWindow, patterns: Vec<String>) {
    let patterns: Vec<slint::SharedString> = patterns.into_iter().map(Into::into).collect();
    ui.set_settings_watch_patterns(Rc::new(slint::VecModel::from(patterns)).into());
    ui.set_settings_watch_loaded(true);
}

/// Drops the patterns, draft and error of the account, and locks the actions
/// until a list arrives.
pub(crate) fn reset_watch_view(ui: &AppWindow) {
    ui.set_settings_watch_loaded(false);
    ui.set_settings_watch_patterns(slint::ModelRc::default());
    ui.set_new_watch_pattern("".into());
    ui.set_settings_watch_error("".into());
}

/// Pushes a `watchlist` request on the user topic and tracks its reply.
pub(crate) fn send_watchlist_request(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    payload: Value,
) {
    let (Some(session), Some(identifier)) = (&state.conn.session, &state.conn.identifier) else {
        report_watchlist_failure(ui, WatchlistFailure::ConnectionLost);
        return;
    };
    // The session and the tracker use the same deadline.
    let now = Instant::now();
    let deadline = now + WATCHLIST_REPLY_TIMEOUT;
    let topic = format!("grappa:user:{identifier}");
    match session.send_request_until(topic, "watchlist", payload, deadline) {
        Ok(message_ref) => {
            if state.prefs.watchlist.track(message_ref, deadline, now) {
                report_no_reply(ui);
            }
        }
        Err(_) => report_watchlist_failure(ui, WatchlistFailure::ConnectionLost),
    }
}

fn report_no_reply(ui: &slint::Weak<AppWindow>) {
    persistence::log_line("watchlist request got no reply in time");
    report_watchlist_failure(ui, WatchlistFailure::NoReply);
}

/// Shows `failure` in the watchlist settings and in the status bar.
fn report_watchlist_failure(ui: &slint::Weak<AppWindow>, failure: WatchlistFailure) {
    show_watchlist_error(ui, Some(failure));
    let status = match failure {
        WatchlistFailure::NoReply => "watchlist-no-reply",
        // A refusal comes in a reply, which `handle_frame` reports.
        WatchlistFailure::ConnectionLost | WatchlistFailure::Refused => "watchlist-connection-lost",
    };
    let _ = ui.upgrade_in_event_loop(move |ui| ui.set_status_kind(status.into()));
}

/// The session could not send the request `message_ref`. A ref of another
/// command changes nothing.
pub(crate) fn fail_watchlist_request(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    message_ref: &str,
    failure: CommandFailure,
) {
    if !state.prefs.watchlist.fail(message_ref) {
        return;
    }
    persistence::log_line(&format!("watchlist request not sent: {failure:?}"));
    let failure = match failure {
        CommandFailure::Expired => WatchlistFailure::NoReply,
        CommandFailure::NotConnected | CommandFailure::NotJoined | CommandFailure::SendFailed => {
            WatchlistFailure::ConnectionLost
        }
    };
    report_watchlist_failure(ui, failure);
}

/// Reports the requests that got no reply in time.
pub(crate) fn expire_watchlist_requests(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    now: Instant,
) {
    if state.prefs.watchlist.expire(now) {
        report_no_reply(ui);
    }
}

/// Gives up the pending requests when the socket drops. The status bar keeps
/// the reconnect message; `report_lost_watchlist_requests` follows it.
pub(crate) fn lose_watchlist_requests(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    if state.prefs.watchlist.lose_connection() {
        persistence::log_line("watchlist request lost with the connection");
        show_watchlist_error(ui, Some(WatchlistFailure::ConnectionLost));
    }
}

/// After a reconnect, says in the status bar that a request was lost.
pub(crate) fn report_lost_watchlist_requests(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    if state.prefs.watchlist.take_unreported_loss() {
        let _ = ui.upgrade_in_event_loop(|ui| {
            // The status change handler can miss the "signed-in" value set
            // just before, so clear the connection indicator here too.
            ui.set_connection_status_kind("".into());
            ui.set_status_kind("watchlist-connection-lost".into());
        });
    }
}

#[cfg(test)]
mod tests {
    use cordiale_core::phoenix::PhoenixMessage;
    use cordiale_core::session::SessionEvent;
    use cordiale_core::slash::SlashCommand;
    use futures_util::{SinkExt, StreamExt};
    use tokio::sync::mpsc;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
    use tokio_tungstenite::tungstenite::http::HeaderValue;
    use tokio_tungstenite::tungstenite::Message;

    use super::super::expired_refs::{EXPIRED_REF_LIMIT, EXPIRED_REF_TTL};
    use super::*;

    /// What the mock server sees.
    struct Server {
        /// The payload of each `watchlist` push.
        pushes: mpsc::UnboundedReceiver<Value>,
        /// Closes the current connection.
        close: mpsc::UnboundedSender<()>,
        events: mpsc::UnboundedReceiver<SessionEvent>,
    }

    /// A mock Grappa that acknowledges every join and reports each
    /// `watchlist` push. It gives no reply to the push.
    async fn mock_server(
        listener: tokio::net::TcpListener,
        pushes: mpsc::UnboundedSender<Value>,
        mut close: mpsc::UnboundedReceiver<()>,
    ) {
        loop {
            let (stream, _) = listener.accept().await.expect("accept");
            #[allow(clippy::result_large_err)]
            let select_phoenix =
                |_request: &Request, mut response: Response| -> Result<Response, ErrorResponse> {
                    response.headers_mut().insert(
                        "sec-websocket-protocol",
                        HeaderValue::from_static("phoenix"),
                    );
                    Ok(response)
                };
            let mut socket = tokio_tungstenite::accept_hdr_async(stream, select_phoenix)
                .await
                .expect("handshake");
            loop {
                let message = tokio::select! {
                    // A dropped sender keeps the connection open.
                    Some(()) = close.recv() => break,
                    message = socket.next() => message,
                };
                let Some(Ok(Message::Text(text))) = message else {
                    break;
                };
                let frame = PhoenixMessage::from_json(text.as_str()).expect("frame");
                if frame.event == "watchlist" {
                    let _ = pushes.send(frame.payload);
                    continue;
                }
                if frame.event != "phx_join" {
                    continue;
                }
                let reply = PhoenixMessage {
                    join_ref: frame.join_ref,
                    message_ref: frame.message_ref,
                    topic: frame.topic,
                    event: "phx_reply".to_string(),
                    payload: serde_json::json!({"status": "ok", "response": {}}),
                };
                let _ = socket
                    .send(Message::from(reply.to_json().expect("json")))
                    .await;
            }
        }
    }

    /// Reads the session events up to the first one that `wanted` accepts.
    fn wait_for(
        runtime: &tokio::runtime::Runtime,
        server: &mut Server,
        wanted: fn(&SessionEvent) -> bool,
    ) {
        runtime.block_on(async {
            loop {
                let event = tokio::time::timeout(Duration::from_secs(10), server.events.recv())
                    .await
                    .expect("a session event in time")
                    .expect("the session is open");
                if wanted(&event) {
                    break;
                }
            }
        });
    }

    fn next_push(runtime: &tokio::runtime::Runtime, server: &mut Server) -> Value {
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), server.pushes.recv())
                .await
                .expect("a push in time")
                .expect("server alive")
        })
    }

    /// A state with the patterns `["old"]` and a connected session. The
    /// session task and the server run only inside `block_on`.
    fn watch_server_state() -> (tokio::runtime::Runtime, WorkerState, Server) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let (pushes_tx, pushes) = mpsc::unbounded_channel();
        let (close, close_rx) = mpsc::unbounded_channel();
        let (handle, events) = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let url = format!(
                "ws://{}/socket/websocket",
                listener.local_addr().expect("address")
            );
            tokio::spawn(mock_server(listener, pushes_tx, close_rx));
            spawn_session(url, "test-token".to_string(), "alice".to_string())
        });
        let mut server = Server {
            pushes,
            close,
            events,
        };
        wait_for(&runtime, &mut server, |event| {
            matches!(event, SessionEvent::Connected { .. })
        });
        let mut state = WorkerState::new();
        state.conn.client = Some(GrappaClient::new("http://127.0.0.1:1"));
        state.conn.token = Some("test-token".to_string());
        state.conn.identifier = Some("alice".to_string());
        state.conn.session = Some(handle);
        state.prefs.watch_patterns = vec!["old".to_string()];
        (runtime, state, server)
    }

    /// Like `watch_server_state`, for a test that does not use the server.
    fn watch_state() -> (tokio::runtime::Runtime, WorkerState) {
        let (runtime, state, _server) = watch_server_state();
        (runtime, state)
    }

    fn ok(patterns: &[&str]) -> Value {
        serde_json::json!({"status": "ok", "response": {"patterns": patterns}})
    }

    fn refused() -> Value {
        serde_json::json!({"status": "error", "response": {"error": "save_failed"}})
    }

    /// Delivers the reply to the push with `message_ref`. The first tracked
    /// ref of a session is `t1`.
    fn reply(
        runtime: &tokio::runtime::Runtime,
        state: &mut WorkerState,
        message_ref: &str,
        payload: Value,
    ) {
        let ui = slint::Weak::<AppWindow>::default();
        let frame = PhoenixMessage {
            join_ref: Some("1".to_string()),
            message_ref: Some(message_ref.to_string()),
            topic: "grappa:user:alice".to_string(),
            event: "phx_reply".to_string(),
            payload,
        };
        runtime.block_on(handle_frame(state, &ui, frame));
    }

    #[test]
    fn an_add_changes_the_list_only_with_the_reply() {
        let (runtime, mut state) = watch_state();
        let ui = slint::Weak::<AppWindow>::default();
        run_watch_pattern_add(&mut state, &ui, "rust".to_string());
        assert_eq!(state.prefs.watch_patterns, ["old"]);
        reply(&runtime, &mut state, "t1", ok(&["rust", "old"]));
        assert_eq!(state.prefs.watch_patterns, ["rust", "old"]);
        assert_eq!(state.prefs.watchlist.next_deadline(), None);
    }

    #[test]
    fn a_delete_changes_the_list_only_with_the_reply() {
        let (runtime, mut state) = watch_state();
        let ui = slint::Weak::<AppWindow>::default();
        run_watch_pattern_remove(&mut state, &ui, "old".to_string());
        assert_eq!(state.prefs.watch_patterns, ["old"]);
        reply(&runtime, &mut state, "t1", ok(&[]));
        assert!(state.prefs.watch_patterns.is_empty());
    }

    #[test]
    fn the_highlight_command_waits_for_the_reply() {
        let (runtime, mut state) = watch_state();
        let ui = slint::Weak::<AppWindow>::default();
        for (add, pattern) in [(true, "rust"), (false, "old")] {
            runtime.block_on(run_slash_command(
                &mut state,
                &ui,
                "libera".to_string(),
                "#rust".to_string(),
                SlashCommand::Highlight {
                    add,
                    pattern: pattern.to_string(),
                },
                "/hilight".to_string(),
            ));
        }
        assert_eq!(state.prefs.watch_patterns, ["old"]);
        reply(&runtime, &mut state, "t1", ok(&["rust", "old"]));
        reply(&runtime, &mut state, "t2", ok(&["rust"]));
        assert_eq!(state.prefs.watch_patterns, ["rust"]);
    }

    #[test]
    fn the_list_request_takes_the_server_list() {
        let (runtime, mut state) = watch_state();
        let ui = slint::Weak::<AppWindow>::default();
        request_watch_patterns(&mut state, &ui);
        reply(&runtime, &mut state, "t1", ok(&["server"]));
        assert_eq!(state.prefs.watch_patterns, ["server"]);
    }

    #[test]
    fn a_refused_change_keeps_the_list() {
        let (runtime, mut state) = watch_state();
        let ui = slint::Weak::<AppWindow>::default();
        run_watch_pattern_add(&mut state, &ui, "rust".to_string());
        run_watch_pattern_remove(&mut state, &ui, "old".to_string());
        reply(&runtime, &mut state, "t1", refused());
        reply(&runtime, &mut state, "t2", refused());
        assert_eq!(state.prefs.watch_patterns, ["old"]);
        assert_eq!(state.prefs.watchlist.next_deadline(), None);
    }

    #[test]
    fn a_missing_reply_expires_and_the_late_one_is_ignored() {
        let (runtime, mut state) = watch_state();
        let ui = slint::Weak::<AppWindow>::default();
        run_watch_pattern_add(&mut state, &ui, "rust".to_string());
        let deadline = state.prefs.watchlist.next_deadline().expect("pending");
        expire_watchlist_requests(&mut state, &ui, deadline);
        assert_eq!(state.prefs.watchlist.next_deadline(), None);
        reply(&runtime, &mut state, "t1", ok(&["rust", "old"]));
        assert_eq!(state.prefs.watch_patterns, ["old"]);
    }

    #[test]
    fn a_disconnect_drops_the_pending_requests() {
        let (runtime, mut state) = watch_state();
        let ui = slint::Weak::<AppWindow>::default();
        run_watch_pattern_add(&mut state, &ui, "rust".to_string());
        lose_watchlist_requests(&mut state, &ui);
        assert_eq!(state.prefs.watchlist.next_deadline(), None);
        assert!(state.prefs.watchlist.take_unreported_loss());
        assert!(!state.prefs.watchlist.take_unreported_loss());
        reply(&runtime, &mut state, "t1", ok(&["rust", "old"]));
        assert_eq!(state.prefs.watch_patterns, ["old"]);
    }

    /// The state of account B right after the sign-in that follows account A.
    fn second_account_state() -> (tokio::runtime::Runtime, WorkerState) {
        let (runtime, mut state) = watch_state();
        state.prefs.watch_patterns.clear();
        state.prefs.watchlist = WatchlistRequests::default();
        (runtime, state)
    }

    #[test]
    fn a_failed_list_of_the_next_account_brings_no_pattern_back() {
        let ui = slint::Weak::<AppWindow>::default();

        // A late reply of account A, for a request that B did not send.
        let (runtime, mut state) = second_account_state();
        reply(&runtime, &mut state, "t1", ok(&["alpha"]));
        assert!(state.prefs.watch_patterns.is_empty());

        // Refused.
        let (runtime, mut state) = second_account_state();
        request_watch_patterns(&mut state, &ui);
        reply(&runtime, &mut state, "t1", refused());
        assert!(state.prefs.watch_patterns.is_empty());

        // Timed out, then answered late.
        let (runtime, mut state) = second_account_state();
        request_watch_patterns(&mut state, &ui);
        let deadline = state.prefs.watchlist.next_deadline().expect("pending");
        expire_watchlist_requests(&mut state, &ui, deadline);
        reply(&runtime, &mut state, "t1", ok(&["late"]));
        assert!(state.prefs.watch_patterns.is_empty());

        // Lost with the connection.
        let (_runtime, mut state) = second_account_state();
        request_watch_patterns(&mut state, &ui);
        lose_watchlist_requests(&mut state, &ui);
        assert!(state.prefs.watch_patterns.is_empty());
    }

    #[test]
    fn a_send_failure_ends_the_request_once() {
        let (runtime, mut state) = watch_state();
        let ui = slint::Weak::<AppWindow>::default();
        run_watch_pattern_add(&mut state, &ui, "rust".to_string());
        fail_watchlist_request(&mut state, &ui, "t1", CommandFailure::SendFailed);
        assert_eq!(state.prefs.watchlist.next_deadline(), None);
        assert!(!state.prefs.watchlist.fail("t1"));
        reply(&runtime, &mut state, "t1", ok(&["rust", "old"]));
        assert_eq!(state.prefs.watch_patterns, ["old"]);
    }

    #[test]
    fn a_change_made_offline_is_not_sent_after_the_reconnect() {
        let (runtime, mut state, mut server) = watch_server_state();
        let ui = slint::Weak::<AppWindow>::default();
        server.close.send(()).expect("server alive");
        wait_for(&runtime, &mut server, |event| {
            matches!(event, SessionEvent::Disconnected { .. })
        });
        run_watch_pattern_add(&mut state, &ui, "offline".to_string());
        assert_eq!(state.prefs.watchlist.next_deadline(), None);

        // An early reconnect: a new change works, the old one does not go out.
        wait_for(&runtime, &mut server, |event| {
            matches!(event, SessionEvent::Connected { .. })
        });
        run_watch_pattern_add(&mut state, &ui, "online".to_string());
        assert_eq!(next_push(&runtime, &mut server)["pattern"], "online");
        assert!(server.pushes.try_recv().is_err());
    }

    #[test]
    fn an_older_reply_never_replaces_a_newer_list() {
        let now = Instant::now();
        let mut requests = WatchlistRequests::default();
        requests.track("t1".to_string(), now + WATCHLIST_REPLY_TIMEOUT, now);
        requests.track("t2".to_string(), now + WATCHLIST_REPLY_TIMEOUT, now);
        assert_eq!(
            requests.take_reply("t2", &ok(&["new"]), now),
            Some(WatchlistReply::Accepted(vec!["new".to_string()]))
        );
        assert_eq!(
            requests.take_reply("t1", &ok(&["old"]), now),
            Some(WatchlistReply::Ignored)
        );
        assert_eq!(requests.take_reply("t9", &ok(&[]), now), None);
    }

    #[test]
    fn thousands_of_timed_out_requests_stay_bounded() {
        let now = Instant::now();
        let mut requests = WatchlistRequests::default();
        let count = PENDING_REF_LIMIT * 16;
        for index in 0..count {
            let deadline = now + WATCHLIST_REPLY_TIMEOUT;
            let ended = requests.track(format!("t{index}"), deadline, now);
            assert_eq!(ended, index >= PENDING_REF_LIMIT);
        }
        assert_eq!(requests.pending.len(), PENDING_REF_LIMIT);
        let later = now + WATCHLIST_REPLY_TIMEOUT;
        assert!(requests.expire(later));
        assert!(!requests.expire(later));
        assert!(requests.pending.is_empty());
        assert_eq!(requests.expired.len(), EXPIRED_REF_LIMIT);

        requests.track("new".to_string(), later + WATCHLIST_REPLY_TIMEOUT, later);
        // Each ref has the same deadline, so take the refs that stayed.
        let kept = (0..count)
            .filter(|index| {
                requests.take_reply(&format!("t{index}"), &ok(&["old"]), later)
                    == Some(WatchlistReply::Ignored)
            })
            .count();
        assert_eq!(kept, EXPIRED_REF_LIMIT);
        assert!(requests.expired.is_empty());
        assert_eq!(requests.applied, 0);
        assert_eq!(requests.pending.len(), 1);
    }

    #[test]
    fn a_reply_after_the_time_limit_changes_nothing() {
        let now = Instant::now();
        let mut requests = WatchlistRequests::default();
        let later = now + WATCHLIST_REPLY_TIMEOUT;
        requests.track("t1".to_string(), later, now);
        requests.expire(later);
        assert_eq!(
            requests.take_reply("t1", &ok(&["old"]), later + EXPIRED_REF_TTL),
            None
        );
        assert!(requests.expired.is_empty());
    }

    #[test]
    fn only_the_due_requests_expire() {
        let start = Instant::now();
        let later = start + Duration::from_secs(1);
        let mut requests = WatchlistRequests::default();
        requests.track("t1".to_string(), start + WATCHLIST_REPLY_TIMEOUT, start);
        requests.track("t2".to_string(), later + WATCHLIST_REPLY_TIMEOUT, later);
        assert!(!requests.expire(start));
        assert!(requests.expire(start + WATCHLIST_REPLY_TIMEOUT));
        assert_eq!(
            requests.next_deadline(),
            Some(later + WATCHLIST_REPLY_TIMEOUT)
        );
    }
}
