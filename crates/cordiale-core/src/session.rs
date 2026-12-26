// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

//! Realtime session orchestration over `PhoenixSocket`.
//!
//! Owns one WebSocket connection for the whole app: joins the user topic,
//! sends a periodic heartbeat (standard Phoenix client convention — every
//! 30s on the dedicated `"phoenix"` topic; not Grappa-specific, and not
//! spelled out in `docs/protocol-notes.md`, which flags heartbeat/backoff
//! as undocumented — see its §6.1/§7), lets callers join and leave
//! additional topics (network/channel), and reconnects on disconnect with an
//! exponential, jittered back-off (see `crate::backoff`) that honours the
//! server's `Retry-After`, rejoining whatever was joined before.
//!
//! Runs as a plain `tokio::spawn`ed task, talking to its caller over two
//! channels, so `cordiale-ui` never has to hold the socket itself.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{interval, sleep, MissedTickBehavior};

use crate::backoff::{random_unit, Backoff};
use crate::e2e_device_routes::{InboxRow, IncomingEvent, IncomingLostEvent};
use crate::e2e_pacing::{SendBook, SendDropped};
use crate::e2e_pairing::{PairingOffer, PairingPush};
use crate::phoenix::{PhoenixMessage, RefCounter, HEARTBEAT_EVENT, HEARTBEAT_TOPIC};
use crate::websocket::{PhoenixSocket, PhoenixSocketError, WRITE_TIMEOUT};

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
/// The longest wait for the reply to a heartbeat. A connection with no reply
/// by then is treated as dead and the session reconnects.
const HEARTBEAT_REPLY_TIMEOUT: Duration = Duration::from_secs(15);
/// The longest wait for one connection attempt: TCP connect, TLS and the
/// WebSocket upgrade together. An attempt that has not finished by then
/// fails like any other connect error and goes to the reconnect back-off.
/// Slow networks need a generous value. The heartbeat timeouts do not use it.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest wait for the reply to a topic join. A join with no reply by
/// then is lost: the user topic reconnects, any other topic joins again.
const JOIN_REPLY_TIMEOUT: Duration = Duration::from_secs(15);

/// The heartbeat of one connection: the ref of the heartbeat that has no
/// reply yet, and the time it was sent. Every connection makes a new one, so
/// a late reply of an older socket never reaches it. Pure bookkeeping, so the
/// rules are testable without a socket.
#[derive(Debug, Default)]
struct HeartbeatWatch {
    pending: Option<(String, Instant)>,
}

impl HeartbeatWatch {
    /// Records a heartbeat sent at `now`. An older heartbeat that still has
    /// no reply keeps its time, so a new heartbeat never extends the wait.
    fn sent(&mut self, message_ref: Option<String>, now: Instant) {
        if self.pending.is_none() {
            if let Some(message_ref) = message_ref {
                self.pending = Some((message_ref, now));
            }
        }
    }

    /// Clears the wait when `message` is the reply to the pending heartbeat.
    fn reply(&mut self, message: &PhoenixMessage) -> bool {
        let matches = message.topic == HEARTBEAT_TOPIC
            && message.event == "phx_reply"
            && matches!(
                (&self.pending, message.message_ref.as_deref()),
                (Some((pending, _)), Some(received)) if pending == received
            );
        if matches {
            self.pending = None;
        }
        matches
    }

    /// The time after which the pending heartbeat counts as lost.
    fn deadline(&self, timeout: Duration) -> Option<Instant> {
        self.pending.as_ref().map(|(_, sent_at)| *sent_at + timeout)
    }
}

/// The joins of one connection that have no reply yet: topic to (`join_ref`
/// of the join frame, time it was sent). Every connection makes a new one, so
/// a late reply of an older socket never reaches it. Pure bookkeeping, so the
/// rules are testable without a socket.
#[derive(Debug, Default)]
struct JoinWatch {
    pending: HashMap<String, (String, Instant)>,
}

impl JoinWatch {
    /// Records a join sent at `now`. A newer join of the same topic replaces
    /// the older one, so the older reply and deadline no longer count.
    fn sent(&mut self, topic: &str, join_ref: &str, now: Instant) {
        self.pending
            .insert(topic.to_string(), (join_ref.to_string(), now));
    }

    /// Clears the wait when `message` is the reply to the pending join of its
    /// topic. A reply with another ref is stale and changes nothing.
    fn reply(&mut self, message: &PhoenixMessage) -> bool {
        let matches = message.event == "phx_reply"
            && matches!(
                (self.pending.get(&message.topic), message.message_ref.as_deref()),
                (Some((pending, _)), Some(received)) if pending == received
            );
        if matches {
            self.pending.remove(&message.topic);
        }
        matches
    }

    /// The topic is left, lost or ended: its join no longer has a deadline.
    fn cancel(&mut self, topic: &str) {
        self.pending.remove(topic);
    }

    /// The time after which the first pending join counts as lost.
    fn deadline(&self, timeout: Duration) -> Option<Instant> {
        self.pending
            .values()
            .map(|(_, sent_at)| *sent_at + timeout)
            .min()
    }

    /// Removes and returns the (topic, `join_ref`) of every join whose
    /// deadline has passed.
    fn take_expired(&mut self, now: Instant, timeout: Duration) -> Vec<(String, String)> {
        let expired: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, (_, sent_at))| *sent_at + timeout <= now)
            .map(|(topic, _)| topic.clone())
            .collect();
        expired
            .into_iter()
            .filter_map(|topic| {
                self.pending
                    .remove(&topic)
                    .map(|(join_ref, _)| (topic, join_ref))
            })
            .collect()
    }
}

/// Heartbeat timing of a session.
#[derive(Debug, Clone, Copy)]
struct HeartbeatTiming {
    interval: Duration,
    reply_timeout: Duration,
    connect_timeout: Duration,
    join_timeout: Duration,
    /// The longest wait for one write to the socket.
    write_timeout: Duration,
}

impl Default for HeartbeatTiming {
    fn default() -> Self {
        Self {
            interval: HEARTBEAT_INTERVAL,
            reply_timeout: HEARTBEAT_REPLY_TIMEOUT,
            connect_timeout: CONNECT_TIMEOUT,
            join_timeout: JOIN_REPLY_TIMEOUT,
            write_timeout: WRITE_TIMEOUT,
        }
    }
}

/// How often a foreground report is repeated. Grappa stops trusting a
/// `visible` report after about 60 s, so this has to stay at or under half
/// of that.
const VISIBILITY_RESEND_INTERVAL: Duration = Duration::from_secs(30);

/// A request the UI side can make of the running session.
#[derive(Debug)]
pub enum SessionCommand {
    /// Joins a topic (network or channel), optionally muting join/part/quit
    /// presence noise for it (see `docs/protocol-notes.md` §2).
    JoinTopic {
        topic: String,
        presence: bool,
    },
    /// Leaves a topic previously joined by this session. The current
    /// `join_ref` is attached to the `phx_leave` frame, and the topic is
    /// removed from the reconnect set.
    LeaveTopic {
        topic: String,
    },
    /// Sends an arbitrary `GrappaChannel` command (e.g. `/links`, `whois`)
    /// on a topic the session has already joined. `topic` is the caller's
    /// responsibility to get right — this layer doesn't validate it.
    Send {
        topic: String,
        event: String,
        payload: serde_json::Value,
        /// A ref chosen by the caller to recognise the reply, or `None` for
        /// the session's own counter.
        message_ref: Option<String>,
    },
    /// A command that is owed a reply. It goes out on the connection it was
    /// made for, or not at all: `SessionEvent::CommandFailed` tells why.
    Request {
        topic: String,
        event: String,
        payload: serde_json::Value,
        message_ref: String,
        /// The number of the connection that was up when it was made.
        connection: u64,
        /// The command does not go out at or after this time.
        deadline: Option<Instant>,
    },
    /// The window went to (or left) the foreground. Reported to Grappa on the
    /// user topic, and repeated while it stays in the foreground.
    SetForeground(bool),
    /// Tells Grappa this client is leaving, then ends the session. `flushed`
    /// fires once the hint has been written to the socket (or is dropped
    /// when there was nothing to write).
    Close {
        flushed: oneshot::Sender<()>,
    },
    Shutdown,
}

/// Why a command that is owed a reply did not go out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandFailure {
    /// No connection has the user topic joined, or the connection that the
    /// command was made for is gone.
    NotConnected,
    /// The session has not joined the topic of the command.
    NotJoined,
    /// The socket did not take the frame.
    SendFailed,
    /// The deadline of the command passed before the session could write it.
    Expired,
}

/// A topic the caller wants joined. It stays until a leave, a close of the
/// topic, a permanent refusal or the end of the session.
#[derive(Debug, Clone)]
struct JoinedTopic {
    /// The ref of the join written for this topic. `None` while the write
    /// failed: the topic is pending, and the next connection joins it.
    join_ref: Option<String>,
    presence: bool,
}

/// Something the running session wants the UI side to know about.
/// `Disconnected` and `Reconnecting` carry in `retry_in` how long the session
/// waits before it connects again.
#[derive(Debug, Clone)]
pub enum SessionEvent {
    /// The user-topic join succeeded; echoes `protocol_version` again per
    /// the documented handshake.
    Connected {
        protocol_version: Option<u32>,
    },
    /// Any frame Cordiale doesn't already interpret at this layer — the
    /// caller matches on `frame.event`/`frame.topic`, ignoring what it
    /// doesn't recognize (see `docs/protocol-notes.md` §3).
    Frame(PhoenixMessage),
    /// The command that `send_request` gave this ref did not go out. The
    /// session does not send it again.
    CommandFailed {
        message_ref: String,
        failure: CommandFailure,
    },
    /// `reason` is a `Debug`-formatted underlying error where one exists
    /// (a closed/errored socket) — empty for a clean close. Never shown
    /// to the user directly, only logged, so it doesn't need to be
    /// translated or pretty.
    Disconnected {
        reason: String,
        retry_in: Duration,
    },
    Reconnecting {
        reason: String,
        retry_in: Duration,
    },
    /// Terminal: Grappa refused the user-topic join for good (`forbidden`,
    /// `unknown_topic`): retrying with the same topic can't succeed, so the
    /// session has stopped.
    JoinRefused {
        reason: String,
    },
    /// Terminal: the WebSocket upgrade was refused with 401/403, so the
    /// bearer is missing, invalid or revoked. The session has stopped and
    /// will not retry with that bearer.
    AuthRejected {
        reason: String,
    },
    /// Terminal: the TLS handshake failed on the server's certificate (not
    /// trusted by this machine's store, expired, wrong name, ...). The REST
    /// calls use the same trust, so retrying can't help until the store or
    /// the server changes: the session has stopped. `reason` is the short
    /// cause (e.g. `invalid peer certificate: UnknownIssuer`).
    CertificateRejected {
        reason: String,
    },
    /// Terminal: the WebSocket upgrade was refused with 426, the server's
    /// `client_proto` floor is above what this build declares. The session
    /// has stopped: only an updated Cordiale can connect.
    UpgradeRequired {
        protocol_version: Option<u32>,
        min_protocol_version: Option<u32>,
    },
}

/// A handle to a running session: send commands, nothing else. Drop it (or
/// call `shutdown`) to end the session.
pub struct SessionHandle {
    commands: mpsc::UnboundedSender<SessionCommand>,
    /// Observed during the reconnect back-off too, where the command queue
    /// isn't read; dropping the handle also stops the session.
    shutdown: watch::Sender<bool>,
    /// Source of caller-visible refs for `send_tracked_command`; prefixed so
    /// they never collide with the session's numeric refs.
    tracked_refs: Arc<AtomicU64>,
    /// The number of the connection with a joined user topic, or zero.
    live_connection: Arc<AtomicU64>,
}

impl SessionHandle {
    pub fn join_topic(&self, topic: impl Into<String>, presence: bool) {
        let _ = self.commands.send(SessionCommand::JoinTopic {
            topic: topic.into(),
            presence,
        });
    }

    pub fn leave_topic(&self, topic: impl Into<String>) {
        let _ = self.commands.send(SessionCommand::LeaveTopic {
            topic: topic.into(),
        });
    }

    /// Sends an arbitrary `GrappaChannel` command on `topic` (must already
    /// be joined). Fire-and-forget: the reply, if any, arrives as a
    /// `SessionEvent::Frame` the caller matches on its `event` field.
    pub fn send_command(
        &self,
        topic: impl Into<String>,
        event: impl Into<String>,
        payload: serde_json::Value,
    ) {
        let _ = self.commands.send(SessionCommand::Send {
            topic: topic.into(),
            event: event.into(),
            payload,
            message_ref: None,
        });
    }

    /// Like `send_command`, but returns the ref the push goes out with, so
    /// the caller can pick its `phx_reply` out of the frame stream (for
    /// verbs whose reply carries the answer, like `resolve_userhost`).
    pub fn send_tracked_command(
        &self,
        topic: impl Into<String>,
        event: impl Into<String>,
        payload: serde_json::Value,
    ) -> String {
        let message_ref = tracked_ref(&self.tracked_refs);
        let _ = self.commands.send(SessionCommand::Send {
            topic: topic.into(),
            event: event.into(),
            payload,
            message_ref: Some(message_ref.clone()),
        });
        message_ref
    }

    /// Like `send_tracked_command`, for a command that must not go out late.
    /// Without a connection it fails at once. A command that cannot go out
    /// afterwards gives `SessionEvent::CommandFailed`.
    pub fn send_request(
        &self,
        topic: impl Into<String>,
        event: impl Into<String>,
        payload: serde_json::Value,
    ) -> Result<String, CommandFailure> {
        self.push_request(topic.into(), event.into(), payload, None)
    }

    /// Like `send_request`, for a command that is also useless after
    /// `deadline`: the session does not write it then.
    pub fn send_request_until(
        &self,
        topic: impl Into<String>,
        event: impl Into<String>,
        payload: serde_json::Value,
        deadline: Instant,
    ) -> Result<String, CommandFailure> {
        self.push_request(topic.into(), event.into(), payload, Some(deadline))
    }

    fn push_request(
        &self,
        topic: String,
        event: String,
        payload: serde_json::Value,
        deadline: Option<Instant>,
    ) -> Result<String, CommandFailure> {
        let connection = self.live_connection.load(Ordering::SeqCst);
        if connection == 0 {
            return Err(CommandFailure::NotConnected);
        }
        let message_ref = tracked_ref(&self.tracked_refs);
        self.commands
            .send(SessionCommand::Request {
                topic,
                event,
                payload,
                message_ref: message_ref.clone(),
                connection,
                deadline,
            })
            .map_err(|_| CommandFailure::NotConnected)?;
        Ok(message_ref)
    }

    /// Reports whether the window is in the foreground. Grappa starts every
    /// new socket as "hidden", so the session resends the current value on
    /// its own after each join of the user topic.
    pub fn set_foreground(&self, foreground: bool) {
        let _ = self
            .commands
            .send(SessionCommand::SetForeground(foreground));
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
        let _ = self.commands.send(SessionCommand::Shutdown);
    }

    /// Like `shutdown`, but first tells Grappa the client is leaving, so it
    /// doesn't wait out the visibility timeout before auto-away. The returned
    /// receiver resolves once the hint is written (or the session is gone),
    /// for a caller that is about to exit the process.
    pub fn close(&self) -> oneshot::Receiver<()> {
        let (flushed, done) = oneshot::channel();
        let _ = self.shutdown.send(true);
        let _ = self.commands.send(SessionCommand::Close { flushed });
        done
    }
}

/// Route one session frame into the local E2E send book. Call it for every
/// `SessionEvent::Frame`. Return the drop event when the frame is an
/// `e2e_send_dropped` that changed a send; any other frame, an unknown send
/// and a repeated event return `None` and change nothing.
pub fn route_e2e_send_dropped(book: &mut SendBook, frame: &PhoenixMessage) -> Option<SendDropped> {
    book.apply_payload(&frame.payload)
}

/// Read one session frame as an `e2e_message` row. Call it for every
/// `SessionEvent::Frame`, then give the row to the E2E engine. Any other
/// frame, and a row that does not read, return `None`. `server_protocol` is
/// the version of the server, which sets whether `own` is allowed.
pub fn route_e2e_message(frame: &PhoenixMessage, server_protocol: Option<u32>) -> Option<InboxRow> {
    if frame.payload.get("kind")?.as_str()? != "e2e_message" {
        return None;
    }
    InboxRow::from_value(&frame.payload, server_protocol).ok()
}

/// Read one session frame as an `e2e_incoming` event (protocol 59). Any other
/// frame, and an event that does not read, return `None`.
pub fn route_e2e_incoming(frame: &PhoenixMessage) -> Option<IncomingEvent> {
    if frame.payload.get("kind")?.as_str()? != "e2e_incoming" {
        return None;
    }
    IncomingEvent::from_value(&frame.payload).ok()
}

/// Read one session frame as an `e2e_incoming_lost` event (protocol 59). Any
/// other frame, and an event that does not read, return `None`.
pub fn route_e2e_incoming_lost(frame: &PhoenixMessage) -> Option<IncomingLostEvent> {
    if frame.payload.get("kind")?.as_str()? != "e2e_incoming_lost" {
        return None;
    }
    IncomingLostEvent::from_value(&frame.payload).ok()
}

/// Read one session frame as a pairing event (`e2e_pairing_message` or
/// `e2e_pairing_closed`). Call it for every `SessionEvent::Frame`. The event
/// has no payload: the client fetches the messages after its last sequence.
/// Any other frame, and a frame of the wrong shape, return `None`. A pairing
/// frame is never a chat line.
pub fn route_e2e_pairing(frame: &PhoenixMessage) -> Option<PairingPush> {
    PairingPush::from_value(&frame.payload)
}

/// Read one session frame as a pairing offer (`e2e_pairing_offered`, protocol
/// 55). The caller checks that the frame came on the own user topic. Any other
/// frame, and a frame of the wrong shape, return `None`. An offer is never a
/// chat line.
pub fn route_e2e_pairing_offer(frame: &PhoenixMessage) -> Option<PairingOffer> {
    PairingOffer::from_value(&frame.payload)
}

/// Starts a session: connects, joins `grappa:user:{user}`, and spawns the
/// task that keeps it alive. Returns immediately — connection failures
/// show up as `SessionEvent`s on the returned receiver, not as an `Err`
/// here, since the task keeps retrying.
pub fn spawn_session(
    ws_url: String,
    token: String,
    user: String,
) -> (SessionHandle, mpsc::UnboundedReceiver<SessionEvent>) {
    spawn_session_timed(ws_url, token, user, HeartbeatTiming::default())
}

fn spawn_session_timed(
    ws_url: String,
    token: String,
    user: String,
    timing: HeartbeatTiming,
) -> (SessionHandle, mpsc::UnboundedReceiver<SessionEvent>) {
    let (command_tx, command_rx) = mpsc::unbounded_channel();
    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let live_connection = Arc::new(AtomicU64::new(0));

    tokio::spawn(run_session(
        Endpoint {
            ws_url,
            token,
            user,
        },
        live_connection.clone(),
        command_rx,
        event_tx,
        shutdown_rx,
        timing,
    ));

    (
        SessionHandle {
            commands: command_tx,
            shutdown: shutdown_tx,
            tracked_refs: Arc::new(AtomicU64::new(0)),
            live_connection,
        },
        event_rx,
    )
}

/// The next caller-visible ref: `t1`, `t2`, ...
fn tracked_ref(counter: &AtomicU64) -> String {
    format!("t{}", counter.fetch_add(1, Ordering::Relaxed) + 1)
}

/// Waits out the reconnect delay. Returns `false` when the session was shut
/// down, or its handle dropped, in the meantime: no further reconnect then.
async fn wait_before_reconnect(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return false;
    }
    let stopped = tokio::select! {
        _ = sleep(delay) => false,
        _ = shutdown.changed() => true,
    };
    !stopped && !*shutdown.borrow()
}

/// Runs one connection attempt with a deadline. The attempt future is dropped
/// on timeout or shutdown, which closes the pending socket. Returns `None`
/// when the session was shut down, or its handle dropped, during the attempt.
async fn connect_bounded(
    ws_url: &str,
    token: &str,
    deadline: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<Result<PhoenixSocket, PhoenixSocketError>> {
    if *shutdown.borrow() {
        return None;
    }
    tokio::select! {
        result = tokio::time::timeout(deadline, PhoenixSocket::connect(ws_url, token)) => {
            Some(result.unwrap_or_else(|_| {
                Err(PhoenixSocketError::Connect(
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "connection attempt timed out",
                    )
                    .into(),
                ))
            }))
        }
        _ = shutdown.changed() => None,
    }
}

/// How long the last connection stayed joined: zero when it never got that
/// far.
fn uptime(joined_at: Option<Instant>) -> Duration {
    joined_at.map_or(Duration::ZERO, |at| at.elapsed())
}

/// What the session knows about the window's foreground state, and whether
/// Grappa can be told about it yet (the user topic is joined). Pure
/// bookkeeping: each method answers with the value to report, if any, so the
/// timing rules are testable without a socket.
#[derive(Debug, Default)]
struct Presence {
    foreground: bool,
    user_topic_joined: bool,
}

impl Presence {
    /// The report owed after a change: only when the value actually changed
    /// and the topic is joined (the join reports the current value anyway).
    fn set_foreground(&mut self, foreground: bool) -> Option<bool> {
        if self.foreground == foreground {
            return None;
        }
        self.foreground = foreground;
        self.user_topic_joined.then_some(foreground)
    }

    /// The user-topic join was acknowledged. Returns the value to report at
    /// once, since a new socket starts out hidden on the server.
    fn topic_joined(&mut self) -> bool {
        self.user_topic_joined = true;
        self.foreground
    }

    /// The socket is gone; nothing can be reported until the next join.
    fn topic_lost(&mut self) {
        self.user_topic_joined = false;
    }

    /// The periodic refresh. Only a foreground window needs one: a hidden
    /// report doesn't go stale in a way that matters.
    fn resend(&self) -> Option<bool> {
        (self.user_topic_joined && self.foreground).then_some(true)
    }
}

/// First wait before a topic is joined again after a `phx_error`.
const REJOIN_BASE_DELAY: Duration = Duration::from_secs(1);
/// The wait never grows past this.
const REJOIN_MAX_DELAY: Duration = Duration::from_secs(30);
/// A topic that stayed joined this long starts its rejoin wait over.
const REJOIN_STABLE_AFTER: Duration = Duration::from_secs(60);

/// The wait before the `attempt`-th rejoin (zero based): doubles from
/// `REJOIN_BASE_DELAY` and stops at `REJOIN_MAX_DELAY`.
fn rejoin_delay(attempt: u32) -> Duration {
    REJOIN_BASE_DELAY
        .saturating_mul(2u32.saturating_pow(attempt.min(16)))
        .min(REJOIN_MAX_DELAY)
}

/// Topics that got a `phx_error` and wait for a new join, with a bounded,
/// growing delay for each. Pure bookkeeping, so the timing rules are
/// testable without a socket.
#[derive(Debug, Default)]
struct RejoinBook {
    /// Topic to (due time, presence flag).
    pending: HashMap<String, (Instant, bool)>,
    /// Topic to (failed attempts in a row, time of the last schedule).
    history: HashMap<String, (u32, Instant)>,
    /// Topic to (`join_ref` of the rejoin sent, presence flag), until the
    /// server answers it.
    awaiting: HashMap<String, (String, bool)>,
}

impl RejoinBook {
    /// Plans a new join for `topic` and returns the wait.
    fn schedule(&mut self, topic: &str, presence: bool, now: Instant) -> Duration {
        let attempts = match self.history.get(topic) {
            Some(&(attempts, last))
                if now.saturating_duration_since(last) < REJOIN_STABLE_AFTER =>
            {
                attempts
            }
            _ => 0,
        };
        let delay = rejoin_delay(attempts);
        self.awaiting.remove(topic);
        self.history
            .insert(topic.to_string(), (attempts.saturating_add(1), now));
        self.pending
            .insert(topic.to_string(), (now + delay, presence));
        delay
    }

    fn next_due(&self) -> Option<Instant> {
        self.pending.values().map(|(due, _)| *due).min()
    }

    /// Removes and returns the topics whose wait is over.
    fn take_due(&mut self, now: Instant) -> Vec<(String, bool)> {
        let due: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, (at, _))| *at <= now)
            .map(|(topic, _)| topic.clone())
            .collect();
        due.into_iter()
            .filter_map(|topic| {
                self.pending
                    .remove(&topic)
                    .map(|(_, presence)| (topic, presence))
            })
            .collect()
    }

    /// A rejoin frame went out with `join_ref`: its reply is still to come.
    fn sent(&mut self, topic: &str, join_ref: &str, presence: bool) {
        self.awaiting
            .insert(topic.to_string(), (join_ref.to_string(), presence));
    }

    /// Takes the open rejoin of `topic` when `message_ref` is the ref of its
    /// join frame. Returns the presence flag of that join. A reply with any
    /// other ref is not the answer to the rejoin and returns `None`.
    fn take_reply(&mut self, topic: &str, message_ref: &str) -> Option<bool> {
        match self.awaiting.get(topic) {
            Some((join_ref, _)) if join_ref == message_ref => {
                self.awaiting.remove(topic).map(|(_, presence)| presence)
            }
            _ => None,
        }
    }

    /// The topic is left on purpose or joined again by the caller.
    fn cancel(&mut self, topic: &str) {
        self.pending.remove(topic);
        self.awaiting.remove(topic);
    }

    /// Removes every waiting topic, for a new connection that joins them all.
    fn drain(&mut self) -> Vec<(String, bool)> {
        // The refs of the next connection start again: an old one could match.
        self.awaiting.clear();
        self.pending
            .drain()
            .map(|(topic, (_, presence))| (topic, presence))
            .collect()
    }
}

/// What a topic-level `phx_error` or `phx_close` frame asks of the session.
#[derive(Debug, PartialEq, Eq)]
enum TopicEnd {
    /// The channel process crashed: join the topic again.
    Error,
    /// The channel closed on purpose: do not join it again.
    Close,
}

/// Reads a topic-level end frame for a topic the session has joined. A frame
/// of an older join (its `join_ref` differs) is stale and returns `None`.
fn topic_end(message: &PhoenixMessage, joined: &HashMap<String, JoinedTopic>) -> Option<TopicEnd> {
    let end = match message.event.as_str() {
        "phx_error" => TopicEnd::Error,
        "phx_close" => TopicEnd::Close,
        _ => return None,
    };
    // A pending topic has no join that a frame can end.
    let current = joined.get(&message.topic)?.join_ref.as_deref()?;
    match message.join_ref.as_deref() {
        Some(join_ref) if join_ref != current => None,
        _ => Some(end),
    }
}

fn visibility_message(
    user_topic: &str,
    join_ref: &str,
    visible: bool,
    refs: &mut RefCounter,
) -> PhoenixMessage {
    PhoenixMessage {
        join_ref: Some(join_ref.to_string()),
        message_ref: Some(refs.next_ref()),
        topic: user_topic.to_string(),
        event: "visibility".to_string(),
        // Strictly a boolean: Grappa answers anything else `invalid_payload`.
        payload: serde_json::json!({ "visible": visible }),
    }
}

fn client_closing_message(
    user_topic: &str,
    join_ref: &str,
    refs: &mut RefCounter,
) -> PhoenixMessage {
    PhoenixMessage {
        join_ref: Some(join_ref.to_string()),
        message_ref: Some(refs.next_ref()),
        topic: user_topic.to_string(),
        event: "client_closing".to_string(),
        payload: serde_json::json!({}),
    }
}

/// Where a session connects, and as whom.
struct Endpoint {
    ws_url: String,
    token: String,
    user: String,
}

async fn run_session(
    endpoint: Endpoint,
    // Shared with the handle: the number of the connection with a joined
    // user topic, or zero while there is none.
    live_connection: Arc<AtomicU64>,
    mut commands: mpsc::UnboundedReceiver<SessionCommand>,
    events: mpsc::UnboundedSender<SessionEvent>,
    mut shutdown: watch::Receiver<bool>,
    timing: HeartbeatTiming,
) {
    let Endpoint {
        ws_url,
        token,
        user,
    } = endpoint;
    let user_topic = format!("grappa:user:{user}");
    // Every wanted topic, including the user topic itself, with the
    // `join_ref` of its join — required on any subsequent command frame
    // for that topic, and replaced by a fresh ref on every reconnect (see
    // `SessionCommand::Send`'s doc comment).
    let mut joined_topics: HashMap<String, JoinedTopic> = HashMap::new();
    // Outlives reconnects: the window's state doesn't change because the
    // socket did.
    let mut presence = Presence::default();
    // Grows with every attempt that fails; a connection that stays joined
    // long enough starts it over.
    let mut backoff = Backoff::default();
    // Topics that got a `phx_error` and wait for a new join.
    let mut rejoins = RejoinBook::default();
    // The number of the current connection.
    let mut connection: u64 = 0;

    'reconnect: loop {
        if *shutdown.borrow() {
            return;
        }
        presence.topic_lost();
        connection += 1;
        // A new connection joins every topic anyway: hand the waiting ones
        // back to the set it rejoins.
        for (topic, topic_presence) in rejoins.drain() {
            joined_topics.insert(
                topic,
                JoinedTopic {
                    join_ref: None,
                    presence: topic_presence,
                },
            );
        }
        // Set once the user topic is joined: the back-off only resets for a
        // connection that stayed up, not for one that was dropped right after
        // the handshake.
        let mut joined_at: Option<Instant> = None;
        let attempt = connect_bounded(&ws_url, &token, timing.connect_timeout, &mut shutdown).await;
        let Some(attempt) = attempt else {
            return;
        };
        let mut socket = match attempt {
            Ok(socket) => socket,
            Err(err) if err.is_auth_rejection() => {
                let _ = events.send(SessionEvent::AuthRejected {
                    reason: format!("connect refused: {err}"),
                });
                return;
            }
            Err(err) => {
                if let Some(cause) = err.certificate_error() {
                    let _ = events.send(SessionEvent::CertificateRejected {
                        reason: cause.to_string(),
                    });
                    return;
                }
                if let Some(refusal) = err.upgrade_required() {
                    let _ = events.send(SessionEvent::UpgradeRequired {
                        protocol_version: refusal.protocol_version,
                        min_protocol_version: refusal.min_protocol_version,
                    });
                    return;
                }
                let retry_in = backoff.next_delay(
                    Duration::ZERO,
                    err.retry_after(SystemTime::now()),
                    random_unit(),
                );
                let _ = events.send(SessionEvent::Reconnecting {
                    reason: format!("connect failed: {err}"),
                    retry_in,
                });
                if !wait_before_reconnect(retry_in, &mut shutdown).await {
                    return;
                }
                continue 'reconnect;
            }
        };

        // A write that does not finish in time, or a waiting write that
        // shutdown ends, breaks the socket: the read branch then reports one
        // failure and the loop reconnects. A command is never sent again on
        // the new connection. A write that shutdown refuses before it starts
        // leaves the socket usable, so the closing frame can still go out.
        socket.set_write_timeout(timing.write_timeout);
        socket.set_shutdown(shutdown.clone());

        let mut refs = RefCounter::new();
        let mut join_watch = JoinWatch::default();

        let mut user_join_ref = match join(&mut socket, &mut refs, &user_topic, true).await {
            Ok(join_ref) => join_ref,
            Err(err) => {
                let retry_in = backoff.next_delay(Duration::ZERO, None, random_unit());
                let _ = events.send(SessionEvent::Reconnecting {
                    reason: format!("user topic join failed: {err}"),
                    retry_in,
                });
                if !wait_before_reconnect(retry_in, &mut shutdown).await {
                    return;
                }
                continue 'reconnect;
            }
        };
        join_watch.sent(&user_topic, &user_join_ref, Instant::now());
        joined_topics.insert(
            user_topic.clone(),
            JoinedTopic {
                join_ref: Some(user_join_ref.clone()),
                presence: true,
            },
        );

        join_wanted_topics(
            &mut socket,
            &mut refs,
            &mut join_watch,
            &mut joined_topics,
            &user_topic,
        )
        .await;

        let mut heartbeat = interval(timing.interval);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut heartbeat_watch = HeartbeatWatch::default();
        let mut visibility_resend = interval(VISIBILITY_RESEND_INTERVAL);
        visibility_resend.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = heartbeat.tick() => {
                    let heartbeat_msg = PhoenixMessage {
                        join_ref: None,
                        message_ref: Some(refs.next_ref()),
                        topic: HEARTBEAT_TOPIC.to_string(),
                        event: HEARTBEAT_EVENT.to_string(),
                        payload: serde_json::json!({}),
                    };
                    match socket.send(&heartbeat_msg).await {
                        Ok(()) => {
                            heartbeat_watch.sent(heartbeat_msg.message_ref.clone(), Instant::now());
                        }
                        // Shutdown came first and nothing was written: the
                        // loop goes on and reads the `Close` or `Shutdown`.
                        Err(PhoenixSocketError::WriteNotStarted) => {}
                        Err(err) => {
                            let retry_in =
                                backoff.next_delay(uptime(joined_at), None, random_unit());
                            live_connection.store(0, Ordering::SeqCst);
                            let _ = events.send(SessionEvent::Disconnected {
                                reason: format!("heartbeat send failed: {err}"),
                                retry_in,
                            });
                            if !wait_before_reconnect(retry_in, &mut shutdown).await {
                                return;
                            }
                            continue 'reconnect;
                        }
                    }
                }

                // No reply to a heartbeat in time: the path is dead even
                // though the socket is still open.
                _ = async {
                    match heartbeat_watch.deadline(timing.reply_timeout) {
                        Some(due) => tokio::time::sleep_until(due.into()).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    let retry_in = backoff.next_delay(uptime(joined_at), None, random_unit());
                    live_connection.store(0, Ordering::SeqCst);
                    let _ = events.send(SessionEvent::Disconnected {
                        reason: "heartbeat reply missing".to_string(),
                        retry_in,
                    });
                    if !wait_before_reconnect(retry_in, &mut shutdown).await {
                        return;
                    }
                    continue 'reconnect;
                }

                // No reply to a topic join in time. Only the join with the
                // matching ref counts: a newer join of the topic stays.
                _ = async {
                    match join_watch.deadline(timing.join_timeout) {
                        Some(due) => tokio::time::sleep_until(due.into()).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    for (topic, expired_ref) in
                        join_watch.take_expired(Instant::now(), timing.join_timeout)
                    {
                        let current = joined_topics
                            .get(&topic)
                            .filter(|joined| joined.join_ref.as_ref() == Some(&expired_ref))
                            .map(|joined| joined.presence);
                        let Some(topic_presence) = current else {
                            continue;
                        };
                        if topic == user_topic {
                            let retry_in =
                                backoff.next_delay(uptime(joined_at), None, random_unit());
                            live_connection.store(0, Ordering::SeqCst);
                            let _ = events.send(SessionEvent::Reconnecting {
                                reason: "user topic join reply missing".to_string(),
                                retry_in,
                            });
                            if !wait_before_reconnect(retry_in, &mut shutdown).await {
                                return;
                            }
                            continue 'reconnect;
                        }
                        // Another topic: forget the lost join and join it
                        // again with the usual rejoin delay.
                        joined_topics.remove(&topic);
                        rejoins.schedule(&topic, topic_presence, Instant::now());
                    }
                }

                _ = async {
                    match rejoins.next_due() {
                        Some(due) => tokio::time::sleep_until(due.into()).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    for (topic, topic_presence) in rejoins.take_due(Instant::now()) {
                        let sent = request_join(
                            &mut socket,
                            &mut refs,
                            &mut join_watch,
                            &mut joined_topics,
                            &topic,
                            topic_presence,
                        )
                        .await;
                        let Some(join_ref) = sent else {
                            continue;
                        };
                        if topic == user_topic {
                            user_join_ref = join_ref;
                        } else {
                            // The reply is read in the frame branch: a
                            // refusal schedules the next attempt.
                            rejoins.sent(&topic, &join_ref, topic_presence);
                        }
                    }
                }

                _ = visibility_resend.tick() => {
                    if let Some(visible) = presence.resend() {
                        let message =
                            visibility_message(&user_topic, &user_join_ref, visible, &mut refs);
                        let _ = socket.send(&message).await;
                    }
                }

                command = commands.recv() => {
                    match command {
                        None | Some(SessionCommand::Shutdown) => return,
                        Some(SessionCommand::SetForeground(foreground)) => {
                            if let Some(visible) = presence.set_foreground(foreground) {
                                let message = visibility_message(
                                    &user_topic,
                                    &user_join_ref,
                                    visible,
                                    &mut refs,
                                );
                                let _ = socket.send(&message).await;
                            }
                        }
                        Some(SessionCommand::Close { flushed }) => {
                            if presence.user_topic_joined {
                                let message = client_closing_message(
                                    &user_topic,
                                    &user_join_ref,
                                    &mut refs,
                                );
                                // `close` sets the shutdown flag first: only
                                // the write timeout may limit this write.
                                let _ = socket.send_final(&message).await;
                            }
                            let _ = flushed.send(());
                            return;
                        }
                        Some(SessionCommand::JoinTopic { topic, presence }) => {
                            rejoins.cancel(&topic);
                            join_watch.cancel(&topic);
                            request_join(
                                &mut socket,
                                &mut refs,
                                &mut join_watch,
                                &mut joined_topics,
                                &topic,
                                presence,
                            )
                            .await;
                        }
                        Some(SessionCommand::LeaveTopic { topic }) => {
                            rejoins.cancel(&topic);
                            join_watch.cancel(&topic);
                            leave_wanted_topic(&mut socket, &mut refs, &mut joined_topics, &topic)
                                .await;
                        }
                        Some(SessionCommand::Send { topic, event, payload, message_ref }) => {
                            if let Some(join_ref) = written_join_ref(&joined_topics, &topic) {
                                let message = PhoenixMessage {
                                    join_ref: Some(join_ref),
                                    message_ref: Some(message_ref.unwrap_or_else(|| refs.next_ref())),
                                    topic,
                                    event,
                                    payload,
                                };
                                let _ = socket.send(&message).await;
                            }
                        }
                        Some(SessionCommand::Request {
                            topic,
                            event,
                            payload,
                            message_ref,
                            connection: made_for,
                            deadline,
                        }) => {
                            let failure = if made_for != connection {
                                Some(CommandFailure::NotConnected)
                            } else if deadline.is_some_and(|deadline| deadline <= Instant::now()) {
                                Some(CommandFailure::Expired)
                            } else if let Some(join_ref) = written_join_ref(&joined_topics, &topic) {
                                let message = PhoenixMessage {
                                    join_ref: Some(join_ref),
                                    message_ref: Some(message_ref.clone()),
                                    topic,
                                    event,
                                    payload,
                                };
                                socket
                                    .send(&message)
                                    .await
                                    .err()
                                    .map(|_| CommandFailure::SendFailed)
                            } else {
                                Some(CommandFailure::NotJoined)
                            };
                            if let Some(failure) = failure {
                                let _ = events.send(SessionEvent::CommandFailed {
                                    message_ref,
                                    failure,
                                });
                            }
                        }
                    }
                }

                frame = socket.next_message() => {
                    match frame {
                        Ok(Some(message)) => {
                            heartbeat_watch.reply(&message);
                            join_watch.reply(&message);
                            // The answer to an automatic rejoin of a topic
                            // other than the user topic.
                            if message.topic != user_topic && message.event == "phx_reply" {
                                if let Some(topic_presence) = message
                                    .message_ref
                                    .as_deref()
                                    .and_then(|message_ref| {
                                        rejoins.take_reply(&message.topic, message_ref)
                                    })
                                {
                                    let join_ref = message.message_ref.clone().unwrap_or_default();
                                    if let Some(Err(reason)) =
                                        user_join_outcome(&message, &message.topic, &join_ref)
                                    {
                                        joined_topics.remove(&message.topic);
                                        // A refusal that no retry can fix ends
                                        // the attempts for this topic.
                                        if !is_permanent_join_refusal(&reason) {
                                            rejoins.schedule(
                                                &message.topic,
                                                topic_presence,
                                                Instant::now(),
                                            );
                                        }
                                    }
                                }
                            }
                            match topic_end(&message, &joined_topics) {
                                // The channel process of one topic crashed
                                // while the socket stays open: mark the topic
                                // as not joined and join it again later.
                                Some(TopicEnd::Error) => {
                                    join_watch.cancel(&message.topic);
                                    if let Some(lost) = joined_topics.remove(&message.topic) {
                                        if message.topic == user_topic {
                                            presence.topic_lost();
                                        }
                                        rejoins.schedule(&message.topic, lost.presence, Instant::now());
                                    }
                                }
                                // A close is final for that join: the topic
                                // leaves the set, with no automatic rejoin.
                                Some(TopicEnd::Close) if message.topic != user_topic => {
                                    join_watch.cancel(&message.topic);
                                    joined_topics.remove(&message.topic);
                                }
                                // The user topic closed: the session is no
                                // longer usable. Drop the connection and
                                // presence state, and connect again like
                                // after a closed socket.
                                Some(TopicEnd::Close) => {
                                    let retry_in =
                                        backoff.next_delay(uptime(joined_at), None, random_unit());
                                    live_connection.store(0, Ordering::SeqCst);
                                    presence.topic_lost();
                                    let _ = events.send(SessionEvent::Disconnected {
                                        reason: "user topic closed".to_string(),
                                        retry_in,
                                    });
                                    if !wait_before_reconnect(retry_in, &mut shutdown).await {
                                        return;
                                    }
                                    continue 'reconnect;
                                }
                                _ => {}
                            }
                            match user_join_outcome(&message, &user_topic, &user_join_ref) {
                                Some(Ok(protocol_version)) => {
                                    joined_at = Some(Instant::now());
                                    live_connection.store(connection, Ordering::SeqCst);
                                    let _ = events.send(SessionEvent::Connected { protocol_version });
                                    let visible = presence.topic_joined();
                                    let report = visibility_message(
                                        &user_topic,
                                        &user_join_ref,
                                        visible,
                                        &mut refs,
                                    );
                                    let _ = socket.send(&report).await;
                                }
                                Some(Err(reason)) if is_permanent_join_refusal(&reason) => {
                                    let _ = events.send(SessionEvent::JoinRefused { reason });
                                    return;
                                }
                                Some(Err(reason)) => {
                                    let retry_in =
                                        backoff.next_delay(uptime(joined_at), None, random_unit());
                                    live_connection.store(0, Ordering::SeqCst);
                                    let _ = events.send(SessionEvent::Reconnecting {
                                        reason: format!("user topic join rejected: {reason}"),
                                        retry_in,
                                    });
                                    if !wait_before_reconnect(retry_in, &mut shutdown).await {
                                        return;
                                    }
                                    continue 'reconnect;
                                }
                                None => {}
                            }
                            let _ = events.send(SessionEvent::Frame(message));
                        }
                        Ok(None) => {
                            let retry_in =
                                backoff.next_delay(uptime(joined_at), None, random_unit());
                            live_connection.store(0, Ordering::SeqCst);
                            let _ = events.send(SessionEvent::Disconnected {
                                reason: "socket closed".to_string(),
                                retry_in,
                            });
                            if !wait_before_reconnect(retry_in, &mut shutdown).await {
                                return;
                            }
                            continue 'reconnect;
                        }
                        Err(err) => {
                            let retry_in =
                                backoff.next_delay(uptime(joined_at), None, random_unit());
                            live_connection.store(0, Ordering::SeqCst);
                            let kind = if err.is_write_failure() { "write" } else { "read" };
                            let _ = events.send(SessionEvent::Disconnected {
                                reason: format!("{kind} failed: {err}"),
                                retry_in,
                            });
                            if !wait_before_reconnect(retry_in, &mut shutdown).await {
                                return;
                            }
                            continue 'reconnect;
                        }
                    }
                }
            }
        }
    }
}

/// Joins `topic`, returning the `join_ref` the server now associates with
/// it — required on every subsequent command frame for that topic.
/// Grappa's join refusals that no retry can fix: the topic's user segment
/// isn't this socket's subject, or the topic doesn't parse.
fn is_permanent_join_refusal(reason: &str) -> bool {
    matches!(reason, "forbidden" | "unknown_topic")
}

/// Reads the server's answer to the user-topic join: `None` for any other
/// frame (replies to later commands on the same topic included), the
/// advertised protocol version on `status: "ok"`, and the server's reason
/// otherwise: Grappa's `error` (`forbidden`, `unknown_topic`), a `reason`,
/// or the status itself.
fn user_join_outcome(
    message: &PhoenixMessage,
    user_topic: &str,
    join_ref: &str,
) -> Option<Result<Option<u32>, String>> {
    if message.topic != user_topic
        || message.event != "phx_reply"
        || message.message_ref.as_deref() != Some(join_ref)
    {
        return None;
    }
    let status = message
        .payload
        .get("status")
        .and_then(|status| status.as_str())
        .unwrap_or("missing");
    let response = message.payload.get("response");
    if status != "ok" {
        let reason = response
            .and_then(|response| response.get("error").or_else(|| response.get("reason")))
            .and_then(|reason| reason.as_str())
            .unwrap_or(status);
        return Some(Err(reason.to_string()));
    }
    let protocol_version = response
        .and_then(|response| response.get("protocol_version"))
        .and_then(|version| version.as_u64())
        .and_then(|version| u32::try_from(version).ok());
    Some(Ok(protocol_version))
}

async fn join(
    socket: &mut PhoenixSocket,
    refs: &mut RefCounter,
    topic: &str,
    presence: bool,
) -> Result<String, PhoenixSocketError> {
    let join_ref = refs.next_ref();
    let payload = if presence {
        serde_json::json!({})
    } else {
        serde_json::json!({ "presence": false })
    };
    let message = PhoenixMessage {
        join_ref: Some(join_ref.clone()),
        message_ref: Some(join_ref.clone()),
        topic: topic.to_string(),
        event: "phx_join".to_string(),
        payload,
    };
    socket.send(&message).await.map(|()| join_ref)
}

/// Records `topic` as wanted, then writes its join. This is the one rule for
/// the first join, a retry and a reconnect. Returns the ref of the join, or
/// `None` when the write failed and the topic stays pending.
async fn request_join(
    socket: &mut PhoenixSocket,
    refs: &mut RefCounter,
    join_watch: &mut JoinWatch,
    topics: &mut HashMap<String, JoinedTopic>,
    topic: &str,
    presence: bool,
) -> Option<String> {
    let pending = JoinedTopic {
        join_ref: None,
        presence,
    };
    topics.insert(topic.to_string(), pending);
    // A failed write breaks the socket: the read side ends the connection.
    let join_ref = join(socket, refs, topic, presence).await.ok()?;
    join_watch.sent(topic, &join_ref, Instant::now());
    if let Some(wanted) = topics.get_mut(topic) {
        wanted.join_ref = Some(join_ref.clone());
    }
    Some(join_ref)
}

/// Joins every wanted topic on a new connection, each with a new ref. The
/// caller joins the user topic before this.
async fn join_wanted_topics(
    socket: &mut PhoenixSocket,
    refs: &mut RefCounter,
    join_watch: &mut JoinWatch,
    topics: &mut HashMap<String, JoinedTopic>,
    user_topic: &str,
) {
    let wanted: Vec<(String, bool)> = topics
        .iter()
        .filter(|(topic, _)| *topic != user_topic)
        .map(|(topic, wanted)| (topic.clone(), wanted.presence))
        .collect();
    for (topic, presence) in wanted {
        request_join(socket, refs, join_watch, topics, &topic, presence).await;
    }
}

/// Forgets `topic`. The server only hears of it when a join was written.
async fn leave_wanted_topic(
    socket: &mut PhoenixSocket,
    refs: &mut RefCounter,
    topics: &mut HashMap<String, JoinedTopic>,
    topic: &str,
) {
    if let Some(join_ref) = topics.remove(topic).and_then(|wanted| wanted.join_ref) {
        let message = leave_message(topic, &join_ref, refs);
        let _ = socket.send(&message).await;
    }
}

/// The ref that a command frame on `topic` must carry, if a join was written.
fn written_join_ref(topics: &HashMap<String, JoinedTopic>, topic: &str) -> Option<String> {
    topics.get(topic)?.join_ref.clone()
}

fn leave_message(topic: &str, join_ref: &str, refs: &mut RefCounter) -> PhoenixMessage {
    PhoenixMessage {
        join_ref: Some(join_ref.to_string()),
        message_ref: Some(refs.next_ref()),
        topic: topic.to_string(),
        event: "phx_leave".to_string(),
        payload: serde_json::json!({}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(message_ref: &str, payload: serde_json::Value) -> PhoenixMessage {
        PhoenixMessage {
            join_ref: Some("1".to_string()),
            message_ref: Some(message_ref.to_string()),
            topic: "grappa:user:vjt".to_string(),
            event: "phx_reply".to_string(),
            payload,
        }
    }

    #[test]
    fn pairing_frames_are_routed_and_other_frames_are_not() {
        use crate::e2e_pairing::{ClosedReason, PairingRole};
        let id = "AbCdEfGhIjKlMnOpQrStUv";
        let message = reply(
            "1",
            serde_json::json!({
                "kind": "e2e_pairing_message",
                "rendezvous_id": id,
                "seq": 3,
                "from": "joiner"
            }),
        );
        assert_eq!(
            route_e2e_pairing(&message),
            Some(PairingPush::Message {
                rendezvous_id: id.to_string(),
                seq: 3,
                from: PairingRole::Joiner
            })
        );
        let closed = reply(
            "2",
            serde_json::json!({
                "kind": "e2e_pairing_closed",
                "rendezvous_id": id,
                "reason": "expired"
            }),
        );
        assert_eq!(
            route_e2e_pairing(&closed),
            Some(PairingPush::Closed {
                rendezvous_id: id.to_string(),
                reason: ClosedReason::Expired
            })
        );
        let other = reply("3", serde_json::json!({"kind": "message"}));
        assert!(route_e2e_pairing(&other).is_none());
    }

    #[test]
    fn offer_frames_are_routed_apart_from_the_pairing_pushes() {
        let offer = reply(
            "1",
            serde_json::json!({
                "kind": "e2e_pairing_offered",
                "rendezvous_id": "AbCdEfGhIjKlMnOpQrStUv",
                "curve": "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                "expires_at": "2026-10-23T10:00:00Z"
            }),
        );
        let routed = route_e2e_pairing_offer(&offer).expect("routed");
        assert_eq!(routed.rendezvous_id(), "AbCdEfGhIjKlMnOpQrStUv");
        assert!(route_e2e_pairing(&offer).is_none());
        let other = reply("2", serde_json::json!({"kind": "message"}));
        assert!(route_e2e_pairing_offer(&other).is_none());
    }

    #[test]
    fn frame_with_a_drop_event_updates_only_its_send() {
        use crate::e2e_pacing::{DropReason, SendKey, SendStatus};
        let mut book = SendBook::new();
        let first = SendKey::new("libera", "bob", "m1");
        let second = SendKey::new("libera", "bob", "m2");
        book.start(first.clone());
        book.start(second.clone());
        let frame = reply(
            "1",
            serde_json::json!({
                "kind": "e2e_send_dropped",
                "network": "libera",
                "target": "bob",
                "msgid": "m1",
                "reason": "send_failed"
            }),
        );
        let event = route_e2e_send_dropped(&mut book, &frame).expect("routed");
        assert_eq!(event.reason, DropReason::SendFailed);
        assert_eq!(
            book.status(&first),
            Some(SendStatus::Dropped(DropReason::SendFailed))
        );
        assert_eq!(book.status(&second), Some(SendStatus::Pending));
        // The same frame again changes nothing.
        assert!(route_e2e_send_dropped(&mut book, &frame).is_none());
        // A frame of another kind is ignored.
        let other = reply("2", serde_json::json!({"kind": "message"}));
        assert!(route_e2e_send_dropped(&mut book, &other).is_none());
    }

    #[test]
    fn frames_with_incoming_events_route_only_their_own_kind() {
        let incoming = reply(
            "1",
            serde_json::json!({
                "kind": "e2e_incoming", "network": "azzurra", "from": "Alice",
                "from_did": "AaZaARRDyBk", "to": "*", "msgid": "q83vEjRWeJA"
            }),
        );
        let lost = reply(
            "2",
            serde_json::json!({
                "kind": "e2e_incoming_lost", "network": "azzurra",
                "from_did": "AaZaARRDyBk", "to": "*", "msgid": "q83vEjRWeJA"
            }),
        );
        let old = reply("3", serde_json::json!({"kind": "message"}));
        assert_eq!(route_e2e_incoming(&incoming).expect("event").from, "Alice");
        assert_eq!(
            route_e2e_incoming_lost(&lost).expect("event").msgid,
            "q83vEjRWeJA"
        );
        // Each router reads only its own kind. Other kinds are ignored.
        assert!(route_e2e_incoming(&lost).is_none());
        assert!(route_e2e_incoming_lost(&incoming).is_none());
        assert!(route_e2e_incoming(&old).is_none());
        assert!(route_e2e_incoming_lost(&old).is_none());
        assert!(route_e2e_message(&incoming, Some(59)).is_none());
    }

    #[test]
    fn tracked_refs_are_prefixed_and_distinct() {
        let counter = AtomicU64::new(0);
        assert_eq!(tracked_ref(&counter), "t1");
        assert_eq!(tracked_ref(&counter), "t2");
    }

    #[test]
    fn user_join_outcome_reads_only_the_join_reply() {
        let ok = reply(
            "1",
            serde_json::json!({"status": "ok", "response": {"protocol_version": 26}}),
        );
        assert_eq!(
            user_join_outcome(&ok, "grappa:user:vjt", "1"),
            Some(Ok(Some(26)))
        );
        // A reply to a later command on the same topic is not the join.
        let verb_reply = reply("7", serde_json::json!({"status": "ok", "response": {}}));
        assert_eq!(user_join_outcome(&verb_reply, "grappa:user:vjt", "1"), None);
        let rejected = reply(
            "1",
            serde_json::json!({"status": "error", "response": {"reason": "unauthorized"}}),
        );
        assert_eq!(
            user_join_outcome(&rejected, "grappa:user:vjt", "1"),
            Some(Err("unauthorized".to_string()))
        );
        let forbidden = reply(
            "1",
            serde_json::json!({"status": "error", "response": {"error": "forbidden"}}),
        );
        assert_eq!(
            user_join_outcome(&forbidden, "grappa:user:vjt", "1"),
            Some(Err("forbidden".to_string()))
        );
        assert!(is_permanent_join_refusal("forbidden"));
        assert!(is_permanent_join_refusal("unknown_topic"));
        assert!(!is_permanent_join_refusal("unauthorized"));
        let bare_error = reply("1", serde_json::json!({"status": "error"}));
        assert_eq!(
            user_join_outcome(&bare_error, "grappa:user:vjt", "1"),
            Some(Err("error".to_string()))
        );
        assert_eq!(user_join_outcome(&ok, "grappa:user:other", "1"), None);
    }

    #[test]
    fn presence_reports_the_current_state_on_every_join() {
        let mut presence = Presence::default();
        // A new socket starts hidden on the server: a background window
        // still reports once, so both sides agree.
        assert!(!presence.topic_joined());
        presence.topic_lost();
        assert_eq!(presence.set_foreground(true), None);
        assert!(presence.topic_joined());
        // The rejoin after a reconnect reports again.
        presence.topic_lost();
        assert!(presence.topic_joined());
    }

    #[test]
    fn presence_reports_changes_only_while_joined() {
        let mut presence = Presence::default();
        // Before the join the value is only remembered.
        assert_eq!(presence.set_foreground(true), None);
        assert!(presence.topic_joined());
        assert_eq!(presence.set_foreground(true), None);
        assert_eq!(presence.set_foreground(false), Some(false));
        assert_eq!(presence.set_foreground(false), None);
        assert_eq!(presence.set_foreground(true), Some(true));
        presence.topic_lost();
        assert_eq!(presence.set_foreground(false), None);
    }

    #[test]
    fn presence_resends_only_a_joined_foreground_window() {
        let mut presence = Presence::default();
        assert_eq!(presence.resend(), None);
        presence.set_foreground(true);
        assert_eq!(presence.resend(), None);
        presence.topic_joined();
        assert_eq!(presence.resend(), Some(true));
        presence.set_foreground(false);
        assert_eq!(presence.resend(), None);
        presence.set_foreground(true);
        presence.topic_lost();
        assert_eq!(presence.resend(), None);
    }

    #[test]
    fn visibility_frame_carries_a_strict_boolean_on_the_user_topic() {
        let mut refs = RefCounter::new();
        let message = visibility_message("grappa:user:vjt", "join-1", true, &mut refs);
        assert_eq!(message.topic, "grappa:user:vjt");
        assert_eq!(message.join_ref.as_deref(), Some("join-1"));
        assert_eq!(message.message_ref.as_deref(), Some("1"));
        assert_eq!(message.event, "visibility");
        assert_eq!(message.payload, serde_json::json!({"visible": true}));
        let hidden = visibility_message("grappa:user:vjt", "join-1", false, &mut refs);
        assert_eq!(hidden.payload, serde_json::json!({"visible": false}));
        assert_eq!(hidden.message_ref.as_deref(), Some("2"));
    }

    #[test]
    fn client_closing_frame_has_an_empty_payload() {
        let mut refs = RefCounter::new();
        let message = client_closing_message("grappa:user:vjt", "join-1", &mut refs);
        assert_eq!(message.topic, "grappa:user:vjt");
        assert_eq!(message.join_ref.as_deref(), Some("join-1"));
        assert_eq!(message.event, "client_closing");
        assert_eq!(message.payload, serde_json::json!({}));
    }

    #[tokio::test]
    async fn reconnect_wait_stops_immediately_once_shut_down() {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        shutdown_tx.send(true).expect("receiver alive");
        assert!(!wait_before_reconnect(Duration::from_secs(60), &mut shutdown_rx).await);
    }

    #[tokio::test]
    async fn reconnect_wait_stops_when_the_handle_is_dropped() {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        drop(shutdown_tx);
        assert!(!wait_before_reconnect(Duration::from_secs(60), &mut shutdown_rx).await);
    }

    #[tokio::test]
    async fn reconnect_wait_runs_its_course_while_the_session_stays_up() {
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        assert!(wait_before_reconnect(Duration::from_millis(10), &mut shutdown_rx).await);
    }

    #[test]
    fn uptime_is_zero_before_the_user_topic_is_joined() {
        assert_eq!(uptime(None), Duration::ZERO);
        let joined = Instant::now();
        assert!(uptime(Some(joined)) < Duration::from_secs(30));
    }

    #[test]
    fn leave_frame_uses_join_ref_and_a_fresh_message_ref() {
        let mut refs = RefCounter::new();

        let message = leave_message(
            "grappa:user:vjt/network:libera/channel:oldnick",
            "join-7",
            &mut refs,
        );

        assert_eq!(message.join_ref.as_deref(), Some("join-7"));
        assert_eq!(message.message_ref.as_deref(), Some("1"));
        assert_eq!(
            message.topic,
            "grappa:user:vjt/network:libera/channel:oldnick"
        );
        assert_eq!(message.event, "phx_leave");
        assert_eq!(message.payload, serde_json::json!({}));
    }

    #[test]
    fn rejoin_delay_grows_and_stops_at_the_maximum() {
        assert_eq!(rejoin_delay(0), Duration::from_secs(1));
        assert_eq!(rejoin_delay(1), Duration::from_secs(2));
        assert_eq!(rejoin_delay(4), Duration::from_secs(16));
        assert_eq!(rejoin_delay(5), REJOIN_MAX_DELAY);
        assert_eq!(rejoin_delay(u32::MAX), REJOIN_MAX_DELAY);
    }

    #[test]
    fn rejoin_book_waits_longer_after_each_failure_and_resets_when_stable() {
        let mut book = RejoinBook::default();
        let start = Instant::now();
        assert_eq!(book.schedule("t", true, start), Duration::from_secs(1));
        assert_eq!(book.schedule("t", true, start), Duration::from_secs(2));
        // Another topic has its own count.
        assert_eq!(book.schedule("u", false, start), Duration::from_secs(1));
        // A topic that stayed joined for a long time starts over.
        let later = start + REJOIN_STABLE_AFTER;
        assert_eq!(book.schedule("t", true, later), Duration::from_secs(1));
    }

    #[test]
    fn rejoin_book_returns_only_the_due_topics() {
        let mut book = RejoinBook::default();
        let start = Instant::now();
        book.schedule("t", true, start);
        book.schedule("u", false, start);
        book.schedule("u", false, start);
        assert_eq!(book.next_due(), Some(start + Duration::from_secs(1)));
        assert!(book.take_due(start).is_empty());
        let due = book.take_due(start + Duration::from_secs(1));
        assert_eq!(due, vec![("t".to_string(), true)]);
        book.cancel("u");
        assert_eq!(book.next_due(), None);
    }

    #[test]
    fn topic_end_tells_error_from_close_and_ignores_stale_frames() {
        let mut joined = HashMap::new();
        joined.insert(
            "net".to_string(),
            JoinedTopic {
                join_ref: Some("5".to_string()),
                presence: true,
            },
        );
        let frame = |event: &str, topic: &str, join_ref: Option<&str>| PhoenixMessage {
            join_ref: join_ref.map(str::to_string),
            message_ref: None,
            topic: topic.to_string(),
            event: event.to_string(),
            payload: serde_json::json!({}),
        };
        assert_eq!(
            topic_end(&frame("phx_error", "net", Some("5")), &joined),
            Some(TopicEnd::Error)
        );
        assert_eq!(
            topic_end(&frame("phx_close", "net", Some("5")), &joined),
            Some(TopicEnd::Close)
        );
        // A frame of an older join, a topic that is not joined and another
        // event are all ignored.
        assert_eq!(
            topic_end(&frame("phx_error", "net", Some("4")), &joined),
            None
        );
        assert_eq!(
            topic_end(&frame("phx_error", "other", Some("5")), &joined),
            None
        );
        assert_eq!(topic_end(&frame("event", "net", Some("5")), &joined), None);
    }

    /// A mock Grappa socket for one connection. It acknowledges every
    /// `phx_join`, reports each join as `(topic, join_ref)` on the returned
    /// channel, and sends `end_event` on the network topic after its first
    /// join. After a later accepted join of that topic it pushes a `marker`
    /// event on it. The user topic gets a `marker` push after the first end
    /// frame. `net_statuses` sets the reply status of each join of the
    /// network topic in turn; a join past the list gets `ok`, and a join
    /// that is not `ok` pushes nothing.
    /// A mock Grappa that reports every frame with the number of its
    /// connection, and answers none.
    async fn mock_frame_server() -> (
        String,
        mpsc::UnboundedReceiver<(u32, PhoenixMessage)>,
        tokio::task::JoinHandle<()>,
    ) {
        use futures_util::StreamExt;
        use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
        use tokio_tungstenite::tungstenite::http::HeaderValue;
        use tokio_tungstenite::tungstenite::Message;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!(
            "ws://{}/socket/websocket",
            listener.local_addr().expect("address")
        );
        let (frames_tx, frames_rx) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            let mut number = 0;
            loop {
                let (stream, _) = listener.accept().await.expect("accept");
                number += 1;
                #[allow(clippy::result_large_err)]
                let select_phoenix = |_request: &Request,
                                      mut response: Response|
                 -> Result<Response, ErrorResponse> {
                    response.headers_mut().insert(
                        "sec-websocket-protocol",
                        HeaderValue::from_static("phoenix"),
                    );
                    Ok(response)
                };
                let mut socket = tokio_tungstenite::accept_hdr_async(stream, select_phoenix)
                    .await
                    .expect("handshake");
                while let Some(Ok(Message::Text(text))) = socket.next().await {
                    let frame = PhoenixMessage::from_json(text.as_str()).expect("frame");
                    let _ = frames_tx.send((number, frame));
                }
            }
        });
        (url, frames_rx, server)
    }

    /// A socket whose writes all fail, as `WriteNotStarted`.
    async fn failing_socket(url: &str) -> PhoenixSocket {
        let mut socket = PhoenixSocket::connect(url, "token").await.expect("connect");
        let (_shutdown, stop) = watch::channel(true);
        socket.set_shutdown(stop);
        socket
    }

    async fn next_frame(
        frames: &mut mpsc::UnboundedReceiver<(u32, PhoenixMessage)>,
    ) -> (u32, PhoenixMessage) {
        tokio::time::timeout(Duration::from_secs(10), frames.recv())
            .await
            .expect("a frame in time")
            .expect("the server is running")
    }

    #[tokio::test]
    async fn a_failed_first_join_stays_pending_and_the_next_connection_joins_it() {
        let (url, mut frames, server) = mock_frame_server().await;
        let mut refs = RefCounter::new();
        let mut watched = JoinWatch::default();
        let mut topics = HashMap::new();

        let mut socket = failing_socket(&url).await;
        let sent = request_join(
            &mut socket,
            &mut refs,
            &mut watched,
            &mut topics,
            "net",
            false,
        )
        .await;
        assert_eq!(sent, None);
        assert_eq!(written_join_ref(&topics, "net"), None);
        assert!(!topics["net"].presence);
        assert_eq!(watched.deadline(Duration::from_secs(1)), None);
        drop(socket);

        let mut socket = PhoenixSocket::connect(&url, "token")
            .await
            .expect("connect");
        join_wanted_topics(&mut socket, &mut refs, &mut watched, &mut topics, "user").await;

        let (connection, frame) = next_frame(&mut frames).await;
        assert_eq!(connection, 2);
        assert_eq!(frame.event, "phx_join");
        assert_eq!(frame.topic, "net");
        assert_eq!(frame.payload, serde_json::json!({ "presence": false }));
        assert!(frame.join_ref.is_some());
        assert_eq!(written_join_ref(&topics, "net"), frame.join_ref);
        assert!(!topics["net"].presence);
        assert!(watched.deadline(Duration::from_secs(1)).is_some());
        server.abort();
    }

    #[tokio::test]
    async fn a_leave_removes_a_pending_topic_and_prevents_a_later_join() {
        let (url, mut frames, server) = mock_frame_server().await;
        let mut refs = RefCounter::new();
        let mut watched = JoinWatch::default();
        let mut topics = HashMap::new();

        let mut socket = failing_socket(&url).await;
        request_join(
            &mut socket,
            &mut refs,
            &mut watched,
            &mut topics,
            "net",
            true,
        )
        .await;
        drop(socket);

        let mut socket = PhoenixSocket::connect(&url, "token")
            .await
            .expect("connect");
        leave_wanted_topic(&mut socket, &mut refs, &mut topics, "net").await;
        assert!(topics.is_empty());
        join_wanted_topics(&mut socket, &mut refs, &mut watched, &mut topics, "user").await;

        // The first frame of the connection is this one: no leave and no join
        // of the removed topic went out before it.
        request_join(
            &mut socket,
            &mut refs,
            &mut watched,
            &mut topics,
            "other",
            true,
        )
        .await;
        let (_, frame) = next_frame(&mut frames).await;
        assert_eq!(frame.topic, "other");
        server.abort();
    }

    async fn mock_session_server(
        end_event: &'static str,
        net_statuses: &'static [&'static str],
    ) -> (
        String,
        mpsc::UnboundedReceiver<(String, String)>,
        tokio::task::JoinHandle<()>,
    ) {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
        use tokio_tungstenite::tungstenite::http::HeaderValue;
        use tokio_tungstenite::tungstenite::Message;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!(
            "ws://{}/socket/websocket",
            listener.local_addr().expect("address")
        );
        let (joins_tx, joins_rx) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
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
            let mut net_joins = 0;
            while let Some(Ok(Message::Text(text))) = socket.next().await {
                let frame = PhoenixMessage::from_json(text.as_str()).expect("frame");
                if frame.event != "phx_join" {
                    continue;
                }
                let join_ref = frame.join_ref.clone().unwrap_or_default();
                let _ = joins_tx.send((frame.topic.clone(), join_ref.clone()));
                let mut status = "ok";
                if frame.topic == "net" {
                    net_joins += 1;
                    status = net_statuses.get(net_joins - 1).copied().unwrap_or("ok");
                }
                let payload = if status == "ok" {
                    serde_json::json!({"status": "ok", "response": {}})
                } else {
                    serde_json::json!({"status": status, "response": {"reason": "join crashed"}})
                };
                let mut outgoing = vec![PhoenixMessage {
                    join_ref: frame.join_ref.clone(),
                    message_ref: frame.message_ref.clone(),
                    topic: frame.topic.clone(),
                    event: "phx_reply".to_string(),
                    payload,
                }];
                if frame.topic == "net" && status == "ok" {
                    let event = if net_joins == 1 { end_event } else { "marker" };
                    outgoing.push(PhoenixMessage {
                        join_ref: frame.join_ref.clone(),
                        message_ref: None,
                        topic: "net".to_string(),
                        event: event.to_string(),
                        payload: serde_json::json!({}),
                    });
                    if net_joins == 1 {
                        outgoing.push(PhoenixMessage {
                            join_ref: None,
                            message_ref: None,
                            topic: "grappa:user:bob".to_string(),
                            event: "marker".to_string(),
                            payload: serde_json::json!({}),
                        });
                    }
                }
                for message in outgoing {
                    let _ = socket
                        .send(Message::from(message.to_json().expect("json")))
                        .await;
                }
            }
        });
        (url, joins_rx, server)
    }

    async fn next_event(events: &mut mpsc::UnboundedReceiver<SessionEvent>) -> SessionEvent {
        tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .expect("a session event in time")
            .expect("the session is open")
    }

    #[tokio::test]
    async fn phx_error_on_one_topic_joins_it_again_on_the_same_socket() {
        let (url, mut joins, server) = mock_session_server("phx_error", &[]).await;
        let (handle, mut events) = spawn_session(url, "token".to_string(), "bob".to_string());
        handle.join_topic("net", true);

        let mut seen_error = false;
        loop {
            match next_event(&mut events).await {
                SessionEvent::Connected { .. } => {}
                SessionEvent::Frame(frame) if frame.event == "phx_error" => seen_error = true,
                SessionEvent::Frame(frame) if frame.event == "marker" && frame.topic == "net" => {
                    break
                }
                SessionEvent::Frame(_) => {}
                other => panic!("the socket must stay open: {other:?}"),
            }
        }
        assert!(seen_error);

        let mut net_refs = Vec::new();
        let mut user_joins = 0;
        while let Ok((topic, join_ref)) = joins.try_recv() {
            if topic == "net" {
                net_refs.push(join_ref);
            } else {
                user_joins += 1;
            }
        }
        // One user join only: the socket did not reconnect.
        assert_eq!(user_joins, 1);
        assert_eq!(net_refs.len(), 2);
        assert_ne!(net_refs[0], net_refs[1]);

        handle.shutdown();
        server.abort();
    }

    #[tokio::test]
    async fn a_refused_rejoin_is_tried_again_with_a_new_ref() {
        // Join 1 works and then fails with phx_error, join 2 is refused,
        // join 3 works.
        let (url, mut joins, server) =
            mock_session_server("phx_error", &["ok", "error", "ok"]).await;
        let (handle, mut events) = spawn_session(url, "token".to_string(), "bob".to_string());
        handle.join_topic("net", true);

        loop {
            match next_event(&mut events).await {
                SessionEvent::Connected { .. } => {}
                SessionEvent::Frame(frame) if frame.event == "marker" && frame.topic == "net" => {
                    break
                }
                SessionEvent::Frame(_) => {}
                other => panic!("the socket must stay open: {other:?}"),
            }
        }

        let mut net_refs = Vec::new();
        let mut user_joins = 0;
        while let Ok((topic, join_ref)) = joins.try_recv() {
            if topic == "net" {
                net_refs.push(join_ref);
            } else {
                user_joins += 1;
            }
        }
        assert_eq!(user_joins, 1);
        assert_eq!(net_refs.len(), 3);
        assert_ne!(net_refs[0], net_refs[1]);
        assert_ne!(net_refs[1], net_refs[2]);

        handle.shutdown();
        server.abort();
    }

    #[test]
    fn rejoin_book_matches_a_reply_only_by_the_ref_of_the_sent_join() {
        let mut book = RejoinBook::default();
        book.sent("t", "7", true);
        assert_eq!(book.take_reply("t", "8"), None);
        assert_eq!(book.take_reply("u", "7"), None);
        assert_eq!(book.take_reply("t", "7"), Some(true));
        // The reply is taken once.
        assert_eq!(book.take_reply("t", "7"), None);

        book.sent("t", "9", false);
        book.cancel("t");
        assert_eq!(book.take_reply("t", "9"), None);

        book.sent("t", "10", false);
        assert!(book.drain().is_empty());
        assert_eq!(book.take_reply("t", "10"), None);
    }

    #[tokio::test]
    async fn phx_close_on_one_topic_does_not_join_it_again() {
        let (url, mut joins, server) = mock_session_server("phx_close", &[]).await;
        let (handle, mut events) = spawn_session(url, "token".to_string(), "bob".to_string());
        handle.join_topic("net", true);

        // The server sends the close, then a marker on the user topic.
        loop {
            match next_event(&mut events).await {
                SessionEvent::Connected { .. } => {}
                SessionEvent::Frame(frame) if frame.topic == "grappa:user:bob" => break,
                SessionEvent::Frame(_) => {}
                other => panic!("the socket must stay open: {other:?}"),
            }
        }
        // Wait longer than the first rejoin delay: nothing may come.
        tokio::time::sleep(REJOIN_BASE_DELAY * 2).await;
        let mut net_joins = 0;
        while let Ok((topic, _)) = joins.try_recv() {
            if topic == "net" {
                net_joins += 1;
            }
        }
        assert_eq!(net_joins, 1);

        handle.shutdown();
        server.abort();
    }

    #[tokio::test]
    async fn a_request_on_a_topic_that_is_not_joined_fails_at_once() {
        let (url, _joins, server) = mock_session_server("phx_close", &[]).await;
        let (handle, mut events) = spawn_session(url, "token".to_string(), "bob".to_string());
        // No connection is up yet.
        assert_eq!(
            handle.send_request("grappa:user:bob", "raw", serde_json::json!({})),
            Err(CommandFailure::NotConnected)
        );
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Connected { .. }
        ));

        let sent = handle
            .send_request("missing", "raw", serde_json::json!({}))
            .expect("the session is connected");
        match next_non_frame(&mut events).await {
            SessionEvent::CommandFailed {
                message_ref,
                failure,
            } => {
                assert_eq!(message_ref, sent);
                assert_eq!(failure, CommandFailure::NotJoined);
            }
            other => panic!("expected a failed command: {other:?}"),
        }

        handle.shutdown();
        server.abort();
    }

    /// A mock Grappa that acknowledges every join and closes the socket when
    /// it gets a `raw` command. It reports the connection number of each
    /// `raw` command.
    async fn mock_dropping_server() -> (
        String,
        mpsc::UnboundedReceiver<u32>,
        tokio::task::JoinHandle<()>,
    ) {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
        use tokio_tungstenite::tungstenite::http::HeaderValue;
        use tokio_tungstenite::tungstenite::Message;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!(
            "ws://{}/socket/websocket",
            listener.local_addr().expect("address")
        );
        let (requests_tx, requests_rx) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            let mut number = 0;
            loop {
                let (stream, _) = listener.accept().await.expect("accept");
                number += 1;
                #[allow(clippy::result_large_err)]
                let select_phoenix = |_request: &Request,
                                      mut response: Response|
                 -> Result<Response, ErrorResponse> {
                    response.headers_mut().insert(
                        "sec-websocket-protocol",
                        HeaderValue::from_static("phoenix"),
                    );
                    Ok(response)
                };
                let mut socket = tokio_tungstenite::accept_hdr_async(stream, select_phoenix)
                    .await
                    .expect("handshake");
                let requests_tx = requests_tx.clone();
                tokio::spawn(async move {
                    while let Some(Ok(Message::Text(text))) = socket.next().await {
                        let frame = PhoenixMessage::from_json(text.as_str()).expect("frame");
                        if frame.event == "raw" {
                            let _ = requests_tx.send(number);
                            return;
                        }
                        if frame.event != "phx_join" {
                            continue;
                        }
                        let reply = PhoenixMessage {
                            join_ref: frame.join_ref.clone(),
                            message_ref: frame.message_ref.clone(),
                            topic: frame.topic.clone(),
                            event: "phx_reply".to_string(),
                            payload: serde_json::json!({"status": "ok", "response": {}}),
                        };
                        let _ = socket
                            .send(Message::from(reply.to_json().expect("json")))
                            .await;
                    }
                });
            }
        });
        (url, requests_rx, server)
    }

    #[tokio::test]
    async fn a_request_goes_out_once_also_across_a_reconnect() {
        let (url, mut requests, server) = mock_dropping_server().await;
        let (handle, mut events) = spawn_session(url, "token".to_string(), "bob".to_string());
        let send = || handle.send_request("grappa:user:bob", "raw", serde_json::json!({}));
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Connected { .. }
        ));

        // The server closes the socket when it gets the command.
        send().expect("the session is connected");
        assert!(matches!(
            next_non_frame(&mut events).await,
            SessionEvent::Disconnected { .. }
        ));
        // While the link is down, a new command fails at once.
        assert_eq!(send(), Err(CommandFailure::NotConnected));
        assert!(matches!(
            next_non_frame(&mut events).await,
            SessionEvent::Connected { .. }
        ));
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert_eq!(requests.try_recv(), Ok(1));
        assert!(requests.try_recv().is_err());

        handle.shutdown();
        server.abort();
    }

    #[tokio::test]
    async fn a_request_past_its_deadline_is_not_written() {
        let (url, mut frames, server) = mock_reporting_server().await;
        let (handle, mut events) = spawn_session(url, "token".to_string(), "bob".to_string());
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Connected { .. }
        ));

        // The session task does not run between the call and the next await,
        // so the deadline is in the past when it reads the command.
        let expired = handle
            .send_request_until(
                "grappa:user:bob",
                "expired",
                serde_json::json!({}),
                Instant::now(),
            )
            .expect("the session is connected");
        handle
            .send_request_until(
                "grappa:user:bob",
                "in_time",
                serde_json::json!({}),
                Instant::now() + Duration::from_secs(60),
            )
            .expect("the session is connected");

        match next_non_frame(&mut events).await {
            SessionEvent::CommandFailed {
                message_ref,
                failure,
            } => {
                assert_eq!(message_ref, expired);
                assert_eq!(failure, CommandFailure::Expired);
            }
            other => panic!("expected an expired command: {other:?}"),
        }
        loop {
            let name = tokio::time::timeout(Duration::from_secs(5), frames.recv())
                .await
                .expect("the command in time arrives")
                .expect("server alive");
            assert_ne!(name, "expired");
            if name == "in_time" {
                break;
            }
        }

        handle.shutdown();
        server.abort();
    }

    #[tokio::test]
    async fn a_request_of_an_old_connection_is_not_written() {
        let (url, mut frames, server) = mock_reporting_server().await;
        let (handle, mut events) = spawn_session(url, "token".to_string(), "bob".to_string());
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Connected { .. }
        ));

        // The current connection has the number 1.
        handle
            .commands
            .send(SessionCommand::Request {
                topic: "grappa:user:bob".to_string(),
                event: "stale".to_string(),
                payload: serde_json::json!({}),
                message_ref: "t9".to_string(),
                connection: 0,
                deadline: None,
            })
            .expect("the session is open");
        handle
            .send_request("grappa:user:bob", "current", serde_json::json!({}))
            .expect("the session is connected");

        assert!(matches!(
            next_non_frame(&mut events).await,
            SessionEvent::CommandFailed {
                failure: CommandFailure::NotConnected,
                ..
            }
        ));
        loop {
            let name = tokio::time::timeout(Duration::from_secs(5), frames.recv())
                .await
                .expect("the current command arrives")
                .expect("server alive");
            assert_ne!(name, "stale");
            if name == "current" {
                break;
            }
        }

        handle.shutdown();
        server.abort();
    }

    fn heartbeat_reply(message_ref: &str) -> PhoenixMessage {
        PhoenixMessage {
            join_ref: None,
            message_ref: Some(message_ref.to_string()),
            topic: HEARTBEAT_TOPIC.to_string(),
            event: "phx_reply".to_string(),
            payload: serde_json::json!({"status": "ok", "response": {}}),
        }
    }

    #[test]
    fn a_timely_heartbeat_reply_clears_the_wait() {
        let timeout = Duration::from_secs(15);
        let now = Instant::now();
        let mut watch = HeartbeatWatch::default();
        assert!(watch.deadline(timeout).is_none());
        watch.sent(Some("7".to_string()), now);
        assert_eq!(watch.deadline(timeout), Some(now + timeout));
        assert!(watch.reply(&heartbeat_reply("7")));
        assert!(watch.deadline(timeout).is_none());
    }

    #[test]
    fn a_missing_heartbeat_reply_keeps_its_deadline() {
        let timeout = Duration::from_secs(15);
        let now = Instant::now();
        let mut watch = HeartbeatWatch::default();
        watch.sent(Some("7".to_string()), now);
        // A later heartbeat does not move the deadline.
        watch.sent(Some("8".to_string()), now + Duration::from_secs(5));
        assert_eq!(watch.deadline(timeout), Some(now + timeout));
    }

    #[test]
    fn a_reply_of_another_heartbeat_or_topic_is_ignored() {
        let now = Instant::now();
        let mut watch = HeartbeatWatch::default();
        watch.sent(Some("7".to_string()), now);
        // The ref of a heartbeat of an older connection.
        assert!(!watch.reply(&heartbeat_reply("3")));
        let mut other_topic = heartbeat_reply("7");
        other_topic.topic = "grappa:user:bob".to_string();
        assert!(!watch.reply(&other_topic));
        assert!(watch.deadline(Duration::from_secs(1)).is_some());
        // A new connection has a new watch: an old reply finds no wait.
        let mut fresh = HeartbeatWatch::default();
        assert!(!fresh.reply(&heartbeat_reply("7")));
        assert!(fresh.deadline(Duration::from_secs(1)).is_none());
    }

    /// A mock Grappa that accepts connections one after the other. It
    /// acknowledges every join. It ignores heartbeats on the first
    /// connection and answers them on later ones. It reports the number of
    /// each accepted connection.
    async fn mock_silent_then_answering_server() -> (
        String,
        mpsc::UnboundedReceiver<u32>,
        tokio::task::JoinHandle<()>,
    ) {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
        use tokio_tungstenite::tungstenite::http::HeaderValue;
        use tokio_tungstenite::tungstenite::Message;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!(
            "ws://{}/socket/websocket",
            listener.local_addr().expect("address")
        );
        let (connections_tx, connections_rx) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            let mut number = 0;
            loop {
                let (stream, _) = listener.accept().await.expect("accept");
                number += 1;
                let _ = connections_tx.send(number);
                #[allow(clippy::result_large_err)]
                let select_phoenix = |_request: &Request,
                                      mut response: Response|
                 -> Result<Response, ErrorResponse> {
                    response.headers_mut().insert(
                        "sec-websocket-protocol",
                        HeaderValue::from_static("phoenix"),
                    );
                    Ok(response)
                };
                let mut socket = tokio_tungstenite::accept_hdr_async(stream, select_phoenix)
                    .await
                    .expect("handshake");
                let answers = number >= 2;
                tokio::spawn(async move {
                    while let Some(Ok(Message::Text(text))) = socket.next().await {
                        let frame = PhoenixMessage::from_json(text.as_str()).expect("frame");
                        let reply = if frame.event == "phx_join" {
                            PhoenixMessage {
                                join_ref: frame.join_ref.clone(),
                                message_ref: frame.message_ref.clone(),
                                topic: frame.topic.clone(),
                                event: "phx_reply".to_string(),
                                payload: serde_json::json!({"status": "ok", "response": {}}),
                            }
                        } else if frame.event == HEARTBEAT_EVENT && answers {
                            heartbeat_reply(&frame.message_ref.clone().unwrap_or_default())
                        } else {
                            continue;
                        };
                        let _ = socket
                            .send(Message::from(reply.to_json().expect("json")))
                            .await;
                    }
                });
            }
        });
        (url, connections_rx, server)
    }

    /// A mock Grappa socket that acknowledges the user topic join and then
    /// sends a `phx_close` frame on `close_topic` with `close_join_ref`
    /// (`None` means the real join ref of the user topic), followed by a
    /// `marker` frame on the user topic.
    async fn mock_user_close_server(
        close_topic: &'static str,
        close_join_ref: Option<&'static str>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
        use tokio_tungstenite::tungstenite::http::HeaderValue;
        use tokio_tungstenite::tungstenite::Message;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!(
            "ws://{}/socket/websocket",
            listener.local_addr().expect("address")
        );
        let server = tokio::spawn(async move {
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
            while let Some(Ok(Message::Text(text))) = socket.next().await {
                let frame = PhoenixMessage::from_json(text.as_str()).expect("frame");
                if frame.event != "phx_join" || frame.topic != "grappa:user:bob" {
                    continue;
                }
                let outgoing = [
                    PhoenixMessage {
                        join_ref: frame.join_ref.clone(),
                        message_ref: frame.message_ref.clone(),
                        topic: frame.topic.clone(),
                        event: "phx_reply".to_string(),
                        payload: serde_json::json!({"status": "ok", "response": {}}),
                    },
                    PhoenixMessage {
                        join_ref: close_join_ref
                            .map(str::to_string)
                            .or_else(|| frame.join_ref.clone()),
                        message_ref: None,
                        topic: close_topic.to_string(),
                        event: "phx_close".to_string(),
                        payload: serde_json::json!({}),
                    },
                    PhoenixMessage {
                        join_ref: None,
                        message_ref: None,
                        topic: frame.topic.clone(),
                        event: "marker".to_string(),
                        payload: serde_json::json!({}),
                    },
                ];
                for message in outgoing {
                    let _ = socket
                        .send(Message::from(message.to_json().expect("json")))
                        .await;
                }
            }
        });
        (url, server)
    }

    #[tokio::test]
    async fn phx_close_on_the_user_topic_ends_the_session() {
        let (url, server) = mock_user_close_server("grappa:user:bob", None).await;
        let (handle, mut events) = spawn_session(url, "token".to_string(), "bob".to_string());

        assert!(matches!(
            next_non_frame(&mut events).await,
            SessionEvent::Connected { .. }
        ));
        match next_non_frame(&mut events).await {
            SessionEvent::Disconnected { reason, .. } => assert_eq!(reason, "user topic closed"),
            other => panic!("expected a disconnect: {other:?}"),
        }
        // The connection is cleared: a new request fails at once.
        assert_eq!(
            handle.send_request("grappa:user:bob", "raw", serde_json::json!({})),
            Err(CommandFailure::NotConnected)
        );

        handle.shutdown();
        server.abort();
    }

    #[tokio::test]
    async fn phx_close_on_an_unrelated_topic_keeps_the_session() {
        let (url, server) = mock_user_close_server("other", None).await;
        let (handle, mut events) = spawn_session(url, "token".to_string(), "bob".to_string());

        // The marker on the user topic arrives after the close frame.
        loop {
            match next_event(&mut events).await {
                SessionEvent::Connected { .. } => {}
                SessionEvent::Frame(frame) if frame.event == "marker" => break,
                SessionEvent::Frame(_) => {}
                other => panic!("the session must stay up: {other:?}"),
            }
        }
        // A request is still accepted.
        assert!(handle
            .send_request("grappa:user:bob", "raw", serde_json::json!({}))
            .is_ok());

        handle.shutdown();
        server.abort();
    }

    #[tokio::test]
    async fn a_late_phx_close_for_an_old_join_keeps_the_session() {
        let (url, server) = mock_user_close_server("grappa:user:bob", Some("old-join")).await;
        let (handle, mut events) = spawn_session(url, "token".to_string(), "bob".to_string());

        loop {
            match next_event(&mut events).await {
                SessionEvent::Connected { .. } => {}
                SessionEvent::Frame(frame) if frame.event == "marker" => break,
                SessionEvent::Frame(_) => {}
                other => panic!("the session must stay up: {other:?}"),
            }
        }
        assert!(handle
            .send_request("grappa:user:bob", "raw", serde_json::json!({}))
            .is_ok());

        handle.shutdown();
        server.abort();
    }

    #[tokio::test]
    async fn a_pending_request_fails_when_the_user_topic_closes() {
        // The request is queued for the connection that the close ends.
        let (url, server) = mock_user_close_server("grappa:user:bob", None).await;
        let (handle, mut events) = spawn_session(url, "token".to_string(), "bob".to_string());
        assert!(matches!(
            next_non_frame(&mut events).await,
            SessionEvent::Connected { .. }
        ));
        // Race the close: the send is refused at once, or the session
        // reports the request as failed, or it reports the disconnect.
        if let Ok(message_ref) =
            handle.send_request("grappa:user:bob", "raw", serde_json::json!({}))
        {
            loop {
                match next_event(&mut events).await {
                    SessionEvent::CommandFailed {
                        message_ref: failed_ref,
                        ..
                    } if failed_ref == message_ref => break,
                    SessionEvent::Disconnected { .. } => break,
                    _ => {}
                }
            }
        }
        // Either way the session ended: no new request is accepted.
        loop {
            if handle
                .send_request("grappa:user:bob", "raw", serde_json::json!({}))
                .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        handle.shutdown();
        server.abort();
    }

    /// The next session event that is not a frame.
    async fn next_non_frame(events: &mut mpsc::UnboundedReceiver<SessionEvent>) -> SessionEvent {
        loop {
            match next_event(events).await {
                SessionEvent::Frame(_) => {}
                other => return other,
            }
        }
    }

    #[tokio::test]
    async fn a_missing_heartbeat_reply_reconnects_once_and_recovers() {
        let (url, mut connections, server) = mock_silent_then_answering_server().await;
        let timing = HeartbeatTiming {
            interval: Duration::from_millis(100),
            reply_timeout: Duration::from_millis(300),
            connect_timeout: Duration::from_secs(5),
            ..HeartbeatTiming::default()
        };
        let (handle, mut events) =
            spawn_session_timed(url, "token".to_string(), "bob".to_string(), timing);

        // The first connection joins, then gets no heartbeat reply.
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Connected { .. }
        ));
        match next_non_frame(&mut events).await {
            SessionEvent::Disconnected { reason, .. } => {
                assert_eq!(reason, "heartbeat reply missing")
            }
            other => panic!("expected a disconnect: {other:?}"),
        }
        // The existing reconnect path restores the session.
        assert!(matches!(
            next_non_frame(&mut events).await,
            SessionEvent::Connected { .. }
        ));
        // The second connection answers: it stays up for several intervals.
        // Frames (the join reply and the heartbeat replies) are expected.
        let end = tokio::time::Instant::now() + Duration::from_millis(1200);
        while let Ok(event) = tokio::time::timeout_at(end, next_event(&mut events)).await {
            match event {
                SessionEvent::Frame(_) => {}
                other => panic!("the answered session must stay up: {other:?}"),
            }
        }
        let mut accepted = 0;
        while let Ok(number) = connections.try_recv() {
            accepted = number;
        }
        assert_eq!(accepted, 2);

        handle.shutdown();
        server.abort();
    }

    fn join_reply(topic: &str, message_ref: &str) -> PhoenixMessage {
        PhoenixMessage {
            join_ref: Some(message_ref.to_string()),
            message_ref: Some(message_ref.to_string()),
            topic: topic.to_string(),
            event: "phx_reply".to_string(),
            payload: serde_json::json!({"status": "ok", "response": {}}),
        }
    }

    #[test]
    fn a_timely_join_reply_clears_the_wait() {
        let timeout = Duration::from_secs(15);
        let now = Instant::now();
        let mut watch = JoinWatch::default();
        assert!(watch.deadline(timeout).is_none());
        watch.sent("net", "4", now);
        assert_eq!(watch.deadline(timeout), Some(now + timeout));
        assert!(watch.reply(&join_reply("net", "4")));
        assert!(watch.deadline(timeout).is_none());
        assert!(watch.take_expired(now + timeout * 2, timeout).is_empty());
    }

    #[test]
    fn a_late_reply_cannot_clear_a_newer_join() {
        let timeout = Duration::from_secs(15);
        let now = Instant::now();
        let mut watch = JoinWatch::default();
        watch.sent("net", "4", now);
        // The topic joins again: the older join no longer counts.
        watch.sent("net", "9", now + Duration::from_secs(20));
        assert!(!watch.reply(&join_reply("net", "4")));
        assert!(!watch.reply(&join_reply("other", "9")));
        assert_eq!(watch.deadline(timeout), Some(now + Duration::from_secs(35)));
        assert!(watch.reply(&join_reply("net", "9")));
    }

    #[test]
    fn an_expired_join_is_removed_alone_and_its_late_reply_is_ignored() {
        let timeout = Duration::from_secs(15);
        let now = Instant::now();
        let mut watch = JoinWatch::default();
        watch.sent("net", "4", now);
        watch.sent("chan", "5", now + Duration::from_secs(10));
        let expired = watch.take_expired(now + timeout, timeout);
        assert_eq!(expired, vec![("net".to_string(), "4".to_string())]);
        // The late reply finds no wait, and the other join stays.
        assert!(!watch.reply(&join_reply("net", "4")));
        assert_eq!(watch.deadline(timeout), Some(now + Duration::from_secs(25)));
    }

    #[test]
    fn leaving_a_topic_cancels_its_pending_join() {
        let timeout = Duration::from_secs(15);
        let now = Instant::now();
        let mut watch = JoinWatch::default();
        watch.sent("net", "4", now);
        watch.cancel("net");
        assert!(watch.deadline(timeout).is_none());
        assert!(watch.take_expired(now + timeout, timeout).is_empty());
    }

    /// A mock Grappa that accepts connections one after the other and always
    /// answers heartbeats. It answers a `phx_join` of a topic by the script
    /// of that topic: `user_script` for the user topic, `net_script` for the
    /// topic `net`. Each entry is for one join in turn (across connections):
    /// `ok` answers, `silent` sends nothing, `stale` sends only an `ok` reply
    /// with the ref of the first join of that topic. A join past the script
    /// gets `ok`. It reports each join as `(connection, topic, join_ref)`.
    async fn mock_join_script_server(
        user_script: &'static [&'static str],
        net_script: &'static [&'static str],
    ) -> (
        String,
        mpsc::UnboundedReceiver<(u32, String, String)>,
        tokio::task::JoinHandle<()>,
    ) {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
        use tokio_tungstenite::tungstenite::http::HeaderValue;
        use tokio_tungstenite::tungstenite::Message;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!(
            "ws://{}/socket/websocket",
            listener.local_addr().expect("address")
        );
        let (joins_tx, joins_rx) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            let mut number = 0;
            let mut user_joins = 0;
            let mut net_joins = 0;
            let mut first_net_ref = String::new();
            loop {
                let (stream, _) = listener.accept().await.expect("accept");
                number += 1;
                #[allow(clippy::result_large_err)]
                let select_phoenix = |_request: &Request,
                                      mut response: Response|
                 -> Result<Response, ErrorResponse> {
                    response.headers_mut().insert(
                        "sec-websocket-protocol",
                        HeaderValue::from_static("phoenix"),
                    );
                    Ok(response)
                };
                let mut socket = tokio_tungstenite::accept_hdr_async(stream, select_phoenix)
                    .await
                    .expect("handshake");
                while let Some(Ok(Message::Text(text))) = socket.next().await {
                    let frame = PhoenixMessage::from_json(text.as_str()).expect("frame");
                    let reply = if frame.event == HEARTBEAT_EVENT {
                        heartbeat_reply(&frame.message_ref.clone().unwrap_or_default())
                    } else if frame.event == "phx_join" {
                        let join_ref = frame.join_ref.clone().unwrap_or_default();
                        let _ = joins_tx.send((number, frame.topic.clone(), join_ref.clone()));
                        let action = if frame.topic == "net" {
                            net_joins += 1;
                            if net_joins == 1 {
                                first_net_ref = join_ref.clone();
                            }
                            net_script.get(net_joins - 1).copied().unwrap_or("ok")
                        } else {
                            user_joins += 1;
                            user_script.get(user_joins - 1).copied().unwrap_or("ok")
                        };
                        match action {
                            "ok" => join_reply(&frame.topic, &join_ref),
                            "stale" => join_reply(&frame.topic, &first_net_ref),
                            _ => continue,
                        }
                    } else {
                        continue;
                    };
                    let _ = socket
                        .send(Message::from(reply.to_json().expect("json")))
                        .await;
                }
            }
        });
        (url, joins_rx, server)
    }

    async fn next_join(
        joins: &mut mpsc::UnboundedReceiver<(u32, String, String)>,
    ) -> (u32, String, String) {
        tokio::time::timeout(Duration::from_secs(10), joins.recv())
            .await
            .expect("a join in time")
            .expect("the server is running")
    }

    fn join_timing(join_timeout: Duration) -> HeartbeatTiming {
        HeartbeatTiming {
            interval: Duration::from_secs(30),
            reply_timeout: Duration::from_secs(15),
            connect_timeout: Duration::from_secs(5),
            join_timeout,
            ..HeartbeatTiming::default()
        }
    }

    #[tokio::test]
    async fn a_missing_user_topic_join_reply_reconnects_and_recovers() {
        let (url, mut joins, server) = mock_join_script_server(&["silent"], &[]).await;
        let timing = join_timing(Duration::from_millis(300));
        let (handle, mut events) =
            spawn_session_timed(url, "token".to_string(), "bob".to_string(), timing);

        match next_non_frame(&mut events).await {
            SessionEvent::Reconnecting { reason, .. } => {
                assert_eq!(reason, "user topic join reply missing")
            }
            other => panic!("expected a reconnect: {other:?}"),
        }
        assert!(matches!(
            next_non_frame(&mut events).await,
            SessionEvent::Connected { .. }
        ));
        // Two connections, one user join on each.
        assert_eq!(next_join(&mut joins).await.0, 1);
        assert_eq!(next_join(&mut joins).await.0, 2);

        handle.shutdown();
        server.abort();
    }

    /// A mock Grappa that acknowledges every join. On the first connection it
    /// then stops reading, so the send buffer of the client fills up. Later
    /// connections read normally. It reports the connection number of every
    /// `raw` command it reads.
    async fn mock_non_reading_then_reading_server() -> (
        String,
        mpsc::UnboundedReceiver<u32>,
        tokio::task::JoinHandle<()>,
    ) {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
        use tokio_tungstenite::tungstenite::http::HeaderValue;
        use tokio_tungstenite::tungstenite::Message;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!(
            "ws://{}/socket/websocket",
            listener.local_addr().expect("address")
        );
        let (raw_tx, raw_rx) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            let mut number = 0;
            loop {
                let (stream, _) = listener.accept().await.expect("accept");
                number += 1;
                #[allow(clippy::result_large_err)]
                let select_phoenix = |_request: &Request,
                                      mut response: Response|
                 -> Result<Response, ErrorResponse> {
                    response.headers_mut().insert(
                        "sec-websocket-protocol",
                        HeaderValue::from_static("phoenix"),
                    );
                    Ok(response)
                };
                let mut socket = tokio_tungstenite::accept_hdr_async(stream, select_phoenix)
                    .await
                    .expect("handshake");
                let raw_tx = raw_tx.clone();
                let reads_on = number >= 2;
                tokio::spawn(async move {
                    while let Some(Ok(Message::Text(text))) = socket.next().await {
                        let frame = PhoenixMessage::from_json(text.as_str()).expect("frame");
                        if frame.event == "raw" {
                            let _ = raw_tx.send(number);
                            continue;
                        }
                        if frame.event != "phx_join" {
                            continue;
                        }
                        let reply = PhoenixMessage {
                            join_ref: frame.join_ref.clone(),
                            message_ref: frame.message_ref.clone(),
                            topic: frame.topic.clone(),
                            event: "phx_reply".to_string(),
                            payload: serde_json::json!({"status": "ok", "response": {}}),
                        };
                        let _ = socket
                            .send(Message::from(reply.to_json().expect("json")))
                            .await;
                        if !reads_on {
                            // Hold the socket open and read nothing more.
                            std::future::pending::<()>().await;
                        }
                    }
                });
            }
        });
        (url, raw_rx, server)
    }

    #[tokio::test]
    async fn a_stalled_write_reports_one_failure_and_recovers_without_a_resend() {
        let (url, mut raw, server) = mock_non_reading_then_reading_server().await;
        let timing = HeartbeatTiming {
            write_timeout: Duration::from_millis(300),
            ..HeartbeatTiming::default()
        };
        let (handle, mut events) =
            spawn_session_timed(url, "token".to_string(), "bob".to_string(), timing);
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Connected { .. }
        ));

        // The peer reads nothing: the writes fill the buffers and then stall.
        let big = serde_json::json!({ "data": "x".repeat(1 << 20) });
        for _ in 0..256 {
            if handle
                .send_request("grappa:user:bob", "raw", big.clone())
                .is_err()
            {
                break;
            }
        }
        // Each command reports at most one failure.
        let mut failed = std::collections::HashSet::new();
        let reason = loop {
            match next_non_frame(&mut events).await {
                SessionEvent::CommandFailed {
                    message_ref,
                    failure,
                } => {
                    assert_eq!(failure, CommandFailure::SendFailed);
                    assert!(failed.insert(message_ref));
                }
                SessionEvent::Disconnected { reason, .. } => break reason,
                other => panic!("expected a disconnect: {other:?}"),
            }
        };
        assert!(reason.contains("write timed out"), "{reason}");
        assert!(!failed.is_empty());

        // The session reconnects and works again. The requests that were
        // still queued belong to the old connection: they fail at once and
        // go out on no connection.
        loop {
            match next_non_frame(&mut events).await {
                SessionEvent::Connected { .. } => break,
                SessionEvent::CommandFailed {
                    message_ref,
                    failure: CommandFailure::NotConnected,
                } => assert!(failed.insert(message_ref)),
                other => panic!("expected a new connection: {other:?}"),
            }
        }
        // A command whose delivery is unknown is not sent again.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(raw.try_recv().is_err());
        handle
            .send_request("grappa:user:bob", "raw", serde_json::json!({}))
            .expect("the session is connected");
        let number = tokio::time::timeout(Duration::from_secs(5), raw.recv())
            .await
            .expect("the new command arrives")
            .expect("server alive");
        assert_eq!(number, 2);

        handle.shutdown();
        server.abort();
    }

    /// A mock Grappa that acknowledges every join and reports the event name
    /// of every other frame it reads.
    async fn mock_reporting_server() -> (
        String,
        mpsc::UnboundedReceiver<String>,
        tokio::task::JoinHandle<()>,
    ) {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
        use tokio_tungstenite::tungstenite::http::HeaderValue;
        use tokio_tungstenite::tungstenite::Message;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!(
            "ws://{}/socket/websocket",
            listener.local_addr().expect("address")
        );
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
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
            while let Some(Ok(Message::Text(text))) = socket.next().await {
                let frame = PhoenixMessage::from_json(text.as_str()).expect("frame");
                if frame.event != "phx_join" {
                    let _ = events_tx.send(frame.event.clone());
                    continue;
                }
                let reply = PhoenixMessage {
                    join_ref: frame.join_ref.clone(),
                    message_ref: frame.message_ref.clone(),
                    topic: frame.topic.clone(),
                    event: "phx_reply".to_string(),
                    payload: serde_json::json!({"status": "ok", "response": {}}),
                };
                let _ = socket
                    .send(Message::from(reply.to_json().expect("json")))
                    .await;
            }
        });
        (url, events_rx, server)
    }

    #[tokio::test]
    async fn close_still_sends_the_goodbye_after_a_command_that_shutdown_refused() {
        let (url, mut frames, server) = mock_reporting_server().await;
        let (handle, mut events) = spawn_session(url, "token".to_string(), "bob".to_string());
        assert!(matches!(
            next_event(&mut events).await,
            SessionEvent::Connected { .. }
        ));
        // Both go to the session before it runs again, so the shutdown flag
        // is set when it reaches the request.
        let sent = handle
            .send_request("grappa:user:bob", "raw", serde_json::json!({}))
            .expect("the session is connected");
        let flushed = handle.close();
        tokio::time::timeout(Duration::from_secs(5), flushed)
            .await
            .expect("the goodbye is flushed in time")
            .expect("the session answers");

        let mut seen = Vec::new();
        while !seen.contains(&"client_closing".to_string()) {
            let name = tokio::time::timeout(Duration::from_secs(5), frames.recv())
                .await
                .expect("the goodbye arrives")
                .expect("server alive");
            seen.push(name);
        }
        assert!(!seen.contains(&"raw".to_string()), "{seen:?}");

        // The refused request reports one failure, and the link does not
        // count as lost.
        let mut failed = false;
        while let Ok(Some(event)) =
            tokio::time::timeout(Duration::from_millis(300), events.recv()).await
        {
            match event {
                SessionEvent::Frame(_) => {}
                SessionEvent::CommandFailed {
                    message_ref,
                    failure,
                } => {
                    assert_eq!(message_ref, sent);
                    assert_eq!(failure, CommandFailure::SendFailed);
                    assert!(!failed);
                    failed = true;
                }
                other => panic!("the link must not count as lost: {other:?}"),
            }
        }
        assert!(failed);
        server.abort();
    }

    #[tokio::test]
    async fn a_missing_join_reply_of_another_topic_joins_it_again_without_reconnect() {
        let (url, mut joins, server) = mock_join_script_server(&[], &["silent"]).await;
        let timing = join_timing(Duration::from_millis(300));
        let (handle, mut events) =
            spawn_session_timed(url, "token".to_string(), "bob".to_string(), timing);
        assert!(matches!(
            next_non_frame(&mut events).await,
            SessionEvent::Connected { .. }
        ));
        handle.join_topic("net", true);

        let (_, topic, first_ref) = next_join(&mut joins).await;
        assert_ne!(topic, "net");
        let (_, topic, first_ref_net) = next_join(&mut joins).await;
        assert_eq!(topic, "net");
        assert_ne!(first_ref, first_ref_net);
        // The rejoin has a new ref and the same connection.
        let (connection, topic, second_ref) = next_join(&mut joins).await;
        assert_eq!((connection, topic.as_str()), (1, "net"));
        assert_ne!(first_ref_net, second_ref);

        handle.shutdown();
        server.abort();
    }

    #[tokio::test]
    async fn a_delayed_reply_of_an_expired_join_does_not_end_the_newer_wait() {
        // Join 1 gets no reply. Join 2 gets only the old reply of join 1,
        // so its own deadline must still end it and join 3 must follow.
        let (url, mut joins, server) = mock_join_script_server(&[], &["silent", "stale"]).await;
        let timing = join_timing(Duration::from_millis(300));
        let (handle, mut events) =
            spawn_session_timed(url, "token".to_string(), "bob".to_string(), timing);
        assert!(matches!(
            next_non_frame(&mut events).await,
            SessionEvent::Connected { .. }
        ));
        handle.join_topic("net", true);

        let mut net_refs = Vec::new();
        while net_refs.len() < 3 {
            let (_, topic, join_ref) = next_join(&mut joins).await;
            if topic == "net" {
                net_refs.push(join_ref);
            }
        }
        assert_ne!(net_refs[0], net_refs[1]);
        assert_ne!(net_refs[1], net_refs[2]);

        handle.shutdown();
        server.abort();
    }

    #[tokio::test]
    async fn shutdown_cancels_a_pending_join_before_the_deadline() {
        let (url, mut joins, server) = mock_join_script_server(&["silent"], &[]).await;
        let timing = join_timing(Duration::from_millis(500));
        let (handle, mut events) =
            spawn_session_timed(url, "token".to_string(), "bob".to_string(), timing);
        let _ = next_join(&mut joins).await;
        handle.shutdown();
        // The session ends at once: no reconnect after the deadline. The
        // reply to the first heartbeat can still be in the channel.
        let limit = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match tokio::time::timeout_at(limit, events.recv())
                .await
                .expect("the session stops")
            {
                None => break,
                Some(SessionEvent::Frame(_)) => {}
                Some(other) => panic!("unexpected event: {other:?}"),
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn leaving_a_topic_cancels_its_pending_join_before_the_deadline() {
        let (url, mut joins, server) = mock_join_script_server(&[], &["silent"]).await;
        let timing = join_timing(Duration::from_millis(500));
        let (handle, mut events) =
            spawn_session_timed(url, "token".to_string(), "bob".to_string(), timing);
        assert!(matches!(
            next_non_frame(&mut events).await,
            SessionEvent::Connected { .. }
        ));
        handle.join_topic("net", true);
        let _ = next_join(&mut joins).await;
        let (_, topic, _) = next_join(&mut joins).await;
        assert_eq!(topic, "net");
        handle.leave_topic("net");
        // No rejoin follows the expired deadline of the left topic.
        let more = tokio::time::timeout(Duration::from_millis(2500), joins.recv()).await;
        assert!(more.is_err(), "unexpected join: {more:?}");

        handle.shutdown();
        server.abort();
    }

    /// A mock endpoint that accepts TCP connections and never answers the
    /// upgrade request.
    async fn mock_stalled_upgrade_server() -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!(
            "ws://{}/socket/websocket",
            listener.local_addr().expect("address")
        );
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        (url, server)
    }

    #[tokio::test]
    async fn a_stalled_upgrade_times_out_and_reaches_the_backoff() {
        let (url, server) = mock_stalled_upgrade_server().await;
        let timing = HeartbeatTiming {
            interval: Duration::from_millis(100),
            reply_timeout: Duration::from_millis(300),
            connect_timeout: Duration::from_millis(200),
            ..HeartbeatTiming::default()
        };
        let (handle, mut events) =
            spawn_session_timed(url, "token".to_string(), "bob".to_string(), timing);
        match next_non_frame(&mut events).await {
            SessionEvent::Reconnecting { reason, .. } => {
                assert!(reason.starts_with("connect failed"), "{reason}");
                assert!(reason.contains("timed out"), "{reason}");
            }
            other => panic!("expected a reconnect: {other:?}"),
        }
        handle.shutdown();
        server.abort();
    }

    #[tokio::test]
    async fn shutdown_cancels_a_pending_upgrade_before_the_deadline() {
        let (url, server) = mock_stalled_upgrade_server().await;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let attempt = tokio::spawn(async move {
            connect_bounded(&url, "token", Duration::from_secs(60), &mut shutdown_rx).await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        shutdown_tx.send(true).expect("receiver alive");
        let result = tokio::time::timeout(Duration::from_secs(5), attempt)
            .await
            .expect("the attempt stops promptly")
            .expect("task");
        assert!(result.is_none());
        server.abort();
    }

    #[tokio::test]
    async fn a_failed_upgrade_returns_an_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!(
            "ws://{}/socket/websocket",
            listener.local_addr().expect("address")
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer).await;
            let _ = stream
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\n\r\n")
                .await;
        });
        let (_tx, mut rx) = watch::channel(false);
        let result = connect_bounded(&url, "token", Duration::from_secs(10), &mut rx)
            .await
            .expect("not shut down");
        assert!(result.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn a_valid_upgrade_returns_a_socket() {
        let (url, _connections, server) = mock_silent_then_answering_server().await;
        let (_tx, mut rx) = watch::channel(false);
        let result = connect_bounded(&url, "token", Duration::from_secs(10), &mut rx)
            .await
            .expect("not shut down");
        assert!(result.is_ok());
        server.abort();
    }
}
