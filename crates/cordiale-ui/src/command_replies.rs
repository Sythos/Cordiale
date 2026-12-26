// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)

//! The commands of the user topic that are owed a reply. Each one has a
//! deadline, goes out once, and gets one outcome in the status bar. A late
//! reply is ignored.

use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use cordiale_core::session::CommandFailure;

use super::expired_refs::{ExpiredRefs, PENDING_REF_LIMIT};
use super::*;

/// How long a command waits for its reply. The value is above the longest
/// bounded wait of the server.
pub(crate) const COMMAND_REPLY_TIMEOUT: Duration = Duration::from_secs(20);

/// The commands that nobody waits for. `client_closing` gets no reply. The
/// result of the other ones is a later push.
pub(crate) const FIRE_AND_FORGET_VERBS: [&str; 4] = [
    "banlist",
    "client_closing",
    "close_query_window",
    "open_query_window",
];

/// The commands whose result has its own view or message. An `ok` reply adds
/// no status message for them.
const VERBS_WITH_OWN_RESULT: [&str; 12] = [
    "admin", "info", "invite", "links", "lusers", "motd", "names", "recover", "version", "who",
    "whois", "whowas",
];

/// What the status bar says about a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CommandOutcome {
    /// The server replied `ok`.
    Accepted,
    /// No reply came before the deadline.
    NoReply,
    /// The command did not go out: no connection, or no joined topic.
    NotConnected,
    /// The command did not go out: the push failed.
    SendFailed,
    /// The connection closed before the reply.
    ConnectionLost,
}

impl CommandOutcome {
    pub(crate) fn status_kind(self) -> &'static str {
        match self {
            Self::Accepted => "command-accepted",
            Self::NoReply => "command-no-reply",
            Self::NotConnected => "command-not-connected",
            Self::SendFailed => "command-send-failed",
            Self::ConnectionLost => "command-connection-lost",
        }
    }

    /// Whether the command certainly did not reach the server.
    fn not_sent(self) -> bool {
        matches!(self, Self::NotConnected | Self::SendFailed)
    }
}

/// A command that waits for its reply. It holds no argument of the command:
/// an argument can be a password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PendingCommand {
    pub(crate) verb: String,
    /// The slug of the network of the command.
    pub(crate) network: String,
    deadline: Instant,
}

impl PendingCommand {
    /// The command as the user knows it.
    pub(crate) fn label(&self) -> String {
        command_label(&self.verb)
    }

    /// The status that an `ok` reply shows. `None` for a command with its own
    /// result.
    pub(crate) fn accepted_status(&self) -> Option<(&'static str, String)> {
        (!VERBS_WITH_OWN_RESULT.contains(&self.verb.as_str()))
            .then(|| (CommandOutcome::Accepted.status_kind(), self.label()))
    }
}

fn command_label(verb: &str) -> String {
    match verb {
        "raw" => "/quote".to_string(),
        "topic_clear" => "/topic -delete".to_string(),
        _ => format!("/{verb}"),
    }
}

/// An outcome that the status bar does not show yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CommandNotice {
    pub(crate) outcome: CommandOutcome,
    pub(crate) verb: String,
    pub(crate) network: String,
}

/// What a `phx_reply` ref means for the pending commands.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CommandReply {
    /// The reply to a command that is still in time.
    Live(PendingCommand),
    /// The reply to a command after its deadline, before the timer ran.
    TimedOut(PendingCommand),
    /// The reply to a command that already has its outcome: ignore it.
    Late,
    /// Not the reply to a command.
    Unrelated,
}

#[derive(Default)]
struct Book {
    pending: HashMap<String, PendingCommand>,
    /// Refs that expired or lost the connection: their replies are dropped.
    expired: ExpiredRefs,
    notices: Vec<CommandNotice>,
    /// Commands that a dropped connection lost, reported again after the
    /// reconnect.
    lost: Vec<CommandNotice>,
}

/// The commands of one session, keyed by their push ref. The senders only
/// read the worker state, so the book has its own lock.
#[derive(Default)]
pub(crate) struct CommandRequests {
    book: Mutex<Book>,
}

impl CommandRequests {
    fn book(&self) -> MutexGuard<'_, Book> {
        // The book stays usable after a panic of another holder.
        self.book
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn track(&self, message_ref: String, network: &str, verb: &str, now: Instant) {
        let mut book = self.book();
        if book.pending.len() >= PENDING_REF_LIMIT {
            let oldest = book
                .pending
                .iter()
                .min_by_key(|(_, pending)| pending.deadline)
                .map(|(message_ref, _)| message_ref.clone());
            if let Some(oldest) = oldest {
                let notice = end_one(&mut book, oldest, CommandOutcome::NoReply, now);
                book.notices.extend(notice);
            }
        }
        book.pending.insert(
            message_ref,
            PendingCommand {
                verb: verb.to_string(),
                network: network.to_string(),
                deadline: now + COMMAND_REPLY_TIMEOUT,
            },
        );
    }

    /// Records a command that did not go out.
    pub(crate) fn unsent(&self, network: &str, verb: &str, failure: CommandFailure) {
        self.book().notices.push(CommandNotice {
            outcome: failure_outcome(failure),
            verb: verb.to_string(),
            network: network.to_string(),
        });
    }

    /// The session could not send the tracked command `message_ref`.
    pub(crate) fn fail(&self, message_ref: &str, failure: CommandFailure) {
        let pending = self.book().pending.remove(message_ref);
        if let Some(pending) = pending {
            self.unsent(&pending.network, &pending.verb, failure);
        }
    }

    /// Takes the command that `message_ref` answers, if any.
    pub(crate) fn take_reply(&self, message_ref: &str, now: Instant) -> CommandReply {
        let mut book = self.book();
        if let Some(pending) = book.pending.remove(message_ref) {
            if now < pending.deadline {
                CommandReply::Live(pending)
            } else {
                CommandReply::TimedOut(pending)
            }
        } else if book.expired.take(message_ref, now) {
            CommandReply::Late
        } else {
            CommandReply::Unrelated
        }
    }

    /// The earliest deadline of the pending commands.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.book()
            .pending
            .values()
            .map(|pending| pending.deadline)
            .min()
    }

    /// Ends the commands whose deadline is not after `now`.
    pub(crate) fn expire(&self, now: Instant) {
        let mut book = self.book();
        let ended = end_pending(&mut book, CommandOutcome::NoReply, now, |pending| {
            pending.deadline <= now
        });
        book.notices.extend(ended);
    }

    /// Ends every pending command after a dropped connection. No command is
    /// sent again.
    pub(crate) fn lose_connection(&self) {
        let mut book = self.book();
        let now = Instant::now();
        let ended = end_pending(&mut book, CommandOutcome::ConnectionLost, now, |_| true);
        if !ended.is_empty() {
            book.lost.extend(ended);
            // The message shows all the commands lost until the reconnect.
            let lost = book.lost.clone();
            book.notices.extend(lost);
        }
    }

    /// The session joined again. The reconnect statuses can hide the message
    /// of a lost command, so it shows once more.
    pub(crate) fn report_lost_again(&self) {
        let mut book = self.book();
        let lost = std::mem::take(&mut book.lost);
        book.notices.extend(lost);
    }

    pub(crate) fn take_notices(&self) -> Vec<CommandNotice> {
        std::mem::take(&mut self.book().notices)
    }

    /// The session ended or a new one starts: nothing of the old one stays.
    pub(crate) fn forget(&self) {
        *self.book() = Book::default();
    }
}

fn failure_outcome(failure: CommandFailure) -> CommandOutcome {
    match failure {
        CommandFailure::NotConnected | CommandFailure::NotJoined => CommandOutcome::NotConnected,
        CommandFailure::SendFailed | CommandFailure::Expired => CommandOutcome::SendFailed,
    }
}

/// Removes the pending commands that `ends` selects, remembers their refs and
/// returns their notices in label order.
fn end_pending(
    book: &mut Book,
    outcome: CommandOutcome,
    now: Instant,
    ends: impl Fn(&PendingCommand) -> bool,
) -> Vec<CommandNotice> {
    let refs: Vec<String> = book
        .pending
        .iter()
        .filter(|(_, pending)| ends(pending))
        .map(|(message_ref, _)| message_ref.clone())
        .collect();
    let mut notices: Vec<CommandNotice> = refs
        .into_iter()
        .filter_map(|message_ref| end_one(book, message_ref, outcome, now))
        .collect();
    notices.sort_by(|a, b| a.verb.cmp(&b.verb));
    notices
}

/// Removes one pending command, remembers its ref and returns its notice.
fn end_one(
    book: &mut Book,
    message_ref: String,
    outcome: CommandOutcome,
    now: Instant,
) -> Option<CommandNotice> {
    let pending = book.pending.remove(&message_ref)?;
    book.expired.insert(message_ref, now);
    Some(CommandNotice {
        outcome,
        verb: pending.verb,
        network: pending.network,
    })
}

/// The status of the last outcome in `notices`, with the labels of every
/// command that has that outcome.
pub(crate) fn notice_status(notices: &[CommandNotice]) -> Option<(&'static str, String)> {
    let outcome = notices.last()?.outcome;
    let mut labels: Vec<String> = notices
        .iter()
        .filter(|notice| notice.outcome == outcome)
        .map(|notice| command_label(&notice.verb))
        .collect();
    labels.sort();
    labels.dedup();
    Some((outcome.status_kind(), labels.join(", ")))
}

/// Whether `verb` is owed a reply.
pub(crate) fn needs_reply(verb: &str) -> bool {
    !FIRE_AND_FORGET_VERBS.contains(&verb)
}

/// Pushes `verb` on the user topic. A command that is owed a reply is tracked,
/// or recorded as not sent. `network` is the slug of its network.
pub(crate) fn push_command(state: &WorkerState, network: &str, verb: &str, payload: Value) {
    let awaited = needs_reply(verb);
    let requests = &state.conn.command_requests;
    let (Some(session), Some(identifier)) = (&state.conn.session, &state.conn.identifier) else {
        if awaited {
            requests.unsent(network, verb, CommandFailure::NotConnected);
        }
        return;
    };
    let topic = format!("grappa:user:{identifier}");
    if !awaited {
        session.send_command(topic, verb, payload);
        return;
    }
    match session.send_request(topic, verb, payload) {
        Ok(message_ref) => requests.track(message_ref, network, verb, Instant::now()),
        Err(failure) => requests.unsent(network, verb, failure),
    }
}

/// Shows the outcomes that wait for the status bar. It changes only the
/// status, so the compose field keeps its text.
pub(crate) fn report_command_notices(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let notices = state.conn.command_requests.take_notices();
    for notice in &notices {
        // An unsent `/lusers` gets no bundle, so it waits for none.
        if notice.verb == "lusers" && notice.outcome.not_sent() {
            state.panels.lusers_requested.remove(&notice.network);
        }
    }
    if let Some((kind, labels)) = notice_status(&notices) {
        persistence::log_line(&format!("{kind}: {labels}"));
        show_status_over_connection(ui, kind, labels);
    }
}

#[cfg(test)]
mod tests {
    use super::super::expired_refs::{EXPIRED_REF_LIMIT, EXPIRED_REF_TTL};
    use super::*;

    fn tracked(now: Instant) -> CommandRequests {
        let requests = CommandRequests::default();
        requests.track("t1".to_string(), "libera", "raw", now);
        requests
    }

    fn outcomes(requests: &CommandRequests) -> Vec<(CommandOutcome, String)> {
        requests
            .take_notices()
            .into_iter()
            .map(|notice| (notice.outcome, notice.verb))
            .collect()
    }

    #[test]
    fn a_reply_in_time_stops_the_deadline() {
        let now = Instant::now();
        let requests = tracked(now);
        assert_eq!(requests.next_deadline(), Some(now + COMMAND_REPLY_TIMEOUT));
        let CommandReply::Live(pending) = requests.take_reply("t1", now) else {
            panic!("the reply is in time");
        };
        assert_eq!(
            pending.accepted_status(),
            Some(("command-accepted", "/quote".to_string()))
        );
        assert_eq!(requests.next_deadline(), None);
        requests.expire(now + COMMAND_REPLY_TIMEOUT);
        assert!(outcomes(&requests).is_empty());
        assert_eq!(requests.take_reply("t1", now), CommandReply::Unrelated);
    }

    #[test]
    fn a_missing_reply_expires_at_the_deadline() {
        assert_eq!(COMMAND_REPLY_TIMEOUT, Duration::from_secs(20));
        let now = Instant::now();
        let requests = tracked(now);
        requests.expire(now + COMMAND_REPLY_TIMEOUT - Duration::from_millis(1));
        assert!(outcomes(&requests).is_empty());
        requests.expire(now + COMMAND_REPLY_TIMEOUT);
        assert_eq!(
            outcomes(&requests),
            vec![(CommandOutcome::NoReply, "raw".to_string())]
        );
        assert_eq!(requests.next_deadline(), None);
    }

    #[test]
    fn a_late_reply_does_not_answer_a_later_command() {
        let now = Instant::now();
        let requests = tracked(now);
        let later = now + COMMAND_REPLY_TIMEOUT;
        requests.expire(later);
        requests.track("t2".to_string(), "libera", "kick", later);

        assert_eq!(requests.take_reply("t1", later), CommandReply::Late);
        assert_eq!(
            requests.next_deadline(),
            Some(later + COMMAND_REPLY_TIMEOUT)
        );
        assert!(matches!(
            requests.take_reply("t2", later),
            CommandReply::Live(pending) if pending.verb == "kick"
        ));
    }

    #[test]
    fn a_reply_after_the_deadline_is_a_timeout() {
        let now = Instant::now();
        let requests = tracked(now);
        let later = now + COMMAND_REPLY_TIMEOUT;
        assert!(matches!(
            requests.take_reply("t1", later),
            CommandReply::TimedOut(_)
        ));
        // The reply arrived, so the book keeps nothing for this ref.
        assert_eq!(requests.take_reply("t1", later), CommandReply::Unrelated);
        assert!(requests.book().expired.is_empty());
    }

    #[test]
    fn thousands_of_timed_out_commands_stay_bounded() {
        let now = Instant::now();
        let requests = CommandRequests::default();
        let count = PENDING_REF_LIMIT * 16;
        for index in 0..count {
            requests.track(format!("t{index}"), "libera", "raw", now);
        }
        assert_eq!(requests.book().pending.len(), PENDING_REF_LIMIT);
        requests.expire(now + COMMAND_REPLY_TIMEOUT);
        assert!(requests.book().pending.is_empty());
        assert_eq!(requests.book().expired.len(), EXPIRED_REF_LIMIT);
        // Each command gets its outcome once.
        assert_eq!(outcomes(&requests).len(), count);
        requests.expire(now + COMMAND_REPLY_TIMEOUT);
        assert!(outcomes(&requests).is_empty());

        let later = now + COMMAND_REPLY_TIMEOUT;
        requests.track("new".to_string(), "libera", "kick", later);
        // Each ref has the same deadline, so take the refs that stayed.
        let kept: Vec<String> = (0..count)
            .map(|index| format!("t{index}"))
            .filter(|message_ref| requests.take_reply(message_ref, later) == CommandReply::Late)
            .collect();
        assert_eq!(kept.len(), EXPIRED_REF_LIMIT);
        assert!(requests.book().expired.is_empty());
        assert_eq!(requests.book().pending.len(), 1);
    }

    #[test]
    fn a_reply_after_the_time_limit_is_unrelated() {
        let now = Instant::now();
        let requests = tracked(now);
        let later = now + COMMAND_REPLY_TIMEOUT;
        requests.expire(later);
        assert_eq!(
            requests.take_reply("t1", later + EXPIRED_REF_TTL),
            CommandReply::Unrelated
        );
        assert!(requests.book().expired.is_empty());
    }

    #[test]
    fn a_failed_push_ends_its_command_at_once() {
        let now = Instant::now();
        let requests = tracked(now);
        requests.fail("t1", CommandFailure::SendFailed);
        requests.fail("unknown", CommandFailure::SendFailed);
        assert_eq!(
            outcomes(&requests),
            vec![(CommandOutcome::SendFailed, "raw".to_string())]
        );
        assert_eq!(requests.next_deadline(), None);
    }

    #[test]
    fn a_lost_command_shows_again_after_the_reconnect() {
        let now = Instant::now();
        let requests = tracked(now);
        let lost = vec![(CommandOutcome::ConnectionLost, "raw".to_string())];
        requests.lose_connection();
        assert_eq!(outcomes(&requests), lost);
        // A second failed attempt to connect adds nothing.
        requests.lose_connection();
        assert!(outcomes(&requests).is_empty());
        requests.report_lost_again();
        assert_eq!(outcomes(&requests), lost);
        requests.report_lost_again();
        assert!(outcomes(&requests).is_empty());
        assert_eq!(requests.take_reply("t1", now), CommandReply::Late);
    }

    #[test]
    fn a_command_without_a_session_is_reported_and_not_kept() {
        let mut state = WorkerState::new();
        state.panels.lusers_requested.insert("libera".to_string());
        for verb in FIRE_AND_FORGET_VERBS {
            push_command(&state, "libera", verb, serde_json::json!({}));
        }
        assert!(state.conn.command_requests.take_notices().is_empty());

        push_command(&state, "libera", "lusers", serde_json::json!({}));
        assert_eq!(state.conn.command_requests.next_deadline(), None);
        report_command_notices(&mut state, &slint::Weak::default());
        assert!(state.panels.lusers_requested.is_empty());
    }

    #[test]
    fn the_status_names_each_command_of_the_last_outcome() {
        let notice = |outcome, verb: &str| CommandNotice {
            outcome,
            verb: verb.to_string(),
            network: "libera".to_string(),
        };
        assert_eq!(notice_status(&[]), None);
        assert_eq!(
            notice_status(&[
                notice(CommandOutcome::NotConnected, "oper"),
                notice(CommandOutcome::NoReply, "kick"),
                notice(CommandOutcome::NoReply, "ban"),
            ]),
            Some(("command-no-reply", "/ban, /kick".to_string()))
        );
    }
}
