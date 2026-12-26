//! Messages that did not go out. Each one stays in memory with its reply,
//! tied to its window, until it is the draft again or the user discards it.
//! Nothing here reaches the disk, and a new session drops it all.

use super::*;

/// What became of a line sent from the compose field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SendOutcome {
    /// The line was sent or handled. Its pending copy is not needed.
    Done,
    /// The line was not sent, or the server did not confirm it.
    Failed,
}

/// The pending copy of a line and of the reply it carries.
pub(crate) struct Unsent {
    text: String,
    reply: Option<reply_presence::ReplyContext>,
}

/// Sends a line of the compose field. The draft and the reply of the window
/// are set aside first, and a failure keeps them. The restore is a command of
/// its own: the edits made during the send are handled before it.
pub(crate) async fn send_composed(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    worker: &mpsc::UnboundedSender<WorkerCommand>,
    body: String,
    aliases: Option<Aliases>,
) {
    let pending = state.windows.current_channel.clone().map(|key| {
        state.transcript.drafts.remove(&key);
        let unsent = Unsent {
            text: body.clone(),
            reply: state.transcript.reply_contexts.remove(&key),
        };
        (key, unsent)
    });
    let outcome = handle_send_message(state, ui, body, aliases).await;
    if let (SendOutcome::Failed, Some((key, unsent))) = (outcome, pending) {
        state
            .transcript
            .unsent
            .entry(key.clone())
            .or_default()
            .push_back(unsent);
        let _ = worker.send(WorkerCommand::RestoreUnsent(Some(key)));
    }
}

/// Makes the oldest held line of a window (`None` is the open one) its draft
/// again, with its reply. A window with a newer draft keeps that draft, and
/// the line stays held. In the open window, the line and its reply also stay
/// held until the compose field takes the text.
pub(crate) fn restore(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    key: Option<(String, String)>,
) {
    let Some((key, text)) = offer(state, ui, key) else {
        return;
    };
    let Some(worker) = state.conn.chat_rebuild_tx.clone() else {
        return;
    };
    let _ = ui.upgrade_in_event_loop(move |ui| {
        if ui.get_window_source_network() == key.0.as_str()
            && ui.get_window_source_target() == key.1.as_str()
            && ui.get_compose_text().is_empty()
        {
            ui.set_compose_text(text.as_str().into());
            ui.set_compose_focus_request(ui.get_compose_focus_request() + 1);
            // The worker handles the earlier edits before this answer.
            let _ = worker.send(WorkerCommand::UnsentShown { key, text });
        }
    });
}

/// The worker part of [`restore`]. A closed window takes its line at once.
/// For the open window, returns the line that the compose field must take.
pub(crate) fn offer(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    key: Option<(String, String)>,
) -> Option<((String, String), String)> {
    let key = key.or_else(|| state.windows.current_channel.clone())?;
    if state.transcript.drafts.contains_key(&key) {
        return None;
    }
    let text = state.transcript.unsent.get(&key)?.front()?.text.clone();
    if state.windows.current_channel.as_ref() == Some(&key) {
        return Some((key, text));
    }
    accept(state, ui, &key, &text);
    None
}

/// Makes the held line `text` the draft of `key`, with its reply. Does nothing
/// when that line is not the oldest one now.
pub(crate) fn accept(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    key: &(String, String),
    text: &str,
) {
    let oldest = state.transcript.unsent.get(key).and_then(VecDeque::front);
    if oldest.is_none_or(|line| line.text != text) {
        return;
    }
    let Some(Unsent { text, reply }) = take_oldest(state, key) else {
        return;
    };
    state.transcript.drafts.insert(key.clone(), text);
    if let Some(mut reply) = reply {
        // The held text can name a nick that the author does not have now.
        let rewrite = reply.sync_quote();
        state.transcript.reply_contexts.insert(key.clone(), reply);
        // A new roster can arrive without a presence event.
        reply_presence::refresh_roster(state, key);
        if let Some(rewrite) = rewrite {
            reply_presence::apply_draft_rewrite(state, ui, key, rewrite);
        }
    }
    reply_presence::push_reply_presence(state, ui);
}

/// The replies of the held lines of a window. They follow the presence events
/// of the channel, but their text changes only in [`accept`].
pub(crate) fn held_replies<'a>(
    held: &'a mut HashMap<(String, String), VecDeque<Unsent>>,
    key: &(String, String),
) -> impl Iterator<Item = &'a mut reply_presence::ReplyContext> + 'a {
    held.get_mut(key)
        .into_iter()
        .flatten()
        .filter_map(|line| line.reply.as_mut())
}

/// Ends the replies of the held lines of a channel. The text stays held.
pub(crate) fn drop_held_replies(
    held: &mut HashMap<(String, String), VecDeque<Unsent>>,
    network: &str,
    channel: &str,
) {
    let key = window_state_key(network, channel);
    for (_, lines) in held
        .iter_mut()
        .filter(|((known_network, known_channel), _)| {
            window_state_key(known_network, known_channel) == key
        })
    {
        for line in lines {
            line.reply = None;
        }
    }
}

/// The user gives up the oldest held line of the open window.
pub(crate) fn discard(state: &mut WorkerState) {
    if let Some(key) = state.windows.current_channel.clone() {
        take_oldest(state, &key);
    }
}

fn take_oldest(state: &mut WorkerState, key: &(String, String)) -> Option<Unsent> {
    let held = state.transcript.unsent.get_mut(key)?;
    let oldest = held.pop_front();
    if held.is_empty() {
        state.transcript.unsent.remove(key);
    }
    oldest
}

/// Whether the open window holds a line that was not sent.
pub(crate) fn held_in_open_window(state: &WorkerState) -> bool {
    state
        .windows
        .current_channel
        .as_ref()
        .is_some_and(|key| state.transcript.unsent.contains_key(key))
}

/// Whether a failed post can still have reached the server: the request went
/// out and no clear answer came back.
pub(crate) fn is_uncertain(err: &GrappaClientError) -> bool {
    match err {
        GrappaClientError::Http(err) => !err.is_connect() && !err.is_builder(),
        GrappaClientError::Rejected { status, .. } => matches!(status.as_u16(), 408 | 502 | 504),
        // The server answered with a success, but not with a usable reply.
        GrappaClientError::InvalidResponse(_) => true,
        GrappaClientError::InvalidUrl(_) | GrappaClientError::TooLarge { .. } => false,
    }
}
