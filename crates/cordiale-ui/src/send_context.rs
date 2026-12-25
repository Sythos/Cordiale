// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)

//! Binds an outgoing request to the window that showed when the user pressed
//! Send. The worker handles commands later, and the open window can change
//! before that. A request that no longer matches is refused: it is never sent
//! to another target.

use super::*;

/// The window the composer showed for one request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SendContext {
    /// The signed-in session, empty when there is none.
    pub(crate) session: String,
    pub(crate) network: String,
    /// The window name. It has the lock label for an encrypted entry.
    pub(crate) window: String,
    /// The nick of a query, the window name for every other window.
    pub(crate) recipient: String,
    pub(crate) query: bool,
    /// The window requires encryption.
    pub(crate) encrypted: bool,
}

impl SendContext {
    pub(crate) fn of_ui(ui: &AppWindow) -> Self {
        let query = ui.get_current_query();
        let window = ui.get_window_source_target().to_string();
        Self {
            session: ui.get_admin_e2e_session().to_string(),
            network: ui.get_window_source_network().to_string(),
            recipient: if query {
                ui.get_current_query_peer_nick().to_string()
            } else {
                window.clone()
            },
            window,
            query,
            // The locked flag keeps its value after the user leaves a query.
            encrypted: query && ui.get_current_query_locked(),
        }
    }

    /// The key of the draft and the reply of the source window.
    pub(crate) fn key(&self) -> (String, String) {
        (self.network.clone(), self.window.clone())
    }

    /// True when the worker still has this window open, for the same session,
    /// recipient and encryption mode.
    pub(crate) fn matches(&self, state: &WorkerState) -> bool {
        let same_window = match &state.windows.current_channel {
            Some((network, window)) => *network == self.network && *window == self.window,
            None => self.network.is_empty() && self.window.is_empty(),
        };
        same_window
            && self.session == current_identity_session(state)
            && self.query == state.windows.current_query
            && self.encrypted == open_locked_window(state).is_some()
            && (!self.query
                || self.encrypted
                || self.recipient == query_send_target(state, &self.network, &self.window))
    }
}

/// Body of the `WorkerCommand::SendMessage` arm of `run_worker`. `composer`
/// is set for the text of the compose box, which owns a draft and a reply.
pub(crate) async fn handle_send_request(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    body: String,
    context: SendContext,
    composer: bool,
) {
    if !context.matches(state) {
        refuse_stale_send(state, ui, body, context, composer);
        return;
    }
    handle_send_message(state, ui, body).await;
    if composer {
        // The source window, also when the command opened another one.
        let key = context.key();
        state.transcript.drafts.remove(&key);
        state.transcript.reply_contexts.remove(&key);
    }
    reply_presence::push_reply_presence(state, ui);
}

/// Sends nothing. The text goes back to the draft of its own window, unless
/// its session has ended.
fn refuse_stale_send(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    body: String,
    context: SendContext,
    composer: bool,
) {
    let keep = composer
        && !context.window.is_empty()
        && context.session == current_identity_session(state);
    if keep {
        state.transcript.drafts.insert(context.key(), body.clone());
    }
    let _ = ui.upgrade_in_event_loop(move |ui| {
        // The source window can still show, for example after its peer
        // changed nick.
        if keep
            && ui.get_window_source_network().as_str() == context.network
            && ui.get_window_source_target().as_str() == context.window
            && ui.get_compose_text().is_empty()
        {
            ui.set_compose_text(body.into());
        }
        ui.set_status_kind("send-window-changed".into());
    });
}

/// True when an upload can start in the open window. Otherwise it removes a
/// generated file and tells the user.
pub(crate) fn upload_still_applies(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    file: &reviewed_file::ReviewedFile,
    context: &SendContext,
) -> bool {
    if context.matches(state) {
        return true;
    }
    temp_files::discard_generated(file.path());
    let _ = ui.upgrade_in_event_loop(|ui| ui.set_status_kind("attach-window-changed".into()));
    false
}

/// The user asked for another window: Send stays off until the worker shows
/// it. Run it on the UI thread.
pub(crate) fn window_switch_requested(ui: &AppWindow) {
    ui.set_window_switches_pending(ui.get_window_switches_pending() + 1);
}

/// The worker has published the window of one request. It does this once for
/// each request, also when the window did not change.
pub(crate) fn acknowledge_window_switch(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    if !std::mem::take(&mut state.windows.switch_unacknowledged) {
        return;
    }
    let _ = ui.upgrade_in_event_loop(|ui| {
        ui.set_window_switches_pending((ui.get_window_switches_pending() - 1).max(0));
    });
}
