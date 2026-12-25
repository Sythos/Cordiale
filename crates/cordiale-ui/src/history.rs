use super::*;

/// The synthetic server window is absent from `boot.channels`; like Cicchetto,
/// load its scrollback explicitly and merge it with any already received push.
pub(crate) async fn fetch_server_window_history(state: &mut WorkerState, network: &str) -> bool {
    let Some(history) = HistoryClient::of(state) else {
        return false;
    };
    let key = (network.to_string(), SERVER_WINDOW_NAME.to_string());
    let after_id = query_high_water_id(state, &key);
    let rows = history
        .page(network, SERVER_WINDOW_NAME, after_id, after_id.map(|_| 200))
        .await;
    match rows {
        Ok(rows) => {
            merge_query_history(state, &key, &rows);
            true
        }
        Err(error) => {
            persistence::log_line(&format!(
                "server window history fetch failed for {network}: {error:?}"
            ));
            false
        }
    }
}

/// True when a channel window may lack the newest server rows: it is not
/// known to start at the first message and holds less than one page.
pub(crate) fn needs_recent_history(
    loaded_rows: usize,
    start_reached: bool,
    open_locked: bool,
) -> bool {
    !start_reached && !open_locked && loaded_rows < OLDER_HISTORY_PAGE
}

/// True when a full newest page starts after every loaded row: merging it
/// would leave a hole that paging back cannot fill, so the window is rebuilt.
pub(crate) fn recent_page_is_disjoint(
    loaded_newest: Option<i64>,
    page_oldest: Option<i64>,
    page_rows: usize,
) -> bool {
    page_rows >= CATCH_UP_PAGE
        && matches!((loaded_newest, page_oldest), (Some(loaded), Some(page)) if page > loaded)
}

/// Shows that the server refused a history request. The failed mark keeps the
/// pane from asking again by itself, and the pane offers no retry.
pub(crate) fn show_history_refusal(ui: &slint::Weak<AppWindow>) {
    let _ = ui.upgrade_in_event_loop(|ui| {
        ui.set_history_refused(true);
        ui.set_history_failed(true);
        ui.set_history_loading(false);
    });
}

/// `show_history_refusal`, only while `key` is the open window.
pub(crate) fn show_history_refusal_for(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    key: &(String, String),
) {
    if state.windows.current_channel.as_ref() == Some(key) {
        show_history_refusal(ui);
    }
}

/// Reads the newest page of `key` and merges it into the transcript by id.
/// Returns whether the page proves the start of history (a short page). On an
/// error the rows are untouched. `None` means that no session can ask.
pub(crate) async fn load_recent_history(
    state: &mut WorkerState,
    key: &(String, String),
) -> Option<Result<bool, HistoryError>> {
    let history = HistoryClient::of(state)?;
    let rows = match history
        .page(&key.0, &key.1, None, Some(CATCH_UP_PAGE))
        .await
    {
        Ok(rows) => rows,
        Err(error) => {
            persistence::log_line(&format!(
                "recent history fetch failed for {}/{}: {error:?}",
                key.0, key.1
            ));
            return Some(Err(error));
        }
    };
    let page_oldest = rows
        .iter()
        .filter_map(|row| row.get("id").and_then(Value::as_i64))
        .min();
    let messages = state.transcript.messages.entry(key.clone()).or_default();
    let loaded_newest = messages.iter().filter_map(|line| line.message_id).max();
    if recent_page_is_disjoint(loaded_newest, page_oldest, rows.len()) {
        messages.clear();
        state.transcript.history_start_reached.remove(key);
        state
            .transcript
            .history_cursors_fetched
            .retain(|(cursor_key, _)| cursor_key != key);
    }
    let messages = state.transcript.messages.entry(key.clone()).or_default();
    merge_rendered_messages(messages, rows.iter().map(render_history_entry));
    let start_reached = rows.len() < CATCH_UP_PAGE;
    if start_reached {
        state.transcript.history_start_reached.insert(key.clone());
    }
    publish_held_rows(state);
    Some(Ok(start_reached))
}

/// Reads the newest page of `key` and shows it if `key` is still the open
/// window. A failed request keeps the rows and reports the failure, so the
/// pane offers a retry, but not for a refused request.
pub(crate) async fn load_and_show_recent_history(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    key: &(String, String),
) {
    let loaded = load_recent_history(state, key).await;
    if state.windows.current_channel.as_ref() != Some(key) {
        return;
    }
    match loaded {
        Some(Ok(start_reached)) => show_older_history(state, ui, key, false, start_reached),
        Some(Err(HistoryError::Refused)) => show_history_refusal(ui),
        Some(Err(HistoryError::Failed(_))) | None => {
            let _ = ui.upgrade_in_event_loop(|ui| {
                ui.set_history_refused(false);
                ui.set_history_failed(true);
                ui.set_history_loading(false);
            });
        }
    }
}

/// Grappa leaves presence rows out of the history pages it serves while a
/// channel hides them, so a window loaded in that state has none to show
/// when Denoise goes off. Reads the newest page again and merges it in.
pub(crate) async fn reload_history_tail(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    key: &(String, String),
) {
    let Some(history) = HistoryClient::of(state) else {
        return;
    };
    let rows = match history
        .page(&key.0, &key.1, None, Some(CATCH_UP_PAGE))
        .await
    {
        Ok(rows) => rows,
        Err(error) => {
            persistence::log_line(&format!(
                "history reload failed for {}/{}: {error:?}",
                key.0, key.1
            ));
            if matches!(error, HistoryError::Refused) {
                show_history_refusal_for(state, ui, key);
            }
            return;
        }
    };
    let messages = state.transcript.messages.entry(key.clone()).or_default();
    merge_rendered_messages(messages, rows.iter().map(render_history_entry));
    if !state.windows.current_query && state.windows.current_channel.as_ref() == Some(key) {
        push_chat_lines_update(state, ui, key);
    }
}

/// Pages the open window's history back from its oldest known message
/// (`?before=`), like Cicchetto's scroll-to-top: the chat pane asks for it
/// when the reader reaches the oldest loaded line. A short page, or one
/// that brings nothing older, means the first message was reached; a
/// cursor already fetched is never asked for again.
pub(crate) async fn handle_load_older_history(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
) {
    // Every way out clears `history-loading`, and none of them lets the
    // pane ask again straight away: a failure waits for the reader, and a
    // window with nothing older to fetch is marked as fully loaded.
    let finish = |failed: bool, start_reached: bool| {
        let _ = ui.upgrade_in_event_loop(move |ui| {
            if start_reached {
                ui.set_history_start_reached(true);
            }
            ui.set_history_refused(false);
            ui.set_history_failed(failed);
            ui.set_history_loading(false);
        });
    };
    // A locked window holds all its rows already: Grappa has none to add.
    if open_locked_window(state).is_some() {
        finish(false, true);
        return;
    }
    let (Some(history), Some(key)) = (
        HistoryClient::of(state),
        state.windows.current_channel.clone(),
    ) else {
        finish(true, false);
        return;
    };
    let oldest = state
        .transcript
        .messages
        .get(&key)
        .and_then(|lines| lines.iter().filter_map(|line| line.message_id).min());
    // A DM that folds in the windows of the peer's older nicks pages each
    // window from its own oldest row.
    let sources = older_history_sources(state, &key);
    if !sources.is_empty() {
        let position_of = |lines: &[RenderedMessage], id: Option<i64>| {
            id.and_then(|id| lines.iter().position(|line| line.message_id == Some(id)))
        };
        let before = position_of(
            state
                .transcript
                .messages
                .get(&key)
                .map_or(&[][..], Vec::as_slice),
            oldest,
        );
        let Some((start_reached, refused)) =
            load_older_query_sources(state, &key, &sources, oldest).await
        else {
            if state.windows.current_channel.as_ref() == Some(&key) {
                finish(true, false);
            }
            return;
        };
        let after = position_of(
            state
                .transcript
                .messages
                .get(&key)
                .map_or(&[][..], Vec::as_slice),
            oldest,
        );
        let prepended = match (before, after) {
            (Some(before), Some(after)) => after.saturating_sub(before),
            _ => 0,
        };
        if start_reached {
            state.transcript.history_start_reached.insert(key.clone());
        }
        publish_held_rows(state);
        if state.windows.current_channel.as_ref() != Some(&key) {
            return;
        }
        show_older_history(state, ui, &key, prepended > 0, start_reached);
        // The other windows brought their rows; one of them was refused.
        if refused {
            show_history_refusal(ui);
        }
        return;
    }
    // A channel with no row yet has no cursor: read its newest page.
    if oldest.is_none() && !state.windows.current_query && key.1 != SERVER_WINDOW_NAME {
        load_and_show_recent_history(state, ui, &key).await;
        return;
    }
    // No line with a Grappa id (a server window), or a cursor already
    // fetched: there is no page left to ask for.
    let Some(oldest) = oldest.filter(|oldest| {
        !state
            .transcript
            .history_cursors_fetched
            .contains(&(key.clone(), *oldest))
    }) else {
        // A window left empty by a refused request has no proven start.
        if oldest.is_none() && history.has_refusal(&key.0, &key.1) {
            show_history_refusal(ui);
            return;
        }
        state.transcript.history_start_reached.insert(key);
        finish(false, true);
        return;
    };
    let rows = history
        .before(&key.0, &key.1, oldest, OLDER_HISTORY_PAGE)
        .await;
    let rows = match rows {
        Ok(rows) => rows,
        Err(HistoryError::Refused) => {
            show_history_refusal_for(state, ui, &key);
            return;
        }
        Err(err) => {
            persistence::log_line(&format!("older history fetch failed: {err:?}"));
            if state.windows.current_channel.as_ref() == Some(&key) {
                finish(true, false);
            }
            return;
        }
    };
    state
        .transcript
        .history_cursors_fetched
        .insert((key.clone(), oldest));
    let messages = state.transcript.messages.entry(key.clone()).or_default();
    let position_of_oldest = |lines: &[RenderedMessage]| {
        lines
            .iter()
            .position(|line| line.message_id == Some(oldest))
    };
    let before = position_of_oldest(messages);
    merge_rendered_messages(messages, rows.iter().map(render_history_entry));
    let prepended = match (before, position_of_oldest(messages)) {
        (Some(before), Some(after)) => after.saturating_sub(before),
        _ => 0,
    };
    let start_reached = rows.len() < OLDER_HISTORY_PAGE || prepended == 0;
    if start_reached {
        state.transcript.history_start_reached.insert(key.clone());
    }
    publish_held_rows(state);
    // The user may have switched window while the page was loading.
    if state.windows.current_channel.as_ref() != Some(&key) {
        return;
    }
    show_older_history(state, ui, &key, prepended > 0, start_reached);
}

/// Puts the rows of an older page above what the open window shows.
/// `keep_place` is true when the page added messages above the open ones: the
/// pane then keeps the line the reader had at the top.
fn show_older_history(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    key: &(String, String),
    keep_place: bool,
    start_reached: bool,
) {
    let key = key.clone();
    let lines = state
        .transcript
        .messages
        .get(&key)
        .cloned()
        .unwrap_or_default();
    let dark_theme = state.prefs.theme == Theme::Dark;
    refresh_mention_context(state);
    let roster = (!state.windows.current_query).then(|| {
        (
            state
                .transcript
                .members
                .get(&key)
                .cloned()
                .unwrap_or_default(),
            network_casemapping(state, &key.0),
            state.denoise_active(&key),
        )
    });
    let ui_handle = ui.clone();
    let _ = ui_handle.upgrade_in_event_loop(move |ui| {
        let model = match roster {
            Some((members, casemapping, denoise)) => {
                chat_lines_model_with_roster(&lines, dark_theme, &members, casemapping, denoise)
            }
            None => chat_lines_model(&lines, dark_theme),
        };
        // The page goes in above what's on screen, and
        // `current-channel-label` (appwindow.slint's cue for a real window
        // switch) isn't touched, so the pane doesn't jump to the newest
        // line. A pane following the newest line stays on it; otherwise
        // the line the reader had at the top is put back there.
        // Date separators are rows too: the pane's own row count and the
        // rows the new model adds are counted, so a separator at the page
        // boundary moves the anchor as well.
        let pane_rows = {
            use slint::Model as _;
            ui.get_chat_lines().row_count()
        };
        let anchor = (keep_place && !ui.get_chat_follow_bottom())
            .then(|| {
                prepend_scroll_anchor(
                    ui.get_chat_scroll_y(),
                    ui.get_chat_content_height(),
                    pane_rows,
                    model.len().saturating_sub(pane_rows),
                )
            })
            .flatten();
        show_chat_lines(&ui, model);
        ui.set_history_start_reached(start_reached);
        if let Some(anchor) = anchor {
            restore_chat_anchor(&ui, anchor);
        }
        ui.set_history_failed(false);
        ui.set_history_loading(false);
    });
    // After the model swap, so the start row is found in the new rows.
    unread_divider::refresh(state, ui);
}

/// The top line moves down by `prepended` rows when that many older lines
/// go in above the `old_rows` the pane had.
pub(crate) fn prepend_scroll_anchor(
    scroll_y: f32,
    content_height: f32,
    old_rows: usize,
    prepended: usize,
) -> Option<ChatAnchor> {
    if prepended == 0 {
        return None;
    }
    let anchor = top_line_anchor(scroll_y, content_height, old_rows, old_rows)?;
    Some(ChatAnchor {
        row: anchor.row + prepended,
        ..anchor
    })
}

/// Renders one `boot.heads` scrollback row the same way a live frame would
/// be, minus the `event`/`topic` envelope a bootstrap history row doesn't
/// have.
pub(crate) fn render_history_entry(value: &Value) -> RenderedMessage {
    render_message(value, None)
}

pub(crate) fn query_high_water_id(state: &WorkerState, key: &(String, String)) -> Option<i64> {
    state
        .transcript
        .messages
        .get(key)?
        .iter()
        .filter_map(|message| message.message_id)
        .max()
}

pub(crate) fn catch_up_plan(gap: u64) -> CatchUpPlan {
    if gap == 0 {
        CatchUpPlan::Nothing
    } else if gap > CATCH_UP_PAGE as u64 {
        CatchUpPlan::ReloadTail
    } else {
        CatchUpPlan::PageForward
    }
}

/// Notes, when the socket drops, the newest message id of every joined
/// channel: the point its catch-up resumes from. An anchor already noted
/// stays (a second drop before the catch-up ran must not skip rows).
pub(crate) fn note_catch_up_anchors(state: &mut WorkerState) {
    let anchors: Vec<((String, String), i64)> = state
        .windows
        .channel_entries
        .iter()
        .filter(|(network, channel, _)| {
            state
                .windows
                .window_states
                .get(&window_state_key(network, channel))
                == Some(&ChannelWindowState::Joined)
        })
        .filter_map(|(network, channel, _)| {
            let key = (network.clone(), channel.clone());
            let id = query_high_water_id(state, &key)?;
            Some((key, id))
        })
        .collect();
    for (key, id) in anchors {
        state.transcript.catch_up_anchors.entry(key).or_insert(id);
    }
}

/// Whether a REST error may go away by itself: no answer at all, a timeout,
/// a rate limit or a server-side failure. Other refusals will repeat.
pub(crate) fn catch_up_error_is_temporary(
    error: &cordiale_core::client::GrappaClientError,
) -> bool {
    use cordiale_core::client::StatusCode;
    let temporary_status = |status: StatusCode| {
        status.is_server_error()
            || status == StatusCode::TOO_MANY_REQUESTS
            || status == StatusCode::REQUEST_TIMEOUT
    };
    match error {
        cordiale_core::client::GrappaClientError::Http(inner) => {
            inner.status().is_none_or(temporary_status)
        }
        cordiale_core::client::GrappaClientError::Rejected { status, .. } => {
            temporary_status(*status)
        }
        _ => false,
    }
}

/// Wait before retry number `attempt` (1 for the first retry): the base wait
/// doubles each time, up to the cap.
pub(crate) fn catch_up_retry_delay(attempt: u32) -> std::time::Duration {
    let doublings = attempt.saturating_sub(1).min(16);
    CATCH_UP_RETRY_BASE
        .saturating_mul(1u32 << doublings)
        .min(CATCH_UP_RETRY_CAP)
}

/// Backfills the next queued channel, then schedules the one after it: the
/// requests go out one at a time and spaced out, never as a burst. A
/// temporary REST error puts the anchor back and delays the next step, up
/// to `CATCH_UP_MAX_ATTEMPTS` tries for the channel.
pub(crate) async fn handle_catch_up_next(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    worker_self: &mpsc::UnboundedSender<WorkerCommand>,
) {
    if state.conn.session.is_none() {
        state.transcript.catch_up_anchors.clear();
        state.transcript.catch_up_attempts.clear();
        return;
    }
    let Some((key, anchor)) = state.transcript.catch_up_anchors.pop_first() else {
        return;
    };
    let mut delay = CATCH_UP_PACING;
    if catch_up_channel(state, ui, &key, anchor).await {
        let attempts = state
            .transcript
            .catch_up_attempts
            .get(&key)
            .copied()
            .unwrap_or(0)
            + 1;
        let still_wanted = state.conn.session.is_some()
            && state
                .windows
                .window_states
                .get(&window_state_key(&key.0, &key.1))
                == Some(&ChannelWindowState::Joined);
        if attempts < CATCH_UP_MAX_ATTEMPTS && still_wanted {
            state
                .transcript
                .catch_up_attempts
                .insert(key.clone(), attempts);
            state
                .transcript
                .catch_up_anchors
                .entry(key)
                .or_insert(anchor);
            delay = catch_up_retry_delay(attempts);
        } else {
            persistence::log_line(&format!(
                "catch-up for {}/{} stopped after {attempts} tries",
                key.0, key.1
            ));
            state.transcript.catch_up_attempts.remove(&key);
        }
    } else {
        state.transcript.catch_up_attempts.remove(&key);
    }
    if !state.transcript.catch_up_anchors.is_empty() {
        let next = worker_self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = next.send(WorkerCommand::CatchUpNext);
        });
    }
}

/// Fetches what `key` missed after message `anchor` while the socket was
/// down. A gap of up to one page is read with `?after=`; a bigger one
/// replaces the window with the newest page and leaves a note where the
/// hole is, which scrolling up fills, like Cicchetto's far-behind reload.
/// Returns `true` when a temporary REST error means the anchor must stay.
async fn catch_up_channel(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    key: &(String, String),
    anchor: i64,
) -> bool {
    let Some(history) = HistoryClient::of(state) else {
        return false;
    };
    let plan = match history
        .count(&key.0, &key.1, anchor, Some(CATCH_UP_PROBE_CAP))
        .await
    {
        Ok(gap) => catch_up_plan(gap),
        // A server without the probe still answers `?after=`.
        Err(error) if error.status() == Some(cordiale_core::client::StatusCode::NOT_FOUND) => {
            CatchUpPlan::PageForward
        }
        Err(error) => {
            persistence::log_line(&format!(
                "catch-up probe failed for {}/{}: {error:?}",
                key.0, key.1
            ));
            if matches!(error, HistoryError::Refused) {
                show_history_refusal_for(state, ui, key);
            }
            return error.is_temporary();
        }
    };
    let rows = match plan {
        CatchUpPlan::Nothing => return false,
        CatchUpPlan::PageForward => {
            history
                .page(&key.0, &key.1, Some(anchor), Some(CATCH_UP_PAGE))
                .await
        }
        CatchUpPlan::ReloadTail => {
            history
                .page(&key.0, &key.1, None, Some(CATCH_UP_PAGE))
                .await
        }
    };
    let rows = match rows {
        Ok(rows) => rows,
        Err(error) => {
            persistence::log_line(&format!(
                "catch-up fetch failed for {}/{}: {error:?}",
                key.0, key.1
            ));
            if matches!(error, HistoryError::Refused) {
                show_history_refusal_for(state, ui, key);
            }
            return error.is_temporary();
        }
    };
    // The awaits above can outlast the session or the channel membership.
    if state.conn.session.is_none()
        || state
            .windows
            .window_states
            .get(&window_state_key(&key.0, &key.1))
            != Some(&ChannelWindowState::Joined)
    {
        return false;
    }
    let incoming: Vec<RenderedMessage> = rows.iter().map(render_history_entry).collect();
    if incoming.is_empty() {
        return false;
    }
    let messages = state.transcript.messages.entry(key.clone()).or_default();
    if plan == CatchUpPlan::ReloadTail {
        replace_with_history_tail(messages, incoming);
        state.transcript.history_start_reached.remove(key);
        state
            .transcript
            .history_cursors_fetched
            .retain(|(window, _)| window != key);
    } else {
        merge_rendered_messages(messages, incoming);
    }
    if !state.windows.current_query && state.windows.current_channel.as_ref() == Some(key) {
        push_members_update(state, ui, key);
        if plan == CatchUpPlan::ReloadTail {
            let _ = ui.upgrade_in_event_loop(|ui| ui.set_history_start_reached(false));
        }
    }
    false
}

/// Swaps a window's rows for the newest page, keeping the rows that came
/// in live after it, and puts a note above the page where the skipped
/// stretch is. The skipped rows are below what `?before=` pages from, so
/// scrolling up fills them in.
pub(crate) fn replace_with_history_tail(
    messages: &mut Vec<RenderedMessage>,
    tail: Vec<RenderedMessage>,
) {
    let newest = tail.iter().filter_map(|message| message.message_id).max();
    let first = tail
        .iter()
        .min_by(|a, b| compare_rendered_message_order(a, b));
    let (Some(newest), Some(first)) = (newest, first) else {
        return;
    };
    let note = RenderedMessage {
        timestamp: first.timestamp.clone(),
        nick: None,
        text: format!(
            "… more than {CATCH_UP_PAGE} messages were missed while disconnected; scroll up to load them"
        ),
        italic: true,
        message_id: None,
        server_time: first.server_time,
        presence_noise: false,
        rename_to: None,
        event_nick: None,
        nick_spans: Vec::new(),
        encrypted: false,
        dcc_result: None,
    };
    messages.retain(|message| message.message_id.is_some_and(|id| id > newest));
    merge_rendered_messages(messages, tail.into_iter().chain(std::iter::once(note)));
}

/// How many rows to drop from the old end of a window holding `len` rows:
/// none until it is more than `slack` past `cap`, then back down to `cap`.
pub(crate) fn history_excess(len: usize, cap: usize, slack: usize) -> usize {
    if len > cap.saturating_add(slack) {
        len - cap
    } else {
        0
    }
}

/// Drops a window's oldest rows (see `history_excess`) and returns how many
/// went. Nothing is dropped unless a row with a Grappa id is left: that id
/// is the `?before=` cursor the dropped rows are paged back in from.
pub(crate) fn trim_oldest_rows(
    messages: &mut Vec<RenderedMessage>,
    cap: usize,
    slack: usize,
) -> usize {
    let excess = history_excess(messages.len(), cap, slack);
    if excess == 0
        || !messages[excess..]
            .iter()
            .any(|message| message.message_id.is_some())
    {
        return 0;
    }
    messages.drain(..excess);
    excess
}

/// Trims one window's stored rows to `CHAT_HISTORY_CAP` when it is well past
/// it. The rows dropped are older than any left, so the window's history
/// paging state is reset: its start has not been reached any more, and a
/// cursor already fetched may now be the oldest row still held. Returns
/// whether anything was dropped.
pub(crate) fn trim_window_history(state: &mut WorkerState, key: &(String, String)) -> bool {
    let Some(messages) = state.transcript.messages.get_mut(key) else {
        return false;
    };
    if trim_oldest_rows(messages, CHAT_HISTORY_CAP, CHAT_HISTORY_TRIM_SLACK) == 0 {
        return false;
    }
    state.transcript.history_start_reached.remove(key);
    state
        .transcript
        .history_cursors_fetched
        .retain(|(window, _)| window != key);
    true
}

/// Rows held across all windows, and in the largest one.
pub(crate) fn held_rows(messages: &MessagesByChannel) -> (usize, usize) {
    let total: usize = messages.values().map(Vec::len).sum();
    let largest = messages.values().map(Vec::len).max().unwrap_or(0);
    (total, largest)
}

/// Hands the Debug page the current row counts.
pub(crate) fn publish_held_rows(state: &WorkerState) {
    let (total, largest) = held_rows(&state.transcript.messages);
    debug_info::note_chat_rows(total, largest);
}
