// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)

//! A request stays bound to the window where the user wrote it. The tests
//! control the queue: the composer queues a command, the worker state changes
//! as a queued selection or a slow operation would change it, and only then
//! the worker handles the command.

use cordiale_core::isupport::CaseMapping;

use super::*;

type Queue = tokio::sync::mpsc::UnboundedReceiver<WorkerCommand>;

fn key(network: &str, window: &str) -> (String, String) {
    (network.to_string(), window.to_string())
}

fn locked_bob() -> String {
    cordiale_core::e2e_engine::locked_label("bob")
}

/// Makes `window` the open window of the worker.
fn open(state: &mut WorkerState, (network, window, query): (&str, &str, bool)) {
    state.windows.current_channel = Some(key(network, window));
    state.windows.current_query = query;
    state.windows.current_query_ready = query;
}

fn worker(url: &str, window: (&str, &str, bool)) -> WorkerState {
    let mut state = WorkerState::new();
    state.conn.client = Some(GrappaClient::new(url));
    state.conn.token = Some("test-token".to_string());
    state.conn.identifier = Some("vjt".to_string());
    open(&mut state, window);
    state
}

/// A composer that shows the open window of `state`.
fn composer(state: &WorkerState) -> (AppWindow, Queue) {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (network, window) = state.windows.current_channel.clone().expect("window");
    ui.set_admin_e2e_session(current_identity_session(state).into());
    ui.set_window_source_network(network.into());
    ui.set_current_query(state.windows.current_query);
    ui.set_current_query_locked(open_locked_window(state).is_some());
    let peer = open_locked_window(state).map_or_else(|| window.clone(), |(_, nick)| nick);
    ui.set_current_query_peer_nick(peer.into());
    ui.set_window_source_target(window.into());
    let (worker_tx, worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_composer_callbacks(
        &ui,
        &worker_tx,
        &history,
        &usage,
        &AliasBook::default(),
    );
    ui_callbacks::register_channel_callbacks(&ui, &worker_tx);
    (ui, worker_rx)
}

/// Handles the next queued command, which must be a send.
fn handle_next_send(state: &mut WorkerState, queue: &mut Queue) {
    let Ok(WorkerCommand::SendMessage {
        body,
        context,
        composer,
        aliases,
        ..
    }) = queue.try_recv()
    else {
        panic!("a send must be queued");
    };
    let ui = slint::Weak::<AppWindow>::default();
    let (worker, _queued) = tokio::sync::mpsc::unbounded_channel();
    network_test_runtime().block_on(handle_send_request(
        state, &ui, &worker, body, context, composer, aliases,
    ));
}

fn pending_reply() -> reply_presence::ReplyContext {
    reply_presence::new_reply(
        &reply_presence::PresenceLog::default(),
        &[],
        CaseMapping::Rfc1459,
        "alice",
        "hi",
        None,
    )
    .and_then(|(_, context)| context)
    .expect("reply context")
}

/// The window can change in every way before the worker reads the send: the
/// text goes nowhere and stays with its own window.
#[test]
fn a_queued_send_never_follows_a_window_change() {
    let locked = locked_bob();
    let cases = [
        ("channel", ("libera", "#a", false), ("libera", "#b", false)),
        ("query", ("libera", "bob", true), ("libera", "carol", true)),
        (
            "locked to channel",
            ("libera", locked.as_str(), true),
            ("libera", "#a", false),
        ),
        (
            "locked to plain query",
            ("libera", locked.as_str(), true),
            ("libera", "bob", true),
        ),
        ("network", ("libera", "#a", false), ("azzurra", "#a", false)),
    ];
    for (name, source, next) in cases {
        let (url, seen) = recording_server();
        let mut state = worker(&url, source);
        let (ui, mut queue) = composer(&state);
        ui.invoke_send_chat_message("private words".into());

        open(&mut state, next);
        let other = key(next.0, next.1);
        state
            .transcript
            .drafts
            .insert(other.clone(), "other draft".to_string());
        state
            .transcript
            .reply_contexts
            .insert(other.clone(), pending_reply());
        handle_next_send(&mut state, &mut queue);

        assert!(seen.lock().expect("log").is_empty(), "{name}");
        assert_eq!(
            state.transcript.drafts[&key(source.0, source.1)],
            "private words",
            "{name}"
        );
        assert_eq!(state.transcript.drafts[&other], "other draft", "{name}");
        assert!(
            state.transcript.reply_contexts.contains_key(&other),
            "{name}"
        );
    }
}

#[test]
fn a_send_for_the_open_window_goes_out_once_and_ends_its_draft() {
    let (url, seen) = recording_server_with(|_| (200, r#"{"kind":"privmsg"}"#));
    let mut state = worker(&url, ("libera", "#a", false));
    let (ui, mut queue) = composer(&state);
    for window in ["#a", "#b"] {
        state
            .transcript
            .drafts
            .insert(key("libera", window), "draft".to_string());
    }
    ui.invoke_send_chat_message("hello".into());
    handle_next_send(&mut state, &mut queue);

    let log = seen.lock().expect("log");
    assert_eq!(log.len(), 1);
    assert!(log[0].1.contains("hello"));
    assert!(!state.transcript.drafts.contains_key(&key("libera", "#a")));
    assert_eq!(state.transcript.drafts[&key("libera", "#b")], "draft");
}

#[test]
fn a_send_queued_for_a_session_that_ended_is_dropped() {
    let (url, seen) = recording_server();
    let mut state = worker(&url, ("libera", "#a", false));
    let (ui, mut queue) = composer(&state);
    ui.invoke_send_chat_message("hello".into());

    state = WorkerState::new();
    handle_next_send(&mut state, &mut queue);

    assert!(seen.lock().expect("log").is_empty());
    assert!(state.transcript.drafts.is_empty());
}

/// While a slow worker has not shown the selected window, Send does nothing
/// and the text stays in the field.
#[test]
fn send_is_off_until_the_selected_window_shows() {
    let state = worker("http://127.0.0.1:9", ("libera", "#a", false));
    let (ui, mut queue) = composer(&state);
    ui.invoke_channel_selected("libera".into(), "#b".into());
    ui.set_compose_text("for a".into());
    ui.invoke_send_chat_message("for a".into());

    assert_eq!(ui.get_window_switches_pending(), 1);
    assert_eq!(ui.get_compose_text(), "for a");
    assert_eq!(ui.get_status_kind(), "send-window-changed");
    assert!(matches!(
        queue.try_recv(),
        Ok(WorkerCommand::SelectChannel { .. })
    ));
    assert!(queue.try_recv().is_err());
}

#[test]
fn a_typed_draft_names_the_window_that_shows() {
    let state = worker("http://127.0.0.1:9", ("libera", "#a", false));
    let (ui, mut queue) = composer(&state);
    ui.invoke_compose_text_changed("typed".into());
    let Ok(WorkerCommand::DraftSynced { key: draft, text }) = queue.try_recv() else {
        panic!("a draft must be queued");
    };
    assert_eq!((draft, text.as_str()), (key("libera", "#a"), "typed"));
}

/// Handles the next queued command, which must be a reply.
fn handle_next_reply(state: &mut WorkerState, queue: &mut Queue) {
    let Ok(WorkerCommand::ReplyToMessage {
        nick,
        body,
        id,
        context,
    }) = queue.try_recv()
    else {
        panic!("a reply must be queued");
    };
    let ui = slint::Weak::<AppWindow>::default();
    reply_presence::start_reply(state, &ui, &nick, &body, id.parse().ok(), context);
}

/// The window can change before the worker reads the reply: the quote goes
/// nowhere and the draft of the other window stays.
#[test]
fn a_queued_reply_never_follows_a_window_change() {
    let locked = locked_bob();
    let cases = [
        (
            "query to channel",
            ("libera", "bob", true),
            ("libera", "#b", false),
        ),
        ("channel", ("libera", "#a", false), ("libera", "#b", false)),
        ("network", ("libera", "#a", false), ("azzurra", "#a", false)),
        (
            "locked to channel",
            ("libera", locked.as_str(), true),
            ("libera", "#a", false),
        ),
    ];
    for (name, source, next) in cases {
        let mut state = worker("http://127.0.0.1:9", source);
        let (ui, mut queue) = composer(&state);
        ui.invoke_reply_to_message_requested("alice".into(), "private words".into(), "1".into());

        open(&mut state, next);
        let other = key(next.0, next.1);
        state
            .transcript
            .drafts
            .insert(other.clone(), "other draft".to_string());
        handle_next_reply(&mut state, &mut queue);

        assert_eq!(state.transcript.drafts.len(), 1, "{name}");
        assert_eq!(state.transcript.drafts[&other], "other draft", "{name}");
        assert!(state.transcript.reply_contexts.is_empty(), "{name}");
    }
}

#[test]
fn a_queued_reply_is_dropped_after_a_session_change() {
    let mut state = worker("http://127.0.0.1:9", ("libera", "#a", false));
    let (ui, mut queue) = composer(&state);
    ui.invoke_reply_to_message_requested("alice".into(), "hi".into(), "1".into());

    state.conn.identifier = Some("other".to_string());
    handle_next_reply(&mut state, &mut queue);

    assert!(state.transcript.drafts.is_empty());
    assert!(state.transcript.reply_contexts.is_empty());
}

#[test]
fn a_reply_for_the_open_window_quotes_into_its_draft() {
    for source in [("libera", "#a", false), ("libera", "bob", true)] {
        let mut state = worker("http://127.0.0.1:9", source);
        let (ui, mut queue) = composer(&state);
        ui.invoke_reply_to_message_requested("alice".into(), "hi".into(), "1".into());
        handle_next_reply(&mut state, &mut queue);

        assert!(state.transcript.drafts[&key(source.0, source.1)].contains("<alice> "));
    }
}

/// The field can show another window when the quote of the worker arrives.
#[test]
fn a_late_quote_stays_out_of_the_field_of_another_window() {
    let state = worker("http://127.0.0.1:9", ("libera", "bob", true));
    let (ui, _queue) = composer(&state);
    let source = SendContext::of_ui(&ui);
    let (worker_tx, mut synced) = tokio::sync::mpsc::unbounded_channel();

    ui.set_window_source_target("#b".into());
    ui.set_compose_text("other draft".into());
    reply_presence::show_reply_quote(&ui, &source, "<alice> hi ", false, Some(&worker_tx));
    assert_eq!(ui.get_compose_text(), "other draft");
    assert!(synced.try_recv().is_err());

    ui.set_window_source_target("bob".into());
    reply_presence::show_reply_quote(&ui, &source, "<alice> hi ", false, Some(&worker_tx));
    assert!(ui.get_compose_text().contains("<alice> hi"));
    assert!(matches!(
        synced.try_recv(),
        Ok(WorkerCommand::DraftSynced { key: draft, .. }) if draft == key("libera", "bob")
    ));
}
