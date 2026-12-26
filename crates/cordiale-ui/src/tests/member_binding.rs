// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)

//! A moderation or Ignore action stays bound to the window of its menu. The
//! same nick is in every window of these tests.

use super::*;

const NICK: &str = "troll";

/// The windows an action can wrongly move to from `#a` on libera.
const OTHER_WINDOWS: [(&str, &str, bool); 3] = [
    ("libera", "#b", false),
    ("azzurra", "#a", false),
    ("libera", NICK, true),
];

struct Harness {
    state: WorkerState,
    ui: AppWindow,
    queue: tokio::sync::mpsc::UnboundedReceiver<WorkerCommand>,
    requests: Arc<RequestLog>,
    runtime: tokio::runtime::Runtime,
    _events: tokio::sync::mpsc::UnboundedReceiver<SessionEvent>,
}

/// A worker and a window that show `#a` on libera. The session has no
/// connection, so each push that the worker tries leaves a notice.
fn harness() -> Harness {
    set_headless_software_platform();
    let (url, requests) = recording_server();
    let runtime = network_test_runtime();
    let (session, events) = {
        let _guard = runtime.enter();
        spawn_session(
            "ws://127.0.0.1:9/socket".to_string(),
            "test-token".to_string(),
            "vjt".to_string(),
        )
    };
    let mut state = WorkerState::new();
    state.conn.client = Some(GrappaClient::new(&url));
    state.conn.token = Some("test-token".to_string());
    state.conn.identifier = Some("vjt".to_string());
    state.conn.session = Some(session);
    for (id, network) in [(1, "libera"), (2, "azzurra")] {
        state.networks.network_ids.insert(network.to_string(), id);
        for channel in ["#a", "#b"] {
            state.transcript.members.insert(
                (network.to_string(), channel.to_string()),
                vec![(NICK.to_string(), String::new())],
            );
        }
    }
    state.windows.current_channel = Some(("libera".to_string(), "#a".to_string()));

    let ui = AppWindow::new().unwrap();
    ui.set_admin_e2e_session(current_identity_session(&state).into());
    ui.set_window_source_network("libera".into());
    ui.set_window_source_target("#a".into());
    let (worker_tx, queue) = tokio::sync::mpsc::unbounded_channel();
    ui_callbacks::register_member_callbacks(&ui, &worker_tx);
    ui_callbacks::register_channel_callbacks(&ui, &worker_tx);
    Harness {
        state,
        ui,
        queue,
        requests,
        runtime,
        _events: events,
    }
}

/// Every moderation action of the menu, and Ignore.
fn choose_every_action(ui: &AppWindow) {
    for verb in ["op", "deop", "voice", "devoice"] {
        ui.invoke_member_mode_action_requested(verb.into(), NICK.into());
    }
    ui.invoke_member_kick_requested(NICK.into());
    ui.invoke_member_ban_requested(NICK.into());
    ui.invoke_member_ban_host_requested(NICK.into());
    ui.invoke_member_kickban_requested(NICK.into());
    ui.invoke_member_ignore_requested(NICK.into(), true);
}

/// Handles every queued action and returns how many there were.
fn handle_actions(harness: &mut Harness) -> usize {
    let ui = slint::Weak::<AppWindow>::default();
    let mut handled = 0;
    while let Ok(command) = harness.queue.try_recv() {
        let WorkerCommand::MemberAction {
            action,
            nick,
            context,
        } = command
        else {
            panic!("a member action must be queued");
        };
        harness.runtime.block_on(run_member_action(
            &mut harness.state,
            &ui,
            action,
            nick,
            context,
        ));
        handled += 1;
    }
    handled
}

fn assert_nothing_sent(harness: &Harness, name: &str) {
    let notices = harness.state.conn.command_requests.take_notices();
    assert!(notices.is_empty(), "{name}: {notices:?}");
    assert!(harness.state.panels.pending_kickbans.is_empty(), "{name}");
    assert!(harness.requests.lock().expect("log").is_empty(), "{name}");
}

#[test]
fn actions_of_the_open_window_go_out() {
    let mut harness = harness();
    choose_every_action(&harness.ui);
    assert_eq!(handle_actions(&mut harness), 9);

    let mut verbs: Vec<String> = harness
        .state
        .conn
        .command_requests
        .take_notices()
        .into_iter()
        .map(|notice| notice.verb)
        .collect();
    verbs.sort();
    assert_eq!(verbs, ["ban", "deop", "devoice", "kick", "op", "voice"]);
    // Ban host and Kickban start with a host lookup.
    assert_eq!(harness.state.panels.pending_kickbans.len(), 2);
    // Ignore is a REST request.
    assert_eq!(harness.requests.lock().expect("log").len(), 1);
}

#[test]
fn a_queued_action_never_follows_a_window_change() {
    for (network, window, query) in OTHER_WINDOWS {
        let mut harness = harness();
        choose_every_action(&harness.ui);
        harness.state.windows.current_channel = Some((network.to_string(), window.to_string()));
        harness.state.windows.current_query = query;

        assert_eq!(handle_actions(&mut harness), 9);
        assert_nothing_sent(&harness, &format!("{network} {window}"));
    }
}

#[test]
fn a_queued_action_is_dropped_after_the_session_changes() {
    let mut harness = harness();
    choose_every_action(&harness.ui);
    harness.state.conn.identifier = Some("other".to_string());

    assert_eq!(handle_actions(&mut harness), 9);
    assert_nothing_sent(&harness, "session");
}

/// While the worker has not shown the selected window, the menu of the old
/// window queues nothing.
#[test]
fn actions_are_off_until_the_selected_window_shows() {
    for (network, channel) in [("libera", "#b"), ("azzurra", "#a")] {
        let mut harness = harness();
        harness
            .ui
            .invoke_channel_selected(network.into(), channel.into());
        choose_every_action(&harness.ui);

        assert_eq!(harness.ui.get_status_kind(), "action-window-changed");
        assert!(matches!(
            harness.queue.try_recv(),
            Ok(WorkerCommand::SelectChannel { .. })
        ));
        assert!(harness.queue.try_recv().is_err());
    }
}
