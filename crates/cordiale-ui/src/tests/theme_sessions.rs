//! Theme data and theme actions stay with the session that loaded them.

use super::*;

/// A theme row of `server:7`, with a name that tells its server.
fn theme_row_of(name: &str) -> ThemeChoice {
    let mut choice = builtin_theme_choices().remove(0);
    choice.key = "server:7".to_string();
    choice.name = name.to_string();
    choice.mine = true;
    choice
}

/// A signed-in worker state of a new session on `base_url`, before its theme
/// list arrives.
fn theme_state(base_url: &str) -> WorkerState {
    let mut state = WorkerState::new();
    state.conn.client = Some(GrappaClient::new(base_url));
    state.conn.token = Some("test-token".to_string());
    state.prefs.prefs_session = begin_prefs_session();
    state.prefs.theme_choices = Vec::new();
    state
}

fn assert_theme_view_is_reset(ui: &AppWindow) {
    use slint::Model as _;
    assert_eq!(ui.get_theme_session(), 0);
    assert_eq!(ui.get_theme_choices().row_count(), 0);
    assert!(!ui.get_theme_editing_available());
    assert_eq!(ui.get_editor_theme_id(), -1);
    assert_eq!(ui.get_editor_name(), "");
    assert_eq!(ui.get_editor_colors().row_count(), 0);
    assert_eq!(ui.get_editor_image_id(), "");
    assert!(!ui.get_palette_background_set());
}

#[test]
fn signing_out_clears_the_themes_and_drops_late_results() {
    use slint::Model as _;
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, _worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_navigation_callbacks(&ui, &worker_tx, &history, &usage);

    let mut state = theme_state("http://127.0.0.1:9");
    state.prefs.theme_choices = vec![theme_row_of("first")];
    theme_choices_update(&state, None)(&ui);
    assert_eq!(ui.get_theme_choices().row_count(), 1);
    ui.set_editor_theme_id(7);
    ui.set_editor_name("first".into());
    ui.set_editor_image_id("image".into());
    ui.set_palette_background_set(true);
    let late_rows = theme_choices_update(&state, None);
    let session = theme_session(&state);
    let generation = THEME_BACKGROUND_GENERATION.load(std::sync::atomic::Ordering::SeqCst);

    ui.invoke_disconnect_requested();
    assert_theme_view_is_reset(&ui);

    // The results of the first account arrive after the sign-out.
    late_rows(&ui);
    let background = ThemeBackground {
        path: "/uploads/first".to_string(),
        tile: false,
        opacity: 100,
    };
    let image = slint::Image::from_rgb8(slint::SharedPixelBuffer::new(1, 1));
    apply_theme_background(&ui, session, generation, &background, Some(image));
    assert_theme_view_is_reset(&ui);
}

#[test]
fn a_theme_action_never_reaches_another_server() {
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ui = slint::Weak::<AppWindow>::default();
    let runtime = network_test_runtime();
    let first = theme_state("http://127.0.0.1:9").prefs.prefs_session;
    let (url, seen) = recording_server_with(|_| (404, "{}"));
    let mut state = theme_state(&url);
    let second = state.prefs.prefs_session;

    // The list of the second server did not arrive yet.
    for session in [first, second] {
        runtime.block_on(run_theme_delete(&mut state, &ui, session, 7));
        runtime.block_on(run_theme_publish(&mut state, &ui, session, 7, true));
        runtime.block_on(run_theme_copy(&mut state, &ui, session, 7));
        assert!(!theme_save_allowed(&state, session, Some(7)));
    }
    assert!(seen.lock().expect("log").is_empty());

    // It has the same number for a different theme.
    state.prefs.theme_choices = vec![theme_row_of("second")];
    runtime.block_on(run_theme_delete(&mut state, &ui, first, 7));
    runtime.block_on(run_theme_publish(&mut state, &ui, first, 7, true));
    runtime.block_on(run_theme_copy(&mut state, &ui, first, 7));
    assert!(!theme_save_allowed(&state, first, Some(7)));
    assert!(!theme_save_allowed(&state, first, None));
    assert!(active_theme_row(&state, first, "server:7").is_none());
    assert!(seen.lock().expect("log").is_empty());

    assert!(theme_save_allowed(&state, second, Some(7)));
    runtime.block_on(run_theme_publish(&mut state, &ui, second, 7, true));
    assert!(seen.lock().expect("log")[0]
        .0
        .starts_with("POST /themes/7/publish "));
}

#[test]
fn a_theme_action_carries_the_session_of_its_row() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    ui_callbacks::register_theme_callbacks(&ui, &worker_tx);
    ui.set_theme_session(3);
    ui.invoke_theme_publish_requested("server:7".into(), true);
    // The system scheme watcher shares the channel.
    let command = std::iter::from_fn(|| worker_rx.try_recv().ok())
        .find(|command| !matches!(command, WorkerCommand::SystemScheme(_)));
    assert!(matches!(
        command,
        Some(WorkerCommand::ThemePublish {
            session: 3,
            theme_id: 7,
            published: true,
        })
    ));
}
