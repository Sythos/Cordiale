//! The Ignore List form of Settings.
//!
//! The list on screen belongs to one account session and one network. Each
//! selection of a network starts a new generation. A change goes to the
//! network of the shown list, and a reply of an old selection is dropped.

use super::*;

/// Values of the `settings-ignore-state` property.
pub(crate) const IGNORES_LOADING: i32 = 0;
pub(crate) const IGNORES_READY: i32 = 1;
pub(crate) const IGNORES_READ_FAILED: i32 = 2;

/// The account session, network and selection that a list belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IgnoreTarget {
    pub(crate) session: i32,
    pub(crate) network: String,
    pub(crate) generation: i32,
}

/// The result of a read. `entries` is `None` when the read failed.
pub(crate) struct IgnoreLoad {
    target: IgnoreTarget,
    entries: Option<Vec<IgnoreEntry>>,
}

/// Starts a load of the list of `network`, on the UI thread, before the
/// `settings-network` property changes. The rows of another network leave
/// the page at once. Returns the new generation.
pub(crate) fn begin_ignore_load(ui: &AppWindow, network: &str) -> i32 {
    if ui.get_settings_network() != network {
        ui.set_settings_ignores(slint::ModelRc::default());
    }
    let generation = ui.get_settings_ignore_generation().wrapping_add(1);
    ui.set_settings_ignore_generation(generation);
    ui.set_settings_ignore_state(IGNORES_LOADING);
    ui.set_settings_ignore_error("".into());
    generation
}

/// Removes the list when a session starts or ends.
pub(crate) fn reset_ignore_view(ui: &AppWindow) {
    ui.set_settings_ignores(slint::ModelRc::default());
    ui.set_settings_ignore_generation(0);
    ui.set_settings_ignore_state(IGNORES_LOADING);
    ui.set_settings_ignore_error("".into());
}

/// The target of a change on the shown list, on the UI thread. `None` while
/// there is no list to change.
pub(crate) fn shown_ignore_target(ui: &AppWindow) -> Option<IgnoreTarget> {
    ui.get_ignore_ready().then(|| IgnoreTarget {
        session: ui.get_security_session(),
        network: ui.get_settings_network().to_string(),
        generation: ui.get_settings_ignore_generation(),
    })
}

/// The target of the current selection of the worker, for `network`.
pub(crate) fn worker_ignore_target(state: &WorkerState, network: &str) -> IgnoreTarget {
    IgnoreTarget {
        session: state.conn.security_session,
        network: network.to_string(),
        generation: state.prefs.ignore_generation,
    }
}

/// True when the session and selection of `target` are still the current
/// ones of the worker.
pub(crate) fn ignore_target_is_current(state: &WorkerState, target: &IgnoreTarget) -> bool {
    target.session == state.conn.security_session
        && target.generation == state.prefs.ignore_generation
}

/// True when the page still shows the selection of `target`.
fn ignore_target_is_shown(ui: &AppWindow, target: &IgnoreTarget) -> bool {
    ui.get_security_session() == target.session
        && ui.get_settings_network() == target.network.as_str()
        && ui.get_settings_ignore_generation() == target.generation
}

/// Reads the list of the network selected in Settings.
pub(crate) async fn load_ignores(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
) -> Option<IgnoreLoad> {
    let (client, token) = (state.conn.client.clone()?, state.conn.token.clone()?);
    let network = state.prefs.settings_network.clone()?;
    let target = worker_ignore_target(state, &network);
    let entries = match client.fetch_ignores(&token, &network).await {
        Ok(entries) => {
            // The nick menus read the same list.
            state.prefs.window_ignores.insert(network, entries.clone());
            push_window_ignores(state, ui);
            Some(entries)
        }
        Err(err) => {
            persistence::log_line(&format!("ignore list load failed: {err:?}"));
            None
        }
    };
    Some(IgnoreLoad { target, entries })
}

/// Fills the page, on the UI thread. A reply of an old selection changes
/// nothing. A failed read shows no rows and an error state.
pub(crate) fn apply_ignore_load(ui: &AppWindow, load: IgnoreLoad) {
    if !ignore_target_is_shown(ui, &load.target) {
        return;
    }
    match load.entries {
        Some(entries) => apply_ignore_list(ui, &load.target, entries),
        None => {
            ui.set_settings_ignores(slint::ModelRc::default());
            ui.set_settings_ignore_state(IGNORES_READ_FAILED);
            ui.set_settings_ignore_error("".into());
        }
    }
}

/// Shows `entries`, the list that the server reported for `target`.
pub(crate) fn apply_ignore_list(ui: &AppWindow, target: &IgnoreTarget, entries: Vec<IgnoreEntry>) {
    if !ignore_target_is_shown(ui, target) {
        return;
    }
    ui.set_settings_ignores(ignore_rows_model(entries));
    ui.set_settings_ignore_state(IGNORES_READY);
    ui.set_settings_ignore_error("".into());
}

/// Says why the server refused a change. The list stays.
pub(crate) fn apply_ignore_refusal(ui: &AppWindow, target: &IgnoreTarget, error: &str) {
    if ignore_target_is_shown(ui, target) {
        ui.set_settings_ignore_error(error.into());
    }
}

/// `apply_ignore_list` from the worker.
pub(crate) fn push_ignore_entries(
    ui: &slint::Weak<AppWindow>,
    target: IgnoreTarget,
    entries: Vec<IgnoreEntry>,
) {
    let _ = ui.upgrade_in_event_loop(move |ui| apply_ignore_list(&ui, &target, entries));
}

/// The ignore list as Slint rows, keeping every pair (two rules may share
/// a mask).
fn ignore_rows_model(entries: Vec<IgnoreEntry>) -> slint::ModelRc<IgnoreRow> {
    let rows: Vec<IgnoreRow> = entries
        .into_iter()
        .map(|entry| IgnoreRow {
            mask: entry.mask.into(),
            text_pattern: entry.text_pattern.unwrap_or_default().into(),
        })
        .collect();
    Rc::new(slint::VecModel::from(rows)).into()
}
