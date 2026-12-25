//! The On-Connect Commands form of Settings.
//!
//! The form belongs to one account session and one network. Each selection
//! of a network starts a new load generation. A reply changes the form only
//! when it still matches, and a save goes to the network of the shown text.

use super::*;

/// Values of the `perform-state` property.
pub(crate) const PERFORM_LOADING: i32 = 0;
pub(crate) const PERFORM_READY: i32 = 1;
pub(crate) const PERFORM_READ_FAILED: i32 = 2;

/// Values of the `perform-save-state` property.
pub(crate) const PERFORM_SAVE_NONE: i32 = 0;
pub(crate) const PERFORM_SAVING: i32 = 1;
pub(crate) const PERFORM_SAVED: i32 = 2;
pub(crate) const PERFORM_SAVE_FAILED: i32 = 3;

/// Text that the server did not confirm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PerformDraft {
    pub(crate) text: String,
    pub(crate) save_failed: bool,
}

/// The drafts, one for each account session and network.
pub(crate) type PerformDrafts = HashMap<(String, String), PerformDraft>;

/// The edited text of the form that a network selection leaves.
pub(crate) struct PerformLeaving {
    session: String,
    network: String,
    text: String,
}

/// The part of a network selection that concerns this form.
pub(crate) struct PerformSelection {
    pub(crate) generation: i32,
    pub(crate) leaving: Option<PerformLeaving>,
}

/// A save, bound to the load that filled the form.
pub(crate) struct PerformSaveRequest {
    pub(crate) session: String,
    pub(crate) network: String,
    pub(crate) generation: i32,
    pub(crate) text: String,
}

/// The result of a read. `text` is `None` when the read failed.
pub(crate) struct PerformLoad {
    session: String,
    network: String,
    generation: i32,
    text: Option<String>,
    draft: Option<PerformDraft>,
}

/// The result of a save.
pub(crate) struct PerformSaveReply {
    pub(crate) session: String,
    pub(crate) network: String,
    pub(crate) text: String,
    pub(crate) saved: bool,
}

/// Starts a load of the form of `network`, on the UI thread. The text of
/// another network leaves the form at once.
pub(crate) fn begin_perform_load(ui: &AppWindow, network: &str) -> PerformSelection {
    let shown = ui.get_perform_network().to_string();
    let leaving = (ui.get_perform_edited() && !shown.is_empty()).then(|| PerformLeaving {
        session: ui.get_perform_session().to_string(),
        network: shown.clone(),
        text: ui.get_perform_text().to_string(),
    });
    if shown != network {
        clear_perform_form(ui);
    }
    let generation = ui.get_perform_generation().wrapping_add(1);
    ui.set_perform_generation(generation);
    ui.set_perform_state(PERFORM_LOADING);
    ui.set_perform_save_state(PERFORM_SAVE_NONE);
    PerformSelection {
        generation,
        leaving,
    }
}

/// Removes the text and its owner from the form.
pub(crate) fn clear_perform_form(ui: &AppWindow) {
    ui.set_perform_session("".into());
    ui.set_perform_network("".into());
    ui.set_perform_text("".into());
    ui.set_perform_edited(false);
    ui.set_perform_state(PERFORM_LOADING);
    ui.set_perform_save_state(PERFORM_SAVE_NONE);
}

/// Records a network selection in the worker: the new generation and the
/// draft of the form that the user left.
pub(crate) fn note_perform_selection(state: &mut WorkerState, selection: PerformSelection) {
    state.prefs.perform_generation = selection.generation;
    let Some(leaving) = selection.leaving else {
        return;
    };
    let key = (leaving.session, leaving.network);
    let save_failed = state
        .prefs
        .perform_drafts
        .get(&key)
        .is_some_and(|draft| draft.save_failed && draft.text == leaving.text);
    state.prefs.perform_drafts.insert(
        key,
        PerformDraft {
            text: leaving.text,
            save_failed,
        },
    );
}

/// Reads the list of the network selected in Settings.
pub(crate) async fn load_perform(state: &mut WorkerState) -> Option<PerformLoad> {
    let (client, token) = (state.conn.client.clone()?, state.conn.token.clone()?);
    let network = state.prefs.settings_network.clone()?;
    let session = current_identity_session(state);
    let generation = state.prefs.perform_generation;
    let text = match client.fetch_perform(&token, &network).await {
        Ok(view) => Some(view.perform_list.unwrap_or_default()),
        Err(err) => {
            persistence::log_line(&format!("perform fetch failed: {err:?}"));
            None
        }
    };
    let key = (session.clone(), network.clone());
    // A draft equal to the server list is no longer a draft.
    if state
        .prefs
        .perform_drafts
        .get(&key)
        .is_some_and(|draft| Some(&draft.text) == text.as_ref())
    {
        state.prefs.perform_drafts.remove(&key);
    }
    let draft = state.prefs.perform_drafts.get(&key).cloned();
    Some(PerformLoad {
        session,
        network,
        generation,
        text,
        draft,
    })
}

/// Fills the form, on the UI thread. A reply of an old selection changes
/// nothing. A failed read keeps the last known text of the same network.
pub(crate) fn apply_perform_load(ui: &AppWindow, load: PerformLoad) {
    if ui.get_settings_network() != load.network.as_str()
        || ui.get_perform_generation() != load.generation
    {
        return;
    }
    let same_form = ui.get_perform_network() == load.network.as_str()
        && ui.get_perform_session() == load.session.as_str();
    let state = if load.text.is_some() {
        PERFORM_READY
    } else {
        PERFORM_READ_FAILED
    };
    if !(same_form && (ui.get_perform_edited() || load.text.is_none())) {
        let save_failed = load.draft.as_ref().is_some_and(|draft| draft.save_failed);
        ui.set_perform_edited(load.draft.is_some());
        ui.set_perform_save_state(if save_failed {
            PERFORM_SAVE_FAILED
        } else {
            PERFORM_SAVE_NONE
        });
        let text = load.draft.map(|draft| draft.text).or(load.text);
        ui.set_perform_text(text.unwrap_or_default().into());
    }
    ui.set_perform_session(load.session.into());
    ui.set_perform_network(load.network.into());
    ui.set_perform_state(state);
}

/// Takes the save of the shown form, on the UI thread. `None` when the form
/// cannot be saved now.
pub(crate) fn begin_perform_save(ui: &AppWindow, text: String) -> Option<PerformSaveRequest> {
    if !ui.get_perform_can_save() {
        return None;
    }
    ui.set_perform_save_state(PERFORM_SAVING);
    Some(PerformSaveRequest {
        session: ui.get_perform_session().to_string(),
        network: ui.get_perform_network().to_string(),
        generation: ui.get_perform_generation(),
        text,
    })
}

/// Sends the list to the network of the request. A request of another
/// session or selection is not sent.
pub(crate) async fn save_perform(
    state: &mut WorkerState,
    request: PerformSaveRequest,
) -> PerformSaveReply {
    let PerformSaveRequest {
        session,
        network,
        generation,
        text,
    } = request;
    let current =
        session == current_identity_session(state) && generation == state.prefs.perform_generation;
    let saved = match (&state.conn.client, &state.conn.token) {
        (Some(client), Some(token)) if current => {
            let update = cordiale_core::profile::PerformUpdateRequest {
                perform_list: Some(text.clone()),
                oper_pass: None,
            };
            match client.update_perform(token, &network, &update).await {
                Ok(()) => true,
                Err(err) => {
                    persistence::log_line(&format!("perform save failed: {err:?}"));
                    false
                }
            }
        }
        _ => false,
    };
    let key = (session.clone(), network.clone());
    if saved {
        state.prefs.perform_drafts.remove(&key);
    } else {
        state.prefs.perform_drafts.insert(
            key,
            PerformDraft {
                text: text.clone(),
                save_failed: true,
            },
        );
    }
    PerformSaveReply {
        session,
        network,
        text,
        saved,
    }
}

/// Shows the result of a save on the form it came from, on the UI thread.
pub(crate) fn apply_perform_save(ui: &AppWindow, reply: &PerformSaveReply) {
    if ui.get_settings_network() != reply.network.as_str()
        || ui.get_perform_network() != reply.network.as_str()
        || ui.get_perform_session() != reply.session.as_str()
    {
        return;
    }
    if !reply.saved {
        ui.set_perform_edited(true);
        ui.set_perform_save_state(PERFORM_SAVE_FAILED);
    } else if ui.get_perform_text() == reply.text.as_str() {
        ui.set_perform_edited(false);
        ui.set_perform_save_state(PERFORM_SAVED);
    } else {
        // The user typed after the save: that text is not saved.
        ui.set_perform_save_state(PERFORM_SAVE_NONE);
    }
}
