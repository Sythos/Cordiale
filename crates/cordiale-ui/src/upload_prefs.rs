//! The two upload preferences of the account: the lifetime of a new upload
//! and the question before each upload.
//!
//! The controls show `pref-upload-*`. Uploads use only `saved-upload-*`, the
//! last value that the server confirmed. Each preference is in one state:
//! - loading or failed: the value is unknown;
//! - confirmed: the control shows the saved value;
//! - saving: a change waits for the answer of the server;
//! - save-failed: the server does not have the change;
//! - save-unknown (question only): the server possibly has a change.
//!
//! `upload-confirm-unknown` keeps that doubt through later saves. Only a save
//! or a read that gives the value of the server ends it.
//!
//! Rules for an unknown value:
//! - the question: ask before the upload;
//! - the lifetime: send none, so the server applies its default.
//!
//! While a change is pending, the question also appears, and the lifetime
//! stays the saved one.

use super::*;
use cordiale_core::client::GrappaClientError;

const LOADING: &str = "loading";
const CONFIRMED: &str = "confirmed";
const FAILED: &str = "failed";
const SAVING: &str = "saving";
const SAVE_FAILED: &str = "save-failed";
const SAVE_UNKNOWN: &str = "save-unknown";

/// One preference that the user changed in Settings.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum UploadPrefChange {
    Ttl(Option<i64>),
    Confirm(bool),
}

/// The end of one save.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum SaveOutcome {
    /// The server accepted the value.
    Saved,
    /// The server does not have the value: it refused it, or Cordiale did
    /// not send it.
    NotSaved,
    /// The save had no clear answer, and a new read gave this value.
    Read(UploadPrefChange),
    /// The save and the new read had no clear answer.
    Unknown,
}

/// Forgets the values of the earlier session. Run it at sign-in and sign-out.
pub(crate) fn reset(ui: &AppWindow) {
    ui.set_pref_upload_ttl_index(0);
    ui.set_pref_upload_confirm(false);
    ui.set_saved_upload_ttl_index(0);
    ui.set_saved_upload_confirm(false);
    ui.set_failed_upload_ttl_index(0);
    ui.set_failed_upload_confirm(false);
    ui.set_upload_confirm_unknown(false);
    ui.set_upload_ttl_state(LOADING.into());
    ui.set_upload_confirm_state(LOADING.into());
}

/// Whether an upload must show the confirmation first.
pub(crate) fn needs_confirmation(ui: &AppWindow) -> bool {
    let state = ui.get_upload_confirm_state();
    let known = state == CONFIRMED || state == SAVE_FAILED;
    !known || ui.get_saved_upload_confirm()
}

/// The menu entry of the lifetime a new upload starts with.
pub(crate) fn saved_ttl_index(ui: &AppWindow) -> i32 {
    let state = ui.get_upload_ttl_state();
    if state == LOADING || state == FAILED {
        0
    } else {
        ui.get_saved_upload_ttl_index()
    }
}

/// Marks the preference as pending and queues the save. Run it on the UI
/// thread.
pub(crate) fn request_save(
    ui: &AppWindow,
    worker: &mpsc::UnboundedSender<WorkerCommand>,
    change: UploadPrefChange,
) {
    let session = current_prefs_session();
    match change {
        UploadPrefChange::Ttl(_) => ui.set_upload_ttl_state(SAVING.into()),
        UploadPrefChange::Confirm(_) => ui.set_upload_confirm_state(SAVING.into()),
    }
    let command = WorkerCommand::UploadPrefChanged { session, change };
    if worker.send(command).is_err() {
        persistence::log_line("upload preference save failed: the worker stopped");
        apply_save(ui, session, session, change, SaveOutcome::NotSaved);
    }
}

/// Saves again each value that was not saved.
pub(crate) fn retry_saves(ui: &AppWindow, worker: &mpsc::UnboundedSender<WorkerCommand>) {
    if ui.get_upload_ttl_state() == SAVE_FAILED {
        let index = ui.get_failed_upload_ttl_index();
        ui.set_pref_upload_ttl_index(index);
        let ttl = upload_ttl_for_index(index);
        request_save(ui, worker, UploadPrefChange::Ttl(ttl));
    }
    let state = ui.get_upload_confirm_state();
    if state == SAVE_FAILED || state == SAVE_UNKNOWN {
        let confirm = ui.get_failed_upload_confirm();
        ui.set_pref_upload_confirm(confirm);
        request_save(ui, worker, UploadPrefChange::Confirm(confirm));
    }
}

/// Shows the end of the save of `proposed` in session `request`. An answer of
/// a session that is no longer `current` changes nothing.
pub(crate) fn apply_save(
    ui: &AppWindow,
    request: u64,
    current: u64,
    proposed: UploadPrefChange,
    outcome: SaveOutcome,
) {
    if !prefs_session_is_current(request, current) {
        return;
    }
    // The value that the server has now, when that is known.
    let server = match outcome {
        SaveOutcome::Saved => Some(proposed),
        SaveOutcome::Read(value) => Some(value),
        SaveOutcome::NotSaved | SaveOutcome::Unknown => None,
    };
    match server {
        Some(UploadPrefChange::Ttl(ttl)) => {
            ui.set_saved_upload_ttl_index(upload_ttl_index(ttl));
        }
        Some(UploadPrefChange::Confirm(confirm)) => ui.set_saved_upload_confirm(confirm),
        None => {}
    }
    let saved = server == Some(proposed);
    match proposed {
        UploadPrefChange::Ttl(ttl) => {
            ui.set_pref_upload_ttl_index(ui.get_saved_upload_ttl_index());
            ui.set_failed_upload_ttl_index(upload_ttl_index(ttl));
            let state = if saved { CONFIRMED } else { SAVE_FAILED };
            ui.set_upload_ttl_state(state.into());
        }
        UploadPrefChange::Confirm(confirm) => {
            ui.set_pref_upload_confirm(ui.get_saved_upload_confirm());
            ui.set_failed_upload_confirm(confirm);
            // A refusal says nothing about an earlier save that had no
            // clear answer.
            let unknown = server.is_none()
                && (outcome == SaveOutcome::Unknown || ui.get_upload_confirm_unknown());
            ui.set_upload_confirm_unknown(unknown);
            let state = if saved {
                CONFIRMED
            } else if unknown {
                SAVE_UNKNOWN
            } else {
                SAVE_FAILED
            };
            ui.set_upload_confirm_state(state.into());
        }
    }
}

/// Sends one save. Without a clear refusal, it reads the value again,
/// because the server possibly has the new one.
pub(crate) async fn send_save(
    client: &GrappaClient,
    token: &str,
    change: UploadPrefChange,
) -> SaveOutcome {
    let answer = match change {
        UploadPrefChange::Ttl(ttl) => client.set_upload_ttl(token, ttl).await,
        UploadPrefChange::Confirm(confirm) => client.set_upload_confirm(token, confirm).await,
    };
    let Err(err) = answer else {
        return SaveOutcome::Saved;
    };
    persistence::log_line(&format!("upload preference save failed: {err:?}"));
    // 408 is a timeout: it does not say that the server refused the value.
    let refused = err
        .status()
        .is_some_and(|status| status.is_client_error() && status.as_u16() != 408);
    if refused {
        return SaveOutcome::NotSaved;
    }
    let read = match change {
        UploadPrefChange::Ttl(_) => client
            .fetch_upload_ttl(token)
            .await
            .map(UploadPrefChange::Ttl),
        UploadPrefChange::Confirm(_) => client
            .fetch_upload_confirm(token)
            .await
            .map(UploadPrefChange::Confirm),
    };
    match read {
        Ok(value) => SaveOutcome::Read(value),
        Err(_) => SaveOutcome::Unknown,
    }
}

/// Sets each failed preference back to loading. Returns which lifetime and
/// question to read again.
pub(crate) fn start_retry(ui: &AppWindow) -> (bool, bool) {
    let ttl = ui.get_upload_ttl_state() == FAILED;
    let confirm = ui.get_upload_confirm_state() == FAILED;
    if ttl {
        ui.set_upload_ttl_state(LOADING.into());
    }
    if confirm {
        ui.set_upload_confirm_state(LOADING.into());
    }
    (ttl, confirm)
}

/// Shows the answer to the lifetime read of session `request`. An answer of
/// a session that is no longer `current` changes nothing.
pub(crate) fn apply_ttl(
    ui: &AppWindow,
    request: u64,
    current: u64,
    answer: &Result<Option<i64>, GrappaClientError>,
) {
    if !prefs_session_is_current(request, current) {
        return;
    }
    match answer {
        Ok(ttl) => {
            ui.set_saved_upload_ttl_index(upload_ttl_index(*ttl));
            ui.set_pref_upload_ttl_index(upload_ttl_index(*ttl));
            ui.set_upload_ttl_state(CONFIRMED.into());
        }
        Err(_) => ui.set_upload_ttl_state(FAILED.into()),
    }
}

/// Shows the answer to the question read, like [`apply_ttl`].
pub(crate) fn apply_confirm(
    ui: &AppWindow,
    request: u64,
    current: u64,
    answer: &Result<bool, GrappaClientError>,
) {
    if !prefs_session_is_current(request, current) {
        return;
    }
    match answer {
        Ok(confirm) => {
            ui.set_saved_upload_confirm(*confirm);
            ui.set_pref_upload_confirm(*confirm);
            ui.set_upload_confirm_state(CONFIRMED.into());
        }
        Err(_) => ui.set_upload_confirm_state(FAILED.into()),
    }
}

/// Reads the wanted preferences at the same time. Each one is shown as soon
/// as its own answer arrives.
pub(crate) async fn load(
    client: GrappaClient,
    token: String,
    ui: slint::Weak<AppWindow>,
    session: u64,
    ttl: bool,
    confirm: bool,
) {
    let read_ttl = async {
        if !ttl {
            return;
        }
        let answer = client.fetch_upload_ttl(&token).await;
        if let Err(err) = &answer {
            persistence::log_line(&format!("upload ttl load failed: {err:?}"));
        }
        let _ = ui.upgrade_in_event_loop(move |ui| {
            apply_ttl(&ui, session, current_prefs_session(), &answer);
        });
    };
    let read_confirm = async {
        if !confirm {
            return;
        }
        let answer = client.fetch_upload_confirm(&token).await;
        if let Err(err) = &answer {
            persistence::log_line(&format!("upload confirm load failed: {err:?}"));
        }
        let _ = ui.upgrade_in_event_loop(move |ui| {
            apply_confirm(&ui, session, current_prefs_session(), &answer);
        });
    };
    tokio::join!(read_ttl, read_confirm);
}
