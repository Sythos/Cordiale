//! The two upload preferences of the account: the lifetime of a new upload
//! and the question before each upload. Each one is loading, confirmed or
//! failed, and a value counts only when it is confirmed.
//!
//! Rules for an unknown value:
//! - the question: ask before the upload;
//! - the lifetime: send none, so the server applies its default.

use super::*;
use cordiale_core::client::GrappaClientError;

const LOADING: &str = "loading";
const CONFIRMED: &str = "confirmed";
const FAILED: &str = "failed";

/// One preference that the user changed in Settings.
pub(crate) enum UploadPrefChange {
    Ttl(Option<i64>),
    Confirm(bool),
}

/// Forgets the values of the earlier session. Run it at sign-in and sign-out.
pub(crate) fn reset(ui: &AppWindow) {
    ui.set_pref_upload_ttl_index(0);
    ui.set_pref_upload_confirm(false);
    ui.set_upload_ttl_state(LOADING.into());
    ui.set_upload_confirm_state(LOADING.into());
}

/// Whether an upload must show the confirmation first.
pub(crate) fn needs_confirmation(ui: &AppWindow) -> bool {
    ui.get_upload_confirm_state() != CONFIRMED || ui.get_pref_upload_confirm()
}

/// The menu entry of the lifetime a new upload starts with.
pub(crate) fn saved_ttl_index(ui: &AppWindow) -> i32 {
    if ui.get_upload_ttl_state() == CONFIRMED {
        ui.get_pref_upload_ttl_index()
    } else {
        0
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
