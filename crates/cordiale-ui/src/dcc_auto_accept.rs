//! The DCC auto-accept setting of the settings page. The page shows a value
//! only when the server confirmed it for this account session and network.

use std::collections::HashMap;

use super::*;

const STATE_LOADING: i32 = 0;
const STATE_OFF: i32 = 1;
const STATE_ON: i32 = 2;
const STATE_FAILED: i32 = 3;

/// What the page shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DccView {
    pub(crate) state: i32,
    /// The last confirmed value, also when a later read failed.
    pub(crate) last: Option<bool>,
    pub(crate) save_failed: bool,
}

impl DccView {
    pub(crate) const LOADING: DccView = DccView {
        state: STATE_LOADING,
        last: None,
        save_failed: false,
    };

    fn confirmed(enabled: bool, save_failed: bool) -> DccView {
        DccView {
            state: if enabled { STATE_ON } else { STATE_OFF },
            last: Some(enabled),
            save_failed,
        }
    }

    fn failed(last: Option<bool>) -> DccView {
        DccView {
            state: STATE_FAILED,
            last,
            save_failed: false,
        }
    }
}

/// The values that the server confirmed, per account session and network.
#[derive(Debug, Default)]
pub(crate) struct DccAutoAccept {
    confirmed: HashMap<(String, String), bool>,
}

impl DccAutoAccept {
    /// Takes the result of a read. `None` is a failed read.
    pub(crate) fn read(&mut self, session: &str, network: &str, reply: Option<bool>) -> DccView {
        let key = (session.to_string(), network.to_string());
        match reply {
            Some(enabled) => {
                self.confirmed.insert(key, enabled);
                DccView::confirmed(enabled, false)
            }
            None => DccView::failed(self.confirmed.get(&key).copied()),
        }
    }

    /// Takes the result of a save. `None` is a failed save: the page goes
    /// back to the last confirmed value.
    pub(crate) fn saved(&mut self, session: &str, network: &str, reply: Option<bool>) -> DccView {
        let key = (session.to_string(), network.to_string());
        match reply {
            Some(enabled) => {
                self.confirmed.insert(key, enabled);
                DccView::confirmed(enabled, false)
            }
            None => match self.confirmed.get(&key) {
                Some(&enabled) => DccView::confirmed(enabled, true),
                None => DccView::failed(None),
            },
        }
    }
}

pub(crate) fn apply_dcc_view(ui: &AppWindow, view: DccView) {
    ui.set_pref_dcc_auto_accept(view.state == STATE_ON);
    ui.set_dcc_auto_accept_last(view.last.map_or(-1, i32::from));
    ui.set_dcc_auto_accept_save_failed(view.save_failed);
    ui.set_dcc_auto_accept_state(view.state);
}

/// Shows `view` only if the page still shows this session and network. A
/// late result changes nothing.
pub(crate) fn apply_dcc_reply(ui: &AppWindow, session: &str, network: &str, view: DccView) {
    if ui.get_dcc_auto_accept_session() == session && ui.get_settings_network() == network {
        apply_dcc_view(ui, view);
    }
}

pub(crate) fn publish_dcc_view(
    ui: &slint::Weak<AppWindow>,
    session: &str,
    network: &str,
    view: DccView,
) {
    let session = session.to_string();
    let network = network.to_string();
    let _ = ui.upgrade_in_event_loop(move |ui| apply_dcc_reply(&ui, &session, &network, view));
}

/// Sets the session of the setting and drops the value on screen. Call it
/// when a session starts and when it ends. An empty id means no session.
pub(crate) fn reset_dcc_auto_accept_view(ui: &AppWindow, session: &str) {
    ui.set_dcc_auto_accept_session(session.into());
    apply_dcc_view(ui, DccView::LOADING);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_confirmed_off_value_is_not_an_unknown_value() {
        let mut values = DccAutoAccept::default();
        let unknown = values.read("account", "libera", None);
        assert_eq!(unknown.state, STATE_FAILED);
        assert_eq!(unknown.last, None);

        let off = values.read("account", "libera", Some(false));
        assert_eq!(off.state, STATE_OFF);
        let on = values.read("account", "libera", Some(true));
        assert_eq!(on.state, STATE_ON);

        let failed = values.read("account", "libera", None);
        assert_eq!(failed.state, STATE_FAILED);
        assert_eq!(failed.last, Some(true));
    }

    #[test]
    fn a_failed_save_restores_the_confirmed_value() {
        let mut values = DccAutoAccept::default();
        values.read("account", "libera", Some(true));
        let view = values.saved("account", "libera", None);
        assert_eq!(view, DccView::confirmed(true, true));
        let view = values.saved("account", "libera", Some(false));
        assert_eq!(view, DccView::confirmed(false, false));
    }

    #[test]
    fn a_value_stays_with_its_session_and_network() {
        let mut values = DccAutoAccept::default();
        values.read("account", "libera", Some(true));
        assert_eq!(values.read("account", "oftc", None).last, None);
        assert_eq!(values.read("other", "libera", None).last, None);
    }
}
