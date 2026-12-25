// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

//! The language preference of the account (`display_prefs.language`).

use std::sync::atomic::{AtomicU64, Ordering};

use cordiale_core::persistence::Language;
use cordiale_core::protocol::stores_account_language;
use cordiale_core::rest::AccountLanguage;

use super::*;

/// Counts the languages the user picked on this device. A sign-in read that
/// is older than a pick must not replace it.
static LOCAL_CHOICES: AtomicU64 = AtomicU64::new(0);

/// Records a language the user picked.
pub(crate) fn note_local_choice() {
    LOCAL_CHOICES.fetch_add(1, Ordering::SeqCst);
}

/// The number of languages picked until now.
pub(crate) fn local_choices() -> u64 {
    LOCAL_CHOICES.load(Ordering::SeqCst)
}

/// What a sign-in does with the interface language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LanguageChoice {
    /// The language to show. `None` leaves the interface as it is.
    show: Option<Language>,
    /// Whether this device keeps `show` as its own choice.
    remember: bool,
}

/// `saved` is the choice of this device and `system_locale` is the input of
/// the automatic choice.
pub(crate) fn language_choice(
    account: AccountLanguage,
    saved: Option<Language>,
    system_locale: Option<&str>,
) -> LanguageChoice {
    let (show, remember) = match account {
        AccountLanguage::Known(language) => (Some(language), true),
        // Not saved: the device keeps its own choice for the next start.
        AccountLanguage::Unsupported => (
            Some(
                system_locale
                    .and_then(Language::from_tag)
                    .unwrap_or(Language::En),
            ),
            false,
        ),
        AccountLanguage::Auto | AccountLanguage::Absent => (saved, false),
    };
    LanguageChoice { show, remember }
}

/// Changes the interface language and translates the text that is already on
/// screen. A manual pick and an account reply both use it.
pub(crate) fn apply_language(ui: &AppWindow, language: Language) {
    let _ = slint::select_bundled_translation(language_code(language));
    dates::set_language(Some(language));
    push_date_format_examples(ui);
    dcc_result::relocalize(ui);
}

/// Shows the language of an account reply and returns the language that this
/// device must keep. A reply of an old session, or one that is older than a
/// pick of the user, changes nothing.
pub(crate) fn apply_account_language(
    ui: &AppWindow,
    account: AccountLanguage,
    saved: Option<Language>,
    session: u64,
    choices: u64,
) -> Option<Language> {
    if !prefs_session_matches(session) || local_choices() != choices {
        return None;
    }
    let choice = language_choice(account, saved, sys_locale::get_locale().as_deref());
    let language = choice.show?;
    apply_language(ui, language);
    choice.remember.then_some(language)
}

/// Shows the account language after a sign-in. `choices` is the value of
/// [`local_choices`] when the sign-in started.
pub(crate) async fn load_account_language(
    client: &GrappaClient,
    token: &str,
    ui: &slint::Weak<AppWindow>,
    session: u64,
    choices: u64,
) {
    let Ok(account) = client.fetch_account_language(token).await else {
        return;
    };
    let _ = ui.upgrade_in_event_loop(move |ui| {
        let saved = persistence::load_settings()
            .ok()
            .and_then(|settings| settings.language);
        if let Some(language) = apply_account_language(&ui, account, saved, session, choices) {
            let _ = persistence::update_settings(|settings| settings.language = Some(language));
        }
    });
}

/// Saves a language that the user picked during the sign-in. The save of the
/// pick finds no session when a second factor is still open.
pub(crate) async fn save_choice_made_during_sign_in(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    choices: u64,
) {
    if local_choices() == choices {
        return;
    }
    let saved = persistence::load_settings()
        .ok()
        .and_then(|settings| settings.language);
    if let Some(language) = saved {
        handle_save_account_language(state, ui, language).await;
    }
}

/// Saves a picked language to the account. Without a session, or with an
/// older server, the choice stays on this device only.
pub(crate) async fn handle_save_account_language(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    language: Language,
) {
    let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) else {
        return;
    };
    if !stores_account_language(state.conn.server_protocol_version) {
        return;
    }
    let Err(err) = client
        .update_account_language(token, language_code(language))
        .await
    else {
        return;
    };
    persistence::log_line(&format!("account language save failed: {err:?}"));
    let _ = ui.upgrade_in_event_loop(|ui| {
        ui.set_status_kind("display-prefs-save-failed".into());
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choice(show: Option<Language>, remember: bool) -> LanguageChoice {
        LanguageChoice { show, remember }
    }

    #[test]
    fn sign_in_uses_and_keeps_the_account_language() {
        assert_eq!(
            language_choice(
                AccountLanguage::Known(Language::Fr),
                Some(Language::It),
                Some("de-DE"),
            ),
            choice(Some(Language::Fr), true)
        );
    }

    #[test]
    fn an_unknown_account_language_shows_the_automatic_choice() {
        for (locale, expected) in [
            (Some("de_DE.UTF-8"), Language::De),
            (Some("pt-BR"), Language::En),
            (None, Language::En),
        ] {
            assert_eq!(
                language_choice(AccountLanguage::Unsupported, Some(Language::It), locale),
                choice(Some(expected), false)
            );
        }
    }

    #[test]
    fn without_an_account_choice_the_device_choice_stays() {
        for account in [AccountLanguage::Absent, AccountLanguage::Auto] {
            assert_eq!(
                language_choice(account, Some(Language::It), Some("de-DE")),
                choice(Some(Language::It), false)
            );
        }
    }

    #[test]
    fn only_servers_from_protocol_69_get_the_language() {
        assert!(!stores_account_language(None));
        assert!(!stores_account_language(Some(68)));
        assert!(stores_account_language(Some(69)));
    }
}
