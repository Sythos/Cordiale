use super::*;

/// Joins the lines of a compose text into one line. A text without a line
/// break stays unchanged.
pub(crate) fn flatten_compose_lines(text: &str) -> String {
    if !text.contains(['\n', '\r']) {
        return text.to_string();
    }
    text.lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Stops the player and drops the data of the item in the viewer: the file
/// bytes, the picture, the text, the link and the names. A save keeps its own
/// reference to the bytes, so this never cuts a save short.
pub(crate) fn release_media_viewer(ui: &AppWindow) {
    media_player::end();
    media_save::forget();
    ui.set_media_saveable(false);
    ui.set_media_image(slint::Image::default());
    ui.set_media_text("".into());
    ui.set_media_url("".into());
    ui.set_media_title("".into());
    ui.set_media_error("".into());
}

/// Radio playback and stations, plus the font size setting.
pub(crate) fn register_radio_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_radio_tune = worker_tx.clone();
    ui.on_radio_tune(move |key| {
        let _ = tx_for_radio_tune.send(WorkerCommand::RadioTune(key.to_string()));
    });

    let tx_for_radio_stop = worker_tx.clone();
    ui.on_radio_stop(move || {
        let _ = tx_for_radio_stop.send(WorkerCommand::RadioStop);
    });

    let tx_for_radio_volume = worker_tx.clone();
    ui.on_radio_volume_changed(move |volume| {
        let volume = volume.clamp(0, 100);
        let _ = persistence::update_settings(|settings| {
            settings.radio_volume = u8::try_from(volume).unwrap_or(100);
        });
        let _ = tx_for_radio_volume.send(WorkerCommand::RadioVolume(volume));
    });

    let weak_for_shrink_pref = ui.as_weak();
    ui.on_shrink_pref_changed(move || {
        let Some(ui) = weak_for_shrink_pref.upgrade() else {
            return;
        };
        let shrink_videos = ui.get_pref_shrink_videos();
        let _ = persistence::update_settings(|settings| settings.shrink_videos = shrink_videos);
    });

    // The device of each entry of the Audio output list; entry 0 is the host
    // default. The list belongs to the last refresh, so Apply reads the
    // choice from the same list that the user saw.
    let audio_ids: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(vec![None]));
    let weak_for_audio_refresh = ui.as_weak();
    let ids_for_refresh = Arc::clone(&audio_ids);
    ui.on_audio_output_refresh(move || {
        let Some(ui) = weak_for_audio_refresh.upgrade() else {
            return;
        };
        let saved = persistence::load_settings()
            .unwrap_or_default()
            .audio_output;
        let list = audio_output::choices(
            saved.as_deref(),
            ui.get_audio_output_default_label().as_str(),
            &audio_output::HostDevices,
        );
        if let Ok(mut ids) = ids_for_refresh.lock() {
            *ids = list.ids.clone();
        }
        let names: Vec<slint::SharedString> = list
            .names
            .iter()
            .map(|name| slint::SharedString::from(name.as_str()))
            .collect();
        ui.set_audio_output_names(slint::ModelRc::new(slint::VecModel::from(names)));
        ui.set_pref_audio_output_index(i32::try_from(list.selected).unwrap_or(0));
        ui.set_audio_output_status(list.status.key().into());
    });

    let weak_for_audio_apply = ui.as_weak();
    let tx_for_audio_apply = worker_tx.clone();
    ui.on_audio_output_apply(move || {
        let Some(ui) = weak_for_audio_apply.upgrade() else {
            return;
        };
        let chosen = usize::try_from(ui.get_pref_audio_output_index())
            .ok()
            .and_then(|index| audio_ids.lock().ok()?.get(index).cloned())
            .flatten();
        // A device that went away since the list was read gives the default.
        let resolved = audio_output::resolve(chosen.as_deref(), &audio_output::HostDevices);
        let _ = persistence::update_settings(|settings| {
            settings.audio_output = resolved.target.clone();
        });
        audio_output::shared().set(resolved.target);
        let _ = tx_for_audio_apply.send(WorkerCommand::AudioOutputChanged);
        ui.set_audio_output_status(resolved.status.key().into());
        if resolved.status == audio_output::OutputStatus::Ok {
            ui.set_audio_output_status("applied".into());
        }
    });

    ui.on_font_size_changed(move |percent| {
        let _ = persistence::update_settings(|settings| {
            settings.font_size_percent = u8::try_from(percent.clamp(50, 150)).unwrap_or(100);
        });
    });

    let tx_for_ban_type = worker_tx.clone();
    ui.on_ban_type_changed(move |index| {
        let _ = tx_for_ban_type.send(WorkerCommand::BanTypeSave(
            cordiale_core::ban::BanType::from_index(index),
        ));
    });

    let weak_for_radio_save = ui.as_weak();
    ui.on_radio_station_save(move |index, name, url, codec_index| {
        let Some(ui) = weak_for_radio_save.upgrade() else {
            return;
        };
        let Some(station) = custom_radio_station(&name, &url, codec_index) else {
            ui.set_status_kind("radio-station-invalid".into());
            return;
        };
        let mut stations = Vec::new();
        let _ = persistence::update_settings(|settings| {
            match usize::try_from(index)
                .ok()
                .filter(|index| *index < settings.radio_stations.len())
            {
                Some(index) => settings.radio_stations[index] = station,
                None => settings.radio_stations.push(station),
            }
            stations = settings.radio_stations.clone();
        });
        push_radio_stations(&ui, &stations);
        ui.set_radio_edit_index(-1);
        ui.set_radio_form_name("".into());
        ui.set_radio_form_url("".into());
        ui.set_radio_form_codec(0);
    });

    let weak_for_radio_delete = ui.as_weak();
    ui.on_radio_station_delete(move |index| {
        let Some(ui) = weak_for_radio_delete.upgrade() else {
            return;
        };
        let mut stations = Vec::new();
        let _ = persistence::update_settings(|settings| {
            if let Some(index) = usize::try_from(index)
                .ok()
                .filter(|index| *index < settings.radio_stations.len())
            {
                settings.radio_stations.remove(index);
            }
            stations = settings.radio_stations.clone();
        });
        push_radio_stations(&ui, &stations);
        ui.set_radio_edit_index(-1);
    });
}

/// Only the language screen hands off to Connect. A choice made in Settings
/// keeps the current screen and the session.
pub(crate) fn language_choice_opens_connect(current_screen: &str) -> bool {
    current_screen == "language"
}

/// Language and server pickers, the passkey origin editor, and the connect, TOTP, share-link and recovery sign-in flows.
pub(crate) fn register_connect_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let weak_for_language = ui.as_weak();
    let tx_for_language = worker_tx.clone();
    ui.on_language_selected(move |code| {
        let language = language_from_code(&code);
        if let Some(language) = language {
            note_local_choice();
            let _ = tx_for_language.send(WorkerCommand::SaveAccountLanguage(language));
            let _ = persistence::update_settings(|settings| settings.language = Some(language));
        }
        if let Some(ui) = weak_for_language.upgrade() {
            if let Some(language) = language {
                apply_language(&ui, language);
            }
            if language_choice_opens_connect(&ui.get_screen()) {
                ui.set_screen("connect".into());
            }
        }
    });

    let weak_for_server = ui.as_weak();
    ui.on_server_selected(move |server_url| {
        if let Some(ui) = weak_for_server.upgrade() {
            ui.set_server_url(server_url.clone());
            ui.set_identifier("".into());
            ui.set_password("".into());
            ui.set_saved_profile_identifier("".into());
            ui.set_saved_profile_server_url("".into());
            prefill_remembered_profile(&ui, &server_url);
        }
    });

    ui.on_passkey_origin_preview(|server_url, origin| {
        passkey_origin(&server_url, Some(origin.as_str())).into()
    });
    ui.on_passkey_origin_valid(|origin| !matches!(check_override(&origin), OverrideCheck::Invalid));
    ui.on_fit_column_widths(
        |window, sidebar, members, sidebar_min, members_min, reserved, sidebar_max| {
            let fitted = fit_columns(
                window,
                sidebar,
                members,
                sidebar_min,
                members_min,
                reserved,
                sidebar_max,
            );
            ColumnWidths {
                sidebar: fitted.sidebar,
                members: fitted.members,
            }
        },
    );
    ui.on_cleartext_key(|server_url, origin| {
        cleartext::confirmation_key(&server_url, &origin).into()
    });
    let weak_for_origin = ui.as_weak();
    ui.on_passkey_origin_reload(move |server_url| {
        if let Some(ui) = weak_for_origin.upgrade() {
            load_passkey_origin_field(&ui, &server_url);
        }
    });
    let weak_for_origin = ui.as_weak();
    ui.on_passkey_origin_save(move |server_url, origin| {
        let saved =
            persistence::save_passkey_origin_override(&server_url, &check_override(&origin))
                .is_ok();
        if let Some(ui) = weak_for_origin.upgrade() {
            ui.set_passkey_origin_saved(saved);
        }
    });

    let tx_for_connect = worker_tx.clone();
    let weak_for_connect = ui.as_weak();
    ui.on_connect_requested(move |server_url, identifier, password| {
        let Some(server_url) = checked_server_url(&weak_for_connect, &server_url) else {
            return;
        };
        if let Some(ui) = weak_for_connect.upgrade() {
            if !password.is_empty() && !password_belongs_to(&ui, &server_url, &identifier) {
                clear_password_field(&ui);
                ui.set_status_kind("reauthentication-required".into());
                ui.set_status_message("".into());
                return;
            }
            save_passkey_origin_field(&ui, &server_url);
            ui.set_server_url(server_url.clone().into());
            ui.set_connecting(true);
            ui.set_status_kind("".into());
            ui.set_status_message("".into());
        }
        let _ = tx_for_connect.send(WorkerCommand::Connect {
            server_url: server_url.to_string(),
            identifier: identifier.to_string(),
            credential: ConnectCredential::FormValue(password.to_string()),
        });
    });

    let tx_for_totp = worker_tx.clone();
    let weak_for_totp = ui.as_weak();
    ui.on_totp_verify_requested(move |code| {
        if let Some(ui) = weak_for_totp.upgrade() {
            ui.set_connecting(true);
            ui.set_status_kind("".into());
        }
        let _ = tx_for_totp.send(WorkerCommand::TotpVerify(code.to_string()));
    });
    let tx_for_totp_cancel = worker_tx.clone();
    ui.on_totp_cancel_requested(move || {
        let _ = tx_for_totp_cancel.send(WorkerCommand::TotpCancel);
    });

    let tx_for_share = worker_tx.clone();
    let weak_for_share = ui.as_weak();
    ui.on_share_consume_requested(move |server_url, input| {
        let Some(server_url) = checked_server_url(&weak_for_share, &server_url) else {
            return;
        };
        if let Some(ui) = weak_for_share.upgrade() {
            ui.set_server_url(server_url.clone().into());
            ui.set_connecting(true);
            ui.set_status_kind("".into());
            ui.set_status_message("".into());
        }
        let _ = tx_for_share.send(WorkerCommand::ShareConsume {
            server_url,
            input: input.to_string(),
        });
    });
    let weak_for_share_screen = ui.as_weak();
    ui.on_share_screen_requested(move |open| {
        if let Some(ui) = weak_for_share_screen.upgrade() {
            ui.set_status_kind("".into());
            ui.set_status_message("".into());
            if !open {
                ui.set_share_token_input("".into());
            }
            let screen = if open { "share" } else { "connect" };
            ui.set_screen(screen.into());
        }
    });

    let tx_for_recovery = worker_tx.clone();
    let weak_for_recovery = ui.as_weak();
    ui.on_recovery_sign_in_requested(move |server_url, identifier, code| {
        let Some(server_url) = checked_server_url(&weak_for_recovery, &server_url) else {
            return;
        };
        if let Some(ui) = weak_for_recovery.upgrade() {
            ui.set_server_url(server_url.clone().into());
            // The code is single use and a credential: it leaves the field
            // as soon as it is sent.
            ui.set_recovery_code_input("".into());
            ui.set_connecting(true);
            ui.set_status_kind("".into());
            ui.set_status_message("".into());
        }
        let _ = tx_for_recovery.send(WorkerCommand::RecoverySignIn {
            server_url,
            identifier: identifier.to_string(),
            code: code.to_string(),
        });
    });
    let weak_for_recovery_screen = ui.as_weak();
    ui.on_recovery_screen_requested(move |open| {
        if let Some(ui) = weak_for_recovery_screen.upgrade() {
            ui.set_status_kind("".into());
            ui.set_status_message("".into());
            if !open {
                ui.set_recovery_code_input("".into());
            }
            let screen = if open { "recover" } else { "connect" };
            ui.set_screen(screen.into());
        }
    });
}

/// The Security screen: TOTP, share links and passkey deletion.
pub(crate) fn register_security_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_security = worker_tx.clone();
    let weak_for_security = ui.as_weak();
    ui.on_security_totp_requested(move || {
        // Coming back to Security never shows an old share link.
        if let Some(ui) = weak_for_security.upgrade() {
            clear_share_link(&ui);
        }
        let _ = tx_for_security.send(WorkerCommand::SecurityTotpRefresh);
    });
    let tx_for_security = worker_tx.clone();
    ui.on_security_share_requested(move || {
        let _ = tx_for_security.send(WorkerCommand::SecurityShareMint);
    });
    let weak_for_security = ui.as_weak();
    ui.on_security_share_done(move || {
        if let Some(ui) = weak_for_security.upgrade() {
            clear_share_link(&ui);
        }
    });
    let tx_for_security = worker_tx.clone();
    ui.on_security_totp_start(move |password| {
        let _ = tx_for_security.send(WorkerCommand::SecurityTotpStart(password.to_string()));
    });
    let tx_for_security = worker_tx.clone();
    ui.on_security_totp_confirm(move |code| {
        let _ = tx_for_security.send(WorkerCommand::SecurityTotpConfirm(code.to_string()));
    });
    let tx_for_security = worker_tx.clone();
    ui.on_security_totp_disable(move |password| {
        let _ = tx_for_security.send(WorkerCommand::SecurityTotpDisable(password.to_string()));
    });
    let tx_for_security = worker_tx.clone();
    ui.on_security_totp_done(move || {
        let _ = tx_for_security.send(WorkerCommand::SecurityTotpDone);
    });
    let tx_for_security = worker_tx.clone();
    ui.on_security_passkeys_requested(move || {
        let _ = tx_for_security.send(WorkerCommand::SecurityPasskeysRefresh);
    });
    let tx_for_security = worker_tx.clone();
    ui.on_security_passkey_delete(move |id, password| {
        let _ = tx_for_security.send(WorkerCommand::SecurityPasskeyDelete {
            id: id.to_string(),
            password: password.to_string(),
        });
    });
}

/// Passkey sign-in and management, passwordless setup, and the copy actions for the codes.
pub(crate) fn register_passkey_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_passkey = worker_tx.clone();
    let weak_for_passkey = ui.as_weak();
    ui.on_passkey_second_factor_requested(move || {
        if let Some(ui) = weak_for_passkey.upgrade() {
            ui.set_connecting(true);
            ui.set_status_kind("".into());
        }
        let _ = tx_for_passkey.send(WorkerCommand::PasskeySignIn(PasskeySignIn::SecondFactor));
    });
    let tx_for_passkey = worker_tx.clone();
    let weak_for_passkey = ui.as_weak();
    ui.on_passkey_login_requested(move |server_url, identifier| {
        let Some(server_url) = checked_server_url(&weak_for_passkey, &server_url) else {
            return;
        };
        if let Some(ui) = weak_for_passkey.upgrade() {
            save_passkey_origin_field(&ui, &server_url);
            ui.set_server_url(server_url.clone().into());
            ui.set_connecting(true);
            ui.set_status_kind("".into());
            ui.set_status_message("".into());
        }
        let _ = tx_for_passkey.send(WorkerCommand::PasskeySignIn(PasskeySignIn::Passwordless {
            server_url,
            identifier: identifier.to_string(),
        }));
    });
    let tx_for_passkey = worker_tx.clone();
    ui.on_security_passkey_add(move |name, password| {
        let _ = tx_for_passkey.send(WorkerCommand::SecurityPasskeyAdd {
            name: name.trim().to_string(),
            password: password.to_string(),
        });
    });
    let tx_for_passkey = worker_tx.clone();
    ui.on_security_passkey_mode_change(move |mode, password| {
        if let Some(mode) = passkeys::settable_mode(&mode) {
            let _ = tx_for_passkey.send(WorkerCommand::SecurityPasskeyMode {
                mode,
                password: password.to_string(),
            });
        }
    });
    let tx_for_passkey = worker_tx.clone();
    ui.on_security_passwordless_prepare(move |password| {
        let _ = tx_for_passkey.send(WorkerCommand::SecurityPasswordlessPrepare(
            password.to_string(),
        ));
    });
    let tx_for_passkey = worker_tx.clone();
    ui.on_security_passwordless_activate(move || {
        let _ = tx_for_passkey.send(WorkerCommand::SecurityPasswordlessActivate);
    });
    let tx_for_passkey = worker_tx.clone();
    ui.on_security_passwordless_cancel(move || {
        let _ = tx_for_passkey.send(WorkerCommand::SecurityPasswordlessCancel);
    });
    let weak_for_passkey = ui.as_weak();
    ui.on_security_copy_passwordless_codes(move || {
        if let Some(ui) = weak_for_passkey.upgrade() {
            use slint::Model as _;
            let codes: Vec<String> = ui
                .get_security_passwordless_codes()
                .iter()
                .map(|code| code.to_string())
                .collect();
            copy_text(&codes.join("\n"));
        }
    });
    ui.on_copy_text_requested(|text| copy_text(&text));
    let tx_for_offer_accept = worker_tx.clone();
    ui.on_accept_pair_offer(move || {
        let _ = tx_for_offer_accept.send(WorkerCommand::E2ePairOffer(true));
    });
    let tx_for_offer_dismiss = worker_tx.clone();
    let weak_for_offer_dismiss = ui.as_weak();
    ui.on_dismiss_pair_offer(move || {
        // Here and not in the worker only: without a session token the worker
        // cannot close the offer.
        if let Some(ui) = weak_for_offer_dismiss.upgrade() {
            ui.set_e2e_pair_offer_visible(false);
        }
        let _ = tx_for_offer_dismiss.send(WorkerCommand::E2ePairOffer(false));
    });
    ui.on_format_chat_copy(|lines| chat_copy_text(&lines).into());
    ui.on_format_chat_row(|line| chat_row_text(&line).into());
    ui.on_chat_links(|text, network, types, len| {
        let context = row_channel_context(&network, &types, len);
        let links: Vec<slint::SharedString> = all_row_links(&text, context.as_ref())
            .into_iter()
            .map(Into::into)
            .collect();
        slint::ModelRc::new(slint::VecModel::from(links))
    });
    ui.on_chat_link_at(|text, offset, network, types, len| {
        let context = row_channel_context(&network, &types, len);
        link_at_offset_in(&text, offset, context.as_ref()).into()
    });
    ui.on_chat_link_hover(
        |text, x, y, width, line_height, text_width, network, types, len| {
            let context = row_channel_context(&network, &types, len);
            link_hover::link_at_point(
                &text,
                x,
                y,
                width,
                line_height,
                text_width,
                context.as_ref(),
            )
            .into()
        },
    );
    ui.on_chat_offset_hover(
        |text, x, y, width, line_height, text_width, network, types, len| {
            let context = row_channel_context(&network, &types, len);
            let offset = link_hover::offset_at_point(
                &text,
                x,
                y,
                width,
                line_height,
                text_width,
                context.as_ref(),
            );
            i32::try_from(offset).unwrap_or(i32::MAX)
        },
    );
    ui.on_format_chat_range(|lines, first, last| chat_range_text(&lines, first, last).into());
    let weak_for_codes = ui.as_weak();
    ui.on_security_copy_recovery_codes(move || {
        if let Some(ui) = weak_for_codes.upgrade() {
            use slint::Model as _;
            let codes: Vec<String> = ui
                .get_security_recovery_codes()
                .iter()
                .map(|code| code.to_string())
                .collect();
            copy_text(&codes.join("\n"));
        }
    });
}

/// Signing in with the saved profile.
pub(crate) fn register_saved_profile_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_saved_profile = worker_tx.clone();
    let weak_for_saved_profile = ui.as_weak();
    ui.on_saved_profile_connect_requested(move |server_url, identifier| {
        let Some(server_url) = checked_server_url(&weak_for_saved_profile, &server_url) else {
            return;
        };
        if let Some(ui) = weak_for_saved_profile.upgrade() {
            save_passkey_origin_field(&ui, &server_url);
            ui.set_server_url(server_url.clone().into());
            ui.set_connecting(true);
            ui.set_status_kind("".into());
            ui.set_status_message("".into());
        }
        let _ = tx_for_saved_profile.send(WorkerCommand::Connect {
            server_url: server_url.to_string(),
            identifier: identifier.to_string(),
            credential: ConnectCredential::SavedProfile,
        });
    });
}

/// Disconnecting, older history, resuming the chat scroll position and going Home.
pub(crate) fn register_navigation_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
    input_history: &Rc<RefCell<input_history::InputHistory>>,
    command_usage: &Rc<RefCell<command_usage::CommandUsage>>,
) {
    let tx_for_chat_read_state = worker_tx.clone();
    ui.on_chat_read_state_changed(move |visible, follow_bottom| {
        let _ = tx_for_chat_read_state.send(WorkerCommand::ChatReadStateChanged {
            visible,
            follow_bottom,
        });
    });

    let tx_for_row_visible = worker_tx.clone();
    ui.on_chat_row_visible(move |id| {
        let _ = tx_for_row_visible.send(WorkerCommand::ChatRowVisible(id.to_string()));
    });

    let tx_for_window_placed = worker_tx.clone();
    ui.on_chat_window_placed(move |token, follow_bottom| {
        let _ = tx_for_window_placed.send(WorkerCommand::ChatWindowPlaced {
            token,
            follow_bottom,
        });
    });

    let tx_for_disconnect = worker_tx.clone();
    let weak_for_disconnect = ui.as_weak();
    let history_for_disconnect = input_history.clone();
    let usage_for_disconnect = command_usage.clone();
    ui.on_disconnect_requested(move || {
        // First, and not through the worker: no upload of this account may
        // publish a link or send a descriptor after this point.
        crate::cancel_session_files();
        // Before the screen changes: the worker may be busy and handle the
        // command later, and a late file of this account must not open.
        crate::e2e_files::invalidate_pending_files();
        // A link probe that is still pending must not open the viewer.
        media_player::invalidate_links();
        let _ = tx_for_disconnect.send(WorkerCommand::Disconnect);
        // A preference response of the closing session must not apply.
        begin_prefs_session();
        // A wallpaper download of the closing session must not apply.
        cancel_theme_backgrounds();
        // Before the sign-in screen shows: the console lies over every screen.
        if let Some(ui) = weak_for_disconnect.upgrade() {
            reset_service_console(&ui);
        }
        // A pasted file that waits for the confirmation is not sent after
        // logout: remove it.
        discard_pending_upload();
        if let Some(ui) = weak_for_disconnect.upgrade() {
            set_attach_target(&ui, None);
        }
        // The history and the command usage belong to the signed-in account.
        // The saved history of the account goes away with the sign-out.
        if let Some(ui) = weak_for_disconnect.upgrade() {
            let account = ui.get_admin_e2e_session().to_string();
            history_for_disconnect.borrow_mut().sign_out(&account);
            crate::forget_service_history(&account);
        }
        // Bounded wait: the accepted entries reach the device before the
        // session ends.
        history_for_disconnect.borrow().flush();
        history_for_disconnect.borrow_mut().clear();
        usage_for_disconnect.borrow_mut().clear();
        if let Some(ui) = weak_for_disconnect.upgrade() {
            // The viewer data belongs to this account, also when the viewer
            // is closed.
            release_media_viewer(&ui);
            // This also removes the share link.
            reset_security_page(&ui);
            // The WHOIS popup lies over every screen.
            reset_reply_view(&ui);
            reset_identity_view(&ui, "");
            reset_dcc_auto_accept_view(&ui, "");
            // A reply of this account that is still queued is dropped.
            reset_admin_view(&ui);
            // The server graph of this account.
            reset_links_view(&ui);
            // The themes and the personal wallpaper of this account.
            reset_theme_view(&ui);
            // The notification lists can name private nicks and channels.
            reset_notification_view(&ui);
            // The keyword highlights belong to this account.
            reset_watch_view(&ui);
            // The channel list and the search belong to this account.
            reset_directory_view(&ui);
            // A copy that is still running must not open the popup later.
            ui.set_upload_confirm_open(false);
            ui.set_upload_confirm_loading(false);
            ui.set_upload_confirm_ready(false);
            upload_prefs::reset(&ui);
            reset_display_prefs(&ui);
            // The pairing windows belong to this session.
            ui.set_e2e_pair_offer_visible(false);
            ui.set_e2e_pair_dialog_visible(false);
            ui.set_e2e_pair_offered(false);
            ui.set_screen("connect".into());
            ui.set_connection_destination("".into());
            ui.set_status_kind("".into());
            ui.set_status_message("".into());
            let empty_groups = Rc::new(slint::VecModel::from(Vec::<NetworkGroup>::new()));
            ui.set_network_groups(empty_groups.into());
            show_chat_lines(&ui, Vec::new());
            let empty_members = Rc::new(slint::VecModel::from(Vec::<MemberRow>::new()));
            ui.set_channel_members(empty_members.into());
            ui.set_current_topic("".into());
            ui.set_window_status("".into());
            ui.set_current_channel_label("".into());
            ui.set_window_source_network("".into());
            ui.set_window_source_target("".into());
            ui.set_current_window_is_joined(false);
            ui.set_current_server_window(false);
            ui.set_has_selected_channel(false);
            ui.set_current_query(false);
            ui.set_current_query_ready(false);
            ui.set_can_moderate_members(false);
            ui.set_window_invite_banner("".into());
            ui.set_window_invite_network("".into());
            ui.set_window_invite_channel("".into());
            ui.set_window_invite_inviter("".into());
            ui.set_recover_visible(false);
            ui.set_dcc_offers(slint::ModelRc::default());
            ui.set_settings_aliases(slint::ModelRc::default());
            ui.set_personal_prefs_loaded(false);
            ui.set_server_upload_limits_known(false);
            ui.set_server_auto_away_default("".into());
        }
    });

    let tx_for_older_history = worker_tx.clone();
    ui.on_older_history_requested(move || {
        let _ = tx_for_older_history.send(WorkerCommand::LoadOlderHistory);
    });

    let tx_for_mention = worker_tx.clone();
    ui.on_mention_open_requested(move |index| {
        if let Ok(index) = usize::try_from(index) {
            let _ = tx_for_mention.send(WorkerCommand::OpenMention(index));
        }
    });

    let tx_for_offline_mention = worker_tx.clone();
    ui.on_offline_mention_visit_requested(move || {
        let _ = tx_for_offline_mention.send(WorkerCommand::VisitOfflineMention);
    });

    // A chat pane rebuilt after a round trip through another screen (the
    // media viewer, settings...) asks here where the reader was. The line
    // is picked from the saved scroll state right away, but only put back
    // once the new `ListView` has measured its rows (`chat-resume-landed`).
    let pending_resume = Rc::new(std::cell::Cell::new(None::<ChatAnchor>));
    let weak_for_resume = ui.as_weak();
    let pending_for_request = pending_resume.clone();
    ui.on_chat_resume_requested(move || {
        use slint::Model as _;
        let Some(ui) = weak_for_resume.upgrade() else {
            return false;
        };
        let anchor = resume_scroll_anchor(
            ui.get_chat_follow_bottom(),
            ui.get_chat_scroll_y(),
            ui.get_chat_content_height(),
            usize::try_from(ui.get_chat_content_rows()).unwrap_or(0),
            ui.get_chat_lines().row_count(),
        );
        pending_for_request.set(anchor);
        anchor.is_some()
    });
    let weak_for_landed = ui.as_weak();
    ui.on_chat_resume_landed(move || {
        use slint::Model as _;
        let Some(ui) = weak_for_landed.upgrade() else {
            return;
        };
        let Some(mut anchor) = pending_resume.take() else {
            return;
        };
        let rows = ui.get_chat_lines().row_count();
        let content_height = ui.get_chat_content_height();
        if rows == 0 || content_height <= 0.0 {
            return;
        }
        anchor.row_height = content_height / rows as f32;
        restore_chat_anchor(&ui, anchor);
    });

    let tx_for_home = worker_tx.clone();
    let weak_for_home = ui.as_weak();
    ui.on_home_requested(move || {
        let _ = tx_for_home.send(WorkerCommand::GoHome);
        if let Some(ui) = weak_for_home.upgrade() {
            ui.set_screen("connected".into());
            show_chat_lines(&ui, Vec::new());
            let empty_members = Rc::new(slint::VecModel::from(Vec::<MemberRow>::new()));
            ui.set_channel_members(empty_members.into());
            ui.set_current_topic("".into());
            ui.set_window_status("".into());
            ui.set_current_channel_label("".into());
            ui.set_window_source_network("".into());
            ui.set_window_source_target("".into());
            ui.set_current_window_is_joined(false);
            ui.set_current_server_window(false);
            ui.set_has_selected_channel(false);
            ui.set_current_query(false);
            ui.set_current_query_ready(false);
            ui.set_can_moderate_members(false);
        }
    });
}

/// Member list actions.
pub(crate) fn register_member_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    // Moderation and Ignore take the window of the menu with them.
    let weak_for_action = ui.as_weak();
    let tx_for_action = worker_tx.clone();
    let send_action = move |action: MemberAction, nick: slint::SharedString| {
        let Some(ui) = weak_for_action.upgrade() else {
            return;
        };
        // The pane still shows the old window: the action is off.
        if ui.get_window_switches_pending() > 0 {
            ui.set_status_kind("action-window-changed".into());
            return;
        }
        let _ = tx_for_action.send(WorkerCommand::MemberAction {
            action,
            nick: nick.to_string(),
            context: SendContext::of_ui(&ui),
        });
    };

    let send = send_action.clone();
    ui.on_member_mode_action_requested(move |verb, nick| {
        send(MemberAction::Mode(verb.to_string()), nick);
    });
    let send = send_action.clone();
    ui.on_member_kick_requested(move |nick| send(MemberAction::Kick, nick));
    let send = send_action.clone();
    ui.on_member_ban_requested(move |nick| send(MemberAction::Ban, nick));
    let send = send_action.clone();
    ui.on_member_ban_host_requested(move |nick| send(MemberAction::BanHost, nick));
    let send = send_action.clone();
    ui.on_member_kickban_requested(move |nick| send(MemberAction::KickBan, nick));

    let tx_for_whois = worker_tx.clone();
    ui.on_member_whois_requested(move |nick, network| {
        let _ = tx_for_whois.send(WorkerCommand::MemberWhois {
            nick: nick.to_string(),
            network: network.to_string(),
        });
    });

    let tx_for_ctcp = worker_tx.clone();
    ui.on_member_ctcp_requested(move |nick, verb, network, source_window| {
        let _ = tx_for_ctcp.send(WorkerCommand::MemberCtcp {
            nick: nick.to_string(),
            verb: verb.to_string(),
            network: network.to_string(),
            source_window: source_window.to_string(),
        });
    });

    let tx_for_query = worker_tx.clone();
    ui.on_member_query_requested(move |nick, network, source_window| {
        let _ = tx_for_query.send(WorkerCommand::MemberQuery {
            nick: nick.to_string(),
            network: network.to_string(),
            source_window: source_window.to_string(),
        });
    });

    let tx_for_nickname = worker_tx.clone();
    ui.on_member_nickname_clicked(move |nick, network, source_window| {
        let _ = tx_for_nickname.send(WorkerCommand::OpenNicknameQuery {
            nick: nick.to_string(),
            network: network.to_string(),
            source_window: source_window.to_string(),
        });
    });

    ui.on_member_ignore_requested(move |nick, add| {
        send_action(MemberAction::Ignore(add), nick);
    });

    ui.on_nick_ignored(|nick, masks| {
        use slint::Model as _;
        let masks: Vec<String> = masks.iter().map(|mask| mask.to_string()).collect();
        nick_is_ignored(&nick, &masks)
    });

    let tx_for_rename_target = worker_tx.clone();
    ui.on_rename_target_requested(move |nick| {
        let _ = tx_for_rename_target.send(WorkerCommand::OpenRenameTarget(nick.to_string()));
    });
}

/// Channel, network and query selection, the Home network actions, invites and dismissals.
pub(crate) fn register_channel_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_channel = worker_tx.clone();
    let weak_for_channel = ui.as_weak();
    ui.on_channel_selected(move |network, channel| {
        if let Some(ui) = weak_for_channel.upgrade() {
            window_switch_requested(&ui);
        }
        let _ = tx_for_channel.send(WorkerCommand::SelectChannel {
            network: network.to_string(),
            channel: channel.to_string(),
        });
    });

    let tx_for_network = worker_tx.clone();
    let weak_for_network = ui.as_weak();
    ui.on_network_selected(move |network| {
        if let Some(ui) = weak_for_network.upgrade() {
            window_switch_requested(&ui);
        }
        let _ = tx_for_network.send(WorkerCommand::SelectNetwork(network.to_string()));
    });

    let tx_for_home = worker_tx.clone();
    ui.on_home_network_disconnect(move |network| {
        let _ = tx_for_home.send(WorkerCommand::HomeDisconnect(network.to_string()));
    });
    let tx_for_home = worker_tx.clone();
    ui.on_home_network_reconnect(move |network| {
        let _ = tx_for_home.send(WorkerCommand::HomeReconnect(network.to_string()));
    });
    let tx_for_home = worker_tx.clone();
    ui.on_home_network_remove(move |network| {
        let _ = tx_for_home.send(WorkerCommand::HomeRemove(network.to_string()));
    });
    let tx_for_home = worker_tx.clone();
    ui.on_home_network_recover(move |network| {
        let _ = tx_for_home.send(WorkerCommand::HomeRecover(network.to_string()));
    });
    let tx_for_home = worker_tx.clone();
    ui.on_home_network_connect(move |network| {
        let _ = tx_for_home.send(WorkerCommand::HomeConnect(network.to_string()));
    });
    let tx_for_home = worker_tx.clone();
    ui.on_home_featured_open(move |network, channel| {
        let _ = tx_for_home.send(WorkerCommand::HomeFeaturedOpen {
            network: network.to_string(),
            channel: channel.to_string(),
        });
    });

    let tx_for_invite = worker_tx.clone();
    ui.on_home_invite_open(move |link| {
        let _ = tx_for_invite.send(WorkerCommand::OpenInvite(link.to_string()));
    });
    let tx_for_invite = worker_tx.clone();
    ui.on_home_invite_join(move || {
        let _ = tx_for_invite.send(WorkerCommand::InviteJoinAccept);
    });
    let tx_for_invite = worker_tx.clone();
    ui.on_home_invite_cancel(move || {
        let _ = tx_for_invite.send(WorkerCommand::InviteJoinCancel);
    });
    let tx_for_reconnect = worker_tx.clone();
    ui.on_reconnect_join_accepted(move || {
        let _ = tx_for_reconnect.send(WorkerCommand::ReconnectJoinAccept);
    });
    let tx_for_reconnect = worker_tx.clone();
    ui.on_reconnect_join_cancelled(move || {
        let _ = tx_for_reconnect.send(WorkerCommand::ReconnectJoinCancel);
    });

    let tx_for_part = worker_tx.clone();
    ui.on_channel_part_requested(move |network, channel| {
        let _ = tx_for_part.send(WorkerCommand::PartChannel {
            network: network.to_string(),
            channel: channel.to_string(),
        });
    });

    let tx_for_query_window = worker_tx.clone();
    let weak_for_query_window = ui.as_weak();
    ui.on_query_selected(move |network, nick| {
        if let Some(ui) = weak_for_query_window.upgrade() {
            window_switch_requested(&ui);
        }
        let _ = tx_for_query_window.send(WorkerCommand::SelectQuery {
            network: network.to_string(),
            nick: nick.to_string(),
        });
    });

    let tx_for_close_query = worker_tx.clone();
    ui.on_query_close_requested(move |network, nick| {
        let _ = tx_for_close_query.send(WorkerCommand::CloseQuery {
            network: network.to_string(),
            nick: nick.to_string(),
        });
    });

    let tx_for_cipher_view = worker_tx.clone();
    ui.on_query_ciphertext_toggle_requested(move |network, nick| {
        let _ = tx_for_cipher_view.send(WorkerCommand::ToggleCiphertextView {
            network: network.to_string(),
            nick: nick.to_string(),
        });
    });

    let tx_for_e2e_sas = worker_tx.clone();
    ui.on_e2e_sas_requested(move |step| {
        if let Some(step) = SasStep::parse(&step) {
            let _ = tx_for_e2e_sas.send(WorkerCommand::E2eSas(step));
        }
    });

    let tx_for_e2e_peer_key = worker_tx.clone();
    ui.on_e2e_peer_key_requested(move |step, network, nick, key| {
        if let Some(step) = e2e_runtime::PeerKeyStep::parse(&step) {
            let _ = tx_for_e2e_peer_key.send(WorkerCommand::E2ePeerKey {
                step,
                network: network.to_string(),
                nick: nick.to_string(),
                key: key.to_string(),
            });
        }
    });

    let tx_for_e2e_request = worker_tx.clone();
    ui.on_e2e_request_action(move |action, network, peer, request_id| {
        let _ = tx_for_e2e_request.send(WorkerCommand::E2eRequestAction {
            action: action.to_string(),
            network: network.to_string(),
            peer: peer.to_string(),
            request_id: request_id.to_string(),
        });
    });

    // The invitation banner deliberately does not auto-focus a window. Its
    // explicit Join action only opens the invited row; the server remains the
    // authority for the subsequent pending/joined transition.
    let tx_for_window_invite = worker_tx.clone();
    let weak_for_window_invite = ui.as_weak();
    ui.on_window_invite_join_requested(move |network, channel| {
        if let Some(ui) = weak_for_window_invite.upgrade() {
            window_switch_requested(&ui);
        }
        let _ = tx_for_window_invite.send(WorkerCommand::SelectChannel {
            network: network.to_string(),
            channel: channel.to_string(),
        });
    });

    let tx_for_decline_invite = worker_tx.clone();
    ui.on_window_invite_decline_requested(move |network, channel| {
        let _ = tx_for_decline_invite.send(WorkerCommand::DeclineInvite {
            network: network.to_string(),
            channel: channel.to_string(),
        });
    });

    let tx_for_dismiss_kicked_channel = worker_tx.clone();
    ui.on_kicked_channel_dismiss_requested(move |network, channel| {
        let _ = tx_for_dismiss_kicked_channel.send(WorkerCommand::DismissKickedChannel {
            network: network.to_string(),
            channel: channel.to_string(),
        });
    });

    let tx_for_dismiss_recover = worker_tx.clone();
    ui.on_recover_dismiss_requested(move || {
        let _ = tx_for_dismiss_recover.send(WorkerCommand::DismissRecover);
    });
}

/// The channel directory.
pub(crate) fn register_directory_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_directory_refresh = worker_tx.clone();
    ui.on_directory_refresh_requested(move || {
        let _ = tx_for_directory_refresh.send(WorkerCommand::DirectoryRefresh);
    });

    let tx_for_directory_load_more = worker_tx.clone();
    ui.on_directory_load_more_requested(move || {
        let _ = tx_for_directory_load_more.send(WorkerCommand::DirectoryLoadMore);
    });

    let tx_for_directory_sort = worker_tx.clone();
    ui.on_directory_sort_requested(move |sort| {
        let _ = tx_for_directory_sort.send(WorkerCommand::DirectorySort(sort.to_string()));
    });

    let tx_for_directory_search = worker_tx.clone();
    ui.on_directory_search_requested(move |query| {
        let _ = tx_for_directory_search.send(WorkerCommand::DirectorySearch(query.to_string()));
    });

    let tx_for_directory_close = worker_tx.clone();
    ui.on_directory_closed(move || {
        let _ = tx_for_directory_close.send(WorkerCommand::DirectoryClose);
    });

    let tx_for_directory_open = worker_tx.clone();
    ui.on_directory_open_requested(move |network| {
        let _ = tx_for_directory_open.send(WorkerCommand::DirectoryOpen(network.to_string()));
    });

    let tx_for_directory_activate = worker_tx.clone();
    ui.on_directory_channel_activated(move |channel| {
        let _ =
            tx_for_directory_activate.send(WorkerCommand::DirectoryActivate(channel.to_string()));
    });

    let weak_for_directory_age = ui.as_weak();
    ui.on_directory_age_tick(move || {
        if let Some(ui) = weak_for_directory_age.upgrade() {
            let age = directory_age_seconds(
                &ui.get_directory_captured_epoch(),
                chrono::Utc::now().timestamp(),
            );
            ui.set_directory_age_seconds(age);
        }
    });
}

/// DCC offers and archive deletion.
pub(crate) fn register_dcc_archive_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_dcc_accept = worker_tx.clone();
    ui.on_dcc_offer_accept_requested(move |network, offer_id| {
        let _ = tx_for_dcc_accept.send(WorkerCommand::DccOfferAnswer {
            network: network.to_string(),
            offer_id: offer_id.to_string(),
            accept: true,
        });
    });

    let tx_for_dcc_refuse = worker_tx.clone();
    ui.on_dcc_offer_refuse_requested(move |network, offer_id| {
        let _ = tx_for_dcc_refuse.send(WorkerCommand::DccOfferAnswer {
            network: network.to_string(),
            offer_id: offer_id.to_string(),
            accept: false,
        });
    });

    let tx_for_archive_delete = worker_tx.clone();
    ui.on_archive_delete_requested(move |target| {
        let _ = tx_for_archive_delete.send(WorkerCommand::ArchiveDelete(target.to_string()));
    });
}

/// Opening links, the media viewer, credits, debug info and the release page.
pub(crate) fn register_link_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    ui.on_format_topic(
        |topic, focused_link_index, row_action_text_color, activate_row_on_plain_click| {
            topic_styled_text_with_state(
                &topic,
                focused_link_index,
                row_action_text_color,
                activate_row_on_plain_click,
            )
        },
    );
    ui.on_format_topic_links(|topic| {
        Rc::new(slint::VecModel::from(topic_link_targets(&topic))).into()
    });
    ui.on_topic_link_clicked(|href| open_in_browser(&href));

    let tx_for_link = worker_tx.clone();
    ui.on_chat_link_clicked(move |href| {
        // A channel name never reaches the URL handler.
        let command = match parse_channel_link(href.as_str()) {
            Some((network, channel)) => WorkerCommand::OpenChannelLink { network, channel },
            None => WorkerCommand::OpenLink(href.to_string()),
        };
        let _ = tx_for_link.send(command);
    });

    let weak_for_media_browser = ui.as_weak();
    ui.on_media_open_in_browser(move || {
        if let Some(ui) = weak_for_media_browser.upgrade() {
            open_in_browser(&ui.get_media_url());
        }
    });

    let weak_for_media_download = ui.as_weak();
    ui.on_media_download(move || {
        if let Some(ui) = weak_for_media_download.upgrade() {
            let weak = ui.as_weak();
            let started = media_save::start_download(
                ui.get_media_title().as_str(),
                persistence::downloads_dir,
                media_save::save_file,
                move |saved| {
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        let Some(outcome) = media_save::finish(saved, ui.get_media_open()) else {
                            return;
                        };
                        if outcome == media_save::Outcome::Done {
                            ui.set_media_downloaded(true);
                        }
                        if let Some(key) = media_save::status_key(&outcome, true) {
                            ui.set_status_kind(key.into());
                        }
                    });
                },
            );
            if !started {
                ui.set_status_kind("media-save-failed".into());
            }
        }
    });

    let weak_for_media_folder = ui.as_weak();
    ui.on_media_open_download_folder(move || {
        if let Some(ui) = weak_for_media_folder.upgrade() {
            if media_save::open_download_folder(open_folder) != media_save::Outcome::Done {
                ui.set_status_kind("media-folder-failed".into());
            }
        }
    });

    let weak_for_media_share = ui.as_weak();
    ui.on_media_share(move || {
        if let Some(ui) = weak_for_media_share.upgrade() {
            let outcome = media_save::share(ui.get_media_url().as_str());
            if let Some(key) = media_save::status_key(&outcome, false) {
                ui.set_status_kind(key.into());
            }
        }
    });

    let weak_for_media_toggle = ui.as_weak();
    ui.on_media_play_pause(move || {
        let (Some(ui), Some(player)) = (weak_for_media_toggle.upgrade(), media_player::existing())
        else {
            return;
        };
        if ui.get_media_playing() {
            player.pause();
            ui.set_media_playing(false);
        } else {
            player.play();
            ui.set_media_playing(true);
        }
    });
    ui.on_media_seek(|seconds| {
        if let Some(player) = media_player::existing() {
            player.seek(f64::from(seconds));
        }
    });
    ui.on_media_volume_changed(|volume| {
        if let Some(player) = media_player::existing() {
            player.set_volume(audio_output::media_gain(volume));
        }
    });
    let weak_for_media_close = ui.as_weak();
    ui.on_media_closed(move || {
        media_player::invalidate_links();
        // A pending encrypted file must not open the viewer again.
        crate::e2e_files::invalidate_pending_files();
        if let Some(ui) = weak_for_media_close.upgrade() {
            release_media_viewer(&ui);
        }
    });

    ui.on_credits_link_clicked(|href| open_in_browser(&href));

    let weak_for_debug = ui.as_weak();
    ui.on_debug_requested(move || {
        if let Some(ui) = weak_for_debug.upgrade() {
            let language = persistence::load_settings()
                .ok()
                .and_then(|settings| settings.language)
                .map(language_code);
            ui.set_debug_report(debug_info::report(ui.window(), language).into());
        }
    });
    ui.on_debug_open_data_folder(|| {
        if let Some(dir) = persistence::config_dir() {
            open_folder(&dir);
        }
    });
    ui.on_update_release_open(|| {
        open_in_browser(cordiale_core::release::LATEST_RELEASE_PAGE);
    });
}

/// Closing the archive and user-mode views, the menu command, peer-away dismissal and network collapse.
pub(crate) fn register_view_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_archive_close = worker_tx.clone();
    ui.on_archive_closed(move || {
        let _ = tx_for_archive_close.send(WorkerCommand::ArchiveClose);
    });

    let tx_for_umode_toggle = worker_tx.clone();
    ui.on_umode_toggle_requested(move |letter| {
        let _ = tx_for_umode_toggle.send(WorkerCommand::UmodeToggle(letter.to_string()));
    });

    let tx_for_umode_close = worker_tx.clone();
    ui.on_umode_view_closed(move || {
        let _ = tx_for_umode_close.send(WorkerCommand::UmodeClose);
    });

    // Actions menu entries that run a slash command on the open window,
    // leaving the composer's draft alone.
    let tx_for_menu_command = worker_tx.clone();
    let weak_for_menu_command = ui.as_weak();
    ui.on_menu_command(move |body| {
        let Some(ui) = weak_for_menu_command.upgrade() else {
            return;
        };
        let _ = tx_for_menu_command.send(WorkerCommand::SendMessage {
            body: body.to_string(),
            context: SendContext::of_ui(&ui),
            composer: false,
            aliases: None,
            changes_aliases: false,
        });
    });

    let tx_for_peer_away_dismiss = worker_tx.clone();
    ui.on_peer_away_dismiss_requested(move || {
        let _ = tx_for_peer_away_dismiss.send(WorkerCommand::DismissPeerAway);
    });

    let tx_for_network_toggle = worker_tx.clone();
    ui.on_network_toggle_requested(move |network| {
        let _ = tx_for_network_toggle.send(WorkerCommand::ToggleNetwork(network.to_string()));
    });
}

/// Attaching files through the picker and by dropping them on the window.
pub(crate) fn register_attach_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_attach = worker_tx.clone();
    let weak_for_attach = ui.as_weak();
    ui.on_attach_file_requested(move || {
        let Some(ui) = weak_for_attach.upgrade() else {
            return;
        };
        // The native file picker and the confirmation are modal and run on
        // the UI thread; the upload itself happens in the worker.
        if refuse_text_only_upload(&ui) {
            return;
        }
        // Taken before the dialog, which can stay open for a long time.
        let target = current_attach_target();
        let Some(path) = rfd::FileDialog::new().pick_file() else {
            return;
        };
        confirm_and_attach(&ui, &tx_for_attach, path, target);
    });

    let tx_for_confirm = worker_tx.clone();
    let weak_for_confirm = ui.as_weak();
    ui.on_upload_confirm_accepted(move || {
        if let Some(ui) = weak_for_confirm.upgrade() {
            finish_upload_confirm(&ui, &tx_for_confirm, true);
        }
    });
    let tx_for_cancel = worker_tx.clone();
    let weak_for_cancel = ui.as_weak();
    ui.on_upload_confirm_cancelled(move || {
        if let Some(ui) = weak_for_cancel.upgrade() {
            finish_upload_confirm(&ui, &tx_for_cancel, false);
        }
    });

    // Files dropped on the window go through the paperclip's flow, like
    // Cicchetto's drop zone. Winit reports them (Windows, X11);
    // the confirmation runs once the event has been handled.
    {
        use slint::winit_030::{winit::event::WindowEvent, EventResult, WinitWindowAccessor};
        let tx_for_drop = worker_tx.clone();
        let weak_for_drop = ui.as_weak();
        ui.window().on_winit_window_event(move |_, event| {
            let WindowEvent::DroppedFile(path) = event else {
                return EventResult::Propagate;
            };
            let path = path.clone();
            let tx = tx_for_drop.clone();
            let weak = weak_for_drop.clone();
            let target = current_attach_target();
            slint::Timer::single_shot(std::time::Duration::ZERO, move || {
                if let Some(ui) = weak.upgrade() {
                    confirm_and_attach(&ui, &tx, path, target);
                }
            });
            EventResult::PreventDefault
        });
    }
}

/// Paste, upload preferences, sending, draft sync, replies and nick completion.
pub(crate) fn register_composer_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
    input_history: &Rc<RefCell<input_history::InputHistory>>,
    command_usage: &Rc<RefCell<command_usage::CommandUsage>>,
    alias_book: &AliasBook,
) {
    // Ctrl+V in the compose box: an image on the clipboard is
    // uploaded like a picked file, and a multi-line text can go up as a .txt
    // instead of being flattened into one message. Plain text pastes as
    // usual.
    let tx_for_paste = worker_tx.clone();
    let weak_for_paste = ui.as_weak();
    ui.on_paste_requested(move || {
        let Some(ui) = weak_for_paste.upgrade() else {
            return false;
        };
        // Taken before the question about a pasted text.
        let target = current_attach_target();
        let Some(path) = clipboard_upload(&ui) else {
            return false;
        };
        confirm_and_attach(&ui, &tx_for_paste, path, target);
        true
    });

    let tx_for_upload_ttl = worker_tx.clone();
    let weak_for_upload_ttl = ui.as_weak();
    ui.on_upload_ttl_changed(move || {
        if let Some(ui) = weak_for_upload_ttl.upgrade() {
            let ttl = upload_ttl_for_index(ui.get_pref_upload_ttl_index());
            let change = upload_prefs::UploadPrefChange::Ttl(ttl);
            upload_prefs::request_save(&ui, &tx_for_upload_ttl, change);
        }
    });

    let tx_for_upload_question = worker_tx.clone();
    let weak_for_upload_question = ui.as_weak();
    ui.on_upload_confirm_pref_changed(move || {
        if let Some(ui) = weak_for_upload_question.upgrade() {
            let confirm = ui.get_pref_upload_confirm();
            let change = upload_prefs::UploadPrefChange::Confirm(confirm);
            upload_prefs::request_save(&ui, &tx_for_upload_question, change);
        }
    });

    let tx_for_upload_retry = worker_tx.clone();
    let weak_for_upload_retry = ui.as_weak();
    ui.on_upload_prefs_retry_requested(move || {
        if let Some(ui) = weak_for_upload_retry.upgrade() {
            upload_prefs::retry_saves(&ui, &tx_for_upload_retry);
            let (ttl, confirm) = upload_prefs::start_retry(&ui);
            if ttl || confirm {
                let _ = tx_for_upload_retry.send(WorkerCommand::ReloadUploadPrefs {
                    session: current_prefs_session(),
                    ttl,
                    confirm,
                });
            }
        }
    });

    // Input history is UI-thread only, like the nick completion cycle.
    let input_history = input_history.clone();

    let tx_for_send = worker_tx.clone();
    let weak_for_send = ui.as_weak();
    let history_for_send = input_history.clone();
    let usage_for_send = command_usage.clone();
    let aliases_for_send = alias_book.clone();
    ui.on_send_chat_message(move |body| {
        // A message has one line, also in an encrypted query.
        let body = flatten_compose_lines(&body);
        if body.trim().is_empty() {
            return;
        }
        let Some(ui) = weak_for_send.upgrade() else {
            return;
        };
        // The pane still shows the old window: keep the text there.
        if ui.get_window_switches_pending() > 0 {
            ui.set_status_kind("send-window-changed".into());
            return;
        }
        // Only the command name is counted, never what follows it.
        if let Some(name) = cordiale_core::slash::accepted_command_name(&body) {
            usage_for_send.borrow_mut().record(name);
        }
        // One snapshot decides the history entry and expands the command.
        let aliases = aliases_for_send.current();
        ui.set_command_picker_open(false);
        if let Some(key) = input_history_key(&ui) {
            // An alias expands later and can hide a secret: skip it.
            let names: Option<Vec<&String>> =
                aliases.as_ref().map(|aliases| aliases.keys().collect());
            if cordiale_core::input_history_store::aliases_allow_history(&body, names.as_deref()) {
                let mut history = history_for_send.borrow_mut();
                history.bind_account(ui.get_admin_e2e_session().as_str());
                history.record(&key, &body);
            }
        }
        let changes_aliases = alias_book::changes_aliases(&body, aliases.as_ref());
        if changes_aliases {
            aliases_for_send.begin_change();
        }
        // A line that cannot be queued stays in the field.
        if tx_for_send
            .send(WorkerCommand::SendMessage {
                body,
                context: SendContext::of_ui(&ui),
                composer: true,
                aliases,
                changes_aliases,
            })
            .is_err()
        {
            return;
        }
        ui.set_compose_text("".into());
        // The Send button takes the focus on a click: put it back in
        // the field so the next message can be typed at once.
        ui.set_compose_focus_request(ui.get_compose_focus_request() + 1);
    });

    let tx_for_unsent_restore = worker_tx.clone();
    ui.on_unsent_restore_requested(move || {
        let _ = tx_for_unsent_restore.send(WorkerCommand::RestoreUnsent(None));
    });
    let tx_for_unsent_discard = worker_tx.clone();
    ui.on_unsent_discard_requested(move || {
        let _ = tx_for_unsent_discard.send(WorkerCommand::DiscardUnsent);
    });

    let tx_for_history = worker_tx.clone();
    let weak_for_history = ui.as_weak();
    ui.on_input_history_requested(move |older| {
        let Some(ui) = weak_for_history.upgrade() else {
            return slint::SharedString::default();
        };
        let text = ui.get_compose_text();
        let Some(key) = input_history_key(&ui) else {
            return text;
        };
        let recalled = {
            let mut history = input_history.borrow_mut();
            history.bind_account(ui.get_admin_e2e_session().as_str());
            history.navigate(&key, older, text.as_str())
        };
        match recalled {
            Some(new_text) => {
                // Setting `compose-text` from Rust does not fire `edited`,
                // so the draft is saved here. The key is the window the
                // recall happened in, and a pending reply stays.
                let draft_key = (
                    ui.get_window_source_network().to_string(),
                    ui.get_window_source_target().to_string(),
                );
                let _ = tx_for_history.send(WorkerCommand::DraftRecalled {
                    key: draft_key,
                    text: new_text.clone(),
                });
                new_text.into()
            }
            None => text,
        }
    });

    let tx_for_service_console = worker_tx.clone();
    ui.on_service_console_send_requested(move |command| {
        let _ = tx_for_service_console.send(WorkerCommand::ServiceConsoleSend(command.to_string()));
    });

    // Up/Down in the console input. This runs on the UI thread and returns
    // the text for the input, so a pending send cannot overwrite later edits.
    // It never sends the command.
    ui.on_service_console_history_requested(move |older, current| {
        let current = current.to_string();
        let text = SERVICE_HISTORY.with(|history| {
            let mut history = history.borrow_mut();
            if older {
                history.older(&current)
            } else {
                history.newer(&current)
            }
        });
        text.unwrap_or(current).into()
    });

    let tx_for_service_console_close = worker_tx.clone();
    ui.on_service_console_close_requested(move || {
        SERVICE_HISTORY.with(|history| history.borrow_mut().clear());
        let _ = tx_for_service_console_close.send(WorkerCommand::ServiceConsoleClose);
    });

    let tx_for_draft = worker_tx.clone();
    let weak_for_draft = ui.as_weak();
    let weak_for_picker = ui.as_weak();
    let usage_for_picker = command_usage.clone();
    ui.on_compose_text_changed(move |text| {
        if let Some(ui) = weak_for_draft.upgrade() {
            send_draft(&ui, &tx_for_draft, text.to_string());
        }
        if let Some(ui) = weak_for_picker.upgrade() {
            update_command_picker(&ui, &usage_for_picker.borrow(), text.as_str());
            update_emoji_suggestions(&ui, text.as_str());
        }
    });

    // The emoji edits are pure: the draft goes in, the new draft comes out.
    // The caret is the end of the draft, as in nick completion.
    ui.on_emoji_complete(|text, glyph| {
        let caret = text.len();
        match emoji_picker::replace_active_shortcode(text.as_str(), caret, glyph.as_str()) {
            Some((new_text, _)) => new_text.into(),
            None => text,
        }
    });
    ui.on_emoji_insert(|text, glyph| {
        let caret = text.len();
        emoji_picker::insert_at(text.as_str(), caret, glyph.as_str())
            .0
            .into()
    });
    ui.on_emoji_grid(|category, query| {
        let emoji = if query.trim().is_empty() {
            let category = usize::try_from(category).unwrap_or(0);
            emoji_picker::category_emojis(category.min(emoji_picker::CATEGORY_COUNT - 1))
        } else {
            emoji_picker::search(query.as_str(), emoji_picker::SEARCH_LIMIT, true)
        };
        slint::ModelRc::new(slint::VecModel::from(
            emoji
                .into_iter()
                .map(|emoji| EmojiItem {
                    glyph: emoji.as_str().into(),
                    label: emoji_picker::label(emoji).into(),
                })
                .collect::<Vec<_>>(),
        ))
    });

    let tx_for_reply = worker_tx.clone();
    let weak_for_reply = ui.as_weak();
    ui.on_reply_to_message_requested(move |nick, body, id| {
        let Some(ui) = weak_for_reply.upgrade() else {
            return;
        };
        // The worker owns the draft mirror and the roster the quote needs.
        let _ = tx_for_reply.send(WorkerCommand::ReplyToMessage {
            nick: nick.to_string(),
            body: body.to_string(),
            id: id.to_string(),
            context: SendContext::of_ui(&ui),
        });
    });

    // Tab-completion cycle state (see `NickCompletionCycle`): UI-thread only,
    // reset by any compose-box edit that doesn't come from this same
    // callback, so a plain `RefCell` local to this closure is enough — no
    // worker involvement needed to decide what the next Tab press does.
    let tx_for_nick_complete = worker_tx.clone();
    let weak_for_nick_complete = ui.as_weak();
    let nick_completion_cycle: RefCell<Option<NickCompletionCycle>> = RefCell::new(None);
    ui.on_nick_complete_requested(move |forward| {
        let Some(ui) = weak_for_nick_complete.upgrade() else {
            return slint::SharedString::default();
        };
        let text = ui.get_compose_text();
        let candidates = nick_completion_candidates(&ui);
        let mut cycle = nick_completion_cycle.borrow_mut();
        match complete_nick(text.as_str(), &candidates, forward, cycle.as_ref()) {
            Some((new_text, new_cycle)) => {
                *cycle = Some(new_cycle);
                // Setting `compose-text` from Rust doesn't fire the
                // LineEdit's `edited` callback (that only fires on direct
                // user input), so the draft has to be saved explicitly here
                // — same command `compose-text-changed` sends for a typed
                // edit.
                send_draft(&ui, &tx_for_nick_complete, new_text.clone());
                new_text.into()
            }
            None => {
                *cycle = None;
                text
            }
        }
    });
}

/// Saves `text` as the draft of the window that shows, not of the window
/// that is open when the worker reads it.
fn send_draft(ui: &AppWindow, tx: &mpsc::UnboundedSender<WorkerCommand>, text: String) {
    let context = SendContext::of_ui(ui);
    if !context.window.is_empty() {
        let _ = tx.send(WorkerCommand::DraftSynced {
            key: context.key(),
            text,
        });
    }
}

/// Opens, filters or closes the slash-command picker for the text the user
/// just typed in the compose box.
fn update_command_picker(ui: &AppWindow, usage: &command_usage::CommandUsage, text: &str) {
    let suggestions: Vec<CommandSuggestion> = command_usage::picker_prefix(text)
        .map(|prefix| {
            use slint::Model as _;
            let aliases = ui
                .get_settings_aliases()
                .iter()
                .map(|row| (row.command.to_string(), row.expansion.to_string()))
                .collect::<std::collections::HashMap<_, _>>();
            usage.rows(prefix, &aliases)
        })
        .unwrap_or_default()
        .into_iter()
        .map(|row| CommandSuggestion {
            name: row.name.into(),
            syntax: row.syntax.into(),
            expansion: row.expansion.into(),
        })
        .collect();
    ui.set_command_picker_open(!suggestions.is_empty());
    ui.set_command_picker_index(0);
    ui.set_command_suggestions(slint::ModelRc::new(slint::VecModel::from(suggestions)));
}

/// Opens, filters or closes the `:shortcode` list for the text the user just
/// typed. The caret is the end of the draft. The list remembers the draft it
/// was made for, so a draft changed from code hides it.
fn update_emoji_suggestions(ui: &AppWindow, text: &str) {
    let items: Vec<EmojiItem> = emoji_picker::suggestions(text, text.len())
        .into_iter()
        .map(|emoji| EmojiItem {
            glyph: emoji.as_str().into(),
            label: emoji_picker::label(emoji).into(),
        })
        .collect();
    ui.set_emoji_suggest_open(!items.is_empty());
    ui.set_emoji_suggest_index(0);
    ui.set_emoji_suggest_for(text.into());
    ui.set_emoji_suggestions(slint::ModelRc::new(slint::VecModel::from(items)));
}

/// The session of the theme rows and of the editor on screen.
fn shown_theme_session(ui: &AppWindow) -> u64 {
    u64::try_from(ui.get_theme_session()).unwrap_or(0)
}

/// Theme toggle, the taskbar badge, color themes and the theme editor.
pub(crate) fn register_theme_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_theme = worker_tx.clone();
    ui.on_theme_toggle_requested(move || {
        let _ = tx_for_theme.send(WorkerCommand::ToggleTheme);
    });

    let weak_for_badge = ui.as_weak();
    ui.on_taskbar_badge_changed(move |count, description| {
        if let Some(ui) = weak_for_badge.upgrade() {
            taskbar::set_badge(ui.window(), count, &description);
        }
    });

    let tx_for_color_theme = worker_tx.clone();
    let weak_for_color_theme = ui.as_weak();
    ui.on_color_theme_requested(move |key| {
        let Some(ui) = weak_for_color_theme.upgrade() else {
            return;
        };
        let _ = tx_for_color_theme.send(WorkerCommand::SelectColorTheme {
            session: shown_theme_session(&ui),
            key: key.to_string(),
        });
    });

    let tx_for_theme_edit = worker_tx.clone();
    let weak_for_theme_edit = ui.as_weak();
    ui.on_theme_edit_requested(move |key| {
        let Some(ui) = weak_for_theme_edit.upgrade() else {
            return;
        };
        let _ = tx_for_theme_edit.send(WorkerCommand::ThemeEdit {
            session: shown_theme_session(&ui),
            key: key.to_string(),
        });
    });

    let tx_for_theme_delete = worker_tx.clone();
    let weak_for_theme_delete = ui.as_weak();
    ui.on_theme_delete_requested(move |key, name| {
        let (Some(ui), Some(theme_id)) = (weak_for_theme_delete.upgrade(), server_theme_id(&key))
        else {
            return;
        };
        // Taken before the dialog: the session of the row that the user chose.
        let session = shown_theme_session(&ui);
        let answer = rfd::MessageDialog::new()
            .set_title(ui.get_theme_delete_title().as_str())
            .set_description(ui.invoke_theme_delete_text(name).as_str())
            .set_buttons(rfd::MessageButtons::YesNo)
            .show();
        if matches!(answer, rfd::MessageDialogResult::Yes) {
            let _ = tx_for_theme_delete.send(WorkerCommand::ThemeDelete { session, theme_id });
        }
    });

    let tx_for_theme_publish = worker_tx.clone();
    let weak_for_theme_publish = ui.as_weak();
    ui.on_theme_publish_requested(move |key, published| {
        let ui = weak_for_theme_publish.upgrade();
        if let (Some(ui), Some(theme_id)) = (ui, server_theme_id(&key)) {
            let _ = tx_for_theme_publish.send(WorkerCommand::ThemePublish {
                session: shown_theme_session(&ui),
                theme_id,
                published,
            });
        }
    });

    let tx_for_theme_copy = worker_tx.clone();
    let weak_for_theme_copy = ui.as_weak();
    ui.on_theme_copy_requested(move |key| {
        let ui = weak_for_theme_copy.upgrade();
        if let (Some(ui), Some(theme_id)) = (ui, server_theme_id(&key)) {
            let _ = tx_for_theme_copy.send(WorkerCommand::ThemeCopy {
                session: shown_theme_session(&ui),
                theme_id,
            });
        }
    });

    let weak_for_editor_color = ui.as_weak();
    ui.on_editor_color_edited(move |index, value| {
        use slint::Model as _;
        let Some(ui) = weak_for_editor_color.upgrade() else {
            return;
        };
        let colors = ui.get_editor_colors();
        let Some(mut row) = usize::try_from(index)
            .ok()
            .and_then(|index| colors.row_data(index))
        else {
            return;
        };
        let parsed = cordiale_core::theme::parse_hex(value.trim());
        row.value = value;
        row.valid = parsed.is_some();
        if let Some(rgb) = parsed {
            row.color = slint_color(rgb);
        }
        if let Ok(index) = usize::try_from(index) {
            colors.set_row_data(index, row);
        }
        preview_editor_theme(&ui);
    });

    let weak_for_editor_font = ui.as_weak();
    ui.on_editor_font_changed(move || {
        if let Some(ui) = weak_for_editor_font.upgrade() {
            preview_editor_theme(&ui);
        }
    });

    let tx_for_editor_save = worker_tx.clone();
    let weak_for_editor_save = ui.as_weak();
    ui.on_editor_save(move || {
        let Some(ui) = weak_for_editor_save.upgrade() else {
            return;
        };
        let name = ui.get_editor_name().trim().to_string();
        let payload = editor_payload(&ui);
        match payload {
            Some(payload) if !name.is_empty() && name.chars().count() <= 60 => {
                let theme_id = i64::from(ui.get_editor_theme_id());
                let _ = tx_for_editor_save.send(WorkerCommand::ThemeSave {
                    session: shown_theme_session(&ui),
                    theme_id: (theme_id >= 0).then_some(theme_id),
                    name,
                    payload,
                });
            }
            _ => ui.set_status_kind("theme-invalid".into()),
        }
    });

    let tx_for_editor_cancel = worker_tx.clone();
    ui.on_editor_cancel(move || {
        let _ = tx_for_editor_cancel.send(WorkerCommand::ThemeEditorCancel);
    });

    let tx_for_editor_background = worker_tx.clone();
    ui.on_editor_pick_background(move || {
        let picked = rfd::FileDialog::new()
            .add_filter("image", &["png", "jpg", "jpeg", "webp", "gif", "bmp"])
            .pick_file();
        if let Some(path) = picked {
            let _ = tx_for_editor_background.send(WorkerCommand::ThemeBackgroundUpload(path));
        }
    });

    let tx_for_night_theme = worker_tx.clone();
    let weak_for_night_theme = ui.as_weak();
    ui.on_night_theme_requested(move |key| {
        let Some(ui) = weak_for_night_theme.upgrade() else {
            return;
        };
        let _ = tx_for_night_theme.send(WorkerCommand::SelectNightTheme {
            session: shown_theme_session(&ui),
            key: key.to_string(),
        });
    });

    watch_system_scheme(worker_tx.clone());
}

/// Display and notification preferences, muting and denoise.
pub(crate) fn register_notification_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_prefs = worker_tx.clone();
    let weak_for_prefs = ui.as_weak();
    ui.on_display_prefs_changed(move |field| {
        if let Some(ui) = weak_for_prefs.upgrade() {
            let index = usize::try_from(ui.get_pref_date_format_index()).unwrap_or(0);
            let prefs = display_prefs_for_field(
                field,
                &DisplayPrefs {
                    colored_nicklist: Some(ui.get_pref_colored_nicklist()),
                    show_bottom_bar: Some(ui.get_pref_show_bottom_bar()),
                    strip_formatting: Some(ui.get_pref_strip_formatting()),
                    show_event_badge: Some(ui.get_pref_show_event_badge()),
                    bold_mentions: Some(ui.get_pref_bold_mentions()),
                    date_format: ui
                        .get_pref_date_format_set()
                        .then(|| DateFormat::ALL[index.min(DateFormat::ALL.len() - 1)]),
                },
            );
            let session = current_prefs_session();
            let _ = tx_for_prefs.send(WorkerCommand::SaveDisplayPrefs(prefs, session));
        }
    });

    let tx_for_prefs_retry = worker_tx.clone();
    let weak_for_prefs_retry = ui.as_weak();
    ui.on_display_prefs_retry_requested(move || {
        if let Some(ui) = weak_for_prefs_retry.upgrade() {
            // Back to loading, so one failed read starts one retry.
            if ui.get_display_prefs_failed() {
                ui.set_display_prefs_failed(false);
                let session = current_prefs_session();
                let _ = tx_for_prefs_retry.send(WorkerCommand::ReloadDisplayPrefs { session });
            }
        }
    });

    let tx_for_notify_load = worker_tx.clone();
    ui.on_notification_prefs_requested(move || {
        let _ = tx_for_notify_load.send(WorkerCommand::LoadNotificationPrefs);
    });

    let tx_for_notify_list_add = worker_tx.clone();
    ui.on_notification_list_add(move |list, value| {
        let value = value.trim().to_string();
        if !value.is_empty() {
            let _ = tx_for_notify_list_add.send(WorkerCommand::EditNotificationPrefs(
                NotificationEdit::AddToList(list.to_string(), value),
            ));
        }
    });

    let tx_for_notify_list_remove = worker_tx.clone();
    ui.on_notification_list_remove(move |list, value| {
        let _ = tx_for_notify_list_remove.send(WorkerCommand::EditNotificationPrefs(
            NotificationEdit::RemoveFromList(list.to_string(), value.to_string()),
        ));
    });

    let tx_for_notify_unmute = worker_tx.clone();
    ui.on_notification_unmute(move |key| {
        let _ = tx_for_notify_unmute.send(WorkerCommand::EditNotificationPrefs(
            NotificationEdit::Unmute(key.to_string()),
        ));
    });

    let tx_for_notify_sound = worker_tx.clone();
    let weak_for_notify_sound = ui.as_weak();
    ui.on_notification_sound_changed(move || {
        if let Some(ui) = weak_for_notify_sound.upgrade() {
            let sound = usize::try_from(ui.get_notify_sound_index())
                .ok()
                .and_then(|index| NOTIFICATION_SOUNDS.get(index))
                .copied()
                .unwrap_or("none");
            let _ = tx_for_notify_sound.send(WorkerCommand::EditNotificationPrefs(
                NotificationEdit::Sound(sound.to_string()),
            ));
        }
    });

    // Sounds on this computer: stored in the local settings, never on Grappa.
    let weak_for_local_sounds = ui.as_weak();
    ui.on_local_sounds_changed(move || {
        let Some(ui) = weak_for_local_sounds.upgrade() else {
            return;
        };
        let direct = notification_sound::choice_key(ui.get_local_sound_direct_index()).to_string();
        let mention =
            notification_sound::choice_key(ui.get_local_sound_mention_index()).to_string();
        let volume = ui.get_local_sound_volume().clamp(0, 100);
        let mut settings = persistence::Settings::default();
        let _ = persistence::update_settings(|current| {
            current.sound_direct = direct;
            current.sound_mention = mention;
            current.sound_volume = u8::try_from(volume).unwrap_or(current.sound_volume);
            settings = current.clone();
        });
        notification_sound::configure(
            &settings.sound_direct,
            &settings.sound_mention,
            settings.sound_volume,
        );
    });

    // The preview button plays the chosen sound; 0 is the direct message
    // list and 1 the mention list.
    ui.on_local_sound_preview(move |list| {
        notification_sound::preview(if list == 0 {
            notification_sound::EventKind::DirectMessage
        } else {
            notification_sound::EventKind::Mention
        });
    });

    let tx_for_mute_current = worker_tx.clone();
    ui.on_mute_current_requested(move |seconds| {
        let _ = tx_for_mute_current.send(WorkerCommand::MuteCurrentWindow(seconds));
    });

    let weak_for_mute_tick = ui.as_weak();
    ui.on_mute_countdown_tick(move || {
        if let Some(ui) = weak_for_mute_tick.upgrade() {
            update_mute_countdown(&ui, chrono::Utc::now().timestamp());
        }
    });

    let tx_for_denoise = worker_tx.clone();
    ui.on_denoise_requested(move || {
        let _ = tx_for_denoise.send(WorkerCommand::ToggleDenoise);
    });

    let tx_for_notify_save = worker_tx.clone();
    let weak_for_notify = ui.as_weak();
    ui.on_notification_prefs_changed(move || {
        if let Some(ui) = weak_for_notify.upgrade() {
            let _ = tx_for_notify_save.send(WorkerCommand::SaveNotificationPrefs(
                NotificationToggles {
                    channel_mentions: ui.get_notify_channel_mentions(),
                    channel_messages_all: ui.get_notify_channel_all(),
                    private_messages_all: ui.get_notify_private_all(),
                    presence_online: ui.get_notify_presence_online(),
                    presence_offline: ui.get_notify_presence_offline(),
                },
            ));
        }
    });
}

/// Admin: sessions, the links graph, users, uploads and visitors.
pub(crate) fn register_admin_user_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_admin_refresh = worker_tx.clone();
    ui.on_admin_refresh_requested(move || {
        let _ = tx_for_admin_refresh.send(WorkerCommand::AdminRefresh);
    });

    let tx_for_admin_disconnect = worker_tx.clone();
    ui.on_admin_disconnect_session(move |session_id| {
        let _ = tx_for_admin_disconnect.send(WorkerCommand::AdminDisconnectSession(
            session_id.to_string(),
        ));
    });

    let tx_for_admin_reconnect = worker_tx.clone();
    ui.on_admin_reconnect_session(move |session_id| {
        let _ = tx_for_admin_reconnect
            .send(WorkerCommand::AdminReconnectSession(session_id.to_string()));
    });

    let tx_for_admin_terminate = worker_tx.clone();
    ui.on_admin_terminate_session(move |session_id| {
        let _ = tx_for_admin_terminate
            .send(WorkerCommand::AdminTerminateSession(session_id.to_string()));
    });

    let tx_for_user_toggle = worker_tx.clone();
    ui.on_admin_user_toggle_admin(move |user_id, is_admin| {
        let _ = tx_for_user_toggle.send(WorkerCommand::AdminUserToggleAdmin(
            user_id.to_string(),
            is_admin,
        ));
    });

    let tx_for_user_delete = worker_tx.clone();
    ui.on_admin_user_delete(move |user_id| {
        let _ = tx_for_user_delete.send(WorkerCommand::AdminUserDelete(user_id.to_string()));
    });

    let tx_for_uploads = worker_tx.clone();
    ui.on_admin_uploads_requested(move || {
        let _ = tx_for_uploads.send(WorkerCommand::AdminUploadsRefresh);
    });
    let tx_for_e2e_identity = worker_tx.clone();
    let weak_for_e2e_identity = ui.as_weak();
    ui.on_admin_e2e_identity_requested(move |network| {
        let session = weak_for_e2e_identity
            .upgrade()
            .map(|ui| ui.get_admin_e2e_session().to_string())
            .unwrap_or_default();
        let _ = tx_for_e2e_identity.send(WorkerCommand::AdminE2eIdentity(
            network.to_string(),
            session,
        ));
    });
    let tx_for_upload_delete = worker_tx.clone();
    ui.on_admin_upload_delete(move |upload_id| {
        let _ = tx_for_upload_delete.send(WorkerCommand::AdminUploadDelete(upload_id.to_string()));
    });

    let tx_for_visitor_delete = worker_tx.clone();
    ui.on_admin_visitor_delete(move |visitor_id| {
        let _ =
            tx_for_visitor_delete.send(WorkerCommand::AdminVisitorDelete(visitor_id.to_string()));
    });

    let tx_for_admin_user_create = worker_tx.clone();
    let weak_for_admin_user_create = ui.as_weak();
    ui.on_admin_user_create(move || {
        if let Some(ui) = weak_for_admin_user_create.upgrade() {
            let _ = tx_for_admin_user_create.send(WorkerCommand::AdminUserCreate {
                name: ui.get_admin_new_user_name().trim().to_string(),
                password: ui.get_admin_new_user_password().to_string(),
                is_admin: ui.get_admin_new_user_is_admin(),
            });
        }
    });

    let tx_for_admin_password = worker_tx.clone();
    let weak_for_admin_password = ui.as_weak();
    ui.on_admin_user_set_password(move |user_id| {
        if let Some(ui) = weak_for_admin_password.upgrade() {
            let _ = tx_for_admin_password.send(WorkerCommand::AdminUserSetPassword {
                user_id: user_id.to_string(),
                password: ui.get_admin_new_user_password().to_string(),
            });
        }
    });
}

/// Admin: networks, servers and featured channels.
pub(crate) fn register_admin_network_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_admin_network_create = worker_tx.clone();
    ui.on_admin_network_create(move |slug| {
        let _ = tx_for_admin_network_create
            .send(WorkerCommand::AdminNetworkCreate(slug.trim().to_string()));
    });

    let tx_for_admin_servers = worker_tx.clone();
    ui.on_admin_servers_requested(move |network_id| {
        let _ = tx_for_admin_servers.send(WorkerCommand::AdminServersLoad(network_id.to_string()));
    });

    let tx_for_admin_server_add = worker_tx.clone();
    let weak_for_admin_server_add = ui.as_weak();
    ui.on_admin_server_add(move || {
        if let Some(ui) = weak_for_admin_server_add.upgrade() {
            let _ = tx_for_admin_server_add.send(WorkerCommand::AdminServerAdd {
                network_id: ui.get_admin_edit_network_id().to_string(),
                host: ui.get_admin_new_server_host().trim().to_string(),
                port: ui.get_admin_new_server_port().trim().to_string(),
                tls: ui.get_admin_new_server_tls(),
            });
        }
    });

    let tx_for_admin_server_delete = worker_tx.clone();
    let weak_for_admin_server_delete = ui.as_weak();
    ui.on_admin_server_delete(move |server_id| {
        if let Some(ui) = weak_for_admin_server_delete.upgrade() {
            let _ = tx_for_admin_server_delete.send(WorkerCommand::AdminServerDelete {
                network_id: ui.get_admin_edit_network_id().to_string(),
                server_id: server_id.to_string(),
            });
        }
    });

    let tx_for_admin_server_save = worker_tx.clone();
    let weak_for_admin_server_save = ui.as_weak();
    ui.on_admin_server_save(move || {
        if let Some(ui) = weak_for_admin_server_save.upgrade() {
            let _ = tx_for_admin_server_save.send(WorkerCommand::AdminServerEdit {
                network_id: ui.get_admin_edit_network_id().to_string(),
                server_id: ui.get_admin_edit_server_id().to_string(),
                host: ui.get_admin_edit_server_host().to_string(),
                port: ui.get_admin_edit_server_port().to_string(),
                tls: ui.get_admin_edit_server_tls(),
                enabled: ui.get_admin_edit_server_enabled(),
            });
        }
    });

    let tx_for_featured_add = worker_tx.clone();
    let weak_for_featured_add = ui.as_weak();
    ui.on_admin_featured_add(move || {
        if let Some(ui) = weak_for_featured_add.upgrade() {
            let _ = tx_for_featured_add.send(WorkerCommand::AdminFeaturedAdd {
                network_id: ui.get_admin_edit_network_id().to_string(),
                name: ui.get_admin_new_featured_name().to_string(),
                description: ui.get_admin_new_featured_description().to_string(),
            });
        }
    });

    let tx_for_featured_set = worker_tx.clone();
    let weak_for_featured_set = ui.as_weak();
    ui.on_admin_featured_set(move |featured_id, enabled| {
        if let Some(ui) = weak_for_featured_set.upgrade() {
            let _ = tx_for_featured_set.send(WorkerCommand::AdminFeaturedSet {
                network_id: ui.get_admin_edit_network_id().to_string(),
                featured_id: featured_id.to_string(),
                enabled,
            });
        }
    });

    let tx_for_featured_delete = worker_tx.clone();
    let weak_for_featured_delete = ui.as_weak();
    ui.on_admin_featured_delete(move |featured_id| {
        if let Some(ui) = weak_for_featured_delete.upgrade() {
            let _ = tx_for_featured_delete.send(WorkerCommand::AdminFeaturedDelete {
                network_id: ui.get_admin_edit_network_id().to_string(),
                featured_id: featured_id.to_string(),
            });
        }
    });

    let tx_for_network_count = worker_tx.clone();
    ui.on_admin_network_count_requested(move |network_id| {
        let _ = tx_for_network_count.send(WorkerCommand::AdminNetworkCount(network_id.to_string()));
    });
}

/// Admin: credentials, vhosts and grants.
pub(crate) fn register_admin_access_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_credential_save = worker_tx.clone();
    let weak_for_credential_save = ui.as_weak();
    ui.on_admin_credential_save(move || {
        use slint::Model as _;
        if let Some(ui) = weak_for_credential_save.upgrade() {
            // `-1` (no method reported) selects nothing, so nothing changes.
            let auth_method = usize::try_from(ui.get_admin_edit_cred_auth_index())
                .ok()
                .and_then(|index| ui.get_admin_edit_cred_auth_methods().row_data(index))
                .map(|method| method.to_string())
                .unwrap_or_default();
            let _ = tx_for_credential_save.send(WorkerCommand::AdminCredentialEdit {
                user_id: ui.get_admin_edit_cred_user_id().to_string(),
                network_id: ui.get_admin_edit_cred_network_id().to_string(),
                nick: ui.get_admin_edit_cred_nick().to_string(),
                ident: ui.get_admin_edit_cred_ident().to_string(),
                realname: ui.get_admin_edit_cred_realname().to_string(),
                sasl_user: ui.get_admin_edit_cred_sasl_user().to_string(),
                current_auth_method: ui.get_admin_edit_cred_auth_current().to_string(),
                auth_method,
                password: ui.get_admin_edit_cred_password().to_string(),
            });
        }
    });

    let tx_for_admin_bind = worker_tx.clone();
    let weak_for_admin_bind = ui.as_weak();
    ui.on_admin_credential_bind(move || {
        use slint::Model as _;
        let Some(ui) = weak_for_admin_bind.upgrade() else {
            return;
        };
        let user = usize::try_from(ui.get_admin_cred_user_index())
            .ok()
            .and_then(|index| ui.get_admin_users().row_data(index));
        let network = usize::try_from(ui.get_admin_cred_network_index())
            .ok()
            .and_then(|index| ui.get_admin_networks().row_data(index));
        let auth_method = usize::try_from(ui.get_admin_cred_auth_index())
            .ok()
            .and_then(|index| cordiale_core::admin::CREDENTIAL_AUTH_METHODS.get(index))
            .copied()
            .unwrap_or("auto");
        if let (Some(user), Some(network)) = (user, network) {
            let _ = tx_for_admin_bind.send(WorkerCommand::AdminCredentialBind {
                user_id: user.user_id.to_string(),
                network_id: network.network_id.to_string(),
                nick: ui.get_admin_cred_nick().trim().to_string(),
                auth_method: auth_method.to_string(),
                password: ui.get_admin_cred_password().to_string(),
            });
        }
    });

    let tx_for_admin_unbind = worker_tx.clone();
    ui.on_admin_credential_unbind(move |user_id, network_id| {
        let _ = tx_for_admin_unbind.send(WorkerCommand::AdminCredentialUnbind {
            user_id: user_id.to_string(),
            network_id: network_id.to_string(),
        });
    });

    let tx_for_admin_vhost_add = worker_tx.clone();
    let weak_for_admin_vhost_add = ui.as_weak();
    ui.on_admin_vhost_add(move || {
        if let Some(ui) = weak_for_admin_vhost_add.upgrade() {
            let _ = tx_for_admin_vhost_add.send(WorkerCommand::AdminVhostAdd {
                address: ui.get_admin_new_vhost_address().trim().to_string(),
                in_pool: ui.get_admin_new_vhost_in_pool(),
            });
        }
    });

    let tx_for_admin_vhost_set = worker_tx.clone();
    ui.on_admin_vhost_set(move |vhost_id, field, value| {
        let _ = tx_for_admin_vhost_set.send(WorkerCommand::AdminVhostSet {
            vhost_id: vhost_id.to_string(),
            field: field.to_string(),
            value,
        });
    });

    let tx_for_admin_vhost_delete = worker_tx.clone();
    ui.on_admin_vhost_delete(move |vhost_id| {
        let _ =
            tx_for_admin_vhost_delete.send(WorkerCommand::AdminVhostDelete(vhost_id.to_string()));
    });

    let tx_for_admin_grant = worker_tx.clone();
    let weak_for_admin_grant = ui.as_weak();
    ui.on_admin_grant_add(move || {
        use slint::Model as _;
        let Some(ui) = weak_for_admin_grant.upgrade() else {
            return;
        };
        let vhost = usize::try_from(ui.get_admin_grant_vhost_index())
            .ok()
            .and_then(|index| ui.get_admin_vhosts().row_data(index));
        let user = usize::try_from(ui.get_admin_grant_user_index())
            .ok()
            .and_then(|index| ui.get_admin_users().row_data(index));
        if let (Some(vhost), Some(user)) = (vhost, user) {
            let _ = tx_for_admin_grant.send(WorkerCommand::AdminGrantAdd {
                vhost_id: vhost.vhost_id.to_string(),
                subject_type: "user".to_string(),
                subject_id: user.user_id.to_string(),
            });
        }
    });

    let tx_for_subject_grant = worker_tx.clone();
    let weak_for_subject_grant = ui.as_weak();
    ui.on_admin_subject_grant(move |subject_type, subject_id| {
        use slint::Model as _;
        let Some(ui) = weak_for_subject_grant.upgrade() else {
            return;
        };
        let vhost = usize::try_from(ui.get_admin_grant_vhost_index())
            .ok()
            .and_then(|index| ui.get_admin_vhosts().row_data(index));
        if let Some(vhost) = vhost {
            let _ = tx_for_subject_grant.send(WorkerCommand::AdminGrantAdd {
                vhost_id: vhost.vhost_id.to_string(),
                subject_type: subject_type.to_string(),
                subject_id: subject_id.to_string(),
            });
        }
    });

    let tx_for_subject_search = worker_tx.clone();
    ui.on_admin_subject_search(move |query| {
        let query = query.trim().to_string();
        if !query.is_empty() {
            let _ = tx_for_subject_search.send(WorkerCommand::AdminSubjectSearch(query));
        }
    });

    let tx_for_admin_revoke = worker_tx.clone();
    ui.on_admin_grant_revoke(move |grant_id| {
        let _ = tx_for_admin_revoke.send(WorkerCommand::AdminGrantRevoke(grant_id.to_string()));
    });
}

/// Admin: server settings, network delete and save, circuit reset and the reaper.
pub(crate) fn register_admin_settings_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let tx_for_admin_settings = worker_tx.clone();
    ui.on_admin_settings_requested(move || {
        let _ = tx_for_admin_settings.send(WorkerCommand::AdminSettingsLoad);
    });

    let tx_for_admin_settings_save = worker_tx.clone();
    let weak_for_admin_settings_save = ui.as_weak();
    ui.on_admin_settings_save(move || {
        if let Some(ui) = weak_for_admin_settings_save.upgrade() {
            use slint::Model as _;
            let sizes = ui
                .get_admin_setting_sizes()
                .iter()
                .map(|size| size.to_string())
                .collect();
            let _ = tx_for_admin_settings_save.send(WorkerCommand::AdminSettingsSave(
                AdminSettingsForm {
                    host_index: ui.get_admin_setting_host_index(),
                    sizes,
                    video_seconds: ui.get_admin_setting_video_seconds().to_string(),
                    mode_index: ui.get_admin_setting_mode_index(),
                    prefix: ui.get_admin_setting_prefix().to_string(),
                },
            ));
        }
    });

    let tx_for_admin_network_delete = worker_tx.clone();
    ui.on_admin_network_delete(move |network_id| {
        let _ = tx_for_admin_network_delete
            .send(WorkerCommand::AdminNetworkDelete(network_id.to_string()));
    });

    let tx_for_admin_network_save = worker_tx.clone();
    let weak_for_admin_network_save = ui.as_weak();
    ui.on_admin_network_save(move || {
        if let Some(ui) = weak_for_admin_network_save.upgrade() {
            let _ = tx_for_admin_network_save.send(WorkerCommand::AdminNetworkSave {
                slug: ui.get_admin_edit_network().to_string(),
                visitor_enabled: ui.get_admin_edit_visitor_enabled(),
                visitor_cap: ui.get_admin_edit_visitor_cap().to_string(),
                user_cap: ui.get_admin_edit_user_cap().to_string(),
                ip_cap: ui.get_admin_edit_ip_cap().to_string(),
            });
        }
    });

    let tx_for_circuit_reset = worker_tx.clone();
    ui.on_admin_network_reset_circuit(move |network_id| {
        let _ = tx_for_circuit_reset.send(WorkerCommand::AdminNetworkResetCircuit(
            network_id.to_string(),
        ));
    });

    let tx_for_reaper = worker_tx.clone();
    ui.on_admin_reaper_run(move || {
        let _ = tx_for_reaper.send(WorkerCommand::AdminReaperRun);
    });
}

/// The settings screens: identity, profile, avatar, ignore list, aliases, notify and watch lists.
pub(crate) fn register_settings_callbacks(
    ui: &AppWindow,
    worker_tx: &mpsc::UnboundedSender<WorkerCommand>,
    alias_book: &AliasBook,
) {
    let tx_for_network_selected = worker_tx.clone();
    let weak_for_network_selected = ui.as_weak();
    ui.on_settings_network_selected(move |network| {
        // The form and its network change together on the UI thread, so
        // this pair always belongs to one network. The edited flags stay
        // with the draft: an edit never moves to another network, and a
        // click on the selected network keeps the unsaved edits.
        let Some(ui) = weak_for_network_selected.upgrade() else {
            return;
        };
        // No row of the earlier network stays on screen or clickable.
        let ignore_generation = begin_ignore_load(&ui, &network);
        if ui.get_settings_network() != network {
            ui.set_settings_network(network.clone());
            // The value of the earlier network must not stay on screen.
            apply_dcc_view(&ui, DccView::LOADING);
            // No row of the earlier network stays clickable.
            reset_notify_view(&ui);
        }
        // The profile of another network goes away before its own
        // loads. A click on a failed load starts a new attempt.
        if ui.get_profile_network() != network {
            clear_profile_form(&ui);
        }
        let perform = begin_perform_load(&ui, &network);
        let leaving = {
            let shown = ui.get_identity_network().to_string();
            (!shown.is_empty()).then(|| {
                (
                    shown,
                    IdentityDraft {
                        nick: ui.get_identity_nick().to_string(),
                        ident: ui.get_identity_ident().to_string(),
                        realname: ui.get_identity_realname().to_string(),
                        nick_edited: ui.get_identity_nick_edited(),
                        ident_edited: ui.get_identity_ident_edited(),
                        realname_edited: ui.get_identity_realname_edited(),
                    },
                )
            })
        };
        let _ = tx_for_network_selected.send(WorkerCommand::SettingsNetworkSelected {
            network: network.to_string(),
            leaving,
            perform,
            ignore_generation,
        });
    });

    let tx_for_identity = worker_tx.clone();
    let weak_for_identity = ui.as_weak();
    ui.on_identity_save_requested(move || {
        if let Some(ui) = weak_for_identity.upgrade() {
            let _ = tx_for_identity.send(WorkerCommand::IdentitySave(IdentityEdits {
                network: ui.get_identity_network().to_string(),
                nick: identity_field_edit(
                    ui.get_identity_nick_edited(),
                    ui.get_identity_nick().to_string(),
                ),
                ident: identity_field_edit(
                    ui.get_identity_ident_edited(),
                    ui.get_identity_ident().to_string(),
                ),
                realname: identity_field_edit(
                    ui.get_identity_realname_edited(),
                    ui.get_identity_realname().to_string(),
                ),
            }));
        }
    });

    let tx_for_profile = worker_tx.clone();
    let weak_for_profile = ui.as_weak();
    ui.on_profile_save_requested(move || {
        if let Some(ui) = weak_for_profile.upgrade() {
            let Some(source) = shown_profile_source(&ui) else {
                return;
            };
            let index = usize::try_from(ui.get_profile_gender_index()).unwrap_or(0);
            let fields = ProfileFields {
                age: ui.get_profile_age().trim().to_string(),
                gender: gender_for_index(index).to_string(),
                location: ui.get_profile_location().trim().to_string(),
                languages: ui.get_profile_languages().trim().to_string(),
                custom: ui.get_profile_custom().trim().to_string(),
            };
            let _ = tx_for_profile.send(WorkerCommand::ProfileSave(source, fields));
        }
    });

    // The native file picker is modal and runs on the UI thread, like the
    // paperclip's; the upload happens in the worker.
    let tx_for_avatar_pick = worker_tx.clone();
    let weak_for_avatar_pick = ui.as_weak();
    ui.on_avatar_pick_requested(move || {
        // Read the source before the dialog opens.
        let Some(source) = weak_for_avatar_pick
            .upgrade()
            .and_then(|ui| shown_profile_source(&ui))
        else {
            return;
        };
        let picked = rfd::FileDialog::new()
            .add_filter("image", &["png", "jpg", "jpeg", "gif", "webp", "apng"])
            .pick_file();
        if let Some(path) = picked {
            let _ = tx_for_avatar_pick.send(WorkerCommand::AvatarUpload(source, path));
        }
    });

    let tx_for_avatar_remove = worker_tx.clone();
    let weak_for_avatar_remove = ui.as_weak();
    ui.on_avatar_remove_requested(move || {
        if let Some(source) = weak_for_avatar_remove
            .upgrade()
            .and_then(|ui| shown_profile_source(&ui))
        {
            let _ = tx_for_avatar_remove.send(WorkerCommand::AvatarRemove(source));
        }
    });

    let tx_for_personal = worker_tx.clone();
    let weak_for_personal = ui.as_weak();
    ui.on_personal_prefs_save_requested(move || {
        if let Some(ui) = weak_for_personal.upgrade() {
            // Save only values that the current session loaded.
            let Some(session) = loaded_prefs_session() else {
                return;
            };
            let _ = tx_for_personal.send(WorkerCommand::PersonalPrefsSave {
                session,
                leave_message: ui.get_edit_leave_message().to_string(),
                away_message: ui.get_edit_away_message().to_string(),
                away_delay: ui.get_edit_away_delay().to_string(),
                show_peer_profiles: ui.get_pref_show_peer_profiles(),
                away_nick_suffix: ui
                    .get_away_nick_suffix_supported()
                    .then(|| ui.get_edit_away_nick_suffix().to_string()),
            });
        }
    });

    let tx_for_dcc_auto = worker_tx.clone();
    let weak_for_dcc_auto = ui.as_weak();
    ui.on_dcc_auto_accept_toggled(move |enabled| {
        let Some(ui) = weak_for_dcc_auto.upgrade() else {
            return;
        };
        let session = ui.get_dcc_auto_accept_session().to_string();
        let network = ui.get_settings_network().to_string();
        // Hide the checkbox until the server confirms a value.
        apply_dcc_view(&ui, DccView::LOADING);
        let _ = tx_for_dcc_auto.send(WorkerCommand::DccAutoAcceptToggle {
            session,
            network,
            enabled,
        });
    });

    let tx_for_dcc_reload = worker_tx.clone();
    ui.on_dcc_auto_accept_reload(move || {
        let _ = tx_for_dcc_reload.send(WorkerCommand::DccAutoAcceptReload);
    });

    let tx_for_ignore_add = worker_tx.clone();
    let weak_for_ignore_add = ui.as_weak();
    ui.on_ignore_add_requested(move |mask, pattern| {
        let Some(target) = weak_for_ignore_add
            .upgrade()
            .and_then(|ui| shown_ignore_target(&ui))
        else {
            return;
        };
        let _ = tx_for_ignore_add.send(WorkerCommand::IgnoreAdd {
            target,
            mask: mask.trim().to_string(),
            text_pattern: ignore_pattern_from_ui(&pattern),
        });
    });

    let tx_for_ignore_remove = worker_tx.clone();
    let weak_for_ignore_remove = ui.as_weak();
    ui.on_ignore_remove_requested(move |mask, pattern| {
        let Some(target) = weak_for_ignore_remove
            .upgrade()
            .and_then(|ui| shown_ignore_target(&ui))
        else {
            return;
        };
        let _ = tx_for_ignore_remove.send(WorkerCommand::IgnoreRemove {
            target,
            mask: mask.to_string(),
            text_pattern: (!pattern.is_empty()).then(|| pattern.to_string()),
        });
    });

    let tx_for_perform_save = worker_tx.clone();
    let weak_for_perform_save = ui.as_weak();
    ui.on_perform_save_requested(move |text| {
        let request = weak_for_perform_save
            .upgrade()
            .and_then(|ui| begin_perform_save(&ui, text.to_string()));
        if let Some(request) = request {
            let _ = tx_for_perform_save.send(WorkerCommand::PerformSave(request));
        }
    });

    let tx_for_alias_add = worker_tx.clone();
    let aliases_for_add = alias_book.clone();
    ui.on_alias_add_requested(move |command, expansion| {
        aliases_for_add.begin_change();
        let _ = tx_for_alias_add.send(WorkerCommand::AliasAdd {
            command: command.to_string(),
            expansion: expansion.to_string(),
        });
    });

    let tx_for_alias_remove = worker_tx.clone();
    let aliases_for_remove = alias_book.clone();
    ui.on_alias_remove_requested(move |command| {
        aliases_for_remove.begin_change();
        let _ = tx_for_alias_remove.send(WorkerCommand::AliasRemove(command.to_string()));
    });

    let tx_for_vhost_select = worker_tx.clone();
    ui.on_vhost_select_requested(move |address| {
        let _ = tx_for_vhost_select.send(WorkerCommand::VhostSelect(address.to_string()));
    });

    let tx_for_notify_add = worker_tx.clone();
    let weak_for_notify_add = ui.as_weak();
    ui.on_notify_add_requested(move |nick| {
        let nick = nick.trim().to_string();
        let Some(ui) = weak_for_notify_add.upgrade() else {
            return;
        };
        if nick.is_empty() {
            return;
        }
        if let Some(target) = notify_target(&ui) {
            ui.set_settings_notify_error("".into());
            let _ = tx_for_notify_add.send(WorkerCommand::NotifyAdd { target, nick });
        }
    });

    let tx_for_notify_remove = worker_tx.clone();
    let weak_for_notify_remove = ui.as_weak();
    ui.on_notify_remove_requested(move |nick| {
        let Some(ui) = weak_for_notify_remove.upgrade() else {
            return;
        };
        if let Some(target) = notify_target(&ui) {
            ui.set_settings_notify_error("".into());
            let nick = nick.to_string();
            let _ = tx_for_notify_remove.send(WorkerCommand::NotifyRemove { target, nick });
        }
    });

    let tx_for_watch_add = worker_tx.clone();
    let weak_for_watch_add = ui.as_weak();
    ui.on_watch_pattern_add_requested(move |pattern| {
        if weak_for_watch_add
            .upgrade()
            .is_some_and(|ui| ui.get_settings_watch_loaded())
        {
            let _ = tx_for_watch_add.send(WorkerCommand::WatchPatternAdd(pattern.to_string()));
        }
    });

    let tx_for_watch_remove = worker_tx.clone();
    let weak_for_watch_remove = ui.as_weak();
    ui.on_watch_pattern_remove_requested(move |pattern| {
        if weak_for_watch_remove
            .upgrade()
            .is_some_and(|ui| ui.get_settings_watch_loaded())
        {
            let _ =
                tx_for_watch_remove.send(WorkerCommand::WatchPatternRemove(pattern.to_string()));
        }
    });

    let tx_for_watch_reload = worker_tx.clone();
    ui.on_watch_patterns_requested(move || {
        let _ = tx_for_watch_reload.send(WorkerCommand::WatchPatternsReload);
    });
}

/// Field numbers used by the `display-prefs-changed` callback.
const PREF_COLORED_NICKLIST: i32 = 0;
const PREF_BOLD_MENTIONS: i32 = 1;
const PREF_STRIP_FORMATTING: i32 = 2;
const PREF_SHOW_EVENT_BADGE: i32 = 3;
const PREF_SHOW_BOTTOM_BAR: i32 = 4;
const PREF_DATE_FORMAT: i32 = 5;

/// Keeps only the display preference the user changed. The other fields
/// stay unset, so the save does not send stale values for them.
pub(crate) fn display_prefs_for_field(field: i32, all: &DisplayPrefs) -> DisplayPrefs {
    let mut only = DisplayPrefs::default();
    match field {
        PREF_COLORED_NICKLIST => only.colored_nicklist = all.colored_nicklist,
        PREF_BOLD_MENTIONS => only.bold_mentions = all.bold_mentions,
        PREF_STRIP_FORMATTING => only.strip_formatting = all.strip_formatting,
        PREF_SHOW_EVENT_BADGE => only.show_event_badge = all.show_event_badge,
        PREF_SHOW_BOTTOM_BAR => only.show_bottom_bar = all.show_bottom_bar,
        PREF_DATE_FORMAT => only.date_format = all.date_format,
        _ => {}
    }
    only
}
