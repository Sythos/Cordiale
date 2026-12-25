use super::*;

use cordiale_core::slash::{self, SlashCommand};

/// Peels the longest leading PREFIX run whose remainder is still a channel.
/// `+` is both a voice marker and an IRC channel sigil, so a greedy peel must
/// keep walking: `@+#chan` is `@+` over `#chan`, while `@+chan` is `@` over the
/// modeless `+chan` channel. The server remains authoritative for STATUSMSG;
/// accepting a PREFIX symbol that it does not advertise simply yields its
/// normal 400 response.
pub(crate) fn peel_statusmsg_target(
    target: &str,
    prefix_symbols: &[String],
) -> Option<StatusmsgTarget> {
    let mut best = None;
    for (offset, character) in target.char_indices() {
        let symbol = character.to_string();
        if !prefix_symbols.iter().any(|prefix| prefix == &symbol) {
            break;
        }
        let remainder_start = offset + character.len_utf8();
        let channel = &target[remainder_start..];
        if slash::is_channel(channel) {
            best = Some(StatusmsgTarget {
                channel: channel.to_string(),
                level: target[..remainder_start].to_string(),
            });
        }
    }
    best
}

/// Runs a compose-line slash command (see `cordiale_core::slash`) against
/// the open window's network. REST calls report failure in the status bar;
/// WS verbs go through `push_command`, which tracks the reply of each one that
/// is owed a reply. `label` is the command as typed.
pub(crate) async fn run_slash_command(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: String,
    channel: String,
    command: SlashCommand,
    label: String,
) -> SendOutcome {
    use SendOutcome::{Done, Failed};
    // Reports a command that did nothing, so its line is kept.
    let refused = |kind: &'static str, hint: String| {
        set_command_status(ui, kind, hint);
        Failed
    };
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return Failed;
    };
    // In a DM the open window keeps its original nick, while the peer may have
    // moved to a newer one: messages go to the latter, `/close` to the window.
    let anchor = channel;
    let channel = if state.windows.current_query {
        query_send_target(state, &network, &anchor)
    } else {
        anchor.clone()
    };
    let in_channel = !state.windows.current_query && slash::is_channel(&channel);
    let open_channel = || in_channel.then(|| channel.clone());
    if let SlashCommand::ServiceConsole(service) = &command {
        open_service_console(state, ui, &network, service.clone()).await;
        return Done;
    }
    // The pairing steps hold a link or a code: the label of the command is
    // only its first word, and nothing here logs the arguments.
    let command = match command {
        SlashCommand::E2ePair(action) => {
            run_e2e_pair(state, ui, network, action).await;
            return Done;
        }
        SlashCommand::E2eManage(cordiale_core::slash::E2eManageAction::Channel) => {
            enable_e2e_channel(state, ui, network, open_channel()).await;
            return Done;
        }
        SlashCommand::E2eManage(action) => {
            run_e2e_manage(state, ui, network, action).await;
            return Done;
        }
        other => other,
    };
    if channel == SERVER_WINDOW_NAME
        && matches!(&command, SlashCommand::Say(_) | SlashCommand::Action(_))
    {
        let _ = ui.upgrade_in_event_loop(|ui| {
            ui.set_status_kind("server-window-commands-only".into());
        });
        return Failed;
    }
    // A post that gets no clear answer can still be in the chat.
    let is_post = matches!(
        &command,
        SlashCommand::Say(_)
            | SlashCommand::Action(_)
            | SlashCommand::Msg { .. }
            | SlashCommand::Notice { .. }
            | SlashCommand::Ctcp { .. }
            | SlashCommand::Ping(_)
            | SlashCommand::NowPlaying
            | SlashCommand::FanOut { .. }
    );
    // Some channels of a fan-out can have the message already.
    let mut partly_sent = false;
    let result: Result<(), GrappaClientError> = match command {
        SlashCommand::ServiceConsole(_) => unreachable!("handled before request dispatch"),
        SlashCommand::Say(text) => {
            let request = SendMessageRequest::plain(text);
            post_message(&client, &token, &network, &channel, request).await
        }
        SlashCommand::Action(text) => {
            let request = SendMessageRequest::plain(format!("\u{1}ACTION {text}\u{1}"));
            post_message(&client, &token, &network, &channel, request).await
        }
        SlashCommand::Msg { target, text } => {
            let prefix_symbols = cordiale_core::isupport::prefix_symbol_order(
                state.networks.isupport_by_network.get(&network),
            );
            if let Some(statusmsg) = peel_statusmsg_target(&target, &prefix_symbols) {
                // STATUSMSG is delivered into the underlying channel window;
                // it is not a query target and must not create a phantom nick
                // row in the sidebar. The complete target is retained in the
                // request so Grappa can validate the advertised level.
                let request = SendMessageRequest::statusmsg(&target, text);
                post_message(&client, &token, &network, &statusmsg.channel, request).await
            } else {
                // Services answer in the window the command was typed in.
                if !slash::is_service_nick(&target) {
                    send_user_verb(
                        state,
                        &network,
                        "open_query_window",
                        serde_json::json!({ "target_nick": target }),
                    );
                }
                let request = SendMessageRequest::plain(text);
                post_message(&client, &token, &network, &target, request).await
            }
        }
        SlashCommand::Notice { target, text } => {
            let mut request = SendMessageRequest::plain(text);
            request.notice_target = Some(target);
            post_message(&client, &token, &network, &channel, request).await
        }
        SlashCommand::Query(Some(nick)) => {
            let origin = state
                .windows
                .current_channel
                .clone()
                .unwrap_or_else(|| (network.clone(), anchor.clone()));
            open_query_and_focus(state, ui, network.clone(), nick, origin).await;
            Ok(())
        }
        // The locked entry exists on this device only: close it by its label,
        // never the plain query of the same peer.
        SlashCommand::Query(None) if open_locked_window(state).is_some() => {
            if let Some((open_network, label)) = state.windows.current_channel.clone() {
                close_locked_query(state, ui, &open_network, &label);
            }
            return Done;
        }
        SlashCommand::Query(None) if state.windows.current_query => {
            send_user_verb(
                state,
                &network,
                "close_query_window",
                serde_json::json!({ "target_nick": anchor }),
            );
            Ok(())
        }
        SlashCommand::Query(None) => {
            return refused("command-usage-hint", "/query <nick>".to_string());
        }
        // A network that is not connected asks before any request.
        SlashCommand::Join { channels, key } if network_needs_reconnect(state, &network) => {
            ask_reconnect_join(state, ui, network, channels, key, JoinOrigin::Command);
            return Done;
        }
        SlashCommand::Join { channels, key } => {
            client
                .join_channel(&token, &network, &channels, key.as_deref())
                .await
        }
        SlashCommand::Part {
            channel: target,
            reason,
        } => {
            let Some(target) = target.or_else(open_channel) else {
                return refused("command-needs-channel", label);
            };
            handle_part_channel(state, ui, network, target, reason).await;
            return Done;
        }
        SlashCommand::Cycle {
            channel: target,
            reason,
        } => {
            let Some(target) = target.or_else(open_channel) else {
                return refused("command-needs-channel", label);
            };
            match client
                .part_channel(&token, &network, &target, reason.as_deref())
                .await
            {
                Ok(()) => client.join_channel(&token, &network, &target, None).await,
                Err(err) => Err(err),
            }
        }
        SlashCommand::TopicSet {
            channel: target,
            text,
        } => {
            let Some(target) = target.or_else(open_channel) else {
                return refused("command-needs-channel", label);
            };
            client.set_topic(&token, &network, &target, &text).await
        }
        SlashCommand::TopicClear { channel: target } => {
            let Some(target) = target.or_else(open_channel) else {
                return refused("command-needs-channel", label);
            };
            send_user_verb(
                state,
                &network,
                "topic_clear",
                serde_json::json!({ "channel": target }),
            );
            Ok(())
        }
        // Read from what the client already holds (the topic and the
        // `channel_modes_changed` snapshot); nothing goes to the server.
        SlashCommand::TopicShow { channel: target } => {
            let Some(target) = target.or_else(open_channel) else {
                return refused("command-needs-channel", label);
            };
            match state
                .transcript
                .topics
                .get(&(network.clone(), target.clone()))
                .filter(|topic| !topic.is_empty())
            {
                Some(topic) => {
                    set_command_status(ui, "command-topic", format!("{target}: {topic}"))
                }
                None => set_command_status(ui, "command-no-topic", target),
            }
            return Done;
        }
        SlashCommand::ModeShow { channel: target } => {
            let Some(target) = target.or_else(open_channel) else {
                return refused("command-needs-channel", label);
            };
            let modes = state
                .transcript
                .channel_modes
                .get(&(network.clone(), target.clone()))
                .map(|snapshot| format_channel_modes(&snapshot.modes))
                .unwrap_or_default();
            if modes.is_empty() {
                set_command_status(ui, "command-no-modes", target);
            } else {
                set_command_status(ui, "command-modes", format!("{target} {modes}"));
            }
            return Done;
        }
        SlashCommand::Nick(nick) => client.change_nick(&token, &network, &nick).await,
        // The one user-topic verb addressed by slug rather than `network_id`.
        SlashCommand::Away(reason) => {
            let payload = match reason {
                Some(reason) => {
                    serde_json::json!({ "action": "set", "network": network, "reason": reason })
                }
                None => serde_json::json!({ "action": "unset", "network": network }),
            };
            push_command(state, &network, "away", payload);
            Ok(())
        }
        SlashCommand::Ctcp { target, verb, args } if verb == "ACTION" => {
            let text = args.unwrap_or_default();
            let request = SendMessageRequest::plain(format!("\u{1}ACTION {text}\u{1}"));
            post_message(&client, &token, &network, &target, request).await
        }
        SlashCommand::Ctcp { target, verb, args } => {
            let request = SendMessageRequest::ctcp(target, &verb, args.as_deref());
            post_message(&client, &token, &network, &channel, request).await
        }
        SlashCommand::Ping(target) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_millis())
                .unwrap_or_default()
                .to_string();
            let request = SendMessageRequest::ctcp(target, "PING", Some(&now));
            post_message(&client, &token, &network, &channel, request).await
        }
        SlashCommand::NickModes { verb, nicks } if in_channel => {
            send_user_verb(
                state,
                &network,
                verb,
                serde_json::json!({ "channel": channel, "nicks": nicks }),
            );
            Ok(())
        }
        SlashCommand::Kick { nick, reason } if in_channel => {
            send_user_verb(
                state,
                &network,
                "kick",
                serde_json::json!({ "channel": channel, "nick": nick, "reason": reason }),
            );
            Ok(())
        }
        SlashCommand::Ban(mask) if in_channel => {
            send_user_verb(
                state,
                &network,
                "ban",
                serde_json::json!({ "channel": channel, "mask": mask }),
            );
            Ok(())
        }
        SlashCommand::Unban(mask) if in_channel => {
            send_user_verb(
                state,
                &network,
                "unban",
                serde_json::json!({ "channel": channel, "mask": mask }),
            );
            Ok(())
        }
        SlashCommand::KickBan { nick, reason } if in_channel => {
            // Read once here: the form stays fixed for this request.
            let ban_type = effective_ban_type(state, ui).await;
            start_kickban(
                state,
                ui,
                &network,
                channel.clone(),
                nick,
                Some(reason),
                ban_type,
            );
            Ok(())
        }
        SlashCommand::NickModes { .. }
        | SlashCommand::KickBan { .. }
        | SlashCommand::Kick { .. }
        | SlashCommand::Ban(_)
        | SlashCommand::Unban(_) => {
            return refused("command-needs-channel", label);
        }
        SlashCommand::Mode {
            target,
            modes,
            params,
        } => {
            let Some(target) = target.or_else(open_channel) else {
                return refused("command-needs-channel", label);
            };
            send_user_verb(
                state,
                &network,
                "mode",
                serde_json::json!({ "target": target, "modes": modes, "params": params }),
            );
            Ok(())
        }
        SlashCommand::NowPlaying => {
            let line = match now_playing_text(&radio_now_playing(), std::time::Instant::now()) {
                Ok(line) => line,
                Err((kind, station)) => return refused(kind, station),
            };
            let request = SendMessageRequest::plain(format!("\u{1}ACTION {line}\u{1}"));
            post_message(&client, &token, &network, &channel, request).await
        }
        SlashCommand::UmodeShow => {
            state.networks.umode_view_network = Some(network.clone());
            push_umode_view(state, ui, true);
            return Done;
        }
        SlashCommand::Umode(modes) => {
            send_user_verb(
                state,
                &network,
                "umode",
                serde_json::json!({ "modes": modes }),
            );
            Ok(())
        }
        SlashCommand::Names(target) => {
            let Some(target) = target.or_else(open_channel) else {
                return refused("command-needs-channel", label);
            };
            send_user_verb(
                state,
                &network,
                "names",
                serde_json::json!({ "channel": target }),
            );
            Ok(())
        }
        SlashCommand::Raw(line) => {
            send_user_verb(state, &network, "raw", serde_json::json!({ "line": line }));
            Ok(())
        }
        SlashCommand::Oper { name, password } => {
            send_user_verb(
                state,
                &network,
                "oper",
                serde_json::json!({ "name": name, "password": password }),
            );
            Ok(())
        }
        SlashCommand::Connect(target) => {
            client
                .set_connection_state(&token, &target, "connected", None)
                .await
        }
        SlashCommand::Disconnect {
            network: target,
            reason,
        } => {
            let target = target.unwrap_or(network);
            client
                .set_connection_state(&token, &target, "parked", reason.as_deref())
                .await
        }
        SlashCommand::Reconnect {
            network: target,
            reason,
        } => {
            let target = target.unwrap_or(network);
            match client
                .set_connection_state(&token, &target, "parked", reason.as_deref())
                .await
            {
                Ok(()) => {
                    client
                        .set_connection_state(&token, &target, "connected", None)
                        .await
                }
                Err(err) => Err(err),
            }
        }
        // Parks every network (a failure on one doesn't stop the others,
        // as in Cicchetto), then signs out like the Disconnect button.
        SlashCommand::Quit(reason) => {
            let networks: Vec<String> = state.networks.network_ids.keys().cloned().collect();
            for target in networks {
                if let Err(err) = client
                    .set_connection_state(&token, &target, "parked", reason.as_deref())
                    .await
                {
                    persistence::log_line(&format!("quit: park failed: {err:?}"));
                }
            }
            let _ = ui.upgrade_in_event_loop(|ui| ui.invoke_disconnect_requested());
            return Done;
        }
        SlashCommand::Highlight { add, pattern } => {
            let action = if add { "add" } else { "del" };
            send_watchlist_request(
                state,
                ui,
                serde_json::json!({ "action": action, "pattern": pattern }),
            );
            Ok(())
        }
        SlashCommand::Ignore {
            add,
            mask,
            text_pattern,
        } => {
            let result = if add {
                client
                    .add_ignore(&token, &network, &mask, text_pattern.as_deref())
                    .await
            } else {
                client
                    .remove_ignore(&token, &network, &mask, text_pattern.as_deref())
                    .await
            };
            // Grappa answers with the resulting list: an open ignore list for
            // the same network shows it at once, like Cicchetto's mirror.
            match result {
                Ok(response) => {
                    if state.prefs.settings_network.as_deref() == Some(network.as_str()) {
                        push_ignore_entries(ui, response.entries(), "");
                    }
                    state
                        .prefs
                        .window_ignores
                        .insert(network.clone(), response.entries());
                    push_window_ignores(state, ui);
                    Ok(())
                }
                Err(err) => {
                    persistence::log_line(&format!("{label} failed: {err:?}"));
                    let kind = match ignore_error_key(&err) {
                        "invalid-text-pattern" => "ignore-invalid-text-pattern",
                        "invalid-mask" => "ignore-invalid-mask",
                        _ => "command-failed",
                    };
                    return refused(kind, label);
                }
            }
        }
        SlashCommand::Notify(nicks) => client.add_notify_nicks(&token, &network, nicks).await,
        SlashCommand::Beep(None) => {
            if state.prefs.notification_prefs.is_none() {
                handle_load_notification_prefs(state, ui).await;
            }
            if state.prefs.notification_prefs.is_none() {
                return refused("notify-prefs-failed", String::new());
            }
            let sound = state
                .prefs
                .notification_prefs
                .as_ref()
                .and_then(|prefs| prefs.get("notification_sound"))
                .and_then(Value::as_str)
                .unwrap_or("none")
                .to_string();
            set_command_status(ui, "beep-current", sound);
            return Done;
        }
        SlashCommand::Beep(Some(sound)) => {
            if !NOTIFICATION_SOUNDS.contains(&sound.as_str()) {
                return refused("beep-unknown", NOTIFICATION_SOUNDS.join(", "));
            }
            let edit = NotificationEdit::Sound(sound.clone());
            if !handle_notification_edit(state, ui, edit).await {
                return Failed;
            }
            set_command_status(ui, "beep-set", sound);
            return Done;
        }
        SlashCommand::AliasDefine { name, expansion } => {
            handle_alias_upsert(state, ui, Some((name, expansion))).await;
            state.prefs.aliases = None;
            Ok(())
        }
        SlashCommand::Unalias(name) => {
            handle_alias_remove(state, ui, name).await;
            state.prefs.aliases = None;
            Ok(())
        }
        // One message per joined channel; a failure on one doesn't stop the
        // others, and is reported once.
        SlashCommand::FanOut { action, text } => {
            let body = if action {
                format!("\u{1}ACTION {text}\u{1}")
            } else {
                text
            };
            let mut result = Ok(());
            for target in joined_channels(state, &network) {
                let request = SendMessageRequest::plain(body.clone());
                match post_message(&client, &token, &network, &target, request).await {
                    Ok(()) => partly_sent = true,
                    Err(err) => result = Err(err),
                }
            }
            result
        }
        SlashCommand::Usage(hint) => {
            return refused("command-usage-hint", hint.to_string());
        }
        SlashCommand::Unknown(name) => {
            return refused("command-unknown", name);
        }
        SlashCommand::E2ePair(_) | SlashCommand::E2eManage(_) => {
            unreachable!("handled before request dispatch")
        }
    };
    let Err(err) = result else {
        return Done;
    };
    persistence::log_line(&format!("{label} failed: {err:?}"));
    if err.is_not_registered() {
        set_network_connecting_status(ui);
    } else if is_post && unsent::is_uncertain(&err) {
        set_send_uncertain_status(ui);
    } else {
        let kind = if is_invalid_channel(&err) {
            "invalid-channel"
        } else {
            "command-failed"
        };
        set_command_status(ui, kind, label);
    }
    if partly_sent {
        Done
    } else {
        Failed
    }
}

/// Closes the Services console and removes all its data from the window. Call
/// it when a session ends. It does not add the unsent command to the history.
pub(crate) fn reset_service_console(ui: &AppWindow) {
    ui.set_service_console_open(false);
    ui.set_service_console_service("".into());
    ui.set_service_console_output("".into());
    ui.set_service_console_command("".into());
    ui.set_service_console_send_failed(false);
}

/// Applies a result to the Services console only if `session` is still the
/// current one and the console is still open.
pub(crate) fn apply_service_console_reply(
    ui: &AppWindow,
    session: &str,
    apply: impl FnOnce(&AppWindow),
) {
    if identity_reply_applies(session, ui.get_admin_e2e_session().as_str())
        && ui.get_service_console_open()
    {
        apply(ui);
    }
}

/// Opens one centered Services console, records the current message high
/// water mark, and asks the selected service for its help text.
async fn open_service_console(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: &str,
    service: String,
) {
    let since_id = state
        .transcript
        .messages
        .iter()
        .filter(|((known_network, _), _)| known_network == network)
        .flat_map(|(_, messages)| messages.iter().filter_map(|message| message.message_id))
        .max();
    state.service_console = Some(ServiceConsoleState {
        network: network.to_string(),
        service: service.clone(),
        since_id,
        seen_ids: std::collections::HashSet::new(),
        lines: Vec::new(),
    });
    let service_for_ui = service.clone();
    let network_for_ui = network.to_string();
    let session = current_identity_session(state);
    let _ = ui.upgrade_in_event_loop(move |ui| {
        // The session can end before the window handles this request.
        let account = ui.get_admin_e2e_session().to_string();
        if !identity_reply_applies(&session, &account) {
            return;
        }
        crate::SERVICE_HISTORY.with(|history| {
            history
                .borrow_mut()
                .open(&account, &network_for_ui, &service_for_ui)
        });
        ui.set_service_console_service(service_for_ui.clone().into());
        ui.set_service_console_output("".into());
        ui.set_service_console_command("".into());
        ui.set_service_console_send_failed(false);
        ui.set_service_console_open(true);
    });
    send_service_console_command(state, ui, "help".to_string(), false).await;
}

/// Sends the text from the Services console to its service. Keep the draft
/// when the request fails so the user can retry or edit it.
pub(crate) async fn send_service_console_command(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    command: String,
    clear_after_success: bool,
) {
    let command_for_clear = command.clone();
    let command = command.trim().to_string();
    let Some(console) = state.service_console.as_ref() else {
        return;
    };
    if command.is_empty() {
        return;
    }
    let network = console.network.clone();
    let service = console.service.clone();
    let session = current_identity_session(state);
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        let _ = ui.upgrade_in_event_loop(move |ui| {
            apply_service_console_reply(&ui, &session, |ui| {
                ui.set_service_console_send_failed(true)
            });
        });
        return;
    };
    let session_for_start = session.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        apply_service_console_reply(&ui, &session_for_start, |ui| {
            ui.set_service_console_send_failed(false)
        });
    });
    let command_for_history = command.clone();
    match post_message(
        &client,
        &token,
        &network,
        &service,
        SendMessageRequest::plain(command),
    )
    .await
    {
        Ok(()) => {
            // Only a command the user sent and the server accepted enters the
            // history, and only while the same console is still open.
            let same_console = state
                .service_console
                .as_ref()
                .is_some_and(|console| console.network == network && console.service == service);
            let record = clear_after_success && same_console;
            let _ = ui.upgrade_in_event_loop(move |ui| {
                apply_service_console_reply(&ui, &session, |ui| {
                    if record {
                        crate::SERVICE_HISTORY
                            .with(|history| history.borrow_mut().record(&command_for_history));
                    }
                    let current_draft = ui.get_service_console_command().to_string();
                    if crate::should_clear_service_console_draft(
                        &current_draft,
                        &command_for_clear,
                        clear_after_success,
                    ) {
                        ui.set_service_console_command("".into());
                    }
                    ui.set_service_console_send_failed(false);
                });
            });
        }
        Err(_) => {
            let _ = ui.upgrade_in_event_loop(move |ui| {
                apply_service_console_reply(&ui, &session, |ui| {
                    ui.set_service_console_send_failed(true)
                });
            });
        }
    }
}

/// Joined channels of `network`, for `/ame` and `/amsg`.
pub(crate) fn joined_channels(state: &WorkerState, network: &str) -> Vec<String> {
    state
        .windows
        .channel_entries
        .iter()
        .filter(|(entry_network, channel, _)| {
            entry_network == network
                && state
                    .windows
                    .window_states
                    .get(&window_state_key(entry_network, channel))
                    == Some(&ChannelWindowState::Joined)
        })
        .map(|(_, channel, _)| channel.clone())
        .collect()
}

/// Asks Grappa for the target's `user@host` (from its userhost cache); the
/// ban (and the kick, with `Some(reason)`) follow in `finish_kickban` when
/// the reply arrives before the deadline. The nick form needs no lookup and
/// goes out at once. Without a connection, no lookup starts.
pub(crate) fn start_kickban(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: &str,
    channel: String,
    nick: String,
    kick_reason: Option<String>,
    ban_type: cordiale_core::ban::BanType,
) {
    let pending = PendingKickBan {
        network: network.to_string(),
        channel,
        nick,
        kick_reason,
        ban_type,
        deadline: std::time::Instant::now() + KICKBAN_LOOKUP_TIMEOUT,
    };
    if !ban_type.needs_userhost() {
        match ban_type.mask(&pending.nick, None, None) {
            Ok(mask) => send_kickban(state, &pending, &mask),
            Err(_) => kickban_mask_failed(ui, &pending.nick),
        }
        return;
    }
    // The session would hold the lookup and send it after the reconnect.
    if state.conn.socket_down {
        show_status_over_connection(ui, "kickban-lookup-disconnected", pending.nick);
        return;
    }
    let (Some(session), Some(identifier), Some(&network_id)) = (
        &state.conn.session,
        &state.conn.identifier,
        state.networks.network_ids.get(network),
    ) else {
        return;
    };
    let message_ref = session.send_tracked_command(
        format!("grappa:user:{identifier}"),
        "resolve_userhost",
        serde_json::json!({ "network_id": network_id, "nick": pending.nick }),
    );
    state.panels.pending_kickbans.insert(message_ref, pending);
}

/// Posts to `/networks/:slug/channels/:target/messages`.
async fn post_message(
    client: &GrappaClient,
    token: &str,
    network: &str,
    target: &str,
    request: SendMessageRequest,
) -> Result<(), GrappaClientError> {
    client
        .send_message(token, network, target, &request)
        .await
        .map(|_| ())
}

pub(crate) fn radio_now_playing() -> RadioNowPlaying {
    RADIO_NOW_PLAYING
        .lock()
        .ok()
        .and_then(|now| now.clone())
        .unwrap_or_default()
}

/// The `/np` action text, or the status explaining why there's none (as
/// Cicchetto: idle, a station without track information, a feed that
/// hasn't answered, a track over three minutes old). Stations without a
/// feed fall back to the title in the stream itself.
pub(crate) fn now_playing_text(
    now: &RadioNowPlaying,
    at: std::time::Instant,
) -> Result<String, (&'static str, String)> {
    use cordiale_core::radio::{now_playing_line, Track, NOW_PLAYING_STALE_SECS};
    let Some(station) = now.station.clone() else {
        return Err(("np-idle", String::new()));
    };
    if let Some((track, read_at)) = &now.track {
        if at.duration_since(*read_at).as_secs() > NOW_PLAYING_STALE_SECS {
            return Err(("np-stale", station));
        }
        return Ok(now_playing_line(track, &station));
    }
    if let Some(title) = &now.stream_title {
        let track = Track {
            artist: None,
            title: title.clone(),
        };
        return Ok(now_playing_line(&track, &station));
    }
    Err(if now.has_feed {
        ("np-unanswered", station)
    } else {
        ("np-unsupported", station)
    })
}
