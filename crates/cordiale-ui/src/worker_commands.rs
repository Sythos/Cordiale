use super::*;

/// Body of the `WorkerCommand::SecurityTotpDone` arm of `run_worker`.
pub(crate) fn run_security_totp_done(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    state.conn.totp_enrollment = None;
    let _ = ui.upgrade_in_event_loop(|ui| {
        ui.set_security_totp_step("".into());
        ui.set_security_totp_secret("".into());
        ui.set_security_totp_uri("".into());
        ui.set_security_totp_code("".into());
        ui.set_security_totp_qr(slint::Image::default());
        ui.set_security_recovery_codes(slint::ModelRc::default());
        ui.set_security_totp_error("".into());
    });
}

/// Body of the `WorkerCommand::SelectNetwork` arm of `run_worker`.
pub(crate) async fn run_select_network(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: String,
) {
    if state.networks.network_ids.contains_key(&network) {
        write_back_read_cursor(state);
        handle_select_channel(state, ui, network, SERVER_WINDOW_NAME.to_string()).await;
    }
}

/// Body of the `WorkerCommand::DirectoryOpen` arm of `run_worker`.
pub(crate) async fn run_directory_open(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: String,
) {
    if state.networks.network_ids.contains_key(&network) {
        let reopen = state
            .panels
            .directory
            .as_ref()
            .is_some_and(|view| view.network == network);
        if reopen {
            push_directory(state, ui, true);
        } else {
            open_directory(state, ui, network, String::new()).await;
        }
    }
}

/// Body of the `WorkerCommand::UploadPrefChanged` arm of `run_worker`.
pub(crate) fn run_upload_pref_changed(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    session: u64,
    change: upload_prefs::UploadPrefChange,
) {
    // The value belongs to the session that showed it.
    if !prefs_session_matches(session) {
        return;
    }
    let server = state.conn.client.clone().zip(state.conn.token.clone());
    let ui = ui.clone();
    // A separate task: a slow server must not stop the worker. The control
    // stays off until the answer, so two saves of one value cannot cross.
    tokio::spawn(async move {
        let outcome = match server {
            Some((client, token)) => upload_prefs::send_save(&client, &token, change).await,
            None => upload_prefs::SaveOutcome::NotSaved,
        };
        let _ = ui.upgrade_in_event_loop(move |ui| {
            upload_prefs::apply_save(&ui, session, current_prefs_session(), change, outcome);
        });
    });
}

/// Body of the `WorkerCommand::ReloadUploadPrefs` arm of `run_worker`.
pub(crate) fn run_reload_upload_prefs(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    session: u64,
    ttl: bool,
    confirm: bool,
) {
    if !prefs_session_matches(session) {
        return;
    }
    if let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) {
        tokio::spawn(upload_prefs::load(
            client.clone(),
            token.clone(),
            ui.clone(),
            session,
            ttl,
            confirm,
        ));
    }
}

/// Body of the `WorkerCommand::ReloadDisplayPrefs` arm of `run_worker`.
pub(crate) fn run_reload_display_prefs(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    session: u64,
) {
    if !prefs_session_matches(session) {
        return;
    }
    if let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) {
        let (client, token, ui) = (client.clone(), token.clone(), ui.clone());
        tokio::spawn(async move { load_display_prefs(&client, &token, &ui, session).await });
    }
}

/// Body of the `WorkerCommand::ThemeDelete` arm of `run_worker`. Only an owned
/// row of the active list reaches the server.
pub(crate) async fn run_theme_delete(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    session: u64,
    theme_id: i64,
) {
    let row = active_theme_row(state, session, &format!("server:{theme_id}"));
    if !row.is_some_and(|row| row.mine) {
        return;
    }
    if let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) {
        let result = client.delete_theme(&token, theme_id).await;
        report_theme_action(ui, result.err());
        load_color_themes(state, ui).await;
    }
}

/// Body of the `WorkerCommand::ThemePublish` arm of `run_worker`.
pub(crate) async fn run_theme_publish(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    session: u64,
    theme_id: i64,
    published: bool,
) {
    let row = active_theme_row(state, session, &format!("server:{theme_id}"));
    if !row.is_some_and(|row| row.mine) {
        return;
    }
    if let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) {
        let result = client
            .set_theme_published(&token, theme_id, published)
            .await;
        report_theme_action(ui, result.err());
        load_color_themes(state, ui).await;
    }
}

/// Body of the `WorkerCommand::ThemeCopy` arm of `run_worker`.
pub(crate) async fn run_theme_copy(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    session: u64,
    theme_id: i64,
) {
    if active_theme_row(state, session, &format!("server:{theme_id}")).is_none() {
        return;
    }
    if let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) {
        match client.copy_theme(&token, theme_id).await {
            Ok(copy) => {
                load_color_themes(state, ui).await;
                let key = format!("server:{}", copy.id);
                open_theme_editor(state, ui, &key).await;
            }
            Err(err) => report_theme_action(ui, Some(err)),
        }
    }
}

/// Body of the `WorkerCommand::AdminRefresh` arm of `run_worker`.
pub(crate) fn run_admin_refresh(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    // The live feed needs a full web session, like the
    // rest of /admin; a refused join just leaves it empty.
    let topic = cordiale_core::admin::ADMIN_EVENTS_TOPIC.to_string();
    if let Some(session) = &state.conn.session {
        if state.conn.joined_topics.insert(topic.clone()) {
            session.join_topic(topic, false);
        }
    }
    handle_admin_refresh(state, ui, false);
    handle_admin_uploads_refresh(state, false, None);
}

/// Body of the `WorkerCommand::AdminCredentialBind` arm of `run_worker`.
pub(crate) async fn run_admin_credential_bind(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    user_id: String,
    network_id: String,
    nick: String,
    auth_method: String,
    password: String,
) {
    match network_id.parse::<i64>() {
        Ok(network_id) if !nick.is_empty() => {
            let mut body = serde_json::json!({
                "user_id": user_id,
                "network_id": network_id,
                "nick": nick,
                "auth_method": auth_method,
            });
            if !password.is_empty() {
                body["password"] = Value::from(password);
            }
            handle_admin_write(state, ui, AdminWrite::BindCredential(body)).await;
        }
        _ => {
            let _ = ui.upgrade_in_event_loop(|ui| {
                ui.set_status_kind("admin-credential-invalid".into());
            });
        }
    }
}

/// Body of the `WorkerCommand::AdminCredentialUnbind` arm of `run_worker`.
pub(crate) async fn run_admin_credential_unbind(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    user_id: String,
    network_id: String,
) {
    handle_admin_write(
        state,
        ui,
        AdminWrite::UnbindCredential {
            user_id,
            network_id,
        },
    )
    .await;
}

/// Body of the `WorkerCommand::AdminVhostSet` arm of `run_worker`.
pub(crate) async fn run_admin_vhost_set(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    vhost_id: String,
    field: String,
    value: bool,
) {
    // Only the two flags the panel toggles are sent.
    if field == "in_pool" || field == "generally_available" {
        let mut changes = serde_json::Map::new();
        changes.insert(field, Value::Bool(value));
        handle_admin_write(
            state,
            ui,
            AdminWrite::UpdateVhost {
                vhost_id,
                changes: Value::Object(changes),
            },
        )
        .await;
    }
}

/// Body of the `WorkerCommand::AdminGrantAdd` arm of `run_worker`.
pub(crate) async fn run_admin_grant_add(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    vhost_id: String,
    subject_type: String,
    subject_id: String,
) {
    let write = AdminWrite::GrantVhost {
        vhost_id,
        subject_type,
        subject_id,
    };
    handle_admin_write(state, ui, write).await;
}

/// Body of the `WorkerCommand::AdminFeaturedAdd` arm of `run_worker`.
pub(crate) async fn run_admin_featured_add(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network_id: String,
    name: String,
    description: String,
) {
    if let Some(body) = cordiale_core::admin::admin_featured_body(&name, &description) {
        handle_admin_write(
            state,
            ui,
            AdminWrite::AddFeatured {
                network_id: network_id.clone(),
                body,
            },
        )
        .await;
        load_admin_network(state, &network_id, true);
    }
}

/// Body of the `WorkerCommand::AdminFeaturedSet` arm of `run_worker`.
pub(crate) async fn run_admin_featured_set(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network_id: String,
    featured_id: String,
    enabled: bool,
) {
    handle_admin_write(
        state,
        ui,
        AdminWrite::SetFeatured {
            network_id: network_id.clone(),
            featured_id,
            enabled,
        },
    )
    .await;
    load_admin_network(state, &network_id, true);
}

/// Body of the `WorkerCommand::AdminFeaturedDelete` arm of `run_worker`.
pub(crate) async fn run_admin_featured_delete(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network_id: String,
    featured_id: String,
) {
    handle_admin_write(
        state,
        ui,
        AdminWrite::DeleteFeatured {
            network_id: network_id.clone(),
            featured_id,
        },
    )
    .await;
    load_admin_network(state, &network_id, true);
}

/// Body of the `WorkerCommand::AdminServerAdd` arm of `run_worker`.
pub(crate) async fn run_admin_server_add(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network_id: String,
    host: String,
    port: String,
    tls: bool,
) {
    match port.parse::<u16>() {
        Ok(port) if !host.is_empty() => {
            handle_admin_write(
                state,
                ui,
                AdminWrite::AddServer {
                    network_id: network_id.clone(),
                    host,
                    port,
                    tls,
                },
            )
            .await;
            load_admin_network(state, &network_id, true);
        }
        _ => {
            let _ = ui.upgrade_in_event_loop(|ui| {
                ui.set_status_kind("admin-server-invalid".into());
            });
        }
    }
}

/// Body of the `WorkerCommand::AdminServerDelete` arm of `run_worker`.
pub(crate) async fn run_admin_server_delete(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network_id: String,
    server_id: String,
) {
    handle_admin_write(
        state,
        ui,
        AdminWrite::DeleteServer {
            network_id: network_id.clone(),
            server_id,
        },
    )
    .await;
    load_admin_network(state, &network_id, true);
}

/// Body of the `WorkerCommand::AdminSettingsSave` arm of `run_worker`.
pub(crate) async fn run_admin_settings_save(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    form: AdminSettingsForm,
) {
    match admin_settings_body(&form, state.panels.admin_settings.as_ref()) {
        Some(settings) => {
            handle_admin_write(state, ui, AdminWrite::UpdateSettings(settings)).await;
            handle_admin_settings_load(state, true);
        }
        None => {
            let _ = ui.upgrade_in_event_loop(|ui| {
                ui.set_status_kind("admin-setting-invalid".into());
            });
        }
    }
}

/// Body of the `WorkerCommand::AdminNetworkSave` arm of `run_worker`.
pub(crate) async fn run_admin_network_save(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    slug: String,
    visitor_enabled: bool,
    visitor_cap: String,
    user_cap: String,
    ip_cap: String,
) {
    let caps = [
        ("max_concurrent_visitor_sessions", visitor_cap),
        ("max_concurrent_user_sessions", user_cap),
        ("max_per_ip", ip_cap),
    ];
    let mut settings = serde_json::Map::new();
    settings.insert("visitor_enabled".to_string(), Value::Bool(visitor_enabled));
    let mut valid = true;
    for (key, text) in caps {
        match cordiale_core::admin::parse_admin_cap(&text) {
            Some(value) => {
                settings.insert(key.to_string(), value);
            }
            None => valid = false,
        }
    }
    if valid {
        handle_admin_write(
            state,
            ui,
            AdminWrite::UpdateNetwork {
                slug,
                settings: Value::Object(settings),
            },
        )
        .await;
    } else {
        let _ = ui.upgrade_in_event_loop(|ui| {
            ui.set_status_kind("admin-cap-invalid".into());
        });
    }
}

/// Body of the `WorkerCommand::PersonalPrefsSave` arm of `run_worker`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_personal_prefs_save(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    session: u64,
    leave_message: String,
    away_message: String,
    away_delay: String,
    show_peer_profiles: bool,
    away_nick_suffix: Option<String>,
) {
    handle_personal_prefs_save(
        state,
        ui,
        session,
        leave_message,
        away_message,
        away_delay,
        show_peer_profiles,
        away_nick_suffix,
    )
    .await;
}

/// Reads the DCC auto-accept value of the settings network. The page shows
/// "loading" until the server answers.
pub(crate) async fn load_dcc_auto_accept(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let (Some(client), Some(token), Some(network)) = (
        &state.conn.client,
        &state.conn.token,
        state.prefs.settings_network.clone(),
    ) else {
        return;
    };
    let session = current_identity_session(state);
    publish_dcc_view(ui, &session, &network, DccView::LOADING);
    let reply = client.fetch_dcc_auto_accept(token, &network).await;
    if let Err(err) = &reply {
        persistence::log_line(&format!("dcc auto-accept read failed: {err:?}"));
    }
    let view = state
        .prefs
        .dcc_auto_accept
        .read(&session, &network, reply.ok());
    publish_dcc_view(ui, &session, &network, view);
}

/// Body of the `WorkerCommand::DccAutoAcceptToggle` arm of `run_worker`.
pub(crate) async fn run_dcc_auto_accept_toggle(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    session: String,
    network: String,
    enabled: bool,
) {
    // A request of an earlier account changes nothing.
    if session != current_identity_session(state) {
        return;
    }
    let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) else {
        return;
    };
    let reply = client.set_dcc_auto_accept(token, &network, enabled).await;
    if let Err(err) = &reply {
        persistence::log_line(&format!("dcc auto-accept save failed: {err:?}"));
    }
    let view = state
        .prefs
        .dcc_auto_accept
        .saved(&session, &network, reply.ok());
    publish_dcc_view(ui, &session, &network, view);
}

/// Body of the `WorkerCommand::IgnoreAdd` arm of `run_worker`.
pub(crate) async fn run_ignore_add(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    target: IgnoreTarget,
    mask: String,
    text_pattern: Option<String>,
) {
    // A request of an earlier session or selection is not sent.
    if !ignore_target_is_current(state, &target) {
        persistence::log_line("stale ignore add dropped");
        return;
    }
    if let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) {
        let result = client
            .add_ignore(token, &target.network, &mask, text_pattern.as_deref())
            .await;
        remember_window_ignores(state, ui, &target.network, &result);
        push_ignore_mutation(ui, target, result);
    }
}

/// Body of the `WorkerCommand::IgnoreRemove` arm of `run_worker`.
pub(crate) async fn run_ignore_remove(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    target: IgnoreTarget,
    mask: String,
    text_pattern: Option<String>,
) {
    // A request of an earlier session or selection is not sent.
    if !ignore_target_is_current(state, &target) {
        persistence::log_line("stale ignore remove dropped");
        return;
    }
    if let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) {
        let result = client
            .remove_ignore(token, &target.network, &mask, text_pattern.as_deref())
            .await;
        remember_window_ignores(state, ui, &target.network, &result);
        push_ignore_mutation(ui, target, result);
    }
}

/// The mask of the plain rule that ignores one nick on any user and host.
pub(crate) fn nick_ignore_mask(nick: &str) -> String {
    format!("{nick}!*@*")
}

/// The rule with no text pattern whose mask is exactly the nick rule. The
/// comparison is ASCII-case-insensitive, like the server's. A rule with a
/// text pattern or a wider mask never matches.
pub(crate) fn plain_nick_rule<'a>(
    entries: &'a [IgnoreEntry],
    nick: &str,
) -> Option<&'a IgnoreEntry> {
    let wanted = ascii_fold_channel(&nick_ignore_mask(nick));
    entries
        .iter()
        .find(|entry| entry.text_pattern.is_none() && ascii_fold_channel(&entry.mask) == wanted)
}

/// Whether `nick` has a plain rule among `masks`, the masks of the rules
/// that have no text pattern.
pub(crate) fn nick_is_ignored(nick: &str, masks: &[String]) -> bool {
    let wanted = ascii_fold_channel(&nick_ignore_mask(nick));
    masks.iter().any(|mask| ascii_fold_channel(mask) == wanted)
}

/// Keeps the ignore list of `network` that a successful change returned and
/// shows it in the nick context menus.
pub(crate) fn remember_window_ignores(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: &str,
    result: &Result<cordiale_core::profile::IgnoreMutationResponse, GrappaClientError>,
) {
    if let Ok(response) = result {
        state
            .prefs
            .window_ignores
            .insert(network.to_string(), response.entries());
        push_window_ignores(state, ui);
    }
}

/// Shows the plain nick rules of the open window's network to the nick
/// context menus.
pub(crate) fn push_window_ignores(state: &WorkerState, ui: &slint::Weak<AppWindow>) {
    let masks: Vec<String> = state
        .windows
        .current_channel
        .as_ref()
        .and_then(|(network, _)| state.prefs.window_ignores.get(network))
        .map(|entries| {
            entries
                .iter()
                .filter(|entry| entry.text_pattern.is_none())
                .map(|entry| entry.mask.clone())
                .collect()
        })
        .unwrap_or_default();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        let masks: Vec<slint::SharedString> = masks.into_iter().map(Into::into).collect();
        ui.set_window_ignore_masks(Rc::new(slint::VecModel::from(masks)).into());
    });
}

/// Loads the ignore list of the open window's network each time a window
/// opens, then shows it to the nick context menus. A failed load keeps the
/// list that was known before.
pub(crate) async fn sync_window_ignores(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let Some((network, _)) = state.windows.current_channel.clone() else {
        return;
    };
    // Never leave the masks of the previous window's network on screen.
    push_window_ignores(state, ui);
    if let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) {
        match client.fetch_ignores(token, &network).await {
            Ok(entries) => {
                state.prefs.window_ignores.insert(network, entries);
                push_window_ignores(state, ui);
            }
            Err(err) => persistence::log_line(&format!("ignore list load failed: {err:?}")),
        }
    }
}

/// The moderation and Ignore actions of a nick menu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MemberAction {
    /// Op, Deop, Voice or Devoice: the verb of the push.
    Mode(String),
    Kick,
    Ban,
    BanHost,
    KickBan,
    /// True to ignore, false to unignore.
    Ignore(bool),
}

/// Body of the `WorkerCommand::MemberAction` arm of `run_worker`. `context`
/// is the window of the menu. The action is dropped when the worker no longer
/// has that window open: it never moves to another target.
pub(crate) async fn run_member_action(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    action: MemberAction,
    nick: String,
    context: SendContext,
) {
    if !context.matches(state) {
        set_command_status(ui, "action-window-changed", String::new());
        return;
    }
    match action {
        MemberAction::Mode(verb) => send_member_mode_action(state, &verb, &nick),
        MemberAction::Kick => send_member_kick(state, &nick),
        MemberAction::Ban => send_member_ban(state, &nick),
        MemberAction::BanHost => start_member_host_ban(state, ui, nick, None),
        MemberAction::KickBan => start_member_host_ban(state, ui, nick, Some(String::new())),
        MemberAction::Ignore(add) => run_member_ignore(state, ui, nick, add).await,
    }
}

/// The `Ignore` action of `run_member_action`: the same
/// add and remove requests as `/ignore` and `/unignore`, on the open
/// window's network. Unignore sends the mask of the stored plain nick rule,
/// with no text pattern, so no other rule goes away.
pub(crate) async fn run_member_ignore(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    nick: String,
    add: bool,
) {
    let (Some(client), Some(token), Some((network, _))) = (
        &state.conn.client,
        &state.conn.token,
        &state.windows.current_channel,
    ) else {
        return;
    };
    let network = network.clone();
    let stored_mask = state
        .prefs
        .window_ignores
        .get(&network)
        .and_then(|entries| plain_nick_rule(entries, &nick))
        .map(|entry| entry.mask.clone());
    let result = if add {
        client
            .add_ignore(token, &network, &nick_ignore_mask(&nick), None)
            .await
    } else {
        let mask = stored_mask.unwrap_or_else(|| nick_ignore_mask(&nick));
        client.remove_ignore(token, &network, &mask, None).await
    };
    if let Ok(response) = &result {
        let target = worker_ignore_target(state, &network);
        push_ignore_entries(ui, target, response.entries());
    }
    if let Err(err) = &result {
        persistence::log_line(&format!("member ignore change failed: {err:?}"));
    }
    let (kind, hint) = member_ignore_status(add, &nick, result.as_ref().err());
    set_command_status(ui, kind, hint);
    remember_window_ignores(state, ui, &network, &result);
}

/// The status bar kind and text hint for the outcome of a menu ignore
/// change: `error` is `None` when the request succeeded.
pub(crate) fn member_ignore_status(
    add: bool,
    nick: &str,
    error: Option<&GrappaClientError>,
) -> (&'static str, String) {
    match error {
        None => (
            if add {
                "ignore-added"
            } else {
                "ignore-removed"
            },
            nick.to_string(),
        ),
        Some(err) => {
            let kind = match ignore_error_key(err) {
                "invalid-mask" => "ignore-invalid-mask",
                _ => "command-failed",
            };
            let label = if add { "Ignore" } else { "Unignore" };
            (kind, format!("{label} {nick}"))
        }
    }
}

/// Body of the `WorkerCommand::PerformSave` arm of `run_worker`.
pub(crate) async fn run_perform_save(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    request: PerformSaveRequest,
) {
    let reply = save_perform(state, request).await;
    // The status bar shows the failure also when the form is gone.
    if !reply.saved {
        set_command_status(ui, "perform-save-failed", reply.network.clone());
    }
    let _ = ui.upgrade_in_event_loop(move |ui| apply_perform_save(&ui, &reply));
}

/// Body of the `WorkerCommand::NotifyAdd` arm of `run_worker`. Returns
/// whether Grappa accepted it, or `None` for an earlier session.
pub(crate) async fn run_notify_add(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    target: NotifyTarget,
    nick: String,
) -> Option<bool> {
    if target.session != state.conn.security_session {
        return None;
    }
    let result = match (&state.conn.client, &state.conn.token) {
        (Some(client), Some(token)) => Some(
            client
                .add_notify_nicks(token, &target.network, vec![nick.clone()])
                .await,
        ),
        _ => None,
    };
    if let Some(Err(err)) = &result {
        persistence::log_line(&format!("watchlist add failed: {err:?}"));
    }
    let accepted = matches!(result, Some(Ok(())));
    if accepted {
        if let Some(network_id) = state.networks.network_ids.get(&target.network) {
            let nicks = state.networks.notify_lists.entry(*network_id).or_default();
            if !nicks.contains(&nick) {
                nicks.push(nick.clone());
            }
        }
    }
    push_notify_nicks(state, ui);
    let _ = ui.upgrade_in_event_loop(move |ui| {
        show_notify_result(&ui, &target, true, &nick, accepted);
    });
    Some(accepted)
}

/// Body of the `WorkerCommand::NotifyRemove` arm of `run_worker`. Returns
/// like `run_notify_add`.
pub(crate) async fn run_notify_remove(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    target: NotifyTarget,
    nick: String,
) -> Option<bool> {
    if target.session != state.conn.security_session {
        return None;
    }
    let result = match (&state.conn.client, &state.conn.token) {
        (Some(client), Some(token)) => Some(
            client
                .remove_notify_nick(token, &target.network, &nick)
                .await,
        ),
        _ => None,
    };
    if let Some(Err(err)) = &result {
        persistence::log_line(&format!("watchlist remove failed: {err:?}"));
    }
    let accepted = matches!(result, Some(Ok(())));
    if accepted {
        let network_id = state.networks.network_ids.get(&target.network);
        if let Some(nicks) = network_id.and_then(|id| state.networks.notify_lists.get_mut(id)) {
            nicks.retain(|existing| existing != &nick);
        }
    }
    push_notify_nicks(state, ui);
    let _ = ui.upgrade_in_event_loop(move |ui| {
        show_notify_result(&ui, &target, false, &nick, accepted);
    });
    Some(accepted)
}

/// Body of the `WorkerCommand::WatchPatternAdd` arm of `run_worker`.
pub(crate) fn run_watch_pattern_add(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    pattern: String,
) {
    send_watchlist_request(
        state,
        ui,
        serde_json::json!({"action": "add", "pattern": pattern}),
    );
}

/// Body of the `WorkerCommand::WatchPatternRemove` arm of `run_worker`.
pub(crate) fn run_watch_pattern_remove(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    pattern: String,
) {
    send_watchlist_request(
        state,
        ui,
        serde_json::json!({"action": "del", "pattern": pattern}),
    );
}
