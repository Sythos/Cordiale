#![windows_subsystem = "windows"]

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

slint::include_modules!();

mod account_language;
mod admin_handlers;
mod admin_loads;
mod admin_uploads;
mod alias_book;
mod attach_target;
mod audio_output;
mod avif_image;
mod ceremony;
#[cfg(all(feature = "ctap-hid", target_os = "linux"))]
mod ceremony_ctap;
mod channels;
mod command_replies;
mod command_usage;
mod dates;
mod dcc_auto_accept;
mod dcc_result;
mod debug_info;
mod e2e_files;
mod e2e_runtime;
mod e2e_view;
mod emoji_picker;
mod frames;
mod history;
mod history_requests;
mod home;
mod image_uploads;
mod input_history;
mod invite_link;
#[cfg(all(feature = "ctap-hid", target_os = "linux"))]
mod key_prompt;
mod layout_trace;
mod link_failure;
mod link_hover;
mod media_audio_error;
mod media_audio_v05;
mod media_demux;
#[cfg(test)]
mod media_fixtures;
mod media_hw;
mod media_player;
mod media_save;
mod mentions;
mod notification_sound;
mod passkeys;
mod perform;
mod player;
mod queries;
mod raster_image;
mod read_cursor_sync;
mod reconnect_join;
mod reply;
mod reply_presence;
mod reviewed_file;
mod safe_save;
mod send_context;
mod side_whois;
mod slash;
mod startup;
mod svg_image;
mod symbol_fonts;
mod taskbar;
mod temp_files;
mod totp;
mod ui_callbacks;
mod unread_divider;
mod unsent;
mod upload_prefs;
mod watchlist;
#[cfg(windows)]
mod webauthn_windows;
mod window_state;
mod worker_commands;

use alias_book::{AliasBook, Aliases};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Number, Value};
use tokio::sync::mpsc;

use cordiale_core::bootstrap::{
    bootstrap, bootstrap_with_bearer, bootstrap_with_login_bearer, bootstrap_with_recovery_code,
    bootstrap_with_share_token, bootstrap_with_totp, set_retry_notice, set_stage_notice,
    BootstrapError, BootstrapOutcome, FailureKind,
};
use cordiale_core::cleartext;
use cordiale_core::client::{
    server_url_is_safe, strip_url_secrets, GrappaClient, GrappaClientError, JoinRequest,
    LoginError, NOT_REGISTERED,
};
use cordiale_core::credentials::{
    resolve_credential_store, CredentialStore, KeyringCredentialStore,
};
use cordiale_core::domain::{AuthMethod, Profile};
use cordiale_core::isupport::{parse_isupport_changed, IsupportState};
use cordiale_core::passkey_origin::{check_override, passkey_origin, OverrideCheck};
use cordiale_core::persistence::{self, Theme};
use cordiale_core::presence::{
    is_presence_noise, presence_hidden, reconcile, toggled_pref, PresencePref,
};
use cordiale_core::profile::{
    gender_for_index, has_avatar, IgnoreEntry, ProfileFields, VhostSettingsView,
};
use cordiale_core::protocol::CLIENT_PROTOCOL_VERSION;
use cordiale_core::rest::{
    ActiveThemePair, ArchiveEntry, BootResponse, DateFormat, DirectoryPage, DisplayPrefs,
    LoginRequest, MeResponse, SendMessageRequest,
};
use cordiale_core::rest::{PasskeyMode, PasskeyOptions, PasskeyRequestOptions};
use cordiale_core::session::{spawn_session, CommandFailure, SessionEvent, SessionHandle};
use cordiale_core::share;
use cordiale_core::slash::AliasError;
use cordiale_core::theme::{font_family_for, ThemePalette, BUILTIN_THEMES};
use cordiale_core::upload::{
    attachment_message, mime_for_filename, remaining_lifetime_label, UploadCategory,
};
use cordiale_core::video_processing::{self, ShrinkError};
use cordiale_core::wire_event::ClientEventKind;

use account_language::*;
use admin_handlers::*;
use admin_loads::*;
use attach_target::*;
use channels::*;
use command_replies::*;
use dcc_auto_accept::*;
use e2e_runtime::*;
use frames::*;
use history::*;
use history_requests::*;
use image_uploads::*;
use mentions::*;
use perform::*;
use queries::*;
use reconnect_join::{JoinOrigin, PendingReconnectJoin, ReconnectJoinOutcome};
use send_context::*;
use side_whois::*;
use slash::*;
use ui_callbacks::*;
use unsent::SendOutcome;
use watchlist::*;
use worker_commands::*;

/// The default server offered on first launch.
const DEFAULT_SERVER_URL: &str = "https://irc.sindro.me";

/// Everything the UI thread can ask the background worker to do. Sent over
/// a plain `tokio::sync::mpsc` channel whose sender is a normal, non-async
/// value — callbacks fire on the UI thread and just call `.send()`.
enum WorkerCommand {
    /// The TOTP or recovery code for the pending sign-in.
    TotpVerify(String),
    /// Leaves the code step and forgets its challenge.
    TotpCancel,
    /// Settings > Security: reads the TOTP status.
    SecurityTotpRefresh,
    /// Starts TOTP enrolment with the account password.
    SecurityTotpStart(String),
    /// Arms TOTP with the first code from the authenticator app.
    SecurityTotpConfirm(String),
    /// Disarms TOTP with the account password.
    SecurityTotpDisable(String),
    /// Closes the enrolment or recovery-codes step.
    SecurityTotpDone,
    /// Connect screen: signs in with a share token or link minted on another
    /// device.
    ShareConsume {
        server_url: String,
        input: String,
    },
    /// Connect screen: signs a passwordless account in with one of its
    /// recovery codes. The code is a credential and only lives in this
    /// message.
    RecoverySignIn {
        server_url: String,
        identifier: String,
        code: String,
    },
    /// Settings > Security: mints a share token for this session.
    SecurityShareMint,
    /// Settings > Security: reads the passkey mode and list.
    SecurityPasskeysRefresh,
    /// Deletes a passkey (`id`) with the account password.
    SecurityPasskeyDelete {
        id: String,
        password: String,
    },
    /// Signs in with a passkey (issue #160).
    PasskeySignIn(PasskeySignIn),
    /// Settings > Security: registers a passkey (name, password).
    SecurityPasskeyAdd {
        name: String,
        password: String,
    },
    /// Switches the account to `second_factor` or `disabled`.
    SecurityPasskeyMode {
        mode: PasskeyMode,
        password: String,
    },
    /// First step to passwordless: shows the recovery codes.
    SecurityPasswordlessPrepare(String),
    /// Arms passwordless once the codes were saved.
    SecurityPasswordlessActivate,
    /// Leaves the passwordless step, armed or not: forgets the codes and
    /// their token.
    SecurityPasswordlessCancel,
    Connect {
        server_url: String,
        identifier: String,
        credential: ConnectCredential,
    },
    SelectChannel {
        network: String,
        channel: String,
    },
    /// The chat pane changed visibility or whether it follows the newest row.
    ChatReadStateChanged {
        visible: bool,
        follow_bottom: bool,
    },
    /// The bottom of a chat row, with this message id, came into view.
    ChatRowVisible(String),
    /// The pane placed the held window with this token.
    ChatWindowPlaced {
        token: i32,
        follow_bottom: bool,
    },
    SelectNetwork(String),
    /// Home page: parks a connected network (after its confirmation).
    HomeDisconnect(String),
    HomeReconnect(String),
    /// Home page: detaches a network from the session (after confirmation).
    HomeRemove(String),
    HomeRecover(String),
    /// Home page: attaches an available network.
    HomeConnect(String),
    /// Home page: a featured channel, joined first when it isn't.
    HomeFeaturedOpen {
        network: String,
        channel: String,
    },
    /// Home page: reads a pasted channel invite link.
    OpenInvite(String),
    /// The user accepted the JOIN question of the pending invite.
    InviteJoinAccept,
    /// The user cancelled the JOIN question of the pending invite.
    InviteJoinCancel,
    /// The user accepted to reconnect a network and then join.
    ReconnectJoinAccept,
    /// The user cancelled that question: no request goes out.
    ReconnectJoinCancel,
    /// An accepted reconnect and JOIN ended.
    ReconnectJoinDone {
        /// The key of the operation in `reconnect_tasks`.
        id: u64,
        pending: PendingReconnectJoin,
        outcome: ReconnectJoinOutcome,
    },
    PartChannel {
        network: String,
        channel: String,
    },
    SelectQuery {
        network: String,
        nick: String,
    },
    CloseQuery {
        network: String,
        nick: String,
    },
    /// Switch a locked query between the plaintext and the ciphertext view.
    ToggleCiphertextView {
        network: String,
        nick: String,
    },
    /// A SAS step of the open locked query: show, confirm, reject, cancel.
    E2eSas(SasStep),
    /// The user accepts (`true`) or dismisses (`false`) the waiting pairing
    /// offer. Only an accept starts the join step.
    E2ePairOffer(bool),
    /// A step of the peer key view. A verify carries the key that the view
    /// shows.
    E2ePeerKey {
        step: e2e_runtime::PeerKeyStep,
        network: String,
        nick: String,
        key: String,
    },
    /// A consent action on a plain query, including a manual key re-request.
    E2eRequestAction {
        action: String,
        network: String,
        peer: String,
        request_id: String,
    },
    DismissKickedChannel {
        network: String,
        channel: String,
    },
    /// Invite banner: declines the invite over REST. The banner itself is
    /// removed only by the `window_invite_declined` push.
    DeclineInvite {
        network: String,
        channel: String,
    },
    DismissRecover,
    DirectoryRefresh,
    DirectoryLoadMore,
    DirectorySort(String),
    DirectorySearch(String),
    DirectoryClose,
    /// The sidebar "Channels" entry of a network: opens its directory.
    DirectoryOpen(String),
    /// A directory row: joins the channel (or opens it when joined).
    DirectoryActivate(String),
    DccOfferAnswer {
        network: String,
        offer_id: String,
        accept: bool,
    },
    ArchiveDelete(String),
    /// A link clicked in the chat: the viewer or the browser opens it.
    OpenLink(String),
    /// A channel name clicked in a chat row: joined on the row's network when
    /// needed, then opened.
    OpenChannelLink {
        network: String,
        channel: String,
    },
    /// Tunes a station: `builtin:<id>` or `custom:<index>`.
    RadioTune(String),
    RadioStop,
    /// Volume from 0 to 100.
    RadioVolume(i32),
    /// The audio output changed: move the radio and the media sound to it.
    AudioOutputChanged,
    RadioEvent(u64, player::PlayerEvent),
    RadioTrack {
        generation: u64,
        track: Option<cordiale_core::radio::Track>,
    },
    ArchiveClose,
    /// Timer of the E2E engines: queued texts expire or go out.
    E2eTick,
    /// Backfills the next channel queued after a reconnect, one at a time.
    CatchUpNext,
    /// Flips one user mode of the network shown in the user-mode view.
    UmodeToggle(String),
    UmodeClose,
    DismissPeerAway,
    ToggleNetwork(String),
    /// A line for the window in `context`. `composer` is set for the text
    /// of the compose box.
    SendMessage {
        body: String,
        context: SendContext,
        composer: bool,
        /// The alias snapshot that the compose box used for this line.
        /// `None` when it had none.
        aliases: Option<Aliases>,
        /// The line runs `/alias` or `/unalias`.
        changes_aliases: bool,
    },
    /// Makes a line that was not sent the draft again (`None` is the open
    /// window).
    RestoreUnsent(Option<(String, String)>),
    /// The compose field took a line that was not sent.
    UnsentShown {
        key: (String, String),
        text: String,
    },
    /// The user gives up a line that was not sent.
    DiscardUnsent,
    /// Sends a command from the centered Services console.
    ServiceConsoleSend(String),
    /// Stops mirroring notices into the Services console.
    ServiceConsoleClose,
    /// A picked file and what was chosen for it.
    AttachFile(
        reviewed_file::ReviewedFile,
        UploadOptions,
        Box<AttachTarget>,
    ),
    /// A file of a locked window that is sealed and uploaded: its descriptor
    /// goes to the peer through the engine.
    E2eFileReady {
        network: String,
        nick: String,
        descriptor: Box<cordiale_core::e2e_file::FileDescriptor>,
        /// The session that started the upload.
        session: std::sync::Arc<CancelFlag>,
    },
    /// The user changed one upload preference in Settings.
    UploadPrefChanged {
        session: u64,
        change: upload_prefs::UploadPrefChange,
    },
    /// Reads again the upload preferences that failed to load.
    ReloadUploadPrefs {
        session: u64,
        ttl: bool,
        confirm: bool,
    },
    /// Reads again the display preferences after a failed read.
    ReloadDisplayPrefs {
        session: u64,
    },
    /// Reply on a chat row: the author's nick, the raw message body and the
    /// window that showed the row.
    ReplyToMessage {
        nick: String,
        body: String,
        id: String,
        context: SendContext,
    },
    /// The compose text of one window, set from the UI side.
    DraftSynced {
        key: (String, String),
        text: String,
    },
    /// An input-history recall in one window: the draft changes, a pending
    /// reply stays.
    DraftRecalled {
        key: (String, String),
        text: String,
    },
    ToggleTheme,
    /// Each theme action carries the session of the rows on screen.
    SelectColorTheme {
        session: u64,
        key: String,
    },
    /// Night slot of the account's theme pair; "" goes back to one theme.
    SelectNightTheme {
        session: u64,
        key: String,
    },
    /// Opens the theme editor on a theme key, or on a copy of the theme in
    /// use for "".
    ThemeEdit {
        session: u64,
        key: String,
    },
    ThemeSave {
        session: u64,
        theme_id: Option<i64>,
        name: String,
        payload: Value,
    },
    ThemeDelete {
        session: u64,
        theme_id: i64,
    },
    ThemePublish {
        session: u64,
        theme_id: i64,
        published: bool,
    },
    ThemeCopy {
        session: u64,
        theme_id: i64,
    },
    ThemeBackgroundUpload(std::path::PathBuf),
    /// Leaves the editor, putting back the theme in use.
    ThemeEditorCancel,
    /// The OS switched between light (`false`) and dark (`true`).
    SystemScheme(bool),
    /// The window is now in the foreground (`true`) or not (`false`).
    Foreground(bool),
    /// The app is quitting: tells Grappa, then signals `done`.
    Quit(std::sync::mpsc::Sender<()>),
    /// The number is the preference session of the screen that was used.
    SaveDisplayPrefs(DisplayPrefs, u64),
    SaveAccountLanguage(persistence::Language),
    LoadNotificationPrefs,
    EditNotificationPrefs(NotificationEdit),
    MuteCurrentWindow(i32),
    /// Turns Denoise on or off for the open channel.
    ToggleDenoise,
    SaveNotificationPrefs(NotificationToggles),
    AdminRefresh,
    AdminDisconnectSession(String),
    AdminReconnectSession(String),
    AdminTerminateSession(String),
    AdminUserToggleAdmin(String, bool),
    AdminUserDelete(String),
    AdminVisitorDelete(String),
    AdminUploadsRefresh,
    /// Shows the public E2E master key of a network in Admin > E2E Identity.
    /// The network and the session id of the window at request time.
    AdminE2eIdentity(String, String),
    /// Early delete of a live upload, by id (after its confirmation).
    AdminUploadDelete(String),
    AdminNetworkResetCircuit(String),
    AdminUserCreate {
        name: String,
        password: String,
        is_admin: bool,
    },
    AdminUserSetPassword {
        user_id: String,
        password: String,
    },
    AdminNetworkCreate(String),
    AdminServersLoad(String),
    AdminCredentialBind {
        user_id: String,
        network_id: String,
        nick: String,
        auth_method: String,
        password: String,
    },
    AdminCredentialUnbind {
        user_id: String,
        network_id: String,
    },
    AdminVhostAdd {
        address: String,
        in_pool: bool,
    },
    AdminVhostSet {
        vhost_id: String,
        field: String,
        value: bool,
    },
    AdminVhostDelete(String),
    AdminGrantAdd {
        vhost_id: String,
        subject_type: String,
        subject_id: String,
    },
    AdminSubjectSearch(String),
    AdminGrantRevoke(String),
    AdminServerAdd {
        network_id: String,
        host: String,
        port: String,
        tls: bool,
    },
    AdminServerDelete {
        network_id: String,
        server_id: String,
    },
    AdminServerEdit {
        network_id: String,
        server_id: String,
        host: String,
        port: String,
        tls: bool,
        enabled: bool,
    },
    AdminFeaturedAdd {
        network_id: String,
        name: String,
        description: String,
    },
    AdminFeaturedSet {
        network_id: String,
        featured_id: String,
        enabled: bool,
    },
    AdminFeaturedDelete {
        network_id: String,
        featured_id: String,
    },
    /// How many messages deleting the network would take with it.
    AdminNetworkCount(String),
    AdminCredentialEdit {
        user_id: String,
        network_id: String,
        nick: String,
        ident: String,
        realname: String,
        sasl_user: String,
        /// The method the credential holds, and the one selected in the
        /// editor: `auth_method` is sent only when they differ.
        current_auth_method: String,
        auth_method: String,
        password: String,
    },
    AdminSettingsLoad,
    /// The answer of an Admin read that ran in its own task.
    AdminLoaded(Box<AdminLoadResult>),
    AdminSettingsSave(AdminSettingsForm),
    AdminNetworkDelete(String),
    AdminNetworkSave {
        slug: String,
        visitor_enabled: bool,
        visitor_cap: String,
        user_cap: String,
        ip_cap: String,
    },
    AdminReaperRun,
    SettingsNetworkSelected {
        network: String,
        /// The form that the user leaves: its network and its values.
        leaving: Option<(String, IdentityDraft)>,
        /// The same selection, for the On-Connect Commands form.
        perform: PerformSelection,
    },
    /// The edits of the form, with the network that the form shows.
    IdentitySave(IdentityEdits),
    /// The edited CTCP USERINFO profile, with the source of the form.
    ProfileSave(ProfileSource, ProfileFields),
    /// An image picked as the own avatar of the source network.
    AvatarUpload(ProfileSource, std::path::PathBuf),
    AvatarRemove(ProfileSource),
    /// An ignore rule of the Settings network: mask and optional text
    /// pattern, whose pair is the rule's identity (protocol v31).
    IgnoreAdd {
        mask: String,
        text_pattern: Option<String>,
    },
    IgnoreRemove {
        mask: String,
        text_pattern: Option<String>,
    },
    PerformSave(PerformSaveRequest),
    /// A new account default ban form picked in Settings.
    BanTypeSave(cordiale_core::ban::BanType),
    PersonalPrefsSave {
        session: u64,
        leave_message: String,
        away_message: String,
        away_delay: String,
        show_peer_profiles: bool,
        /// The auto-away nick suffix as typed; `None` when the server
        /// doesn't offer the setting (older than protocol v32).
        away_nick_suffix: Option<String>,
    },
    DccAutoAcceptToggle {
        /// The account session and network that the checkbox showed.
        session: String,
        network: String,
        enabled: bool,
    },
    DccAutoAcceptReload,
    NotifyAdd {
        target: NotifyTarget,
        nick: String,
    },
    NotifyRemove {
        target: NotifyTarget,
        nick: String,
    },
    AliasAdd {
        command: String,
        expansion: String,
    },
    AliasRemove(String),
    VhostSelect(String),
    WatchPatternAdd(String),
    WatchPatternRemove(String),
    Disconnect,
    GoHome,
    LoadOlderHistory,
    /// A row of the mentions summary was clicked (its index in the rows).
    OpenMention(usize),
    /// The mention badge above the send arrow was clicked.
    VisitOfflineMention,
    /// Rebuilds the open window's rows from the stored history, trimming
    /// its oldest rows first when `trim` is set. The chat pane asks for it:
    /// only the pane knows whether the reader follows the newest line, and
    /// whether its rows still match the stored history.
    RebuildChat {
        key: (String, String),
        trim: bool,
    },
    /// A moderation or Ignore action of a nick menu. `context` is the window
    /// that showed when the user chose it.
    MemberAction {
        action: MemberAction,
        nick: String,
        context: SendContext,
    },
    MemberWhois {
        nick: String,
        network: String,
    },
    /// `network` and `source_window` come from the row or roster that
    /// opened the menu.
    MemberCtcp {
        nick: String,
        verb: String,
        network: String,
        source_window: String,
    },
    MemberQuery {
        nick: String,
        network: String,
        source_window: String,
    },
    /// A peer nickname was clicked in a chat row or channel roster. Keep the
    /// source identity from the visible row so a queued click cannot use a
    /// different selected network.
    OpenNicknameQuery {
        nick: String,
        network: String,
        source_window: String,
    },
    /// The new nick of a peer rename row was clicked: open its query on the
    /// network of the open window, then select it once the server lists it.
    OpenRenameTarget(String),
}

/// The authentication action the user explicitly chose on the connect
/// screen. An empty form value is always the guest path; saved bearers are
/// used only through the separate saved-profile action.
enum ConnectCredential {
    FormValue(String),
    SavedProfile,
}

impl ConnectCredential {
    fn is_guest_attempt(&self) -> bool {
        matches!(self, Self::FormValue(value) if value.is_empty())
    }
}

/// Which passkey sign-in the user asked for.
enum PasskeySignIn {
    /// The passkey step of a pending password sign-in.
    SecondFactor,
    /// A passwordless account, from the connect screen.
    Passwordless {
        server_url: String,
        identifier: String,
    },
}

fn main() -> Result<(), slint::PlatformError> {
    persistence::init_storage();
    symbol_fonts::register_symbol_fonts();
    // The splash is a small window of its own. The main window stays hidden
    // until the sign-in at launch ends. A host that cannot place the splash
    // keeps its own placement.
    let splash = SplashWindow::new()?;
    splash.show()?;
    center_window_on_monitor(splash.window());
    let ui = AppWindow::new()?;
    debug_info::watch_renderer(ui.window());

    // `/boot` and `/me` run again after a transient failure: tell the user
    // while the sign-in waits.
    let retry_ui = Mutex::new(ui.as_weak());
    set_retry_notice(move || {
        let weak = retry_ui
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let _ = weak.upgrade_in_event_loop(|ui| {
            ui.set_status_message("".into());
            ui.set_status_kind("boot-me-retrying".into());
        });
    });

    // The sign-in tells which stage it is in; the worker thread sends that
    // to the UI thread, so the splash stays responsive during the requests.
    let stage_ui = Mutex::new(ui.as_weak());
    set_stage_notice(move |stage| {
        let weak = stage_ui
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let _ = weak.upgrade_in_event_loop(move |ui| {
            startup::advance(&ui, startup::StartupStage::from_bootstrap(stage));
        });
    });

    // Settings > Credits: Cordiale's own info only, never a list of
    // Grappa/Cicchetto's contributors — explicit project-owner
    // requirement.
    ui.set_credits_copyright_text(format!("© {} Sythos", current_year()).into());
    ui.set_app_version(cordiale_core::APP_VERSION.into());

    let remembered_server_url = load_remembered_server_url();
    ui.set_server_url(remembered_server_url.clone().into());
    prefill_remembered_profile(&ui, &remembered_server_url);
    load_passkey_origin_field(&ui, &remembered_server_url);

    let settings = persistence::load_settings().unwrap_or_default();
    startup::begin(splash, settings.window);
    startup::advance(&ui, startup::StartupStage::LoadingSettings);
    // A remembered http:// server that isn't this device waits for the
    // connect screen, where the cleartext warning asks for a confirmation.
    let auto_connect = settings.auto_connect
        && settings.language.is_some()
        && !cleartext::is_cleartext_remote(&remembered_server_url);
    ui.set_next_screen(startup_next_screen(settings.language.is_some()).into());
    if let Some(language) = settings.language {
        let _ = slint::select_bundled_translation(language_code(language));
    }
    dates::set_language(settings.language);
    push_date_format_examples(&ui);
    ui.set_theme(theme_to_slint(settings.theme));
    ui.set_palette_muted(slint_color(classic_muted(settings.theme == Theme::Dark)));
    ui.set_font_size_percent(i32::from(settings.effective_font_size_percent()));
    ui.invoke_apply_color_scheme();
    // A built-in color theme applies from the first screen; a Grappa one
    // needs the session and is applied after sign-in.
    if let Some(choice) = saved_builtin_theme() {
        set_active_palette(Some(choice.palette.clone()));
        push_palette(&ui, Some(&choice));
    }
    ui.set_known_servers(known_servers_model());

    ui.set_radio_volume(i32::from(settings.radio_volume));
    ui.set_pref_shrink_videos(settings.shrink_videos);
    ui.set_local_sound_direct_index(notification_sound::choice_index(&settings.sound_direct));
    ui.set_local_sound_mention_index(notification_sound::choice_index(&settings.sound_mention));
    ui.set_local_sound_volume(i32::from(settings.sound_volume.min(100)));
    notification_sound::configure(
        &settings.sound_direct,
        &settings.sound_mention,
        settings.sound_volume,
    );
    audio_output::shared().set(settings.audio_output.clone());
    ui.set_video_shrink_available(video_processing::is_available());
    push_radio_stations(&ui, &settings.radio_stations);

    startup::advance(&ui, startup::StartupStage::StartingServices);
    let (worker_tx, worker_rx) = mpsc::unbounded_channel::<WorkerCommand>();
    let shrink_notices = Arc::new(Mutex::new(ShrinkNoticeTracker::default()));
    let dismissed_shrink_notices = Arc::clone(&shrink_notices);
    let shrink_notice_ui = ui.as_weak();
    ui.on_format_chat_header(|destination, details| {
        format_chat_header(&destination, &details).into()
    });
    ui.on_status_notice_shrink_dismissed(move |operation_id| {
        let Ok(operation_id) = operation_id.parse::<u64>() else {
            return;
        };
        let mut notices = dismissed_shrink_notices
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = notices.dismiss(operation_id);
        push_shrink_notice_locked(&shrink_notice_ui, &notices, None);
    });
    let ui_weak = ui.as_weak();
    let worker_self = worker_tx.clone();
    let worker_shrink_notices = Arc::clone(&shrink_notices);
    let alias_book = AliasBook::default();
    let worker_aliases = alias_book.clone();
    thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().expect("failed to start network runtime");
        runtime.block_on(async move {
            // Run independently of Grappa sign-in: an unavailable release
            // service must never delay the client or interrupt its session.
            let update_ui = ui_weak.clone();
            tokio::spawn(async move {
                match cordiale_core::release::check_newer_release().await {
                    Ok(Some(tag)) => {
                        let _ = update_ui.upgrade_in_event_loop(move |ui| {
                            ui.set_available_update_version(tag.into());
                        });
                    }
                    Ok(None) => {}
                    Err(err) => {
                        persistence::log_line(&format!("release check failed: {err}"));
                    }
                }
            });
            run_worker(
                worker_rx,
                worker_self,
                ui_weak,
                worker_shrink_notices,
                worker_aliases,
            )
            .await;
        });
    });

    register_radio_callbacks(&ui, &worker_tx);
    register_connect_callbacks(&ui, &worker_tx);
    register_security_callbacks(&ui, &worker_tx);

    // Passkey ceremonies (issue #160), where the platform can run one.
    ui.set_passkey_available(ceremony::available());
    // USB security keys have no system dialog: Cordiale's own prompt asks
    // for the PIN and the touch (issue #161).
    #[cfg(all(feature = "ctap-hid", target_os = "linux"))]
    key_prompt::install(&ui);

    register_passkey_callbacks(&ui, &worker_tx);
    register_saved_profile_callbacks(&ui, &worker_tx);

    // Sign in at launch with the remembered profile (its bearer, or the
    // login password kept in the OS keyring), unless the last session ended
    // with a manual disconnect.
    // The sign-in is part of the startup: the splash stays until it ends.
    if auto_connect {
        if let Some(identifier) = auto_connect_identifier(&remembered_server_url) {
            ui.set_connecting(true);
            startup::advance(&ui, startup::StartupStage::SigningIn);
            let _ = worker_tx.send(WorkerCommand::Connect {
                server_url: remembered_server_url.clone(),
                identifier,
                credential: ConnectCredential::SavedProfile,
            });
        }
    }
    // The main window opens when the sign-in ends, with success or not.
    // With no sign-in to wait for, it opens at once.
    startup::watch_sign_in(&ui);

    let input_history = Rc::new(RefCell::new(input_history::InputHistory::persistent()));
    let command_usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    register_navigation_callbacks(&ui, &worker_tx, &input_history, &command_usage);
    // The chat rows report their boxes only when the trace is on.
    if layout_trace::trace_enabled(std::env::var("CORDIALE_LAYOUT_TRACE").ok().as_deref()) {
        let _ = layout_trace::register_chat_layout_trace(&ui, true);
    }
    register_member_callbacks(&ui, &worker_tx);
    register_channel_callbacks(&ui, &worker_tx);
    register_directory_callbacks(&ui, &worker_tx);
    register_dcc_archive_callbacks(&ui, &worker_tx);
    register_link_callbacks(&ui, &worker_tx);
    register_view_callbacks(&ui, &worker_tx);
    register_attach_callbacks(&ui, &worker_tx);

    // Grappa wants to know whether Cordiale is in the foreground: it feeds
    // auto-away and the push suppression. The window counts as foreground
    // when it has keyboard focus and is not minimized. The state is polled
    // from winit rather than rebuilt from window events: Wayland reports no
    // minimize. Grappa debounces the signal by minutes, so a second of
    // latency is invisible.
    let foreground_timer = slint::Timer::default();
    {
        use slint::winit_030::WinitWindowAccessor;
        let tx_for_foreground = worker_tx.clone();
        let weak_for_foreground = ui.as_weak();
        let mut reported = None;
        foreground_timer.start(
            slint::TimerMode::Repeated,
            std::time::Duration::from_secs(1),
            move || {
                let Some(ui) = weak_for_foreground.upgrade() else {
                    return;
                };
                let foreground = ui
                    .window()
                    .with_winit_window(|window| {
                        window_in_foreground(window.has_focus(), window.is_minimized())
                    })
                    .unwrap_or(false);
                if reported != Some(foreground) {
                    reported = Some(foreground);
                    let _ = tx_for_foreground.send(WorkerCommand::Foreground(foreground));
                }
            },
        );
    }

    register_composer_callbacks(&ui, &worker_tx, &input_history, &command_usage, &alias_book);
    register_theme_callbacks(&ui, &worker_tx);
    register_notification_callbacks(&ui, &worker_tx);
    register_admin_user_callbacks(&ui, &worker_tx);
    register_admin_network_callbacks(&ui, &worker_tx);
    register_admin_access_callbacks(&ui, &worker_tx);
    register_admin_settings_callbacks(&ui, &worker_tx);
    register_settings_callbacks(&ui, &worker_tx, &alias_book);

    // The main window stays hidden: `startup::finish` shows it after the
    // sign-in. It restores the window size, position, state and column
    // widths from the local settings and saves them again after a change.
    let result = slint::run_event_loop();
    if let Some(window_state_timer) = startup::take_window_saver() {
        window_state_timer.flush();
    }
    let _ = ui.hide();
    // The Services console uses the same writer, so this covers it too.
    input_history.borrow().flush();

    // No new private file from here on. Stop the attachment copies, the
    // uploads and the video shrinks.
    temp_files::SCRATCH.stop();
    cancel_attach_request();
    cancel_session_files();

    // Closing the window quits: tell Grappa the client is leaving, so
    // auto-away doesn't wait for the visibility report to go stale. Bounded,
    // so an unreachable server can't hold the exit up.
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    if worker_tx.send(WorkerCommand::Quit(done_tx)).is_ok() {
        let _ = done_rx.recv_timeout(std::time::Duration::from_secs(2));
    }
    if !temp_files::SCRATCH.close(FILE_TASKS_EXIT_LIMIT) {
        persistence::log_line("private file cleanup did not finish at exit");
    }
    result
}

/// How long the exit waits for the file tasks to stop.
const FILE_TASKS_EXIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether the window counts as being in the foreground: it has keyboard
/// focus and is not minimized. `minimized` is `None` where the platform
/// can't tell (Wayland), which is taken as not minimized: such a window
/// loses focus when it is minimized anyway.
fn window_in_foreground(focused: bool, minimized: Option<bool>) -> bool {
    focused && !minimized.unwrap_or(false)
}

/// The screen that follows the splash: the language choice until a language
/// is saved, the connect screen after.
fn startup_next_screen(language_saved: bool) -> &'static str {
    if language_saved {
        "connect"
    } else {
        "language"
    }
}

/// Top-left corner (physical pixels) that centers a window of `window` size
/// on a monitor, never above or left of the monitor corner.
fn centered_position(monitor: ((i32, i32), (u32, u32)), window: (u32, u32)) -> (i32, i32) {
    let ((mx, my), (mw, mh)) = monitor;
    let offset = |monitor_size: u32, window_size: u32| {
        i32::try_from(monitor_size.saturating_sub(window_size) / 2).unwrap_or(0)
    };
    (mx + offset(mw, window.0), my + offset(mh, window.1))
}

/// Moves the window to the center of its monitor. Best effort: where the
/// window system gives no monitor or ignores the position (Wayland), the
/// native placement stays and nothing is reported.
fn center_window_on_monitor(slint_window: &slint::Window) {
    use slint::winit_030::WinitWindowAccessor;
    let _ = slint_window.with_winit_window(|window| {
        let monitor = window
            .current_monitor()
            .or_else(|| window.primary_monitor())?;
        let position = monitor.position();
        let size = monitor.size();
        let outer = window.outer_size();
        let (x, y) = centered_position(
            ((position.x, position.y), (size.width, size.height)),
            (outer.width, outer.height),
        );
        window.set_outer_position(slint::winit_030::winit::dpi::PhysicalPosition::new(x, y));
        Some(())
    });
}

/// State the worker keeps across the whole connected session. Lives only on
/// the background thread; the UI thread never touches it directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChannelWindowState {
    Pending,
    Invited,
    Joined,
    Failed,
    Kicked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WindowFailure {
    reason: Option<String>,
    numeric: Option<Number>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WindowKick {
    by: Option<String>,
    reason: Option<String>,
}

/// Last complete `channel_modes_changed` snapshot for a network/channel.
/// `params` is retained even though the initial UI only renders the compact
/// mode letters; Cicchetto treats this event as a full replacement snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ChannelModes {
    modes: Vec<String>,
    params: HashMap<String, Option<String>>,
}

/// One open Grappa query window. `dm_conversation_id` (protocol v34 to v36)
/// names the conversation across a peer's nick change; it is `None` for
/// servers older than v34, for v37 and later (which dropped it) or when the
/// server has no conversation for the window.
/// `opened_at` is retained from the server's full snapshot so a unique
/// stable opening can be matched across a rename when no id is available,
/// without guessing from list position.
#[derive(Clone, Debug, PartialEq, Eq)]
struct QueryWindow {
    network: String,
    target_nick: String,
    opened_at: String,
    dm_conversation_id: Option<i64>,
}

/// Stable per-window key used for server-provided unread counts. Channel
/// identity follows Cicchetto's ASCII-folded channel key; the network slug
/// remains exact.
type WindowCountsKey = (String, String);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct WindowCountSnapshot {
    messages: u64,
    mentions: u64,
}

#[derive(Clone, Debug)]
struct PendingOwnNickDm {
    network: String,
    sender: String,
    payload: Value,
    event_fallback: String,
}

const MAX_PENDING_OWN_NICK_DMS: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
enum OwnNickListenerAction {
    Leave(String),
    Join(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnNickListenerJoinReply {
    Untracked,
    Accepted,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ChannelTopicAction {
    Leave(String),
    Join(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AwayStatus {
    Present,
    Away,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SessionIdentity {
    /// Authoritative NickServ/services verdict. This must not be inferred
    /// from `account`, which is descriptive and may be absent even here.
    identified: bool,
    account: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NetworkConnectionStatus {
    Connected,
    Failing,
    Parked,
    Failed,
}

impl NetworkConnectionStatus {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "connected" => Some(Self::Connected),
            "failing" => Some(Self::Failing),
            "parked" => Some(Self::Parked),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }

    fn wire_name(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Failing => "failing",
            Self::Parked => "parked",
            Self::Failed => "failed",
        }
    }

    fn sidebar_label(self) -> &'static str {
        match self {
            Self::Connected => "",
            Self::Failing => "reconnecting",
            Self::Parked => "paused",
            Self::Failed => "connection failed",
        }
    }
}

/// Transient upstream-connect progress from `connection_progress`. It is a
/// live-only overlay, never replayed on join and never a substitute for the
/// durable `connection_state` read from `/networks`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectionProgressState {
    Connecting,
    Connected,
}

impl ConnectionProgressState {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "connecting" => Some(Self::Connecting),
            "connected" => Some(Self::Connected),
            _ => None,
        }
    }
}

/// Closed step set of Grappa's guided identity recovery (`/recover`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoverStep {
    Identify,
    Register,
    Nick,
    Recover,
    Release,
}

impl RecoverStep {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "identify" => Some(Self::Identify),
            "register" => Some(Self::Register),
            "nick" => Some(Self::Nick),
            "recover" => Some(Self::Recover),
            "release" => Some(Self::Release),
            _ => None,
        }
    }

    fn wire_name(self) -> &'static str {
        match self {
            Self::Identify => "identify",
            Self::Register => "register",
            Self::Nick => "nick",
            Self::Recover => "recover",
            Self::Release => "release",
        }
    }
}

/// Closed status set of one recovery step (`running | ok | failed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoverStepStatus {
    Running,
    Done,
    Failed,
}

impl RecoverStepStatus {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "running" => Some(Self::Running),
            "ok" => Some(Self::Done),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }

    fn wire_name(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Done => "ok",
            Self::Failed => "failed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecoverStepEntry {
    step: RecoverStep,
    status: RecoverStepStatus,
    /// Open string: Grappa may add reason tokens, so an unknown one must
    /// never drop the step.
    reason: Option<String>,
}

/// Terminal outcome of an identity recovery (`succeeded | failed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoverOutcome {
    Succeeded,
    Failed,
}

impl RecoverOutcome {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }

    fn wire_name(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }
}

/// Cicchetto's `RecoverState`: opened only by the first `recover_progress`,
/// bound to that event's network, cleared only by an explicit dismiss.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RecoverPanel {
    network: String,
    steps: Vec<RecoverStepEntry>,
    /// Set by `recover_result`; `None` while the recovery is still running.
    outcome: Option<RecoverOutcome>,
    /// Open failure token from `recover_result` (`null` on success).
    outcome_reason: Option<String>,
}

/// The subject's auto-away delay as Grappa stores it: `null` defers to the
/// server's own default, `0` turns auto-away off, anything else is seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AutoAwayDebounce {
    ServerDefault,
    Disabled,
    Seconds(u64),
}

impl AutoAwayDebounce {
    /// The delay as typed in Settings: empty, `0` (off), or seconds.
    fn edit_text(self) -> String {
        match self {
            Self::ServerDefault => String::new(),
            Self::Disabled => "0".to_string(),
            Self::Seconds(seconds) => seconds.to_string(),
        }
    }
}

/// The latest reply to a command this client issued (a requester event),
/// shown on the reply screen. Rows are `(label key, value)`; an empty key is
/// a plain line.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ReplyView {
    kind: &'static str,
    subject: String,
    network: String,
    rows: Vec<(String, String)>,
}

/// The archive of one network: windows with bouncer scrollback that are no
/// longer joined or open, as listed by `GET /networks/:slug/archive`.
struct ArchiveView {
    network: String,
    /// `None` until the first list arrives.
    entries: Option<Vec<ArchiveEntry>>,
    /// Translated error key for the last failed request, if any.
    error: Option<&'static str>,
}

/// A `DCC SEND` offer Grappa holds until this user accepts or refuses it.
/// `channel` is only where Cicchetto renders it (often `$server`); the
/// offer is identified by `offer_id`, an opaque server string.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DccOffer {
    network: String,
    channel: String,
    offer_id: String,
    from: String,
    filename: String,
    size: u64,
}

/// The channel directory for one network: a view over Grappa's last `LIST`
/// snapshot, fetched over REST. `directory_*` pushes are only signals to
/// fetch again; the rows always come from the server's page.
struct DirectoryView {
    network: String,
    /// `users` or `name`, the two sorts the server knows.
    sort: &'static str,
    query: String,
    /// Loaded rows (pages appended by "load more") plus the latest page's
    /// cursor, total, status and capture time; `None` before the first load.
    page: Option<DirectoryPage>,
    /// Translated error key for the last failed request, if any.
    error: Option<&'static str>,
    /// A refresh was asked for and no `directory_*` push has answered yet.
    refresh_pending: bool,
    /// `reason` of the last `directory_failed` (an open string, e.g.
    /// `timeout`); cleared by the next refresh or capture progress.
    failed_reason: Option<String>,
}

impl DirectoryView {
    fn new(network: String, query: String) -> Self {
        Self {
            network,
            sort: "users",
            query,
            page: None,
            error: None,
            refresh_pending: false,
            failed_reason: None,
        }
    }
}

/// One `who_reply` user row, all fields required by the wire contract.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WhoUser {
    nick: String,
    user: String,
    host: String,
    server: String,
    modes: String,
    channel: String,
    hops: Option<i64>,
    realname: Option<String>,
}

/// `whois_bundle` as the wire declares it. Every key is required except
/// `source` (absent means `user`) and `avatar_url` (absent means `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct WhoisBundle {
    network: String,
    /// `source` is `rail`: the query side column asked, so no popup opens.
    rail: bool,
    target: String,
    user: Option<String>,
    host: Option<String>,
    realname: Option<String>,
    server: Option<String>,
    server_info: Option<String>,
    is_operator: bool,
    oper_text: Option<String>,
    idle_seconds: Option<i64>,
    signon: Option<i64>,
    channels: Option<Vec<String>>,
    using_ssl: bool,
    is_registered: bool,
    is_admin: bool,
    is_services_admin: bool,
    is_helper: bool,
    is_chanop: bool,
    is_agent: bool,
    is_java: bool,
    umodes: Option<String>,
    away_message: Option<String>,
    actually_host: Option<String>,
    actually_ip: Option<String>,
    account: Option<String>,
    secure: bool,
    secure_cipher: Option<String>,
    certfp: Option<String>,
    /// `(numeric, text)` in wire order: 320 and numerics Grappa doesn't fold.
    extra_lines: Option<Vec<(i64, String)>>,
    /// Authenticated Grappa path to the cached peer avatar, not a third-party
    /// URL; may arrive later through `whois_avatar_ready`.
    avatar_url: Option<String>,
    /// `grappa_client_ips` (v62): live socket addresses, only valid IP texts.
    /// Absent, `null` or malformed means `None`.
    client_ips: Option<Vec<std::net::IpAddr>>,
    /// `grappa_client_last_known_ip` (v62): newest login address, if valid.
    client_last_known_ip: Option<std::net::IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WhoReply {
    network: String,
    target: String,
    users: Vec<WhoUser>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NetworkConnectionSnapshot {
    status: NetworkConnectionStatus,
    reason: Option<String>,
    /// `connection_state_code` and `connection_state_detail` (protocol 70).
    code: Option<String>,
    detail: Option<String>,
    changed_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NetworkConnectionTransition {
    network_id: i64,
    network_slug: String,
    from: NetworkConnectionStatus,
    snapshot: NetworkConnectionSnapshot,
}

struct PanelState {
    /// Lines of the live admin feed, newest first (capped).
    admin_events: Vec<String>,
    /// Last `GET /admin/settings`, to tell whether addressing was edited.
    admin_settings: Option<Value>,
    /// The last `GET /admin/uploads` answer, which decides what may be
    /// deleted.
    admin_uploads: Option<cordiale_core::admin::AdminUploadsResponse>,
    /// The network id whose scrollback count the server last answered; only
    /// that network may be deleted.
    admin_network_count_for: Option<String>,
    /// The Admin reads that run now.
    admin_loads: AdminLoads,
    /// `/kb` requests waiting for their `resolve_userhost` reply, by ref.
    pending_kickbans: HashMap<String, PendingKickBan>,
    /// Refs of the lookups that timed out or lost the connection: a late
    /// reply to one of them is ignored.
    expired_kickbans: HashSet<String>,
    /// Nicks of the lookups that a disconnect dropped, reported again after
    /// the reconnect.
    dropped_kickbans: Vec<String>,
    /// Identity-recovery panel driven entirely by server pushes; `None`
    /// until the first `recover_progress` and again after a dismiss.
    recover_panel: Option<RecoverPanel>,
    /// Latest requester reply shown on the reply screen; never persisted
    /// and never rendered into a chat window.
    reply_view: Option<ReplyView>,
    /// The WHOIS card currently shown, kept so a later `whois_avatar_ready`
    /// can patch exactly this card and no other.
    whois_card: Option<WhoisBundle>,
    /// The WHOIS details of the query side column.
    side_whois: SideWhois,
    /// Networks with a `/lusers` awaiting its bundle. The ircd also sends
    /// LUSERS unasked at registration; only a requested bundle is shown,
    /// and each request is consumed by the first matching bundle.
    lusers_requested: std::collections::HashSet<String>,
    /// Networks with a `/links` awaiting its bundle.
    links_requested: std::collections::HashSet<String>,
    /// The channel directory screen opened with `/list`, if any.
    directory: Option<DirectoryView>,
    /// DCC offers the server is holding for consent, in arrival order.
    dcc_offers: Vec<DccOffer>,
    /// The archive screen opened with `/archive`, if any.
    archive: Option<ArchiveView>,
    /// Latest back-from-away mentions summary per network, kept apart from
    /// `reply_view` so a later reply can't lose it; `/mentions` reopens it.
    mentions_bundles: HashMap<String, ReplyView>,
    /// Where each row of that summary leads, row for row (`None`: nowhere).
    mention_jumps: HashMap<String, Vec<Option<MentionJump>>>,
    /// Ids of the offline mentions still to visit, per window (folded key),
    /// in chat order. The badge above the send arrow walks them.
    offline_mentions: HashMap<(String, String), VecDeque<i64>>,
}

/// The identity form of one network, as the user left it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct IdentityDraft {
    pub(crate) nick: String,
    pub(crate) ident: String,
    pub(crate) realname: String,
    /// Set when the user edited the field, also when the text is empty.
    /// An untouched field is not saved.
    pub(crate) nick_edited: bool,
    pub(crate) ident_edited: bool,
    pub(crate) realname_edited: bool,
}

/// The identity drafts, one for each account session and network. The
/// server does not return ident and real name, so a draft is the only
/// copy of them on this device.
#[derive(Default)]
pub(crate) struct IdentityDrafts {
    drafts: HashMap<(String, String), IdentityDraft>,
}

impl IdentityDrafts {
    /// Keeps `draft` for `network`. A nick the user did not edit, or one
    /// equal to `current_nick`, is no edit, so it is not kept: the server
    /// value stays the source, also when it changed while the form was open.
    pub(crate) fn store(
        &mut self,
        session: &str,
        network: &str,
        mut draft: IdentityDraft,
        current_nick: Option<&str>,
    ) {
        if network.is_empty() {
            return;
        }
        if !draft.nick_edited || current_nick == Some(draft.nick.as_str()) {
            draft.nick.clear();
            draft.nick_edited = false;
        }
        self.drafts
            .insert((session.to_string(), network.to_string()), draft);
    }

    /// The draft of `network`, or an empty one.
    pub(crate) fn get(&self, session: &str, network: &str) -> IdentityDraft {
        self.drafts
            .get(&(session.to_string(), network.to_string()))
            .cloned()
            .unwrap_or_default()
    }
}

/// A network load changes the form only while the form still shows that
/// network.
pub(crate) fn identity_load_applies(shown_network: &str, loaded_network: &str) -> bool {
    !loaded_network.is_empty() && shown_network == loaded_network
}

/// The nick the server reports fills the form only when the draft has no
/// nick and the user typed none.
pub(crate) fn identity_server_nick_applies(draft: &IdentityDraft, form_nick: &str) -> bool {
    draft.nick.is_empty() && !draft.nick_edited && form_nick.is_empty()
}

struct SettingsState {
    /// The identity form drafts of each network.
    identity_drafts: IdentityDrafts,
    /// Channels where Denoise was turned on or off, in Grappa's key
    /// spelling (`muted_key`); the rest follow their size. Kept in
    /// `settings.json`.
    presence_pins: std::collections::BTreeMap<String, PresencePref>,
    /// Pins whose upload to Grappa isn't confirmed yet.
    presence_unsynced: std::collections::BTreeSet<String>,
    /// When this device muted each conversation (unix seconds, Grappa's key
    /// spelling): Grappa stores no "muted at", only the end of the mute.
    /// Kept in `settings.json`.
    mute_since: std::collections::BTreeMap<String, i64>,
    /// The account's command aliases, shared with the compose box.
    aliases: AliasBook,
    /// The account's default ban form (`ban_mask_form`), as the server last
    /// reported or accepted it; `None` until read, or when the read failed
    /// (the next `/kb` reads it again, and `host` applies if that fails).
    ban_type: Option<cordiale_core::ban::BanType>,
    /// Display copy of the account-wide auto-away delay; `None` until the
    /// server announces it. Grappa applies the value itself.
    auto_away_debounce: Option<AutoAwayDebounce>,
    /// Display copy of the remembered QUIT/PART text: outer `None` until
    /// announced, inner `None` for `null` (the server's own fallback).
    quit_part_reason: Option<Option<String>>,
    /// Display copy of the auto-away text, same shape as `quit_part_reason`
    /// (inner `None`: the server keeps its built-in text).
    auto_away_reason: Option<Option<String>>,
    /// Display copy of the auto-away nick suffix (protocol v32), same
    /// shape; inner `None` means the rename is off. Never combined with
    /// the nick: the actual nick comes from the nick events alone.
    away_nick_suffix: Option<Option<String>>,
    /// The network the self-service Identity/Ignores/Perform/Notify
    /// sections currently act on.
    settings_network: Option<String>,
    /// The load generation of the last network selection, for the
    /// On-Connect Commands form.
    perform_generation: i32,
    /// The On-Connect Commands text that the server did not confirm.
    perform_drafts: PerformDrafts,
    /// The ignore rules of each network the user opened a window on, as
    /// Grappa last reported them; the nick context menu reads it.
    window_ignores: HashMap<String, Vec<IgnoreEntry>>,
    /// The profile fields as Grappa last reported them, for each session
    /// and network; a save sends only what differs from these.
    profile_baselines: HashMap<ProfileSource, ProfileFields>,
    /// The DCC auto-accept values that the server confirmed.
    dcc_auto_accept: DccAutoAccept,
    /// Upload limits from the latest `server_settings_changed`, shown read
    /// only in Settings (Cordiale doesn't upload files yet).
    upload_limits: Option<UploadLimits>,
    /// Resolved auto-away delay the server applies when the subject set no
    /// value (protocol 39): seconds, `0` = off, `None` = not announced.
    server_auto_away_default: Option<u64>,
    /// Last push-notification map read from Grappa; edits overlay the
    /// toggles Cordiale shows and send the whole map back.
    notification_prefs: Option<serde_json::Map<String, Value>>,
    /// Preference session of the signed-in account, set at sign-in. A
    /// notification reply applies only while this session is current.
    prefs_session: u64,
    /// Last announced web-client bundle `(hash, version)`, only to log a
    /// change once; it names Cicchetto's build, not this app.
    web_bundle: Option<(String, Option<String>)>,
    /// The keyword patterns of the last accepted `watchlist` reply. Cleared
    /// on disconnect or relaunch; a reconnect asks for the list again.
    watch_patterns: Vec<String>,
    /// The `watchlist` requests that wait for a reply.
    watchlist: WatchlistRequests,
    /// Current app theme, kept here too (not just in Slint's `theme`
    /// property) so message-rendering helpers running on this thread can
    /// pick a legible color without an extra hop to the UI thread.
    theme: Theme,
    /// Color themes offered in Settings > Themes: Grappa's gallery when the
    /// server has one, the built-in copies otherwise.
    theme_choices: Vec<ThemeChoice>,
    /// The account's day and night themes on Grappa, when one is in use.
    theme_pair: Option<(ThemeChoice, Option<ThemeChoice>)>,
    /// Whether the OS is in dark mode, which picks the night theme.
    system_dark: bool,
    /// Whether the window is in the foreground, as last reported by the UI
    /// thread. Kept across sign-outs so the next session starts right.
    foreground: bool,
}

struct NetworkState {
    /// Network slug -> Grappa's own integer `network_id`, read from
    /// `boot.networks`. WS commands like `/links` need the integer id,
    /// never the slug — see `docs/protocol-notes.md` §4ter for why this
    /// isn't just string-vs-int bikeshedding: the server hard-rejects a
    /// non-integer `network_id` (`is_integer/1` guard), no slug fallback.
    network_ids: HashMap<String, i64>,
    /// Last server-confirmed IRC connection state per network. This is
    /// separate from the Phoenix socket's reconnect state and is refreshed
    /// from `/networks` after a `connection_state_changed` push.
    network_connection_states: HashMap<String, NetworkConnectionSnapshot>,
    /// Networks whose upstream IRC connect attempt is in flight, per the last
    /// live `connection_progress`. Shown as a transient sidebar badge only;
    /// cleared by `connected` and whenever the Phoenix socket drops, since
    /// the event is never replayed and a missed `connected` would otherwise
    /// leave the badge stuck.
    connecting_networks: std::collections::HashSet<String>,
    /// Current IRC nick for each network, seeded from `/boot.networks` and
    /// replaced by `own_nick_changed` on the matching network only.
    own_nicks: HashMap<String, String>,
    /// Last server-confirmed self away state, kept independently per network
    /// so a late away ACK cannot reset other per-network or message state.
    away_states: HashMap<String, AwayStatus>,
    /// Last server-confirmed services identity for each network. Snapshot and
    /// live `session_identity_changed` events share this same replacement
    /// path; `identified` remains authoritative when `account` is `None`.
    session_identities: HashMap<String, SessionIdentity>,
    /// Last complete IRC ISUPPORT snapshot for each known network. Live and
    /// replayed `isupport_changed` events replace only their own network.
    isupport_by_network: HashMap<String, IsupportState>,
    /// Ordered set of active IRC user modes for each known network. Live and
    /// replayed `umode_changed` snapshots replace only their own network.
    user_modes_by_network: HashMap<String, Vec<String>>,
    /// Ordered set of IRC user modes advertised as supported by each known
    /// network. This is intentionally separate from the active modes above;
    /// live and replayed `supported_umodes_changed` snapshots replace only
    /// their own network.
    supported_user_modes_by_network: HashMap<String, Vec<String>>,
    /// Network whose user modes are on screen (bare `/umode`).
    umode_view_network: Option<String>,
    /// Presence watchlist nicks per network ID, replaced whole by every
    /// `notify_list` snapshot (sent after join and after each change).
    notify_lists: HashMap<i64, Vec<String>>,
    /// Set by the first `notify_list` snapshot of the session: before it,
    /// an empty watchlist is unknown, not empty.
    notify_lists_received: bool,
    /// Watched-nick presence per network ID, keyed by ASCII-folded nick.
    /// A nick missing here reads as `unknown`.
    presence_by_network: HashMap<i64, HashMap<String, Presence>>,
    /// Last standalone away message (301) per `(network, folded peer)`,
    /// shown above that peer's private window until dismissed.
    peer_away: HashMap<(String, String), String>,
}

struct TranscriptState {
    /// Channels to backfill after a reconnect, with the highest message id
    /// they held when the socket dropped (live rows arriving after the
    /// rejoin must not move the anchor). Drained one channel at a time.
    catch_up_anchors: std::collections::BTreeMap<(String, String), i64>,
    /// Failed tries so far of a channel's catch-up (temporary REST errors).
    catch_up_attempts: std::collections::BTreeMap<(String, String), u32>,
    /// Keyed by `(network, channel)`; holds messages already rendered for
    /// that channel so switching channels doesn't lose history.
    messages: MessagesByChannel,
    /// Keyed by `(network, channel)`; an unsent compose draft per channel,
    /// mirroring Cicchetto's own per-channel drafts (confirmed by the
    /// Grappa/Cicchetto maintainer) so switching channels doesn't lose or
    /// leak what's half-typed.
    drafts: HashMap<(String, String), String>,
    /// Keyed by `(network, channel)`; the lines that were not sent, oldest
    /// first, see `unsent`.
    unsent: HashMap<(String, String), VecDeque<unsent::Unsent>>,
    /// Keyed by `(network, channel)`; the channel topic, as pushed on the
    /// channel's Phoenix topic — see `handle_frame`.
    topics: HashMap<(String, String), String>,
    /// Keyed by `(network, channel)`; the last complete channel-mode
    /// snapshot received on the Phoenix channel topic.
    channel_modes: HashMap<(String, String), ChannelModes>,
    /// Keyed by `(network, channel)`; the member list seeded by
    /// `members_seeded` on the channel's Phoenix topic, then kept current
    /// from join/part/quit/nick frames.
    members: MembersByChannel,
    /// Keyed by `(network, channel)`; joins, departures and nick changes
    /// observed since login, for the Reply presence check.
    presence_log: HashMap<(String, String), reply_presence::PresenceLog>,
    /// Keyed by `(network, channel)`; the pending Reply of that channel's
    /// draft, kept apart from the draft text.
    reply_contexts: HashMap<(String, String), reply_presence::ReplyContext>,
    /// Full replacement from `query_windows_list`; query rows live beside
    /// channel rows while retaining their own window identity.
    query_windows: Vec<QueryWindow>,
    /// Own-nick DMs can precede the authoritative query snapshot that Grappa
    /// emits after opening a sender's query. Hold only a small FIFO until that
    /// snapshot either confirms the query or proves it should be discarded.
    pending_own_nick_dms: VecDeque<PendingOwnNickDm>,
    /// `(network, nick, asked at, origin window)` of a query asked for by a
    /// rename row, to select once a `query_windows_list` snapshot lists it.
    /// It expires, so a refused open does not select a later window. It also
    /// ends if the open window is no longer the origin one.
    pending_query_focus: Option<(String, String, std::time::Instant, (String, String))>,
    /// Query topics whose Phoenix join was acknowledged successfully. Keys
    /// use the same network + ASCII-folded target identity as the snapshot.
    query_joined: std::collections::HashSet<(String, String)>,
    /// Query topics whose join and initial/refresh history load both
    /// completed; only these are ready for sending, like Cicchetto.
    query_ready: std::collections::HashSet<(String, String)>,
    /// Queries that received a buffered first DM before their initial history
    /// fetch; the join-ACK path must load the full tail, not just `after` the
    /// buffered message ID.
    query_full_history_required: std::collections::HashSet<(String, String)>,
    /// Windows whose history was paged back to its very first message.
    history_start_reached: std::collections::HashSet<(String, String)>,
    /// `?before=` cursors already fetched per window: the same page is
    /// never asked for twice.
    history_cursors_fetched: std::collections::HashSet<((String, String), i64)>,
    /// History requests the server refused with HTTP 400, never sent again
    /// by the same identity.
    history_rejections: HistoryRejections,
    /// Query keys removed/renamed by a later full snapshot. Since Grappa
    /// shares the channel-shaped Phoenix topic for channels and queries,
    /// remember these identities so their late frames are ignored without
    /// swallowing ordinary channel traffic.
    stale_query_topics: std::collections::HashSet<(String, String)>,
    /// Per query window, how far back its history was loaded; used to page
    /// the windows folded into a followed DM one by one.
    query_history_sources: HashMap<(String, String), HistorySource>,
    /// Client-side view over DM windows whose peer changed nick, built only
    /// from observed `nick_change` events and dropped at every sign-in.
    query_peer_links: Vec<QueryPeerLink>,
}

struct SessionState {
    client: Option<GrappaClient>,
    token: Option<String>,
    guest_session: bool,
    /// The subject label of the realtime topics (`grappa:user:<label>`):
    /// the account name, or `visitor:<id>` for a guest.
    identifier: Option<String>,
    /// The name typed at sign-in, which keys the remembered profile.
    login_identifier: Option<String>,
    session: Option<SessionHandle>,
    /// The session lost its socket and has not joined again yet.
    socket_down: bool,
    /// Counts the losses of the socket, for the destination of an attachment.
    link_epoch: u64,
    /// The destination of an attachment that the UI thread knows.
    published_attach_target: Option<AttachTarget>,
    /// The user-topic commands that wait for a reply.
    command_requests: CommandRequests,
    joined_topics: std::collections::HashSet<String>,
    /// The server's `protocol_version`, from `/api/config` at sign-in and
    /// again from the user-topic join reply. `None` until known; see
    /// `rename_inference_applies`.
    server_protocol_version: Option<u32>,
    /// How the open chat pane's update asks the worker for a rebuild
    /// (`WorkerCommand::RebuildChat`), and how an Admin read sends back its
    /// answer (`WorkerCommand::AdminLoaded`); `None` until the worker runs.
    chat_rebuild_tx: Option<mpsc::UnboundedSender<WorkerCommand>>,
    /// Own-nick listener topics become usable only after a successful
    /// Phoenix join reply. Keys are canonical topic strings.
    own_listener_ready: std::collections::HashSet<String>,
    /// Set to stop the videos being shrunk for the session that ends (see
    /// `cancel_video_shrinks`).
    shrink_cancel: std::sync::Arc<CancelFlag>,
    /// The avatar upload of the Settings network that can still apply.
    avatar_upload: PendingImage,
    /// The number of avatar uploads that changed the profile form. A load
    /// compares it to know that its avatar flag is old.
    avatar_revision: Arc<AtomicU64>,
    /// The wallpaper upload of the theme editor that can still apply.
    wallpaper_upload: PendingImage,
    /// A sign-in waiting for its second factor (issue #118).
    pending_totp: Option<PendingTotp>,
    /// The number of the session in Settings > Security (see
    /// `next_security_session`); zero while signed out.
    security_session: i32,
    /// The token confirming a TOTP enrolment started in Settings.
    totp_enrollment: Option<String>,
    /// The token proving the passwordless recovery codes were shown
    /// (valid ten minutes). A credential: never logged nor on screen.
    passwordless_recovery_token: Option<String>,
}

struct WindowState {
    /// Cicchetto's `windowStateByChannel` projection for supported lifecycle
    /// transitions.
    window_states: HashMap<(String, String), ChannelWindowState>,
    /// Nullable failure metadata is retained like Cicchetto but not shown in
    /// the channel row.
    window_failures: HashMap<(String, String), WindowFailure>,
    /// Nullable kick metadata is retained like Cicchetto but not shown in
    /// the channel row.
    window_kicks: HashMap<(String, String), WindowKick>,
    /// Invitation markers are cleared by terminal window transitions. The
    /// marker is kept separately from the state enum so the banner can retain
    /// the server-provided inviter while the sidebar only needs the state.
    invited_by: HashMap<(String, String), String>,
    /// Server-authoritative counts from `window_counts` and `/me.unread_counts`.
    /// Mentions remain separate so the existing highlight badge is preserved.
    window_mentions: HashMap<WindowCountsKey, u64>,
    window_messages: HashMap<WindowCountsKey, u64>,
    /// Last server-confirmed read message ID per canonical channel-shaped
    /// window key. The network is preserved and only the channel segment is
    /// ASCII-folded, matching Cicchetto's channel key.
    read_cursors: HashMap<(String, String), i64>,
    /// Cursor updates that the server has not confirmed. A failed POST stays
    /// here and a later flush sends it again. Shared with the send tasks.
    read_cursor_sync: Arc<Mutex<read_cursor_sync::ReadCursorSync>>,
    /// The read cursor of the open channel as it was when the channel
    /// opened, before the window read it. The unread divider reads it; no
    /// other rule does.
    unread_baseline: Option<((String, String), i64)>,
    /// The window with unread messages that its pane has not placed yet. No
    /// read cursor of that window moves.
    unread_hold: Option<unread_divider::UnreadHold>,
    /// The token of the latest window that opened.
    unread_hold_token: i32,
    /// Account-wide unread badge from `/me` or the latest read-cursor push.
    badge_count: u64,
    /// Network slug -> whether its channel list is expanded in the sidebar.
    /// Missing entries default to expanded (see `network_groups_data`).
    expanded_networks: HashMap<String, bool>,
    /// `(network, channel, label)` from the last bootstrap, kept around so
    /// `ToggleNetwork` can rebuild the sidebar model without re-fetching.
    channel_entries: Vec<(String, String, String)>,
    /// Channel topics owned by the latest authoritative `/boot` snapshot.
    /// This stays separate because `joined_topics` also includes query and
    /// own-nick listeners that may share the same channel-shaped topic.
    channel_topics: std::collections::HashSet<String>,
    /// Channel-selection MRU, used when a dismissed pseudo-window was open.
    recent_channels: Vec<(String, String)>,
    /// `current_channel` is the active window's `(network, target)` key;
    /// this flag disambiguates query topics from channel topics.
    current_query: bool,
    current_query_ready: bool,
    current_channel: Option<(String, String)>,
    /// A window request of the user that the UI still waits for.
    switch_unacknowledged: bool,
    /// Whether the connected chat pane is currently shown, and whether its
    /// ListView follows the newest row. Read state advances only in this case.
    chat_visible: bool,
    chat_follow_bottom: bool,
    /// Query windows whose E2E send path the client confirmed as active.
    /// A missing entry means legacy, clear text, lost or unknown, so the
    /// send button shows no lock.
    e2e_send_confirmed: std::collections::HashSet<(String, String)>,
}

struct WorkerState {
    /// Connection handles and session identity.
    conn: SessionState,
    /// Per-window message content, history paging and query-window bookkeeping.
    transcript: TranscriptState,
    /// Caches of account settings and local preferences.
    prefs: SettingsState,
    /// Screens and pending requests fed by slash commands and server pushes.
    panels: PanelState,
    /// Window lifecycle, counts and selection.
    windows: WindowState,
    /// Per-network caches keyed by network slug or id.
    networks: NetworkState,
    /// The home page's own state (subject, available networks, row
    /// errors, featured channels); its rows come from the snapshots above.
    home: home::HomeState,
    /// The active centered Services console, if one is open.
    service_console: Option<ServiceConsoleState>,
    /// Local status of E2E sends, fed by `e2e_send_dropped` pushes.
    e2e_sends: cordiale_core::e2e_pacing::SendBook,
    /// The E2E engines of the session and the locked query entries.
    e2e: E2eRuntime,
}

/// Maximum number of replies the Services console shows and remembers.
const SERVICE_CONSOLE_LINE_LIMIT: usize = 500;

/// One open Services console. `since_id` is captured before the help
/// request, so old or delayed scrollback does not appear as a new reply.
///
/// `lines` holds at most `SERVICE_CONSOLE_LINE_LIMIT` replies with their
/// message IDs, and it is the only deduplication state. When a reply leaves
/// this window, `since_id` rises to its ID. The console then rejects each
/// reply at or below that ID, also a late reply that it never showed.
struct ServiceConsoleState {
    network: String,
    service: String,
    since_id: Option<i64>,
    lines: VecDeque<(i64, String)>,
}

impl ServiceConsoleState {
    fn new(network: String, service: String, since_id: Option<i64>) -> Self {
        Self {
            network,
            service,
            since_id,
            lines: VecDeque::new(),
        }
    }
}

/// Number of commands the Services console remembers.
const SERVICE_HISTORY_LIMIT: usize = cordiale_core::input_history_store::INPUT_HISTORY_LIMIT;

/// Words that mark a service command as one that carries a secret.
const SERVICE_SECRET_WORDS: &[&str] = &[
    "identify",
    "id",
    "login",
    "logon",
    "auth",
    "authenticate",
    "password",
    "pass",
    "passwd",
    "register",
    "recover",
    "resetpass",
    "sendpass",
    "confirm",
    "verify",
    "group",
    "ghost",
    "regain",
    "release",
    "oper",
];

thread_local! {
    /// The command history of the open Services console (UI thread only).
    /// The device keeps a copy per account, network and service. Nothing
    /// writes it to a log.
    static SERVICE_HISTORY: RefCell<ServiceCommandHistory> =
        RefCell::new(ServiceCommandHistory::default());
}

/// Short command history of one open Services console.
#[derive(Default)]
struct ServiceCommandHistory {
    entries: Vec<String>,
    cursor: Option<usize>,
    draft: String,
    /// The account, network and service of the saved copy. `None` keeps the
    /// history in memory only.
    scope: Option<(
        cordiale_core::input_history_store::InputHistoryWriter,
        String,
        String,
        String,
    )>,
}

/// The name under which the saved history of a Services console is kept.
fn service_history_channel(service: &str) -> String {
    format!("service:{}", service.to_ascii_lowercase())
}

/// Removes the saved Services console history of `account` and clears the
/// open console history.
pub(crate) fn forget_service_history(account: &str) {
    SERVICE_HISTORY.with(|history| history.borrow_mut().clear());
    if let Some(writer) = input_history::shared_writer() {
        writer.forget_account(account);
    }
}

/// True when the command can carry a password or another secret.
fn service_command_has_secret(command: &str) -> bool {
    command.split_whitespace().any(|word| {
        let word = word.trim_start_matches('/').to_ascii_lowercase();
        SERVICE_SECRET_WORDS.contains(&word.as_str())
    })
}

impl ServiceCommandHistory {
    /// Stores one accepted command. A command with a secret is dropped.
    /// An active history walk and its saved draft stay as they are: the
    /// walk ends by itself when the input stops showing the selected command.
    fn record(&mut self, command: &str) {
        let command = command.trim();
        if command.is_empty() || service_command_has_secret(command) {
            return;
        }
        if self.entries.last().map(String::as_str) == Some(command) {
            return;
        }
        self.entries.push(command.to_string());
        if self.entries.len() > SERVICE_HISTORY_LIMIT {
            self.entries.remove(0);
            // The entries moved one place: keep the cursor on the same entry.
            self.cursor = self.cursor.and_then(|cursor| cursor.checked_sub(1));
        }
        self.save();
    }

    /// Starts the history of a console: loads the saved entries of the
    /// account, the network and the service.
    fn open(&mut self, account: &str, network: &str, service: &str) {
        *self = Self::default();
        if let Some(writer) = input_history::shared_writer() {
            self.open_with(writer, account, network, service);
        }
    }

    fn open_with(
        &mut self,
        writer: cordiale_core::input_history_store::InputHistoryWriter,
        account: &str,
        network: &str,
        service: &str,
    ) {
        *self = Self::default();
        if account.is_empty() {
            return;
        }
        let channel = service_history_channel(service);
        match writer.entries(account, network, &channel) {
            Ok(entries) => {
                self.entries = entries;
                self.scope = Some((writer, account.to_string(), network.to_string(), channel));
            }
            // This console stays in memory, so the saved list is not replaced.
            Err(error) => persistence::log_line(&format!("service history not read: {error}")),
        }
    }

    /// Saves the entries of this console on the device.
    fn save(&self) {
        let Some((writer, account, network, channel)) = &self.scope else {
            return;
        };
        writer.replace_list(account, network, channel, &self.entries);
    }

    /// Forgets the stored commands and the draft.
    fn clear(&mut self) {
        *self = Self::default();
    }

    /// Ends the walk when the input no longer shows the selected command:
    /// the user edited it, so the text in the input is the new draft.
    fn sync_with_input(&mut self, current: &str) {
        if let Some(cursor) = self.cursor {
            if self.entries.get(cursor).map(String::as_str) != Some(current) {
                self.cursor = None;
            }
        }
    }

    /// Moves to the next older command. `current` is the text in the input.
    fn older(&mut self, current: &str) -> Option<String> {
        self.sync_with_input(current);
        if self.entries.is_empty() {
            return None;
        }
        let index = match self.cursor {
            None => {
                self.draft = current.to_string();
                self.entries.len() - 1
            }
            Some(index) => index.saturating_sub(1),
        };
        self.cursor = Some(index);
        Some(self.entries[index].clone())
    }

    /// Moves to the next newer command, then back to the saved draft.
    fn newer(&mut self, current: &str) -> Option<String> {
        self.sync_with_input(current);
        let index = self.cursor?;
        if index + 1 < self.entries.len() {
            self.cursor = Some(index + 1);
            Some(self.entries[index + 1].clone())
        } else {
            self.cursor = None;
            Some(std::mem::take(&mut self.draft))
        }
    }
}

impl WorkerState {
    fn new() -> Self {
        let settings = persistence::load_settings().unwrap_or_default();
        WorkerState {
            conn: SessionState {
                client: None,
                token: None,
                guest_session: false,
                identifier: None,
                login_identifier: None,
                session: None,
                socket_down: false,
                link_epoch: 0,
                published_attach_target: None,
                command_requests: CommandRequests::default(),
                joined_topics: std::collections::HashSet::new(),
                server_protocol_version: None,
                chat_rebuild_tx: None,
                own_listener_ready: std::collections::HashSet::new(),
                shrink_cancel: new_session_cancel(),
                avatar_upload: PendingImage::default(),
                avatar_revision: Arc::default(),
                wallpaper_upload: PendingImage::default(),
                pending_totp: None,
                security_session: 0,
                totp_enrollment: None,
                passwordless_recovery_token: None,
            },
            transcript: TranscriptState {
                catch_up_anchors: std::collections::BTreeMap::new(),
                catch_up_attempts: std::collections::BTreeMap::new(),
                messages: HashMap::new(),
                drafts: HashMap::new(),
                unsent: HashMap::new(),
                topics: HashMap::new(),
                channel_modes: HashMap::new(),
                members: HashMap::new(),
                presence_log: HashMap::new(),
                reply_contexts: HashMap::new(),
                query_windows: Vec::new(),
                pending_own_nick_dms: VecDeque::new(),
                pending_query_focus: None,
                query_joined: std::collections::HashSet::new(),
                query_ready: std::collections::HashSet::new(),
                query_full_history_required: std::collections::HashSet::new(),
                history_start_reached: std::collections::HashSet::new(),
                history_cursors_fetched: std::collections::HashSet::new(),
                history_rejections: HistoryRejections::default(),
                stale_query_topics: std::collections::HashSet::new(),
                query_history_sources: HashMap::new(),
                query_peer_links: Vec::new(),
            },
            prefs: SettingsState {
                identity_drafts: IdentityDrafts::default(),
                presence_pins: settings.presence_pins,
                presence_unsynced: settings.presence_unsynced,
                mute_since: settings.mute_since,
                aliases: AliasBook::default(),
                ban_type: None,
                auto_away_debounce: None,
                quit_part_reason: None,
                auto_away_reason: None,
                away_nick_suffix: None,
                settings_network: None,
                perform_generation: 0,
                perform_drafts: PerformDrafts::default(),
                window_ignores: HashMap::new(),
                profile_baselines: HashMap::new(),
                upload_limits: None,
                server_auto_away_default: None,
                notification_prefs: None,
                prefs_session: 0,
                web_bundle: None,
                dcc_auto_accept: DccAutoAccept::default(),
                watch_patterns: Vec::new(),
                watchlist: WatchlistRequests::default(),
                theme: settings.theme,
                theme_choices: builtin_theme_choices(),
                theme_pair: None,
                system_dark: false,
                foreground: false,
            },
            panels: PanelState {
                admin_events: Vec::new(),
                admin_settings: None,
                admin_uploads: None,
                admin_network_count_for: None,
                admin_loads: AdminLoads::default(),
                pending_kickbans: HashMap::new(),
                expired_kickbans: HashSet::new(),
                dropped_kickbans: Vec::new(),
                recover_panel: None,
                reply_view: None,
                whois_card: None,
                side_whois: SideWhois::default(),
                lusers_requested: std::collections::HashSet::new(),
                links_requested: std::collections::HashSet::new(),
                directory: None,
                dcc_offers: Vec::new(),
                archive: None,
                mentions_bundles: HashMap::new(),
                mention_jumps: HashMap::new(),
                offline_mentions: HashMap::new(),
            },
            windows: WindowState {
                window_states: HashMap::new(),
                window_failures: HashMap::new(),
                window_kicks: HashMap::new(),
                invited_by: HashMap::new(),
                window_mentions: HashMap::new(),
                window_messages: HashMap::new(),
                read_cursors: HashMap::new(),
                read_cursor_sync: Arc::default(),
                unread_baseline: None,
                unread_hold: None,
                unread_hold_token: 0,
                badge_count: 0,
                expanded_networks: HashMap::new(),
                channel_entries: Vec::new(),
                channel_topics: std::collections::HashSet::new(),
                recent_channels: Vec::new(),
                current_query: false,
                current_query_ready: false,
                current_channel: None,
                switch_unacknowledged: false,
                chat_visible: false,
                chat_follow_bottom: true,
                e2e_send_confirmed: std::collections::HashSet::new(),
            },
            networks: NetworkState {
                network_ids: HashMap::new(),
                network_connection_states: HashMap::new(),
                connecting_networks: std::collections::HashSet::new(),
                own_nicks: HashMap::new(),
                away_states: HashMap::new(),
                session_identities: HashMap::new(),
                isupport_by_network: HashMap::new(),
                user_modes_by_network: HashMap::new(),
                supported_user_modes_by_network: HashMap::new(),
                umode_view_network: None,
                notify_lists: HashMap::new(),
                notify_lists_received: false,
                presence_by_network: HashMap::new(),
                peer_away: HashMap::new(),
            },
            home: home::HomeState::default(),
            service_console: None,
            e2e_sends: cordiale_core::e2e_pacing::SendBook::new(),
            e2e: E2eRuntime::default(),
        }
    }

    /// Whether `key`'s transcript hides join/part/quit/nick-change/mode
    /// lines: the channel's own choice, else its size.
    fn denoise_active(&self, key: &(String, String)) -> bool {
        let pref = self
            .prefs
            .presence_pins
            .get(&muted_key(&key.0, &key.1))
            .copied();
        presence_hidden(pref, self.transcript.members.get(key).map(Vec::len))
    }

    /// Whether a line arriving live belongs in `key`'s open transcript.
    fn transcript_shows(&self, key: &(String, String), line: &RenderedMessage) -> bool {
        !(line.presence_noise && self.denoise_active(key))
    }
}

/// The single background worker: owns the tokio runtime, the REST client,
/// and the realtime session for the whole app lifetime. Multiplexes UI
/// commands and realtime session events with `tokio::select!`; when there's
/// no session yet, the event branch parks on `std::future::pending()` so it
/// never fires.
async fn run_worker(
    mut commands: mpsc::UnboundedReceiver<WorkerCommand>,
    worker_self: mpsc::UnboundedSender<WorkerCommand>,
    ui: slint::Weak<AppWindow>,
    shrink_notices: Arc<Mutex<ShrinkNoticeTracker>>,
    alias_book: AliasBook,
) {
    let mut state = WorkerState::new();
    state.prefs.aliases = alias_book;
    state.conn.chat_rebuild_tx = Some(worker_self.clone());
    let radio_events = worker_self.clone();
    let radio = player::RadioPlayer::spawn(move |generation, event| {
        let _ = radio_events.send(WorkerCommand::RadioEvent(generation, event));
    });
    let volume = persistence::load_settings()
        .unwrap_or_default()
        .radio_volume;
    radio.set_volume(audio_output::radio_gain(volume));
    let mut radio_state = RadioState::default();
    let mut session_events: Option<mpsc::UnboundedReceiver<SessionEvent>> = None;
    let tick_tx = worker_self.clone();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(E2E_TICK);
        loop {
            timer.tick().await;
            if tick_tx.send(WorkerCommand::E2eTick).is_err() {
                return;
            }
        }
    });

    let mut shown_unsent = false;
    loop {
        // A window switch, a failure or a restore changes the notice.
        let held = unsent::held_in_open_window(&state);
        if held != shown_unsent {
            shown_unsent = held;
            let _ = ui.upgrade_in_event_loop(move |ui| ui.set_unsent_message_held(held));
        }
        let next_event = async {
            match &mut session_events {
                Some(rx) => rx.recv().await,
                None => std::future::pending().await,
            }
        };
        // Any event can change the active query or its WHOIS details.
        sync_side_whois(&mut state, &ui);
        publish_attach_target(&mut state, &ui);
        // Last, so a command outcome is the newest status of the event.
        report_command_notices(&mut state, &ui);
        let command_due = state.conn.command_requests.next_deadline();
        let command_timeout = async move {
            match command_due {
                Some(due) => tokio::time::sleep_until(due.into()).await,
                None => std::future::pending().await,
            }
        };
        let lookup_due = frames::next_kickban_deadline(&state);
        let next_lookup_deadline = async move {
            match lookup_due {
                Some(due) => tokio::time::sleep_until(due.into()).await,
                None => std::future::pending().await,
            }
        };

        let side_whois_due = state.panels.side_whois.next_deadline();
        let side_whois_timeout = async move {
            match side_whois_due {
                Some(due) => tokio::time::sleep_until(due.into()).await,
                None => std::future::pending().await,
            }
        };

        let watchlist_deadline = state.prefs.watchlist.next_deadline();
        let watchlist_timeout = async move {
            match watchlist_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            () = watchlist_timeout => {
                expire_watchlist_requests(&mut state, &ui, std::time::Instant::now());
            }
            () = command_timeout => {
                state.conn.command_requests.expire(std::time::Instant::now());
            }
            () = side_whois_timeout => {
                state.panels.side_whois.expire(std::time::Instant::now());
            }
            _ = next_lookup_deadline => {
                frames::expire_kickban_lookups(&mut state, &ui, std::time::Instant::now());
            }
            command = commands.recv() => {
                match command {
                    None => return,
                    Some(WorkerCommand::Connect { server_url, identifier, credential }) => {
                        handle_connect(
                            &mut state,
                            &mut session_events,
                            &ui,
                            server_url,
                            identifier,
                            credential,
                        )
                        .await;
                        if let Some(network) = state.prefs.settings_network.clone() {
                            let ui_for_network = ui.clone();
                            let loaded_network = network.clone();
                            let _ = ui_for_network.upgrade_in_event_loop(move |ui| {
                                ui.set_settings_network(network.into());
                            });
                            push_notify_nicks(&state, &ui);
                            load_identity_settings(&mut state, &ui, &loaded_network).await;
                            handle_settings_network_refresh(&mut state, &ui).await;
                        }
                    }
                    Some(WorkerCommand::TotpVerify(code)) => {
                        handle_totp_verify(&mut state, &mut session_events, &ui, code).await;
                        if let Some(network) = state.prefs.settings_network.clone() {
                            let ui_for_network = ui.clone();
                            let loaded_network = network.clone();
                            let _ = ui_for_network.upgrade_in_event_loop(move |ui| {
                                ui.set_settings_network(network.into());
                            });
                            push_notify_nicks(&state, &ui);
                            load_identity_settings(&mut state, &ui, &loaded_network).await;
                            handle_settings_network_refresh(&mut state, &ui).await;
                        }
                    }
                    Some(WorkerCommand::ShareConsume { server_url, input }) => {
                        handle_share_consume(
                            &mut state,
                            &mut session_events,
                            &ui,
                            server_url,
                            input,
                        )
                        .await;
                        if let Some(network) = state.prefs.settings_network.clone() {
                            let ui_for_network = ui.clone();
                            let loaded_network = network.clone();
                            let _ = ui_for_network.upgrade_in_event_loop(move |ui| {
                                ui.set_settings_network(network.into());
                            });
                            push_notify_nicks(&state, &ui);
                            load_identity_settings(&mut state, &ui, &loaded_network).await;
                            handle_settings_network_refresh(&mut state, &ui).await;
                        }
                    }
                    Some(WorkerCommand::RecoverySignIn {
                        server_url,
                        identifier,
                        code,
                    }) => {
                        handle_recovery_sign_in(
                            &mut state,
                            &mut session_events,
                            &ui,
                            server_url,
                            identifier,
                            code,
                        )
                        .await;
                        if let Some(network) = state.prefs.settings_network.clone() {
                            let ui_for_network = ui.clone();
                            let loaded_network = network.clone();
                            let _ = ui_for_network.upgrade_in_event_loop(move |ui| {
                                ui.set_settings_network(network.into());
                            });
                            push_notify_nicks(&state, &ui);
                            load_identity_settings(&mut state, &ui, &loaded_network).await;
                            handle_settings_network_refresh(&mut state, &ui).await;
                        }
                    }
                    Some(WorkerCommand::SecurityShareMint) => {
                        handle_security_share_mint(&state, &ui).await;
                    }
                    Some(WorkerCommand::TotpCancel) => {
                        state.conn.pending_totp = None;
                        let _ = ui.upgrade_in_event_loop(|ui| {
                            ui.set_connecting(false);
                            ui.set_totp_code("".into());
                            ui.set_screen("connect".into());
                        });
                    }
                    Some(WorkerCommand::SecurityTotpRefresh) => {
                        handle_security_totp_refresh(&state, &ui).await;
                    }
                    Some(WorkerCommand::SecurityTotpStart(password)) => {
                        handle_security_totp_start(&mut state, &ui, password).await;
                    }
                    Some(WorkerCommand::SecurityTotpConfirm(code)) => {
                        handle_security_totp_confirm(&mut state, &ui, code).await;
                    }
                    Some(WorkerCommand::SecurityTotpDisable(password)) => {
                        handle_security_totp_disable(&state, &ui, password).await;
                    }
                    Some(WorkerCommand::SecurityTotpDone) => {
                        run_security_totp_done(&mut state, &ui);
                    }
                    Some(WorkerCommand::SecurityPasskeysRefresh) => {
                        handle_security_passkeys_refresh(&state, &ui).await;
                    }
                    Some(WorkerCommand::SecurityPasskeyDelete { id, password }) => {
                        handle_security_passkey_delete(&state, &ui, id, password).await;
                    }
                    Some(WorkerCommand::PasskeySignIn(request)) => {
                        handle_passkey_sign_in(&mut state, &mut session_events, &ui, request)
                            .await;
                        if let Some(network) = state.prefs.settings_network.clone() {
                            let ui_for_network = ui.clone();
                            let loaded_network = network.clone();
                            let _ = ui_for_network.upgrade_in_event_loop(move |ui| {
                                ui.set_settings_network(network.into());
                            });
                            push_notify_nicks(&state, &ui);
                            load_identity_settings(&mut state, &ui, &loaded_network).await;
                            handle_settings_network_refresh(&mut state, &ui).await;
                        }
                    }
                    Some(WorkerCommand::SecurityPasskeyAdd { name, password }) => {
                        let change = PasskeyChange::Add { name, password };
                        spawn_passkey_change(&state, &ui, &worker_self, change);
                    }
                    Some(WorkerCommand::SecurityPasskeyMode { mode, password }) => {
                        let change = PasskeyChange::Mode { mode, password };
                        spawn_passkey_change(&state, &ui, &worker_self, change);
                    }
                    Some(WorkerCommand::SecurityPasswordlessPrepare(password)) => {
                        handle_security_passwordless_prepare(&mut state, &ui, password).await;
                    }
                    Some(WorkerCommand::SecurityPasswordlessActivate) => {
                        // Kept until armed: a cancelled prompt can be tried again.
                        if let Some(recovery_token) = state.conn.passwordless_recovery_token.clone() {
                            let change = PasskeyChange::Passwordless { recovery_token };
                            spawn_passkey_change(&state, &ui, &worker_self, change);
                        }
                    }
                    Some(WorkerCommand::SecurityPasswordlessCancel) => {
                        state.conn.passwordless_recovery_token = None;
                        let _ = ui.upgrade_in_event_loop(|ui| {
                            ui.set_security_passwordless_codes(slint::ModelRc::default());
                            ui.set_security_passkey_error("".into());
                        });
                    }
                    Some(WorkerCommand::SelectChannel { network, channel }) => {
                        state.windows.switch_unacknowledged = true;
                        write_back_read_cursor(&mut state);
                        handle_select_channel(&mut state, &ui, network, channel).await;
                        acknowledge_window_switch(&mut state, &ui);
                    }
                    Some(WorkerCommand::ChatReadStateChanged {
                        visible,
                        follow_bottom,
                    }) => {
                        let was_visible_at_bottom =
                            state.windows.chat_visible && state.windows.chat_follow_bottom;
                        if was_visible_at_bottom && (!visible || !follow_bottom) {
                            mark_active_window_read(&mut state, &ui);
                        }
                        state.windows.chat_visible = visible;
                        state.windows.chat_follow_bottom = follow_bottom;
                        if visible && follow_bottom {
                            mark_active_window_read(&mut state, &ui);
                        }
                    }
                    Some(WorkerCommand::ChatRowVisible(id)) => {
                        unread_divider::mark_row_visible(&mut state, &ui, &id);
                    }
                    Some(WorkerCommand::ChatWindowPlaced { token, follow_bottom }) => {
                        unread_divider::window_placed(&mut state, &ui, token, follow_bottom);
                    }
                    Some(WorkerCommand::SelectNetwork(network)) => {
                        state.windows.switch_unacknowledged = true;
                        run_select_network(&mut state, &ui, network).await;
                        acknowledge_window_switch(&mut state, &ui);
                    }
                    Some(WorkerCommand::PartChannel { network, channel }) => {
                        handle_part_channel(&mut state, &ui, network, channel, None).await;
                    }
                    Some(WorkerCommand::SelectQuery { network, nick }) => {
                        state.windows.switch_unacknowledged = true;
                        write_back_read_cursor(&mut state);
                        handle_select_query(&mut state, &ui, network, nick).await;
                        acknowledge_window_switch(&mut state, &ui);
                    }
                    Some(WorkerCommand::CloseQuery { network, nick }) => {
                        if !close_locked_query(&mut state, &ui, &network, &nick) {
                            handle_close_query(&mut state, &network, &nick);
                        }
                    }
                    Some(WorkerCommand::ToggleCiphertextView { network, nick }) => {
                        e2e_runtime::toggle_ciphertext_view(&mut state, &ui, &network, &nick);
                    }
                    Some(WorkerCommand::E2eSas(step)) => {
                        handle_e2e_sas(&mut state, &ui, step);
                    }
                    Some(WorkerCommand::E2ePairOffer(accept)) => {
                        e2e_runtime::answer_pairing_offer(&mut state, &ui, accept).await;
                    }
                    Some(WorkerCommand::E2ePeerKey {
                        step,
                        network,
                        nick,
                        key,
                    }) => {
                        e2e_runtime::handle_e2e_peer_key(&mut state, &ui, step, network, nick, key);
                    }
                    Some(WorkerCommand::E2eRequestAction {
                        action,
                        network,
                        peer,
                        request_id,
                    }) => {
                        handle_e2e_request_action(
                            &mut state,
                            &ui,
                            action,
                            network,
                            peer,
                            request_id,
                        )
                        .await;
                    }
                    Some(WorkerCommand::DismissKickedChannel { network, channel }) => {
                        handle_dismiss_kicked_channel(&mut state, &ui, network, channel).await;
                    }
                    Some(WorkerCommand::DeclineInvite { network, channel }) => {
                        decline_invite(&state, &ui, &network, &channel).await;
                    }
                    Some(WorkerCommand::DismissRecover) => {
                        state.panels.recover_panel = None;
                        push_recover_panel(&state, &ui);
                    }
                    Some(WorkerCommand::DirectoryRefresh) => {
                        refresh_directory(&mut state, &ui).await;
                    }
                    Some(WorkerCommand::DirectoryLoadMore) => {
                        load_more_directory(&mut state, &ui).await;
                    }
                    Some(WorkerCommand::DirectorySort(sort)) => {
                        let sort = if sort == "name" { "name" } else { "users" };
                        if let Some(view) = state.panels.directory.as_mut() {
                            view.sort = sort;
                        }
                        load_directory(&mut state, &ui).await;
                    }
                    Some(WorkerCommand::DirectorySearch(query)) => {
                        if let Some(view) = state.panels.directory.as_mut() {
                            view.query = query.trim().to_string();
                        }
                        load_directory(&mut state, &ui).await;
                    }
                    Some(WorkerCommand::DirectoryClose) => {
                        close_directory(&mut state, &ui);
                    }
                    Some(WorkerCommand::DirectoryOpen(network)) => {
                        state.transcript.pending_query_focus = None;
                        run_directory_open(&mut state, &ui, network).await;
                    }
                    Some(WorkerCommand::DirectoryActivate(channel)) => {
                        directory_activate(&mut state, &ui, channel).await;
                    }
                    Some(WorkerCommand::DccOfferAnswer {
                        network,
                        offer_id,
                        accept,
                    }) => {
                        answer_dcc_offer(&state, &ui, &network, &offer_id, accept).await;
                    }
                    Some(WorkerCommand::ArchiveDelete(target)) => {
                        delete_archive_target(&mut state, &ui, &target).await;
                    }
                    Some(WorkerCommand::OpenLink(href)) => {
                        // The link of a file row of a locked window opens the
                        // decrypting viewer, never the browser.
                        if let Some(file) = state.e2e.file_for_link(&href) {
                            e2e_files::open_e2e_file(&state, &ui, file);
                        } else {
                            match cordiale_core::media::validated_url(&href) {
                                Ok(url) => {
                                    open_link(&state, &ui, url.to_string());
                                }
                                Err(refusal) => link_refused(&ui, refusal),
                            }
                        }
                    }
                    Some(WorkerCommand::OpenChannelLink { network, channel }) => {
                        channel_link_activate(&mut state, &ui, network, channel).await;
                    }
                    Some(WorkerCommand::RadioTune(key)) => {
                        tune_radio(&mut radio_state, &radio, &worker_self, &ui, &key);
                    }
                    Some(WorkerCommand::RadioStop) => {
                        radio.stop();
                        radio_state.stop();
                        push_radio_now(&ui, &radio_state);
                    }
                    Some(WorkerCommand::RadioVolume(volume)) => {
                        let percent = u8::try_from(volume.clamp(0, 100)).unwrap_or(100);
                        radio.set_volume(audio_output::radio_gain(percent));
                    }
                    Some(WorkerCommand::AudioOutputChanged) => {
                        radio.reopen_output();
                        notification_sound::reopen_output();
                        if let Some(media) = media_player::existing() {
                            media.reopen_output();
                        }
                    }
                    Some(WorkerCommand::RadioEvent(generation, event)) => {
                        handle_radio_event(&mut radio_state, &ui, generation, event);
                    }
                    Some(WorkerCommand::E2eTick) => {
                        tick_e2e_engines(&mut state, &ui).await;
                        tick_pairing(&mut state, &ui).await;
                    }
                    Some(WorkerCommand::RadioTrack { generation, track }) => {
                        if radio_state.apply_track(generation, track) {
                            push_radio_now(&ui, &radio_state);
                        }
                    }
                    Some(WorkerCommand::ArchiveClose) => {
                        state.panels.archive = None;
                    }
                    Some(WorkerCommand::CatchUpNext) => {
                        handle_catch_up_next(&mut state, &ui, &worker_self).await;
                    }
                    Some(WorkerCommand::UmodeToggle(letter)) => {
                        toggle_user_mode(&state, &letter);
                    }
                    Some(WorkerCommand::UmodeClose) => {
                        state.networks.umode_view_network = None;
                    }
                    Some(WorkerCommand::DismissPeerAway) => {
                        if let Some(key) = current_peer_away_key(&state) {
                            state.networks.peer_away.remove(&key);
                        }
                        push_peer_away_banner(&state, &ui);
                    }
                    Some(WorkerCommand::ToggleNetwork(network)) => {
                        let initially_expanded = !state.networks.network_connection_states.get(&network).is_some_and(
                            |snapshot| matches!(snapshot.status, NetworkConnectionStatus::Parked),
                        );
                        let expanded = state.windows.expanded_networks.entry(network).or_insert(initially_expanded);
                        *expanded = !*expanded;
                        refresh_network_groups(&state, &ui);
                    }
                    Some(WorkerCommand::AttachFile(file, options, target)) => {
                        handle_attach_file(
                            &mut state,
                            &ui,
                            file,
                            (options, *target),
                            (&worker_self, Arc::clone(&shrink_notices)),
                        )
                        .await;
                    }
                    Some(WorkerCommand::E2eFileReady {
                        network,
                        nick,
                        descriptor,
                        session,
                    }) => {
                        e2e_files::send_prepared(
                            &mut state,
                            &ui,
                            (network, nick),
                            *descriptor,
                            &session,
                        )
                        .await;
                    }
                    Some(WorkerCommand::UploadPrefChanged { session, change }) => {
                        run_upload_pref_changed(&state, &ui, session, change);
                    }
                    Some(WorkerCommand::ReloadUploadPrefs {
                        session,
                        ttl,
                        confirm,
                    }) => {
                        run_reload_upload_prefs(&state, &ui, session, ttl, confirm);
                    }
                    Some(WorkerCommand::ReloadDisplayPrefs { session }) => {
                        run_reload_display_prefs(&state, &ui, session);
                    }
                    Some(WorkerCommand::SendMessage {
                        body,
                        context,
                        composer,
                        aliases,
                        changes_aliases,
                    }) => {
                        handle_send_request(
                            &mut state,
                            &ui,
                            &worker_self,
                            body,
                            context,
                            composer,
                            aliases,
                        )
                        .await;
                        // Also after a refused send: the compose box already
                        // counted the change.
                        if changes_aliases {
                            finish_alias_change(&mut state).await;
                        }
                    }
                    Some(WorkerCommand::RestoreUnsent(key)) => {
                        unsent::restore(&mut state, &ui, key);
                    }
                    Some(WorkerCommand::UnsentShown { key, text }) => {
                        unsent::accept(&mut state, &ui, &key, &text);
                    }
                    Some(WorkerCommand::DiscardUnsent) => {
                        unsent::discard(&mut state);
                    }
                    Some(WorkerCommand::ServiceConsoleSend(command)) => {
                        send_service_console_command(&mut state, &ui, command, true).await;
                    }
                    Some(WorkerCommand::ServiceConsoleClose) => {
                        state.service_console = None;
                    }
                    // A draft the worker was told about for the window it
                    // belongs to, not for whichever one is open by now.
                    Some(WorkerCommand::DraftSynced { key, text }) => {
                        reply_presence::store_draft(&mut state, &ui, key, text);
                    }
                    Some(WorkerCommand::DraftRecalled { key, text }) => {
                        reply_presence::store_recalled_draft(&mut state, key, text);
                    }
                    Some(WorkerCommand::ReplyToMessage { nick, body, id, context }) => {
                        let id = id.parse().ok();
                        reply_presence::start_reply(&mut state, &ui, &nick, &body, id, context);
                    }
                    Some(WorkerCommand::ToggleTheme) => {
                        handle_toggle_theme(&mut state, &ui);
                    }
                    Some(WorkerCommand::SelectColorTheme { session, key }) => {
                        // The classic look and the built-in copies need no server.
                        if server_theme_id(&key).is_none()
                            || active_theme_row(&state, session, &key).is_some()
                        {
                            select_color_theme(&mut state, &ui, &key).await;
                        }
                    }
                    Some(WorkerCommand::ThemeEdit { session, key }) => {
                        if theme_session_is_active(&state, session) {
                            state.conn.wallpaper_upload.cancel();
                            open_theme_editor(&state, &ui, &key).await;
                        }
                    }
                    Some(WorkerCommand::ThemeSave {
                        session,
                        theme_id,
                        name,
                        payload,
                    }) => {
                        if theme_save_allowed(&state, session, theme_id) {
                            state.conn.wallpaper_upload.cancel();
                            save_theme(&mut state, &ui, theme_id, &name, &payload).await;
                        }
                    }
                    Some(WorkerCommand::ThemeDelete { session, theme_id }) => {
                        run_theme_delete(&mut state, &ui, session, theme_id).await;
                    }
                    Some(WorkerCommand::ThemePublish { session, theme_id, published }) => {
                        run_theme_publish(&mut state, &ui, session, theme_id, published).await;
                    }
                    Some(WorkerCommand::ThemeCopy { session, theme_id }) => {
                        run_theme_copy(&mut state, &ui, session, theme_id).await;
                    }
                    Some(WorkerCommand::ThemeBackgroundUpload(path)) => {
                        start_wallpaper_upload(&mut state, &ui, path);
                    }
                    Some(WorkerCommand::ThemeEditorCancel) => {
                        state.conn.wallpaper_upload.cancel();
                        load_color_themes(&mut state, &ui).await;
                    }
                    Some(WorkerCommand::SelectNightTheme { session, key }) => {
                        if theme_session_is_active(&state, session)
                            && (key.is_empty()
                                || active_theme_row(&state, session, &key).is_some())
                        {
                            select_night_theme(&mut state, &ui, &key).await;
                        }
                    }
                    Some(WorkerCommand::SystemScheme(dark)) => {
                        let changed = state.prefs.system_dark != dark;
                        state.prefs.system_dark = dark;
                        if changed && state.prefs.theme_pair.as_ref().is_some_and(|pair| pair.1.is_some()) {
                            apply_theme_pair(&mut state, &ui);
                        }
                    }
                    Some(WorkerCommand::Foreground(foreground)) => {
                        state.prefs.foreground = foreground;
                        if let Some(session) = &state.conn.session {
                            session.set_foreground(foreground);
                        }
                    }
                    Some(WorkerCommand::Quit(done)) => {
                        if let Some(handle) = state.conn.session.take() {
                            let _ = handle.close().await;
                        }
                        let _ = done.send(());
                    }
                    Some(WorkerCommand::EditNotificationPrefs(edit)) => {
                        handle_notification_edit(&mut state, &ui, edit).await;
                    }
                    Some(WorkerCommand::MuteCurrentWindow(seconds)) => {
                        if let Some((network, target)) = state.windows.current_channel.clone() {
                            let until = (seconds > 0).then(|| {
                                chrono::Utc::now().timestamp() + i64::from(seconds)
                            });
                            let edit = NotificationEdit::Mute(muted_key(&network, &target), until);
                            handle_notification_edit(&mut state, &ui, edit).await;
                        }
                    }
                    Some(WorkerCommand::ToggleDenoise) => {
                        handle_toggle_denoise(&mut state, &ui).await;
                    }
                    Some(WorkerCommand::LoadNotificationPrefs) => {
                        handle_load_notification_prefs(&mut state, &ui).await;
                    }
                    Some(WorkerCommand::SaveNotificationPrefs(toggles)) => {
                        handle_save_notification_prefs(&mut state, &ui, toggles).await;
                    }
                    Some(WorkerCommand::SaveDisplayPrefs(prefs, session)) => {
                        // After a sign-out the renderer keeps the default.
                        let bold = prefs.bold_mentions;
                        if let Some(bold) = bold.filter(|_| prefs_session_matches(session)) {
                            BOLD_MENTIONS.store(bold, std::sync::atomic::Ordering::Relaxed);
                        }
                        handle_save_display_prefs(&state, &ui, prefs, session).await;
                        if let Some(key) = state.windows.current_channel.clone() {
                            push_members_update(&state, &ui, &key);
                        }
                    }
                    Some(WorkerCommand::SaveAccountLanguage(language)) => {
                        handle_save_account_language(&state, &ui, language).await;
                    }
                    Some(WorkerCommand::AdminLoaded(result)) => {
                        finish_admin_load(&mut state, &ui, *result);
                    }
                    Some(WorkerCommand::AdminRefresh) => {
                        run_admin_refresh(&mut state, &ui);
                    }
                    Some(WorkerCommand::AdminE2eIdentity(network, session)) => {
                        show_e2e_identity(&mut state, &ui, network, session);
                    }
                    Some(WorkerCommand::AdminUploadsRefresh) => {
                        handle_admin_uploads_refresh(&mut state, false, None);
                    }
                    Some(WorkerCommand::AdminUploadDelete(upload_id)) => {
                        handle_admin_upload_delete(&mut state, upload_id).await;
                    }
                    Some(WorkerCommand::AdminDisconnectSession(session_id)) => {
                        handle_admin_write(&mut state, &ui, AdminWrite::DisconnectSession(session_id))
                            .await;
                    }
                    Some(WorkerCommand::AdminReconnectSession(session_id)) => {
                        handle_admin_write(&mut state, &ui, AdminWrite::ReconnectSession(session_id))
                            .await;
                    }
                    Some(WorkerCommand::AdminTerminateSession(session_id)) => {
                        handle_admin_write(&mut state, &ui, AdminWrite::TerminateSession(session_id))
                            .await;
                    }
                    Some(WorkerCommand::AdminUserToggleAdmin(user_id, is_admin)) => {
                        handle_admin_write(
                            &mut state,
                            &ui,
                            AdminWrite::SetUserIsAdmin { user_id, is_admin },
                        )
                        .await;
                    }
                    Some(WorkerCommand::AdminUserDelete(user_id)) => {
                        handle_admin_write(&mut state, &ui, AdminWrite::DeleteUser(user_id)).await;
                    }
                    Some(WorkerCommand::AdminVisitorDelete(visitor_id)) => {
                        handle_admin_write(&mut state, &ui, AdminWrite::DeleteVisitor(visitor_id))
                            .await;
                    }
                    Some(WorkerCommand::AdminNetworkResetCircuit(network_id)) => {
                        handle_admin_write(&mut state, &ui, AdminWrite::ResetCircuit(network_id))
                            .await;
                    }
                    Some(WorkerCommand::AdminUserCreate {
                        name,
                        password,
                        is_admin,
                    }) => {
                        handle_admin_write(&mut state, &ui, AdminWrite::CreateUser { name, password, is_admin })
                            .await;
                    }
                    Some(WorkerCommand::AdminUserSetPassword { user_id, password }) => {
                        handle_admin_write(&mut state, &ui, AdminWrite::SetPassword { user_id, password })
                            .await;
                    }
                    Some(WorkerCommand::AdminNetworkCreate(slug)) => {
                        handle_admin_write(&mut state, &ui, AdminWrite::CreateNetwork(slug)).await;
                    }
                    Some(WorkerCommand::AdminCredentialBind {
                        user_id,
                        network_id,
                        nick,
                        auth_method,
                        password,
                    }) => {
                        run_admin_credential_bind(
                            &mut state,
                            &ui,
                            user_id,
                            network_id,
                            nick,
                            auth_method,
                            password,
                        )
                        .await;
                    }
                    Some(WorkerCommand::AdminCredentialUnbind {
                        user_id,
                        network_id,
                    }) => {
                        run_admin_credential_unbind(&mut state, &ui, user_id, network_id).await;
                    }
                    Some(WorkerCommand::AdminVhostAdd { address, in_pool }) => {
                        handle_admin_write(&mut state, &ui, AdminWrite::AddVhost { address, in_pool })
                            .await;
                    }
                    Some(WorkerCommand::AdminVhostSet {
                        vhost_id,
                        field,
                        value,
                    }) => {
                        run_admin_vhost_set(&mut state, &ui, vhost_id, field, value).await;
                    }
                    Some(WorkerCommand::AdminVhostDelete(vhost_id)) => {
                        handle_admin_write(&mut state, &ui, AdminWrite::DeleteVhost(vhost_id)).await;
                    }
                    Some(WorkerCommand::AdminGrantAdd {
                        vhost_id,
                        subject_type,
                        subject_id,
                    }) => {
                        run_admin_grant_add(
                            &mut state,
                            &ui,
                            vhost_id,
                            subject_type,
                            subject_id,
                        )
                        .await;
                    }
                    Some(WorkerCommand::AdminSubjectSearch(query)) => {
                        handle_admin_subject_search(&state, &ui, &query).await;
                    }
                    Some(WorkerCommand::AdminGrantRevoke(grant_id)) => {
                        handle_admin_write(&mut state, &ui, AdminWrite::RevokeGrant(grant_id)).await;
                    }
                    Some(WorkerCommand::AdminServersLoad(network_id)) => {
                        load_admin_network(&mut state, &network_id, false);
                    }
                    Some(WorkerCommand::AdminServerEdit {
                        network_id,
                        server_id,
                        host,
                        port,
                        tls,
                        enabled,
                    }) => match cordiale_core::admin::admin_server_changes(&host, &port, tls, enabled)
                    {
                        Some(changes) => {
                            handle_admin_write(
                                &mut state,
                                &ui,
                                AdminWrite::EditServer {
                                    network_id: network_id.clone(),
                                    server_id,
                                    changes,
                                },
                            )
                            .await;
                            load_admin_network(&mut state, &network_id, true);
                        }
                        None => {
                            let _ = ui.upgrade_in_event_loop(|ui| {
                                ui.set_status_kind("admin-server-invalid".into());
                            });
                        }
                    },
                    Some(WorkerCommand::AdminFeaturedAdd {
                        network_id,
                        name,
                        description,
                    }) => {
                        run_admin_featured_add(
                            &mut state,
                            &ui,
                            network_id,
                            name,
                            description,
                        )
                        .await;
                    }
                    Some(WorkerCommand::AdminFeaturedSet {
                        network_id,
                        featured_id,
                        enabled,
                    }) => {
                        run_admin_featured_set(
                            &mut state,
                            &ui,
                            network_id,
                            featured_id,
                            enabled,
                        )
                        .await;
                    }
                    Some(WorkerCommand::AdminFeaturedDelete {
                        network_id,
                        featured_id,
                    }) => {
                        run_admin_featured_delete(&mut state, &ui, network_id, featured_id).await;
                    }
                    Some(WorkerCommand::AdminNetworkCount(network_id)) => {
                        handle_admin_network_count(&mut state, network_id);
                    }
                    Some(WorkerCommand::AdminCredentialEdit {
                        user_id,
                        network_id,
                        nick,
                        ident,
                        realname,
                        sasl_user,
                        current_auth_method,
                        auth_method,
                        password,
                    }) => match cordiale_core::admin::admin_credential_changes(
                        &cordiale_core::admin::CredentialEdit {
                            nick: &nick,
                            ident: &ident,
                            realname: &realname,
                            sasl_user: &sasl_user,
                            current_auth_method: &current_auth_method,
                            auth_method: &auth_method,
                            password: &password,
                        },
                    ) {
                        Ok(changes) => {
                            handle_admin_write(
                                &mut state,
                                &ui,
                                AdminWrite::EditCredential {
                                    user_id,
                                    network_id,
                                    changes,
                                },
                            )
                            .await;
                        }
                        Err(error) => {
                            let kind = match error {
                                cordiale_core::admin::CredentialEditError::MissingNick => {
                                    "admin-credential-invalid"
                                }
                                cordiale_core::admin::CredentialEditError::MissingPassword => {
                                    "admin-credential-password-needed"
                                }
                            };
                            let _ = ui.upgrade_in_event_loop(move |ui| {
                                ui.set_status_kind(kind.into());
                            });
                        }
                    },
                    Some(WorkerCommand::AdminServerAdd {
                        network_id,
                        host,
                        port,
                        tls,
                    }) => {
                        run_admin_server_add(&mut state, &ui, network_id, host, port, tls).await;
                    }
                    Some(WorkerCommand::AdminServerDelete {
                        network_id,
                        server_id,
                    }) => {
                        run_admin_server_delete(&mut state, &ui, network_id, server_id).await;
                    }
                    Some(WorkerCommand::AdminSettingsLoad) => {
                        handle_admin_settings_load(&mut state, false);
                    }
                    Some(WorkerCommand::AdminSettingsSave(form)) => {
                        run_admin_settings_save(&mut state, &ui, form).await;
                    }
                    Some(WorkerCommand::AdminNetworkDelete(network_id)) => {
                        if admin_network_delete_armed(&state, &network_id) {
                            state.panels.admin_network_count_for = None;
                            handle_admin_write(&mut state, &ui, AdminWrite::DeleteNetwork(network_id))
                                .await;
                        } else {
                            persistence::log_line("admin network delete refused: no count");
                        }
                    }
                    Some(WorkerCommand::AdminNetworkSave {
                        slug,
                        visitor_enabled,
                        visitor_cap,
                        user_cap,
                        ip_cap,
                    }) => {
                        run_admin_network_save(
                            &mut state,
                            &ui,
                            slug,
                            visitor_enabled,
                            visitor_cap,
                            user_cap,
                            ip_cap,
                        )
                        .await;
                    }
                    Some(WorkerCommand::AdminReaperRun) => {
                        handle_admin_write(&mut state, &ui, AdminWrite::RunReaper).await;
                    }
                    Some(WorkerCommand::SettingsNetworkSelected {
                        network,
                        leaving,
                        perform,
                    }) => {
                        note_perform_selection(&mut state, perform);
                        if let Some((from, draft)) = leaving {
                            let session = current_identity_session(&state);
                            let current_nick = state.networks.own_nicks.get(&from).cloned();
                            state.prefs.identity_drafts.store(
                                &session,
                                &from,
                                draft,
                                current_nick.as_deref(),
                            );
                        }
                        if state.prefs.settings_network.as_deref() != Some(network.as_str()) {
                            cancel_avatar_upload(&mut state, &ui);
                        }
                        state.prefs.settings_network = Some(network.clone());
                        // The watchlist is cached: show it before the reads.
                        push_notify_nicks(&state, &ui);
                        load_identity_settings(&mut state, &ui, &network).await;
                        handle_settings_network_refresh(&mut state, &ui).await;
                    }
                    Some(WorkerCommand::IdentitySave(edits)) => {
                        handle_identity_save(&state, &ui, edits).await;
                    }
                    Some(WorkerCommand::ProfileSave(source, edited)) => {
                        handle_profile_save(&mut state, &ui, source, edited).await;
                    }
                    Some(WorkerCommand::AvatarUpload(source, path)) => {
                        start_avatar_upload(&mut state, &ui, source, path);
                    }
                    Some(WorkerCommand::AvatarRemove(source)) => {
                        // A pending upload must not set the avatar again. A
                        // stale request must not stop the upload of another
                        // network.
                        if profile_request_applies(&state, &source) {
                            cancel_avatar_upload(&mut state, &ui);
                        }
                        handle_avatar_remove(&state, &ui, source).await;
                    }
                    Some(WorkerCommand::BanTypeSave(ban_type)) => {
                        run_ban_type_save(&mut state, &ui, ban_type).await;
                    }
                    Some(WorkerCommand::PersonalPrefsSave {
                        session,
                        leave_message,
                        away_message,
                        away_delay,
                        show_peer_profiles,
                        away_nick_suffix,
                    }) => {
                        run_personal_prefs_save(
                            &mut state,
                            &ui,
                            session,
                            leave_message,
                            away_message,
                            away_delay,
                            show_peer_profiles,
                            away_nick_suffix,
                        )
                        .await;
                    }
                    Some(WorkerCommand::DccAutoAcceptToggle { session, network, enabled }) => {
                        run_dcc_auto_accept_toggle(&mut state, &ui, session, network, enabled)
                            .await;
                    }
                    Some(WorkerCommand::DccAutoAcceptReload) => {
                        load_dcc_auto_accept(&mut state, &ui).await;
                    }
                    Some(WorkerCommand::IgnoreAdd { mask, text_pattern }) => {
                        run_ignore_add(&mut state, &ui, mask, text_pattern).await;
                    }
                    Some(WorkerCommand::IgnoreRemove { mask, text_pattern }) => {
                        run_ignore_remove(&mut state, &ui, mask, text_pattern).await;
                    }
                    Some(WorkerCommand::PerformSave(request)) => {
                        run_perform_save(&mut state, &ui, request).await;
                    }
                    Some(WorkerCommand::AliasAdd { command, expansion }) => {
                        handle_alias_upsert(&mut state, &ui, Some((command, expansion))).await;
                        finish_alias_change(&mut state).await;
                    }
                    Some(WorkerCommand::AliasRemove(command)) => {
                        handle_alias_remove(&mut state, &ui, command).await;
                        finish_alias_change(&mut state).await;
                    }
                    Some(WorkerCommand::VhostSelect(address)) => {
                        handle_vhost_select(&mut state, &ui, address).await;
                    }
                    // The server answers each change with a full `notify_list`
                    // snapshot; the local edit only avoids a stale row until
                    // it arrives.
                    Some(WorkerCommand::NotifyAdd { target, nick }) => {
                        run_notify_add(&mut state, &ui, target, nick).await;
                    }
                    Some(WorkerCommand::NotifyRemove { target, nick }) => {
                        run_notify_remove(&mut state, &ui, target, nick).await;
                    }
                    Some(WorkerCommand::WatchPatternAdd(pattern)) => {
                        run_watch_pattern_add(&mut state, &ui, pattern);
                    }
                    Some(WorkerCommand::WatchPatternRemove(pattern)) => {
                        run_watch_pattern_remove(&mut state, &ui, pattern);
                    }
                    Some(WorkerCommand::Disconnect) => {
                        persistence::log_line("disconnect requested");
                        // First: no retry may use the bearer of this account.
                        stop_read_cursor_sync(&state);
                        cancel_video_shrinks(&mut state);
                        // A manual disconnect is how the user switches
                        // accounts: don't sign back in at the next launch.
                        set_auto_connect(false);
                        // Before a guest logout revokes the bearer, so the
                        // "leaving" hint still reaches Grappa.
                        if let Some(handle) = state.conn.session.take() {
                            drop(handle.close());
                        }
                        frames::forget_kickban_lookups(&mut state);
                        // Close the sealed E2E files of this account.
                        state.e2e = E2eRuntime::default();
                        state.transcript.history_rejections.clear();
                        let guest_logout_failed = if state.conn.guest_session {
                            if let (Some(client), Some(token), Some(identifier)) = (
                                state.conn.client.as_ref(),
                                state.conn.token.as_deref(),
                                state.conn.login_identifier.as_deref(),
                            ) {
                                match client.logout(token).await {
                                    Ok(()) => {
                                        forget_guest_bearer(client.base_url(), identifier);
                                        false
                                    }
                                    Err(error)
                                        if error.status().map(|status| status.as_u16()) == Some(401) =>
                                    {
                                        forget_guest_bearer(client.base_url(), identifier);
                                        true
                                    }
                                    Err(error) => {
                                        persistence::log_line(&format!(
                                            "guest logout was not confirmed: {error:?}"
                                        ));
                                        true
                                    }
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        session_events = None;
                        // The OS scheme and the window's state outlive the
                        // account.
                        let system_dark = state.prefs.system_dark;
                        let foreground = state.prefs.foreground;
                        let alias_book = state.prefs.aliases.clone();
                        alias_book.start_session();
                        state = WorkerState::new();
                        state.prefs.aliases = alias_book;
                        state.conn.chat_rebuild_tx = Some(worker_self.clone());
                        state.prefs.system_dark = system_dark;
                        state.prefs.foreground = foreground;
                        push_home(&state, &ui);
                        reply_presence::push_reply_presence(&state, &ui);
                        let _ = ui.upgrade_in_event_loop(|ui| reset_notify_session(&ui));
                        // Like Cicchetto, signing out stops the radio.
                        radio.stop();
                        radio_state.stop();
                        push_radio_now(&ui, &radio_state);
                        if guest_logout_failed {
                            let _ = ui.upgrade_in_event_loop(|ui| {
                                ui.set_status_kind("guest-logout-unconfirmed".into());
                            });
                        }
                    }
                    Some(WorkerCommand::LoadOlderHistory) => {
                        handle_load_older_history(&mut state, &ui).await;
                    }
                    Some(WorkerCommand::VisitOfflineMention) => {
                        handle_visit_offline_mention(&mut state, &ui).await;
                    }
                    Some(WorkerCommand::OpenMention(index)) => {
                        handle_open_mention(&mut state, &ui, index).await;
                    }
                    Some(WorkerCommand::RebuildChat { key, trim }) => {
                        handle_rebuild_chat(&mut state, &ui, &key, trim);
                    }
                    Some(WorkerCommand::GoHome) => {
                        state.transcript.pending_query_focus = None;
                        write_back_read_cursor(&mut state);
                        close_directory(&mut state, &ui);
                        if let Some(previous) = state.windows.current_channel.take() {
                            trim_window_history(&mut state, &previous);
                        }
                        state.windows.current_query = false;
                        state.windows.current_query_ready = false;
                    }
                    Some(WorkerCommand::HomeDisconnect(network)) => {
                        home_set_connection_state(&mut state, &ui, network, "parked").await;
                    }
                    Some(WorkerCommand::HomeReconnect(network)) => {
                        home_set_connection_state(&mut state, &ui, network, "connected").await;
                    }
                    Some(WorkerCommand::HomeRemove(network)) => {
                        home_remove_network(&mut state, &ui, network).await;
                    }
                    Some(WorkerCommand::HomeRecover(network)) => {
                        if state.networks.network_ids.contains_key(&network) {
                            send_user_network_verb(&state, &network, "recover");
                        }
                    }
                    Some(WorkerCommand::HomeConnect(network)) => {
                        home_connect_network(&mut state, &ui, network).await;
                    }
                    Some(WorkerCommand::HomeFeaturedOpen { network, channel }) => {
                        write_back_read_cursor(&mut state);
                        home_open_featured(&mut state, &ui, network, channel).await;
                    }
                    Some(WorkerCommand::OpenInvite(link)) => {
                        write_back_read_cursor(&mut state);
                        invite_open(&mut state, &ui, link).await;
                    }
                    Some(WorkerCommand::InviteJoinAccept) => {
                        invite_join_accept(&mut state, &ui).await;
                    }
                    Some(WorkerCommand::InviteJoinCancel) => {
                        state.home.invite_pending = None;
                        push_home(&state, &ui);
                    }
                    Some(WorkerCommand::ReconnectJoinAccept) => {
                        reconnect_join_accept(&mut state, &ui, &worker_self);
                    }
                    Some(WorkerCommand::ReconnectJoinCancel) => {
                        state.home.reconnect_join = None;
                        push_home(&state, &ui);
                    }
                    Some(WorkerCommand::ReconnectJoinDone { id, pending, outcome }) => {
                        reconnect_join_done(&mut state, &ui, id, pending, outcome).await;
                    }
                    Some(WorkerCommand::MemberAction { action, nick, context }) => {
                        run_member_action(&mut state, &ui, action, nick, context).await;
                    }
                    Some(WorkerCommand::MemberWhois { nick, network }) => {
                        send_member_whois(&state, &network, &nick);
                    }
                    Some(WorkerCommand::MemberCtcp {
                        nick,
                        verb,
                        network,
                        source_window,
                    }) => {
                        handle_member_ctcp(&state, &ui, nick, verb, (network, source_window))
                            .await;
                    }
                    Some(WorkerCommand::MemberQuery {
                        nick,
                        network,
                        source_window,
                    }) => {
                        send_member_query(&mut state, &ui, nick, (network, source_window)).await;
                    }
                    Some(WorkerCommand::OpenNicknameQuery {
                        nick,
                        network,
                        source_window,
                    }) => {
                        handle_open_nickname_query(
                            &mut state,
                            &ui,
                            nick,
                            network,
                            source_window,
                        )
                        .await;
                    }
                    Some(WorkerCommand::OpenRenameTarget(nick)) => {
                        handle_open_rename_target(&mut state, &ui, nick).await;
                    }
                }
            }

            event = next_event => {
                match event {
                    Some(SessionEvent::Connected { protocol_version }) => {
                        persistence::log_line(&format!(
                            "session connected, protocol_version={protocol_version:?}"
                        ));
                        // A reconnect can land on an upgraded server; a join
                        // reply without the field keeps what sign-in learned.
                        if protocol_version.is_some() {
                            state.conn.server_protocol_version = protocol_version;
                        }
                        // Without this, a status set to "disconnected" or
                        // "reconnecting" by an earlier drop just sits
                        // there forever once the session actually comes
                        // back — nothing else ever clears it.
                        let _ = ui.upgrade_in_event_loop(|ui| {
                            ui.set_status_kind("signed-in".into());
                            ui.set_status_message("".into());
                            ui.set_status_retry_secs(0);
                        });
                        report_lost_watchlist_requests(&mut state, &ui);
                        frames::report_dropped_kickban_lookups(&mut state, &ui);
                        state.conn.command_requests.report_lost_again();
                        state.panels.side_whois.reselect();
                        request_watch_patterns(&mut state, &ui);
                        // Send again the read cursors that the server did not
                        // confirm before the socket dropped.
                        flush_read_cursor_sync(&mut state);
                        // Open the E2E engines and read what the inbox held
                        // while the socket was down.
                        start_e2e_engines(&mut state, &ui).await;
                        // Grappa doesn't replay what a channel said while
                        // the socket was down: backfill it over REST.
                        if !state.transcript.catch_up_anchors.is_empty() {
                            let _ = worker_self.send(WorkerCommand::CatchUpNext);
                        }
                    }
                    Some(SessionEvent::Frame(frame)) => {
                        let is_query_snapshot = frame
                            .payload
                            .get("kind")
                            .and_then(Value::as_str)
                            == Some("query_windows_list");
                        handle_frame(&mut state, &ui, frame).await;
                        if is_query_snapshot {
                            focus_pending_query(&mut state, &ui).await;
                        }
                    }
                    Some(SessionEvent::Disconnected { reason, .. }) if state.conn.session.is_none() => {
                        // A deliberately ended session (sign-out, revoked
                        // bearer) still reports its final socket close; it
                        // must not overwrite the sign-in screen's status.
                        persistence::log_line(&format!("ended session closed: {reason}"));
                    }
                    Some(SessionEvent::Reconnecting { reason, .. }) if state.conn.session.is_none() => {
                        persistence::log_line(&format!("ended session not reconnecting: {reason}"));
                    }
                    Some(SessionEvent::Disconnected { reason, retry_in }) => {
                        persistence::log_line(&format!(
                            "session disconnected: {reason}, retrying in {retry_in:?}"
                        ));
                        note_catch_up_anchors(&mut state);
                        lose_watchlist_requests(&mut state, &ui);
                        end_e2e_sessions(&mut state, &ui);
                        reset_query_session_readiness(&mut state);
                        state.conn.own_listener_ready.clear();
                        state.networks.supported_user_modes_by_network.clear();
                        if !state.networks.connecting_networks.is_empty() {
                            state.networks.connecting_networks.clear();
                            refresh_network_groups(&state, &ui);
                        }
                        let retry_secs = wait_secs(retry_in);
                        let _ = ui.upgrade_in_event_loop(move |ui| {
                            ui.set_status_retry_secs(retry_secs);
                            ui.set_status_kind("disconnected".into());
                            ui.set_status_message(reason.into());
                            ui.set_current_query_ready(false);
                        });
                        frames::drop_kickban_lookups(&mut state, &ui);
                        state.conn.command_requests.lose_connection();
                        state.panels.side_whois.lose_connection();
                    }
                    Some(SessionEvent::Reconnecting { reason, retry_in }) => {
                        persistence::log_line(&format!(
                            "session reconnecting: {reason}, retrying in {retry_in:?}"
                        ));
                        note_catch_up_anchors(&mut state);
                        lose_watchlist_requests(&mut state, &ui);
                        end_e2e_sessions(&mut state, &ui);
                        reset_query_session_readiness(&mut state);
                        state.conn.own_listener_ready.clear();
                        state.networks.supported_user_modes_by_network.clear();
                        if !state.networks.connecting_networks.is_empty() {
                            state.networks.connecting_networks.clear();
                            refresh_network_groups(&state, &ui);
                        }
                        let retry_secs = wait_secs(retry_in);
                        let _ = ui.upgrade_in_event_loop(move |ui| {
                            ui.set_status_retry_secs(retry_secs);
                            ui.set_status_kind("reconnecting".into());
                            ui.set_status_message(reason.into());
                            ui.set_current_query_ready(false);
                        });
                        frames::drop_kickban_lookups(&mut state, &ui);
                        state.conn.command_requests.lose_connection();
                        state.panels.side_whois.lose_connection();
                    }
                    Some(SessionEvent::CommandFailed { message_ref, failure }) => {
                        state.panels.side_whois.fail(&message_ref);
                        state.conn.command_requests.fail(&message_ref, failure);
                    }
                    Some(SessionEvent::JoinRefused { reason }) => {
                        // Stopped for good: retrying the same topics can't work.
                        persistence::log_line(&format!("session join refused: {reason}"));
                        lose_watchlist_requests(&mut state, &ui);
                        state.conn.session = None;
                        session_events = None;
                        frames::forget_kickban_lookups(&mut state);
                        let _ = ui.upgrade_in_event_loop(move |ui| {
                            ui.set_status_kind("session-refused".into());
                            ui.set_status_message(reason.into());
                            ui.set_current_query_ready(false);
                        });
                    }
                    Some(SessionEvent::CertificateRejected { reason }) => {
                        // Stopped for good: the server's certificate stays
                        // untrusted until the store or the server changes.
                        persistence::log_line(&format!("session certificate rejected: {reason}"));
                        lose_watchlist_requests(&mut state, &ui);
                        state.conn.session = None;
                        session_events = None;
                        frames::forget_kickban_lookups(&mut state);
                        let _ = ui.upgrade_in_event_loop(move |ui| {
                            ui.set_status_kind("certificate-untrusted".into());
                            ui.set_status_message(reason.into());
                            ui.set_current_query_ready(false);
                        });
                    }
                    Some(SessionEvent::UpgradeRequired {
                        protocol_version,
                        min_protocol_version,
                    }) => {
                        // Stopped for good: no retry helps until Cordiale is updated.
                        persistence::log_line(&format!(
                            "session upgrade required: declared client_proto={CLIENT_PROTOCOL_VERSION}, server protocol_version={protocol_version:?}, min_protocol_version={min_protocol_version:?}"
                        ));
                        lose_watchlist_requests(&mut state, &ui);
                        state.conn.session = None;
                        session_events = None;
                        frames::forget_kickban_lookups(&mut state);
                        let _ = ui.upgrade_in_event_loop(|ui| {
                            ui.set_status_kind("upgrade-required".into());
                            ui.set_status_message("".into());
                            ui.set_current_query_ready(false);
                        });
                    }
                    Some(SessionEvent::AuthRejected { reason }) => {
                        // The session task has already stopped retrying; a
                        // lost `web_session_severed` push ends up here too.
                        persistence::log_line(&format!("session bearer rejected: {reason}"));
                        end_revoked_session(&mut state, &ui, false);
                    }
                    None => {
                        session_events = None;
                    }
                }
            }
        }
    }
}

async fn handle_connect(
    state: &mut WorkerState,
    session_events: &mut Option<mpsc::UnboundedReceiver<SessionEvent>>,
    ui: &slint::Weak<AppWindow>,
    server_url: String,
    identifier: String,
    credential: ConnectCredential,
) {
    let language_choices = local_choices();
    let server_url = normalize_server_url(&server_url);
    remember_server_url(&server_url);

    let client = GrappaClient::new(server_url.clone());
    let is_guest_attempt = credential.is_guest_attempt();
    // The typed password (or client token) of a successful sign-in is kept
    // in the OS keyring for the next launch.
    let typed_password = match &credential {
        ConnectCredential::FormValue(password) if !password.is_empty() => Some(password.clone()),
        _ => None,
    };
    let mut used_remembered_password = false;
    let previous_guest_bearer = is_guest_attempt
        .then(|| remembered_guest_bearer(&server_url, identifier.trim()))
        .flatten();
    let result = match credential {
        ConnectCredential::FormValue(password) => {
            // Older releases stored the entered password/client token in
            // the credential store. Drop that legacy value; only a bearer
            // returned by a successful login may be persisted now.
            if !is_guest_attempt {
                discard_legacy_profile_secret(&server_url, &identifier);
            }

            // A blank password is a guest sign-in under the typed nickname,
            // sent without a `password` field, as Cicchetto does. Grappa
            // keys visitors by nick, so a shared fixed name would make every
            // guest after the first collide with it (#88).
            let (login_identifier, login_password, auth) = if is_guest_attempt {
                (identifier.trim().to_string(), String::new(), "guest")
            } else {
                (identifier.clone(), password, "typed")
            };
            persistence::log_line(&format!(
                "connect attempt: server={server_url} identifier={login_identifier} \
                 guest={is_guest_attempt} auth={auth}"
            ));
            let request = LoginRequest {
                identifier: login_identifier,
                password: login_password,
            };
            if is_guest_attempt {
                bootstrap_with_login_bearer(&client, &request, previous_guest_bearer.as_deref())
                    .await
            } else {
                bootstrap(&client, &request).await
            }
        }
        ConnectCredential::SavedProfile => {
            let with_bearer = match remembered_profile_credential(&server_url, &identifier) {
                RememberedProfileCredential::Bearer(bearer) => {
                    persistence::log_line(&format!(
                        "connect attempt: server={server_url} identifier={identifier} \
                         guest=false auth=saved_bearer"
                    ));
                    let result = bootstrap_with_bearer(&client, &bearer).await;
                    if matches!(&result, Err(BootstrapError::BearerRejected)) {
                        forget_remembered_bearer(&server_url, &identifier);
                        persistence::log_line(&format!(
                            "saved bearer rejected: server={server_url} identifier={identifier}"
                        ));
                        None
                    } else {
                        Some(result)
                    }
                }
                RememberedProfileCredential::None
                | RememberedProfileCredential::NeedsReauthentication => None,
            };
            match with_bearer {
                Some(result) => result,
                // No usable bearer: sign in again with the password kept in
                // the OS keyring, if there is one.
                None => match remembered_login_password(&server_url, &identifier) {
                    Some(password) => {
                        persistence::log_line(&format!(
                            "connect attempt: server={server_url} identifier={identifier} \
                             guest=false auth=remembered_password"
                        ));
                        used_remembered_password = true;
                        let request = LoginRequest {
                            identifier: identifier.clone(),
                            password,
                        };
                        bootstrap(&client, &request).await
                    }
                    None => {
                        persistence::log_line(&format!(
                            "saved profile unavailable: server={server_url} identifier={identifier}"
                        ));
                        show_reauthentication_required(ui);
                        return;
                    }
                },
            }
        }
    };

    if previous_guest_bearer.is_some() {
        if let Err(error) = &result {
            if stale_guest_bearer(error) {
                forget_guest_bearer(&server_url, identifier.trim());
            }
        }
    }

    let context = ConnectContext {
        client,
        server_url,
        identifier,
        is_guest_attempt,
        typed_password,
        used_remembered_password,
        language_choices,
    };
    finish_connect(state, session_events, ui, context, result).await;
}

/// What a sign-in needs to finish once Grappa has answered, kept across a
/// TOTP step so the second factor completes the same sign-in.
struct ConnectContext {
    client: GrappaClient,
    server_url: String,
    identifier: String,
    is_guest_attempt: bool,
    typed_password: Option<String>,
    used_remembered_password: bool,
    /// [`local_choices`] when the sign-in started.
    language_choices: u64,
}

/// A password sign-in waiting for its second factor: a TOTP (or
/// recovery) code, a passkey (issue #160), or either.
struct PendingTotp {
    context: ConnectContext,
    /// `None` when a passkey is the only way to finish.
    challenge_token: Option<String>,
    /// The passkey ceremony Grappa offered, while this platform can run
    /// it and it hasn't been spent on an answer.
    passkey: Option<Box<PasskeyOptions<PasskeyRequestOptions>>>,
}

/// Completes a sign-in with Grappa's answer: the session on success, the
/// error on the connect screen otherwise. A `202 two_factor_required` with
/// a TOTP challenge instead opens the code step (issue #118).
async fn finish_connect(
    state: &mut WorkerState,
    session_events: &mut Option<mpsc::UnboundedReceiver<SessionEvent>>,
    ui: &slint::Weak<AppWindow>,
    context: ConnectContext,
    result: Result<BootstrapOutcome, BootstrapError>,
) {
    if let Err(BootstrapError::Login(LoginError::TwoFactorRequired(challenge))) = &result {
        let passkey = challenge
            .passkey_options
            .clone()
            .filter(|_| ceremony::available());
        if challenge.challenge_token.is_some() || passkey.is_some() {
            persistence::log_line(&format!(
                "connect needs a second factor: server={} code={} passkey={}",
                context.server_url,
                challenge.challenge_token.is_some(),
                passkey.is_some()
            ));
            // A passkey account without TOTP: only its recovery codes open
            // the code door, so the step asks for one of those.
            let recovery_only = challenge.recovery_code_only();
            let code_accepted = challenge.challenge_token.is_some();
            let passkey_offered = passkey.is_some();
            state.conn.pending_totp = Some(PendingTotp {
                context,
                challenge_token: challenge.challenge_token.clone(),
                passkey,
            });
            let _ = ui.upgrade_in_event_loop(move |ui| {
                ui.set_totp_recovery_only(recovery_only);
                ui.set_totp_code_accepted(code_accepted);
                ui.set_totp_passkey_offered(passkey_offered);
            });
            show_totp_step(ui, "");
            return;
        }
    }
    let ConnectContext {
        client,
        server_url,
        identifier,
        is_guest_attempt,
        typed_password,
        used_remembered_password,
        language_choices,
    } = context;

    match result {
        Ok(outcome) => {
            persistence::log_line(&format!("connect succeeded: server={server_url}"));
            // Before any state of an earlier account is replaced.
            stop_read_cursor_sync(state);
            let mut connection_states =
                network_connection_states_from_entries(&outcome.boot.networks);
            match client.fetch_networks(&outcome.token).await {
                Ok(networks) => {
                    connection_states.extend(network_connection_states_from_entries(&networks));
                }
                Err(error) => {
                    persistence::log_line(&format!(
                        "initial network-state refresh failed; using boot rows: {error:?}"
                    ));
                }
            }
            if is_guest_attempt {
                remember_guest_bearer(&server_url, identifier.trim(), &outcome.token);
            } else {
                remember_profile(&server_url, &identifier, &outcome.token);
                if let Some(password) = typed_password.as_deref() {
                    remember_login_password(&server_url, &identifier, password);
                }
                set_auto_connect(true);
            }
            let saved_profile = if is_guest_attempt {
                // Guest sign-in does not alter any remembered profile.
                None
            } else if matches!(
                remembered_profile_credential(&server_url, &identifier),
                RememberedProfileCredential::Bearer(_)
            ) {
                Some((identifier.clone(), server_url.clone()))
            } else {
                Some((String::new(), String::new()))
            };

            let entries = channel_entries_from_boot(&outcome);
            state.windows.channel_entries = entries.clone();
            state.transcript.query_windows.clear();
            state.e2e = E2eRuntime::default();
            state.conn.server_protocol_version = Some(outcome.compatibility.protocol_version);
            state.transcript.pending_own_nick_dms.clear();
            state.transcript.pending_query_focus = None;
            state.transcript.query_joined.clear();
            state.transcript.query_ready.clear();
            state.transcript.query_full_history_required.clear();
            state.transcript.stale_query_topics.clear();
            state.transcript.query_peer_links.clear();
            state.transcript.query_history_sources.clear();
            // The new session loads its history afresh.
            state.transcript.history_start_reached.clear();
            state.transcript.history_cursors_fetched.clear();
            state.transcript.history_rejections.clear();
            // The snapshots of the previous session do not apply here.
            state.windows.window_states =
                joined_window_states_from_boot_channels(&outcome.boot.channels, &HashMap::new());
            state.windows.window_failures.clear();
            state.windows.window_kicks.clear();
            state.windows.invited_by.clear();
            state.windows.window_mentions = window_mentions_from_me(&outcome.me.unread_counts);
            state.windows.window_messages = window_messages_from_me(&outcome.me.unread_counts);
            state.windows.recent_channels.clear();
            state.transcript.topics.clear();
            // Mode snapshots are replayed on each subscribed channel topic,
            // not included in `/boot`; never carry them across identities.
            state.transcript.channel_modes.clear();
            // `/me` is the cold seed for the server-authoritative read cursor
            // and account-wide badge; replace prior identity state before
            // opening the new Phoenix session.
            state.windows.read_cursors = read_cursors_from_me(&outcome.me.read_cursors);
            state.windows.badge_count = normalize_badge_count(Some(&outcome.me.badge_count));
            state.transcript.members.clear();
            state.transcript.presence_log.clear();
            state.transcript.reply_contexts.clear();
            state.transcript.unsent.clear();
            reply_presence::push_reply_presence(state, ui);
            state.transcript.messages = messages_from_boot(&outcome);
            state.networks.network_ids = network_ids_from_boot(&outcome);
            state.networks.network_connection_states = connection_states;
            state.networks.connecting_networks.clear();
            // The Admin data and its reads belong to the earlier sign-in.
            state.panels.admin_loads = AdminLoads::default();
            state.panels.admin_settings = None;
            state.panels.admin_uploads = None;
            state.panels.admin_network_count_for = None;
            state.panels.recover_panel = None;
            state.panels.reply_view = None;
            state.panels.whois_card = None;
            state.panels.side_whois = SideWhois::default();
            state.prefs.auto_away_debounce = None;
            state.prefs.ban_type = None;
            state.prefs.quit_part_reason = None;
            state.prefs.auto_away_reason = None;
            state.prefs.away_nick_suffix = None;
            // The refs of a new session start again at the first one.
            state.prefs.watchlist = WatchlistRequests::default();
            show_watchlist_error(ui, None);
            state.panels.lusers_requested.clear();
            state.panels.links_requested.clear();
            close_directory(state, ui);
            state.panels.dcc_offers.clear();
            state.panels.archive = None;
            state.networks.notify_lists.clear();
            state.networks.notify_lists_received = false;
            state.networks.presence_by_network.clear();
            state.networks.peer_away.clear();
            state.panels.mentions_bundles.clear();
            state.panels.mention_jumps.clear();
            state.panels.offline_mentions.clear();
            state.prefs.upload_limits = None;
            state.prefs.server_auto_away_default = None;
            cancel_video_shrinks(state);
            state.prefs.web_bundle = None;
            state.networks.own_nicks = network_nicks_from_boot(&outcome);
            state.networks.away_states.clear();
            state.networks.session_identities.clear();
            state.networks.isupport_by_network.clear();
            state.networks.user_modes_by_network.clear();
            state.networks.supported_user_modes_by_network.clear();
            state.conn.own_listener_ready.clear();
            state.transcript.catch_up_anchors.clear();
            state.transcript.catch_up_attempts.clear();
            state.prefs.notification_prefs = None;
            // The aliases belong to the account.
            state.prefs.aliases.start_session();
            state.windows.current_query = false;
            state.windows.current_query_ready = false;
            state.windows.current_channel = None;
            state.home = home::HomeState::default();
            state.home.apply_me(&outcome.me);
            // The Grappa login `subject` is opaque (and absent when reusing
            // a bearer); admin status comes only from the separate `/me`
            // response, where it is a top-level field.
            let is_admin = outcome.me.is_admin;
            let token = outcome.token.clone();
            // Realtime topics use Grappa's own subject label from `/me`: the
            // account name as stored (the login matched it case-insensitively)
            // or `visitor:<id>` for a guest, never the typed text, which the
            // topic check compares exactly (issue #82).
            let session_identifier =
                realtime_identifier(&outcome.me, is_guest_attempt, &identifier);
            persistence::log_line(&format!(
                "realtime topics: {} label from /me: {}",
                outcome.me.kind.as_deref().unwrap_or("unknown"),
                outcome.me.topic_label().is_some()
            ));

            let ws_url = to_ws_url(&server_url);
            let (handle, events) = spawn_session(ws_url, token.clone(), session_identifier.clone());
            handle.set_foreground(state.prefs.foreground);
            for network in state.networks.network_ids.keys() {
                handle.join_topic(
                    channel_topic(&session_identifier, network, SERVER_WINDOW_NAME),
                    false,
                );
            }
            for entry in &entries {
                handle.join_topic(channel_topic(&session_identifier, &entry.0, &entry.1), true);
            }
            for (network, nick) in &state.networks.own_nicks {
                handle.join_topic(
                    own_nick_listener_topic(&session_identifier, network, nick),
                    false,
                );
            }
            *session_events = Some(events);

            state.conn.client = Some(client);
            state.conn.token = Some(token.clone());
            state.conn.guest_session = is_guest_attempt;
            state.conn.identifier = Some(session_identifier.clone());
            state.conn.login_identifier = Some(identifier.clone());
            state.conn.session = Some(handle);
            let security_session = next_security_session();
            state.conn.security_session = security_session;
            // A new session starts its tracked refs again.
            frames::forget_kickban_lookups(state);
            state.conn.joined_topics = entries
                .iter()
                .map(|(network, channel, _)| channel_topic(&session_identifier, network, channel))
                .collect();
            for network in state.networks.network_ids.keys() {
                state.conn.joined_topics.insert(channel_topic(
                    &session_identifier,
                    network,
                    SERVER_WINDOW_NAME,
                ));
            }
            state.windows.channel_topics =
                channel_topics_for_entries(&session_identifier, &entries);
            for (network, nick) in &state.networks.own_nicks {
                state.conn.joined_topics.insert(own_nick_listener_topic(
                    &session_identifier,
                    network,
                    nick,
                ));
            }

            // Each preference reply of an earlier session is stale from here.
            let prefs_session = begin_prefs_session();
            state.prefs.prefs_session = prefs_session;
            // No theme of an earlier account stays until this list loads.
            cancel_theme_backgrounds();
            state.prefs.theme_choices = Vec::new();
            state.prefs.theme_pair = None;
            // A new session starts with an empty identity page.
            let identity_session = current_identity_session(state);
            let _ = ui.upgrade_in_event_loop(move |ui| {
                reset_identity_view(&ui, &identity_session);
                reset_dcc_auto_accept_view(&ui, &identity_session);
                reset_notify_session(&ui);
                reset_security_page(&ui);
                reset_links_view(&ui);
                reset_theme_view(&ui);
                clear_perform_form(&ui);
                ui.set_security_session(security_session);
                // No Admin data of an earlier account stays.
                reset_admin_view(&ui);
                // The same applies to the notification preferences.
                reset_notification_view(&ui);
                ui.set_admin_session(security_session);
                ui.set_identity_network("".into());
                ui.set_identity_nick("".into());
                ui.set_identity_ident("".into());
                ui.set_identity_realname("".into());
                // The command picker must not list the aliases of an
                // earlier account.
                ui.set_settings_aliases(slint::ModelRc::default());
            });
            sync_presence_pins(state).await;
            handle_load_notification_prefs(state, ui).await;
            // Before the first command can run, so the first Kickban uses
            // the stored form.
            load_ban_type(state, ui).await;
            save_choice_made_during_sign_in(state, ui, language_choices).await;

            let prefs_client = GrappaClient::new(server_url.clone());
            let prefs_token = token.clone();
            let ui_for_prefs = ui.clone();
            // The values of an earlier account must not stay. The two upload
            // reads run apart, so they do not wait for the other preferences.
            let _ = ui.upgrade_in_event_loop(|ui| {
                upload_prefs::reset(&ui);
                reset_display_prefs(&ui);
            });
            tokio::spawn(upload_prefs::load(
                prefs_client.clone(),
                prefs_token.clone(),
                ui.clone(),
                prefs_session,
                true,
                true,
            ));
            let alias_book = state.prefs.aliases.clone();
            // Taken now, so a late load cannot reach a newer session.
            let alias_load = alias_book.begin_load();
            tokio::spawn(async move {
                load_account_language(
                    &prefs_client,
                    &prefs_token,
                    &ui_for_prefs,
                    prefs_session,
                    language_choices,
                )
                .await;
                load_display_prefs(&prefs_client, &prefs_token, &ui_for_prefs, prefs_session).await;
                load_picker_aliases(
                    &prefs_client,
                    &prefs_token,
                    &ui_for_prefs,
                    prefs_session,
                    (&alias_book, alias_load),
                )
                .await;
                load_personal_prefs(&prefs_client, &prefs_token, &ui_for_prefs, prefs_session)
                    .await;
            });

            let ui = ui.clone();
            let mut distinct_networks: Vec<String> =
                state.networks.network_ids.keys().cloned().collect();
            distinct_networks.sort();
            state.prefs.settings_network = distinct_networks.first().cloned();
            let network_count = distinct_networks.len();
            let channel_count = entries.len();
            let groups_data = network_groups_data(
                &entries,
                &state.transcript.query_windows,
                &state.windows.expanded_networks,
                &state.networks.network_connection_states,
                &state.networks.network_ids,
            );
            let window_states = state.windows.window_states.clone();
            let window_mentions = state.windows.window_mentions.clone();
            let window_messages = state.windows.window_messages.clone();
            let connection_destination = state
                .conn
                .client
                .as_ref()
                .map(GrappaClient::display_destination)
                .unwrap_or_default();
            let _ = ui.upgrade_in_event_loop(move |ui| {
                ui.set_connecting(false);
                ui.set_connection_destination(connection_destination.into());
                ui.set_is_admin(is_admin);
                if let Some((saved_identifier, saved_server_url)) = saved_profile {
                    ui.set_saved_profile_identifier(saved_identifier.into());
                    ui.set_saved_profile_server_url(saved_server_url.into());
                }
                ui.set_known_servers(known_servers_model());
                ui.set_screen("connected".into());
                ui.set_status_kind("signed-in".into());
                ui.set_status_network_count(network_count as i32);
                ui.set_status_channel_count(channel_count as i32);
                ui.set_window_invite_banner("".into());
                ui.set_window_invite_network("".into());
                ui.set_window_invite_channel("".into());
                ui.set_window_invite_inviter("".into());
                ui.set_recover_visible(false);
                ui.set_dcc_offers(slint::ModelRc::default());
                // A fast response of this session may already be on screen.
                ui.set_personal_prefs_loaded(loaded_prefs_session() == Some(prefs_session));
                ui.set_server_upload_limits_known(false);
                ui.set_server_auto_away_default("".into());
                ui.set_current_query(false);
                ui.set_current_server_window(false);
                ui.set_current_query_ready(false);
                ui.set_window_source_network("".into());
                ui.set_window_source_target("".into());
                let networks: Vec<slint::SharedString> =
                    distinct_networks.into_iter().map(Into::into).collect();
                ui.set_known_networks(Rc::new(slint::VecModel::from(networks)).into());
                reset_identity_edits(&ui);
                let groups = network_groups_model(
                    groups_data,
                    window_states,
                    window_mentions,
                    window_messages,
                    None,
                    HashSet::new(),
                );
                set_sidebar_probes(&ui, &groups);
                ui.set_network_groups(Rc::new(slint::VecModel::from(groups)).into());
            });

            // Drops the user back on the bare network overview after
            // every reconnect otherwise, even mid-conversation — only
            // restores a channel still actually joined this session
            // (`entries`), never a stale one from a since-parted channel.
            let restore_channel = persistence::load_settings()
                .unwrap_or_default()
                .last_channel
                .filter(|(network, channel)| {
                    (channel == SERVER_WINDOW_NAME
                        && state.networks.network_ids.contains_key(network)
                        && !state
                            .networks
                            .network_connection_states
                            .get(network)
                            .is_some_and(|snapshot| {
                                matches!(snapshot.status, NetworkConnectionStatus::Parked)
                            }))
                        || entries.iter().any(|(n, c, _)| n == network && c == channel)
                });
            load_color_themes(state, &ui).await;
            push_home(state, &ui);
            load_featured_channels(state, &ui).await;
            if let Some((network, channel)) = restore_channel {
                handle_select_channel(state, &ui, network, channel).await;
            } else if let Some(network) = state
                .networks
                .network_ids
                .keys()
                .filter(|network| {
                    !state
                        .networks
                        .network_connection_states
                        .get(*network)
                        .is_some_and(|snapshot| {
                            matches!(snapshot.status, NetworkConnectionStatus::Parked)
                        })
                })
                .min()
                .cloned()
            {
                handle_select_channel(state, &ui, network, SERVER_WINDOW_NAME.to_string()).await;
            }
        }
        Err(err) => {
            persistence::log_line(&format!("connect failed: server={server_url} {err:?}"));
            // A kept password the server now refuses (changed elsewhere) is
            // dropped, so the next launch asks for it instead of retrying.
            if used_remembered_password
                && matches!(err, BootstrapError::Login(LoginError::InvalidCredentials))
            {
                forget_login_password(&server_url, &identifier);
            }
            let ui = ui.clone();
            let _ = ui.upgrade_in_event_loop(move |ui| {
                ui.set_connecting(false);
                apply_bootstrap_error(&ui, &err);
            });
        }
    }
}

/// Plain text of one displayed row: time, sender and the full message.
fn chat_row_text(line: &ChatLine) -> String {
    if !line.separator.is_empty() {
        return format!("--- {} ---", line.separator);
    }
    // A DCC result row copies the sentence it shows.
    let body: String = if line.dcc_result.text.is_empty() {
        cordiale_core::formatting::parse_mirc_text(&line.reply_body)
            .into_iter()
            .map(|run| run.text)
            .collect()
    } else {
        line.dcc_result.text.to_string()
    };
    if line.nick.is_empty() {
        format!("[{}] {}", line.timestamp, body)
    } else {
        format!("[{}] <{}> {}", line.timestamp, line.nick, body)
    }
}

/// Plain snapshot of the displayed, loaded rows; preserve literal text and URLs.
fn chat_copy_text(lines: &slint::ModelRc<ChatLine>) -> String {
    use slint::Model as _;
    lines
        .iter()
        .map(|line| chat_row_text(&line))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The displayed text of the rows from `first` to `last` (both included, in
/// any order), one row per line. Indexes outside the model are ignored.
fn chat_range_text(lines: &slint::ModelRc<ChatLine>, first: i32, last: i32) -> String {
    use slint::Model as _;
    let (first, last) = (
        first.min(last).max(0) as usize,
        first.max(last).max(0) as usize,
    );
    lines
        .iter()
        .enumerate()
        .filter(|(index, _)| (first..=last).contains(index))
        .map(|(_, line)| chat_row_text(&line))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Puts `text` on the system clipboard (a TOTP key, link or recovery
/// codes); a clipboard that can't be opened is only logged.
fn copy_text(text: &str) {
    try_copy_text(text);
}

/// Like `copy_text`, and tells if the clipboard took the text. The text is
/// never logged, only the error of the clipboard.
fn try_copy_text(text: &str) -> bool {
    match arboard::Clipboard::new().and_then(|mut clipboard| clipboard.set_text(text.to_string())) {
        Ok(()) => true,
        Err(err) => {
            persistence::log_line(&format!("clipboard copy failed: {err}"));
            false
        }
    }
}

/// A new number for the Security page of a sign-in; never zero.
fn next_security_session() -> i32 {
    static LAST: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    LAST.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
}

/// Writes a result on the Security page only while `session`, the one that
/// made the request, is still the session of the page.
fn apply_security_reply(ui: &AppWindow, session: i32, reply: impl FnOnce(&AppWindow)) {
    if ui.get_security_session() == session {
        reply(ui);
    }
}

/// `apply_security_reply` from a worker task.
fn post_security_reply(
    ui: &slint::Weak<AppWindow>,
    session: i32,
    reply: impl FnOnce(&AppWindow) + Send + 'static,
) {
    let _ = ui.upgrade_in_event_loop(move |ui| apply_security_reply(&ui, session, reply));
}

/// Empties every value of Settings > Security and ends its session, so a
/// late reply can't fill the page again.
pub(crate) fn reset_security_page(ui: &AppWindow) {
    ui.set_security_session(0);
    ui.set_security_totp_state("".into());
    ui.set_security_totp_step("".into());
    ui.set_security_totp_secret("".into());
    ui.set_security_totp_uri("".into());
    ui.set_security_totp_qr(slint::Image::default());
    ui.set_security_recovery_codes(slint::ModelRc::default());
    ui.set_security_totp_error("".into());
    ui.set_security_totp_busy(false);
    ui.set_security_password("".into());
    ui.set_security_totp_code("".into());
    ui.set_security_passkey_state("".into());
    ui.set_security_passkey_mode("".into());
    ui.set_security_passkeys(slint::ModelRc::default());
    ui.set_security_passkey_error("".into());
    ui.set_security_passkey_busy(false);
    ui.set_security_passkey_password("".into());
    ui.set_security_passkey_name("".into());
    ui.set_security_passwordless_codes(slint::ModelRc::default());
    ui.set_passkey_origin_saved(false);
    clear_share_link(ui);
    // The page loads its data when the user selects it again.
    if ui.get_settings_section() == "security" {
        ui.set_settings_section("general".into());
    }
}

/// Settings > Security: reads whether TOTP is armed. A per-client token is
/// refused (403 `client_token_scope`) and the page says so; a visitor
/// session has no account, so it asks nothing and the page says that.
async fn handle_security_totp_refresh(state: &WorkerState, ui: &slint::Weak<AppWindow>) {
    let session = state.conn.security_session;
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    if !home::account_security_available(state.home.session_kind()) {
        post_security_reply(ui, session, |ui| {
            ui.set_security_totp_state("visitor".into());
            ui.set_security_totp_error("".into());
        });
        return;
    }
    let status = match client.fetch_totp_status(&token).await {
        Ok(true) => "enabled",
        Ok(false) => "disabled",
        Err(err) => {
            persistence::log_line(&format!("totp status failed: {err:?}"));
            if totp::settings_error_key(&err) == "client-token" {
                "client-token"
            } else {
                "unavailable"
            }
        }
    };
    post_security_reply(ui, session, move |ui| {
        ui.set_security_totp_state(status.into());
        ui.set_security_totp_error("".into());
    });
}

fn set_security_busy(ui: &slint::Weak<AppWindow>, session: i32, busy: bool) {
    post_security_reply(ui, session, move |ui| {
        ui.set_security_totp_busy(busy);
        if busy {
            ui.set_security_totp_error("".into());
        }
    });
}

fn set_security_error(ui: &slint::Weak<AppWindow>, session: i32, err: &GrappaClientError) {
    persistence::log_line(&format!("totp settings refused: {err:?}"));
    let key = totp::settings_error_key(err);
    post_security_reply(ui, session, move |ui| {
        ui.set_security_totp_busy(false);
        ui.set_security_totp_error(key.into());
        if key == "client-token" {
            ui.set_security_totp_state("client-token".into());
        }
    });
}

/// Starts enrolment: shows the unarmed secret as text and QR code and
/// waits for its first code. The password field is cleared either way.
async fn handle_security_totp_start(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    password: String,
) {
    let session = state.conn.security_session;
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    set_security_busy(ui, session, true);
    post_security_reply(ui, session, |ui| ui.set_security_password("".into()));
    match client.start_totp_enrollment(&token, &password).await {
        Ok(enrollment) => {
            state.conn.totp_enrollment = Some(enrollment.enrollment_token.clone());
            let qr = totp::qr_rgb(&enrollment.provisioning_uri);
            post_security_reply(ui, session, move |ui| {
                let image = qr
                    .map(|(side, rgb)| {
                        slint::Image::from_rgb8(slint::SharedPixelBuffer::clone_from_slice(
                            &rgb, side, side,
                        ))
                    })
                    .unwrap_or_default();
                ui.set_security_totp_qr(image);
                ui.set_security_totp_secret(enrollment.secret.into());
                ui.set_security_totp_uri(enrollment.provisioning_uri.into());
                ui.set_security_totp_code("".into());
                ui.set_security_totp_step("enroll".into());
                ui.set_security_totp_busy(false);
            });
        }
        Err(err) => {
            if totp::settings_error_key(&err) == "already-enabled" {
                post_security_reply(ui, session, |ui| {
                    ui.set_security_totp_state("enabled".into())
                });
            }
            set_security_error(ui, session, &err);
        }
    }
}

/// Arms TOTP with the first code and shows the recovery codes, once.
async fn handle_security_totp_confirm(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    code: String,
) {
    let session = state.conn.security_session;
    let (Some(client), Some(token), Some(enrollment)) = (
        state.conn.client.clone(),
        state.conn.token.clone(),
        state.conn.totp_enrollment.clone(),
    ) else {
        return;
    };
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    set_security_busy(ui, session, true);
    match client
        .confirm_totp_enrollment(&token, &enrollment, &code)
        .await
    {
        Ok(codes) => {
            state.conn.totp_enrollment = None;
            post_security_reply(ui, session, move |ui| {
                let codes: Vec<slint::SharedString> = codes.into_iter().map(Into::into).collect();
                ui.set_security_recovery_codes(Rc::new(slint::VecModel::from(codes)).into());
                ui.set_security_totp_secret("".into());
                ui.set_security_totp_uri("".into());
                ui.set_security_totp_qr(slint::Image::default());
                ui.set_security_totp_code("".into());
                ui.set_security_totp_state("enabled".into());
                ui.set_security_totp_step("codes".into());
                ui.set_security_totp_busy(false);
            });
        }
        Err(err) => set_security_error(ui, session, &err),
    }
}

/// Disarms TOTP after re-authenticating with the password.
async fn handle_security_totp_disable(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    password: String,
) {
    let session = state.conn.security_session;
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    set_security_busy(ui, session, true);
    post_security_reply(ui, session, |ui| ui.set_security_password("".into()));
    match client.disable_totp(&token, &password).await {
        Ok(()) => {
            post_security_reply(ui, session, |ui| {
                ui.set_security_totp_state("disabled".into());
                ui.set_security_totp_busy(false);
            });
        }
        Err(err) => set_security_error(ui, session, &err),
    }
}

/// Settings > Security: reads the passkey mode and list. A per-client token
/// is refused (403 `client_token_scope`) and the page says so; a visitor
/// session has no account, so it asks nothing and the page says that.
async fn handle_security_passkeys_refresh(state: &WorkerState, ui: &slint::Weak<AppWindow>) {
    let session = state.conn.security_session;
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    if !home::account_security_available(state.home.session_kind()) {
        post_security_reply(ui, session, |ui| {
            ui.set_security_passkeys(slint::ModelRc::default());
            ui.set_security_passkey_state("visitor".into());
            ui.set_security_passkey_busy(false);
        });
        return;
    }
    match client.fetch_passkeys(&token).await {
        Ok(status) => {
            let mode = passkeys::mode_key(status.mode);
            post_security_reply(ui, session, move |ui| {
                let rows: Vec<PasskeyRow> = status
                    .passkeys
                    .into_iter()
                    .map(|passkey| PasskeyRow {
                        id: passkey.id.into(),
                        name: passkey.name.unwrap_or_default().into(),
                        added: format_iso_timestamp(&passkey.inserted_at).into(),
                        last_used: passkey
                            .last_used_at
                            .as_deref()
                            .map(format_iso_timestamp)
                            .unwrap_or_default()
                            .into(),
                    })
                    .collect();
                ui.set_security_passkeys(Rc::new(slint::VecModel::from(rows)).into());
                ui.set_security_passkey_mode(mode.into());
                ui.set_security_passkey_state("loaded".into());
                ui.set_security_passkey_busy(false);
            });
        }
        Err(err) => {
            persistence::log_line(&format!("passkey status failed: {err:?}"));
            let status = if passkeys::settings_error_key(&err) == "client-token" {
                "client-token"
            } else {
                "unavailable"
            };
            post_security_reply(ui, session, move |ui| {
                ui.set_security_passkeys(slint::ModelRc::default());
                ui.set_security_passkey_state(status.into());
                ui.set_security_passkey_busy(false);
            });
        }
    }
}

/// Deletes a passkey after re-authenticating with the password, then
/// reloads the list. The password field is cleared either way; a passkey
/// that is already gone only refreshes the list.
async fn handle_security_passkey_delete(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    id: String,
    password: String,
) {
    let session = state.conn.security_session;
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    post_security_reply(ui, session, |ui| {
        ui.set_security_passkey_busy(true);
        ui.set_security_passkey_error("".into());
        ui.set_security_passkey_password("".into());
    });
    let key = match client.delete_passkey(&token, &id, &password).await {
        Ok(()) => "",
        Err(err) => {
            persistence::log_line(&format!("passkey delete refused: {err:?}"));
            match passkeys::settings_error_key(&err) {
                "gone" => "",
                key => key,
            }
        }
    };
    if key.is_empty() {
        handle_security_passkeys_refresh(state, ui).await;
    } else {
        post_security_reply(ui, session, move |ui| {
            ui.set_security_passkey_busy(false);
            ui.set_security_passkey_error(key.into());
            if key == "client-token" {
                ui.set_security_passkey_state("client-token".into());
            }
        });
    }
}

/// A Settings > Security change that needs a passkey ceremony.
enum PasskeyChange {
    Add { name: String, password: String },
    Mode { mode: PasskeyMode, password: String },
    Passwordless { recovery_token: String },
}

/// Runs a passkey change in its own task: the system prompt can stay open
/// for minutes, and the worker keeps serving the session meanwhile. The
/// password field is cleared up front; the list is read again at the end.
fn spawn_passkey_change(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    worker_self: &mpsc::UnboundedSender<WorkerCommand>,
    change: PasskeyChange,
) {
    let session = state.conn.security_session;
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    let ui = ui.clone();
    let worker = worker_self.clone();
    post_security_reply(&ui, session, |ui| {
        ui.set_security_passkey_busy(true);
        ui.set_security_passkey_error("".into());
        ui.set_security_passkey_password("".into());
    });
    tokio::spawn(async move {
        let passwordless = matches!(change, PasskeyChange::Passwordless { .. });
        let key = match run_passkey_change(&client, &token, &ui, change).await {
            Ok(()) => "",
            Err(key) => key,
        };
        post_security_reply(&ui, session, move |ui| {
            ui.set_security_passkey_busy(false);
            ui.set_security_passkey_error(key.into());
            if key.is_empty() {
                ui.set_security_passkey_name("".into());
            }
            if key == "client-token" {
                ui.set_security_passkey_state("client-token".into());
            }
            // Only the session that made the change sends the follow-ups.
            // Armed: the recovery codes and their token are done with.
            if passwordless && key.is_empty() {
                let _ = worker.send(WorkerCommand::SecurityPasswordlessCancel);
            }
            let _ = worker.send(WorkerCommand::SecurityPasskeysRefresh);
        });
    });
}

/// Options, ceremony and answer for one change; the error is the page's
/// `security-passkey-error` key.
async fn run_passkey_change(
    client: &GrappaClient,
    token: &str,
    ui: &slint::Weak<AppWindow>,
    change: PasskeyChange,
) -> Result<(), &'static str> {
    let origin = ceremony_origin_for(client.base_url());
    let options = match change {
        PasskeyChange::Add { name, password } => {
            let options = client
                .start_passkey_registration(token, &password, &name)
                .await
                .map_err(|err| {
                    passkey_change_refused("registration options", &err, "add-failed")
                })?;
            let credential =
                ceremony::run_registration(&options, &origin, passkey_parent(ui).await)
                    .await
                    .map_err(|err| passkey_ceremony_failed(&err))?;
            client
                .finish_passkey_registration(token, &credential)
                .await
                .map_err(|err| passkey_change_refused("registration", &err, "add-failed"))?;
            return Ok(());
        }
        PasskeyChange::Mode { mode, password } => client
            .start_passkey_mode_change(token, &password, mode)
            .await
            .map_err(|err| passkey_change_refused("mode options", &err, "mode-failed"))?,
        // A 401 here is the recovery token: bound to this session and good
        // for ten minutes.
        PasskeyChange::Passwordless { recovery_token } => client
            .start_passwordless_activation(token, &recovery_token)
            .await
            .map_err(|err| {
                match passkey_change_refused("passwordless options", &err, "mode-failed") {
                    "refused" => "expired",
                    key => key,
                }
            })?,
    };
    let assertion = ceremony::run_assertion(&options, &origin, passkey_parent(ui).await)
        .await
        .map_err(|err| passkey_ceremony_failed(&err))?;
    client
        .finish_passkey_mode_change(token, &assertion)
        .await
        .map_err(|err| passkey_change_refused("mode change", &err, "mode-failed"))?;
    Ok(())
}

fn passkey_change_refused(
    step: &str,
    err: &GrappaClientError,
    fallback: &'static str,
) -> &'static str {
    persistence::log_line(&format!("passkey {step} refused: {err:?}"));
    match passkeys::settings_error_key(err) {
        "failed" | "gone" => fallback,
        key => key,
    }
}

fn passkey_ceremony_failed(err: &ceremony::CeremonyError) -> &'static str {
    persistence::log_line(&format!("passkey ceremony not run: {err}"));
    passkeys::ceremony_error_key(err)
}

/// First step to passwordless: Grappa makes the recovery codes, shown
/// before anything is armed. They start working only once the passkey
/// assertion of the second step succeeds.
async fn handle_security_passwordless_prepare(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    password: String,
) {
    let session = state.conn.security_session;
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    post_security_reply(ui, session, |ui| {
        ui.set_security_passkey_busy(true);
        ui.set_security_passkey_error("".into());
        ui.set_security_passkey_password("".into());
    });
    match client.prepare_passwordless(&token, &password).await {
        Ok(recovery) => {
            state.conn.passwordless_recovery_token = Some(recovery.recovery_token);
            let codes = recovery.recovery_codes;
            post_security_reply(ui, session, move |ui| {
                let codes: Vec<slint::SharedString> = codes.into_iter().map(Into::into).collect();
                ui.set_security_passwordless_codes(Rc::new(slint::VecModel::from(codes)).into());
                ui.set_security_passkey_busy(false);
            });
        }
        Err(err) => {
            let key = passkey_change_refused("passwordless recovery", &err, "mode-failed");
            post_security_reply(ui, session, move |ui| {
                ui.set_security_passkey_busy(false);
                ui.set_security_passkey_error(key.into());
                if key == "client-token" {
                    ui.set_security_passkey_state("client-token".into());
                }
            });
        }
    }
}

/// Forgets a share link on screen: it is a credential, so it never outlives
/// the moment the user is done with it.
fn clear_share_link(ui: &AppWindow) {
    ui.set_security_share_link("".into());
    ui.set_security_share_expires("".into());
    ui.set_security_share_qr(slint::Image::default());
    ui.set_security_share_error("".into());
    ui.set_security_share_busy(false);
}

/// Settings > Security: mints a share token and shows it as a link and QR
/// code, the way Cicchetto's "open on another device" does. The token only
/// ever lives in the UI properties (never in the log) and is dropped by
/// `clear_share_link`.
async fn handle_security_share_mint(state: &WorkerState, ui: &slint::Weak<AppWindow>) {
    let session = state.conn.security_session;
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    post_security_reply(ui, session, |ui| {
        ui.set_security_share_busy(true);
        ui.set_security_share_error("".into());
    });
    match client.mint_share_token(&token).await {
        Ok(minted) => {
            let link = share::share_link(client.base_url(), &minted.token);
            let qr = totp::qr_rgb(&link);
            let expires = share_expiry_text(&minted.expires_at);
            post_security_reply(ui, session, move |ui| {
                let image = qr
                    .map(|(side, rgb)| {
                        slint::Image::from_rgb8(slint::SharedPixelBuffer::clone_from_slice(
                            &rgb, side, side,
                        ))
                    })
                    .unwrap_or_default();
                ui.set_security_share_qr(image);
                ui.set_security_share_link(link.into());
                ui.set_security_share_expires(expires.into());
                ui.set_security_share_busy(false);
            });
        }
        Err(err) => {
            persistence::log_line(&format!("share token mint refused: {err:?}"));
            let key = share_mint_error_key(&err);
            post_security_reply(ui, session, move |ui| {
                ui.set_security_share_busy(false);
                ui.set_security_share_error(key.into());
            });
        }
    }
}

/// When a share token stops working, in the user's time zone; empty if
/// Grappa's timestamp can't be read.
fn share_expiry_text(expires_at: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(expires_at)
        .map(|expiry| dates::render_date_time(&expiry.with_timezone(&chrono::Local), false))
        .unwrap_or_default()
}

/// Status key for a refused `POST /me/share-token`: a per-client token can't
/// mint one, and neither can an incognito guest.
fn share_mint_error_key(err: &GrappaClientError) -> &'static str {
    match (err.status().map(|status| status.as_u16()), err.code()) {
        (_, Some("client_token_scope")) => "client-token",
        (_, Some("forbidden")) => "incognito",
        (Some(429), _) => "throttled",
        _ => "failed",
    }
}

/// Status key for a refused `POST /auth/share/consume`. Expired and used
/// tokens can't be retried; the user asks the other device for a new one.
fn share_consume_error_key(err: &GrappaClientError) -> &'static str {
    match (err.status().map(|status| status.as_u16()), err.code()) {
        (_, Some("share_token_expired")) => "share-expired",
        (_, Some("share_token_consumed")) => "share-consumed",
        (_, Some("not_found")) | (Some(404), _) => "share-gone",
        (_, Some("too_many_attempts")) | (Some(429), _) => "too-many-attempts",
        (Some(400 | 401), _) => "share-invalid",
        _ => "share-failed",
    }
}

/// Who a consumed share token signed in. A user keeps its account name, so
/// the session is remembered like a password sign-in. A guest (visitor) has
/// no name to key a remembered bearer by, so it runs as an unnamed guest
/// session that isn't remembered.
fn shared_identity(subject: Option<&Value>, me: &MeResponse) -> (String, bool) {
    let kind = subject
        .and_then(|subject| subject.get("kind"))
        .and_then(Value::as_str)
        .or(me.kind.as_deref());
    let name = subject
        .and_then(|subject| subject.get("name"))
        .and_then(Value::as_str)
        .or(me.name.as_deref())
        .filter(|name| !name.is_empty());
    match (kind, name) {
        (Some("visitor"), _) | (_, None) => (String::new(), true),
        (_, Some(name)) => (name.to_string(), false),
    }
}

/// Signs in with a share token (or the link holding it) pasted on the share
/// screen. The answer is login-shaped, so the session is finished like any
/// other sign-in. The token is single use: it is never logged, and the
/// field is emptied once it has been spent.
async fn handle_share_consume(
    state: &mut WorkerState,
    session_events: &mut Option<mpsc::UnboundedReceiver<SessionEvent>>,
    ui: &slint::Weak<AppWindow>,
    server_url: String,
    input: String,
) {
    let Some(share_token) = share::token_from_input(&input) else {
        let _ = ui.upgrade_in_event_loop(|ui| {
            ui.set_connecting(false);
            ui.set_status_kind("share-invalid".into());
        });
        return;
    };
    let language_choices = local_choices();
    let server_url = normalize_server_url(&server_url);
    remember_server_url(&server_url);

    let client = GrappaClient::new(server_url.clone());
    persistence::log_line(&format!(
        "connect attempt: server={server_url} auth=share_token"
    ));
    let result = bootstrap_with_share_token(&client, &share_token).await;
    let (identifier, is_guest_attempt) = match &result {
        Ok(outcome) => shared_identity(outcome.subject.as_ref(), &outcome.me),
        Err(_) => (String::new(), false),
    };
    if result.is_ok() {
        let _ = ui.upgrade_in_event_loop(|ui| ui.set_share_token_input("".into()));
    }
    let context = ConnectContext {
        client,
        server_url,
        identifier,
        is_guest_attempt,
        typed_password: None,
        used_remembered_password: false,
        language_choices,
    };
    finish_connect(state, session_events, ui, context, result).await;
}

/// The account name and recovery code as they go to Grappa: the name
/// trimmed and the code without the whitespace a copy or a dash-grouped
/// paste can carry. `None` when either is empty.
fn recovery_input(identifier: &str, code: &str) -> Option<(String, String)> {
    let identifier = identifier.trim();
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    (!identifier.is_empty() && !code.is_empty()).then(|| (identifier.to_string(), code))
}

/// Status key for a refused `POST /auth/passkeys/recover`. Grappa answers a
/// wrong, already used or unknown-account code with the same opaque 401
/// (recovery codes don't expire), so one message covers them; a throttle
/// and a busy server are told apart because waiting is the only fix.
fn recovery_error_key(err: &GrappaClientError) -> &'static str {
    match (err.status().map(|status| status.as_u16()), err.code()) {
        (Some(429), _) | (_, Some("too_many_attempts")) => "totp-throttled",
        (Some(503), _) | (_, Some("db_unavailable")) => "recovery-busy",
        (Some(401), _) | (_, Some("invalid_two_factor")) => "recovery-invalid",
        _ => "recovery-failed",
    }
}

/// Signs a passwordless account in with a recovery code from the recovery
/// screen, then finishes the session like any other sign-in. The code is
/// spent by the server and is never logged or kept.
async fn handle_recovery_sign_in(
    state: &mut WorkerState,
    session_events: &mut Option<mpsc::UnboundedReceiver<SessionEvent>>,
    ui: &slint::Weak<AppWindow>,
    server_url: String,
    identifier: String,
    code: String,
) {
    let Some((identifier, code)) = recovery_input(&identifier, &code) else {
        let _ = ui.upgrade_in_event_loop(|ui| {
            ui.set_connecting(false);
            ui.set_status_kind("recovery-invalid".into());
        });
        return;
    };
    let language_choices = local_choices();
    let server_url = normalize_server_url(&server_url);
    remember_server_url(&server_url);

    let client = GrappaClient::new(server_url.clone());
    persistence::log_line(&format!(
        "connect attempt: server={server_url} identifier={identifier} guest=false \
         auth=recovery_code"
    ));
    let result = bootstrap_with_recovery_code(&client, &identifier, &code).await;
    let context = ConnectContext {
        client,
        server_url,
        identifier,
        is_guest_attempt: false,
        typed_password: None,
        used_remembered_password: false,
        language_choices,
    };
    finish_connect(state, session_events, ui, context, result).await;
}

/// Shows the code step of a two-factor sign-in, with `status` ("" or a
/// `totp-*` key) under the field.
fn show_totp_step(ui: &slint::Weak<AppWindow>, status: &'static str) {
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_connecting(false);
        ui.set_status_message("".into());
        ui.set_status_kind(status.into());
        ui.set_screen("totp".into());
    });
}

/// Status key for a refused `POST /auth/totp/verify`. An expired challenge
/// can't be retried: the sign-in starts again from the password.
fn totp_error_key(err: &GrappaClientError) -> &'static str {
    match (err.status().map(|status| status.as_u16()), err.code()) {
        (_, Some("two_factor_challenge_expired")) => "totp-expired",
        (_, Some("invalid_two_factor")) | (Some(401), None) => "totp-invalid",
        (Some(429), _) | (_, Some("too_many_attempts")) => "totp-throttled",
        _ => "totp-failed",
    }
}

/// Verifies the pending sign-in's code. Success finishes the sign-in like
/// any other; a wrong code or a throttle keeps the step open (the
/// challenge stays valid for its five minutes); an expired challenge goes
/// back to the password.
async fn handle_totp_verify(
    state: &mut WorkerState,
    session_events: &mut Option<mpsc::UnboundedReceiver<SessionEvent>>,
    ui: &slint::Weak<AppWindow>,
    code: String,
) {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let Some(pending) = state.conn.pending_totp.take() else {
        return;
    };
    let Some(challenge_token) = pending.challenge_token.clone() else {
        state.conn.pending_totp = Some(pending);
        return;
    };
    if code.is_empty() {
        state.conn.pending_totp = Some(pending);
        show_totp_step(ui, "totp-invalid");
        return;
    }
    let result = bootstrap_with_totp(&pending.context.client, &challenge_token, &code).await;
    match result {
        Err(BootstrapError::TwoFactor(err)) => {
            persistence::log_line(&format!("totp verify refused: {err:?}"));
            let key = totp_error_key(&err);
            if key == "totp-expired" {
                let _ = ui.upgrade_in_event_loop(|ui| {
                    ui.set_connecting(false);
                    ui.set_totp_code("".into());
                    ui.set_screen("connect".into());
                    ui.set_status_kind("totp-expired".into());
                });
            } else {
                state.conn.pending_totp = Some(pending);
                show_totp_step(ui, key);
            }
        }
        other => {
            let _ = ui.upgrade_in_event_loop(|ui| ui.set_totp_code("".into()));
            finish_connect(state, session_events, ui, pending.context, other).await;
        }
    }
}

/// Signs in with a passkey (issue #160). The options, the ceremony and
/// the verify go through one client: Grappa binds a challenge to its
/// caller's address.
async fn handle_passkey_sign_in(
    state: &mut WorkerState,
    session_events: &mut Option<mpsc::UnboundedReceiver<SessionEvent>>,
    ui: &slint::Weak<AppWindow>,
    request: PasskeySignIn,
) {
    match request {
        PasskeySignIn::SecondFactor => {
            handle_passkey_second_factor(state, session_events, ui).await;
        }
        PasskeySignIn::Passwordless {
            server_url,
            identifier,
        } => {
            handle_passkey_login(state, session_events, ui, server_url, identifier).await;
        }
    }
}

/// Finishes the pending password sign-in with a passkey. A ceremony that
/// didn't run leaves the challenge usable for another try; once Grappa has
/// answered it is spent, and only the code door (if any) is left.
async fn handle_passkey_second_factor(
    state: &mut WorkerState,
    session_events: &mut Option<mpsc::UnboundedReceiver<SessionEvent>>,
    ui: &slint::Weak<AppWindow>,
) {
    let Some(mut pending) = state.conn.pending_totp.take() else {
        return;
    };
    let Some(options) = pending.passkey.take() else {
        state.conn.pending_totp = Some(pending);
        show_totp_step(ui, "");
        return;
    };
    let origin = ceremony_origin_for(&pending.context.server_url);
    let parent = passkey_parent(ui).await;
    let assertion = match ceremony::run_assertion(&options, &origin, parent).await {
        Ok(assertion) => assertion,
        Err(err) => {
            persistence::log_line(&format!("passkey second factor not run: {err}"));
            pending.passkey = Some(options);
            state.conn.pending_totp = Some(pending);
            show_totp_step(ui, passkeys::ceremony_error_key(&err));
            return;
        }
    };
    let verified = pending
        .context
        .client
        .verify_passkey_second_factor(&assertion)
        .await;
    match verified {
        Ok(login) => {
            let result = bootstrap_with_bearer(&pending.context.client, &login.token).await;
            let _ = ui.upgrade_in_event_loop(|ui| ui.set_totp_code("".into()));
            finish_connect(state, session_events, ui, pending.context, result).await;
        }
        Err(err) => {
            persistence::log_line(&format!("passkey second factor refused: {err:?}"));
            let key = passkeys::sign_in_error_key(&err);
            if pending.challenge_token.is_some() {
                state.conn.pending_totp = Some(pending);
                let _ = ui.upgrade_in_event_loop(|ui| ui.set_totp_passkey_offered(false));
                show_totp_step(ui, key);
            } else {
                show_connect_error(ui, key);
            }
        }
    }
}

/// Signs a passwordless account in from the connect screen: no password,
/// just a discoverable passkey for the server's RP ID.
async fn handle_passkey_login(
    state: &mut WorkerState,
    session_events: &mut Option<mpsc::UnboundedReceiver<SessionEvent>>,
    ui: &slint::Weak<AppWindow>,
    server_url: String,
    identifier: String,
) {
    let language_choices = local_choices();
    let server_url = normalize_server_url(&server_url);
    remember_server_url(&server_url);
    let identifier = identifier.trim().to_string();
    let client = GrappaClient::new(server_url.clone());
    persistence::log_line(&format!(
        "connect attempt: server={server_url} identifier={identifier} guest=false auth=passkey"
    ));
    let options = match client.passkey_login_options(&identifier).await {
        Ok(options) => options,
        Err(err) => {
            persistence::log_line(&format!("passkey sign-in options refused: {err:?}"));
            show_connect_error(ui, passkeys::sign_in_error_key(&err));
            return;
        }
    };
    let origin = ceremony_origin_for(&server_url);
    let parent = passkey_parent(ui).await;
    let assertion = match ceremony::run_assertion(&options, &origin, parent).await {
        Ok(assertion) => assertion,
        Err(err) => {
            persistence::log_line(&format!("passkey sign-in not run: {err}"));
            show_connect_error(ui, passkeys::ceremony_error_key(&err));
            return;
        }
    };
    let verified = client.verify_passkey_login(&assertion).await;
    let result = match verified {
        Ok(login) => bootstrap_with_bearer(&client, &login.token).await,
        Err(err) => {
            persistence::log_line(&format!("passkey sign-in refused: {err:?}"));
            show_connect_error(ui, passkeys::sign_in_error_key(&err));
            return;
        }
    };
    let context = ConnectContext {
        client,
        server_url,
        identifier,
        is_guest_attempt: false,
        typed_password: None,
        used_remembered_password: false,
        language_choices,
    };
    finish_connect(state, session_events, ui, context, result).await;
}

/// The origin a ceremony with `server_url` claims: the per-server override
/// when one is saved, else the one rebuilt from the URL (issue #163).
fn ceremony_origin_for(server_url: &str) -> String {
    let saved = persistence::load_passkey_origin_override(server_url);
    passkey_origin(server_url, saved.as_deref())
}

/// Cordiale's window, read on the UI thread, for the system passkey
/// dialog to sit on.
async fn passkey_parent(ui: &slint::Weak<AppWindow>) -> Option<ceremony::ParentWindow> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        let _ = sender.send(ceremony::parent_window(ui.window()));
    });
    receiver.await.ok().flatten()
}

/// Back to the connect screen with `key` under the form.
fn show_connect_error(ui: &slint::Weak<AppWindow>, key: &'static str) {
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_connecting(false);
        ui.set_totp_code("".into());
        ui.set_screen("connect".into());
        ui.set_status_message("".into());
        ui.set_status_kind(key.into());
    });
}

/// The subject label for the realtime topics: `/me`'s label when it gives
/// one, otherwise `guest` for a guest sign-in and the typed name for an
/// account (older servers).
fn realtime_identifier(me: &MeResponse, guest: bool, typed: &str) -> String {
    me.topic_label().unwrap_or_else(|| {
        if guest {
            "guest".to_string()
        } else {
            typed.to_string()
        }
    })
}

/// Whether `nick` appears in `members` holding op or any role the network
/// ranks above it, comparing nicks under the network's case mapping — gates
/// `MemberContextMenu`'s Op/Deop/Voice/Devoice/Kick/Ban items, as accurate as
/// `members` (snapshots plus live MODE changes). The server still checks
/// every action.
fn is_own_nick_an_op(
    members: &[MemberEntry],
    nick: &str,
    casemapping: cordiale_core::isupport::CaseMapping,
    ranking: &MemberRanking,
) -> bool {
    members
        .iter()
        .any(|(name, prefix)| casemapping.nick_eq(name, nick) && ranking.is_op_or_above(prefix))
}

/// Whether the current nick of `network` holds op in `members`. A network
/// with no known nick never gets moderation items.
fn can_moderate_members(
    state: &WorkerState,
    network: &str,
    members: &[MemberEntry],
    ranking: &MemberRanking,
) -> bool {
    state.networks.own_nicks.get(network).is_some_and(|nick| {
        is_own_nick_an_op(members, nick, network_casemapping(state, network), ranking)
    })
}

/// What `$C` means in an alias: the channel of the open window, the peer of
/// an open query, nothing in the status window or with no window open.
fn alias_target(state: &WorkerState) -> Option<String> {
    if let Some((network, nick)) = open_locked_window(state) {
        return Some(query_send_target(state, &network, &nick));
    }
    let (network, channel) = state.windows.current_channel.as_ref()?;
    if state.windows.current_query {
        Some(query_send_target(state, network, channel))
    } else if channel == SERVER_WINDOW_NAME {
        None
    } else {
        Some(channel.clone())
    }
}

async fn handle_send_message(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    body: String,
    snapshot: Option<Aliases>,
) -> unsent::SendOutcome {
    use unsent::SendOutcome::{Done, Failed};
    // A locked window sends text through the E2E engine only, never as plain
    // text. A line with a slash goes on as a command of the real peer.
    let locked = open_locked_window(state);
    if let Some((network, nick)) = &locked {
        if !body.trim_start().starts_with('/') {
            return handle_send_locked(state, ui, network.clone(), nick.clone(), body).await;
        }
    } else if state.windows.current_query && !state.windows.current_query_ready {
        return Failed;
    }
    let body = if body.trim_start().starts_with('/') {
        let aliases = match snapshot {
            Some(aliases) => aliases,
            None => user_aliases(state).await,
        };
        let target = alias_target(state);
        match cordiale_core::slash::expand_aliases(&body, &aliases, target.as_deref()) {
            Ok(line) => line,
            Err(AliasError::TooDeep(chain)) => {
                set_command_status(ui, "alias-too-deep", chain);
                return Failed;
            }
            Err(AliasError::NoTarget(alias)) => {
                set_command_status(ui, "alias-no-target", alias);
                return Failed;
            }
        }
    } else {
        body
    };
    let (Some(client), Some(token), Some((network, window))) = (
        &state.conn.client,
        &state.conn.token,
        &state.windows.current_channel,
    ) else {
        let _ = ui.upgrade_in_event_loop(|ui| ui.set_status_kind("no-active-network".into()));
        return Failed;
    };
    // The network context of a command in a locked window is the real peer,
    // never the display name with the lock label. A command for the window
    // itself, such as `/query` with no nick, reads the open window.
    let channel = locked.as_ref().map_or(window, |(_, nick)| nick);
    if let Some((locked_network, nick)) = &locked {
        let (locked_network, nick) = (locked_network.clone(), nick.clone());
        // A CTCP ACTION to the peer of this window goes out encrypted.
        if let Some(words) =
            locked_ctcp_action(&body, &nick, network_casemapping(state, &locked_network))
        {
            return handle_send_locked_action(state, ui, locked_network, nick, words).await;
        }
        match classify_locked_input(&body) {
            LockedInput::Text(text) => {
                return handle_send_locked(state, ui, locked_network, nick, text).await;
            }
            LockedInput::Action(words) => {
                return handle_send_locked_action(state, ui, locked_network, nick, words).await;
            }
            LockedInput::NowPlaying => {
                return match now_playing_text(&radio_now_playing(), std::time::Instant::now()) {
                    Ok(line) => {
                        handle_send_locked_action(state, ui, locked_network, nick, line).await
                    }
                    Err((kind, station)) => {
                        set_command_status(ui, kind, station);
                        Failed
                    }
                };
            }
            LockedInput::Reject => {
                let _ = ui.upgrade_in_event_loop(|ui| ui.set_status_kind("e2e-text-only".into()));
                return Failed;
            }
            LockedInput::Command => {}
        }
    }
    if channel == SERVER_WINDOW_NAME && !body.trim_start().starts_with('/') {
        let _ = ui.upgrade_in_event_loop(|ui| {
            ui.set_status_kind("server-window-commands-only".into());
        });
        return Failed;
    }

    // `/links` isn't a chat message: it asks for the active server's
    // topology graph, same request the old per-network sidebar button
    // used to send — moved here since a button per connected network
    // doesn't scale (the user may have a dozen networks joined at once).
    if body.trim() == "/links" {
        handle_request_links(state, network.clone());
        return Done;
    }
    // `/recover` starts Grappa's guided NickServ identity recovery on the
    // active network; progress arrives only as `recover_progress` pushes,
    // which open the panel — nothing is shown optimistically, like Cicchetto.
    if body.trim() == "/recover" {
        send_user_network_verb(state, network, "recover");
        return Done;
    }
    // `/mentions` reopens the last away summary of the active network.
    if body.trim().eq_ignore_ascii_case("/mentions") {
        let bundle = state.panels.mentions_bundles.get(network.as_str()).cloned();
        match bundle {
            Some(view) => show_reply_view(state, ui, view),
            None => {
                let ui = ui.clone();
                let _ = ui.upgrade_in_event_loop(|ui| {
                    ui.set_status_kind("no-mentions".into());
                });
            }
        }
        return Done;
    }
    // `/archive` lists the active network's archived windows.
    if body.trim().eq_ignore_ascii_case("/archive") {
        let network = network.clone();
        open_archive(state, ui, network).await;
        return Done;
    }
    // `/list [search]` opens the channel directory of the active network.
    if let Some(query) = parse_list_command(&body) {
        let network = network.clone();
        open_directory(state, ui, network, query).await;
        return Done;
    }
    // Commands answered by a requester reply (shown on the reply screen,
    // never as a chat line) are pushed on the user topic, not sent as text.
    if let Some(command) = parse_reply_command(&body, channel) {
        match command {
            ReplyCommand::Request { verb, payload } => {
                if verb == "lusers" {
                    state.panels.lusers_requested.insert(network.to_string());
                }
                send_user_verb(state, network, verb, payload);
            }
            ReplyCommand::Usage => {
                let ui = ui.clone();
                let _ = ui.upgrade_in_event_loop(|ui| {
                    ui.set_status_kind("command-usage".into());
                });
                return Failed;
            }
        }
        return Done;
    }
    let chantypes = network_chantypes(&state.networks.isupport_by_network, network);
    if let Some(command) = cordiale_core::slash::parse_for_network(&body, chantypes) {
        let label = body
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_string();
        let (network, channel) = (network.clone(), channel.clone());
        return run_slash_command(state, ui, network, channel, command, label).await;
    }

    // A locked window never sends plain text.
    if locked.is_some() {
        let _ = ui.upgrade_in_event_loop(|ui| ui.set_status_kind("e2e-text-only".into()));
        return Failed;
    }
    let request = SendMessageRequest::plain(body);
    let target = if state.windows.current_query {
        query_send_target(state, network, channel)
    } else {
        channel.clone()
    };
    match client.send_message(token, network, &target, &request).await {
        Ok(_) => {
            set_chat_follow_bottom(state, ui);
            Done
        }
        Err(err) => {
            set_send_failed_status(ui, &err);
            Failed
        }
    }
}

/// The status bar's wait, in whole seconds (at least 1).
fn wait_secs(wait: std::time::Duration) -> i32 {
    i32::try_from(cordiale_core::backoff::display_seconds(wait)).unwrap_or(i32::MAX)
}

/// Tells the user how long the server asked them to hold off.
fn set_rate_limited_status(ui: &slint::Weak<AppWindow>, wait: std::time::Duration) {
    let secs = wait_secs(wait);
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_status_retry_secs(secs);
        ui.set_status_kind("rate-limited".into());
    });
}

/// The status key of an IRC write refused with `not_registered`: Grappa is
/// still connecting to the network, so nothing was sent.
const NETWORK_CONNECTING: &str = "network-connecting";

fn set_network_connecting_status(ui: &slint::Weak<AppWindow>) {
    let _ = ui.upgrade_in_event_loop(|ui| ui.set_status_kind(NETWORK_CONNECTING.into()));
}

/// The server did not confirm a post: it can have gone out.
fn set_send_uncertain_status(ui: &slint::Weak<AppWindow>) {
    let _ = ui.upgrade_in_event_loop(|ui| ui.set_status_kind("send-uncertain".into()));
}

/// Reports a message post that failed: the network that is still
/// connecting, the wait a throttle (`429`) asked for when it gave one, the
/// generic failure otherwise.
fn set_send_failed_status(ui: &slint::Weak<AppWindow>, err: &GrappaClientError) {
    if err.is_not_registered() {
        return set_network_connecting_status(ui);
    }
    if unsent::is_uncertain(err) {
        return set_send_uncertain_status(ui);
    }
    match err.retry_after() {
        Some(wait) if err.status().is_some_and(|status| status.as_u16() == 429) => {
            set_rate_limited_status(ui, wait);
        }
        _ => {
            let _ = ui.upgrade_in_event_loop(|ui| {
                ui.set_status_kind("send-failed".into());
            });
        }
    }
}

/// Uploads a picked file to Grappa (`POST /api/uploads`) and posts its link
/// in the open window, as Cicchetto does: attachments stay plain messages,
/// prefixed by the category emoji (`📸 <url>` for an image). Types the
/// server would refuse, and files over the advertised per-file cap, are
/// stopped before uploading.
async fn handle_attach_file(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    file: reviewed_file::ReviewedFile,
    (options, captured): (UploadOptions, AttachTarget),
    (worker_self, shrink_notices): (
        &mpsc::UnboundedSender<WorkerCommand>,
        Arc<Mutex<ShrinkNoticeTracker>>,
    ),
) {
    let filename = file
        .path()
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let set_status = |kind: &'static str, name: String| {
        let ui = ui.clone();
        let _ = ui.upgrade_in_event_loop(move |ui| {
            ui.set_status_attach_name(name.into());
            ui.set_status_kind(kind.into());
        });
    };
    // The file goes only where the user attached it, and in the same way.
    if attach_target(state).as_ref() != Some(&captured) {
        temp_files::discard_generated(file.path());
        set_status("attach-destination-changed", filename);
        return;
    }
    // A locked window never uses the plain upload: its files are sealed on
    // this device and go up as ciphertext only. Nothing here falls back to
    // the plain path.
    if captured.encrypted {
        e2e_files::handle_attach_locked(
            state,
            ui,
            (captured.network, captured.target),
            file,
            options,
            worker_self,
            shrink_notices,
        );
        return;
    }
    // A generated file is removed when the last reader drops this owner,
    // also on a failure below. A file the user picked is never removed.
    let owned = temp_files::Owned::new(file.path().to_path_buf());
    // The captured destination is where the link goes, even if another
    // window is opened while the file is on its way.
    let AttachTarget {
        network,
        target: channel,
        ..
    } = captured;
    if channel == SERVER_WINDOW_NAME {
        let _ = ui.upgrade_in_event_loop(|ui| {
            ui.set_status_kind("server-window-commands-only".into());
        });
        return;
    }
    if state.windows.current_query && !state.windows.current_query_ready {
        return;
    }
    let Some((mime, category)) = mime_for_filename(&filename) else {
        set_status("attach-unsupported-type", filename);
        return;
    };
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    if options.shrink && category == UploadCategory::Video {
        if !video_processing::is_available() {
            set_status("attach-shrink-unavailable", filename);
            return;
        }
        let video_cap = state
            .prefs
            .upload_limits
            .as_ref()
            .map(|limits| upload_cap(limits, category));
        // Too many files already wait: the new one is refused, not queued.
        let Ok(queued) = UPLOAD_QUEUE.try_acquire() else {
            set_status("attach-failed", filename);
            return;
        };
        let shrink_notice = begin_shrink_notice(ui, &shrink_notices, filename.clone());
        let job = UploadJob {
            client,
            token,
            network,
            channel,
            ui: ui.clone(),
            filename,
            expire: options.expire,
            shrink_notice: Some(shrink_notice),
        };
        // The encoder takes as long as the video does: its own task keeps
        // session frames and other commands moving meanwhile.
        let work = shrink_and_upload(
            job,
            file,
            video_cap,
            state.conn.shrink_cancel.clone(),
            queued,
        );
        tokio::spawn(async move {
            let _owned = owned;
            work.await;
        });
        return;
    }
    let cap = state
        .prefs
        .upload_limits
        .as_ref()
        .map(|limits| upload_cap(limits, category));
    // No progress or success text: the outcome goes to the log, and a stale
    // status from an earlier attempt is cleared, raw message included.
    let _ = ui.upgrade_in_event_loop(|ui| {
        ui.set_status_kind("".into());
        ui.set_status_message("".into());
    });
    let job = UploadJob {
        client,
        token,
        network,
        channel,
        ui: ui.clone(),
        filename,
        expire: options.expire,
        shrink_notice: None,
    };
    // Too many files already wait: the new one is refused, not queued.
    let Ok(queued) = UPLOAD_QUEUE.try_acquire() else {
        set_status("attach-failed", job.filename);
        return;
    };
    // A slow upload takes up to ten minutes: its own task keeps session
    // frames and other commands moving meanwhile.
    let work = stage_and_upload(
        job,
        mime,
        category,
        (file, cap),
        state.conn.shrink_cancel.clone(),
        queued,
    );
    tokio::spawn(async move {
        let _owned = owned;
        work.await;
    });
}

/// How many uploads may be on the wire at once. The others wait for a slot.
const MAX_ACTIVE_UPLOADS: usize = 3;

/// How many uploads may be accepted at once, those on the wire included. Each
/// one holds a private copy of its file on disk until it is read.
const MAX_QUEUED_UPLOADS: usize = 8;

static UPLOAD_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_ACTIVE_UPLOADS);

static UPLOAD_QUEUE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_QUEUED_UPLOADS);

/// Set when the session ends. The uploads of that session wait on it, so a
/// request in flight is dropped at once. Videos being shrunk poll `flag`.
#[derive(Default)]
struct CancelFlag {
    flag: std::sync::atomic::AtomicBool,
    wake: tokio::sync::Notify,
}

impl CancelFlag {
    fn cancel(&self) {
        self.flag.store(true, std::sync::atomic::Ordering::Relaxed);
        self.wake.notify_waiters();
    }

    fn is_cancelled(&self) -> bool {
        self.flag.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Ends when `cancel` is called, or at once if it was called before.
    async fn cancelled(&self) {
        let mut wake = std::pin::pin!(self.wake.notified());
        // Listen first, then look at the flag: a cancel in between is seen.
        wake.as_mut().enable();
        if !self.is_cancelled() {
            wake.await;
        }
    }
}

/// Runs `work` until it ends or `cancel` is set. Gives `None` when the flag
/// stopped it: the work is dropped, and with it any request in flight.
async fn run_unless_cancelled<F: std::future::Future>(
    cancel: &CancelFlag,
    work: F,
) -> Option<F::Output> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        output = work => Some(output),
    }
}

/// A file to upload. A copy made for the upload is deleted when this drops.
struct UploadFile {
    path: std::path::PathBuf,
    /// The largest size the server accepts, when it is known.
    cap: Option<u64>,
    /// Holds the private copy: it is deleted when this drops.
    _copy: Option<tempfile::TempPath>,
}

/// Copies the file the user confirmed into a private file, so that a change
/// to the original while the upload waits is not sent. Gives the status key
/// of the failure.
fn stage_upload_file(
    reviewed: &reviewed_file::ReviewedFile,
    cap: Option<u64>,
) -> Result<UploadFile, &'static str> {
    use std::io::Read;
    let path = reviewed.source();
    if !reviewed.is_unchanged() {
        return Err("attach-source-changed");
    }
    let meta = std::fs::metadata(path).map_err(|err| {
        persistence::log_line(&format!("attachment read failed: {err}"));
        "attach-read-failed"
    })?;
    if cap.is_some_and(|cap| meta.len() > cap) {
        return Err("attach-too-large");
    }
    let read_failed = |err: std::io::Error| {
        persistence::log_line(&format!("attachment copy failed: {err}"));
        "attach-read-failed"
    };
    let source = std::fs::File::open(path).map_err(read_failed)?;
    // A new file with a random name, readable by the owner only. It is never
    // an existing file or a link, and a failed copy deletes it.
    let mut copy = temp_files::SCRATCH
        .create(|dir| {
            tempfile::Builder::new()
                .prefix("cordiale-upload-")
                .tempfile_in(dir)
        })
        .map_err(read_failed)?;
    // The file may have grown since the check: copy one byte more than the
    // cap, which is enough for the size check after the read.
    let limit = cap.map_or(u64::MAX, |cap| cap.saturating_add(1));
    temp_files::SCRATCH
        .copy(&mut source.take(limit), &mut copy)
        .map_err(read_failed)?;
    // The file must be the reviewed one after the copy as well. The copy
    // is deleted when it drops here.
    if !reviewed.is_unchanged() {
        return Err("attach-source-changed");
    }
    let copy = copy.into_temp_path();
    Ok(UploadFile {
        path: copy.to_path_buf(),
        cap,
        _copy: Some(copy),
    })
}

/// Copies the file, then hands it to `upload_and_post`. `queued` is held
/// until the upload ends.
async fn stage_and_upload(
    job: UploadJob,
    mime: &'static str,
    category: UploadCategory,
    (reviewed, cap): (reviewed_file::ReviewedFile, Option<u64>),
    cancel: std::sync::Arc<CancelFlag>,
    queued: tokio::sync::SemaphorePermit<'static>,
) {
    let Some(task) = temp_files::SCRATCH.begin_task() else {
        return;
    };
    let staged = tokio::task::spawn_blocking(move || {
        let _task = task;
        stage_upload_file(&reviewed, cap)
    })
    .await;
    match staged {
        Ok(Ok(file)) => upload_and_post(job, mime, category, file, cancel).await,
        Ok(Err(kind)) => set_session_attach_status(&job.ui, &cancel, kind, job.filename),
        Err(err) => {
            persistence::log_line(&format!("attachment copy task failed: {err}"));
            set_session_attach_status(&job.ui, &cancel, "attach-read-failed", job.filename);
        }
    }
    drop(queued);
}

/// What the user chose for one upload, fixed when they confirm it (or when
/// the question is off, from the saved defaults) and carried unchanged to
/// the upload: Settings changing meanwhile doesn't touch it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UploadOptions {
    /// The lifetime to request (`expire`), `None` for the server's default.
    expire: Option<i64>,
    /// Shrink the video first. Ignored for other types of file.
    shrink: bool,
}

/// Stops the videos being shrunk for the session that is ending, so that
/// they are not uploaded under the next one. It also stops the avatar and
/// wallpaper uploads. Later uploads get a fresh flag.
fn cancel_video_shrinks(state: &mut WorkerState) {
    state.conn.shrink_cancel.cancel();
    state.conn.shrink_cancel = new_session_cancel();
}

/// Gives access to the cancel flag of the current session, for the logout and
/// the exit.
#[cfg(not(test))]
fn with_session_cancel<R>(work: impl FnOnce(&mut Option<std::sync::Arc<CancelFlag>>) -> R) -> R {
    static SESSION_CANCEL: Mutex<Option<std::sync::Arc<CancelFlag>>> = Mutex::new(None);
    work(
        &mut SESSION_CANCEL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// The tests run in parallel. Each test thread has its own session, so that
/// the logout of one test does not stop the uploads of another test.
#[cfg(test)]
fn with_session_cancel<R>(work: impl FnOnce(&mut Option<std::sync::Arc<CancelFlag>>) -> R) -> R {
    thread_local! {
        static SESSION_CANCEL: RefCell<Option<std::sync::Arc<CancelFlag>>> =
            const { RefCell::new(None) };
    }
    SESSION_CANCEL.with(|current| work(&mut current.borrow_mut()))
}

/// A flag for a new session. It is already set when the application closes.
fn new_session_cancel() -> std::sync::Arc<CancelFlag> {
    let flag = std::sync::Arc::new(CancelFlag::default());
    with_session_cancel(|current| {
        if temp_files::SCRATCH.is_closing() {
            flag.cancel();
        }
        *current = Some(flag.clone());
    });
    flag
}

/// Cancels the file work of the current session. It does not go through the
/// worker, which can be busy. A logout calls it. The exit calls it after
/// `temp_files::SCRATCH.stop()`.
fn cancel_session_files() {
    with_session_cancel(|current| {
        if let Some(flag) = current.as_ref() {
            flag.cancel();
        }
    });
}

/// Where an upload goes and how: everything the task that sends it needs,
/// taken when the file is accepted so that it doesn't depend on what the
/// window shows when the upload ends.
struct UploadJob {
    client: GrappaClient,
    token: String,
    network: String,
    channel: String,
    ui: slint::Weak<AppWindow>,
    filename: String,
    expire: Option<i64>,
    /// Present only while this job is shrinking a video.
    shrink_notice: Option<ShrinkNoticeOperation>,
}

type SharedShrinkNoticeTracker = Arc<Mutex<ShrinkNoticeTracker>>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct ShrinkNotice {
    operation_id: u64,
    message: String,
}

#[derive(Default)]
struct ShrinkNoticeTracker {
    next_operation_id: u64,
    active: BTreeMap<u64, String>,
    dismissed: HashSet<u64>,
}

impl ShrinkNoticeTracker {
    fn start(&mut self, message: String) -> u64 {
        self.next_operation_id = self.next_operation_id.checked_add(1).unwrap_or(1);
        let operation_id = self.next_operation_id;
        self.active.insert(operation_id, message);
        operation_id
    }

    fn update(&mut self, operation_id: u64, message: String) -> Option<ShrinkNotice> {
        if let Some(current) = self.active.get_mut(&operation_id) {
            *current = message;
        }
        self.current()
    }

    fn dismiss(&mut self, operation_id: u64) -> Option<ShrinkNotice> {
        if self.active.contains_key(&operation_id) {
            self.dismissed.insert(operation_id);
        }
        self.current()
    }

    fn finish(&mut self, operation_id: u64) -> Option<ShrinkNotice> {
        self.active.remove(&operation_id);
        self.dismissed.remove(&operation_id);
        self.current()
    }

    fn current(&self) -> Option<ShrinkNotice> {
        for (&operation_id, message) in self.active.iter().rev() {
            if !self.dismissed.contains(&operation_id) {
                return Some(ShrinkNotice {
                    operation_id,
                    message: message.clone(),
                });
            }
        }
        None
    }
}

#[derive(Clone)]
struct ShrinkNoticeOperation {
    operation_id: u64,
    tracker: SharedShrinkNoticeTracker,
}

fn begin_shrink_notice(
    ui: &slint::Weak<AppWindow>,
    tracker: &SharedShrinkNoticeTracker,
    message: String,
) -> ShrinkNoticeOperation {
    let mut state = tracker
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let operation_id = state.start(message);
    push_shrink_notice_locked(ui, &state, None);
    ShrinkNoticeOperation {
        operation_id,
        tracker: Arc::clone(tracker),
    }
}

fn update_shrink_notice(
    ui: &slint::Weak<AppWindow>,
    operation: &ShrinkNoticeOperation,
    message: String,
) {
    let mut tracker = operation
        .tracker
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _ = tracker.update(operation.operation_id, message);
    push_shrink_notice_locked(ui, &tracker, None);
}

fn finish_shrink_notice(
    ui: &slint::Weak<AppWindow>,
    operation: &ShrinkNoticeOperation,
    terminal_status: Option<(&'static str, String)>,
) {
    let mut tracker = operation
        .tracker
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _ = tracker.finish(operation.operation_id);
    push_shrink_notice_locked(ui, &tracker, terminal_status);
}

/// Queue the newest non-dismissed video job while the tracker lock is held.
/// This also keeps updates from concurrent encoders in the same order as the
/// state changes that produced them.
fn push_shrink_notice_locked(
    ui: &slint::Weak<AppWindow>,
    tracker: &ShrinkNoticeTracker,
    terminal_status: Option<(&'static str, String)>,
) {
    let current = tracker.current();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        if let Some((kind, name)) = terminal_status {
            ui.set_status_attach_name(name.into());
            ui.set_status_kind(kind.into());
        } else if let Some(notice) = current {
            ui.set_status_shrink_operation_id(notice.operation_id.to_string().into());
            ui.set_status_attach_name(notice.message.into());
            ui.set_status_kind("attach-shrinking".into());
        } else if ui.get_status_kind() == "attach-shrinking" {
            ui.set_status_kind("".into());
            ui.set_status_message("".into());
        }
    });
}

/// Like [`set_attach_status`], for an upload task. An upload of an ended
/// session changes nothing. The check runs on the UI thread, where the logout
/// also runs.
fn set_session_attach_status(
    ui: &slint::Weak<AppWindow>,
    session: &std::sync::Arc<CancelFlag>,
    kind: &'static str,
    name: String,
) {
    let session = session.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        if session.is_cancelled() {
            return;
        }
        ui.set_status_attach_name(name.into());
        ui.set_status_kind(kind.into());
    });
}

fn set_attach_status(ui: &slint::Weak<AppWindow>, kind: &'static str, name: String) {
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_status_attach_name(name.into());
        ui.set_status_kind(kind.into());
    });
}

/// Waits for an upload slot, reads the file, uploads it and posts the link
/// in the job's window. `cancel` is set when the session ends: the upload
/// stops and no link is posted under the next session.
async fn upload_and_post(
    job: UploadJob,
    mime: &'static str,
    category: UploadCategory,
    file: UploadFile,
    cancel: std::sync::Arc<CancelFlag>,
) {
    let work = async {
        let Ok(slot) = UPLOAD_SLOTS.acquire().await else {
            return;
        };
        let cap = file.cap;
        // The file is read only now, so that waiting uploads hold a path
        // and not the whole file. The slot goes into the blocking task: a
        // cancelled upload cannot stop the read, so the slot stays taken
        // until the read ends.
        let read = tokio::task::spawn_blocking(move || {
            let file = file;
            (slot, std::fs::read(&file.path))
        })
        .await;
        let (_slot, bytes) = match read {
            Ok((_, Ok(bytes))) if cap.is_some_and(|cap| bytes.len() as u64 > cap) => {
                set_session_attach_status(&job.ui, &cancel, "attach-too-large", job.filename);
                return;
            }
            Ok((slot, Ok(bytes))) => (slot, bytes),
            Ok((_, Err(err))) => {
                persistence::log_line(&format!("attachment read failed: {err}"));
                set_session_attach_status(&job.ui, &cancel, "attach-read-failed", job.filename);
                return;
            }
            Err(err) => {
                persistence::log_line(&format!("attachment read task failed: {err}"));
                set_session_attach_status(&job.ui, &cancel, "attach-read-failed", job.filename);
                return;
            }
        };
        send_upload(job, mime, category, bytes, &cancel).await;
    };
    if run_unless_cancelled(&cancel, work).await.is_none() {
        persistence::log_line("attachment upload cancelled");
    }
}

/// Uploads `bytes` and posts the link in the job's window.
async fn send_upload(
    job: UploadJob,
    mime: &'static str,
    category: UploadCategory,
    bytes: Vec<u8>,
    cancel: &std::sync::Arc<CancelFlag>,
) {
    let UploadJob {
        client,
        token,
        network,
        channel,
        ui,
        filename,
        expire,
        shrink_notice: _,
    } = job;
    match client
        .upload_file(&token, &filename, mime, bytes, expire)
        .await
    {
        Ok(uploaded) => {
            persistence::log_line(&format!("attachment uploaded: slug={}", uploaded.slug));
            let expiry = attach_expiry(&uploaded.expires_at, chrono::Utc::now());
            let remaining = match &expiry {
                AttachExpiry::Live(label) => Some(label.as_str()),
                AttachExpiry::Expired => {
                    set_session_attach_status(&ui, cancel, "attach-expired", filename);
                    return;
                }
                AttachExpiry::Unknown => None,
            };
            if cancel.is_cancelled() {
                return;
            }
            let request =
                SendMessageRequest::plain(attachment_message(category, &uploaded.url, remaining));
            let sent = client
                .send_message(&token, &network, &channel, &request)
                .await;
            // The session can end while the request is on the wire.
            if cancel.is_cancelled() {
                return;
            }
            if let Err(err) = sent {
                set_send_failed_status(&ui, &err);
            } else if remaining.is_none() {
                set_session_attach_status(&ui, cancel, "attach-expiry-unknown", filename);
            }
        }
        Err(err) => {
            persistence::log_line(&format!("attachment upload failed: {err:?}"));
            set_session_attach_status(
                &ui,
                cancel,
                attachment_error_status(err.status().map(|status| status.as_u16())),
                filename,
            );
        }
    }
}

/// Status-bar key for a video that was not shrunk, `None` when it was
/// stopped on purpose (nothing to report).
fn shrink_error_status(error: &ShrinkError) -> Option<&'static str> {
    match error {
        ShrinkError::Unavailable => Some("attach-shrink-unavailable"),
        ShrinkError::Cancelled => None,
        ShrinkError::Failed(_) => Some("attach-shrink-failed"),
        ShrinkError::NotSmaller => Some("attach-shrink-not-smaller"),
        ShrinkError::OverCap => Some("attach-shrink-too-large"),
    }
}

/// Puts the outcome of a video that was not shrunk in the status bar.
fn report_shrink_error(
    ui: &slint::Weak<AppWindow>,
    operation: &ShrinkNoticeOperation,
    name: &str,
    error: &ShrinkError,
) {
    let status = shrink_error_status(error).map(|kind| (kind, name.to_string()));
    finish_shrink_notice(ui, operation, status);
}

/// Shrinks the video at `path` into a temporary file, checks the result
/// against the server's cap for videos (the original may be over it), then
/// uploads the result. Nothing goes up unless the shrunk copy does: a failed
/// or useless shrink is reported and the original is left alone. `cancel`
/// is set when the session ends. `_queued` counts this video against
/// `MAX_QUEUED_UPLOADS` until the task ends.
async fn shrink_and_upload(
    job: UploadJob,
    reviewed: reviewed_file::ReviewedFile,
    video_cap: Option<u64>,
    cancel: std::sync::Arc<CancelFlag>,
    _queued: tokio::sync::SemaphorePermit<'static>,
) {
    let ui = job.ui.clone();
    let original_name = job.filename.clone();
    let shrink_notice = job
        .shrink_notice
        .as_ref()
        .expect("video shrink jobs must have a tracked notice")
        .clone();
    let path = reviewed.source().to_path_buf();
    if !reviewed.is_unchanged() {
        finish_shrink_notice(
            &ui,
            &shrink_notice,
            Some(("attach-source-changed", original_name.clone())),
        );
        return;
    }
    let Ok(original_len) = std::fs::metadata(&path).map(|meta| meta.len()) else {
        finish_shrink_notice(
            &ui,
            &shrink_notice,
            Some(("attach-read-failed", original_name.clone())),
        );
        return;
    };
    let progress_ui = ui.clone();
    let progress_notice = shrink_notice.clone();
    let progress_name = original_name.clone();
    let task_cancel = cancel.clone();
    let Some(task) = temp_files::SCRATCH.begin_task() else {
        return;
    };
    let shrunk = tokio::task::spawn_blocking(move || -> Result<_, ShrinkError> {
        let _task = task;
        let folder =
            temp_files::private_subdir().map_err(|err| ShrinkError::Failed(err.to_string()))?;
        video_processing::shrink(&path, folder, &task_cancel.flag, &|percent| {
            update_shrink_notice(
                &progress_ui,
                &progress_notice,
                format!("{progress_name} ({percent}%)"),
            );
        })
    })
    .await;
    // A session that ended meanwhile gets no status at all.
    if cancel.is_cancelled() {
        report_shrink_error(&ui, &shrink_notice, &original_name, &ShrinkError::Cancelled);
        return;
    }
    // The encoder read the file: it must still be the reviewed one.
    if !reviewed.is_unchanged() {
        finish_shrink_notice(
            &ui,
            &shrink_notice,
            Some(("attach-source-changed", original_name.clone())),
        );
        return;
    }
    let video = match shrunk {
        Ok(Ok(video)) => video,
        Ok(Err(error)) => {
            persistence::log_line(&format!("video shrink stopped: {error:?}"));
            report_shrink_error(&ui, &shrink_notice, &original_name, &error);
            return;
        }
        Err(err) => {
            persistence::log_line(&format!("video shrink task failed: {err}"));
            report_shrink_error(
                &ui,
                &shrink_notice,
                &original_name,
                &ShrinkError::Failed(err.to_string()),
            );
            return;
        }
    };
    let shrunk_len = std::fs::metadata(&video.path).map_or(u64::MAX, |meta| meta.len());
    if let Err(error) = video_processing::check_result(original_len, shrunk_len, video_cap) {
        report_shrink_error(&ui, &shrink_notice, &original_name, &error);
        return;
    }
    let (filename, mime) = (
        video_processing::shrunk_filename(&original_name),
        video.mime,
    );
    finish_shrink_notice(&ui, &shrink_notice, None);
    let job = UploadJob {
        filename,
        shrink_notice: None,
        ..job
    };
    // The cap was checked above. The shrunk file is read when the upload gets
    // a slot, and the temporary folder goes when `video` drops after that.
    let file = UploadFile {
        path: video.path.clone(),
        cap: None,
        _copy: None,
    };
    upload_and_post(job, mime, UploadCategory::Video, file, cancel).await;
    drop(video);
}

/// What the server's `expires_at` says about a fresh upload.
#[derive(Debug, PartialEq, Eq)]
enum AttachExpiry {
    /// Still live: the remaining lifetime as it goes after the link.
    Live(String),
    /// Gone, or about to be: not announced as an attachment.
    Expired,
    /// Missing or unreadable: the link goes without a duration.
    Unknown,
}

/// The lifetime left at `now`, from the expiry the server returned (not the
/// one asked for: the upload itself takes time).
fn attach_expiry(expires_at: &str, now: chrono::DateTime<chrono::Utc>) -> AttachExpiry {
    let Ok(expires) = chrono::DateTime::parse_from_rfc3339(expires_at) else {
        return AttachExpiry::Unknown;
    };
    let remaining = (expires.with_timezone(&chrono::Utc) - now).num_seconds();
    match remaining_lifetime_label(remaining) {
        Some(label) => AttachExpiry::Live(label),
        None => AttachExpiry::Expired,
    }
}

thread_local! {
    /// The file the upload confirmation is showing (UI thread only).
    static PENDING_UPLOAD: RefCell<Option<reviewed_file::ReviewedFile>> =
        const { RefCell::new(None) };
    /// The background work of the open confirmation (UI thread only).
    static ATTACH_REQUEST: RefCell<AttachRequest> = RefCell::new(AttachRequest::default());
    /// The upload limits of the server, for the check before a copy. They
    /// count only while `server-upload-limits-known` is set.
    static UI_UPLOAD_LIMITS: RefCell<Option<UploadLimits>> = const { RefCell::new(None) };
}

/// Runs the file checks, the private copies and the previews of the
/// attachments.
static COPY_QUEUE: reviewed_file::CopyQueue = reviewed_file::CopyQueue::new();

#[derive(Default)]
struct AttachRequest {
    /// Stops the file check, the copy and the preview.
    cancel: Arc<std::sync::atomic::AtomicBool>,
    /// The file whose copy is not ready yet.
    copying: Option<std::path::PathBuf>,
}

/// Stops the background work of the confirmation that ends. A generated file
/// whose copy is not ready is removed: nothing reads it any more.
fn cancel_attach_request() {
    let request = ATTACH_REQUEST.with(|request| std::mem::take(&mut *request.borrow_mut()));
    request
        .cancel
        .store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(path) = request.copying {
        temp_files::discard_generated(&path);
    }
}

/// The status key that says why a file cannot go up, `None` when it can have
/// its private copy. A video that can be shrunk may be over the cap: the
/// size of the result is checked at upload time.
fn attach_refusal(
    category: Option<UploadCategory>,
    len: u64,
    cap: Option<u64>,
    shrink_available: bool,
    queue_full: bool,
) -> Option<&'static str> {
    let Some(category) = category else {
        return Some("attach-unsupported-type");
    };
    if queue_full {
        return Some("attach-failed");
    }
    let can_shrink = category == UploadCategory::Video && shrink_available;
    if !can_shrink && cap.is_some_and(|cap| len > cap) {
        return Some("attach-too-large");
    }
    None
}

/// The size of the file to attach, `None` when it is not a regular file that
/// can be read. A network mount can make it slow: run it on a worker thread.
fn attach_file_len(path: &std::path::Path) -> Option<u64> {
    std::fs::metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map(|meta| meta.len())
}

/// Largest image the confirmation decodes for its thumbnail.
const PREVIEW_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Whether an image file of `len` bytes is small enough to decode.
fn image_preview_fits(len: u64) -> bool {
    len <= PREVIEW_MAX_BYTES
}

/// A preview picture: the width, the height and the RGBA pixels.
type PreviewPixels = (u32, u32, Vec<u8>);

/// Reads a file and prepares its preview. It runs on a worker thread.
type PreparePreview = fn(&std::path::Path) -> Option<PreviewPixels>;

/// A thumbnail of an image file as RGBA pixels inside the preview bounds.
/// `None` when the file is too large, missing or not a supported image.
/// It reads and decodes the file, so it runs on a worker thread.
fn image_preview_pixels(path: &std::path::Path) -> Option<PreviewPixels> {
    if !image_preview_fits(std::fs::metadata(path).ok()?.len()) {
        return None;
    }
    let decoded = match image::open(path) {
        Ok(decoded) => decoded,
        Err(_) => {
            let is_svg = path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("svg"));
            if !is_svg {
                return None;
            }
            let drawing = svg_image::render(&std::fs::read(path).ok()?)?;
            let frame = image::RgbaImage::from_raw(drawing.width, drawing.height, drawing.rgba)?;
            image::DynamicImage::ImageRgba8(frame)
        }
    };
    let thumb = decoded.thumbnail(640, 360).to_rgba8();
    Some((thumb.width(), thumb.height(), thumb.into_raw()))
}

/// Largest video file that the confirmation reads for its poster frame.
const PREVIEW_VIDEO_MAX_BYTES: u64 = 256 * 1024 * 1024;

thread_local! {
    /// Counts the confirmations, so a poster that arrives late is dropped.
    static PREVIEW_GENERATION: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Starts a new confirmation (or ends it) and returns its number.
fn next_preview_generation() -> u64 {
    PREVIEW_GENERATION.with(|generation| {
        let next = generation.get().wrapping_add(1);
        generation.set(next);
        next
    })
}

/// A poster belongs to the open confirmation only when its number and its
/// file are the current ones.
fn preview_is_current(
    pending: Option<&std::path::Path>,
    path: &std::path::Path,
    generation: u64,
    current: u64,
) -> bool {
    generation == current && pending == Some(path)
}

/// Whether a video file of `len` bytes is small enough to read for a poster.
fn video_preview_fits(len: u64) -> bool {
    len <= PREVIEW_VIDEO_MAX_BYTES
}

/// One early frame of a video file, as RGBA pixels inside the preview bounds.
/// `None` when the file is too large, corrupt or not supported.
fn video_preview_pixels(path: &std::path::Path) -> Option<PreviewPixels> {
    if !video_preview_fits(std::fs::metadata(path).ok()?.len()) {
        return None;
    }
    let bytes: std::sync::Arc<[u8]> = std::sync::Arc::from(std::fs::read(path).ok()?);
    let extension = path.extension()?.to_string_lossy().into_owned();
    let poster = media_player::poster_frame(&bytes, &extension).ok()?;
    let frame = image::RgbaImage::from_raw(poster.width, poster.height, poster.rgba)?;
    let thumb = image::DynamicImage::ImageRgba8(frame)
        .thumbnail(640, 360)
        .to_rgba8();
    Some((thumb.width(), thumb.height(), thumb.into_raw()))
}

/// Prepares a preview of `path` with `prepare` on a background thread. The
/// result shows only while the confirmation of `generation` is still open.
fn start_preview(
    ui: &AppWindow,
    path: std::path::PathBuf,
    generation: u64,
    prepare: PreparePreview,
) {
    let weak = ui.as_weak();
    let cancel = ATTACH_REQUEST.with(|request| Arc::clone(&request.borrow().cancel));
    COPY_QUEUE.submit(move || {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let pixels = prepare(&path);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let current = PREVIEW_GENERATION.with(std::cell::Cell::get);
            let current_ok = PENDING_UPLOAD.with(|pending| {
                preview_is_current(
                    pending
                        .borrow()
                        .as_ref()
                        .map(reviewed_file::ReviewedFile::source),
                    &path,
                    generation,
                    current,
                )
            });
            if !current_ok {
                return;
            }
            ui.set_upload_confirm_loading(false);
            if let Some((width, height, rgba)) = pixels {
                let buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(
                    &rgba, width, height,
                );
                ui.set_upload_confirm_preview(slint::Image::from_rgba8(buffer));
                ui.set_upload_confirm_has_preview(true);
            }
        });
    });
}

/// Refuses a file for the locked window of a channel, which takes text only.
/// Call it before a dialog, a copy or a request. True when refused: the
/// status bar then gives the reason.
fn refuse_text_only_upload(ui: &AppWindow) -> bool {
    let refused = ui.get_current_query()
        && ui.get_current_query_locked()
        && cordiale_core::slash::is_channel(&ui.get_current_query_peer_nick());
    if refused {
        ui.set_status_kind("e2e-file-text-only".into());
    }
    refused
}

/// Asks for the upload when Settings says so, then hands `path` to the
/// worker with the chosen lifetime: the paperclip, a dropped file and a
/// paste all end here, as in Cicchetto. With the question on, or not yet
/// known, the popup (preview, lifetime menu) answers through
/// `finish_upload_confirm`; its lifetime and its "shrink videos" switch
/// (videos only) start from the saved ones and never write them back.
fn confirm_and_attach(
    ui: &AppWindow,
    tx: &mpsc::UnboundedSender<WorkerCommand>,
    path: std::path::PathBuf,
    target: Option<AttachTarget>,
) {
    if refuse_text_only_upload(ui) {
        temp_files::discard_generated(&path);
        return;
    }
    // `target` is from before the file dialog: the window can change there.
    let target = match target {
        None => Err("attach-no-window"),
        Some(target) if target.target == SERVER_WINDOW_NAME => Err("server-window-commands-only"),
        Some(target) if Some(&target) != current_attach_target().as_ref() => {
            Err("attach-destination-changed")
        }
        Some(target) => Ok(target),
    };
    let target = match target {
        Ok(target) => target,
        Err(kind) => {
            if let Some(name) = path.file_name() {
                ui.set_status_attach_name(name.to_string_lossy().as_ref().into());
            }
            ui.set_status_kind(kind.into());
            temp_files::discard_generated(&path);
            return;
        }
    };
    if upload_prefs::needs_confirmation(ui) {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let category = mime_for_filename(&name).map(|(_, category)| category);
        // This is the UI thread: refuse here only what needs no read of the
        // file (without a cap, the size does not count). A file refused here
        // leaves an open confirmation as it is.
        let queue_full = UPLOAD_QUEUE.available_permits() == 0;
        if let Some(kind) = attach_refusal(category, 0, None, false, queue_full) {
            ui.set_status_attach_name(name.into());
            ui.set_status_kind(kind.into());
            temp_files::discard_generated(&path);
            return;
        }
        cancel_attach_request();
        let generation = next_preview_generation();
        // A new file replaces the one still waiting: remove that one.
        let replaced = PENDING_UPLOAD.with(|pending| pending.borrow_mut().take());
        if let Some(replaced) = replaced {
            temp_files::discard_generated(replaced.path());
        }
        // The popup opens at once. Send stays off until the private copy of
        // the file is ready, so the UI thread never waits for the file.
        ui.set_upload_confirm_has_preview(false);
        ui.set_upload_confirm_preview(slint::Image::default());
        ui.set_upload_confirm_loading(true);
        ui.set_upload_confirm_ready(false);
        let kind = match category {
            Some(UploadCategory::Image) => "image",
            Some(UploadCategory::Video) => "video",
            Some(UploadCategory::Audio) => "audio",
            Some(UploadCategory::Document) => "document",
            None => "",
        };
        ui.set_upload_confirm_kind(kind.into());
        ui.set_upload_confirm_name(name.into());
        ui.set_upload_confirm_size("…".into());
        ui.set_upload_confirm_ttl_index(upload_prefs::saved_ttl_index(ui));
        ui.set_upload_confirm_shrink(ui.get_pref_shrink_videos());
        ui.set_upload_confirm_e2e(target.encrypted);
        ui.set_upload_confirm_destination(target.label().into());
        set_confirm_target(target);
        ui.set_upload_confirm_open(true);
        // Look at the file on a background thread, before any copy of it. This
        // creates no private file, so the exit does not wait for it.
        let weak = ui.as_weak();
        let cancel = ATTACH_REQUEST.with(|request| {
            let mut request = request.borrow_mut();
            request.copying = Some(path.clone());
            Arc::clone(&request.cancel)
        });
        COPY_QUEUE.submit(move || {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            let len = attach_file_len(&path);
            let _ = slint::invoke_from_event_loop(move || match weak.upgrade() {
                Some(ui) => finish_preflight(&ui, path, generation, len),
                None => temp_files::discard_generated(&path),
            });
        });
        return;
    }
    let options = upload_options(
        upload_prefs::saved_ttl_index(ui),
        ui.get_pref_shrink_videos(),
    );
    let file = reviewed_file::ReviewedFile::unreviewed(path);
    let _ = tx.send(WorkerCommand::AttachFile(file, options, Box::new(target)));
}

/// Takes the size of the file for the open confirmation (read on a background
/// thread), then refuses the file or starts its private copy. The size of an
/// older confirmation, or of one that is closed, is dropped. Run it on the UI
/// thread.
fn finish_preflight(ui: &AppWindow, path: std::path::PathBuf, generation: u64, len: Option<u64>) {
    if generation != PREVIEW_GENERATION.with(std::cell::Cell::get) {
        temp_files::discard_generated(&path);
        return;
    }
    let Some(len) = len else {
        close_confirmation(ui, &path, "attach-read-failed");
        return;
    };
    let category = path
        .file_name()
        .and_then(|name| mime_for_filename(&name.to_string_lossy()))
        .map(|(_, category)| category);
    let cap = UI_UPLOAD_LIMITS.with(|limits| {
        limits
            .borrow()
            .as_ref()
            .filter(|_| ui.get_server_upload_limits_known())
            .zip(category)
            .map(|(limits, category)| upload_cap(limits, category))
    });
    let shrink_available = ui.get_video_shrink_available();
    let queue_full = UPLOAD_QUEUE.available_permits() == 0;
    if let Some(kind) = attach_refusal(category, len, cap, shrink_available, queue_full) {
        close_confirmation(ui, &path, kind);
        return;
    }
    ui.set_upload_confirm_size(format_file_size(len).into());
    // The popup says why this file cannot go up: make no copy of it.
    if upload_confirm_blocked(
        &ui.get_upload_confirm_kind(),
        ui.get_upload_confirm_e2e(),
        shrink_available,
    ) {
        ui.set_upload_confirm_loading(false);
        cancel_attach_request();
        return;
    }
    // Capture the file before anything reads its content: the preview and
    // the upload must describe the same version.
    let weak = ui.as_weak();
    let cancel = ATTACH_REQUEST.with(|request| Arc::clone(&request.borrow().cancel));
    COPY_QUEUE.submit(move || {
        // The exit waits for this copy. No copy starts after the exit starts.
        let Some(_task) = temp_files::SCRATCH.begin_task() else {
            return;
        };
        let captured = reviewed_file::ReviewedFile::capture_unless_cancelled(path.clone(), &cancel);
        let _ = slint::invoke_from_event_loop(move || match weak.upgrade() {
            Some(ui) => finish_capture(&ui, path, generation, captured),
            None => temp_files::discard_generated(&path),
        });
    });
}

/// Closes the confirmation of a file that cannot go up, and says why in the
/// status bar.
fn close_confirmation(ui: &AppWindow, path: &std::path::Path, status: &str) {
    cancel_attach_request();
    next_preview_generation();
    ui.set_upload_confirm_open(false);
    ui.set_upload_confirm_loading(false);
    ui.set_upload_confirm_ready(false);
    ui.set_status_attach_name(
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
            .into(),
    );
    ui.set_status_kind(status.into());
    temp_files::discard_generated(path);
}

/// Takes the private copy of the file for the open confirmation (made on a
/// background thread) and lets the user send it. A copy of an older
/// confirmation, or of one that is closed, is dropped. Run it on the UI
/// thread.
fn finish_capture(
    ui: &AppWindow,
    path: std::path::PathBuf,
    generation: u64,
    captured: std::io::Result<reviewed_file::ReviewedFile>,
) {
    if generation != PREVIEW_GENERATION.with(std::cell::Cell::get) {
        temp_files::discard_generated(&path);
        return;
    }
    ATTACH_REQUEST.with(|request| request.borrow_mut().copying = None);
    let reviewed = match captured {
        Ok(reviewed) => reviewed,
        Err(err) => {
            persistence::log_line(&format!("attachment read failed: {err}"));
            close_confirmation(ui, &path, "attach-read-failed");
            return;
        }
    };
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let category = mime_for_filename(&name).map(|(_, category)| category);
    let size = std::fs::metadata(reviewed.source()).map_or(0, |meta| meta.len());
    let prepare: Option<PreparePreview> = match category {
        Some(UploadCategory::Image) => Some(image_preview_pixels),
        Some(UploadCategory::Video) => Some(video_preview_pixels),
        _ => None,
    };
    let source = reviewed.source().to_path_buf();
    // The preview checks the pending file, so store it first.
    PENDING_UPLOAD.with(|pending| *pending.borrow_mut() = Some(reviewed));
    ui.set_upload_confirm_size(format_file_size(size).into());
    ui.set_upload_confirm_loading(prepare.is_some());
    ui.set_upload_confirm_ready(true);
    if let Some(prepare) = prepare {
        start_preview(ui, source, generation, prepare);
    }
}

/// Forgets the file that waits for the confirmation and removes it when the
/// app generated it. A copy that is still running stops.
fn discard_pending_upload() {
    cancel_attach_request();
    next_preview_generation();
    let file = PENDING_UPLOAD.with(|pending| pending.borrow_mut().take());
    if let Some(file) = file {
        temp_files::discard_generated(file.path());
    }
}

/// Closes the upload popup: with `send`, the pending file goes to the worker
/// with the lifetime picked there; otherwise nothing is uploaded or posted.
fn finish_upload_confirm(ui: &AppWindow, tx: &mpsc::UnboundedSender<WorkerCommand>, send: bool) {
    // Send waits for the private copy: the popup stays open until it is ready.
    // The Enter key also confirms: keep the popup open when it cannot send.
    if send
        && (PENDING_UPLOAD.with(|pending| pending.borrow().is_none())
            || upload_confirm_blocked(
                &ui.get_upload_confirm_kind(),
                ui.get_upload_confirm_e2e(),
                ui.get_video_shrink_available(),
            ))
    {
        return;
    }
    let options = upload_options(
        ui.get_upload_confirm_ttl_index(),
        ui.get_upload_confirm_shrink(),
    );
    cancel_attach_request();
    next_preview_generation();
    ui.set_upload_confirm_open(false);
    ui.set_upload_confirm_loading(false);
    ui.set_upload_confirm_ready(false);
    ui.set_upload_confirm_preview(slint::Image::default());
    let file = PENDING_UPLOAD.with(|pending| pending.borrow_mut().take());
    let target = take_confirm_target();
    if let Some(file) = &file {
        if send && !file.is_unchanged() {
            // The file is not the one in the preview: nothing goes up, and
            // the user attaches the file again to see it anew.
            ui.set_status_attach_name(
                file.path()
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
                    .into(),
            );
            ui.set_status_kind("attach-source-changed".into());
            temp_files::discard_generated(file.path());
            return;
        }
        // Cancel: nothing reads a generated file any more.
        if !send {
            temp_files::discard_generated(file.path());
        }
    }
    if let Some(command) = upload_command(file, target, options, send) {
        let _ = tx.send(command);
    }
}

/// True when the popup must not send: a video for an encrypted chat is always
/// processed, so a build without the video encoder cannot send it.
fn upload_confirm_blocked(kind: &str, e2e: bool, encoder_available: bool) -> bool {
    kind == "video" && e2e && !encoder_available
}

/// The options for one upload, from a lifetime menu entry and the shrink switch.
fn upload_options(ttl_index: i32, shrink: bool) -> UploadOptions {
    UploadOptions {
        expire: upload_ttl_for_index(ttl_index),
        shrink,
    }
}

/// The command that answers the confirmation: only Send with a pending file
/// starts an upload. Cancel, or no pending file, starts nothing.
fn upload_command(
    file: Option<reviewed_file::ReviewedFile>,
    target: Option<AttachTarget>,
    options: UploadOptions,
    send: bool,
) -> Option<WorkerCommand> {
    match (file, target) {
        (Some(file), Some(target)) if send => {
            Some(WorkerCommand::AttachFile(file, options, Box::new(target)))
        }
        _ => None,
    }
}

/// Lines of pasted text above which Cordiale offers a .txt upload.
const PASTE_UPLOAD_LINES: usize = 2;

/// What the clipboard holds that should go up as a file: an image (saved
/// as PNG), or, when the user agrees, a multi-line text (saved as
/// `paste.txt`). `None` lets the compose box paste as usual.
fn clipboard_upload(ui: &AppWindow) -> Option<std::path::PathBuf> {
    let mut clipboard = arboard::Clipboard::new().ok()?;
    if let Ok(image) = clipboard.get_image() {
        if refuse_text_only_upload(ui) {
            return None;
        }
        let width = u32::try_from(image.width).ok()?;
        let height = u32::try_from(image.height).ok()?;
        let pixels = image::RgbaImage::from_raw(width, height, image.bytes.into_owned())?;
        let path = temp_files::private_subdir().ok()?.join("image.png");
        if let Err(err) = pixels.save_with_format(&path, image::ImageFormat::Png) {
            persistence::log_line(&format!("pasted image not saved: {err}"));
            temp_files::discard_generated(&path);
            return None;
        }
        return Some(path);
    }
    let text = clipboard.get_text().ok()?;
    // A refused text is pasted as usual: only the .txt upload is off.
    if text.lines().count() < PASTE_UPLOAD_LINES || refuse_text_only_upload(ui) {
        return None;
    }
    let answer = rfd::MessageDialog::new()
        .set_title(ui.get_paste_upload_title().as_str())
        .set_description(
            ui.invoke_paste_upload_text(i32::try_from(text.lines().count()).unwrap_or(i32::MAX))
                .as_str(),
        )
        .set_buttons(rfd::MessageButtons::YesNo)
        .show();
    if !matches!(answer, rfd::MessageDialogResult::Yes) {
        return None;
    }
    let path = temp_files::private_subdir().ok()?.join("paste.txt");
    if std::fs::write(&path, text).is_err() {
        temp_files::discard_generated(&path);
        return None;
    }
    Some(path)
}

/// Upload lifetimes offered in Settings, in the order of its menu: the
/// server's default, then the `expire` values Grappa accepts (1 hour,
/// 12 hours, 1 day, 3 days).
const UPLOAD_TTL_CHOICES: [Option<i64>; 5] =
    [None, Some(3600), Some(43_200), Some(86_400), Some(259_200)];

fn upload_ttl_for_index(index: i32) -> Option<i64> {
    usize::try_from(index)
        .ok()
        .and_then(|index| UPLOAD_TTL_CHOICES.get(index).copied())
        .flatten()
}

/// Menu entry for a stored lifetime; one the menu doesn't offer shows as
/// the server default.
fn upload_ttl_index(ttl: Option<i64>) -> i32 {
    UPLOAD_TTL_CHOICES
        .iter()
        .position(|choice| *choice == ttl)
        .and_then(|index| i32::try_from(index).ok())
        .unwrap_or(0)
}

/// The per-file cap Grappa advertises for a category.
fn upload_cap(limits: &UploadLimits, category: UploadCategory) -> u64 {
    match category {
        UploadCategory::Image => limits.image_bytes,
        UploadCategory::Video => limits.video_bytes,
        UploadCategory::Document => limits.document_bytes,
        UploadCategory::Audio => limits.audio_bytes,
    }
}

/// Status-bar key for a failed upload, by `POST /api/uploads` status.
/// Since protocol v26 a 507 is either the instance being full or the
/// subject's own upload cap, and nothing on the wire tells them apart, so
/// `attach-no-space` carries neutral copy that doesn't blame either.
fn attachment_error_status(status: Option<u16>) -> &'static str {
    match status {
        // The upload path refused the size. A local size check gives
        // `attach-too-large`, so the two results stay distinct.
        Some(413) => "attach-rejected-size",
        Some(415) => "attach-unsupported-type",
        Some(507) => "attach-no-space",
        _ => "attach-failed",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StatusmsgTarget {
    /// The channel window where Grappa delivers the message.
    channel: String,
    /// The complete membership-level run, for example `@+`.
    level: String,
}

/// The account's aliases: the shared snapshot, or a new read when there is
/// none.
async fn user_aliases(state: &mut WorkerState) -> Aliases {
    if let Some(aliases) = state.prefs.aliases.current() {
        return aliases;
    }
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return Aliases::default();
    };
    let load = state.prefs.aliases.begin_load();
    match client.fetch_aliases(&token).await {
        Ok(aliases) => {
            let aliases = Arc::new(aliases);
            state.prefs.aliases.publish(load, aliases.clone());
            aliases
        }
        Err(err) => {
            persistence::log_line(&format!("aliases fetch failed: {err:?}"));
            Aliases::default()
        }
    }
}

/// Ends one change that the compose box or Settings announced, and reads the
/// list again when the change left none.
async fn finish_alias_change(state: &mut WorkerState) {
    state.prefs.aliases.end_change();
    user_aliases(state).await;
}

/// Reads the account's default ban form into the worker state and the
/// Settings picker. A failed read leaves it unknown (the picker shows
/// `host`, the server default).
async fn load_ban_type(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    match client.fetch_ban_mask_form(&token).await {
        Ok(ban_type) => {
            state.prefs.ban_type = Some(ban_type);
            let _ = ui.upgrade_in_event_loop(move |ui| ui.set_ban_type_index(ban_type.index()));
        }
        Err(err) => {
            persistence::log_line(&format!("ban mask form load failed: {err:?}"));
            let host = cordiale_core::ban::BanType::default().index();
            let _ = ui.upgrade_in_event_loop(move |ui| ui.set_ban_type_index(host));
        }
    }
}

/// The form `/kb` and `/kickban` use: the account's, read again if the
/// sign-in read failed, `host` when it still can't be known.
async fn effective_ban_type(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
) -> cordiale_core::ban::BanType {
    if state.prefs.ban_type.is_none() {
        load_ban_type(state, ui).await;
    }
    state.prefs.ban_type.unwrap_or_default()
}

/// Body of the `WorkerCommand::BanTypeSave` arm of `run_worker`: the
/// active form changes only once the server accepted the PUT; otherwise
/// the picker goes back to the previous one and the error is shown.
async fn run_ban_type_save(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    ban_type: cordiale_core::ban::BanType,
) {
    let previous = state.prefs.ban_type.unwrap_or_default();
    let saved = match (state.conn.client.clone(), state.conn.token.clone()) {
        (Some(client), Some(token)) => client.set_ban_mask_form(&token, ban_type).await,
        _ => return,
    };
    match saved {
        Ok(stored) => {
            state.prefs.ban_type = Some(stored);
            let _ = ui.upgrade_in_event_loop(move |ui| ui.set_ban_type_index(stored.index()));
        }
        Err(err) => {
            persistence::log_line(&format!("ban mask form save failed: {err:?}"));
            let _ = ui.upgrade_in_event_loop(move |ui| {
                ui.set_ban_type_index(previous.index());
                ui.set_status_kind("personal-prefs-failed".into());
            });
        }
    }
}

/// How long a `resolve_userhost` reply may take before the action expires.
/// It is separate from the REST request timeout.
const KICKBAN_LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// A `/kb`, Kickban or Ban host waiting for the target's host; the kick
/// follows the ban only when `kick_reason` is set. The ban form is fixed
/// when the request starts, so changing the setting meanwhile doesn't
/// alter it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingKickBan {
    network: String,
    channel: String,
    nick: String,
    kick_reason: Option<String>,
    ban_type: cordiale_core::ban::BanType,
    /// The lookup expires at this time.
    deadline: std::time::Instant,
}

/// Shows a slash-command outcome in the status bar; `hint` fills its `{}`.
fn set_command_status(ui: &slint::Weak<AppWindow>, kind: &'static str, hint: String) {
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_status_command_hint(hint.into());
        ui.set_status_kind(kind.into());
    });
}

fn handle_toggle_theme(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let mut new_theme = state.prefs.theme;
    let _ = persistence::update_settings(|settings| {
        settings.theme = match settings.theme {
            Theme::Light => Theme::Dark,
            Theme::Dark => Theme::Light,
        };
        // The light/dark switch is the classic look: it leaves any color theme.
        settings.color_theme = None;
        new_theme = settings.theme;
    });
    set_active_palette(None);
    push_theme_choices(state, ui, None);
    {
        let ui = ui.clone();
        let _ = ui.upgrade_in_event_loop(|ui| push_palette(&ui, None));
    }

    state.prefs.theme = new_theme;

    // Re-render the currently open channel's history too: an mIRC-colored
    // message that was legible a moment ago (see `ensure_legible`) can
    // stop being legible the instant the background flips, and shouldn't
    // have to wait for a channel reselect to catch up.
    let current_lines = state
        .windows
        .current_channel
        .as_ref()
        .and_then(|key| state.transcript.messages.get(key))
        .cloned();
    let current_roster = state
        .windows
        .current_channel
        .as_ref()
        .filter(|_| !state.windows.current_query)
        .map(|key| {
            (
                state
                    .transcript
                    .members
                    .get(key)
                    .cloned()
                    .unwrap_or_default(),
                network_casemapping(state, &key.0),
                state.denoise_active(key),
            )
        });

    refresh_mention_context(state);
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_theme(theme_to_slint(new_theme));
        ui.invoke_apply_color_scheme();
        if let Some(lines) = current_lines {
            let model = match current_roster {
                Some((members, casemapping, denoise)) => chat_lines_model_with_roster(
                    &lines,
                    new_theme == Theme::Dark,
                    &members,
                    casemapping,
                    denoise,
                ),
                None => chat_lines_model(&lines, new_theme == Theme::Dark),
            };
            show_chat_lines(&ui, model);
        }
    });
}

/// The push-notification switches shown in Settings > Notifications; the
/// rest of Grappa's map (per-target lists, mutes, sound) is kept as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NotificationToggles {
    channel_mentions: bool,
    channel_messages_all: bool,
    private_messages_all: bool,
    presence_online: bool,
    presence_offline: bool,
}

impl NotificationToggles {
    fn from_prefs(prefs: &serde_json::Map<String, Value>) -> Self {
        let flag =
            |key: &str, default: bool| prefs.get(key).and_then(Value::as_bool).unwrap_or(default);
        // Defaults are Grappa's own (`default_notification_prefs/0`).
        Self {
            channel_mentions: flag("channel_mentions", true),
            channel_messages_all: flag("channel_messages_all", false),
            private_messages_all: flag("private_messages_all", true),
            presence_online: flag("presence_online", false),
            presence_offline: flag("presence_offline", false),
        }
    }

    fn apply_to(self, prefs: &mut serde_json::Map<String, Value>) {
        for (key, value) in [
            ("channel_mentions", self.channel_mentions),
            ("channel_messages_all", self.channel_messages_all),
            ("private_messages_all", self.private_messages_all),
            ("presence_online", self.presence_online),
            ("presence_offline", self.presence_offline),
        ] {
            prefs.insert(key.to_string(), Value::Bool(value));
        }
    }
}

/// Applies a notification preference reply only while the session that asked
/// for it is still signed in.
fn apply_notification_reply(ui: &AppWindow, session: u64, apply: impl FnOnce(&AppWindow)) {
    if prefs_session_matches(session) {
        apply(ui);
    }
}

fn push_notification_reply(
    ui: &slint::Weak<AppWindow>,
    session: u64,
    apply: impl FnOnce(&AppWindow) + Send + 'static,
) {
    let _ = ui.upgrade_in_event_loop(move |ui| apply_notification_reply(&ui, session, apply));
}

/// Shows the switches of a confirmed map and opens the panel.
fn apply_notification_toggles(ui: &AppWindow, toggles: NotificationToggles) {
    ui.set_notify_channel_mentions(toggles.channel_mentions);
    ui.set_notify_channel_all(toggles.channel_messages_all);
    ui.set_notify_private_all(toggles.private_messages_all);
    ui.set_notify_presence_online(toggles.presence_online);
    ui.set_notify_presence_offline(toggles.presence_offline);
    ui.set_notify_prefs_failed(false);
    ui.set_notify_prefs_loaded(true);
}

fn push_notification_toggles(
    ui: &slint::Weak<AppWindow>,
    session: u64,
    toggles: NotificationToggles,
) {
    push_notification_reply(ui, session, move |ui| {
        apply_notification_toggles(ui, toggles)
    });
}

/// Removes all notification preference data of an account from the window.
fn reset_notification_view(ui: &AppWindow) {
    ui.set_notify_prefs_loaded(false);
    ui.set_notify_prefs_failed(false);
    // Grappa's defaults, as before the first load.
    let defaults = NotificationToggles::from_prefs(&serde_json::Map::new());
    ui.set_notify_channel_mentions(defaults.channel_mentions);
    ui.set_notify_channel_all(defaults.channel_messages_all);
    ui.set_notify_private_all(defaults.private_messages_all);
    ui.set_notify_presence_online(defaults.presence_online);
    ui.set_notify_presence_offline(defaults.presence_offline);
    ui.set_notify_only_channels(slint::ModelRc::default());
    ui.set_notify_only_privates(slint::ModelRc::default());
    ui.set_notify_muted(slint::ModelRc::default());
    ui.set_notify_sound_index(0);
    ui.set_notify_new_channel("".into());
    ui.set_notify_new_private("".into());
    ui.set_current_mute_active(false);
    ui.set_current_mute_key("".into());
    ui.set_current_mute_since("".into());
    ui.set_current_mute_until("".into());
}

async fn handle_load_notification_prefs(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    let session = state.prefs.prefs_session;
    // With no map yet, a new try shows "loading" again, not the last error.
    if state.prefs.notification_prefs.is_none() {
        push_notification_reply(ui, session, |ui| ui.set_notify_prefs_failed(false));
    }
    match client.fetch_notification_prefs(&token).await {
        Ok(prefs) => {
            // The lists first: the toggles open the panel.
            push_notification_lists(ui, session, &prefs);
            push_notification_toggles(ui, session, NotificationToggles::from_prefs(&prefs));
            state.prefs.notification_prefs = Some(prefs);
            sync_mute_bar(state, ui);
        }
        Err(err) => {
            persistence::log_line(&format!("notification prefs load failed: {err:?}"));
            // A failed refresh keeps the last values of this session.
            if state.prefs.notification_prefs.is_none() {
                push_notification_reply(ui, session, |ui| ui.set_notify_prefs_failed(true));
            }
        }
    }
}

/// Saves the switches over the last map read. Grappa refuses (422) a map
/// with no message trigger left on; the switches then go back to the
/// stored values.
async fn handle_save_notification_prefs(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    toggles: NotificationToggles,
) {
    let (Some(client), Some(token), Some(stored)) = (
        state.conn.client.clone(),
        state.conn.token.clone(),
        state.prefs.notification_prefs.clone(),
    ) else {
        return;
    };
    let mut prefs = stored.clone();
    toggles.apply_to(&mut prefs);
    match client.set_notification_prefs(&token, &prefs).await {
        Ok(()) => state.prefs.notification_prefs = Some(prefs),
        Err(err) => {
            persistence::log_line(&format!("notification prefs save failed: {err:?}"));
            let kind = if err.status().map(|status| status.as_u16()) == Some(422) {
                "notify-prefs-invalid"
            } else {
                "notify-prefs-failed"
            };
            let session = state.prefs.prefs_session;
            push_notification_toggles(ui, session, NotificationToggles::from_prefs(&stored));
            push_notification_reply(ui, session, move |ui| ui.set_status_kind(kind.into()));
        }
    }
}

/// A station ready to tune: its name, stream URL, decoder hint and
/// now-playing feed.
struct TunableStation {
    title: String,
    url: String,
    hint: &'static str,
    source: Option<cordiale_core::radio::NowPlayingSource>,
}

/// `builtin:<id>` from Cicchetto's list, or `custom:<index>` from Settings.
fn tunable_station(key: &str) -> Option<TunableStation> {
    use cordiale_core::radio::{RadioCodec, RADIO_STATIONS};
    if let Some(id) = key.strip_prefix("builtin:") {
        let station = RADIO_STATIONS.iter().find(|station| station.id == id)?;
        return Some(TunableStation {
            title: station.title.to_string(),
            url: station.stream_url.to_string(),
            hint: station.codec.extension(),
            source: station.now_playing,
        });
    }
    let index: usize = key.strip_prefix("custom:")?.parse().ok()?;
    let station = persistence::load_settings()
        .ok()?
        .radio_stations
        .into_iter()
        .nth(index)?;
    let codec = RadioCodec::from_setting_key(&station.codec);
    Some(TunableStation {
        title: station.name,
        url: station.url,
        hint: codec.extension(),
        source: None,
    })
}

/// A custom station from the Settings form; `None` without a name or an
/// http(s) URL. `codec_index` follows the form's menu (`RADIO_CODECS`).
fn custom_radio_station(
    name: &str,
    url: &str,
    codec_index: i32,
) -> Option<persistence::CustomRadioStation> {
    let name = name.trim();
    let url = url.trim();
    let valid_url = is_http_url(url);
    if name.is_empty() || !valid_url {
        return None;
    }
    Some(persistence::CustomRadioStation {
        name: name.to_string(),
        url: url.to_string(),
        codec: usize::try_from(codec_index)
            .ok()
            .and_then(|index| cordiale_core::radio::RADIO_CODECS.get(index))
            .copied()
            .unwrap_or(cordiale_core::radio::RadioCodec::Mp3)
            .setting_key()
            .to_string(),
    })
}

/// An `http://` or `https://` URL with a host and no spaces.
fn is_http_url(url: &str) -> bool {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"));
    rest.is_some_and(|rest| {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        !host.is_empty() && !url.chars().any(char::is_whitespace)
    })
}

/// Mirrors the station list (Cicchetto's, then the custom ones) and the
/// custom list of Settings > Radio.
fn push_radio_stations(ui: &AppWindow, custom: &[persistence::CustomRadioStation]) {
    use cordiale_core::radio::{RadioCodec, RADIO_CODECS, RADIO_STATIONS};
    let mut rows: Vec<RadioRow> = RADIO_STATIONS
        .iter()
        .map(|station| {
            let format = match station.bitrate {
                Some(bitrate) => format!("{} {bitrate}k", station.codec.label()),
                None => station.codec.label().to_string(),
            };
            RadioRow {
                key: format!("builtin:{}", station.id).into(),
                title: station.title.into(),
                detail: format!("{} · {format}", station.genres.join(", ")).into(),
                description: station.description.into(),
                custom: false,
            }
        })
        .collect();
    let custom_rows: Vec<CustomRadioRow> = custom
        .iter()
        .map(|station| CustomRadioRow {
            name: station.name.clone().into(),
            url: station.url.clone().into(),
            codec_index: RADIO_CODECS
                .iter()
                .position(|codec| codec.setting_key() == station.codec)
                .and_then(|index| i32::try_from(index).ok())
                .unwrap_or(0),
            codec_label: RadioCodec::from_setting_key(&station.codec).label().into(),
        })
        .collect();
    rows.extend(custom.iter().enumerate().map(|(index, station)| {
        let codec = RadioCodec::from_setting_key(&station.codec).label();
        RadioRow {
            key: format!("custom:{index}").into(),
            title: station.name.clone().into(),
            detail: codec.into(),
            description: station.url.clone().into(),
            custom: true,
        }
    }));
    ui.set_radio_stations(Rc::new(slint::VecModel::from(rows)).into());
    ui.set_radio_custom_stations(Rc::new(slint::VecModel::from(custom_rows)).into());
}

/// The station on air, as the worker tracks it.
struct TunedRadio {
    key: String,
    title: String,
    source: Option<cordiale_core::radio::NowPlayingSource>,
    /// Last track the feed gave, and when.
    track: Option<(cordiale_core::radio::Track, std::time::Instant)>,
    /// Last title the stream itself carried (ICY), for stations without a
    /// feed.
    stream_title: Option<String>,
    /// "connecting", "playing", "failed", "ended" (a station stopped) or
    /// "finished" (an audio file played to its end).
    status: &'static str,
    error: String,
    /// An audio link from the chat rather than a station: `/np` ignores
    /// it, like Cicchetto.
    upload: bool,
}

impl TunedRadio {
    /// The playback is over: it failed, or the stream or file ended.
    fn is_over(&self) -> bool {
        matches!(self.status, "failed" | "ended" | "finished")
    }
}

#[derive(Default)]
struct RadioState {
    /// Names the tune that player events belong to.
    generation: u64,
    /// Names the feed poll that track replies belong to.
    feed_generation: u64,
    tuned: Option<TunedRadio>,
    poll: Option<tokio::task::JoinHandle<()>>,
}

impl RadioState {
    fn stop(&mut self) {
        self.generation += 1;
        self.tuned = None;
        self.end_feed();
    }

    /// Stops the feed poll. A reply that is already on its way is dropped.
    fn end_feed(&mut self) {
        self.feed_generation += 1;
        if let Some(poll) = self.poll.take() {
            poll.abort();
        }
    }

    /// Applies a player event to the station on air. `false` when nothing
    /// changes: an old tune, or a station whose playback is over.
    fn apply_event(&mut self, generation: u64, event: player::PlayerEvent) -> bool {
        if self.generation != generation {
            return false;
        }
        let Some(tuned) = self.tuned.as_mut() else {
            return false;
        };
        // A playback that is over takes no more events, so the first
        // failure reason stays.
        if tuned.is_over() {
            return false;
        }
        match event {
            player::PlayerEvent::Playing => tuned.status = "playing",
            player::PlayerEvent::Title(title) => tuned.stream_title = Some(title),
            player::PlayerEvent::Failed(error) => mark_radio_failed(tuned, error),
            player::PlayerEvent::Ended => {
                tuned.status = if tuned.upload { "finished" } else { "ended" };
            }
            player::PlayerEvent::OutputNotMoved(_) => return false,
        }
        if tuned.is_over() {
            tuned.track = None;
            tuned.stream_title = None;
            self.end_feed();
        }
        true
    }

    /// Applies a feed reply. `false` for a reply of a stopped poll.
    fn apply_track(
        &mut self,
        feed_generation: u64,
        track: Option<cordiale_core::radio::Track>,
    ) -> bool {
        if self.feed_generation != feed_generation {
            return false;
        }
        let Some(tuned) = self.tuned.as_mut() else {
            return false;
        };
        if let Some(track) = track {
            tuned.track = Some((track, std::time::Instant::now()));
        }
        true
    }

    /// What `/np` reads: nothing for an audio link or a playback that is over.
    fn now_playing(&self) -> Option<RadioNowPlaying> {
        self.tuned
            .as_ref()
            .filter(|tuned| !tuned.upload && !tuned.is_over())
            .map(|tuned| RadioNowPlaying {
                station: Some(tuned.title.clone()),
                has_feed: tuned.source.is_some(),
                track: tuned.track.clone(),
                stream_title: tuned.stream_title.clone(),
            })
    }
}

impl Drop for RadioState {
    fn drop(&mut self) {
        self.stop();
    }
}

/// What `/np` reads, shared with the slash command handler.
#[derive(Clone, Default)]
struct RadioNowPlaying {
    station: Option<String>,
    has_feed: bool,
    track: Option<(cordiale_core::radio::Track, std::time::Instant)>,
    stream_title: Option<String>,
}

static RADIO_NOW_PLAYING: std::sync::Mutex<Option<RadioNowPlaying>> = std::sync::Mutex::new(None);

fn tune_radio(
    radio_state: &mut RadioState,
    radio: &player::RadioPlayer,
    worker_self: &mpsc::UnboundedSender<WorkerCommand>,
    ui: &slint::Weak<AppWindow>,
    key: &str,
) {
    let Some(station) = tunable_station(key) else {
        return;
    };
    radio_state.stop();
    let generation = radio_state.generation;
    radio.play(&station.url, false, station.hint, generation);
    if let Some(source) = station.source {
        let tx = worker_self.clone();
        let generation = radio_state.feed_generation;
        radio_state.poll = Some(tokio::spawn(async move {
            loop {
                let track = cordiale_core::radio::fetch_now_playing(source).await;
                if tx
                    .send(WorkerCommand::RadioTrack { generation, track })
                    .is_err()
                {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_secs(
                    cordiale_core::radio::NOW_PLAYING_POLL_SECS,
                ))
                .await;
            }
        }));
    }
    radio_state.tuned = Some(TunedRadio {
        key: key.to_string(),
        title: station.title,
        source: station.source,
        track: None,
        stream_title: None,
        status: "connecting",
        error: String::new(),
        upload: false,
    });
    push_radio_now(ui, radio_state);
}

fn handle_radio_event(
    radio_state: &mut RadioState,
    ui: &slint::Weak<AppWindow>,
    generation: u64,
    event: player::PlayerEvent,
) {
    if radio_state.generation != generation || radio_state.tuned.is_none() {
        return;
    }
    match &event {
        player::PlayerEvent::Failed(error) => {
            persistence::log_line(&format!("radio stream failed: {error}"));
        }
        // About the output, not the station: it counts after the end too.
        player::PlayerEvent::OutputNotMoved(error) => {
            persistence::log_line(&format!("radio stays on the old audio output: {error}"));
            let _ = ui.upgrade_in_event_loop(|ui| {
                ui.set_audio_output_status(audio_output::NOT_MOVED_KEY.into());
            });
        }
        _ => {}
    }
    if radio_state.apply_event(generation, event) {
        push_radio_now(ui, radio_state);
    }
}

/// Keeps the reason a stream or playlist failed, for the player bar. The
/// client goes on running.
fn mark_radio_failed(tuned: &mut TunedRadio, error: String) {
    tuned.status = "failed";
    tuned.error = error;
}

/// Mirrors the station on air into the player bar and `/np`.
fn push_radio_now(ui: &slint::Weak<AppWindow>, radio_state: &RadioState) {
    let now = radio_state.now_playing();
    let upload = radio_state.tuned.as_ref().is_some_and(|tuned| tuned.upload);
    let label = now
        .as_ref()
        .and_then(|now| match (&now.track, &now.stream_title) {
            (Some((track, _)), _) => Some(track.label()),
            (None, Some(title)) => Some(title.clone()),
            (None, None) => None,
        })
        .unwrap_or_default();
    if let Ok(mut shared) = RADIO_NOW_PLAYING.lock() {
        *shared = now;
    }
    let (key, title, status, error) = match &radio_state.tuned {
        Some(tuned) => (
            tuned.key.clone(),
            tuned.title.clone(),
            tuned.status,
            tuned.error.clone(),
        ),
        None => (String::new(), String::new(), "", String::new()),
    };
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_radio_upload(upload);
        ui.set_radio_tuned_key(key.into());
        ui.set_radio_station(title.into());
        ui.set_radio_track(label.into());
        ui.set_radio_status(status.into());
        ui.set_radio_error(error.into());
    });
}

/// Sound presets Grappa accepts for `notification_sound`, in the order of
/// the Settings menu.
const NOTIFICATION_SOUNDS: [&str; 10] = [
    "none",
    "tone",
    "chime",
    "blip",
    "pop",
    "icq",
    "xp_notify",
    "xp_ding",
    "xp_balloon",
    "xp_exclamation",
];

/// One change to the push-notification map beyond the five switches.
#[derive(Debug, Clone, PartialEq)]
enum NotificationEdit {
    /// `"channel"` or `"private"` list, and the channel or nick to add.
    AddToList(String, String),
    RemoveFromList(String, String),
    /// Mutes a conversation key until a unix time, or for good (`None`).
    Mute(String, Option<i64>),
    Unmute(String),
    Sound(String),
}

/// Writes the Denoise choices (and which ones Grappa hasn't confirmed) to
/// `settings.json`.
fn save_presence_settings(state: &WorkerState) {
    let _ = persistence::update_settings(|settings| {
        settings.presence_pins = state.prefs.presence_pins.clone();
        settings.presence_unsynced = state.prefs.presence_unsynced.clone();
    });
}

/// At sign-in the account's Denoise choices replace the local ones, except
/// for a local change Grappa never confirmed, which is sent again. If the
/// server can't be reached the local choices stay as they are.
async fn sync_presence_pins(state: &mut WorkerState) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    let server = match client.fetch_presence_pins(&token).await {
        Ok(server) => server,
        Err(error) => {
            persistence::log_line(&format!("denoise choices fetch failed: {error:?}"));
            return;
        }
    };
    let reconciled = reconcile(
        &state.prefs.presence_pins,
        &state.prefs.presence_unsynced,
        &server,
    );
    state.prefs.presence_pins = reconciled.pins;
    state.prefs.presence_unsynced.clear();
    let upload = if reconciled.push.is_empty() {
        None
    } else {
        Some(client.put_presence_pins(&token, &reconciled.push).await)
    };
    if let Some(Err(error)) = upload {
        persistence::log_line(&format!("denoise choices upload failed: {error:?}"));
        state
            .prefs
            .presence_unsynced
            .extend(reconciled.push.into_keys());
    }
    save_presence_settings(state);
}

/// Rebuilds the open channel's transcript (and the Denoise state shown in
/// the Actions menu) from the stored history, without touching the roster.
fn push_chat_lines_update(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    key: &(String, String),
) {
    let lines = state
        .transcript
        .messages
        .get(key)
        .cloned()
        .unwrap_or_default();
    let members = state
        .transcript
        .members
        .get(key)
        .cloned()
        .unwrap_or_default();
    let casemapping = network_casemapping(state, &key.0);
    let denoise = state.denoise_active(key);
    let dark_theme = state.prefs.theme == Theme::Dark;
    refresh_mention_context(state);
    let ui_handle = ui.clone();
    let _ = ui_handle.upgrade_in_event_loop(move |ui| {
        ui.set_current_denoise(denoise);
        let model =
            chat_lines_model_with_roster(&lines, dark_theme, &members, casemapping, denoise);
        show_chat_lines(&ui, model);
    });
    // After the model swap, so the start row is found in the new rows.
    unread_divider::refresh(state, ui);
}

/// Flips Denoise for the open channel. The transcript changes at once, then
/// the choice goes to Grappa; a failed upload is kept and sent again at the
/// next sign-in.
async fn handle_toggle_denoise(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let Some(key) = state.windows.current_channel.clone() else {
        return;
    };
    if state.windows.current_query || key.1 == SERVER_WINDOW_NAME {
        return;
    }
    let pin_key = muted_key(&key.0, &key.1);
    let pref = toggled_pref(state.denoise_active(&key));
    state.prefs.presence_pins.insert(pin_key.clone(), pref);
    state.prefs.presence_unsynced.insert(pin_key.clone());
    save_presence_settings(state);
    push_chat_lines_update(state, ui, &key);

    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    let pins = std::collections::BTreeMap::from([(pin_key.clone(), pref)]);
    if let Err(error) = client.put_presence_pins(&token, &pins).await {
        persistence::log_line(&format!(
            "denoise save failed for {}/{}: {error:?}",
            key.0, key.1
        ));
        return;
    }
    state.prefs.presence_unsynced.remove(&pin_key);
    save_presence_settings(state);
    if pref == PresencePref::Show {
        reload_history_tail(state, ui, &key).await;
    }
}

/// Whether a new incoming E2E request may mark its query. It follows the
/// private message switch and the mute of the query in the stored prefs.
/// Without stored prefs, Grappa's defaults apply: alert and no mute.
fn request_alert_allowed(state: &WorkerState, network: &str, peer: &str) -> bool {
    let Some(prefs) = state.prefs.notification_prefs.as_ref() else {
        return true;
    };
    if !NotificationToggles::from_prefs(prefs).private_messages_all {
        return false;
    }
    let now = chrono::Utc::now().timestamp();
    current_mute(
        prefs,
        &muted_key(network, peer),
        &state.prefs.mute_since,
        now,
    )
    .is_none()
}

/// Grappa's key for a muted conversation or a channel's Denoise choice: the
/// network slug and the channel or peer nick, ASCII-lowercased like
/// Cicchetto's channel key.
fn muted_key(network: &str, target: &str) -> String {
    format!("{network} {}", target.to_ascii_lowercase())
}

fn notification_list_field(list: &str) -> Option<&'static str> {
    match list {
        "channel" => Some("channel_messages_only"),
        "private" => Some("private_messages_only"),
        _ => None,
    }
}

/// Applies an edit to the stored map; `false` when it doesn't apply.
fn apply_notification_edit(
    prefs: &mut serde_json::Map<String, Value>,
    edit: &NotificationEdit,
) -> bool {
    match edit {
        NotificationEdit::AddToList(list, value)
        | NotificationEdit::RemoveFromList(list, value) => {
            let Some(field) = notification_list_field(list) else {
                return false;
            };
            let value = value.trim().to_ascii_lowercase();
            let mut items: Vec<String> = prefs
                .get(field)
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            items.retain(|item| item != &value);
            if matches!(edit, NotificationEdit::AddToList(..)) {
                items.push(value);
            }
            prefs.insert(field.to_string(), Value::from(items));
        }
        NotificationEdit::Mute(key, until) => {
            let muted = prefs
                .entry("muted_targets")
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            let Value::Object(muted) = muted else {
                return false;
            };
            muted.insert(key.clone(), serde_json::json!({ "until": until }));
        }
        NotificationEdit::Unmute(key) => {
            if let Some(Value::Object(muted)) = prefs.get_mut("muted_targets") {
                muted.remove(key);
            }
        }
        NotificationEdit::Sound(sound) => {
            if !NOTIFICATION_SOUNDS.contains(&sound.as_str()) {
                return false;
            }
            prefs.insert("notification_sound".to_string(), Value::from(sound.clone()));
        }
    }
    true
}

/// Rows of the muted list: `(label, key)`, with the snooze end when there
/// is one.
fn muted_rows(prefs: &serde_json::Map<String, Value>) -> Vec<(String, String)> {
    let Some(Value::Object(muted)) = prefs.get("muted_targets") else {
        return Vec::new();
    };
    let mut rows: Vec<(String, String)> = muted
        .iter()
        .map(|(key, entry)| {
            let name = key.replacen(' ', " · ", 1);
            let label = match entry.get("until").and_then(Value::as_i64) {
                Some(until) => match chrono::DateTime::from_timestamp(until, 0) {
                    Some(time) => format!(
                        "{name} → {}",
                        dates::render_date_time(&time.with_timezone(&chrono::Local), false)
                    ),
                    None => name,
                },
                None => format!("{name} → ∞"),
            };
            (label, key.clone())
        })
        .collect();
    rows.sort();
    rows
}

fn push_notification_lists(
    ui: &slint::Weak<AppWindow>,
    session: u64,
    prefs: &serde_json::Map<String, Value>,
) {
    let prefs = prefs.clone();
    push_notification_reply(ui, session, move |ui| apply_notification_lists(ui, &prefs));
}

fn apply_notification_lists(ui: &AppWindow, prefs: &serde_json::Map<String, Value>) {
    let list = |field: &str| -> Vec<String> {
        prefs
            .get(field)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    let channels = list("channel_messages_only");
    let privates = list("private_messages_only");
    let muted = muted_rows(prefs);
    let sound = prefs
        .get("notification_sound")
        .and_then(Value::as_str)
        .and_then(|sound| {
            NOTIFICATION_SOUNDS
                .iter()
                .position(|preset| *preset == sound)
        })
        .and_then(|index| i32::try_from(index).ok())
        .unwrap_or(0);
    let strings = |items: Vec<String>| -> slint::ModelRc<slint::SharedString> {
        let items: Vec<slint::SharedString> = items.into_iter().map(Into::into).collect();
        Rc::new(slint::VecModel::from(items)).into()
    };
    ui.set_notify_only_channels(strings(channels));
    ui.set_notify_only_privates(strings(privates));
    let muted: Vec<MutedRow> = muted
        .into_iter()
        .map(|(label, key)| MutedRow {
            label: label.into(),
            key: key.into(),
        })
        .collect();
    ui.set_notify_muted(Rc::new(slint::VecModel::from(muted)).into());
    ui.set_notify_sound_index(sound);
}

/// The mute of the open conversation, as the bar above the compose box
/// shows it.
#[derive(Debug, PartialEq, Eq)]
struct MuteBar {
    /// Key of the mute in the stored map, for the Unmute button.
    key: String,
    /// Unix seconds the user muted at, when this device knows it.
    since: Option<i64>,
    /// Unix seconds the mute ends, `None` for a permanent one.
    until: Option<i64>,
}

/// The live mute of `key` in the stored prefs. An entry with no `until` is
/// permanent, as Grappa reads it; a malformed or elapsed one is no mute.
/// `since` is this device's own record (Grappa keeps no "muted at"), left
/// out when it can't be right: in the future, or not before the mute ends.
fn current_mute(
    prefs: &serde_json::Map<String, Value>,
    key: &str,
    since: &std::collections::BTreeMap<String, i64>,
    now: i64,
) -> Option<MuteBar> {
    let entry = prefs
        .get("muted_targets")?
        .as_object()?
        .get(key)?
        .as_object()?;
    let until = match entry.get("until") {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.as_i64().filter(|until| *until > 0)?),
    };
    if until.is_some_and(|until| until <= now) {
        return None;
    }
    let since = since
        .get(key)
        .copied()
        .filter(|since| *since <= now && until.is_none_or(|until| *since < until));
    Some(MuteBar {
        key: key.to_string(),
        since,
        until,
    })
}

/// Time left on a timed mute as `(hours, minutes)`, rounded up to the
/// minute; `None` once it is over. Up to an hour it is minutes alone.
fn mute_remaining(until: i64, now: i64) -> Option<(i32, i32)> {
    let seconds = until.saturating_sub(now);
    if seconds <= 0 {
        return None;
    }
    let minutes = i32::try_from(seconds.saturating_add(59) / 60).unwrap_or(i32::MAX);
    Some(if minutes <= 60 {
        (0, minutes)
    } else {
        (minutes / 60, minutes % 60)
    })
}

/// `HH:MM` of a unix time in the local zone.
fn local_clock_time(unix: i64) -> String {
    chrono::DateTime::from_timestamp(unix, 0)
        .map(|time| {
            time.with_timezone(&chrono::Local)
                .format("%H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

/// Drops the "muted at" records of conversations the stored map no longer
/// mutes; `true` when any went.
fn forget_lifted_mutes(
    since: &mut std::collections::BTreeMap<String, i64>,
    prefs: &serde_json::Map<String, Value>,
) -> bool {
    let muted = prefs.get("muted_targets").and_then(Value::as_object);
    let before = since.len();
    since.retain(|key, _| muted.is_some_and(|muted| muted.contains_key(key)));
    since.len() != before
}

/// Writes the "muted at" records to `settings.json`.
fn save_mute_settings(state: &WorkerState) {
    let _ = persistence::update_settings(|settings| {
        settings.mute_since = state.prefs.mute_since.clone();
    });
}

/// Shows the mute bar for the open conversation, from the stored prefs.
fn push_mute_bar(state: &WorkerState, ui: &slint::Weak<AppWindow>) {
    let now = chrono::Utc::now().timestamp();
    let mute = state
        .windows
        .current_channel
        .as_ref()
        .zip(state.prefs.notification_prefs.as_ref())
        .and_then(|((network, target), prefs)| {
            current_mute(
                prefs,
                &muted_key(network, target),
                &state.prefs.mute_since,
                now,
            )
        });
    let _ = ui.upgrade_in_event_loop(move |ui| apply_mute_bar(&ui, mute.as_ref(), now));
}

/// Drops the "muted at" records of lifted mutes, then refreshes the bar.
fn sync_mute_bar(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    if let Some(prefs) = &state.prefs.notification_prefs {
        if forget_lifted_mutes(&mut state.prefs.mute_since, prefs) {
            save_mute_settings(state);
        }
    }
    push_mute_bar(state, ui);
}

fn apply_mute_bar(ui: &AppWindow, mute: Option<&MuteBar>, now: i64) {
    let Some(mute) = mute else {
        ui.set_current_mute_active(false);
        return;
    };
    let since = mute.since.map(local_clock_time).unwrap_or_default();
    let until = mute.until.map(|until| until.to_string());
    ui.set_current_mute_key(mute.key.clone().into());
    ui.set_current_mute_since(since.into());
    ui.set_current_mute_until(until.unwrap_or_default().into());
    ui.set_current_mute_hours(0);
    ui.set_current_mute_minutes(0);
    ui.set_current_mute_active(true);
    update_mute_countdown(ui, now);
}

/// Refreshes the time left on a timed mute; the bar goes away when it is
/// over. A permanent mute (no `until`) is left alone.
fn update_mute_countdown(ui: &AppWindow, now: i64) {
    let Ok(until) = ui.get_current_mute_until().parse::<i64>() else {
        return;
    };
    match mute_remaining(until, now) {
        Some((hours, minutes)) => {
            ui.set_current_mute_hours(hours);
            ui.set_current_mute_minutes(minutes);
        }
        None => ui.set_current_mute_active(false),
    }
}

/// Applies one notification edit over the stored map (read first when
/// needed) and saves the whole map, as Grappa's PUT requires. Returns true
/// only when the server accepted the map; every failure shows the
/// "notify-prefs-failed" status and keeps the lists at the stored values.
async fn handle_notification_edit(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    edit: NotificationEdit,
) -> bool {
    let session = state.prefs.prefs_session;
    if state.prefs.notification_prefs.is_none() {
        handle_load_notification_prefs(state, ui).await;
    }
    let (Some(client), Some(token), Some(stored)) = (
        state.conn.client.clone(),
        state.conn.token.clone(),
        state.prefs.notification_prefs.clone(),
    ) else {
        report_notification_prefs_failed(ui, session);
        return false;
    };
    let mut prefs = stored.clone();
    if !apply_notification_edit(&mut prefs, &edit) {
        report_notification_prefs_failed(ui, session);
        return false;
    }
    match client.set_notification_prefs(&token, &prefs).await {
        Ok(()) => {
            push_notification_lists(ui, session, &prefs);
            state.prefs.notification_prefs = Some(prefs);
            if let NotificationEdit::Mute(key, _) = &edit {
                state
                    .prefs
                    .mute_since
                    .insert(key.clone(), chrono::Utc::now().timestamp());
                save_mute_settings(state);
            }
            sync_mute_bar(state, ui);
            true
        }
        Err(err) => {
            persistence::log_line(&format!("notification prefs save failed: {err:?}"));
            push_notification_lists(ui, session, &stored);
            report_notification_prefs_failed(ui, session);
            false
        }
    }
}

fn report_notification_prefs_failed(ui: &slint::Weak<AppWindow>, session: u64) {
    push_notification_reply(ui, session, |ui| {
        ui.set_status_kind("notify-prefs-failed".into());
    });
}

/// Rows fetched per older-history page.
const OLDER_HISTORY_PAGE: usize = 100;

/// Where the chat pane's top line goes once `prepended` older lines went in
/// above the `old_rows` it had.
#[derive(Debug, Clone, Copy, PartialEq)]
struct ChatAnchor {
    /// The new index of the line that was at the top of the pane.
    row: usize,
    /// How far that line was scrolled past the pane's top edge.
    offset: f32,
    /// The `ListView`'s average row height before the page went in: what
    /// it still seeks by until it lays the new rows out.
    row_height: f32,
}

/// Slint's `ListView` places row `i` at `i` times its average row height
/// (`content-height / rows`, see `update_visible_instances` in Slint's
/// `internal/core/model/repeater.rs`), laying out real row heights only
/// around the viewport. So the top line is the row at `-scroll_y` over that
/// average. `measured_rows` is the row count `content_height` was measured
/// for, `rows` how many there are now (the result is kept inside them).
fn top_line_anchor(
    scroll_y: f32,
    content_height: f32,
    measured_rows: usize,
    rows: usize,
) -> Option<ChatAnchor> {
    if measured_rows == 0 || rows == 0 || content_height <= 0.0 {
        return None;
    }
    let row_height = content_height / measured_rows as f32;
    let scrolled = (-scroll_y).max(0.0);
    let line = (scrolled / row_height + 1e-3).floor() as usize;
    let top = line.min(rows - 1);
    // Past the end (a stale position): the last line, flush.
    let offset = if line > top {
        0.0
    } else {
        (scrolled - top as f32 * row_height).max(0.0)
    };
    Some(ChatAnchor {
        row: top,
        offset,
        row_height,
    })
}

/// Where a chat pane that is rebuilt (the reader went to the media viewer
/// or another screen and came back) has to scroll to, or `None` when it
/// should just open on the newest line: it was following it, or there is
/// nothing saved to go by. `scroll_y` and `content_height` are the pane's
/// last measures, taken with `measured_rows` lines; `rows` is how many
/// lines it holds now. Lines that arrived in the meantime go in after the
/// reader's, so the line they were on keeps its index.
fn resume_scroll_anchor(
    follow_bottom: bool,
    scroll_y: f32,
    content_height: f32,
    measured_rows: usize,
    rows: usize,
) -> Option<ChatAnchor> {
    if follow_bottom {
        return None;
    }
    top_line_anchor(scroll_y, content_height, measured_rows, rows)
}

/// Scrolls the chat pane so `anchor.row` is back at its top. A jump that
/// far makes the `ListView` seek by its average row height straight to the
/// row that `content-y` falls in (half a row in, so rounding can't miss it)
/// and put it flush with the top; one frame later, once the real heights
/// of the rows around it are laid out, the reader's offset into that line
/// is scrolled back in. Called right after the model swap, before the
/// `ListView` lays the new rows out, so it still seeks by the old average.
fn restore_chat_anchor(ui: &AppWindow, anchor: ChatAnchor) {
    ui.set_chat_scroll_y(-(anchor.row as f32 + 0.5) * anchor.row_height);
    if anchor.offset > 0.0 {
        let weak = ui.as_weak();
        slint::Timer::single_shot(std::time::Duration::from_millis(32), move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_chat_scroll_y(ui.get_chat_scroll_y() - anchor.offset);
            }
        });
    }
}

/// Saves the display preferences. A refusal is not left looking like a
/// saved choice: the stored preferences are read back and shown again, and
/// a 422 (a `date_format` outside Grappa's closed set) says so.
async fn handle_save_display_prefs(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    prefs: DisplayPrefs,
    session: u64,
) {
    let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) else {
        return;
    };
    if prefs.date_format.is_some() && prefs_session_matches(session) {
        dates::set_format(prefs.date_format);
    }
    let Err(err) = client.update_display_prefs(token, &prefs).await else {
        return;
    };
    persistence::log_line(&format!("display prefs save failed: {err:?}"));
    let kind = display_prefs_error_key(err.status().map(|status| status.as_u16()));
    let stored = client.fetch_display_prefs(token).await.ok();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        // The account that saved can be gone.
        if !prefs_session_matches(session) {
            return;
        }
        if let Some(stored) = stored {
            apply_display_prefs(&ui, &stored);
        }
        ui.set_status_kind(kind.into());
    });
}

/// Status key for a failed display-preferences save.
fn display_prefs_error_key(status: Option<u16>) -> &'static str {
    if status == Some(422) {
        "display-prefs-rejected"
    } else {
        "display-prefs-save-failed"
    }
}

/// Fetches `/admin/overview` and `/admin/sessions` and pushes them to the
/// UI. Only meaningful for an `is_admin` account with a full web session —
/// a per-client token gets `403` here, surfaced as an empty refresh
/// (see `docs/protocol-notes.md` §4ter).
/// One admin write from the Users or Networks tab. Passwords are never
/// logged.
enum AdminWrite {
    CreateUser {
        name: String,
        password: String,
        is_admin: bool,
    },
    SetPassword {
        user_id: String,
        password: String,
    },
    CreateNetwork(String),
    DeleteVisitor(String),
    UpdateNetwork {
        slug: String,
        settings: Value,
    },
    DeleteNetwork(String),
    AddServer {
        network_id: String,
        host: String,
        port: u16,
        tls: bool,
    },
    DeleteServer {
        network_id: String,
        server_id: String,
    },
    UpdateSettings(Value),
    BindCredential(Value),
    UnbindCredential {
        user_id: String,
        network_id: String,
    },
    AddVhost {
        address: String,
        in_pool: bool,
    },
    UpdateVhost {
        vhost_id: String,
        changes: Value,
    },
    DeleteVhost(String),
    GrantVhost {
        vhost_id: String,
        subject_type: String,
        subject_id: String,
    },
    RevokeGrant(String),
    ReconnectSession(String),
    TerminateSession(String),
    DisconnectSession(String),
    SetUserIsAdmin {
        user_id: String,
        is_admin: bool,
    },
    DeleteUser(String),
    ResetCircuit(String),
    RunReaper,
    EditServer {
        network_id: String,
        server_id: String,
        changes: Value,
    },
    AddFeatured {
        network_id: String,
        body: Value,
    },
    SetFeatured {
        network_id: String,
        featured_id: String,
        enabled: bool,
    },
    DeleteFeatured {
        network_id: String,
        featured_id: String,
    },
    EditCredential {
        user_id: String,
        network_id: String,
        changes: Value,
    },
}

/// The server settings editor's size fields: `(subtree, key)` in the order
/// of the `admin-setting-sizes` model, all in MiB.
const ADMIN_SIZE_SETTINGS: [(&str, &str); 9] = [
    ("upload", "image_per_file_cap_bytes"),
    ("upload", "video_per_file_cap_bytes"),
    ("upload", "document_per_file_cap_bytes"),
    ("upload", "audio_per_file_cap_bytes"),
    ("upload", "global_cap_bytes"),
    ("upload", "per_user_cap_bytes"),
    ("upload", "per_visitor_cap_bytes"),
    ("dcc", "max_transfer_bytes"),
    ("dcc", "global_cap_bytes"),
];
const UPLOAD_HOSTS: [&str; 2] = ["embedded", "litterbox"];
const ADDRESSING_MODES: [&str; 2] = ["pool_with_reservations", "static_mapping_with_reservations"];

/// What the server settings editor sends back.
#[derive(Debug, Clone, PartialEq)]
struct AdminSettingsForm {
    host_index: i32,
    sizes: Vec<String>,
    video_seconds: String,
    mode_index: i32,
    prefix: String,
}

/// Most admin feed lines kept for the Events tab.
const ADMIN_EVENTS_CAP: usize = 200;

/// Refreshes every self-service settings section: Ignores/Perform for
/// `state.settings_network` (empty if none picked yet), plus the
/// account-scoped Aliases/Vhost — see `docs/protocol-notes.md` §4quater.
async fn handle_settings_network_refresh(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    let token = &token;
    let settings_network = state.prefs.settings_network.clone();

    // Loading state: drop the old rows so no address of an earlier
    // server or account stays on the page while the list is read.
    {
        let ui = ui.clone();
        let _ = ui.upgrade_in_event_loop(|ui| {
            ui.set_settings_vhost_options(Rc::new(slint::VecModel::from(Vec::new())).into());
            ui.set_settings_vhost_error("".into());
            ui.set_settings_vhost_state(VHOST_STATE_LOADING);
        });
    }

    let ignores: Vec<IgnoreEntry> = match &settings_network {
        Some(network) => match client.fetch_ignores(token, network).await {
            Ok(entries) => {
                // The nick menus read the same list.
                state
                    .prefs
                    .window_ignores
                    .insert(network.clone(), entries.clone());
                push_window_ignores(state, ui);
                entries
            }
            Err(_) => Vec::new(),
        },
        None => Vec::new(),
    };
    let perform_load = load_perform(state).await;
    // A failed read leaves the visible alias list untouched.
    let alias_load = state.prefs.aliases.begin_load();
    let aliases = client.fetch_aliases(token).await.ok();
    if let Some(aliases) = &aliases {
        state
            .prefs
            .aliases
            .publish(alias_load, Arc::new(aliases.clone()));
    }
    let vhost = client.fetch_vhost_settings(token).await;
    let alias_rows = aliases.map(alias_rows);

    let (vhost_rows, vhost_state, vhost_error) = vhost_panel(vhost);

    let ui_for_dcc = ui.clone();
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_settings_ignores(ignore_rows_model(ignores));
        ui.set_settings_ignore_error("".into());
        if let Some(load) = perform_load {
            apply_perform_load(&ui, load);
        }
        if let Some(alias_rows) = alias_rows {
            ui.set_settings_aliases(Rc::new(slint::VecModel::from(alias_rows)).into());
        }
        ui.set_settings_vhost_options(Rc::new(slint::VecModel::from(vhost_rows)).into());
        ui.set_settings_vhost_state(vhost_state);
        ui.set_settings_vhost_error(vhost_error.into());
    });
    load_dcc_auto_accept(state, &ui_for_dcc).await;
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

/// Shows `entries` as the Settings ignore list, with `error` under it.
fn push_ignore_entries(
    ui: &slint::Weak<AppWindow>,
    entries: Vec<IgnoreEntry>,
    error: &'static str,
) {
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_settings_ignores(ignore_rows_model(entries));
        ui.set_settings_ignore_error(error.into());
    });
}

/// A Settings add/remove: the response carries the resulting list, which
/// is rendered as is; a refusal keeps the list and says why.
fn push_ignore_mutation(
    ui: &slint::Weak<AppWindow>,
    result: Result<cordiale_core::profile::IgnoreMutationResponse, GrappaClientError>,
) {
    match result {
        Ok(response) => push_ignore_entries(ui, response.entries(), ""),
        Err(err) => {
            persistence::log_line(&format!("ignore change failed: {err:?}"));
            let error = ignore_error_key(&err);
            let _ = ui.upgrade_in_event_loop(move |ui| ui.set_settings_ignore_error(error.into()));
        }
    }
}

/// Grappa's two 422 codes for an ignore change are distinct because the
/// user typed two things (protocol v31).
fn ignore_error_key(err: &GrappaClientError) -> &'static str {
    match err.code() {
        Some("invalid_text_pattern") => "invalid-text-pattern",
        Some("invalid_mask") => "invalid-mask",
        _ => "failed",
    }
}

/// Grappa refuses a channel name it cannot use with the `invalid_channel`
/// code on join, part and topic calls.
fn is_invalid_channel(err: &GrappaClientError) -> bool {
    err.code() == Some("invalid_channel")
}

/// The Settings text-pattern field: blank means no pattern; anything else
/// goes to Grappa trimmed, and Grappa refuses a CR/LF-bearing one itself.
fn ignore_pattern_from_ui(pattern: &str) -> Option<String> {
    let pattern = pattern.trim();
    (!pattern.is_empty()).then(|| pattern.to_string())
}

/// Counts the sessions that load account preferences. A load applies its
/// result only while its number is still the current one.
static PREFS_SESSION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Starts a new preference session and returns its number. A login and a
/// logout both call it, so each response of an earlier session becomes stale.
pub(crate) fn begin_prefs_session() -> u64 {
    PREFS_SESSION.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
}

fn prefs_session_is_current(request: u64, current: u64) -> bool {
    request == current
}

fn current_prefs_session() -> u64 {
    PREFS_SESSION.load(std::sync::atomic::Ordering::SeqCst)
}

fn prefs_session_matches(request: u64) -> bool {
    prefs_session_is_current(request, current_prefs_session())
}

/// The session whose personal preferences are on screen. Zero means none.
static PREFS_LOADED_SESSION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Marks the personal preferences of `session` as loaded. It refuses a
/// session that is no longer current and returns whether it accepted.
fn mark_prefs_loaded(session: u64) -> bool {
    if !prefs_session_matches(session) {
        return false;
    }
    PREFS_LOADED_SESSION.store(session, std::sync::atomic::Ordering::SeqCst);
    true
}

/// Returns the current session when its personal preferences are loaded.
/// Save sends values only for this session.
pub(crate) fn loaded_prefs_session() -> Option<u64> {
    let loaded = PREFS_LOADED_SESSION.load(std::sync::atomic::Ordering::SeqCst);
    (loaded != 0 && prefs_session_matches(loaded)).then_some(loaded)
}

/// The aliases as the rows of Settings, which the command picker reads too.
fn alias_rows(aliases: HashMap<String, String>) -> Vec<AliasRow> {
    aliases
        .into_iter()
        .map(|(command, expansion)| AliasRow {
            command: command.into(),
            expansion: expansion.into(),
        })
        .collect()
}

/// Loads the account's aliases at sign-in, so the command picker lists them
/// before the user opens Settings.
async fn load_picker_aliases(
    client: &GrappaClient,
    token: &str,
    ui: &slint::Weak<AppWindow>,
    session: u64,
    (book, load): (&AliasBook, alias_book::AliasLoad),
) {
    match client.fetch_aliases(token).await {
        Ok(aliases) => {
            book.publish(load, Arc::new(aliases.clone()));
            let _ = ui.upgrade_in_event_loop(move |ui| {
                if prefs_session_matches(session) {
                    let rows = Rc::new(slint::VecModel::from(alias_rows(aliases)));
                    ui.set_settings_aliases(rows.into());
                }
            });
        }
        Err(err) => persistence::log_line(&format!("aliases fetch failed: {err:?}")),
    }
}

/// Loads the account's away/leave messages, auto-away delay and
/// peer-profile opt-in into the Settings editors.
async fn load_personal_prefs(
    client: &GrappaClient,
    token: &str,
    ui: &slint::Weak<AppWindow>,
    session: u64,
) {
    let leave = client.fetch_quit_part_reason(token).await;
    let away = client.fetch_auto_away_reason(token).await;
    let delay = client.fetch_auto_away_debounce(token).await;
    let peers = client.fetch_show_peer_profiles(token).await;
    // A server older than protocol v32 has no suffix setting: the field is
    // simply not offered, and the rest of the section still loads.
    let suffix = client.fetch_away_nick_suffix(token).await;
    let (Ok(leave), Ok(away), Ok(delay), Ok(peers)) = (leave, away, delay, peers) else {
        persistence::log_line("personal settings load failed");
        return;
    };
    let (suffix_supported, suffix) = match suffix {
        Ok(suffix) => (true, suffix),
        Err(err) => {
            persistence::log_line(&format!("away nick suffix not available: {err:?}"));
            (false, None)
        }
    };
    let _ = ui.upgrade_in_event_loop(move |ui| {
        if !prefs_session_matches(session) {
            return;
        }
        ui.set_edit_leave_message(leave.unwrap_or_default().into());
        ui.set_edit_away_message(away.unwrap_or_default().into());
        ui.set_away_nick_suffix_supported(suffix_supported);
        ui.set_edit_away_nick_suffix(suffix.unwrap_or_default().into());
        ui.set_edit_away_delay(away_delay_text(delay).into());
        ui.set_pref_show_peer_profiles(peers);
        ui.set_personal_prefs_loaded(mark_prefs_loaded(session));
    });
}

/// The auto-away delay as typed in Settings: empty for the server default,
/// `0` for off, otherwise seconds.
fn away_delay_text(seconds: Option<i64>) -> String {
    seconds
        .map(|seconds| seconds.to_string())
        .unwrap_or_default()
}

/// Parses the typed auto-away delay back: `Ok(None)` when empty, `Err` for
/// anything but a non-negative whole number.
fn parse_away_delay(text: &str) -> Result<Option<i64>, ()> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    match text.parse::<i64>() {
        Ok(seconds) if seconds >= 0 => Ok(Some(seconds)),
        _ => Err(()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_personal_prefs_save(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    session: u64,
    leave_message: String,
    away_message: String,
    away_delay: String,
    show_peer_profiles: bool,
    away_nick_suffix: Option<String>,
) {
    // The values belong to the session that loaded them. Another account may
    // own the client now.
    if !prefs_session_matches(session) {
        return;
    }
    let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) else {
        return;
    };
    let set_status = |kind: &'static str| {
        let _ = ui.upgrade_in_event_loop(move |ui| ui.set_status_kind(kind.into()));
    };
    let Ok(delay) = parse_away_delay(&away_delay) else {
        set_status("away-delay-invalid");
        return;
    };
    let leave = leave_message.trim();
    let away = away_message.trim();
    let results = [
        client
            .set_quit_part_reason(token, (!leave.is_empty()).then_some(leave))
            .await,
        client
            .set_auto_away_reason(token, (!away.is_empty()).then_some(away))
            .await,
        client.set_auto_away_debounce(token, delay).await,
        client
            .set_show_peer_profiles(token, show_peer_profiles)
            .await,
    ];
    if let Some(Err(err)) = results.into_iter().find(Result::is_err) {
        persistence::log_line(&format!("personal settings save failed: {err:?}"));
        set_status("personal-prefs-failed");
        return;
    }
    // Empty switches the rename off. Grappa validates the tail; a refusal
    // gets its own message rather than the generic one.
    if let Some(suffix) = away_nick_suffix {
        let suffix = suffix.trim();
        if let Err(err) = client
            .set_away_nick_suffix(token, (!suffix.is_empty()).then_some(suffix))
            .await
        {
            persistence::log_line(&format!("away nick suffix save failed: {err:?}"));
            set_status(away_nick_suffix_error_key(
                err.status().map(|status| status.as_u16()),
            ));
            return;
        }
    }
    set_status("personal-prefs-saved");
}

/// The identity editor as it was when the user pressed Save. A field is
/// `None` when the user did not touch it; `Some("")` is an explicit clear.
/// `network` is the network that was selected at that moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IdentityEdits {
    pub(crate) network: String,
    pub(crate) nick: Option<String>,
    pub(crate) ident: Option<String>,
    pub(crate) realname: Option<String>,
}

impl IdentityEdits {
    /// The network and request body to send, or `None` when there is no
    /// network or no field was touched.
    fn into_request(self) -> Option<(String, cordiale_core::profile::NetworkIdentityRequest)> {
        if self.network.is_empty()
            || (self.nick.is_none() && self.ident.is_none() && self.realname.is_none())
        {
            return None;
        }
        let request = cordiale_core::profile::NetworkIdentityRequest {
            nick: self.nick,
            ident: self.ident,
            realname: self.realname,
        };
        Some((self.network, request))
    }
}

/// The value of one identity field: `None` if the user did not edit it.
pub(crate) fn identity_field_edit(edited: bool, text: String) -> Option<String> {
    edited.then_some(text)
}

/// Marks every identity field as untouched and blanks ident and realname,
/// which the server does not report.
pub(crate) fn reset_identity_edits(ui: &AppWindow) {
    ui.set_identity_nick_edited(false);
    ui.set_identity_ident_edited(false);
    ui.set_identity_realname_edited(false);
    ui.set_identity_ident("".into());
    ui.set_identity_realname("".into());
}

/// Shows the nick the server reports, unless the user edited the field.
pub(crate) fn apply_loaded_nick(ui: &AppWindow, nick: String) {
    if !ui.get_identity_nick_edited() {
        ui.set_identity_nick(nick.into());
    }
}

/// Status-bar key for an identity save. `None` is a success. `Some(None)` is
/// a failure without an HTTP answer (connection). `Some(Some(code))` is a
/// refusal by the server.
fn identity_save_status(failure: Option<Option<u16>>) -> &'static str {
    match failure {
        None => "identity-saved",
        Some(Some(_)) => "identity-refused",
        Some(None) => "identity-failed",
    }
}

async fn handle_identity_save(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    edits: IdentityEdits,
) {
    let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) else {
        return;
    };
    // The edits carry their own network: a later selection cannot redirect
    // them.
    let submitted_nick = edits.nick.clone().unwrap_or_default();
    let Some((network, request)) = edits.into_request() else {
        return;
    };
    // The edit fields are never cleared here, so a failure keeps the edits.
    let reply = client
        .update_network_identity(token, &network, &request)
        .await
        .map_err(|err| {
            persistence::log_line(&format!("identity save failed: {err:?}"));
            err.status().map(|status| status.as_u16())
        });
    let (kind, saved_nick) = identity_save_result(reply);
    let _ = ui.upgrade_in_event_loop(move |ui| {
        apply_identity_save(&ui, kind, &submitted_nick, saved_nick);
    });
}

/// Shows the outcome of an identity save. The saved nick replaces the editor
/// text only if the editor still holds the submitted nick, so an edit made
/// during the request stays.
fn apply_identity_save(
    ui: &AppWindow,
    kind: &str,
    submitted_nick: &str,
    saved_nick: Option<String>,
) {
    if let Some(nick) = saved_nick {
        if ui.get_identity_nick().as_str() == submitted_nick {
            ui.set_identity_nick(nick.into());
        }
    }
    ui.set_status_kind(kind.into());
}

/// Outcome of an identity update: the status-bar key and the nick that the
/// server saved. `Err` holds the HTTP status of a refusal, or `None` for a
/// connection failure. Only a success returns a nick, so a failure leaves
/// the edits as typed.
fn identity_save_result(reply: Result<Value, Option<u16>>) -> (&'static str, Option<String>) {
    match reply {
        Ok(row) => {
            let nick = row
                .get("nick")
                .and_then(Value::as_str)
                .filter(|nick| !nick.is_empty())
                .map(str::to_string);
            (identity_save_status(None), nick)
        }
        Err(status) => (identity_save_status(Some(status)), None),
    }
}

/// One change to the account's alias map.
enum AliasChange {
    Set(String, String),
    Remove(String),
}

/// Why an alias update did not reach the server.
#[derive(Debug, PartialEq, Eq)]
enum AliasUpdateError {
    /// The current map could not be read, so nothing was written.
    Read,
    /// The write failed.
    Write,
}

impl AliasUpdateError {
    fn status_kind(&self) -> &'static str {
        match self {
            AliasUpdateError::Read => "alias-read-failed",
            AliasUpdateError::Write => "alias-save-failed",
        }
    }
}

/// Applies `change` to the map from `read` and hands the result to `write`.
/// `PUT /me/settings/aliases` replaces the whole map, so a failed read must
/// never reach `write`: an empty map would wipe every saved alias.
async fn apply_alias_change<R, RF, W, WF>(
    read: R,
    write: W,
    change: AliasChange,
) -> Result<(), AliasUpdateError>
where
    R: FnOnce() -> RF,
    RF: std::future::Future<Output = Option<HashMap<String, String>>>,
    W: FnOnce(HashMap<String, String>) -> WF,
    WF: std::future::Future<Output = bool>,
{
    let mut aliases = read().await.ok_or(AliasUpdateError::Read)?;
    match change {
        AliasChange::Set(command, expansion) => {
            if !command.is_empty() {
                aliases.insert(command, expansion);
            }
        }
        AliasChange::Remove(command) => {
            aliases.remove(&command);
        }
    }
    if write(aliases).await {
        Ok(())
    } else {
        Err(AliasUpdateError::Write)
    }
}

/// Reads, changes and writes back the alias map. On failure the status bar
/// shows the error and the visible list stays as it was.
async fn run_alias_change(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    change: AliasChange,
) {
    let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) else {
        return;
    };
    let outcome = apply_alias_change(
        || async move {
            match client.fetch_aliases(token).await {
                Ok(aliases) => Some(aliases),
                Err(err) => {
                    persistence::log_line(&format!("aliases fetch failed: {err:?}"));
                    None
                }
            }
        },
        |aliases| async move { client.update_aliases(token, aliases).await.is_ok() },
        change,
    )
    .await;
    // A failed write can still change the list on the server.
    state.prefs.aliases.invalidate();
    match outcome {
        Ok(()) => handle_settings_network_refresh(state, ui).await,
        Err(err) => set_command_status(ui, err.status_kind(), String::new()),
    }
}

/// Adds/edits one alias — Grappa's `PUT /me/settings/aliases` replaces
/// the whole map, so this fetches the current one, applies the change,
/// and writes the whole thing back (no diff/patch endpoint exists).
async fn handle_alias_upsert(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    new_entry: Option<(String, String)>,
) {
    if let Some((command, expansion)) = new_entry {
        run_alias_change(state, ui, AliasChange::Set(command, expansion)).await;
    }
}

async fn handle_alias_remove(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    command: String,
) {
    run_alias_change(state, ui, AliasChange::Remove(command)).await;
}

/// Slint `settings-vhost-state` values: the Source Address panel.
const VHOST_STATE_LOADING: i32 = 0;
const VHOST_STATE_READY: i32 = 1;
const VHOST_STATE_EMPTY: i32 = 2;
const VHOST_STATE_ERROR: i32 = 3;

/// Rows, panel state and error detail for Settings > Source Address from
/// the server answer. Exactly one row is selected when the server reports
/// a current usable address; every value comes from the server.
fn vhost_panel(
    result: Result<VhostSettingsView, GrappaClientError>,
) -> (Vec<VhostOptionRow>, i32, String) {
    match result {
        Err(error) => {
            let detail = error
                .status()
                .map(|status| status.as_u16().to_string())
                .unwrap_or_default();
            (Vec::new(), VHOST_STATE_ERROR, detail)
        }
        Ok(view) => {
            let current = view.current().map(str::to_string);
            let rows: Vec<VhostOptionRow> = view
                .available
                .iter()
                .map(|option| VhostOptionRow {
                    address: option.address.clone().into(),
                    label: option.display_label().into(),
                    family: option.family().into(),
                    selected: current.as_deref() == Some(option.address.as_str()),
                })
                .collect();
            let state = if rows.is_empty() {
                VHOST_STATE_EMPTY
            } else {
                VHOST_STATE_READY
            };
            (rows, state, String::new())
        }
    }
}

/// Makes one address the active vhost — `PUT /me/settings/vhost` with a
/// selection of that address only. A failed request shows an error in
/// the panel; the next read shows what the server really holds.
async fn handle_vhost_select(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    address: String,
) {
    let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) else {
        return;
    };
    let result = client.update_vhost_selection(token, vec![address]).await;
    let (rows, panel_state, detail) = vhost_panel(result);
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_settings_vhost_options(Rc::new(slint::VecModel::from(rows)).into());
        ui.set_settings_vhost_state(panel_state);
        ui.set_settings_vhost_error(detail.into());
    });
}

/// Where a watchlist action comes from: the account session, network and
/// list generation of the rows the user saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NotifyTarget {
    session: i32,
    network: String,
    generation: i32,
}

/// The target of an action on the watchlist on screen. `None` while the
/// list does not belong to the selected network.
pub(crate) fn notify_target(ui: &AppWindow) -> Option<NotifyTarget> {
    let network = ui.get_settings_notify_network();
    if network.is_empty() || network != ui.get_settings_network() {
        return None;
    }
    Some(NotifyTarget {
        session: ui.get_settings_notify_session(),
        network: network.into(),
        generation: ui.get_settings_notify_generation(),
    })
}

/// Drops the watchlist rows and starts a new list generation.
pub(crate) fn reset_notify_view(ui: &AppWindow) {
    ui.set_settings_notify_generation(ui.get_settings_notify_generation().wrapping_add(1));
    ui.set_settings_notify_network("".into());
    ui.set_settings_notify_loaded(false);
    ui.set_settings_notify_nicks(slint::ModelRc::default());
}

/// Like `reset_notify_view`, and drops the draft and error of the account.
pub(crate) fn reset_notify_session(ui: &AppWindow) {
    reset_notify_view(ui);
    ui.set_new_notify_nick("".into());
    ui.set_settings_notify_error("".into());
}

/// Shows the watchlist of `network`, unless the user selected another one.
pub(crate) fn show_notify_rows(
    ui: &AppWindow,
    session: i32,
    network: &str,
    loaded: bool,
    rows: Vec<(String, &'static str)>,
) {
    if ui.get_settings_network() != network {
        return;
    }
    let rows: Vec<NotifyRow> = rows
        .into_iter()
        .map(|(nick, presence)| NotifyRow {
            nick: nick.into(),
            presence: presence.into(),
        })
        .collect();
    ui.set_settings_notify_session(session);
    ui.set_settings_notify_network(network.into());
    ui.set_settings_notify_loaded(loaded);
    ui.set_settings_notify_nicks(Rc::new(slint::VecModel::from(rows)).into());
}

/// Shows the outcome of a watchlist add (`add`) or remove. A failure names
/// its network and keeps the draft. A success clears the draft only on the
/// list that sent it.
pub(crate) fn show_notify_result(
    ui: &AppWindow,
    target: &NotifyTarget,
    add: bool,
    nick: &str,
    accepted: bool,
) {
    if !accepted {
        ui.set_settings_notify_error(if add { "add" } else { "remove" }.into());
        ui.set_settings_notify_error_nick(nick.into());
        ui.set_settings_notify_error_network(target.network.as_str().into());
        return;
    }
    ui.set_settings_notify_error("".into());
    if add
        && ui.get_settings_notify_generation() == target.generation
        && ui.get_new_notify_nick().trim() == nick
    {
        ui.set_new_notify_nick("".into());
    }
}

/// Pushes the presence watchlist of the network selected in Settings, each
/// nick with its last known presence.
fn push_notify_nicks(state: &WorkerState, ui: &slint::Weak<AppWindow>) {
    let Some(network) = state.prefs.settings_network.clone() else {
        return;
    };
    let network_id = state.networks.network_ids.get(&network).copied();
    let session = state.conn.security_session;
    let loaded = network_id.is_some() && state.networks.notify_lists_received;
    let presence = network_id.and_then(|id| state.networks.presence_by_network.get(&id));
    let rows: Vec<(String, &'static str)> = network_id
        .and_then(|id| state.networks.notify_lists.get(&id))
        .into_iter()
        .flatten()
        .map(|nick| {
            let known = presence
                .and_then(|nicks| nicks.get(&presence_key(nick)))
                .copied()
                .unwrap_or(Presence::Unknown);
            (nick.clone(), known.wire_name())
        })
        .collect();
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        show_notify_rows(&ui, session, &network, loaded, rows);
    });
}

/// Presence of a watched nick, as Grappa reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Presence {
    Online,
    Offline,
    /// No report yet, or no MONITOR/WATCH/ISON on this network.
    Unknown,
}

impl Presence {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "online" => Some(Self::Online),
            "offline" => Some(Self::Offline),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    fn wire_name(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Offline => "offline",
            Self::Unknown => "unknown",
        }
    }
}

/// Presence maps are keyed by ASCII-folded nick, like Grappa's snapshot.
fn presence_key(nick: &str) -> String {
    cordiale_core::isupport::CaseMapping::Ascii.fold(nick)
}

/// Asks Grappa for the account's keyword patterns (`watchlist` with
/// `action: "list"`), so the list reflects what other clients changed too;
/// the reply is matched by its ref and has a deadline.
fn request_watch_patterns(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    send_watchlist_request(state, ui, serde_json::json!({ "action": "list" }));
}

/// The `GET /networks` row of `network`.
fn network_row<'a>(networks: &'a [Value], network: &str) -> Option<&'a Value> {
    networks
        .iter()
        .find(|row| row.get("slug").and_then(Value::as_str) == Some(network))
}

/// The account's current nick on `network`, from a `GET /networks` row.
fn network_nick(networks: &[Value], network: &str) -> Option<String> {
    network_row(networks, network)?
        .get("nick")?
        .as_str()
        .filter(|nick| !nick.is_empty())
        .map(str::to_string)
}

/// Shows `draft` only while `network` is the selected network and the form
/// does not show it yet. A queued load of an older selection changes
/// nothing, and edits in a form that is already shown stay.
pub(crate) fn show_identity_draft(ui: &AppWindow, network: &str, draft: IdentityDraft) {
    if ui.get_settings_network() != network || ui.get_identity_network() == network {
        return;
    }
    ui.set_identity_network(network.into());
    ui.set_identity_nick(draft.nick.into());
    ui.set_identity_ident(draft.ident.into());
    ui.set_identity_realname(draft.realname.into());
    ui.set_identity_nick_edited(draft.nick_edited);
    ui.set_identity_ident_edited(draft.ident_edited);
    ui.set_identity_realname_edited(draft.realname_edited);
}

/// The account session and network that a profile view comes from.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ProfileSource {
    session: String,
    network: String,
}

/// The source of the profile form, only while the form shows the selected
/// network.
pub(crate) fn shown_profile_source(ui: &AppWindow) -> Option<ProfileSource> {
    let network = ui.get_profile_network();
    (!network.is_empty() && network == ui.get_settings_network()).then(|| ProfileSource {
        session: ui.get_profile_session().to_string(),
        network: network.to_string(),
    })
}

/// Empties the profile form. Nothing can be saved from an empty source.
pub(crate) fn clear_profile_form(ui: &AppWindow) {
    ui.set_profile_network("".into());
    ui.set_profile_session("".into());
    ui.set_profile_load_failed(false);
    ui.set_profile_age("".into());
    ui.set_profile_gender_index(0);
    ui.set_profile_location("".into());
    ui.set_profile_languages("".into());
    ui.set_profile_custom("".into());
    ui.set_profile_has_avatar(false);
}

/// True when `source` is still the selected network of the current session.
fn profile_source_selected(ui: &AppWindow, source: &ProfileSource) -> bool {
    ui.get_settings_network() == source.network.as_str()
        && identity_reply_applies(&source.session, ui.get_admin_e2e_session().as_str())
}

/// Puts `fields` in the profile editor, and whether the network has an
/// avatar next to the picker. A late answer for another source changes
/// nothing.
pub(crate) fn apply_profile(
    ui: &AppWindow,
    source: &ProfileSource,
    fields: ProfileFields,
    avatar: bool,
) {
    if !profile_source_selected(ui, source) {
        return;
    }
    ui.set_profile_gender_index(i32::try_from(fields.gender_index()).unwrap_or(0));
    ui.set_profile_age(fields.age.into());
    ui.set_profile_location(fields.location.into());
    ui.set_profile_languages(fields.languages.into());
    ui.set_profile_custom(fields.custom.into());
    ui.set_profile_has_avatar(avatar);
    ui.set_profile_load_failed(false);
    ui.set_profile_session(source.session.as_str().into());
    ui.set_profile_network(source.network.as_str().into());
}

/// Shows the profile that a save returns. A save does not change the avatar,
/// and its answer can be older than an avatar upload that runs at the same
/// time, so a form that already shows `source` keeps its avatar flag.
pub(crate) fn apply_saved_profile(
    ui: &AppWindow,
    source: &ProfileSource,
    fields: ProfileFields,
    avatar: bool,
) {
    let avatar = if shown_profile_source(ui).as_ref() == Some(source) {
        ui.get_profile_has_avatar()
    } else {
        avatar
    };
    apply_profile(ui, source, fields, avatar);
}

/// Shows the profile that a load returns. An avatar upload can end after the
/// server reads the profile, so a change of `avatar_revision` since the
/// request makes the avatar flag of the answer old.
pub(crate) fn apply_loaded_profile(
    ui: &AppWindow,
    source: &ProfileSource,
    fields: ProfileFields,
    avatar: bool,
    avatar_revision: &AtomicU64,
    revision_at_request: u64,
) {
    if avatar_revision.load(Ordering::Relaxed) == revision_at_request {
        apply_profile(ui, source, fields, avatar);
    } else {
        apply_saved_profile(ui, source, fields, avatar);
    }
}

/// Shows that the load for `source` failed. A form that already shows this
/// network stays.
pub(crate) fn apply_profile_load_failure(ui: &AppWindow, source: &ProfileSource) {
    if profile_source_selected(ui, source) && shown_profile_source(ui).is_none() {
        ui.set_profile_load_failed(true);
    }
}

/// Updates the avatar flag only while the form shows `source`.
pub(crate) fn apply_profile_avatar(ui: &AppWindow, source: &ProfileSource, avatar: bool) {
    if shown_profile_source(ui).as_ref() == Some(source) {
        ui.set_profile_has_avatar(avatar);
    }
}

/// Shows the identity form of `network`: the draft of that network first,
/// then the nick from the `network` row, and the profile editor. Grappa
/// does not report ident and realname, so only the draft holds them. A
/// failed load leaves the draft and never the values of another network.
async fn load_identity_settings(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: &str,
) {
    let session = current_identity_session(state);
    let draft = state.prefs.identity_drafts.get(&session, network);
    let shown_network = network.to_string();
    let shown_draft = draft.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        show_identity_draft(&ui, &shown_network, shown_draft);
    });
    let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) else {
        return;
    };
    let source = ProfileSource {
        session,
        network: network.to_string(),
    };
    let avatar_revision = state.conn.avatar_revision.clone();
    let revision_at_request = avatar_revision.load(Ordering::Relaxed);
    let Ok(networks) = client.fetch_networks(token).await else {
        let _ = ui.upgrade_in_event_loop(move |ui| apply_profile_load_failure(&ui, &source));
        return;
    };
    let listed = network_row(&networks, network).is_some();
    let (nick, fields, avatar) = identity_view(&networks, network);
    let loaded_network = network.to_string();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        if identity_load_applies(&ui.get_identity_network(), &loaded_network)
            && identity_server_nick_applies(&draft, &ui.get_identity_nick())
        {
            apply_loaded_nick(&ui, nick);
        }
    });
    // A network that the list does not hold has no profile to save.
    if !listed {
        let _ = ui.upgrade_in_event_loop(move |ui| apply_profile_load_failure(&ui, &source));
        return;
    }
    state
        .prefs
        .profile_baselines
        .insert(source.clone(), fields.clone());
    let _ = ui.upgrade_in_event_loop(move |ui| {
        apply_loaded_profile(
            &ui,
            &source,
            fields,
            avatar,
            &avatar_revision,
            revision_at_request,
        );
    });
}

/// The nick, profile fields and avatar flag of `network` in the active
/// account's `GET /networks` list. A network the account does not have
/// gives empty values, so no earlier account's profile stays on screen.
fn identity_view(networks: &[Value], network: &str) -> (String, ProfileFields, bool) {
    match network_row(networks, network) {
        Some(row) => (
            network_nick(networks, network).unwrap_or_default(),
            ProfileFields::from_credential(row),
            has_avatar(row),
        ),
        None => (String::new(), ProfileFields::default(), false),
    }
}

/// Status-bar key for a refused profile save: Grappa answers 422 for a
/// value that breaks its limits.
fn profile_error_status(status: Option<u16>) -> &'static str {
    match status {
        Some(422) => "profile-invalid",
        _ => "profile-failed",
    }
}

/// True when a request from `source` belongs to the current session and to
/// the selected network.
fn profile_request_applies(state: &WorkerState, source: &ProfileSource) -> bool {
    identity_reply_applies(&source.session, &current_identity_session(state))
        && state.prefs.settings_network.as_deref() == Some(source.network.as_str())
}

/// Saves the edited profile fields of the source network, sending only the
/// ones that differ from what Grappa last reported, then shows what it
/// returns.
async fn handle_profile_save(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    source: ProfileSource,
    edited: ProfileFields,
) {
    let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) else {
        return;
    };
    let set_status = |kind: &'static str| {
        let _ = ui.upgrade_in_event_loop(move |ui| ui.set_status_kind(kind.into()));
    };
    let baseline = state.prefs.profile_baselines.get(&source);
    let (true, Some(baseline)) = (profile_request_applies(state, &source), baseline) else {
        set_status("profile-failed");
        return;
    };
    if !edited.is_valid() {
        set_status("profile-invalid");
        return;
    }
    let request = baseline.changes_to(&edited);
    if request.is_empty() {
        set_status("profile-saved");
        return;
    }
    match client
        .update_network_profile(token, &source.network, &request)
        .await
    {
        Ok(credential) => {
            let saved = ProfileFields::from_credential(&credential);
            let avatar = has_avatar(&credential);
            state
                .prefs
                .profile_baselines
                .insert(source.clone(), saved.clone());
            let _ = ui
                .upgrade_in_event_loop(move |ui| apply_saved_profile(&ui, &source, saved, avatar));
            set_status("profile-saved");
        }
        Err(err) => {
            persistence::log_line(&format!("profile save failed: {err:?}"));
            set_status(profile_error_status(
                err.status().map(|status| status.as_u16()),
            ));
        }
    }
}

/// Removes the own avatar of the source network.
async fn handle_avatar_remove(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    source: ProfileSource,
) {
    let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) else {
        return;
    };
    if !profile_request_applies(state, &source) {
        let _ = ui.upgrade_in_event_loop(|ui| ui.set_status_kind("avatar-remove-failed".into()));
        return;
    }
    match client.delete_network_avatar(token, &source.network).await {
        Ok(credential) => {
            let avatar = has_avatar(&credential);
            let _ = ui.upgrade_in_event_loop(move |ui| {
                apply_profile_avatar(&ui, &source, avatar);
                ui.set_status_kind("avatar-removed".into());
            });
        }
        Err(err) => {
            persistence::log_line(&format!("avatar removal failed: {err:?}"));
            let _ =
                ui.upgrade_in_event_loop(|ui| ui.set_status_kind("avatar-remove-failed".into()));
        }
    }
}

/// Pushes the keyword-watchlist patterns to the UI.
fn push_watch_patterns(state: &WorkerState, ui: &slint::Weak<AppWindow>) {
    let patterns: Vec<slint::SharedString> = state
        .prefs
        .watch_patterns
        .iter()
        .cloned()
        .map(Into::into)
        .collect();
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_settings_watch_patterns(Rc::new(slint::VecModel::from(patterns)).into());
    });
}

/// Sends a `/links` request on the user topic — see
/// `docs/protocol-notes.md` §4ter for why the user topic rather than a
/// network topic Cordiale doesn't currently join. The result arrives
/// later as a `links_bundle` frame, handled in `handle_frame`.
fn handle_request_links(state: &mut WorkerState, network: String) {
    state.panels.links_requested.insert(network.clone());
    send_user_network_verb(state, &network, "links");
}

/// Pushes a `{network_id}`-only verb (`links`, `recover`) on the user topic.
fn send_user_network_verb(state: &WorkerState, network: &str, verb: &str) {
    send_user_verb(state, network, verb, serde_json::json!({}));
}

/// Pushes `verb` on the user topic with `payload` plus the network's integer
/// `network_id`. `payload` must be a JSON object.
fn send_user_verb(state: &WorkerState, network: &str, verb: &str, mut payload: Value) {
    // Grappa hard-rejects a non-integer `network_id` (`is_integer/1`
    // guard server-side, no slug fallback) — see
    // `docs/protocol-notes.md` §4ter. Without a known id, send nothing and
    // report the command as not sent.
    let Some(&network_id) = state.networks.network_ids.get(network) else {
        if needs_reply(verb) {
            state
                .conn
                .command_requests
                .unsent(network, verb, CommandFailure::NotConnected);
        }
        return;
    };
    let Value::Object(fields) = &mut payload else {
        return;
    };
    // Every `whois` of this path is a manual one: the side column sends its
    // own requests.
    if let ("whois", Some(nick)) = (verb, fields.get("nick").and_then(Value::as_str)) {
        state
            .panels
            .side_whois
            .note_manual(network, nick, std::time::Instant::now());
    }
    fields.insert("network_id".to_string(), Value::from(network_id));
    push_command(state, network, verb, payload);
}

/// The network slug and name of the open channel, for every
/// `MemberContextMenu` action below. `None` in a DM, or with no open window:
/// the callers do nothing then. Each action is a push on
/// `grappa:user:{user}`, never the channel topic — confirmed against
/// Cicchetto's own `lib/socket.ts`/`UserContextMenu.tsx`, not guessed.
fn open_member_channel(state: &WorkerState) -> Option<(&str, &str)> {
    if state.windows.current_query {
        return None;
    }
    let (network, channel) = state.windows.current_channel.as_ref()?;
    Some((network.as_str(), channel.as_str()))
}

/// Op/Deop/Voice/Devoice — `verb` is one of those four, sent verbatim as
/// the Phoenix event name. Wire shape confirmed from Cicchetto's
/// `pushChannelOp`/`pushChannelDeop`/`pushChannelVoice`/
/// `pushChannelDevoice`, which all funnel through the same
/// `pushUserChannelVerb` helper: `nicks` is an array even for a single
/// target.
fn send_member_mode_action(state: &WorkerState, verb: &str, nick: &str) {
    let Some((network, channel)) = open_member_channel(state) else {
        return;
    };
    send_user_verb(
        state,
        network,
        verb,
        serde_json::json!({ "channel": channel, "nicks": [nick] }),
    );
}

/// No reason prompt yet — Cicchetto's own UserContextMenu doesn't collect
/// one either (`pushChannelKick(networkId, channel, nick, reason)` is
/// called with an empty string from that same menu).
fn send_member_kick(state: &WorkerState, nick: &str) {
    let Some((network, channel)) = open_member_channel(state) else {
        return;
    };
    send_user_verb(
        state,
        network,
        "kick",
        serde_json::json!({ "channel": channel, "nick": nick, "reason": "" }),
    );
}

/// "Ban host" (`kick_reason: None`) and Kickban (`Some(reason)`) on the
/// open channel; the host is resolved first, like `/kb`. Never in a DM or
/// server window, and Kickban only for a nick the member list shows.
fn start_member_host_ban(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    nick: String,
    kick_reason: Option<String>,
) {
    let Some((network, channel)) = open_member_channel(state) else {
        return;
    };
    let (network, channel) = (network.to_string(), channel.to_string());
    if kick_reason.is_some() && !frames::is_channel_member(state, &network, &channel, &nick) {
        return;
    }
    // The menu entries are explicit: always the host form, whatever the
    // default ban type is.
    let ban_type = cordiale_core::ban::BanType::Host;
    slash::start_kickban(state, ui, &network, channel, nick, kick_reason, ban_type);
}

/// "Ban nick": always the fixed `{nick}!*@*` mask, whatever the default
/// ban type ends up being.
fn send_member_ban(state: &WorkerState, nick: &str) {
    let Some((network, channel)) = open_member_channel(state) else {
        return;
    };
    let mask = frames::ban_nick_mask(nick);
    send_user_verb(
        state,
        network,
        "ban",
        serde_json::json!({ "channel": channel, "mask": mask }),
    );
}

/// `source: "user"` opens the popup; the query side column sends `"rail"`
/// (`side_whois.rs`).
fn send_member_whois(state: &WorkerState, network: &str, nick: &str) {
    // The network comes from the row that asked, never from the selected
    // window: a query row has no channel and may sit on another network.
    send_user_verb(
        state,
        network,
        "whois",
        serde_json::json!({
            "nick": nick,
            "server": Value::Null,
            "source": "user",
        }),
    );
}

/// Asks Grappa to open a DM window with `nick`; the resulting
/// `query_windows_list` snapshot drives Cordiale's query rows and topic
/// subscriptions. The query is selected once the snapshot lists it.
/// `origin` is the network and window of the menu, never the selected ones:
/// a queued action cannot move to another network.
async fn send_member_query(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    nick: String,
    origin: (String, String),
) {
    if origin.0.is_empty() || origin.1.is_empty() {
        return;
    }
    open_query_and_focus(state, ui, origin.0.clone(), nick, origin).await;
}

/// The one action here that isn't a WS push: Cicchetto sends CTCP
/// queries as a normal REST message post with `ctcp_target` set, not a
/// Phoenix event (confirmed from `lib/ctcpQuery.ts` + `lib/api.ts`).
async fn handle_member_ctcp(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    nick: String,
    verb: String,
    (network, window): (String, String),
) {
    let (Some(client), Some(token)) = (&state.conn.client, &state.conn.token) else {
        return;
    };
    if network.is_empty() || window.is_empty() {
        return;
    }
    let request = SendMessageRequest::ctcp(nick, &verb, None);
    if let Err(err) = client
        .send_message(token, &network, &window, &request)
        .await
    {
        set_send_failed_status(ui, &err);
    }
}

/// Uses the same network-exact, ASCII-folded window identity as Cicchetto.
fn window_counts_key(network: &str, channel: &str) -> WindowCountsKey {
    (network.to_string(), ascii_fold_channel(channel))
}

/// Produces a compact visible suffix plus a descriptive accessible suffix.
fn mention_count_labels(count: u64) -> (String, String) {
    if count == 0 {
        (String::new(), String::new())
    } else {
        (format!(" ({count})"), format!(" — {count} mentions"))
    }
}

/// Keeps the unread-count column visually quiet at zero while retaining an
/// accessible description for an authoritative zero. Missing data is not a
/// zero and therefore produces no description.
fn unread_message_count_labels(count: Option<u64>) -> (String, String) {
    match count {
        None => (String::new(), String::new()),
        Some(0) => (String::new(), "0 unread messages".to_string()),
        Some(count) => (count.to_string(), format!("{count} unread messages")),
    }
}

/// Validates the complete counts object used by `/me`, join replies, and live
/// `window_counts` pushes. Severity is informational: as in the existing
/// mainline behavior, a missing or future string value is accepted while a
/// present non-string value is malformed. Extra fields remain additive.
fn parse_window_count_snapshot(snapshot: &Value) -> Option<WindowCountSnapshot> {
    let messages = snapshot.get("messages")?.as_u64()?;
    let mentions = snapshot.get("mentions")?.as_u64()?;
    let _events = snapshot.get("events")?.as_u64()?;
    if let Some(severity) = snapshot.get("severity") {
        let _severity = severity.as_str()?;
    }
    Some(WindowCountSnapshot { messages, mentions })
}

/// Validates a complete counts object, while returning only `mentions`.
/// Missing or unknown string severity values normalize to `none`; severity
/// does not affect the count. Extra fields are ignored for forward compatibility.
fn parse_window_count_mentions(snapshot: &Value) -> Option<u64> {
    parse_window_count_snapshot(snapshot).map(|counts| counts.mentions)
}

fn parse_window_count_messages(snapshot: &Value) -> Option<u64> {
    parse_window_count_snapshot(snapshot).map(|counts| counts.messages)
}

/// `/me.unread_counts` is a nested `network_slug -> target -> snapshot` map.
/// Invalid rows are omitted, never synthesized as zeroes.
fn window_count_field_from_me(
    value: &Value,
    count_field: impl Fn(&Value) -> Option<u64>,
) -> HashMap<WindowCountsKey, u64> {
    let mut counts = HashMap::new();
    let Some(networks) = value.as_object() else {
        return counts;
    };

    for (network, windows) in networks {
        if network.trim().is_empty() {
            continue;
        }
        let Some(windows) = windows.as_object() else {
            continue;
        };
        for (target, snapshot) in windows {
            if target.trim().is_empty() {
                continue;
            }
            if let Some(count) = count_field(snapshot) {
                counts.insert(window_counts_key(network, target), count);
            }
        }
    }
    counts
}

fn window_mentions_from_me(value: &Value) -> HashMap<WindowCountsKey, u64> {
    window_count_field_from_me(value, parse_window_count_mentions)
}

fn window_messages_from_me(value: &Value) -> HashMap<WindowCountsKey, u64> {
    window_count_field_from_me(value, parse_window_count_messages)
}

/// Cicchetto's compact `+nt` form; empty-but-known modes remain distinguishable
/// from an unknown snapshot in `TranscriptState::channel_modes`.
fn format_channel_modes(modes: &[String]) -> String {
    if modes.is_empty() {
        String::new()
    } else {
        format!("+{}", modes.join(""))
    }
}

/// Prefixes the localized connection destination without changing window details.
fn format_chat_header(destination: &str, details: &str) -> String {
    match (destination.is_empty(), details.is_empty()) {
        (true, _) => details.to_string(),
        (_, true) => destination.to_string(),
        _ => format!("{destination} - {details}"),
    }
}

/// The one-line status above the topic (issue #110): the network with its
/// user modes, then the window with its channel modes, as
/// `Azzurra +Sir - #grappa +rnt`. Flags come only from a server snapshot
/// (`umode_changed`, `channel_modes_changed`): none yet, or an empty one,
/// shows the bare name rather than an invented `+`. A DM or `$server`
/// window has no channel modes to show.
fn window_status_line(
    network: &str,
    user_modes: Option<&[String]>,
    window: &str,
    channel_modes: Option<&[String]>,
) -> String {
    let with_modes = |name: &str, modes: Option<&[String]>| {
        let flags = modes.map(format_channel_modes).unwrap_or_default();
        if flags.is_empty() {
            name.to_string()
        } else {
            format!("{name} {flags}")
        }
    };
    format!(
        "{} - {}",
        with_modes(network, user_modes),
        with_modes(window, channel_modes)
    )
}

/// The status line of the window on screen, "" when none is (home).
fn window_status_for(state: &WorkerState) -> String {
    let Some((network, window)) = state.windows.current_channel.as_ref() else {
        return String::new();
    };
    let user_modes = state
        .networks
        .user_modes_by_network
        .get(network)
        .map(Vec::as_slice);
    let channel_modes = if state.windows.current_query || window == SERVER_WINDOW_NAME {
        None
    } else {
        state
            .transcript
            .channel_modes
            .get(&(network.clone(), window.clone()))
            .map(|snapshot| snapshot.modes.as_slice())
    };
    window_status_line(network, user_modes, window, channel_modes)
}

/// Parses `/me.read_cursors`, keyed by network slug and target, into the same
/// `(network, ASCII-folded target)` key used for channel/query windows.
/// Absent, null, or malformed cursor entries are not fabricated.
fn read_cursors_from_me(value: &Value) -> HashMap<(String, String), i64> {
    let mut cursors = HashMap::new();
    let Some(networks) = value.as_object() else {
        return cursors;
    };

    for (network, windows) in networks {
        if network.is_empty() {
            continue;
        }
        let Some(windows) = windows.as_object() else {
            continue;
        };
        for (target, cursor) in windows {
            if target.is_empty() {
                continue;
            }
            if let Some(message_id) = cursor.as_i64() {
                cursors.insert(window_state_key(network, target), message_id);
            }
        }
    }

    cursors
}

/// Mirrors Cicchetto's account-wide badge normalization: invalid/non-positive
/// values become zero, positive fractions are floored, and the visible badge
/// is capped at 99.
fn normalize_badge_count(value: Option<&Value>) -> u64 {
    let Some(count) = value.and_then(Value::as_f64) else {
        return 0;
    };
    if !count.is_finite() || count <= 0.0 {
        return 0;
    }
    count.floor().min(99.0) as u64
}

/// The read cursor to send for a visible window that follows its newest row,
/// if that row is past the known cursor. The local cursor advances at once
/// (forward-only), as in Cicchetto; the `read_cursor_set` push confirms it.
fn read_cursor_to_write(state: &mut WorkerState) -> Option<(String, String, i64)> {
    if !state.windows.chat_visible
        || !state.windows.chat_follow_bottom
        || unread_divider::hold_token(state).is_some()
        || open_locked_window(state).is_some()
    {
        return None;
    }
    let (network, target) = state.windows.current_channel.clone()?;
    let newest = query_high_water_id(state, &(network.clone(), target.clone()))?;
    let key = window_state_key(&network, &target);
    if state
        .windows
        .read_cursors
        .get(&key)
        .is_some_and(|&cursor| cursor >= newest)
    {
        return None;
    }
    state.windows.read_cursors.insert(key, newest);
    Some((network, target, newest))
}

/// Advances the visible window's server cursor. The update stays pending
/// until the server confirms it: a failed or ambiguous POST is sent again by
/// a task that waits a bounded time between sends. Every call also restarts
/// idle pending updates, for example after a reconnect.
fn write_back_read_cursor(state: &mut WorkerState) {
    if state.conn.client.is_none() || state.conn.token.is_none() {
        return;
    }
    if let Some((network, target, message_id)) = read_cursor_to_write(state) {
        // The peer's windows under newer nicks are read with the open DM:
        // their cursors move too, so no unread count is left behind on the
        // server.
        let mut targets = vec![target.clone()];
        if state.windows.current_query {
            if let Some(anchor) =
                find_query_window(&state.transcript.query_windows, &network, &target)
            {
                for followed in followed_query_windows(state, anchor) {
                    let key = window_state_key(&network, &followed.target_nick);
                    if state
                        .windows
                        .read_cursors
                        .get(&key)
                        .is_none_or(|&cursor| cursor < message_id)
                    {
                        state.windows.read_cursors.insert(key, message_id);
                        targets.push(followed.target_nick);
                    }
                }
            }
        }
        if let Ok(mut sync) = state.windows.read_cursor_sync.lock() {
            for target in &targets {
                sync.queue(window_state_key(&network, target), target, message_id);
            }
        }
    }
    flush_read_cursor_sync(state);
}

/// Advances the cursor of a channel through `through`, a message that the
/// reader sees in the pane. Later messages stay unread. The cursor only moves
/// forward. Returns true when the cursor moved.
pub(crate) fn write_back_read_cursor_through(
    state: &mut WorkerState,
    network: &str,
    channel: &str,
    through: i64,
) -> bool {
    if state.conn.client.is_none() || state.conn.token.is_none() {
        return false;
    }
    let key = window_state_key(network, channel);
    let held = unread_divider::hold_token(state).is_some()
        && state
            .windows
            .current_channel
            .as_ref()
            .is_some_and(|(open_network, open)| window_state_key(open_network, open) == key);
    if held
        || state
            .windows
            .read_cursors
            .get(&key)
            .is_some_and(|&cursor| cursor >= through)
    {
        return false;
    }
    state.windows.read_cursors.insert(key.clone(), through);
    if let Ok(mut sync) = state.windows.read_cursor_sync.lock() {
        sync.queue(key, channel, through);
    }
    flush_read_cursor_sync(state);
    true
}

/// Starts one send task for each window that has a pending cursor update and
/// no running task. It does not move any cursor, so a reconnect can call it.
fn flush_read_cursor_sync(state: &mut WorkerState) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    let idle = match state.windows.read_cursor_sync.lock() {
        Ok(mut sync) => sync.take_idle(),
        Err(_) => return,
    };
    for (key, ticket) in idle {
        let sync = Arc::clone(&state.windows.read_cursor_sync);
        let client = client.clone();
        let token = token.clone();
        let task = tokio::spawn(async move {
            let mut failures = 0u32;
            while let Some(send) = sync
                .lock()
                .ok()
                .and_then(|mut sync| sync.next_send(&key, ticket))
            {
                match client
                    .set_read_cursor(&token, &send.network, &send.target, send.message_id)
                    .await
                {
                    Ok(stored) => {
                        let confirmed = sync.lock().is_ok_and(|mut sync| {
                            sync.sent_ok(&key, ticket, send.message_id, stored)
                        });
                        if confirmed {
                            failures = 0;
                            continue;
                        }
                        persistence::log_line("read cursor write-back not confirmed");
                    }
                    Err(err) if read_cursor_sync::is_closed_query_error(&err) => {
                        // The query is gone: no retry, and only the matching
                        // update ends.
                        persistence::log_line("read cursor refused: no query window");
                        if let Ok(mut sync) = sync.lock() {
                            sync.reject(&key, ticket, send.message_id);
                        }
                        continue;
                    }
                    Err(err) => {
                        persistence::log_line(&format!("read cursor write-back failed: {err:?}"));
                    }
                }
                let delay = sync
                    .lock()
                    .ok()
                    .and_then(|mut sync| sync.send_failed(&key, ticket, &mut failures));
                let Some(delay) = delay else {
                    break;
                };
                tokio::time::sleep(delay).await;
            }
        });
        if let Ok(mut sync) = state.windows.read_cursor_sync.lock() {
            sync.track(task.abort_handle());
        }
    }
}

/// Stops the send tasks of the session and drops its unconfirmed cursors.
/// Call it before the state of an account is removed or replaced.
fn stop_read_cursor_sync(state: &WorkerState) {
    if let Ok(mut sync) = state.windows.read_cursor_sync.lock() {
        sync.clear();
    }
}

/// Makes a newly selected window start at its newest row, while preserving
/// the reader's position when they select the same window again.
pub(crate) fn prepare_window_selection(
    state: &mut WorkerState,
    key: &(String, String),
    is_query: bool,
) {
    let same_window = state.windows.current_query == is_query
        && state.windows.current_channel.as_ref() == Some(key);
    state.windows.chat_visible = true;
    if !same_window {
        state.windows.chat_follow_bottom = true;
    }
}

/// Sets the follow state in both the worker and Slint. The existing ListView
/// re-snaps after it measures wrapped rows, so the sent row remains visible.
pub(crate) fn set_chat_follow_bottom(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    state.windows.chat_follow_bottom = true;
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(|ui| ui.set_chat_follow_bottom(true));
}

/// Marks only the visible active window as read. Plain windows use Grappa's
/// forward-only cursor; locked queries keep their separate local read state.
pub(crate) fn mark_active_window_read(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
) -> bool {
    if !state.windows.chat_visible
        || !state.windows.chat_follow_bottom
        || unread_divider::hold_token(state).is_some()
    {
        return false;
    }
    if let Some((network, nick)) = open_locked_window(state) {
        let changed = e2e_runtime::mark_locked_read(state, &network, &nick);
        if changed {
            refresh_network_groups(state, ui);
        }
        return changed;
    }
    let Some((network, target)) = state.windows.current_channel.clone() else {
        return false;
    };
    // The open query shows its request card: that clears the attention mark.
    if state.windows.current_query {
        let casemapping = network_casemapping(state, &network);
        if state
            .e2e
            .clear_request_attention(&network, &target, casemapping)
        {
            refresh_network_groups(state, ui);
        }
    }
    if query_high_water_id(state, &(network.clone(), target.clone())).is_none() {
        return false;
    }
    let mut targets = vec![(network.clone(), target.clone())];
    if state.windows.current_query {
        if let Some(anchor) = find_query_window(&state.transcript.query_windows, &network, &target)
        {
            targets.extend(
                followed_query_windows(state, anchor)
                    .into_iter()
                    .map(|query| (query.network, query.target_nick)),
            );
        }
    }
    let mut changed = false;
    for (network, target) in targets {
        let key = window_counts_key(&network, &target);
        changed |= state.windows.window_messages.get(&key) != Some(&0);
        state.windows.window_messages.insert(key, 0);
    }
    write_back_read_cursor(state);
    if changed {
        refresh_network_groups(state, ui);
    }
    true
}

/// Whether a server count belongs to the visible plain window or to a query
/// folded into its visible anchor. Locked entries are always handled locally.
pub(crate) fn active_window_is_visible(state: &WorkerState, key: &WindowCountsKey) -> bool {
    if !state.windows.chat_visible
        || !state.windows.chat_follow_bottom
        || unread_divider::hold_token(state).is_some()
        || open_locked_window(state).is_some()
    {
        return false;
    }
    let Some((network, target)) = state.windows.current_channel.as_ref() else {
        return false;
    };
    if query_high_water_id(state, &(network.clone(), target.clone())).is_none() {
        return false;
    }
    if window_counts_key(network, target).eq(key) {
        return true;
    }
    if !state.windows.current_query {
        return false;
    }
    find_query_window(&state.transcript.query_windows, network, target).is_some_and(|anchor| {
        followed_query_windows(state, anchor)
            .iter()
            .any(|query| window_counts_key(&query.network, &query.target_nick).eq(key))
    })
}

/// Cicchetto's `channelKey` uses `asciiFold` (`A-Z` only) for the channel
/// segment. Keep display names untouched and leave all non-ASCII characters
/// unchanged, matching its current key equivalence exactly.
fn ascii_fold_channel(channel: &str) -> String {
    channel
        .chars()
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

/// The Rust tuple is Cordiale's equivalent of Cicchetto's composite
/// `channelKey`: preserve the network slug and ASCII-fold only the channel.
fn window_state_key(network: &str, channel: &str) -> (String, String) {
    (network.to_string(), ascii_fold_channel(channel))
}

/// Declines an invite over REST. The banner and the invited row stay as they
/// are: they go away only when `window_invite_declined` arrives, so a decision
/// taken on another device behaves the same way.
async fn decline_invite(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: &str,
    channel: &str,
) {
    let (Some(client), Some(token)) = (state.conn.client.as_ref(), state.conn.token.as_deref())
    else {
        return;
    };
    let Err(err) = client.decline_invite(token, network, channel).await else {
        return;
    };
    persistence::log_line(&format!("invite decline failed: {err:?}"));
    let Some(status) = decline_invite_error_status(err.status().map(|status| status.as_u16()))
    else {
        return;
    };
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_status_kind(status.into());
    });
}

/// Status-bar key for a failed decline. A `404` (`not_invited`) means the
/// window already left the invited state, so the banner is on its way out and
/// there is nothing to report.
fn decline_invite_error_status(status: Option<u16>) -> Option<&'static str> {
    match status {
        Some(404) => None,
        _ => Some("invite-decline-failed"),
    }
}

fn window_is_failed(
    window_states: &HashMap<(String, String), ChannelWindowState>,
    network: &str,
    channel: &str,
) -> bool {
    window_states.get(&window_state_key(network, channel)) == Some(&ChannelWindowState::Failed)
}

fn window_is_kicked(
    window_states: &HashMap<(String, String), ChannelWindowState>,
    network: &str,
    channel: &str,
) -> bool {
    window_states.get(&window_state_key(network, channel)) == Some(&ChannelWindowState::Kicked)
}

fn window_is_invited(
    window_states: &HashMap<(String, String), ChannelWindowState>,
    network: &str,
    channel: &str,
) -> bool {
    window_states.get(&window_state_key(network, channel)) == Some(&ChannelWindowState::Invited)
}

/// Pushes `state.members[key]` (and the derived op-gating flag) to the UI
/// — shared by every member-list mutation path (`members_seeded`,
/// incremental join/part/nick_change, channel selection).
fn push_members_update(state: &WorkerState, ui: &slint::Weak<AppWindow>, key: &(String, String)) {
    if state.windows.current_query {
        return;
    }
    let members = state
        .transcript
        .members
        .get(key)
        .cloned()
        .unwrap_or_default();
    let ranking = MemberRanking::new(state.networks.isupport_by_network.get(&key.0));
    let can_moderate = can_moderate_members(state, &key.0, &members, &ranking);
    let dark_theme = state.prefs.theme == Theme::Dark;
    refresh_mention_context(state);
    let lines = state
        .transcript
        .messages
        .get(key)
        .cloned()
        .unwrap_or_default();
    let casemapping = network_casemapping(state, &key.0);
    let denoise = state.denoise_active(key);
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_can_moderate_members(can_moderate);
        ui.set_current_denoise(denoise);
        let member_rows = members_model(&members, dark_theme, &ranking);
        ui.set_members_average_nick(members_average_probe(&member_rows).into());
        ui.set_channel_members(Rc::new(slint::VecModel::from(member_rows)).into());
        let chat_lines =
            chat_lines_model_with_roster(&lines, dark_theme, &members, casemapping, denoise);
        show_chat_lines(&ui, chat_lines);
    });
}

/// One message/event ready for display: local timestamp already resolved
/// (see `local_timestamp`), split into an ordinary chat line (`nick`
/// `Some`, shown as `<nick> text` with a per-nick hash color) or a
/// synthesized system line (`nick: None` — join/part/quit/notice/mode/
/// server_event), always `italic`.
#[derive(Clone)]
struct RenderedMessage {
    timestamp: String,
    nick: Option<String>,
    text: String,
    italic: bool,
    message_id: Option<i64>,
    server_time: Option<i64>,
    /// A join/part/quit/nick-change/mode line that Denoise hides; it stays
    /// in the stored history so toggling Denoise off brings it back.
    presence_noise: bool,
    /// The new nick of a peer rename line, read from `meta.new_nick`. It is
    /// `Some` only for a valid nick; the row then shows it as an action.
    rename_to: Option<String>,
    /// The nick of a join/part/quit line, exactly as the event names it. It
    /// is the target of the row's user menu. It is not the author of a
    /// message, so `nick` stays `None`.
    event_nick: Option<String>,
    /// The byte ranges of the user nicks in the `text` of an event line, in
    /// order. The row shows each one in the color of that nick in chat.
    nick_spans: Vec<std::ops::Range<usize>>,
    /// The message was sent or received through E2E. Only the code that
    /// validated and decrypted it, or sent it encrypted, sets this; parsed
    /// wire rows start as `false`, so an unknown state shows no lock.
    encrypted: bool,
    /// The `meta.event` of a failed DCC transfer or the `meta.link_failure`
    /// of a failed connection. The row shows its translated sentence; `text`
    /// keeps the server body.
    dcc_result: Option<DccResult>,
}

/// The user that a join, part or quit event is about, or `None` for any
/// other kind and for an event without a nick.
fn membership_event_nick(kind: Option<&str>, nick: Option<&str>) -> Option<String> {
    if !matches!(kind, Some("join" | "part" | "quit")) {
        return None;
    }
    nick.filter(|nick| !nick.is_empty()).map(str::to_string)
}

/// Whether `nick` can be the target of a rename action: one token with no
/// whitespace, control or IRC list/channel/prefix characters.
fn valid_rename_target(nick: &str) -> bool {
    !nick.is_empty()
        && nick.chars().count() <= 64
        && !nick.starts_with(['#', '&', '+', '!', ':'])
        && !nick
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ",@*?".contains(ch))
}

/// The `user@host` mask the server attached to a join/part/quit event, or
/// `None` when the event carries none. It is read only from the event itself
/// (top level or `meta`), as one `userhost`/`user_host`/`mask` string or as a
/// `user` + `host` pair, and kept whole so an IPv6 host is never cut.
fn event_user_mask(payload: &Value) -> Option<String> {
    fn text<'a>(source: &'a Value, key: &str) -> Option<&'a str> {
        source
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| {
                !value.is_empty()
                    && !value
                        .chars()
                        .any(|ch| ch.is_whitespace() || ch.is_control())
            })
    }
    for source in [Some(payload), payload.get("meta")].into_iter().flatten() {
        for key in ["userhost", "user_host", "mask"] {
            if let Some(mask) = text(source, key).filter(|mask| mask.contains('@')) {
                return Some(mask.to_string());
            }
        }
        if let (Some(user), Some(host)) = (text(source, "user"), text(source, "host")) {
            if !user.contains('@') {
                return Some(format!("{user}@{host}"));
            }
        }
    }
    None
}

/// ` (mask)` for a join/part/quit line, empty without a mask.
fn mask_suffix(payload: &Value) -> String {
    event_user_mask(payload)
        .map(|mask| format!(" ({mask})"))
        .unwrap_or_default()
}

/// ` #channel` for a join/part line, empty without a channel.
fn channel_suffix(payload: &Value) -> String {
    payload
        .get("channel")
        .and_then(Value::as_str)
        .filter(|channel| !channel.is_empty())
        .map(|channel| format!(" {channel}"))
        .unwrap_or_default()
}

/// ` (reason)` for a part/quit line, empty without a reason.
fn reason_suffix(reason: Option<&str>) -> String {
    reason
        .map(|reason| format!(" ({reason})"))
        .unwrap_or_default()
}

/// Whether an event shows `nick` as a user nick in its own color: one valid
/// nick token. A server name (it has a dot) and a ban mask stay plain text.
fn colored_event_nick(nick: &str) -> bool {
    valid_rename_target(nick) && !nick.contains('.')
}

/// The text of an event line and the byte ranges of the user nicks in it.
#[derive(Default)]
struct EventLine {
    text: String,
    nick_spans: Vec<std::ops::Range<usize>>,
}

impl EventLine {
    fn text(mut self, text: &str) -> Self {
        self.text.push_str(text);
        self
    }

    /// Adds `nick`, or `fallback` when there is no nick. Only a user nick
    /// gets a range, so the fallback and a server name stay plain text.
    fn nick(mut self, nick: Option<&str>, fallback: &str) -> Self {
        match nick {
            Some(nick) if colored_event_nick(nick) => {
                let start = self.text.len();
                self.text.push_str(nick);
                self.nick_spans.push(start..self.text.len());
            }
            Some(nick) => self.text.push_str(nick),
            None => self.text.push_str(fallback),
        }
        self
    }
}

/// Grappa preserves the CTCP ACTION wire body. Remove only its framing,
/// keeping plain bodies and any mIRC formatting or whitespace intact.
fn strip_ctcp_action(body: &str) -> &str {
    match body.strip_prefix("\u{1}ACTION ") {
        Some(text) => text.strip_suffix('\u{1}').unwrap_or(text),
        None => body,
    }
}

/// Shared `from`/`nick`/`sender` + `body`/`message` extraction for both
/// live frames (called from `handle_frame`, after unwrapping the
/// `kind: "message"` envelope a chat row arrives under) and REST history
/// rows (`render_history_entry`) — per `docs/protocol-notes.md` §4, scrollback
/// rows and push events are the same "message" entity, so both shapes use
/// the same field names. `sender` is real, observed field on a live
/// `kind: "join"` payload (`{"sender":"LAS3r","kind":"join","body":null,
/// ...}`) that neither `from` nor `nick` cover — docs don't list it.
fn render_message(payload: &Value, event_fallback: Option<&str>) -> RenderedMessage {
    let timestamp = local_timestamp(payload);
    let nick = payload
        .get("from")
        .or_else(|| payload.get("nick"))
        .or_else(|| payload.get("sender"))
        .and_then(Value::as_str);
    let body = payload
        .get("body")
        .or_else(|| payload.get("message"))
        .and_then(Value::as_str);
    let kind = payload.get("kind").and_then(Value::as_str);
    let structural = payload
        .get("meta")
        .and_then(|meta| meta.get("structural"))
        .and_then(Value::as_bool)
        == Some(true);
    let presence_noise = is_presence_noise(kind, structural);
    // Grappa stores the PART/QUIT/KICK reason in `body`; a top-level
    // `reason` is still honoured for older rows. An empty reason is none.
    let reason = body
        .or_else(|| payload.get("reason").and_then(Value::as_str))
        .filter(|reason| !reason.is_empty());

    let mut rename_to = None;
    // `→ nick has joined...`: the arrow, the nick and the rest of the line.
    let membership = |arrow: &str, rest: String| {
        Some(
            EventLine::default()
                .text(arrow)
                .nick(nick, "someone")
                .text(&rest),
        )
    };
    let event_text = match kind {
        Some("join") => membership(
            "→ ",
            format!(
                " has joined{}{}",
                channel_suffix(payload),
                mask_suffix(payload)
            ),
        ),
        Some("part") => membership(
            "← ",
            format!(
                " has left{}{}{}",
                channel_suffix(payload),
                reason_suffix(reason),
                mask_suffix(payload)
            ),
        ),
        Some("quit") => membership(
            "⇐ ",
            format!(" has quit{}{}", reason_suffix(reason), mask_suffix(payload)),
        ),
        // Real, observed shape (`docs/protocol-notes.md` doesn't mention
        // this kind at all): old nick in `sender` (already captured
        // above), new one in `meta.new_nick`.
        Some("nick_change") => {
            let new_nick = payload
                .get("meta")
                .and_then(|meta| meta.get("new_nick"))
                .and_then(Value::as_str);
            rename_to = new_nick
                .filter(|nick| valid_rename_target(nick))
                .map(str::to_string);
            Some(
                EventLine::default()
                    .text("* ")
                    .nick(nick, "someone")
                    .text(" is now known as ")
                    .nick(new_nick, "someone else"),
            )
        }
        // Real, observed shape: `meta.modes` is the mode-change string
        // (e.g. `"+o"`, `"+ov"`, `"-o"`) and `meta.args` the targets that
        // take one, in order — same alignment `update_members_from_frame`
        // uses to actually apply the change.
        Some("mode") => {
            let modes = payload
                .get("meta")
                .and_then(|meta| meta.get("modes"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let targets = mode_args(payload);
            // Only the targets of member prefix modes (`+o`, `+v`...) are
            // nicks; a ban mask, a key or a limit stays plain text.
            let member_targets: Vec<String> =
                cordiale_core::isupport::prefix_mode_changes(modes, &targets, None)
                    .into_iter()
                    .map(|(_, _, nick)| nick)
                    .collect();
            let mut member_targets = member_targets.iter().peekable();
            let mut line = EventLine::default()
                .text("* ")
                .nick(nick, "someone")
                .text(&format!(" sets {modes}"));
            for target in &targets {
                line = line.text(" ");
                if member_targets.next_if(|nick| *nick == target).is_some() {
                    line = line.nick(Some(target.as_str()), "");
                } else {
                    line = line.text(target);
                }
            }
            Some(line)
        }
        // KICK: the kicker is the sender, the kicked nick is `meta.target`
        // and the optional reason is the body.
        Some("kick") => {
            let target = payload
                .get("meta")
                .and_then(|meta| meta.get("target"))
                .and_then(Value::as_str);
            let line = EventLine::default()
                .text("⊘ ")
                .nick(target, "someone")
                .text(" was kicked by ")
                .nick(nick, "someone");
            Some(match reason {
                Some(reason) => line.text(&format!(" ({reason})")),
                None => line,
            })
        }
        // TOPIC: the body is the new topic; an empty one clears it.
        Some("topic") => {
            let line = EventLine::default().text("* ").nick(nick, "someone");
            Some(match body.filter(|topic| !topic.is_empty()) {
                Some(topic) => line.text(&format!(" changed the topic to: {topic}")),
                None => line.text(" cleared the topic"),
            })
        }
        // CTCP ACTION (`/me`) keeps its wire framing in live and history rows.
        Some("action") => Some(
            EventLine::default()
                .text("* ")
                .nick(nick, "someone")
                .text(" ")
                .text(strip_ctcp_action(body.unwrap_or(""))),
        ),
        _ => None,
    };
    // The undeliverable row of the E2E inbox: a notice for the device that
    // `meta.e2e_device` names, not for every device of the account.
    let event_text = event_text.or_else(|| {
        if kind == Some("server_event") {
            e2e_view::undeliverable_text(payload, nick.unwrap_or("someone"))
                .map(|text| EventLine::default().text(&text))
        } else {
            None
        }
    });
    if let Some(EventLine { text, nick_spans }) = event_text {
        return RenderedMessage {
            timestamp,
            nick: None,
            text,
            italic: true,
            message_id: message_id(payload),
            server_time: server_time(payload),
            presence_noise,
            rename_to,
            event_nick: membership_event_nick(kind, nick),
            nick_spans,
            encrypted: false,
            dcc_result: None,
        };
    }

    // A `notice` (the IRC convention services like NickServ/ChanServ use)
    // keeps the normal `<nick> text` shape but renders italic, same as
    // join/part/quit — distinguishing it from an ordinary privmsg without
    // hiding its content the way a synthesized sentence would.
    let italic = matches!(kind, Some("notice") | Some("server_event"));
    let dcc_result = (kind == Some("server_event"))
        .then(|| dcc_result::parse(payload))
        .flatten()
        // Only the server writes `meta`, so the row kind does not matter.
        .or_else(|| link_failure::parse(payload));

    match (nick, body) {
        (Some(nick), Some(body)) => RenderedMessage {
            timestamp,
            nick: Some(nick.to_string()),
            text: body.to_string(),
            italic,
            message_id: message_id(payload),
            server_time: server_time(payload),
            presence_noise,
            rename_to: None,
            event_nick: None,
            nick_spans: Vec::new(),
            encrypted: false,
            dcc_result,
        },
        (None, Some(body)) => RenderedMessage {
            timestamp,
            nick: None,
            text: body.to_string(),
            italic,
            message_id: message_id(payload),
            server_time: server_time(payload),
            presence_noise,
            rename_to: None,
            event_nick: None,
            nick_spans: Vec::new(),
            encrypted: false,
            dcc_result,
        },
        _ => RenderedMessage {
            timestamp,
            nick: None,
            text: event_fallback
                .map(|event| format!("{event}: {payload}"))
                .unwrap_or_else(|| payload.to_string()),
            italic: true,
            message_id: message_id(payload),
            server_time: server_time(payload),
            presence_noise,
            rename_to: None,
            event_nick: None,
            nick_spans: Vec::new(),
            encrypted: false,
            dcc_result: None,
        },
    }
}

/// Mirrors only new NOTICE lines from the selected service into the open
/// console. The normal transcript still stores and displays the same rows.
fn capture_service_console_notice(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: &str,
    channel: &str,
    payload: &Value,
) {
    let Some(console) = state.service_console.as_ref() else {
        return;
    };
    let casemapping = network_casemapping(state, network);
    let Some((id, body)) =
        service_console_notice_content(console, network, channel, casemapping, payload)
    else {
        return;
    };
    let console = state.service_console.as_mut().expect("checked above");
    let Some(output) = record_service_console_line(console, id, body) else {
        return;
    };
    let session = current_identity_session(state);
    let _ = ui.upgrade_in_event_loop(move |ui| {
        apply_service_console_reply(&ui, &session, |ui| {
            ui.set_service_console_output(output.into())
        });
    });
}

/// Adds one reply once and keeps the visible transcript bounded.
fn record_service_console_line(
    console: &mut ServiceConsoleState,
    id: i64,
    body: String,
) -> Option<String> {
    if console.since_id.is_some_and(|since_id| id <= since_id)
        || console.lines.iter().any(|(known_id, _)| *known_id == id)
    {
        return None;
    }
    console.lines.push_back((id, body));
    while console.lines.len() > SERVICE_CONSOLE_LINE_LIMIT {
        if let Some((old_id, _)) = console.lines.pop_front() {
            console.since_id = console.since_id.max(Some(old_id));
        }
    }
    let bodies: Vec<&str> = console
        .lines
        .iter()
        .map(|(_, body)| body.as_str())
        .collect();
    Some(bodies.join("\n"))
}

/// Clear the console draft only when success confirms the text still matches
/// the command that was submitted. Automatic help must never clear user input.
pub(crate) fn should_clear_service_console_draft(
    current_draft: &str,
    submitted_command: &str,
    clear_after_success: bool,
) -> bool {
    clear_after_success && current_draft == submitted_command
}

/// Returns the plain service text only when a live row belongs to the
/// active console and is newer than its pre-request high water mark.
fn service_console_notice_content(
    console: &ServiceConsoleState,
    network: &str,
    channel: &str,
    casemapping: cordiale_core::isupport::CaseMapping,
    payload: &Value,
) -> Option<(i64, String)> {
    let id = message_id(payload)?;
    let kind = payload.get("kind").and_then(Value::as_str);
    let sender = payload
        .get("from")
        .or_else(|| payload.get("nick"))
        .or_else(|| payload.get("sender"))
        .and_then(Value::as_str);
    let body = payload
        .get("body")
        .or_else(|| payload.get("message"))
        .and_then(Value::as_str);
    let service_window =
        channel == SERVER_WINDOW_NAME || casemapping.nick_eq(channel, &console.service);
    if console.network != network
        || !service_window
        || kind != Some("notice")
        || !sender.is_some_and(|sender| casemapping.nick_eq(sender, &console.service))
        || body.is_none()
        || console.since_id.is_some_and(|since_id| id <= since_id)
    {
        return None;
    }
    Some((id, body?.to_string()))
}

fn message_id(payload: &Value) -> Option<i64> {
    payload.get("id").and_then(Value::as_i64)
}

fn server_time(payload: &Value) -> Option<i64> {
    payload.get("server_time").and_then(Value::as_i64)
}

/// `meta.args` on a `kind: "mode"` payload — the targets a mode change's
/// letters that take one line up with, in order (same list `render_message`
/// and `update_members_from_frame` both read).
fn mode_args(payload: &Value) -> Vec<String> {
    payload
        .get("meta")
        .and_then(|meta| meta.get("args"))
        .and_then(Value::as_array)
        .map(|args| {
            args.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn compare_rendered_message_order(
    left: &RenderedMessage,
    right: &RenderedMessage,
) -> std::cmp::Ordering {
    left.server_time
        .cmp(&right.server_time)
        .then_with(|| left.message_id.cmp(&right.message_id))
}

/// Rows one catch-up page holds: Grappa's HTTP page ceiling, and the gap
/// size past which Cicchetto stops paging forward.
const CATCH_UP_PAGE: usize = 200;
/// The gap probe only has to tell "within a page" from "beyond it", so it
/// stops counting one row past the threshold.
const CATCH_UP_PROBE_CAP: u64 = CATCH_UP_PAGE as u64 + 1;
/// Pause between two channels' catch-up, so a session with many channels
/// doesn't trip the reverse proxy's rate limit.
const CATCH_UP_PACING: std::time::Duration = std::time::Duration::from_millis(250);
/// Tries a channel's catch-up gets after a temporary REST error, the first
/// one included. The anchor is dropped after the last one fails.
const CATCH_UP_MAX_ATTEMPTS: u32 = 5;
/// Wait before the first retry; each later retry doubles it.
const CATCH_UP_RETRY_BASE: std::time::Duration = std::time::Duration::from_secs(1);
/// Longest wait between two tries of the same channel.
const CATCH_UP_RETRY_CAP: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CatchUpPlan {
    /// Nothing was said while the socket was down.
    Nothing,
    /// The gap fits in one page: read it with `?after=`.
    PageForward,
    /// Too far behind to page through: reload the tail, mark the hole.
    ReloadTail,
}

fn merge_rendered_messages(
    messages: &mut Vec<RenderedMessage>,
    incoming: impl IntoIterator<Item = RenderedMessage>,
) {
    let mut known_ids: std::collections::HashSet<i64> = messages
        .iter()
        .filter_map(|message| message.message_id)
        .collect();
    for message in incoming {
        if let Some(id) = message.message_id {
            if !known_ids.insert(id) {
                continue;
            }
        }
        messages.push(message);
    }
    messages.sort_by(compare_rendered_message_order);
}

/// Where a live message went in a window's stored rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LiveInsert {
    /// After every row there was: the pane can just add one row at its end.
    Appended,
    /// The rows had to be put back in order: the pane rebuilds them all.
    Reordered,
}

/// Rows a window keeps in memory once it is trimmed. Generous on purpose:
/// it is many screens of even a busy channel, and what the reader pages
/// back through (`?before=`) stays for as long as the pane isn't following
/// the newest line.
const CHAT_HISTORY_CAP: usize = 5_000;
/// How far past `CHAT_HISTORY_CAP` a window may grow before it is trimmed,
/// so the rows are dropped (and the pane rebuilt) once per few hundred
/// messages instead of on every one.
const CHAT_HISTORY_TRIM_SLACK: usize = 500;

/// Makes `key` the open window. The one it replaces is trimmed: nobody is
/// reading it back any more.
fn open_window(state: &mut WorkerState, key: &(String, String)) {
    let previous = state.windows.current_channel.replace(key.clone());
    if let Some(previous) = previous.filter(|previous| previous != key) {
        trim_window_history(state, &previous);
    }
    publish_held_rows(state);
}

/// Rebuilds the open window's rows after a `WorkerCommand::RebuildChat`; a
/// window that is no longer open is only trimmed. `trim` is set only when
/// the pane followed the newest line when it asked, and the rows are swapped
/// only if it still does: a reader who has scrolled back since keeps the
/// pane as it is.
fn handle_rebuild_chat(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    key: &(String, String),
    trim: bool,
) {
    let trimmed = trim && trim_window_history(state, key);
    publish_held_rows(state);
    // Requests queued while rows were still being added find nothing left
    // to drop: the pane already has what the first one gave it.
    if (trim && !trimmed) || state.windows.current_channel.as_ref() != Some(key) {
        return;
    }
    let lines = state
        .transcript
        .messages
        .get(key)
        .cloned()
        .unwrap_or_default();
    let dark_theme = state.prefs.theme == Theme::Dark;
    refresh_mention_context(state);
    let roster = (!state.windows.current_query).then(|| {
        (
            state
                .transcript
                .members
                .get(key)
                .cloned()
                .unwrap_or_default(),
            network_casemapping(state, &key.0),
            state.denoise_active(key),
        )
    });
    let _ = ui.upgrade_in_event_loop(move |ui| {
        if trimmed {
            // Older rows can be paged in again.
            ui.set_history_start_reached(false);
            if !ui.get_chat_follow_bottom() {
                return;
            }
        }
        let model = match roster {
            Some((members, casemapping, denoise)) => {
                chat_lines_model_with_roster(&lines, dark_theme, &members, casemapping, denoise)
            }
            None => chat_lines_model(&lines, dark_theme),
        };
        show_chat_lines(&ui, model);
    });
}

/// Local `HH:MM:SS` for a message. `server_time` (epoch milliseconds) is
/// the real, observed field — confirmed from a live `kind: "nick_change"`
/// payload during field testing (`docs/protocol-notes.md` never named
/// it). The RFC-3339-string field names below are kept as a fallback in
/// case some other event shape uses a different convention; "now" is the
/// last resort — correct for a live push, best-effort for scrollback
/// history whose field turns out to be neither.
fn local_timestamp(payload: &Value) -> String {
    if let Some(millis) = payload.get("server_time").and_then(Value::as_i64) {
        if let Some(parsed) = chrono::DateTime::from_timestamp_millis(millis) {
            return parsed
                .with_timezone(&chrono::Local)
                .format("%H:%M:%S")
                .to_string();
        }
    }
    for field in ["server_timestamp", "timestamp", "inserted_at", "created_at"] {
        if let Some(raw) = payload.get(field).and_then(Value::as_str) {
            if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(raw) {
                return parsed
                    .with_timezone(&chrono::Local)
                    .format("%H:%M:%S")
                    .to_string();
            }
        }
    }
    chrono::Local::now().format("%H:%M:%S").to_string()
}

/// Forgets the display preferences of an account. The controls stay in the
/// loading state until a response applies.
pub(crate) fn reset_display_prefs(ui: &AppWindow) {
    ui.set_display_prefs_loaded(false);
    ui.set_display_prefs_failed(false);
    show_display_prefs(ui, &DisplayPrefs::default());
}

fn apply_display_prefs(ui: &AppWindow, prefs: &DisplayPrefs) {
    show_display_prefs(ui, prefs);
    ui.set_display_prefs_loaded(true);
    ui.set_display_prefs_failed(false);
}

/// Applies an answer only while the session that asked for it is current.
/// No preferences means that the read failed: Settings then offers a retry.
fn apply_session_display_prefs(ui: &AppWindow, session: u64, prefs: Option<&DisplayPrefs>) {
    if !prefs_session_matches(session) {
        return;
    }
    match prefs {
        Some(prefs) => apply_display_prefs(ui, prefs),
        None => ui.set_display_prefs_failed(true),
    }
}

/// Reads the display preferences of the account and shows the answer.
async fn load_display_prefs(
    client: &GrappaClient,
    token: &str,
    ui: &slint::Weak<AppWindow>,
    session: u64,
) {
    let answer = client.fetch_display_prefs(token).await;
    if let Err(err) = &answer {
        persistence::log_line(&format!("display prefs fetch failed: {err:?}"));
    }
    let prefs = answer.ok();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        apply_session_display_prefs(&ui, session, prefs.as_ref());
    });
}

/// Shows the display preferences on screen and in the renderer. An absent
/// field takes its default, never the value shown before.
fn show_display_prefs(ui: &AppWindow, prefs: &DisplayPrefs) {
    let bold = prefs.bold_mentions.unwrap_or(true);
    BOLD_MENTIONS.store(bold, std::sync::atomic::Ordering::Relaxed);
    ui.set_pref_bold_mentions(bold);
    ui.set_pref_colored_nicklist(prefs.colored_nicklist.unwrap_or(true));
    ui.set_pref_show_bottom_bar(prefs.show_bottom_bar.unwrap_or(true));
    ui.set_pref_strip_formatting(prefs.strip_formatting.unwrap_or(false));
    ui.set_pref_show_event_badge(prefs.show_event_badge.unwrap_or(true));
    // Absent means the server default; the selector shows `auto` without
    // marking it as the user's choice.
    dates::set_format(prefs.date_format);
    let format = prefs.date_format.unwrap_or_default();
    let index = DateFormat::ALL
        .iter()
        .position(|candidate| *candidate == format)
        .unwrap_or(0);
    ui.set_pref_date_format_index(i32::try_from(index).unwrap_or(0));
    ui.set_pref_date_format_set(prefs.date_format.is_some());
    push_date_format_examples(ui);
}

/// Refreshes the date selector's live examples (today, in each format).
fn push_date_format_examples(ui: &AppWindow) {
    let examples: Vec<slint::SharedString> =
        dates::examples().into_iter().map(Into::into).collect();
    ui.set_date_format_examples(Rc::new(slint::VecModel::from(examples)).into());
}

const SERVER_WINDOW_NAME: &str = "$server";

/// `grappa:user:{user}/network:{network}/channel:{channel}`, per
/// `docs/protocol-notes.md` §2.
fn channel_topic(user: &str, network: &str, channel: &str) -> String {
    format!("grappa:user:{user}/network:{network}/channel:{channel}")
}

/// Cicchetto uses the existing channel-shaped Phoenix topic for a private
/// query, with the target nick ASCII-folded into the channel segment.
fn query_topic(user: &str, network: &str, nick: &str) -> String {
    channel_topic(user, network, &ascii_fold_channel(nick))
}

fn own_nick_listener_topic(user: &str, network: &str, nick: &str) -> String {
    query_topic(user, network, nick)
}

/// Strips surrounding whitespace and any trailing slash(es) from a
/// server URL the user typed, and defaults a missing scheme to
/// `https://` (typing just `"irc.example.com"` is easy to do and would
/// otherwise make `reqwest`/`Url::parse` reject every request outright).
/// User information, query and fragment are dropped, so the result is safe
/// to save, log and put in a link; `checked_server_url` refuses them first.
fn normalize_server_url(url: &str) -> String {
    let with_scheme = typed_server_url(url);
    if server_url_is_safe(&with_scheme) {
        with_scheme
    } else {
        strip_url_secrets(&with_scheme)
    }
}

/// Splits an explicit scheme from what follows its `:`. A `:` without a `/`
/// after it starts a port, as in `localhost:4000`, not a scheme.
fn split_scheme(url: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = url.split_once(':')?;
    let is_scheme = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    (is_scheme && rest.starts_with('/')).then_some((scheme, rest))
}

/// What the user typed, trimmed, without trailing slashes, with its scheme in
/// lower case. An address without a scheme gets `https://`. A scheme without
/// `//` stays as typed, so `server_url_problem` refuses it.
fn typed_server_url(url: &str) -> String {
    let trimmed = url.trim();
    match split_scheme(trimmed) {
        Some((scheme, rest)) => match rest.strip_prefix("//") {
            Some(rest) => format!(
                "{}://{}",
                scheme.to_ascii_lowercase(),
                rest.trim_end_matches('/')
            ),
            None => trimmed.trim_end_matches('/').to_string(),
        },
        None => format!("https://{}", trimmed.trim_end_matches('/')),
    }
}

/// The status kind that says why a sign-in can't use a typed address, or
/// `None` when it can. The address needs one scheme, `http://` or `https://`.
fn server_url_problem(typed: &str) -> Option<&'static str> {
    let supported = typed
        .strip_prefix("https://")
        .or_else(|| typed.strip_prefix("http://"))
        .is_some_and(|rest| split_scheme(rest).is_none());
    if !supported {
        Some("server-url-scheme")
    } else if !server_url_is_safe(typed) {
        Some("server-url-unsafe")
    } else {
        None
    }
}

/// The normalized server URL a sign-in may use. An address that does not
/// parse, that has an unsupported scheme, or that holds user information, a
/// query or a fragment, is refused: the status line says why and nothing is
/// saved, logged or sent.
fn checked_server_url(ui: &slint::Weak<AppWindow>, url: &str) -> Option<String> {
    let Some(problem) = server_url_problem(&typed_server_url(url)) else {
        return Some(normalize_server_url(url));
    };
    if let Some(ui) = ui.upgrade() {
        ui.set_connecting(false);
        ui.set_status_kind(problem.into());
        ui.set_status_message("".into());
    }
    None
}

/// Turns an `https://`/`http://` base URL into the matching `wss://`/`ws://`
/// Phoenix socket URL, per `docs/protocol-notes.md` §2. `client_proto` is a
/// plain integer: the server silently drops anything it can't read as one.
fn to_ws_url(base_url: &str) -> String {
    let with_scheme = if let Some(rest) = base_url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base_url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        format!("wss://{base_url}")
    };
    format!(
        "{}/socket/websocket?vsn=2.0.0&client_proto={CLIENT_PROTOCOL_VERSION}",
        with_scheme.trim_end_matches('/')
    )
}

/// `(name, prefix)` — `prefix` holds every IRC role marker the member has
/// (`@` op, `%` halfop, `+` voice...), highest first, so dropping one
/// keeps the next; empty for a plain member. Only the first is shown.
type MemberEntry = (String, String);

/// The role marker shown for a member: the highest one it holds.
fn highest_prefix(prefix: &str) -> &str {
    prefix
        .char_indices()
        .nth(1)
        .map_or(prefix, |(end, _)| &prefix[..end])
}
type MembersByChannel = HashMap<(String, String), Vec<MemberEntry>>;

/// Where a role symbol sits in the network's PREFIX, for sorting and for
/// the moderation gate.
struct MemberRanking {
    /// The network's role symbols, highest first (`prefix_symbol_order`).
    order: Vec<String>,
    /// Index in `order` of the op symbol (the one the `o` mode grants), or
    /// `None` when the network has no op level.
    op_rank: Option<usize>,
}

impl MemberRanking {
    fn new(isupport: Option<&IsupportState>) -> Self {
        let order = cordiale_core::isupport::prefix_symbol_order(isupport);
        let op_rank = cordiale_core::isupport::prefix_symbol_for_mode(isupport, "o")
            .and_then(|op| order.iter().position(|symbol| *symbol == op));
        Self { order, op_rank }
    }

    /// Whether `prefix` (a member's role symbols, highest first) holds op or
    /// something the network ranks above it.
    fn is_op_or_above(&self, prefix: &str) -> bool {
        self.op_rank
            .is_some_and(|op_rank| prefix_rank(prefix, &self.order) <= op_rank)
    }
}

/// Index in `order` (highest first) of the highest symbol in `prefix`; a
/// plain member or an unknown symbol ranks after every known one.
fn prefix_rank(prefix: &str, order: &[String]) -> usize {
    let top = highest_prefix(prefix);
    if top.is_empty() {
        return order.len();
    }
    order
        .iter()
        .position(|symbol| symbol.as_str() == top)
        .unwrap_or(order.len())
}

/// Reads initial scrollback out of `boot.heads` (network -> channel ->
/// message rows), rendered the same way a live frame would be.
/// `boot.heads` "is only present for a channel that actually has history"
/// (confirmed in an earlier research pass) — a channel with none simply
/// has no key here and starts empty, same as before this was wired in.
type MessagesByChannel = HashMap<(String, String), Vec<RenderedMessage>>;

fn messages_from_boot(outcome: &BootstrapOutcome) -> MessagesByChannel {
    messages_from_boot_response(&outcome.boot)
}

fn messages_from_boot_response(boot: &BootResponse) -> MessagesByChannel {
    let mut messages = HashMap::new();
    for (network, channels) in &boot.heads {
        for (channel, rows) in channels {
            let lines: Vec<RenderedMessage> = rows.iter().map(render_history_entry).collect();
            if !lines.is_empty() {
                messages.insert((network.clone(), channel.clone()), lines);
            }
        }
    }
    messages
}

/// One sidebar network group as plain data: network slug, expand state,
/// and its `(channel, label)` pairs.
type NetworkGroupData = (
    String,
    bool,
    Vec<(String, String)>,
    Vec<(String, String)>,
    String,
    bool,
);
type NetworkEntries = (Vec<(String, String)>, Vec<(String, String)>);

/// Groups flat `(network, channel, label)` entries by network, sorted by
/// network then channel (`boot.channels` is a `HashMap`, so iteration
/// order isn't stable without this), with each group's expand state from
/// `expanded` — a network missing from that map defaults to expanded, so
/// the sidebar starts fully open without having to pre-populate it.
///
/// Returns plain data, not yet a Slint model: this runs on the worker
/// thread, and `NetworkGroup`/`ChannelEntry` need a `ModelRc` (backed by
/// `Rc`, not `Send`) for the nested channel list — building that here
/// would make the plain data un-`Send`, and it has to cross into an
/// `upgrade_in_event_loop` closure to reach the UI thread. Pass this to
/// `network_groups_model` only from inside that closure.
fn network_groups_data(
    entries: &[(String, String, String)],
    query_windows: &[QueryWindow],
    expanded: &HashMap<String, bool>,
    connection_states: &HashMap<String, NetworkConnectionSnapshot>,
    known_networks: &HashMap<String, i64>,
) -> Vec<NetworkGroupData> {
    let mut by_network: std::collections::BTreeMap<String, NetworkEntries> =
        std::collections::BTreeMap::new();
    for (network, channel, label) in entries {
        by_network
            .entry(network.clone())
            .or_default()
            .0
            .push((channel.clone(), label.clone()));
    }
    for query in query_windows {
        by_network
            .entry(query.network.clone())
            .or_default()
            .1
            .push((query.target_nick.clone(), query.target_nick.clone()));
    }
    for network in known_networks.keys() {
        by_network.entry(network.clone()).or_default();
    }
    by_network
        .into_iter()
        .map(|(network, (mut channels, queries))| {
            channels.sort();
            let parked = connection_states
                .get(&network)
                .is_some_and(|snapshot| matches!(snapshot.status, NetworkConnectionStatus::Parked));
            let is_expanded = expanded.get(&network).copied().unwrap_or(!parked);
            let connection_label = connection_states
                .get(&network)
                .map(|snapshot| snapshot.status.sidebar_label().to_string())
                .unwrap_or_default();
            (
                network,
                is_expanded,
                channels,
                queries,
                connection_label,
                parked,
            )
        })
        .collect()
}

/// An in-flight upstream connect attempt outranks the durable label: a
/// `failing`/`failed`/`parked` network that is connecting again shows that.
fn apply_connecting_labels(
    data: &mut [NetworkGroupData],
    connecting: &std::collections::HashSet<String>,
) {
    for group in data.iter_mut() {
        if connecting.contains(&group.0) {
            group.4 = "connecting".to_string();
        }
    }
}

/// The open window as a counts key plus whether it is a query, for the
/// sidebar's selected row.
fn selected_window(state: &WorkerState) -> Option<(WindowCountsKey, bool)> {
    let (network, target) = state.windows.current_channel.as_ref()?;
    Some((
        window_counts_key(network, target),
        state.windows.current_query,
    ))
}

/// Builds the actual sidebar `NetworkGroup` Slint model out of
/// `network_groups_data`'s plain grouping — must run on the UI thread,
/// see that function's doc comment for why.
fn network_groups_model(
    data: Vec<NetworkGroupData>,
    window_states: HashMap<(String, String), ChannelWindowState>,
    window_mentions: HashMap<WindowCountsKey, u64>,
    window_messages: HashMap<WindowCountsKey, u64>,
    selected: Option<(WindowCountsKey, bool)>,
    cipher_views: HashSet<(String, String)>,
) -> Vec<NetworkGroup> {
    data.into_iter()
        .enumerate()
        .map(
            |(index, (network, expanded, channels, queries, connection_label, parked))| {
                let channel_entries: Vec<ChannelEntry> = channels
                    .into_iter()
                    .map(|(channel, label)| {
                        let failed = window_is_failed(&window_states, &network, &channel);
                        let kicked = window_is_kicked(&window_states, &network, &channel);
                        let invited = window_is_invited(&window_states, &network, &channel);
                        let joined = window_states.get(&window_state_key(&network, &channel))
                            == Some(&ChannelWindowState::Joined);
                        let mention_count = window_mentions
                            .get(&window_counts_key(&network, &channel))
                            .copied()
                            .unwrap_or_default();
                        let (mention_badge, mentions_description) =
                            mention_count_labels(mention_count);
                        let (unread_count, unread_description) = unread_message_count_labels(
                            window_messages
                                .get(&window_counts_key(&network, &channel))
                                .copied(),
                        );
                        let selected = selected.as_ref().is_some_and(|(key, query)| {
                            !query && *key == window_counts_key(&network, &channel)
                        });
                        ChannelEntry {
                            network: network.clone().into(),
                            channel: channel.into(),
                            label: label.into(),
                            mention_badge: mention_badge.into(),
                            mentions_description: mentions_description.into(),
                            unread_count: unread_count.into(),
                            unread_description: unread_description.into(),
                            failed,
                            kicked,
                            invited,
                            joined,
                            selected,
                        }
                    })
                    .collect();
                let query_entries: Vec<QueryEntry> = queries
                    .into_iter()
                    .map(|(nick, label)| {
                        let (mention_badge, mentions_description) = window_mentions
                            .get(&window_counts_key(&network, &nick))
                            .copied()
                            .map(mention_count_labels)
                            .unwrap_or_default();
                        let (unread_count, unread_description) = unread_message_count_labels(
                            window_messages
                                .get(&window_counts_key(&network, &nick))
                                .copied(),
                        );
                        let selected = selected.as_ref().is_some_and(|(key, query)| {
                            *query && *key == window_counts_key(&network, &nick)
                        });
                        let locked = nick.contains(cordiale_core::rest::QUERY_LOCK_LABEL);
                        let cipher_view = cipher_views.contains(&(network.clone(), nick.clone()));
                        QueryEntry {
                            network: network.clone().into(),
                            nick: nick.into(),
                            label: label.into(),
                            mention_badge: mention_badge.into(),
                            mentions_description: mentions_description.into(),
                            unread_count: unread_count.into(),
                            unread_description: unread_description.into(),
                            selected,
                            locked,
                            cipher_view,
                        }
                    })
                    .collect();
                NetworkGroup {
                    network: network.into(),
                    connection_label: connection_label.into(),
                    separator_before: index > 0,
                    expanded,
                    parked,
                    channels: Rc::new(slint::VecModel::from(channel_entries)).into(),
                    queries: Rc::new(slint::VecModel::from(query_entries)).into(),
                }
            },
        )
        .collect()
}

/// Pushes `state.channel_entries` + `state.expanded_networks` to the
/// sidebar as a fresh `network-groups` model — called after anything that
/// changes either (a network's expand toggle, a fresh connect).
/// Why the open channel window is inactive, for the banner above its
/// chat: `(kind, actor, reason)` with kind `kicked` or `failed`, or all
/// empty. A failed join falls back to the IRC numeric when there's no
/// reason text.
fn window_note(state: &WorkerState) -> (&'static str, String, String) {
    let Some((network, channel)) = state
        .windows
        .current_channel
        .as_ref()
        .filter(|_| !state.windows.current_query)
    else {
        return ("", String::new(), String::new());
    };
    let key = window_state_key(network, channel);
    if let Some(kick) = state.windows.window_kicks.get(&key) {
        return (
            "kicked",
            kick.by.clone().unwrap_or_default(),
            kick.reason.clone().unwrap_or_default(),
        );
    }
    if let Some(failure) = state.windows.window_failures.get(&key) {
        let reason = failure
            .reason
            .clone()
            .or_else(|| failure.numeric.as_ref().map(ToString::to_string))
            .unwrap_or_default();
        return ("failed", String::new(), reason);
    }
    ("", String::new(), String::new())
}

fn push_window_note(state: &WorkerState, ui: &slint::Weak<AppWindow>) {
    let (kind, actor, reason) = window_note(state);
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_window_note_kind(kind.into());
        ui.set_window_note_actor(actor.into());
        ui.set_window_note_reason(reason.into());
    });
}

/// Keep the sidebar's model identity so ListView retains its scroll anchor
/// and height estimates across selection and unread-count updates.
fn show_network_groups(ui: &AppWindow, groups: Vec<NetworkGroup>) {
    use slint::Model as _;
    if let Some(model) = ui
        .get_network_groups()
        .as_any()
        .downcast_ref::<slint::VecModel<NetworkGroup>>()
    {
        model.set_vec(groups);
    } else {
        ui.set_network_groups(Rc::new(slint::VecModel::from(groups)).into());
    }
}

fn refresh_network_groups(state: &WorkerState, ui: &slint::Weak<AppWindow>) {
    let unread_badge = i32::try_from(state.windows.badge_count).unwrap_or(i32::MAX);
    {
        let ui = ui.clone();
        let _ = ui.upgrade_in_event_loop(move |ui| ui.set_unread_badge(unread_badge));
    }
    push_window_note(state, ui);
    push_query_shared_channels(state, ui);
    let mut data = network_groups_data(
        &state.windows.channel_entries,
        &sidebar_query_windows(state),
        &state.windows.expanded_networks,
        &state.networks.network_connection_states,
        &state.networks.network_ids,
    );
    apply_connecting_labels(&mut data, &state.networks.connecting_networks);
    let window_states = state.windows.window_states.clone();
    let window_mentions = merge_followed_query_counts(state, &state.windows.window_mentions);
    // Add the request attention before the fold, so a request under a new
    // nick reaches the visible anchor row.
    let mut message_counts = state.windows.window_messages.clone();
    for (key, count) in state.e2e.request_attention_counts() {
        *message_counts.entry(key).or_insert(0) += count;
    }
    let mut window_messages = merge_followed_query_counts(state, &message_counts);
    window_messages.extend(e2e_runtime::locked_unread_counts(state));
    let selected = selected_window(state);
    let cipher_views = e2e_runtime::ciphertext_view_windows(state);
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        let groups = network_groups_model(
            data,
            window_states,
            window_mentions,
            window_messages,
            selected,
            cipher_views,
        );
        set_sidebar_probes(&ui, &groups);
        show_network_groups(&ui, groups);
    });
    push_home(state, &ui);
}

/// Mirrors the home page. Its rows come from the same snapshots as the
/// sidebar (attached networks, their connection state and nick, the
/// services verdict), so the two never disagree; `state.home` adds what
/// only the home page shows.
fn home_row_inputs(state: &WorkerState) -> Vec<home::HomeRowInput> {
    state
        .networks
        .network_ids
        .keys()
        .map(|network| {
            let snapshot = state.networks.network_connection_states.get(network);
            home::HomeRowInput {
                network: network.clone(),
                nick: state.networks.own_nicks.get(network).cloned(),
                state: snapshot.map_or("connected", |snapshot| snapshot.status.wire_name()),
                reason: snapshot.and_then(|snapshot| snapshot.reason.clone()),
                code: snapshot.and_then(|snapshot| snapshot.code.clone()),
                detail: snapshot.and_then(|snapshot| snapshot.detail.clone()),
                identified: state
                    .networks
                    .session_identities
                    .get(network)
                    .is_some_and(|identity| identity.identified),
            }
        })
        .collect()
}

fn push_home(state: &WorkerState, ui: &slint::Weak<AppWindow>) {
    let inputs = home_row_inputs(state);
    let rows = home::home_rows(&state.home, inputs);
    let (named_nick, named_network) =
        home::registered_naming(&state.home, &rows).unwrap_or_default();
    let session_kind = state.home.session_kind();
    let available = state.home.available.clone();
    let connecting = state.home.connecting.clone().unwrap_or_default();
    let (available_error_network, available_error) =
        state.home.available_error.clone().unwrap_or_default();
    let invite_error = state.home.invite_error.unwrap_or_default();
    let invite_busy = state.home.invite_busy;
    let (reconnect_network, reconnect_channel) = state
        .home
        .reconnect_join
        .as_ref()
        .map(|pending| (pending.network.clone(), pending.channels.clone()))
        .unwrap_or_default();
    let (invite_network, invite_channel) = state
        .home
        .invite_pending
        .as_ref()
        .map(|pending| {
            (
                pending.target.network.clone(),
                pending.target.channel.clone(),
            )
        })
        .unwrap_or_default();
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        let rows: Vec<HomeNetworkRow> = rows
            .into_iter()
            .map(|row| {
                let featured: Vec<HomeFeaturedLink> = row
                    .featured
                    .into_iter()
                    .map(|link| HomeFeaturedLink {
                        name: link.name.into(),
                        description: link.description.unwrap_or_default().into(),
                    })
                    .collect();
                HomeNetworkRow {
                    network: row.network.into(),
                    nick: row.nick.into(),
                    state: row.state.into(),
                    connected: row.connected,
                    reason: row.reason.into(),
                    reason_code: row.reason_code.into(),
                    reason_detail: row.reason_detail.into(),
                    error: row.error.into(),
                    reconnecting: row.reconnecting,
                    can_remove: row.can_remove,
                    can_recover: row.can_recover,
                    featured: Rc::new(slint::VecModel::from(featured)).into(),
                    featured_error: row.featured_error.into(),
                }
            })
            .collect();
        let attached: Vec<slint::SharedString> =
            rows.iter().map(|row| row.network.clone()).collect();
        let available: Vec<slint::SharedString> = available.into_iter().map(Into::into).collect();
        ui.set_home_session_kind(session_kind.into());
        ui.set_home_named_nick(named_nick.into());
        ui.set_home_named_network(named_network.into());
        ui.set_home_networks(Rc::new(slint::VecModel::from(rows)).into());
        ui.set_home_available(Rc::new(slint::VecModel::from(available)).into());
        ui.set_home_connecting(connecting.into());
        ui.set_home_available_error(available_error.into());
        ui.set_home_available_error_network(available_error_network.into());
        ui.set_home_invite_error(invite_error.into());
        ui.set_home_invite_busy(invite_busy);
        ui.set_home_invite_network(invite_network.into());
        ui.set_home_invite_channel(invite_channel.into());
        ui.set_reconnect_join_network(reconnect_network.into());
        ui.set_reconnect_join_channel(reconnect_channel.into());
        // A confirmation for a network that has since gone is dropped.
        let pending = ui.get_home_confirm_network();
        if !pending.is_empty() && !attached.contains(&pending) {
            ui.set_home_confirm_network("".into());
            ui.set_home_confirm_kind("".into());
        }
    });
}

/// Fetches the featured channels of every attached network not fetched
/// yet. A failure leaves the section empty rather than breaking the page,
/// as in Cicchetto; only a user-initiated join reports its error.
async fn load_featured_channels(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    let mut missing: Vec<String> = state
        .networks
        .network_ids
        .keys()
        .filter(|network| !state.home.featured.contains_key(*network))
        .cloned()
        .collect();
    if missing.is_empty() {
        return;
    }
    missing.sort();
    for network in missing {
        let channels = match client.fetch_featured_channels(&token, &network).await {
            Ok(channels) => channels,
            Err(err) => {
                persistence::log_line(&format!("featured channels failed: {err:?}"));
                Vec::new()
            }
        };
        if state.networks.network_ids.contains_key(&network) {
            state.home.featured.insert(network, channels);
        }
    }
    push_home(state, ui);
}

/// Home page Disconnect (`parked`) or Reconnect (`connected`). Success is
/// the row changing on `connection_state_changed`; a failure stays on the
/// row, never silently.
async fn home_set_connection_state(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: String,
    target: &'static str,
) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    if !state.networks.network_ids.contains_key(&network) {
        return;
    }
    let reconnect = target == "connected";
    state.home.row_errors.remove(&network);
    if reconnect {
        state.home.reconnecting.insert(network.clone());
    }
    push_home(state, ui);
    let result = client
        .set_connection_state(&token, &network, target, None)
        .await;
    state.home.reconnecting.remove(&network);
    if let Err(err) = result {
        persistence::log_line(&format!("home {target} failed: {err:?}"));
        let key = if reconnect {
            "reconnect-failed"
        } else {
            "disconnect-failed"
        };
        state.home.row_errors.insert(network, key);
    }
    push_home(state, ui);
}

/// Home page Remove: `DELETE /session/networks/:slug` (protocol v28). The
/// row goes when `network_detached` lands and `/boot` + `/me` are re-read;
/// a refusal stays on the row so it doesn't just sit there unexplained.
async fn home_remove_network(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: String,
) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    if !state.networks.network_ids.contains_key(&network) {
        return;
    }
    state.home.row_errors.remove(&network);
    push_home(state, ui);
    if let Err(err) = client.detach_network(&token, &network).await {
        persistence::log_line(&format!("network remove failed: {err:?}"));
        let key = home::remove_error_key(err.status().map(|status| status.as_u16()));
        state.home.row_errors.insert(network, key);
        push_home(state, ui);
    }
}

/// Home page one-tap connect of an available network. `network_attached`
/// brings the new row; `/me` is re-read here too so the button leaves the
/// available list even if that push is late. An already attached network
/// is read again the same way; any other refusal shows its reason.
async fn home_connect_network(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: String,
) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    if state.home.connecting.is_some() || !state.home.available.contains(&network) {
        return;
    }
    state.home.connecting = Some(network.clone());
    state.home.available_error = None;
    push_home(state, ui);
    let result = client
        .attach_network(&token, &network)
        .await
        .inspect_err(|err| {
            persistence::log_line(&format!("network connect failed: {err:?}"));
        });
    let next = invite_link::attach_next(
        result
            .as_ref()
            .map(|_| ())
            .map_err(|err| (err.status().map(|status| status.as_u16()), err.code())),
    );
    let me = match next {
        invite_link::AttachNext::Reread => client.fetch_me(&token).await.ok(),
        invite_link::AttachNext::Refused(_) => None,
    };
    state
        .home
        .finish_connect(network, next, result.is_err(), me.as_ref());
    push_home(state, ui);
}

/// Whether the known state of `network` needs a reconnect before a JOIN.
fn network_needs_reconnect(state: &WorkerState, network: &str) -> bool {
    state
        .networks
        .network_connection_states
        .get(network)
        .is_some_and(|snapshot| reconnect_join::needs_reconnect(snapshot.status.wire_name()))
}

/// Asks the one question of a JOIN on a network that is not connected. No
/// request goes out and nothing changes before the answer.
fn ask_reconnect_join(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: String,
    channels: String,
    key: Option<String>,
    origin: JoinOrigin,
) {
    let (Some(client), Some(token)) = (state.conn.client.as_ref(), state.conn.token.as_ref())
    else {
        return;
    };
    let pending = PendingReconnectJoin {
        network,
        channels,
        key,
        origin,
        token: token.clone(),
        base_url: client.base_url().to_string(),
    };
    state.home.invite_pending = None;
    state.home.reconnect_join = Some(pending);
    push_home(state, ui);
}

/// The user accepted: reconnects and joins in a task, so a slow reconnect
/// never blocks the worker.
fn reconnect_join_accept(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    worker_self: &mpsc::UnboundedSender<WorkerCommand>,
) {
    let Some(pending) = state.home.reconnect_join.take() else {
        return;
    };
    let Some(client) = state.conn.client.clone() else {
        return push_home(state, ui);
    };
    // A new account or server since the question: nothing is sent.
    if !invite_session_is(state, &pending.token, &pending.base_url)
        || !state.networks.network_ids.contains_key(&pending.network)
    {
        return push_home(state, ui);
    }
    let network = pending.network.clone();
    // Connected meanwhile: only the JOIN is left.
    let reconnect = network_needs_reconnect(state, &network);
    state.home.invite_error = None;
    state.home.row_errors.remove(&network);
    state.home.featured_errors.remove(&network);
    if reconnect {
        state.home.reconnecting.insert(network.clone());
    }
    let worker = worker_self.clone();
    // An earlier operation of the same network keeps running.
    let id = state.home.next_reconnect_task;
    state.home.next_reconnect_task += 1;
    let task = tokio::spawn(async move {
        let join = JoinRequest {
            network_slug: &pending.network,
            channels: &pending.channels,
            key: pending.key.as_deref(),
        };
        let result = client
            .reconnect_and_join(&pending.token, join, reconnect)
            .await;
        if let Err(err) = &result {
            persistence::log_line(&format!("reconnect and join failed: {err:?}"));
        }
        let outcome = reconnect_join::outcome(&result);
        let _ = worker.send(WorkerCommand::ReconnectJoinDone {
            id,
            pending,
            outcome,
        });
    });
    let abort = reconnect_join::AbortOnDrop(task.abort_handle());
    state.home.reconnect_tasks.insert(id, (network, abort));
    push_home(state, ui);
}

/// Shows how an accepted reconnect and JOIN ended. Each origin but `/join`
/// opens the joined window.
async fn reconnect_join_done(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    id: u64,
    pending: PendingReconnectJoin,
    outcome: ReconnectJoinOutcome,
) {
    if !invite_session_is(state, &pending.token, &pending.base_url) {
        return;
    }
    let PendingReconnectJoin {
        network,
        channels,
        origin,
        ..
    } = pending;
    // A detach removed the operation: its queued result no longer applies.
    if state.home.reconnect_tasks.remove(&id).is_none() {
        return;
    }
    if !state.home.reconnect_task_runs(&network) {
        state.home.reconnecting.remove(&network);
    }
    match outcome {
        ReconnectJoinOutcome::Joined => {
            push_home(state, ui);
            if origin != JoinOrigin::Command {
                let channel = sidebar_channel_spelling(state, &network, &channels);
                write_back_read_cursor(state);
                handle_select_channel(state, ui, network, channel).await;
            }
            return;
        }
        ReconnectJoinOutcome::ReconnectFailed => {
            set_command_status(ui, "command-failed", format!("Reconnect {network}"));
            state.home.row_errors.insert(network, "reconnect-failed");
        }
        ReconnectJoinOutcome::StillConnecting => {
            if origin == JoinOrigin::Invite {
                state.home.invite_error = Some(NETWORK_CONNECTING);
            }
            set_network_connecting_status(ui);
        }
        ReconnectJoinOutcome::InvalidChannel | ReconnectJoinOutcome::JoinFailed => {
            match origin {
                JoinOrigin::Invite => state.home.invite_error = Some("invite-join-failed"),
                JoinOrigin::Featured => {
                    state.home.featured_errors.insert(network, channels.clone());
                }
                JoinOrigin::Command | JoinOrigin::Link => {}
            }
            if outcome == ReconnectJoinOutcome::InvalidChannel {
                set_command_status(ui, "invalid-channel", channels);
            } else {
                set_command_status(ui, "command-failed", format!("Join {channels}"));
            }
        }
    }
    push_home(state, ui);
}

/// Home page featured channel: joined first when it isn't, then focused,
/// like Cicchetto (the intent follows the tap). A failed join is shown on
/// the network's row. A network that is not connected asks first.
async fn home_open_featured(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: String,
    channel: String,
) {
    if !state.networks.network_ids.contains_key(&network) {
        return;
    }
    state.home.featured_errors.remove(&network);
    if network_needs_reconnect(state, &network) {
        return ask_reconnect_join(state, ui, network, channel, None, JoinOrigin::Featured);
    }
    let joined = matches!(
        state
            .windows
            .window_states
            .get(&(network.clone(), channel.clone())),
        Some(ChannelWindowState::Joined)
    );
    if !joined {
        let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone())
        else {
            return;
        };
        if let Err(err) = client.join_channel(&token, &network, &channel, None).await {
            persistence::log_line(&format!("featured join failed: {err:?}"));
            if err.is_not_registered() {
                set_network_connecting_status(ui);
            }
            state.home.featured_errors.insert(network, channel);
            push_home(state, ui);
            return;
        }
    }
    push_home(state, ui);
    handle_select_channel(state, ui, network, channel).await;
}

/// The sidebar's own spelling of a channel window, or `channel` when the
/// sidebar has no row for it. Window states are keyed ASCII-folded, so the
/// spelling comes from `channel_entries`.
fn sidebar_channel_spelling(state: &WorkerState, network: &str, channel: &str) -> String {
    let key = window_state_key(network, channel);
    state
        .windows
        .channel_entries
        .iter()
        .find(|(known_network, known_channel, _)| {
            window_state_key(known_network, known_channel) == key
        })
        .map(|(_, known_channel, _)| known_channel.clone())
        .unwrap_or_else(|| channel.to_string())
}

/// The joined window of an invite, matched without case like IRC does.
/// Returns the channel name with the spelling of the sidebar row.
fn invite_joined_channel(
    state: &WorkerState,
    target: &invite_link::InviteTarget,
) -> Option<String> {
    let joined = state
        .windows
        .window_states
        .get(&window_state_key(&target.network, &target.channel))
        == Some(&ChannelWindowState::Joined);
    joined.then(|| sidebar_channel_spelling(state, &target.network, &target.channel))
}

/// Whether `client` and `token` are still the signed-in session that an
/// invite step started with.
fn invite_session_is(state: &WorkerState, token: &str, base_url: &str) -> bool {
    invite_link::same_session(
        state.conn.token.as_deref(),
        state.conn.client.as_ref().map(|client| client.base_url()),
        token,
        base_url,
    )
}

/// Reads `/me` and the access to the network of an invite. `Err(None)`
/// means the session changed while the request ran: the invite stops
/// without a message. The server answer is the only source of the state.
async fn invite_read_access(
    state: &mut WorkerState,
    client: &GrappaClient,
    token: &str,
    base_url: &str,
    network: &str,
) -> Result<invite_link::NetworkAccess, Option<&'static str>> {
    let result = client.fetch_me(token).await;
    if !invite_session_is(state, token, base_url) {
        return Err(None);
    }
    match result {
        Ok(me) => {
            state.home.apply_me(&me);
            Ok(invite_link::network_access(&me, network))
        }
        Err(err) => {
            persistence::log_line(&format!("invite state read failed: {err:?}"));
            Err(Some("invite-read-failed"))
        }
    }
}

/// Acts on the step of an invite: opens the channel, asks the JOIN or the
/// reconnect question, or shows why it stops. Never sends a JOIN.
async fn invite_apply_step(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    pending: invite_link::PendingInvite,
    step: invite_link::InviteStep,
) {
    match step {
        invite_link::InviteStep::Select => {
            let channel = invite_joined_channel(state, &pending.target)
                .unwrap_or_else(|| pending.target.channel.clone());
            push_home(state, ui);
            handle_select_channel(state, ui, pending.target.network, channel).await;
            return;
        }
        invite_link::InviteStep::AskJoin => state.home.invite_pending = Some(pending),
        invite_link::InviteStep::AskReconnect => {
            let target = pending.target;
            return ask_reconnect_join(
                state,
                ui,
                target.network,
                target.channel,
                None,
                JoinOrigin::Invite,
            );
        }
        invite_link::InviteStep::Attach | invite_link::InviteStep::Unavailable => {
            state.home.invite_error = Some("invite-unavailable");
        }
    }
    push_home(state, ui);
}

/// Home page `Open invite…`: reads the link, checks it names the server of
/// the profile, reads the network state, attaches an available network
/// once and asks before the JOIN.
async fn invite_open(state: &mut WorkerState, ui: &slint::Weak<AppWindow>, link: String) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    if state.home.invite_busy {
        return;
    }
    state.home.invite_pending = None;
    state.home.reconnect_join = None;
    state.home.invite_error = None;
    let base_url = client.base_url().to_string();
    let isupport = &state.networks.isupport_by_network;
    let target = match invite_link::parse_invite(&link, &base_url, isupport) {
        Ok(target) => target,
        Err(err) => {
            state.home.invite_error = Some(err.key());
            push_home(state, ui);
            return;
        }
    };
    let pending = invite_link::PendingInvite {
        target,
        token: token.clone(),
        base_url: base_url.clone(),
    };
    state.home.invite_busy = true;
    push_home(state, ui);

    // Every try starts with a fresh read: no attach request without one.
    let access =
        invite_read_access(state, &client, &token, &base_url, &pending.target.network).await;
    let access = match access {
        Ok(access) => access,
        Err(key) => return invite_stop(state, ui, key),
    };
    let joined = invite_joined_channel(state, &pending.target).is_some();
    let mut step = invite_link::plan(access, joined);
    if step == invite_link::InviteStep::Attach {
        let result = client
            .attach_network(&token, &pending.target.network)
            .await
            .inspect_err(|err| {
                persistence::log_line(&format!("invite attach failed: {err:?}"));
            });
        if !invite_session_is(state, &token, &base_url) {
            return;
        }
        let refusal = result
            .as_ref()
            .map(|_| ())
            .map_err(|err| (err.status().map(|status| status.as_u16()), err.code()));
        match invite_link::attach_next(refusal) {
            invite_link::AttachNext::Refused(key) => return invite_stop(state, ui, Some(key)),
            invite_link::AttachNext::Reread => {}
        }
        // Read the trusted state again before anything else.
        let access =
            invite_read_access(state, &client, &token, &base_url, &pending.target.network).await;
        let access = match access {
            Ok(access) => access,
            Err(key) => return invite_stop(state, ui, key),
        };
        let joined = invite_joined_channel(state, &pending.target).is_some();
        step = match invite_link::after_attach_read(access, joined) {
            Ok(step) => step,
            Err(key) => return invite_stop(state, ui, Some(key)),
        };
    }
    state.home.invite_busy = false;
    invite_apply_step(state, ui, pending, step).await;
}

/// Ends an invite with an error. `None` is a session change: no message,
/// and the state of the new session stays as it is.
fn invite_stop(state: &mut WorkerState, ui: &slint::Weak<AppWindow>, key: Option<&'static str>) {
    let Some(key) = key else {
        return;
    };
    state.home.invite_busy = false;
    state.home.invite_error = Some(key);
    push_home(state, ui);
}

/// The user accepted the JOIN question: the only place an invite joins.
async fn invite_join_accept(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let Some(pending) = state.home.invite_pending.take() else {
        return;
    };
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        push_home(state, ui);
        return;
    };
    // A new account or server since the question: nothing is joined.
    if !invite_session_is(state, &pending.token, &pending.base_url) || token != pending.token {
        push_home(state, ui);
        return;
    }
    let target = pending.target;
    state.home.invite_error = None;
    // Parked since the JOIN question: the reconnect needs its own yes.
    if network_needs_reconnect(state, &target.network) {
        return ask_reconnect_join(
            state,
            ui,
            target.network,
            target.channel,
            None,
            JoinOrigin::Invite,
        );
    }
    if let Err(err) = client
        .join_channel(&token, &target.network, &target.channel, None)
        .await
    {
        persistence::log_line(&format!("invite join failed: {err:?}"));
        if invite_session_is(state, &token, &pending.base_url) {
            state.home.invite_error = Some(if err.is_not_registered() {
                NETWORK_CONNECTING
            } else {
                "invite-join-failed"
            });
            push_home(state, ui);
        }
        return;
    }
    if !invite_session_is(state, &token, &pending.base_url) {
        return;
    }
    push_home(state, ui);
    let channel = sidebar_channel_spelling(state, &target.network, &target.channel);
    handle_select_channel(state, ui, target.network, channel).await;
}

/// Converts one already-rendered message into the Slint `ChatLine` model.
/// `timestamp` and `nick` are their own fields rather than folded into
/// `segments` (as they briefly were) so the markup can style/wrap the
/// timestamp as muted text and put just the nick inside a
/// right-click-for-context-menu area, without either catching the mIRC
/// body `Text` elements around them. Every body segment is forced
/// `italic` when the message itself is (join/part/quit/notice/fallback),
/// and every explicit mIRC color run passed through `ensure_legible` for
/// `dark_theme`. Maps `cordiale_core::formatting::ColorSegment`'s
/// abstract `(u8, u8, u8)` into a real `slint::Color` only here — the
/// core crate stays free of any Slint dependency.
/// What a chat line is checked against to count as a mention: the own
/// nick on the open window's network and the /hilight patterns, plus
/// whether mentions are bold (Settings > Display). Read by the line
/// builder like the theme palette.
#[derive(Clone, Default)]
struct MentionContext {
    own_nick: Option<String>,
    patterns: Vec<String>,
}

static MENTION_CONTEXT: std::sync::RwLock<Option<MentionContext>> = std::sync::RwLock::new(None);
static BOLD_MENTIONS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// The mention check for one network: its own nick and the watch patterns.
/// It does not touch the shared context of the open window.
fn mention_context_for(state: &WorkerState, network: &str) -> MentionContext {
    MentionContext {
        own_nick: state.networks.own_nicks.get(network).cloned(),
        patterns: state.prefs.watch_patterns.clone(),
    }
}

/// Points the mention check at the open window's network.
fn refresh_mention_context(state: &WorkerState) {
    let own_nick = state
        .windows
        .current_channel
        .as_ref()
        .and_then(|(network, _)| state.networks.own_nicks.get(network))
        .cloned();
    if let Ok(mut context) = MENTION_CONTEXT.write() {
        *context = Some(MentionContext {
            own_nick,
            patterns: state.prefs.watch_patterns.clone(),
        });
    }
    let channel_context =
        state
            .windows
            .current_channel
            .as_ref()
            .map(|(network, _)| ChannelLinkContext {
                network: network.clone(),
                chantypes: state
                    .networks
                    .isupport_by_network
                    .get(network)
                    .map(|isupport| isupport.chantypes.clone())
                    .unwrap_or_default(),
                channellen: state
                    .networks
                    .isupport_by_network
                    .get(network)
                    .and_then(|isupport| isupport.channellen),
            });
    if let Ok(mut context) = CHANNEL_LINK_CONTEXT.write() {
        *context = channel_context;
    }
}

/// What the chat rows need to turn a channel name into a link: the network
/// of the open window and its channel prefixes and length limit. Read by the
/// line builder and the link lookups, like the mention context.
#[derive(Clone, Default)]
struct ChannelLinkContext {
    network: String,
    chantypes: Vec<String>,
    channellen: Option<u64>,
}

static CHANNEL_LINK_CONTEXT: std::sync::RwLock<Option<ChannelLinkContext>> =
    std::sync::RwLock::new(None);

fn channel_link_context() -> Option<ChannelLinkContext> {
    CHANNEL_LINK_CONTEXT
        .read()
        .ok()
        .and_then(|context| context.clone())
}

/// The start of the internal link of a channel name. It never goes to the
/// URL handler: the click handler reads it first.
const CHANNEL_LINK_PREFIX: &str = "cordiale-channel:";

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let pair = text.get(index + 1..index + 3)?;
            out.push(u8::from_str_radix(pair, 16).ok()?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The internal link of a channel name on a network.
fn channel_link_href(network: &str, channel: &str) -> String {
    format!(
        "{CHANNEL_LINK_PREFIX}{}/{}",
        percent_encode(network),
        percent_encode(channel)
    )
}

/// The network and the channel of an internal channel link, or `None` for
/// any other link.
fn parse_channel_link(href: &str) -> Option<(String, String)> {
    let rest = href.strip_prefix(CHANNEL_LINK_PREFIX)?;
    let (network, channel) = rest.split_once('/')?;
    let (network, channel) = (percent_decode(network)?, percent_decode(channel)?);
    (!network.is_empty() && !channel.is_empty()).then_some((network, channel))
}

/// The links of a row text in order: the URLs, and with `channels` also the
/// channel names of the context's network. Both lists never overlap.
fn row_links(text: &str, channels: Option<&ChannelLinkContext>) -> Vec<cordiale_core::media::Link> {
    let mut links = cordiale_core::media::find_links(text);
    if let Some(context) = channels {
        links.extend(
            cordiale_core::channel_mentions::find_channels(
                text,
                &context.chantypes,
                context.channellen,
            )
            .into_iter()
            .map(|mention| cordiale_core::media::Link {
                href: channel_link_href(&context.network, &mention.name),
                range: mention.range,
            }),
        );
        links.sort_by_key(|link| link.range.start);
    }
    links
}

/// The context for a row that shows channel names as links, or `None`.
fn channel_context_if(enabled: bool) -> Option<ChannelLinkContext> {
    if enabled {
        channel_link_context()
    } else {
        None
    }
}

/// The context a chat row carries for its own channel links: the network it
/// was built for, its channel prefixes and its length limit (0 for none). An
/// empty network means the row has no channel links. A click reads these
/// fields, never the shared context, which can already point at another window.
fn row_channel_context(network: &str, types: &str, len: i32) -> Option<ChannelLinkContext> {
    if network.is_empty() {
        return None;
    }
    Some(ChannelLinkContext {
        network: network.to_string(),
        chantypes: types.chars().map(|ch| ch.to_string()).collect(),
        channellen: u64::try_from(len).ok().filter(|len| *len > 0),
    })
}

fn mention_context() -> MentionContext {
    MENTION_CONTEXT
        .read()
        .ok()
        .and_then(|context| context.clone())
        .unwrap_or_default()
}

/// Cicchetto's mention rule: a line someone else wrote that contains the
/// own nick or a /hilight pattern as a whole word (ASCII word boundaries,
/// case-insensitive), with mIRC formatting ignored.
fn is_mention(text: &str, sender: Option<&str>, context: &MentionContext) -> bool {
    let Some(own) = context.own_nick.as_deref().filter(|own| !own.is_empty()) else {
        return false;
    };
    if sender.is_some_and(|sender| sender.eq_ignore_ascii_case(own)) {
        return false;
    }
    let plain: String = cordiale_core::formatting::parse_mirc_text(text)
        .into_iter()
        .map(|segment| segment.text)
        .collect();
    std::iter::once(own)
        .chain(context.patterns.iter().map(String::as_str))
        .any(|term| contains_word(&plain, term))
}

/// Whether `term` occurs in `body` with no ASCII word character right
/// before or after it.
fn contains_word(body: &str, term: &str) -> bool {
    let term = term.trim();
    if term.is_empty() {
        return false;
    }
    let body_lower = body.to_ascii_lowercase();
    let term_lower = term.to_ascii_lowercase();
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    body_lower.match_indices(&term_lower).any(|(start, found)| {
        let before = body_lower[..start].chars().next_back();
        let after = body_lower[start + found.len()..].chars().next();
        !before.is_some_and(word) && !after.is_some_and(word)
    })
}

/// The mIRC runs of `text`, with `default_color` for text without a color.
fn mirc_runs(
    text: &str,
    dark_theme: bool,
    default_color: (u8, u8, u8),
) -> Vec<(String, (u8, u8, u8), bool)> {
    cordiale_core::formatting::parse_mirc_text(text)
        .into_iter()
        .map(|segment| {
            let color = segment
                .color
                .map_or(default_color, |rgb| ensure_legible(rgb, dark_theme));
            (segment.text, color, segment.bold)
        })
        .collect()
}

/// The runs of a row text. Each user nick of an event line (`nick_spans`) is
/// its own run in the color of that nick in chat. The text around the nicks
/// keeps its own style. A range outside `text` is ignored.
fn event_row_runs(
    text: &str,
    nick_spans: &[std::ops::Range<usize>],
    dark_theme: bool,
    default_color: (u8, u8, u8),
) -> Vec<(String, (u8, u8, u8), bool)> {
    let mut runs = Vec::new();
    let mut last = 0;
    for span in nick_spans {
        let Some(nick) = text.get(span.clone()) else {
            continue;
        };
        if span.start < last || nick.is_empty() {
            continue;
        }
        if span.start > last {
            runs.extend(mirc_runs(
                &text[last..span.start],
                dark_theme,
                default_color,
            ));
        }
        runs.push((nick.to_string(), nick_color(nick, dark_theme), false));
        last = span.end;
    }
    if last == 0 || last < text.len() {
        runs.extend(mirc_runs(&text[last..], dark_theme, default_color));
    }
    runs
}

fn chat_line_from_message(
    message: &RenderedMessage,
    dark_theme: bool,
    nick_prefix: &str,
) -> ChatLine {
    // Event lines (joins, parts, notices...) are italic and never count as
    // mentions, like Cicchetto's privmsg-only rule.
    let mention =
        !message.italic && is_mention(&message.text, message.nick.as_deref(), &mention_context());
    let (nick, nick_color_value) = match &message.nick {
        Some(nick) => {
            let (r, g, b) = nick_color(nick, dark_theme);
            (nick.clone(), slint::Color::from_rgb_u8(r, g, b))
        }
        None => (String::new(), slint::Color::from_rgb_u8(0, 0, 0)),
    };

    let default_color = if dark_theme {
        (255, 255, 255)
    } else {
        (0, 0, 0)
    };
    // A rename row shows its sentence up to the new nick as text; the nick
    // itself is a separate action, so it never passes through the markup.
    let incoming = is_incoming_row(message);
    let (display_text, rename_target) = if incoming {
        ("", "")
    } else {
        rename_row_parts(message)
    };
    // Channel names are links in the text of a sender's chat message, not in
    // event lines.
    let channels = channel_context_if(
        !incoming && rename_target.is_empty() && !message.italic && message.nick.is_some(),
    );
    let channels = channels.as_ref();
    let mut runs = event_row_runs(display_text, &message.nick_spans, dark_theme, default_color);
    for run in &mut runs {
        run.0 = flatten_layout_breaks(&run.0);
    }
    // A decrypted chat message keeps the line breaks the sender typed. Every
    // other row is one IRC line, so a stray break stays a space.
    let keep_breaks =
        !incoming && message_lock_visible(message) && message.text.contains(['\n', '\r']);
    if keep_breaks {
        for run in &mut runs {
            run.0 = run.0.replace("\r\n", "\n").replace('\r', "\n");
        }
        trim_outer_line_breaks(&mut runs);
    }
    add_link_icons(&mut runs);
    let bold_mention = mention && BOLD_MENTIONS.load(std::sync::atomic::Ordering::Relaxed);
    let runs: Vec<(String, (u8, u8, u8), bool)> = runs
        .into_iter()
        .map(|(text, color, bold)| (text, color, bold || bold_mention))
        .collect();
    // One text input has one weight. A row that can be selected in place
    // and mixes bold and plain runs shows all runs in plain weight, so the
    // selection stays under the glyphs. Colors stay.
    let mut runs = runs;
    // Rows with a user menu: a sender's row and a join, part or quit row.
    let has_menu = message.nick.is_some() || message.event_nick.is_some();
    if !incoming
        && rename_target.is_empty()
        && !has_uniform_weight(&runs)
        && (has_menu || row_links(&visible_body_text(&runs), channels).is_empty())
    {
        for run in &mut runs {
            run.2 = false;
        }
    }
    let markdown = if keep_breaks {
        message_markdown_keeping_breaks(&runs, message.italic, channels)
    } else {
        message_markdown_with(&runs, message.italic, channels)
    };
    let body = slint::StyledText::from_markdown(&markdown).unwrap_or_else(|_| {
        let plain: String = runs.iter().map(|run| run.0.as_str()).collect();
        slint::StyledText::from_plain_text(&plain)
    });

    let selectable_body = selectable_body_text_mode(&runs, channels, keep_breaks);
    // A row with links or several colors keeps its styled text and gets a
    // transparent text input over it, so the same text can be selected. The
    // input has one weight, so a mixed-weight row was made plain above. The input
    // takes the clicks: the row reads a click on a link from the cursor, and
    // its menu opens the links too, so a row with links needs a menu.
    let visible_body = visible_body_text(&runs);
    // The input over the styled text maps a click to one wrapped paragraph,
    // so a row with line breaks has no input and keeps its links as links.
    let overlay = selectable_body.is_none()
        && !keep_breaks
        && !incoming
        && rename_target.is_empty()
        && has_uniform_weight(&runs)
        && (has_menu || row_links(&visible_body, channels).is_empty());
    // The styled text shows a line break as a space, so the input does too:
    // a different break would move the glyphs under the selection.
    let overlay_body = if overlay {
        visible_body.replace(['\r', '\n'], " ")
    } else {
        String::new()
    };

    ChatLine {
        selectable: selectable_body.is_some() && !incoming && rename_target.is_empty(),
        selectable_body: selectable_body.unwrap_or_default().into(),
        channel_network: channels
            .map(|context| context.network.clone())
            .unwrap_or_default()
            .into(),
        channel_types: channels
            .map(|context| context.chantypes.concat())
            .unwrap_or_default()
            .into(),
        channel_len: channels
            .and_then(|context| context.channellen)
            .map_or(0, |len| i32::try_from(len).unwrap_or(i32::MAX)),
        overlay_body: overlay_body.into(),
        body_color: runs.first().map_or(
            slint::Color::from_rgb_u8(default_color.0, default_color.1, default_color.2),
            |run| slint::Color::from_rgb_u8(run.1 .0, run.1 .1, run.1 .2),
        ),
        body_bold: runs.first().is_some_and(|run| run.2),
        timestamp: message.timestamp.clone().into(),
        timestamp_color: muted_color(dark_theme),
        nick: nick.into(),
        event_nick: message.event_nick.clone().unwrap_or_default().into(),
        nick_prefix: nick_prefix.into(),
        nick_color: nick_color_value,
        italic: message.italic,
        body,
        reply_body: if incoming {
            String::new().into()
        } else {
            message.text.clone().into()
        },
        reply_id: message
            .message_id
            .map(|id| id.to_string())
            .unwrap_or_default()
            .into(),
        mention,
        rename_target: rename_target.into(),
        encrypted: message_lock_visible(message),
        incoming,
        separator: Default::default(),
        dcc_result: message.dcc_result.clone().unwrap_or_default(),
    }
}

/// Replaces the characters that a text layout reads as a line break, other
/// than LF and CR, with a space: vertical tab, form feed, next line, line
/// separator and paragraph separator. The layout would add an empty line, and
/// so a blank band, to the row. LF and CR are handled by the row builder.
fn flatten_layout_breaks(text: &str) -> String {
    text.replace(
        ['\u{000B}', '\u{000C}', '\u{0085}', '\u{2028}', '\u{2029}'],
        " ",
    )
}

/// Removes the blank lines before the first and after the last visible
/// character of a row. A line break at an end of the text adds an empty line,
/// and so a blank band, to the row. A line that has only spaces counts as
/// blank. Breaks between words stay.
fn trim_outer_line_breaks(runs: &mut Vec<(String, (u8, u8, u8), bool)>) {
    const BLANK: [char; 3] = ['\n', ' ', '\t'];
    while let Some(last) = runs.last_mut() {
        let kept = last.0.trim_end_matches(BLANK).len();
        if kept == 0 || last.0[kept..].contains('\n') {
            last.0.truncate(kept);
        }
        if last.0.is_empty() {
            runs.pop();
        } else {
            break;
        }
    }
    while let Some(first) = runs.first_mut() {
        let blank_len = first.0.len() - first.0.trim_start_matches(BLANK).len();
        if let Some(last_break) = first.0[..blank_len].rfind('\n') {
            first.0 = if blank_len == first.0.len() {
                String::new()
            } else {
                first.0[last_break + 1..].to_string()
            };
        }
        if first.0.is_empty() {
            runs.remove(0);
        } else {
            break;
        }
    }
}

/// The local calendar date of a row, from its original event time. A row
/// with no event time has no known date.
fn message_local_date(message: &RenderedMessage) -> Option<chrono::NaiveDate> {
    message.server_time.and_then(dates::local_date_of_millis)
}

/// The label of the date separator that goes before a row on `date`, given
/// the date of the last visible row above it. There is none for the first
/// row, for a row on the same date, or for a row whose date is unknown.
fn separator_label_between(
    previous: Option<chrono::NaiveDate>,
    date: Option<chrono::NaiveDate>,
) -> Option<String> {
    let (previous, date) = (previous?, date?);
    (previous != date).then(|| dates::separator_label(&date))
}

/// A visual transcript row for a date separator. It is not a message: it has
/// no sender, id, body or time.
fn separator_chat_line(label: &str, dark_theme: bool) -> ChatLine {
    ChatLine {
        separator: label.into(),
        timestamp_color: muted_color(dark_theme),
        ..Default::default()
    }
}

/// The label of the separator that goes before `next`, a row just added
/// after `previous` (the rows above it, in display order). `previous` rows
/// that `hide_presence` hides do not count.
fn separator_label_before(
    previous: &[RenderedMessage],
    next: &RenderedMessage,
    hide_presence: bool,
) -> Option<String> {
    let above = previous
        .iter()
        .rev()
        .filter(|message| !(hide_presence && message.presence_noise))
        .find_map(message_local_date);
    separator_label_between(above, message_local_date(next))
}

/// How many rows the pane shows for `messages`: the visible messages and
/// the date separators between them.
fn chat_display_row_count(messages: &[RenderedMessage], hide_presence: bool) -> usize {
    let dates = messages
        .iter()
        .filter(|message| !(hide_presence && message.presence_noise))
        .map(message_local_date);
    let flags = date_separator_flags(dates);
    flags.len() + flags.iter().filter(|flag| **flag).count()
}

/// For each row, in display order, whether a date separator goes before it.
/// This is the one rule for every caller. A row with an unknown date never
/// changes the last known date.
fn date_separator_flags(dates: impl IntoIterator<Item = Option<chrono::NaiveDate>>) -> Vec<bool> {
    let mut above = None;
    dates
        .into_iter()
        .map(|date| {
            let flag = above.zip(date).is_some_and(|(above, date)| above != date);
            if date.is_some() {
                above = date;
            }
            flag
        })
        .collect()
}

/// Puts the icon of each link in front of it in the runs. The links are
/// found in the text of all runs together, so a format code inside a URL
/// does not split it. Each icon goes into the run that holds the start of
/// its word. The styled text, the selection overlay and the link lookups
/// all read the runs, so they all show and measure the same text. Hidden
/// markup is dropped first, as every reader of the runs does.
fn add_link_icons(runs: &mut [(String, (u8, u8, u8), bool)]) {
    for run in runs.iter_mut() {
        run.0.retain(|ch| ch != slint_markdown_placeholder());
    }
    let joined = visible_body_text(runs);
    let insertions = cordiale_core::media::link_icon_insertions(&joined);
    for (offset, icon) in insertions.into_iter().rev() {
        let mut start = 0;
        for run in runs.iter_mut() {
            if offset < start + run.0.len() {
                run.0.insert_str(offset - start, &format!("{icon} "));
                break;
            }
            start += run.0.len();
        }
    }
}

/// The visible text of a row that a plain text input can show without
/// losing anything: no link and one color and weight for every run. Other
/// rows keep the styled text. Hidden markup never enters the text, and the
/// links are found in the visible text, not in the text with format codes.
#[cfg(test)]
fn selectable_body_text(runs: &[(String, (u8, u8, u8), bool)]) -> Option<String> {
    selectable_body_text_with(runs, None)
}

/// As `selectable_body_text`; with `channels` a channel name is a link too.
#[cfg(test)]
fn selectable_body_text_with(
    runs: &[(String, (u8, u8, u8), bool)],
    channels: Option<&ChannelLinkContext>,
) -> Option<String> {
    selectable_body_text_mode(runs, channels, false)
}

/// As `selectable_body_text_with`; with `keep_breaks` a line break stays a
/// line break instead of a space.
fn selectable_body_text_mode(
    runs: &[(String, (u8, u8, u8), bool)],
    channels: Option<&ChannelLinkContext>,
    keep_breaks: bool,
) -> Option<String> {
    let first = runs.first()?;
    if runs.iter().any(|run| run.1 != first.1 || run.2 != first.2) {
        return None;
    }
    let visible = visible_body_text(runs);
    if !row_links(&visible, channels).is_empty() {
        return None;
    }
    if keep_breaks {
        return Some(visible);
    }
    // Otherwise a line break is shown as a space, like the styled text does:
    // a break in the input would add a line and a blank band to the row.
    Some(visible.replace(['\r', '\n'], " "))
}

/// The text of all runs of a row as the user sees it. Hidden markup never
/// enters the text.
fn visible_body_text(runs: &[(String, (u8, u8, u8), bool)]) -> String {
    runs.iter()
        .flat_map(|run| run.0.chars())
        .filter(|ch| *ch != slint_markdown_placeholder())
        .collect()
}

/// Whether every run of a non-empty row has the same weight, so one text
/// input has the same glyph widths as the styled text.
fn has_uniform_weight(runs: &[(String, (u8, u8, u8), bool)]) -> bool {
    runs.first()
        .is_some_and(|first| runs.iter().all(|run| run.2 == first.2))
}

/// The link of a row text at a position in the order of the links, or an
/// empty string when the text has no such link. The row menu opens it.
#[cfg(test)]
fn nth_link(text: &str, index: i32) -> String {
    usize::try_from(index)
        .ok()
        .and_then(|index| {
            cordiale_core::media::find_links(text)
                .into_iter()
                .nth(index)
        })
        .map(|link| link.href)
        .unwrap_or_default()
}

/// The link under a text cursor at a byte offset of a row text, or an empty
/// string. A click puts the cursor on the nearest glyph edge, so only an
/// offset inside the link counts: the two edges also belong to the text
/// around the link.
#[cfg(test)]
fn link_at_offset(text: &str, offset: i32) -> String {
    link_at_offset_in(text, offset, None)
}

/// As `link_at_offset`; with `channels` a channel name is a link too.
fn link_at_offset_in(text: &str, offset: i32, channels: Option<&ChannelLinkContext>) -> String {
    let Ok(offset) = usize::try_from(offset) else {
        return String::new();
    };
    row_links(text, channels)
        .into_iter()
        .find(|link| link.range.start < offset && offset < link.range.end)
        .map(|link| link.href)
        .unwrap_or_default()
}

/// All links of a row text, in order. The link picker of the row menu lists
/// them.
#[cfg(test)]
fn all_links(text: &str) -> Vec<String> {
    all_row_links(text, None)
}

/// As `all_links`; with `channels` the channel names are listed too.
fn all_row_links(text: &str, channels: Option<&ChannelLinkContext>) -> Vec<String> {
    row_links(text, channels)
        .into_iter()
        .map(|link| link.href)
        .collect()
}

/// The marker text of the progress row of a multi-frame E2E message on its
/// way. A NUL byte cannot come over IRC, and a decrypted row is always
/// `encrypted`, so no peer text is read as this row.
const INCOMING_ROW_TEXT: &str = "\u{0}e2e-incoming";

/// Whether a row is the progress row of a multi-frame E2E message. It has no
/// content: the window shows its own translated sentence.
fn is_incoming_row(message: &RenderedMessage) -> bool {
    message.text == INCOMING_ROW_TEXT && message.italic && !message.encrypted
}

/// Whether a row shows the E2E lock: only an ordinary chat message that was
/// encrypted. System and service rows (italic or without a nick) never do.
fn message_lock_visible(message: &RenderedMessage) -> bool {
    message.encrypted && !message.italic && message.nick.is_some()
}

/// The text a row shows as ordinary text, and the new nick of its rename
/// action (empty for none). The action exists only when the row text ends
/// with the structured nick, so the plain line stays complete without it.
fn rename_row_parts(message: &RenderedMessage) -> (&str, &str) {
    let Some(target) = message.rename_to.as_deref() else {
        return (&message.text, "");
    };
    match message.text.strip_suffix(target) {
        Some(head) if head.ends_with(' ') => (head.trim_end(), target),
        _ => (&message.text, ""),
    }
}

/// A message's mIRC runs as Slint styled-text markup, so a line with
/// several colors wraps as one paragraph. Every run gets an explicit
/// `<font color>` (the default color too): emphasis markers then always sit
/// next to a tag bracket, where CommonMark reliably opens and closes them.
/// A link sits outside the tag, so the run color never hides the link color.
/// Text is backslash-escaped, so nothing a user typed becomes markup.
#[cfg(test)]
fn message_markdown(runs: &[(String, (u8, u8, u8), bool)], italic: bool) -> String {
    message_markdown_with(runs, italic, None)
}

/// As `message_markdown`; with `channels` a channel name is a link too.
fn message_markdown_with(
    runs: &[(String, (u8, u8, u8), bool)],
    italic: bool,
    channels: Option<&ChannelLinkContext>,
) -> String {
    let mut markdown = String::new();
    for (text, (r, g, b), bold) in runs {
        let text: String = text
            .chars()
            .filter(|ch| *ch != slint_markdown_placeholder())
            .collect();
        if text.is_empty() {
            continue;
        }
        let marker = match (*bold, italic) {
            (true, true) => "***",
            (true, false) => "**",
            (false, true) => "*",
            (false, false) => "",
        };
        let font_open = format!("<font color=\"#{r:02x}{g:02x}{b:02x}\">");
        let (leading, core, trailing) = split_padding(&text);
        let links = if core.is_empty() {
            Vec::new()
        } else {
            row_links(core, channels)
        };
        // The text before, between and after the links keeps the run color.
        let mut last = 0;
        let mut before = leading.to_string();
        for link in links {
            before.push_str(&core[last..link.range.start]);
            push_colored_text(&mut markdown, &font_open, &before, marker);
            before.clear();
            markdown.push_str(marker);
            if link.href.starts_with(CHANNEL_LINK_PREFIX) {
                markdown.push('[');
                markdown.push_str(&escape_markdown(&core[link.range.clone()]));
                markdown.push_str("](<");
                markdown.push_str(&escape_markdown_destination(&link.href));
                markdown.push_str(">)");
            } else {
                markdown.push_str(&linked_markdown(&core[link.range.clone()]));
            }
            markdown.push_str(marker);
            last = link.range.end;
        }
        before.push_str(&core[last..]);
        before.push_str(trailing);
        push_colored_text(&mut markdown, &font_open, &before, marker);
    }
    markdown
}

/// As `message_markdown_with`, but a line break (LF) in the runs becomes a
/// hard break of the paragraph. Each line has its own tags, so a color never
/// spans a break.
fn message_markdown_keeping_breaks(
    runs: &[(String, (u8, u8, u8), bool)],
    italic: bool,
    channels: Option<&ChannelLinkContext>,
) -> String {
    let mut lines = vec![Vec::new()];
    for (text, color, bold) in runs {
        for (index, piece) in text.split('\n').enumerate() {
            if index > 0 {
                lines.push(Vec::new());
            }
            if let Some(line) = lines.last_mut() {
                line.push((piece.to_string(), *color, *bold));
            }
        }
    }
    lines
        .iter()
        .map(|line| message_markdown_with(line, italic, channels))
        .collect::<Vec<_>>()
        .join("\\\n")
}

/// A text as its spaces before, its core and its spaces after. The three
/// parts always add up to the text, also for a text of spaces only.
fn split_padding(text: &str) -> (&str, &str, &str) {
    let rest = text.trim_start();
    let leading = &text[..text.len() - rest.len()];
    let core = rest.trim_end();
    (leading, core, &rest[core.len()..])
}

/// Escaped text with no link, in a `<font>` tag. The emphasis marker stays
/// off the spaces at both ends, where CommonMark would not open it.
fn push_colored_text(markdown: &mut String, font_open: &str, text: &str, marker: &str) {
    if text.is_empty() {
        return;
    }
    let (leading, core, trailing) = split_padding(text);
    markdown.push_str(font_open);
    markdown.push_str(&escape_markdown(leading));
    if !core.is_empty() {
        markdown.push_str(marker);
        markdown.push_str(&escape_markdown(core));
        markdown.push_str(marker);
    }
    markdown.push_str(&escape_markdown(trailing));
    markdown.push_str("</font>");
}

/// Escape a whole topic as one paragraph and link only validated web URLs.
/// Keeping the paragraph in one StyledText item lets the renderer apply the
/// Unicode bidirectional algorithm across words, spaces, punctuation and URLs.
#[cfg(test)]
fn topic_markdown(topic: &str) -> String {
    topic_markdown_with_state(topic, -1, None, false)
}

const DIRECTORY_ROW_ACTION_HREF: &str = "cordiale-internal:activate-directory-row";

fn topic_markdown_with_state(
    topic: &str,
    focused_link_index: i32,
    row_action_text_color: Option<slint::Color>,
    activate_row_on_plain_click: bool,
) -> String {
    let mut markdown = String::new();
    let mut last = 0;
    let row_action_text_color = if activate_row_on_plain_click {
        row_action_text_color
    } else {
        None
    };
    let mut focused_index = 0;
    for link in cordiale_core::media::find_links(topic) {
        let Ok(url) = cordiale_core::media::validated_url(&link.href) else {
            continue;
        };
        if link.range.start < last || link.range.end > topic.len() {
            continue;
        }
        append_topic_text(
            &mut markdown,
            &topic[last..link.range.start],
            row_action_text_color,
        );
        let focused = focused_index == focused_link_index;
        if focused {
            markdown.push_str("<u>**");
        }
        markdown.push('[');
        markdown.push_str(&escape_topic_text(&topic[link.range.clone()]));
        markdown.push_str("](<");
        markdown.push_str(&escape_markdown_destination(url.as_str()));
        markdown.push_str(">)");
        if focused {
            markdown.push_str("**</u>");
        }
        focused_index += 1;
        last = link.range.end;
    }
    append_topic_text(&mut markdown, &topic[last..], row_action_text_color);
    markdown
}

fn topic_styled_text_with_state(
    topic: &str,
    focused_link_index: i32,
    row_action_text_color: slint::Color,
    activate_row_on_plain_click: bool,
) -> slint::StyledText {
    let markdown = topic_markdown_with_state(
        topic,
        focused_link_index,
        Some(row_action_text_color),
        activate_row_on_plain_click,
    );
    slint::StyledText::from_markdown(&markdown)
        .unwrap_or_else(|_| slint::StyledText::from_plain_text(topic))
}

fn append_topic_text(
    markdown: &mut String,
    text: &str,
    row_action_text_color: Option<slint::Color>,
) {
    if text.is_empty() {
        return;
    }

    if let Some(color) = row_action_text_color {
        markdown.push_str(&format!(
            "<font color=\"#{:02x}{:02x}{:02x}\">[",
            color.red(),
            color.green(),
            color.blue()
        ));
    }
    markdown.push_str(&escape_topic_text(text));
    if text.chars().last().is_some_and(char::is_whitespace) {
        // Keep the width of spaces before the next Markdown span. The word
        // joiner is invisible but prevents the text renderer from trimming
        // trailing spaces from this span.
        markdown.push('\u{2060}');
    }
    if row_action_text_color.is_some() {
        markdown.push_str("](<");
        markdown.push_str(DIRECTORY_ROW_ACTION_HREF);
        markdown.push_str(">)</font>");
    }
}

fn escape_topic_text(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            // Character references preserve whitespace without allowing a
            // leading indent to become a Markdown code block or trimming it
            // from the start or end of a link label.
            ' ' => escaped.push_str("&#32;"),
            '\t' => escaped.push_str("&#9;"),
            '\r' | '\n' => escaped.push_str("&#32;"),
            _ => escaped.push_str(&escape_markdown(&ch.to_string())),
        }
    }
    escaped
}

fn topic_link_targets(topic: &str) -> Vec<slint::SharedString> {
    cordiale_core::media::find_links(topic)
        .into_iter()
        .filter_map(|link| cordiale_core::media::validated_url(&link.href).ok())
        .map(|url| url.as_str().into())
        .collect()
}

// Markdown decodes character references and backslash escapes in link
// destinations. Escape both characters so the parsed href stays unchanged.
fn escape_markdown_destination(destination: &str) -> String {
    destination.replace('\\', "\\\\").replace('&', "&amp;")
}

/// Escaped text with its links as markdown links, which the chat's
/// `StyledText` draws in the link color and reports when clicked.
fn linked_markdown(text: &str) -> String {
    let mut markdown = String::new();
    let mut last = 0;
    for link in cordiale_core::media::find_links(text) {
        markdown.push_str(&escape_markdown(&text[last..link.range.start]));
        markdown.push('[');
        markdown.push_str(&escape_markdown(&text[link.range.clone()]));
        markdown.push_str("](<");
        markdown.push_str(&escape_markdown_destination(&link.href));
        markdown.push_str(">)");
        last = link.range.end;
    }
    markdown.push_str(&escape_markdown(&text[last..]));
    markdown
}

/// Asks the system to open an http(s) URL in the browser. The browser gets
/// the validated, normalised URL rather than `href` itself; anything else is
/// refused and only logged (without the link, which may hold a token).
fn open_in_browser(href: &str) {
    let url = match cordiale_core::media::validated_url(href) {
        Ok(url) => url,
        Err(refusal) => {
            persistence::log_line(&format!("browser not opened: {refusal}"));
            return;
        }
    };
    let mut command = if cfg!(target_os = "windows") {
        let mut command = std::process::Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    } else {
        std::process::Command::new("xdg-open")
    };
    if let Err(err) = command.arg(url.as_str()).spawn() {
        persistence::log_line(&format!("browser not opened: {err}"));
    }
}

/// Opens a folder in the system's file manager, creating it first if it
/// doesn't exist yet.
fn open_folder(dir: &std::path::Path) -> bool {
    if let Err(err) = std::fs::create_dir_all(dir) {
        persistence::log_line(&format!("folder not created: {err}"));
        return false;
    }
    let mut command = if cfg!(target_os = "windows") {
        std::process::Command::new("explorer")
    } else {
        std::process::Command::new("xdg-open")
    };
    if let Err(err) = command.arg(dir).spawn() {
        persistence::log_line(&format!("folder not opened: {err}"));
        return false;
    }
    true
}

/// A clicked link that isn't opened: the viewer says so, as it does for a
/// file that couldn't be shown. The link itself is not logged.
fn link_refused(ui: &slint::Weak<AppWindow>, refusal: cordiale_core::media::LinkRefusal) {
    persistence::log_line(&format!("link not opened: {refusal}"));
    let reason = refusal.to_string();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        release_media_viewer(&ui);
        ui.set_media_error(reason.into());
        ui.set_media_kind("failed".into());
        ui.set_media_audio_note("".into());
        ui.set_media_audio_note_detail("".into());
        ui.set_media_zoom(false);
        ui.set_media_open(true);
    });
}

/// A clicked chat link, already validated and normalised: images, video,
/// sound and text uploads (and https media elsewhere) open in the viewer,
/// like Cicchetto; anything else in the browser. A link that names no media
/// file is asked what it is (its Content-Type and file name) before it goes
/// to the browser, so a redirect to a video opens in the viewer and never
/// starts a download. Grappa files are read with the session; other hosts
/// without any credential.
fn open_link(state: &WorkerState, ui: &slint::Weak<AppWindow>, href: String) {
    use cordiale_core::media::{self, LinkTarget};
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        open_in_browser(&href);
        return;
    };
    let target = media::link_target(&href, client.base_url());
    let ui = ui.clone();
    // Taken before the probe starts: a newer link, a close of the viewer or a
    // logout makes it stale, and then the late answer is dropped.
    let link = media_player::link_ticket();
    tokio::spawn(async move {
        let (target, hint) = if target == LinkTarget::Browser {
            let on_grappa =
                href.starts_with(&format!("{}/", client.base_url().trim_end_matches('/')));
            let web = href.starts_with("http://") || href.starts_with("https://");
            let head = if web && !on_grappa {
                media::probe_public(&href).await
            } else {
                media::ResponseHead::default()
            };
            let hint = head
                .disposition
                .as_deref()
                .and_then(media::disposition_file_name)
                .and_then(|name| {
                    name.rsplit_once('.')
                        .map(|(_, ext)| ext.to_ascii_lowercase())
                })
                .filter(|ext| media::target_for_extension(ext) != LinkTarget::Browser);
            (
                media::response_target(
                    &href,
                    client.base_url(),
                    head.content_type.as_deref(),
                    head.disposition.as_deref(),
                ),
                hint,
            )
        } else {
            (target, None)
        };
        if target == LinkTarget::Browser {
            let _ = ui.upgrade_in_event_loop(move |ui| {
                if media_player::link_allowed(link, ui.get_screen().as_str()) {
                    open_in_browser(&href);
                }
            });
            return;
        }
        show_media(client, token, ui, href, target, hint, link).await;
    });
}

/// Opens the viewer on `href` and fills it when the file has arrived.
async fn show_media(
    client: cordiale_core::client::GrappaClient,
    token: String,
    ui: slint::Weak<AppWindow>,
    href: String,
    target: cordiale_core::media::LinkTarget,
    hint: Option<String>,
    link: u64,
) {
    use cordiale_core::media::{self, FetchError, LinkTarget};
    let title = href
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .to_string();
    let url = href.clone();
    // The viewer count when this file opens. A close or another file changes
    // the count, and the download that comes after it is then dropped.
    // It stays at the maximum when the link is stale, so the download that
    // comes after is dropped.
    let ticket = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
    let opened = Arc::clone(&ticket);
    let _ = ui.upgrade_in_event_loop(move |ui| {
        if !media_player::link_allowed(link, ui.get_screen().as_str()) {
            return;
        }
        release_media_viewer(&ui);
        opened.store(
            media_player::current(),
            std::sync::atomic::Ordering::Relaxed,
        );
        ui.set_media_url(url.into());
        ui.set_media_title(title.into());
        ui.set_media_kind("loading".into());
        ui.set_media_audio_note("".into());
        ui.set_media_audio_note_detail("".into());
        ui.set_media_playing(false);
        ui.set_media_zoom(false);
        ui.set_media_open(true);
    });
    {
        let on_grappa = href.starts_with(&format!("{}/", client.base_url().trim_end_matches('/')));
        let text = target == LinkTarget::Text;
        let limit = match target {
            LinkTarget::Text => media::MAX_TEXT_BYTES,
            LinkTarget::Audio(_) | LinkTarget::Video => media::MAX_MEDIA_BYTES,
            _ => media::MAX_IMAGE_BYTES,
        };
        let fetched = if on_grappa {
            client
                .fetch_server_file(&token, &href, limit, text)
                .await
                .map_err(|err| match err {
                    GrappaClientError::TooLarge { .. } => FetchError::TooLarge,
                    err => match err.status().map(|status| status.as_u16()) {
                        Some(404 | 410) => FetchError::Gone,
                        _ => FetchError::Failed(format!("{err:?}")),
                    },
                })
        } else {
            media::fetch_public(&href, limit, text).await
        };
        let outcome = fetched.map(|(bytes, content_type, cut)| {
            media_content_with(
                target,
                &href,
                hint.as_deref(),
                bytes,
                content_type.as_deref(),
                cut,
            )
        });
        let _ = ui.upgrade_in_event_loop(move |ui| {
            let stale = !ui.get_media_open()
                || ui.get_media_url().as_str() != href
                || media_player::current() != ticket.load(std::sync::atomic::Ordering::Relaxed);
            if stale {
                if let Ok(MediaContent::Image(path, ..)) = &outcome {
                    temp_files::discard(path);
                }
                return;
            }
            match outcome {
                Ok(MediaContent::Pixels {
                    width,
                    height,
                    rgba,
                    extension,
                    bytes,
                }) => {
                    let buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(
                        &rgba, width, height,
                    );
                    media_save::remember(&extension, bytes);
                    ui.set_media_image(slint::Image::from_rgba8(buffer));
                    ui.set_media_kind("image".into());
                }
                Ok(MediaContent::Animated(frames, extension, bytes)) => {
                    media_save::remember(&extension, bytes);
                    raster_image::start(&ui.as_weak(), frames);
                    ui.set_media_kind("image".into());
                }
                Ok(MediaContent::Player(bytes, extension)) => {
                    // The sound or the video plays from memory; Download
                    // gets the same bytes.
                    let bytes: Arc<[u8]> = Arc::from(bytes);
                    media_save::remember(&extension, Arc::clone(&bytes));
                    let generation = media_player::begin();
                    media_player::shared(&ui.as_weak()).open(bytes, &extension, generation);
                }
                Ok(MediaContent::Image(path, extension, bytes)) => {
                    let loaded = slint::Image::load_from_path(&path);
                    temp_files::discard(&path);
                    match loaded {
                        Ok(image) => {
                            media_save::remember(&extension, bytes);
                            ui.set_media_image(image);
                            ui.set_media_kind("image".into());
                        }
                        Err(_) => {
                            ui.set_media_error("unsupported image".into());
                            ui.set_media_kind("failed".into());
                        }
                    }
                }
                Ok(MediaContent::Text(body, cut)) => {
                    ui.set_media_text(body.into());
                    ui.set_media_truncated(cut);
                    ui.set_media_kind("text".into());
                }
                Ok(MediaContent::Failed(reason)) => {
                    ui.set_media_error(reason.into());
                    ui.set_media_kind("failed".into());
                }
                Err(FetchError::Gone) => ui.set_media_kind("gone".into()),
                Err(FetchError::TooLarge) => {
                    ui.set_media_error("too large".into());
                    ui.set_media_kind("failed".into());
                }
                Err(FetchError::Failed(reason)) => {
                    persistence::log_line(&format!("media fetch failed: {reason}"));
                    ui.set_media_error(reason.into());
                    ui.set_media_kind("failed".into());
                }
            }
        });
    }
}

/// What the viewer shows once a file is downloaded.
enum MediaContent {
    /// The temporary file, the file type and the bytes for Download.
    Image(std::path::PathBuf, String, Vec<u8>),
    /// A picture that Cordiale decoded itself (SVG, ICO): the pixels, the
    /// file type and the bytes for Download.
    Pixels {
        width: u32,
        height: u32,
        rgba: Vec<u8>,
        extension: String,
        bytes: Vec<u8>,
    },
    /// An animated GIF or APNG: the frames, the file type and the bytes.
    Animated(Vec<raster_image::Frame>, String, Vec<u8>),
    /// A video or a sound: the bytes and the file type.
    Player(Vec<u8>, String),
    /// The text, and whether it was cut at the size limit.
    Text(String, bool),
    Failed(String),
}

/// The file type of the end of a link, without a query or a fragment.
fn link_extension(href: &str) -> Option<String> {
    let path = href.split(['?', '#']).next().unwrap_or_default();
    let name = path.rsplit('/').next().unwrap_or_default();
    name.rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .filter(|extension| !extension.is_empty() && extension.len() <= 5)
}

/// Decides what a downloaded file is and prepares it for the viewer, with no
/// file type from the response headers.
#[cfg(test)]
fn media_content(
    target: cordiale_core::media::LinkTarget,
    href: &str,
    bytes: Vec<u8>,
    content_type: Option<&str>,
    cut: bool,
) -> MediaContent {
    media_content_with(target, href, None, bytes, content_type, cut)
}

/// Decides what a downloaded file is and prepares it for the viewer. The
/// Content-Type of the response wins over the end of the link. `hint` is the
/// file type from the Content-Disposition name, used last.
fn media_content_with(
    target: cordiale_core::media::LinkTarget,
    href: &str,
    hint: Option<&str>,
    bytes: Vec<u8>,
    content_type: Option<&str>,
    cut: bool,
) -> MediaContent {
    use cordiale_core::media::{self, LinkTarget};
    if target == LinkTarget::Text {
        return MediaContent::Text(String::from_utf8_lossy(&bytes).into_owned(), cut);
    }
    let extension = content_type
        .and_then(media::extension_for_content_type)
        .map(str::to_string)
        .or_else(|| link_extension(href))
        .or_else(|| hint.map(str::to_string))
        .unwrap_or_else(|| match target {
            LinkTarget::Video => "mp4".to_string(),
            _ => "png".to_string(),
        });
    match media::target_for_extension(&extension) {
        LinkTarget::Video | LinkTarget::Audio(_) => MediaContent::Player(bytes, extension),
        LinkTarget::Image => match extension.as_str() {
            "svg" => match svg_image::render(&bytes) {
                Some(drawing) => MediaContent::Pixels {
                    width: drawing.width,
                    height: drawing.height,
                    rgba: drawing.rgba,
                    extension,
                    bytes,
                },
                None => MediaContent::Failed("unsupported image".to_string()),
            },
            "ico" => match raster_image::ico(&bytes) {
                Some((width, height, rgba)) => MediaContent::Pixels {
                    width,
                    height,
                    rgba,
                    extension,
                    bytes,
                },
                None => MediaContent::Failed("unsupported image".to_string()),
            },
            "avif" => match avif_image::decode(&bytes) {
                Some(picture) => MediaContent::Pixels {
                    width: picture.width,
                    height: picture.height,
                    rgba: picture.rgba,
                    extension,
                    bytes,
                },
                None => MediaContent::Failed("unsupported image".to_string()),
            },
            _ => match raster_image::animation(&bytes, &extension) {
                Some(frames) => MediaContent::Animated(frames, extension, bytes),
                None => {
                    match temp_files::write_private("media", &format!(".{extension}"), &bytes) {
                        Ok(path) => MediaContent::Image(path, extension, bytes),
                        Err(err) => MediaContent::Failed(err.to_string()),
                    }
                }
            },
        },
        _ => MediaContent::Failed("unsupported file type".to_string()),
    }
}

/// Slint's `@markdown` interpolation placeholder, never valid in chat text.
fn slint_markdown_placeholder() -> char {
    '\u{e541}'
}

/// Escapes every ASCII punctuation character (CommonMark allows a
/// backslash before any of them). IRC lines have no line breaks; a stray
/// one becomes a space so the body stays one paragraph.
fn escape_markdown(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch == '\n' || ch == '\r' {
            escaped.push(' ');
            continue;
        }
        if ch.is_ascii_punctuation() {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

fn chat_lines_model(messages: &[RenderedMessage], dark_theme: bool) -> Vec<ChatLine> {
    chat_lines_model_with_roster(
        messages,
        dark_theme,
        &[],
        cordiale_core::isupport::CaseMapping::Rfc1459,
        false,
    )
}

fn member_prefix_for_nick<'a>(
    members: &'a [MemberEntry],
    nick: &str,
    casemapping: cordiale_core::isupport::CaseMapping,
) -> &'a str {
    members
        .iter()
        .find(|(member_nick, _)| casemapping.nick_eq(member_nick, nick))
        .map(|(_, prefix)| highest_prefix(prefix))
        .unwrap_or("")
}

/// `hide_presence` leaves the Denoise lines out of the model only: they stay
/// in `messages`, so turning Denoise off rebuilds the model with them back.
fn chat_lines_model_with_roster(
    messages: &[RenderedMessage],
    dark_theme: bool,
    members: &[MemberEntry],
    casemapping: cordiale_core::isupport::CaseMapping,
    hide_presence: bool,
) -> Vec<ChatLine> {
    let visible: Vec<&RenderedMessage> = messages
        .iter()
        .filter(|message| !(hide_presence && message.presence_noise))
        .collect();
    let flags = date_separator_flags(visible.iter().map(|message| message_local_date(message)));
    let mut lines = Vec::with_capacity(visible.len() + flags.len());
    for (message, separator) in visible.into_iter().zip(flags) {
        if let Some(date) = message_local_date(message).filter(|_| separator) {
            lines.push(separator_chat_line(
                &dates::separator_label(&date),
                dark_theme,
            ));
        }
        let prefix = message
            .nick
            .as_deref()
            .map(|nick| member_prefix_for_nick(members, nick, casemapping))
            .unwrap_or("");
        lines.push(chat_line_from_message(message, dark_theme, prefix));
    }
    lines
}

/// Runs `mutate` against the chat pane's persistent row model, installing
/// one on `chat-lines` first if it isn't a `VecModel` yet (only true before
/// the very first render). See `show_chat_lines` for why the model is kept
/// around instead of being replaced on every update.
fn with_chat_lines_model(ui: &AppWindow, mutate: impl FnOnce(&slint::VecModel<ChatLine>)) {
    use slint::Model as _;
    if let Some(model) = ui
        .get_chat_lines()
        .as_any()
        .downcast_ref::<slint::VecModel<ChatLine>>()
    {
        mutate(model);
        return;
    }
    let model = Rc::new(slint::VecModel::from(Vec::<ChatLine>::new()));
    mutate(&model);
    ui.set_chat_lines(model.into());
}

/// Replaces the chat pane's contents in place: a window switch, a history
/// page, an edit/redaction re-render, a theme change... Every one of these
/// call sites used to hand `chat-lines` a brand-new model object
/// (`ui.set_chat_lines(Rc::new(VecModel::from(model)).into())`), which made
/// the `ListView` throw away its whole layout estimate on every update —
/// Slint's `ListView` re-estimates its scrolled content height from the
/// average height of the rows it currently has instantiated
/// (`internal/core/model/repeater.rs`, `update_visible_instances`), and
/// swapping in a new model resets that estimate from scratch instead of
/// just the rows. Reusing the same `VecModel` (`set_vec` fires a gentler
/// "reset" notification that keeps the estimate) is what lets
/// `appwindow.slint`'s `chat-list.follow-bottom` logic hold the view
/// steady instead of jumping (GitHub issue #89).
fn show_chat_lines(ui: &AppWindow, mut lines: Vec<ChatLine>) {
    layout_trace::invalidate_chat_rows();
    for line in &mut lines {
        dcc_result::localize(ui, line);
    }
    with_chat_lines_model(ui, |model| model.set_vec(lines));
}

fn network_casemapping(state: &WorkerState, network: &str) -> cordiale_core::isupport::CaseMapping {
    state
        .networks
        .isupport_by_network
        .get(network)
        .map(|isupport| isupport.casemapping)
        .unwrap_or(cordiale_core::isupport::CaseMapping::Rfc1459)
}

/// The shortest channel or query row label, as displayed. The Slint probe
/// measures it to set the sidebar's minimum width. Network rows do not
/// count: they elide a long text. Rows are compared by display width (wide
/// characters count twice, joiners and combining marks add nothing); the
/// probe then measures the real text. Each row includes the bullet of the
/// open row, the widest form it can take. On equal widths the first row
/// stays. Without rows the label is empty.
fn sidebar_shortest_label(groups: &[NetworkGroup]) -> String {
    use unicode_width::UnicodeWidthStr as _;

    let mut shortest = String::new();
    for (index, row) in sidebar_row_labels(groups).into_iter().enumerate() {
        if index == 0 || row.width() < shortest.width() {
            shortest = row;
        }
    }
    shortest
}

/// The displayed label of every channel and query row, with the bullet. The
/// Slint probe measures all of them with the real font and takes the widest,
/// to fit the sidebar width to the rows.
fn sidebar_row_labels(groups: &[NetworkGroup]) -> Vec<String> {
    use slint::Model as _;

    let mut rows: Vec<String> = Vec::new();
    for group in groups {
        for entry in group.channels.iter() {
            let invited = if entry.invited { "🔔 " } else { "" };
            rows.push(format!("● {invited}{}{}", entry.label, entry.mention_badge));
        }
        for query in group.queries.iter() {
            rows.push(format!("● ↳ {}{}", query.label, query.mention_badge));
        }
    }
    rows
}

/// Sets the sidebar probe texts from the row labels.
fn set_sidebar_probes(ui: &AppWindow, groups: &[NetworkGroup]) {
    ui.set_sidebar_shortest_label(sidebar_shortest_label(groups).into());
    let rows: Vec<slint::SharedString> = sidebar_row_labels(groups)
        .into_iter()
        .map(Into::into)
        .collect();
    ui.set_sidebar_row_labels(Rc::new(slint::VecModel::from(rows)).into());
}

/// Column widths of the connected screen, in logical pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
struct FittedColumns {
    sidebar: f32,
    members: f32,
}

/// Fits the sidebar and member columns into the window. Both stay at or
/// above their minimum; the sidebar stays at or below `sidebar_max`. When
/// the two do not leave `reserved` (the chat minimum plus the fixed layout
/// width) free, the member column gives way first, then the sidebar. A
/// window too narrow for the minimums keeps them.
fn fit_columns(
    window: f32,
    sidebar: f32,
    members: f32,
    sidebar_min: f32,
    members_min: f32,
    reserved: f32,
    sidebar_max: f32,
) -> FittedColumns {
    let sidebar_max = sidebar_max.max(sidebar_min);
    let mut sidebar = sidebar.clamp(sidebar_min, sidebar_max);
    let mut members = members.max(members_min);
    if window > 0.0 {
        let mut excess = sidebar + members - (window - reserved);
        if excess > 0.0 {
            let cut = excess.min(members - members_min);
            members -= cut;
            excess -= cut;
        }
        if excess > 0.0 {
            sidebar -= excess.min(sidebar - sidebar_min);
        }
    }
    FittedColumns { sidebar, members }
}

/// A run of `n` characters as long as the average member label as shown in
/// the member column (`[@] nick` when the member has a role), rounded up;
/// empty without members. The Slint probe measures it for the column's
/// minimum width.
fn members_average_probe(rows: &[MemberRow]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let total: usize = rows
        .iter()
        .map(|row| {
            let name = row.name.chars().count();
            if row.prefix.is_empty() {
                name
            } else {
                name + row.prefix.chars().count() + 3
            }
        })
        .sum();
    "n".repeat(total.div_ceil(rows.len()))
}

/// The color of a member's role marker: the theme's op color for op and
/// anything the network ranks above it, then the halfop and voice colors,
/// or the nick's own color on the classic look and for any other role.
fn role_color(prefix: &str, nick_rgb: (u8, u8, u8), ranking: &MemberRanking) -> slint::Color {
    let rgb = match (active_palette(), prefix.chars().next()) {
        (Some(palette), _) if ranking.is_op_or_above(prefix) => palette.mode_op,
        (Some(palette), Some('%')) => palette.mode_halfop,
        (Some(palette), Some('+')) => palette.mode_voiced,
        _ => nick_rgb,
    };
    slint_color(rgb)
}

fn members_model(
    members: &[MemberEntry],
    dark_theme: bool,
    ranking: &MemberRanking,
) -> Vec<MemberRow> {
    members
        .iter()
        .map(|(name, prefix)| {
            let (r, g, b) = nick_color(name, dark_theme);
            MemberRow {
                prefix_color: role_color(prefix, (r, g, b), ranking),
                name: name.clone().into(),
                prefix: highest_prefix(prefix).into(),
                color: slint::Color::from_rgb_u8(r, g, b),
            }
        })
        .collect()
}

/// State kept across repeated Tab presses on the compose box so they cycle
/// through the other matches instead of repeating the first one. Lives on
/// the UI thread only (see `main`); there's nothing to persist across
/// restarts or send to the worker.
#[derive(Clone, Debug, PartialEq)]
struct NickCompletionCycle {
    /// Text before the completed word, kept byte-for-byte as typed (any
    /// leading whitespace included) and put back ahead of whichever entry
    /// is shown.
    prefix: String,
    /// The word exactly as the user typed it, before any Tab press.
    original: String,
    /// Matching nicks that produced this cycle, in member-list order.
    matches: Vec<String>,
    /// Index into `matches` currently shown, or `matches.len()` for "the
    /// original text, uncompleted" — the last stop before the cycle wraps.
    index: usize,
    /// The exact compose-box text this cycle last produced. Continuing the
    /// cycle on the next Tab press requires the box to still hold exactly
    /// this text; anything else means a manual edit happened in between and
    /// the cycle restarts from scratch.
    last_text: String,
}

/// Moves `index` one step forward or backward through `len` slots, wrapping
/// at either end.
fn step_cycle_index(index: usize, len: usize, forward: bool) -> usize {
    if forward {
        (index + 1) % len
    } else {
        (index + len - 1) % len
    }
}

/// Renders one stop of the cycle: `index == matches.len()` restores the
/// original typed text verbatim (no suffix — it was never a completion);
/// any other index is `prefix` + that match + the addressing suffix.
fn render_nick_completion(
    prefix: &str,
    original: &str,
    matches: &[String],
    index: usize,
) -> String {
    if index == matches.len() {
        format!("{prefix}{original}")
    } else {
        // ": " only when the completed word opens the line (nothing before
        // it to address), a plain space mid-sentence — matches Cicchetto.
        let suffix = if prefix.is_empty() { ": " } else { " " };
        format!("{prefix}{}{suffix}", matches[index])
    }
}

/// Tab-completes the word before the caret in the compose box against
/// `candidates` (already in the order Tab-completion should prefer, i.e.
/// the channel member list's on-screen order — see `members_model`).
///
/// The compose `LineEdit` (Slint 1.18's std-widgets) exposes no way to read
/// the caret position — `LineEditInterface` only has a setter
/// (`set-selection-offsets`), confirmed against the widget's `.slint`
/// source. So this always treats the caret as being at the very end of
/// `text` and completes its last whitespace-delimited word; the caller
/// places the real caret at the end after applying the result, which is
/// exactly where this function assumed it to be.
///
/// Returns `None` when there's nothing to complete (empty trailing word, or
/// no candidate matches it) — the caller leaves the text untouched. Matches
/// candidates case-insensitively on an ASCII fold (nicks are compared
/// byte-for-byte otherwise; the worker's own casemapping fold isn't
/// reachable from the UI thread without a lot of new plumbing for a rarely
/// relevant edge case — non-ASCII nick characters that only differ by
/// case).
fn complete_nick(
    text: &str,
    candidates: &[String],
    forward: bool,
    cycle: Option<&NickCompletionCycle>,
) -> Option<(String, NickCompletionCycle)> {
    if let Some(cycle) = cycle {
        if cycle.last_text == text {
            let slots = cycle.matches.len() + 1;
            let index = step_cycle_index(cycle.index, slots, forward);
            let new_text =
                render_nick_completion(&cycle.prefix, &cycle.original, &cycle.matches, index);
            return Some((
                new_text.clone(),
                NickCompletionCycle {
                    index,
                    last_text: new_text,
                    ..cycle.clone()
                },
            ));
        }
    }

    // Fresh completion: find the word right before the (assumed) end
    // caret, i.e. everything after the last whitespace run.
    let word_start = text
        .char_indices()
        .rev()
        .find(|(_, c)| c.is_whitespace())
        .map(|(idx, c)| idx + c.len_utf8())
        .unwrap_or(0);
    let prefix = &text[..word_start];
    let word = &text[word_start..];
    if word.is_empty() {
        return None;
    }

    let folded_word = word.to_ascii_lowercase();
    let matches: Vec<String> = candidates
        .iter()
        .filter(|nick| nick.to_ascii_lowercase().starts_with(&folded_word))
        .cloned()
        .collect();
    if matches.is_empty() {
        return None;
    }

    // The top-of-member-list match always wins the first Tab press,
    // regardless of direction — cycling only kicks in on the next press.
    let new_text = render_nick_completion(prefix, word, &matches, 0);
    Some((
        new_text.clone(),
        NickCompletionCycle {
            prefix: prefix.to_string(),
            original: word.to_string(),
            matches,
            index: 0,
            last_text: new_text,
        },
    ))
}

/// The history key of the open window, or `None` unless it is a joined
/// channel (not a query, the server window or a channel not joined).
fn input_history_key(ui: &AppWindow) -> Option<(String, String)> {
    if !ui.get_current_window_is_joined()
        || ui.get_current_query()
        || ui.get_current_server_window()
    {
        return None;
    }
    let network = ui.get_window_source_network();
    let channel = ui.get_window_source_target();
    if network.is_empty() || channel.is_empty() {
        return None;
    }
    Some(window_state_key(network.as_str(), channel.as_str()))
}

/// Tab-completion candidates for the currently open window, in the order
/// completion should prefer them: the open channel's member list as shown
/// in the member column (`channel-members`, already in `state.members[key]`
/// order), or — in a private query window, which carries no member list of
/// its own — the peer's nick as the sole candidate. That's a deliberate
/// choice beyond what's strictly required: Cicchetto (the reference web
/// client) has no candidates at all in a query window and Tab silently does
/// nothing there, but completing to the one nick you can possibly be
/// addressing is more useful and no more surprising.
fn nick_completion_candidates(ui: &AppWindow) -> Vec<String> {
    use slint::Model as _;

    if ui.get_current_query() {
        let peer = ui.get_current_query_peer_nick();
        return if peer.is_empty() {
            Vec::new()
        } else {
            vec![peer.to_string()]
        };
    }

    ui.get_channel_members()
        .iter()
        .map(|row| row.name.to_string())
        .collect()
}

/// A color theme offered in Settings > Themes. `key` is `server:<id>` for a
/// Grappa theme or `builtin:<name>` for a built-in copy.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ThemeChoice {
    key: String,
    name: String,
    author: String,
    palette: ThemePalette,
    font_family: String,
    background: Option<ThemeBackground>,
    /// Owned by the account: editable, deletable, publishable.
    mine: bool,
    published: bool,
    /// The payload's wallpaper as Grappa stores it, to reopen in the editor.
    background_wire: Option<cordiale_core::rest::ThemeBackgroundWire>,
}

/// A theme's wallpaper, resolved to the path Grappa serves it at.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ThemeBackground {
    path: String,
    tile: bool,
    /// 0 to 100.
    opacity: u8,
}

/// The wallpaper of a theme payload, as Cicchetto resolves it: a built-in
/// key wins over an uploaded image; anything but `"repeat"` is full-bleed.
fn theme_background(
    wire: Option<&cordiale_core::rest::ThemeBackgroundWire>,
) -> Option<ThemeBackground> {
    let wire = wire?;
    let safe = |value: &str| {
        !value.is_empty()
            && value
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    };
    let path = match (wire.builtin.as_deref(), wire.image_id.as_deref()) {
        (Some(key), _) if safe(key) => format!("/backgrounds/{key}.webp"),
        (_, Some(id)) if safe(id) => format!("/uploads/{id}"),
        _ => return None,
    };
    let opacity = wire
        .opacity
        .as_ref()
        .and_then(serde_json::Number::as_f64)
        .unwrap_or(1.0)
        .clamp(0.0, 1.0);
    Some(ThemeBackground {
        path,
        tile: wire.size.as_deref() == Some("repeat"),
        opacity: (opacity * 100.0).round() as u8,
    })
}

/// The built-in color themes (copies of Grappa's irssi-derived gallery).
fn builtin_theme_choices() -> Vec<ThemeChoice> {
    BUILTIN_THEMES
        .iter()
        .map(|theme| ThemeChoice {
            key: format!("builtin:{}", theme.name),
            name: theme.name.to_string(),
            author: String::new(),
            palette: theme.palette(),
            font_family: "mono-default".to_string(),
            background: None,
            mine: false,
            published: false,
            background_wire: None,
        })
        .collect()
}

/// A Grappa theme as a choice, when its palette is complete.
fn server_theme_choice(theme: &cordiale_core::rest::ThemeWire) -> Option<ThemeChoice> {
    Some(ThemeChoice {
        key: format!("server:{}", theme.id),
        name: theme.name.clone(),
        author: theme.author.clone(),
        palette: ThemePalette::from_colors(&theme.payload.colors)?,
        font_family: theme.payload.font_family.clone(),
        background: theme_background(theme.payload.background.as_ref()),
        mine: theme.mine,
        published: theme.published,
        background_wire: theme.payload.background.clone(),
    })
}

/// Theme wallpapers are fetched in the background; a newer theme pick
/// makes an older download's result irrelevant.
static THEME_BACKGROUND_GENERATION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Makes the result of each earlier wallpaper download stale.
fn cancel_theme_backgrounds() {
    THEME_BACKGROUND_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// The session whose server data the theme views show. `None` means that the
/// worker has no server, so only local themes exist.
fn theme_session(state: &WorkerState) -> Option<u64> {
    state
        .conn
        .client
        .as_ref()
        .map(|_| state.prefs.prefs_session)
}

/// Whether a theme update of `session` can still change the window.
fn theme_reply_is_current(session: Option<u64>) -> bool {
    session.is_none_or(prefs_session_matches)
}

/// Whether a theme action of the window's `session` belongs to the active one.
fn theme_session_is_active(state: &WorkerState, session: u64) -> bool {
    session == state.prefs.prefs_session && prefs_session_matches(session)
}

/// The row `key` of the active theme list, for an action of `session`.
fn active_theme_row<'a>(
    state: &'a WorkerState,
    session: u64,
    key: &str,
) -> Option<&'a ThemeChoice> {
    if !theme_session_is_active(state, session) {
        return None;
    }
    state
        .prefs
        .theme_choices
        .iter()
        .find(|choice| choice.key == key)
}

/// Whether the editor of `session` can save: a new theme, or an owned theme
/// of the active list.
fn theme_save_allowed(state: &WorkerState, session: u64, theme_id: Option<i64>) -> bool {
    match theme_id {
        Some(id) => {
            active_theme_row(state, session, &format!("server:{id}")).is_some_and(|row| row.mine)
        }
        None => theme_session_is_active(state, session),
    }
}

/// Puts a downloaded wallpaper on the window, unless its session ended or a
/// newer theme pick replaced it.
fn apply_theme_background(
    ui: &AppWindow,
    session: Option<u64>,
    generation: u64,
    background: &ThemeBackground,
    image: Option<slint::Image>,
) {
    if !theme_reply_is_current(session)
        || THEME_BACKGROUND_GENERATION.load(std::sync::atomic::Ordering::SeqCst) != generation
    {
        return;
    }
    match image {
        Some(image) => {
            ui.set_palette_background(image);
            ui.set_palette_background_tile(background.tile);
            ui.set_palette_background_opacity(f32::from(background.opacity) / 100.0);
            ui.set_palette_background_set(true);
        }
        None => ui.set_palette_background_set(false),
    }
}

/// Removes each theme value of an earlier session from the window: the
/// gallery, the editor and the personal wallpaper.
fn reset_theme_view(ui: &AppWindow) {
    ui.set_theme_session(0);
    ui.set_theme_choices(slint::ModelRc::default());
    ui.set_theme_pair_active(false);
    ui.set_theme_has_night(false);
    ui.set_theme_editing_available(false);
    ui.set_editor_theme_id(-1);
    ui.set_editor_name("".into());
    ui.set_editor_font_index(0);
    ui.set_editor_colors(slint::ModelRc::default());
    ui.set_editor_background_keys(slint::ModelRc::default());
    ui.set_editor_background_names(slint::ModelRc::default());
    ui.set_editor_background_index(0);
    ui.set_editor_image_id("".into());
    ui.set_editor_tile(false);
    ui.set_editor_opacity(100);
    if ui.get_settings_section() == "theme-editor" {
        ui.set_settings_section("themes".into());
    }
    ui.set_palette_background_set(false);
    ui.set_palette_background(slint::Image::default());
    // Back to the look of the first screen: a built-in theme or the classic one.
    let choice = saved_builtin_theme();
    set_active_palette(choice.as_ref().map(|choice| choice.palette.clone()));
    push_palette(ui, choice.as_ref());
}

/// The saved built-in color theme. A Grappa theme needs a session.
fn saved_builtin_theme() -> Option<ThemeChoice> {
    let key = persistence::load_settings()
        .unwrap_or_default()
        .color_theme?;
    builtin_theme_choices()
        .into_iter()
        .find(|choice| choice.key == key)
}

/// Shows the theme's wallpaper behind the window (or removes it): the image
/// is downloaded from Grappa into a temp file named after its path, since
/// Slint loads images from files and caches them by path.
fn load_theme_background(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    background: Option<ThemeBackground>,
) {
    use std::sync::atomic::Ordering;
    let generation = THEME_BACKGROUND_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    let (Some(background), Some(client), Some(token)) = (
        background,
        state.conn.client.clone(),
        state.conn.token.clone(),
    ) else {
        let _ = ui.upgrade_in_event_loop(|ui| ui.set_palette_background_set(false));
        return;
    };
    let session = theme_session(state);
    let ui = ui.clone();
    tokio::spawn(async move {
        let file = match client
            .fetch_server_file(
                &token,
                &background.path,
                cordiale_core::media::MAX_WALLPAPER_BYTES,
                false,
            )
            .await
        {
            Ok((bytes, content_type, _)) => {
                let extension = avatar_extension(content_type.as_deref()).unwrap_or("webp");
                temp_files::write_private("wallpaper", &format!(".{extension}"), &bytes).ok()
            }
            Err(err) => {
                persistence::log_line(&format!("theme wallpaper unavailable: {err:?}"));
                None
            }
        };
        if THEME_BACKGROUND_GENERATION.load(Ordering::SeqCst) != generation {
            if let Some(file) = &file {
                temp_files::discard(file);
            }
            return;
        }
        let _ = ui.upgrade_in_event_loop(move |ui| {
            let image = file.and_then(|file| {
                let image = slint::Image::load_from_path(&file).ok();
                temp_files::discard(&file);
                image
            });
            apply_theme_background(&ui, session, generation, &background, image);
        });
    });
}

/// Palette of the color theme in use, read by the nick and timestamp color
/// helpers so every chat and member row follows it. `None` is the classic
/// light/dark look.
static ACTIVE_PALETTE: std::sync::RwLock<Option<ThemePalette>> = std::sync::RwLock::new(None);

fn active_palette() -> Option<ThemePalette> {
    ACTIVE_PALETTE
        .read()
        .ok()
        .and_then(|palette| palette.clone())
}

fn set_active_palette(palette: Option<ThemePalette>) {
    if let Ok(mut active) = ACTIVE_PALETTE.write() {
        *active = palette;
    }
}

fn slint_color((r, g, b): (u8, u8, u8)) -> slint::Color {
    slint::Color::from_rgb_u8(r, g, b)
}

/// Mirrors a color theme (or the classic look, for `None`) into the window:
/// background, panel colors, color scheme and monospace font.
fn push_palette(ui: &AppWindow, choice: Option<&ThemeChoice>) {
    match choice {
        Some(choice) => {
            let palette = &choice.palette;
            ui.set_palette_bg(slint_color(palette.bg));
            ui.set_palette_mention(slint_color(palette.mention));
            ui.set_palette_bg_alt(slint_color(palette.bg_alt));
            ui.set_palette_fg(slint_color(palette.fg));
            ui.set_palette_accent(slint_color(palette.accent));
            ui.set_palette_muted(slint_color(palette.muted_text()));
            ui.set_palette_border(slint_color(palette.border));
            ui.set_palette_font(font_family_for(&choice.font_family).into());
            ui.set_palette_active(true);
            let scheme = if palette.is_dark() { "dark" } else { "light" };
            ui.set_theme(scheme.into());
        }
        None => {
            ui.set_palette_active(false);
            let theme = persistence::load_settings().unwrap_or_default().theme;
            ui.set_palette_muted(slint_color(classic_muted(theme == Theme::Dark)));
            ui.set_theme(theme_to_slint(theme));
        }
    }
    ui.invoke_apply_color_scheme();
}

/// Mirrors the available color themes into Settings > Themes, marking
/// `selected` (a choice key) as in use.
fn push_theme_choices(state: &WorkerState, ui: &slint::Weak<AppWindow>, selected: Option<&str>) {
    let update = theme_choices_update(state, selected);
    let _ = ui.upgrade_in_event_loop(move |ui| update(&ui));
}

/// The window side of `push_theme_choices`. It does nothing after the session
/// of `state` ends.
fn theme_choices_update(
    state: &WorkerState,
    selected: Option<&str>,
) -> impl FnOnce(&AppWindow) + Send + 'static {
    let session = theme_session(state);
    let (day, night) = match &state.prefs.theme_pair {
        Some((day, night)) => (
            Some(day.key.as_str()),
            night.as_ref().map(|night| night.key.as_str()),
        ),
        None => (selected, None),
    };
    let rows: Vec<(ThemeChoice, bool, bool)> = state
        .prefs
        .theme_choices
        .iter()
        .map(|choice| {
            (
                choice.clone(),
                day == Some(choice.key.as_str()),
                night == Some(choice.key.as_str()),
            )
        })
        .collect();
    let editable = state
        .prefs
        .theme_choices
        .iter()
        .any(|choice| choice.key.starts_with("server:"));
    let pair_active = state.prefs.theme_pair.is_some();
    let has_night = night.is_some();
    move |ui: &AppWindow| {
        if !theme_reply_is_current(session) {
            return;
        }
        ui.set_theme_session(session.and_then(|s| i32::try_from(s).ok()).unwrap_or(0));
        ui.set_theme_pair_active(pair_active);
        ui.set_theme_has_night(has_night);
        ui.set_theme_editing_available(editable);
        let rows: Vec<ThemeChoiceRow> = rows
            .into_iter()
            .map(|(choice, selected, night)| {
                let palette = &choice.palette;
                let swatches: Vec<slint::Color> = [
                    palette.bg,
                    palette.fg,
                    palette.accent,
                    palette.muted,
                    palette.mention,
                    palette.mode_op,
                    palette.mode_voiced,
                ]
                .into_iter()
                .chain(palette.nicks.iter().copied().take(8))
                .map(slint_color)
                .collect();
                ThemeChoiceRow {
                    server: choice.key.starts_with("server:"),
                    key: choice.key.into(),
                    name: choice.name.into(),
                    author: choice.author.into(),
                    selected,
                    night,
                    mine: choice.mine,
                    published: choice.published,
                    swatches: Rc::new(slint::VecModel::from(swatches)).into(),
                }
            })
            .collect();
        ui.set_theme_choices(Rc::new(slint::VecModel::from(rows)).into());
    }
}

/// After sign-in: loads Grappa's theme gallery (falling back to the
/// built-in copies) and re-applies the saved color theme choice.
async fn load_color_themes(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    let mut server_choices: Vec<ThemeChoice> = match client.fetch_themes(&token).await {
        Ok(themes) => themes.iter().filter_map(server_theme_choice).collect(),
        Err(err) => {
            persistence::log_line(&format!("theme gallery unavailable: {err:?}"));
            Vec::new()
        }
    };
    // The gallery lists published themes; the account's own drafts join it.
    if !server_choices.is_empty() {
        if let Ok(mine) = client.fetch_my_themes(&token).await {
            for choice in mine.iter().filter_map(server_theme_choice) {
                if !server_choices.iter().any(|known| known.key == choice.key) {
                    server_choices.push(choice);
                }
            }
        }
    }
    // The session can end during the requests above.
    if !theme_reply_is_current(theme_session(state)) {
        return;
    }
    state.prefs.theme_choices = if server_choices.is_empty() {
        builtin_theme_choices()
    } else {
        server_choices
    };

    let saved = persistence::load_settings().unwrap_or_default().color_theme;
    state.prefs.theme_pair = None;
    let active = match saved.as_deref() {
        Some("server") => match client.fetch_active_theme(&token).await {
            Ok(pair) => {
                state.prefs.theme_pair = theme_pair_choices(&pair);
                return apply_theme_pair(state, ui);
            }
            Err(err) => {
                persistence::log_line(&format!("active theme unavailable: {err:?}"));
                None
            }
        },
        Some(key) => builtin_theme_choices()
            .into_iter()
            .find(|choice| choice.key == key),
        None => None,
    };
    apply_color_theme(state, ui, active);
}

/// The Grappa id in a `server:<id>` theme key.
fn server_theme_id(key: &str) -> Option<i64> {
    key.strip_prefix("server:")?.parse().ok()
}

/// The editor's wallpaper menu: keys ("" none, "upload" the uploaded
/// image, then Grappa's built-in keys) and their names.
fn editor_background_menu(
    ui: &AppWindow,
    builtins: &[(String, String)],
) -> (Vec<slint::SharedString>, Vec<slint::SharedString>) {
    let mut keys: Vec<slint::SharedString> = vec!["".into(), "upload".into()];
    let mut names = vec![
        ui.get_editor_no_wallpaper_label(),
        ui.get_editor_uploaded_wallpaper_label(),
    ];
    for (key, name) in builtins {
        keys.push(key.clone().into());
        names.push(name.clone().into());
    }
    (keys, names)
}

/// Opens the editor on `key` (an owned Grappa theme) or, for "", on a new
/// theme starting from the one in use.
async fn open_theme_editor(state: &WorkerState, ui: &slint::Weak<AppWindow>, key: &str) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    let source = if key.is_empty() {
        state
            .prefs
            .theme_pair
            .as_ref()
            .map(|pair| pair.0.clone())
            .or_else(|| state.prefs.theme_choices.first().cloned())
    } else {
        state
            .prefs
            .theme_choices
            .iter()
            .find(|choice| choice.key == key && choice.mine)
            .cloned()
    };
    let Some(source) = source else {
        return;
    };
    let theme_id = if key.is_empty() {
        -1
    } else {
        server_theme_id(key)
            .and_then(|id| i32::try_from(id).ok())
            .unwrap_or(-1)
    };
    let name = if key.is_empty() {
        String::new()
    } else {
        source.name.clone()
    };
    let builtins = client
        .fetch_theme_backgrounds(&token)
        .await
        .unwrap_or_default();
    let colors: Vec<(String, (u8, u8, u8))> = source.palette.color_entries();
    let font_index = cordiale_core::theme::FONT_FAMILIES
        .iter()
        .position(|font| *font == source.font_family)
        .unwrap_or(0);
    let wire = source.background_wire.clone().unwrap_or_default();
    let session = theme_session(state);
    let _ = ui.upgrade_in_event_loop(move |ui| {
        if !theme_reply_is_current(session) {
            return;
        }
        let (keys, names) = editor_background_menu(&ui, &builtins);
        let background_index = match (wire.builtin.as_deref(), wire.image_id.as_deref()) {
            (Some(builtin), _) => keys
                .iter()
                .position(|key| key.as_str() == builtin)
                .unwrap_or(0),
            (None, Some(_)) => 1,
            (None, None) => 0,
        };
        let rows: Vec<EditorColor> = colors
            .into_iter()
            .map(|(key, rgb)| EditorColor {
                nick_index: key
                    .strip_prefix("nick_")
                    .and_then(|index| index.parse().ok())
                    .unwrap_or(-1),
                key: key.into(),
                value: cordiale_core::theme::to_hex(rgb).into(),
                color: slint_color(rgb),
                valid: true,
            })
            .collect();
        ui.set_editor_theme_id(theme_id);
        ui.set_editor_name(name.into());
        ui.set_editor_font_index(i32::try_from(font_index).unwrap_or(0));
        ui.set_editor_colors(Rc::new(slint::VecModel::from(rows)).into());
        ui.set_editor_background_keys(Rc::new(slint::VecModel::from(keys)).into());
        ui.set_editor_background_names(Rc::new(slint::VecModel::from(names)).into());
        ui.set_editor_background_index(i32::try_from(background_index).unwrap_or(0));
        ui.set_editor_image_id(wire.image_id.clone().unwrap_or_default().into());
        ui.set_editor_tile(wire.size.as_deref() == Some("repeat"));
        let opacity = wire
            .opacity
            .as_ref()
            .and_then(serde_json::Number::as_f64)
            .unwrap_or(1.0)
            .clamp(0.0, 1.0);
        ui.set_editor_opacity((opacity * 100.0).round() as i32);
        ui.set_settings_section("theme-editor".into());
    });
}

/// The editor's colors as Grappa's `colors` map, when all 27 are valid.
fn editor_colors(ui: &AppWindow) -> Option<HashMap<String, String>> {
    use slint::Model as _;
    ui.get_editor_colors()
        .iter()
        .map(|row| {
            let rgb = cordiale_core::theme::parse_hex(row.value.trim())?;
            Some((row.key.to_string(), cordiale_core::theme::to_hex(rgb)))
        })
        .collect()
}

/// The payload the editor would save: colors, font and wallpaper.
fn editor_payload(ui: &AppWindow) -> Option<Value> {
    use slint::Model as _;
    let colors = editor_colors(ui)?;
    ThemePalette::from_colors(&colors)?;
    let font = usize::try_from(ui.get_editor_font_index())
        .ok()
        .and_then(|index| cordiale_core::theme::FONT_FAMILIES.get(index))
        .copied()
        .unwrap_or("mono-default");
    let key = usize::try_from(ui.get_editor_background_index())
        .ok()
        .and_then(|index| ui.get_editor_background_keys().row_data(index))
        .unwrap_or_default();
    let image_id = ui.get_editor_image_id();
    let (builtin, image_id) = match key.as_str() {
        "" => (None, None),
        "upload" if !image_id.is_empty() => (None, Some(image_id.to_string())),
        "upload" => (None, None),
        builtin => (Some(builtin.to_string()), None),
    };
    let opacity = f64::from(ui.get_editor_opacity().clamp(0, 100)) / 100.0;
    Some(serde_json::json!({
        "colors": colors,
        "font_family": font,
        "background": {
            "image_id": image_id,
            "builtin": builtin,
            "size": if ui.get_editor_tile() { "repeat" } else { "cover" },
            "opacity": opacity,
        },
    }))
}

/// Shows the editor's colors and font on the window while editing, like
/// Cicchetto's live preview; Cancel puts the theme in use back.
fn preview_editor_theme(ui: &AppWindow) {
    let Some(palette) = editor_colors(ui).and_then(|colors| ThemePalette::from_colors(&colors))
    else {
        return;
    };
    let font_family = usize::try_from(ui.get_editor_font_index())
        .ok()
        .and_then(|index| cordiale_core::theme::FONT_FAMILIES.get(index))
        .copied()
        .unwrap_or("mono-default")
        .to_string();
    let preview = ThemeChoice {
        key: String::new(),
        name: String::new(),
        author: String::new(),
        palette,
        font_family,
        background: None,
        mine: true,
        published: false,
        background_wire: None,
    };
    push_palette(ui, Some(&preview));
}

/// Saves the edited theme, then makes it the day theme like Cicchetto's
/// Save (the night theme, if any, stays).
async fn save_theme(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    theme_id: Option<i64>,
    name: &str,
    payload: &Value,
) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    let saved = match client.save_theme(&token, theme_id, name, payload).await {
        Ok(saved) => saved,
        Err(err) => return report_theme_action(ui, Some(err)),
    };
    let night = state
        .prefs
        .theme_pair
        .as_ref()
        .and_then(|pair| pair.1.as_ref())
        .and_then(|night| server_theme_id(&night.key))
        .filter(|night| *night != saved.id);
    if let Err(err) = client.set_active_theme(&token, saved.id, night).await {
        return report_theme_action(ui, Some(err));
    }
    let _ = persistence::update_settings(|settings| {
        settings.color_theme = Some("server".to_string());
    });
    load_color_themes(state, ui).await;
    let _ = ui.upgrade_in_event_loop(|ui| {
        ui.set_settings_section("themes".into());
        ui.set_status_kind("theme-saved".into());
    });
}

/// Shows why a theme action failed: 422 for an invalid theme or a taken
/// name, 429 for Grappa's daily limit on new themes.
fn report_theme_action(ui: &slint::Weak<AppWindow>, err: Option<GrappaClientError>) {
    let Some(err) = err else {
        return;
    };
    persistence::log_line(&format!("theme action failed: {err:?}"));
    let status = err.status().map(|status| status.as_u16());
    let (kind, hint) = match status {
        Some(422) => ("theme-refused", String::new()),
        Some(429) => ("theme-rate-limited", String::new()),
        Some(code) => ("theme-action-failed", code.to_string()),
        None => ("theme-action-failed", "network error".to_string()),
    };
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_status_command_hint(hint.into());
        ui.set_status_kind(kind.into());
    });
}

/// Day and night choices of Grappa's active pair; `None` without a day
/// theme.
fn theme_pair_choices(pair: &ActiveThemePair) -> Option<(ThemeChoice, Option<ThemeChoice>)> {
    let light = pair.light.as_ref().and_then(server_theme_choice)?;
    let dark = pair.dark.as_ref().and_then(server_theme_choice);
    Some((light, dark))
}

/// The theme of the pair the OS scheme calls for: the night one in dark
/// mode when there is one, else the day one.
fn pair_theme_for(pair: &(ThemeChoice, Option<ThemeChoice>), system_dark: bool) -> &ThemeChoice {
    match &pair.1 {
        Some(night) if system_dark => night,
        _ => &pair.0,
    }
}

fn apply_theme_pair(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let choice = state
        .prefs
        .theme_pair
        .as_ref()
        .map(|pair| pair_theme_for(pair, state.prefs.system_dark).clone());
    apply_color_theme(state, ui, choice);
}

/// Follows the OS light/dark setting on a thread of its own: the current
/// mode first, then every change.
fn watch_system_scheme(tx: mpsc::UnboundedSender<WorkerCommand>) {
    thread::spawn(move || {
        let is_dark = |mode: dark_light::Mode| mode == dark_light::Mode::Dark;
        if let Ok(mode) = dark_light::detect() {
            let _ = tx.send(WorkerCommand::SystemScheme(is_dark(mode)));
        }
        let watcher = match dark_light::subscribe() {
            Ok(watcher) => watcher,
            Err(err) => {
                persistence::log_line(&format!("system color scheme not watched: {err}"));
                return;
            }
        };
        for mode in watcher.iter() {
            if tx.send(WorkerCommand::SystemScheme(is_dark(mode))).is_err() {
                break;
            }
        }
    });
}

/// Settings > Themes night pick: `server:<id>` becomes the night theme next
/// to the day one in use, "" goes back to the day theme at all hours.
async fn select_night_theme(state: &mut WorkerState, ui: &slint::Weak<AppWindow>, key: &str) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    let Some(light) = state
        .prefs
        .theme_pair
        .as_ref()
        .and_then(|pair| pair.0.key.strip_prefix("server:"))
        .and_then(|id| id.parse::<i64>().ok())
    else {
        return;
    };
    let dark = if key.is_empty() {
        None
    } else {
        match key
            .strip_prefix("server:")
            .and_then(|id| id.parse::<i64>().ok())
        {
            Some(id) => Some(id),
            None => return,
        }
    };
    match client.set_active_theme(&token, light, dark).await {
        Ok(pair) => {
            state.prefs.theme_pair = theme_pair_choices(&pair);
            apply_theme_pair(state, ui);
        }
        Err(err) => {
            persistence::log_line(&format!("night theme change failed: {err:?}"));
            let _ = ui.upgrade_in_event_loop(|ui| {
                ui.set_status_kind("theme-change-failed".into());
            });
        }
    }
}

/// Settings > Themes pick. An empty key returns to the classic look; a
/// `server:<id>` key sets the account's active theme on Grappa.
async fn select_color_theme(state: &mut WorkerState, ui: &slint::Weak<AppWindow>, key: &str) {
    // No settings snapshot is held across the server request: each save
    // below edits only `color_theme` in the latest settings.
    let mut new_color_theme: Option<String> = None;
    let choice = if key.is_empty() {
        None
    } else if let Some(id) = key.strip_prefix("server:") {
        let (Some(client), Some(token), Ok(id)) = (
            state.conn.client.clone(),
            state.conn.token.clone(),
            id.parse::<i64>(),
        ) else {
            return;
        };
        let night = state
            .prefs
            .theme_pair
            .as_ref()
            .and_then(|pair| pair.1.as_ref())
            .and_then(|night| night.key.strip_prefix("server:"))
            .and_then(|night| night.parse::<i64>().ok())
            .filter(|night| *night != id);
        match client.set_active_theme(&token, id, night).await {
            Ok(pair) => {
                let _ = persistence::update_settings(|settings| {
                    settings.color_theme = Some("server".to_string());
                });
                state.prefs.theme_pair = theme_pair_choices(&pair);
                return apply_theme_pair(state, ui);
            }
            Err(err) => {
                persistence::log_line(&format!("theme change failed: {err:?}"));
                let ui = ui.clone();
                let _ = ui.upgrade_in_event_loop(|ui| {
                    ui.set_status_kind("theme-change-failed".into());
                });
                return;
            }
        }
    } else {
        let choice = state
            .prefs
            .theme_choices
            .iter()
            .chain(builtin_theme_choices().iter())
            .find(|choice| choice.key == key)
            .cloned();
        if choice.is_some() {
            new_color_theme = Some(key.to_string());
        }
        choice
    };
    if key.is_empty() || new_color_theme.is_some() {
        let _ = persistence::update_settings(|settings| settings.color_theme = new_color_theme);
    }
    state.prefs.theme_pair = None;
    apply_color_theme(state, ui, choice);
}

/// Makes `choice` (or the classic look) the theme in use: palette for the
/// color helpers, dark/light for legibility, window colors, and a redraw of
/// the open chat and member list.
fn apply_color_theme(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    choice: Option<ThemeChoice>,
) {
    let session = theme_session(state);
    if !theme_reply_is_current(session) {
        return;
    }
    set_active_palette(choice.as_ref().map(|choice| choice.palette.clone()));
    load_theme_background(
        state,
        ui,
        choice.as_ref().and_then(|choice| choice.background.clone()),
    );
    state.prefs.theme = match &choice {
        Some(choice) if choice.palette.is_dark() => Theme::Dark,
        Some(_) => Theme::Light,
        None => persistence::load_settings().unwrap_or_default().theme,
    };
    push_theme_choices(state, ui, choice.as_ref().map(|choice| choice.key.as_str()));
    let current_lines = state
        .windows
        .current_channel
        .as_ref()
        .and_then(|key| state.transcript.messages.get(key))
        .cloned();
    let current_roster = state
        .windows
        .current_channel
        .as_ref()
        .filter(|_| !state.windows.current_query)
        .map(|key| {
            (
                state
                    .transcript
                    .members
                    .get(key)
                    .cloned()
                    .unwrap_or_default(),
                network_casemapping(state, &key.0),
                state.denoise_active(key),
                MemberRanking::new(state.networks.isupport_by_network.get(&key.0)),
            )
        });
    let dark_theme = state.prefs.theme == Theme::Dark;
    refresh_mention_context(state);
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        if !theme_reply_is_current(session) {
            return;
        }
        push_palette(&ui, choice.as_ref());
        if let Some(lines) = current_lines {
            let model = match &current_roster {
                Some((members, casemapping, denoise, _)) => chat_lines_model_with_roster(
                    &lines,
                    dark_theme,
                    members,
                    *casemapping,
                    *denoise,
                ),
                None => chat_lines_model(&lines, dark_theme),
            };
            show_chat_lines(&ui, model);
        }
        if let Some((members, _, _, ranking)) = current_roster {
            let rows = members_model(&members, dark_theme, &ranking);
            ui.set_channel_members(Rc::new(slint::VecModel::from(rows)).into());
        }
    });
}

/// Secondary text in the classic look: at least 4.5:1 on the window
/// background, on a section card and on a hover tint, in both schemes.
fn classic_muted(dark_theme: bool) -> (u8, u8, u8) {
    if dark_theme {
        (0x96, 0x96, 0x96)
    } else {
        (0x66, 0x66, 0x66)
    }
}

/// Timestamp-prefix color: readable but visually secondary against either
/// theme's default text color.
fn muted_color(dark_theme: bool) -> slint::Color {
    match active_palette() {
        Some(palette) => slint_color(palette.muted_text()),
        None => slint_color(classic_muted(dark_theme)),
    }
}

/// Deterministic, good-contrast color for a nick — the same nick always
/// gets the same hue on a given theme, distinguishing speakers without
/// needing any per-server nick metadata. Saturation/lightness are
/// theme-tuned so every hue stays legible on that theme's background.
fn nick_color(nick: &str, dark_theme: bool) -> (u8, u8, u8) {
    if let Some(palette) = active_palette() {
        return palette.nick_color(fnv1a_hash(nick.as_bytes()));
    }
    let hue = (fnv1a_hash(nick.as_bytes()) % 360) as f32;
    let (saturation, lightness) = if dark_theme {
        (0.65, 0.68)
    } else {
        (0.65, 0.35)
    };
    hsl_to_rgb(hue, saturation, lightness)
}

/// Raises (dark theme) or lowers (light theme) `color`'s perceived
/// brightness to a legibility floor/ceiling, blending toward white/black
/// proportionally to how far past the threshold it is — a message using
/// an explicit mIRC color that happens to be near-black shouldn't become
/// unreadable just because the theme flipped underneath it.
fn ensure_legible(color: (u8, u8, u8), dark_theme: bool) -> (u8, u8, u8) {
    let (r, g, b) = color;
    let luminance = 0.299 * r as f32 + 0.587 * g as f32 + 0.114 * b as f32;
    const DARK_FLOOR: f32 = 140.0;
    const LIGHT_CEILING: f32 = 180.0;
    if dark_theme && luminance < DARK_FLOOR {
        blend_toward(
            color,
            (255, 255, 255),
            (DARK_FLOOR - luminance) / DARK_FLOOR,
        )
    } else if !dark_theme && luminance > LIGHT_CEILING {
        blend_toward(
            color,
            (0, 0, 0),
            (luminance - LIGHT_CEILING) / (255.0 - LIGHT_CEILING),
        )
    } else {
        color
    }
}

fn blend_toward(from: (u8, u8, u8), to: (u8, u8, u8), amount: f32) -> (u8, u8, u8) {
    let amount = amount.clamp(0.0, 1.0);
    let mix = |c: u8, t: u8| (c as f32 + (t as f32 - c as f32) * amount).round() as u8;
    (mix(from.0, to.0), mix(from.1, to.1), mix(from.2, to.2))
}

/// FNV-1a — simple, fully deterministic (no dependency on Rust's own
/// `DefaultHasher`, which the standard library doesn't promise stability
/// for across versions), good enough to scatter nicks across the hue
/// wheel without visible clustering.
fn fnv1a_hash(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 2_166_136_261;
    for &byte in bytes {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(16_777_619);
    }
    hash
}

/// Standard HSL -> RGB conversion; `h` in degrees, `s`/`l` in `0.0..=1.0`.
fn hsl_to_rgb(h: f32, s: f32, l: f32) -> (u8, u8, u8) {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
    let m = l - c / 2.0;
    let (r1, g1, b1) = match h as u32 {
        0..=59 => (c, x, 0.0),
        60..=119 => (x, c, 0.0),
        120..=179 => (0.0, c, x),
        180..=239 => (0.0, x, c),
        240..=299 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    (
        ((r1 + m) * 255.0).round() as u8,
        ((g1 + m) * 255.0).round() as u8,
        ((b1 + m) * 255.0).round() as u8,
    )
}

/// Reads a `slug -> id` map out of `boot.networks`, for WS commands that
/// need Grappa's integer `network_id` rather than the slug Cordiale uses
/// everywhere else (confirmed required — see `docs/protocol-notes.md`
/// §4ter). A network entry missing either field is skipped rather than
/// guessed: callers treat a missing id as "can't send this command for
/// that network" instead of sending a wrong one.
fn network_ids_from_boot(outcome: &BootstrapOutcome) -> HashMap<String, i64> {
    network_ids_from_entries(&outcome.boot.networks)
}

fn network_ids_from_entries(networks: &[Value]) -> HashMap<String, i64> {
    networks
        .iter()
        .filter_map(|value| {
            let slug = value.get("slug").and_then(Value::as_str)?;
            let id = value.get("id").and_then(Value::as_i64)?;
            Some((slug.to_string(), id))
        })
        .collect()
}

fn network_connection_states_from_entries(
    networks: &[Value],
) -> HashMap<String, NetworkConnectionSnapshot> {
    networks
        .iter()
        .filter_map(|value| {
            let slug = value.get("slug").and_then(Value::as_str)?;
            if slug.trim().is_empty() {
                return None;
            }
            let status = NetworkConnectionStatus::parse(
                value.get("connection_state").and_then(Value::as_str)?,
            )?;
            let reason = value
                .get("connection_state_reason")
                .and_then(Value::as_str)
                .map(str::to_string);
            let code = value
                .get("connection_state_code")
                .and_then(Value::as_str)
                .map(str::to_string);
            let detail = value
                .get("connection_state_detail")
                .and_then(Value::as_str)
                .map(str::to_string);
            let changed_at = value
                .get("connection_state_changed_at")
                .and_then(Value::as_str)
                .map(str::to_string);
            Some((
                slug.to_string(),
                NetworkConnectionSnapshot {
                    status,
                    reason,
                    code,
                    detail,
                    changed_at,
                },
            ))
        })
        .collect()
}

fn network_nicks_from_boot(outcome: &BootstrapOutcome) -> HashMap<String, String> {
    network_nicks_from_entries(&outcome.boot.networks)
}

fn network_nicks_from_entries(networks: &[Value]) -> HashMap<String, String> {
    networks
        .iter()
        .filter_map(|value| {
            let slug = value.get("slug").and_then(Value::as_str)?;
            let nick = value.get("nick").and_then(Value::as_str)?;
            if nick.trim().is_empty() {
                return None;
            }
            Some((slug.to_string(), nick.to_string()))
        })
        .collect()
}

/// User modes a normal user may flip; every other letter is set by the
/// server or services and shows read-only, as in Cicchetto.
const SETTABLE_UMODES: [&str; 5] = ["i", "w", "s", "x", "R"];

/// Letters the user-mode view describes, offered when a network hasn't
/// advertised its own set (RPL_MYINFO).
const KNOWN_UMODES: [&str; 27] = [
    "i", "w", "s", "x", "R", "b", "c", "d", "e", "f", "g", "k", "K", "m", "n", "y", "F", "I", "j",
    "S", "o", "O", "r", "a", "A", "h", "z",
];

/// The user-mode view's rows: `(letter, settable, active)`. The server's
/// advertised set (else the known letters) plus every active mode, settable
/// ones first.
fn umode_rows(active: &[String], supported: &[String]) -> Vec<(String, bool, bool)> {
    let mut letters: Vec<String> = if supported.is_empty() {
        KNOWN_UMODES
            .iter()
            .map(|letter| letter.to_string())
            .collect()
    } else {
        supported.to_vec()
    };
    for letter in active {
        if !letters.contains(letter) {
            letters.push(letter.clone());
        }
    }
    let mut rows: Vec<(String, bool, bool)> = letters
        .into_iter()
        .map(|letter| {
            let settable = SETTABLE_UMODES.contains(&letter.as_str());
            let is_active = active.contains(&letter);
            (letter, settable, is_active)
        })
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    rows
}

/// Refreshes the user-mode view, switching to it when `open`.
fn push_umode_view(state: &WorkerState, ui: &slint::Weak<AppWindow>, open: bool) {
    let Some(network) = state.networks.umode_view_network.clone() else {
        return;
    };
    let empty = Vec::new();
    let active = state
        .networks
        .user_modes_by_network
        .get(&network)
        .unwrap_or(&empty);
    let supported = state
        .networks
        .supported_user_modes_by_network
        .get(&network)
        .unwrap_or(&empty);
    let rows = umode_rows(active, supported);
    let _ = ui.upgrade_in_event_loop(move |ui| {
        let rows: Vec<UmodeToggle> = rows
            .into_iter()
            .map(|(letter, settable, active)| UmodeToggle {
                letter: letter.into(),
                settable,
                active,
            })
            .collect();
        ui.set_umode_network(network.into());
        ui.set_umode_toggles(Rc::new(slint::VecModel::from(rows)).into());
        if open {
            ui.set_screen("umodes".into());
        }
    });
}

/// Sends `+x` or `-x` for a settable mode; the view updates when Grappa
/// pushes the new modes back.
fn toggle_user_mode(state: &WorkerState, letter: &str) {
    let Some(network) = state.networks.umode_view_network.as_deref() else {
        return;
    };
    if !SETTABLE_UMODES.contains(&letter) {
        return;
    }
    let active = state
        .networks
        .user_modes_by_network
        .get(network)
        .is_some_and(|modes| modes.iter().any(|mode| mode == letter));
    let sign = if active { '-' } else { '+' };
    send_user_verb(
        state,
        network,
        "umode",
        serde_json::json!({ "modes": format!("{sign}{letter}") }),
    );
}

/// Parses an authoritative network lifecycle signal. The event is carried
/// only by the authenticated user topic and identifies the network by both
/// its stable integer id and its display slug. Additive fields are ignored,
/// but the two identity fields are required so a stale or malformed push can
/// never make Cordiale mutate an unrelated network locally.
fn parse_network_lifecycle_event(
    payload: &Value,
    carrier_topic: &str,
    identifier: &str,
    expected_kind: &str,
) -> Option<(i64, String)> {
    if identifier.is_empty()
        || carrier_topic != format!("grappa:user:{identifier}")
        || payload.get("kind").and_then(Value::as_str) != Some(expected_kind)
    {
        return None;
    }

    let network_id = payload.get("network_id").and_then(Value::as_i64)?;
    if network_id <= 0 {
        return None;
    }
    let network_slug = payload.get("network_slug").and_then(Value::as_str)?;
    if network_slug.trim().is_empty() {
        return None;
    }
    Some((network_id, network_slug.to_string()))
}

#[cfg(test)]
fn parse_network_detached_event(
    payload: &Value,
    carrier_topic: &str,
    identifier: &str,
) -> Option<(i64, String)> {
    parse_network_lifecycle_event(payload, carrier_topic, identifier, "network_detached")
}

#[cfg(test)]
fn parse_network_attached_event(
    payload: &Value,
    carrier_topic: &str,
    identifier: &str,
) -> Option<(i64, String)> {
    parse_network_lifecycle_event(payload, carrier_topic, identifier, "network_attached")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NetworkLifecycleKind {
    Attached,
    Detached,
}

/// Ends a session whose bearer the server revoked: stops the Phoenix
/// session so it never retries with that bearer, forgets a remembered copy
/// of it, and returns to the sign-in screen through the normal disconnect
/// path. No IRC QUIT is sent — the bouncer's IRC session is unaffected.
fn end_revoked_session(state: &mut WorkerState, ui: &slint::Weak<AppWindow>, flood: bool) {
    if let Some(handle) = state.conn.session.take() {
        handle.shutdown();
    }
    frames::forget_kickban_lookups(state);
    if let (Some(client), Some(identifier)) = (
        state.conn.client.as_ref(),
        state.conn.login_identifier.as_deref(),
    ) {
        if state.conn.guest_session {
            forget_guest_bearer(client.base_url(), identifier);
        } else {
            forget_remembered_bearer(client.base_url(), identifier);
        }
    }
    state.conn.token = None;
    // The pairing offer belongs to the ended session.
    state.e2e.clear_offer();
    // A late notice of this session must not reach the console.
    state.service_console = None;
    stop_read_cursor_sync(state);
    let status = if flood {
        "session-severed-flood"
    } else {
        "reauthentication-required"
    };
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| show_revoked_session(&ui, status));
}

/// The window side of `end_revoked_session`.
fn show_revoked_session(ui: &AppWindow, status: &str) {
    ui.invoke_disconnect_requested();
    ui.set_saved_profile_identifier("".into());
    ui.set_saved_profile_server_url("".into());
    ui.set_status_kind(status.into());
    ui.set_status_message("".into());
}

/// Status key for a refused auto-away nick suffix: 422 is a tail that isn't
/// legal in a nick.
fn away_nick_suffix_error_key(status: Option<u16>) -> &'static str {
    if status == Some(422) {
        "away-nick-suffix-invalid"
    } else {
        "personal-prefs-failed"
    }
}

/// Mirrors `state.recover_panel` into the sidebar panel. The Slint row model
/// is built inside the UI-thread closure because `ModelRc` is not `Send`.
fn push_recover_panel(state: &WorkerState, ui: &slint::Weak<AppWindow>) {
    let (visible, network, rows, outcome, outcome_reason) = match &state.panels.recover_panel {
        Some(panel) => (
            true,
            panel.network.clone(),
            panel
                .steps
                .iter()
                .map(|row| {
                    (
                        row.step.wire_name(),
                        row.status.wire_name(),
                        row.reason.clone().unwrap_or_default(),
                    )
                })
                .collect::<Vec<_>>(),
            panel.outcome.map(RecoverOutcome::wire_name).unwrap_or(""),
            panel.outcome_reason.clone().unwrap_or_default(),
        ),
        None => (false, String::new(), Vec::new(), "", String::new()),
    };
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        let rows: Vec<RecoverStepRow> = rows
            .into_iter()
            .map(|(step, status, reason)| RecoverStepRow {
                step: step.into(),
                status: status.into(),
                reason: reason.into(),
            })
            .collect();
        ui.set_recover_steps(Rc::new(slint::VecModel::from(rows)).into());
        ui.set_recover_network(network.into());
        ui.set_recover_outcome(outcome.into());
        ui.set_recover_outcome_reason(outcome_reason.into());
        ui.set_recover_visible(visible);
    });
}

/// Stores a requester reply and opens the reply screen. It replaces any
/// earlier reply (last-write-wins, like Cicchetto's per-network modals) and
/// never touches chat history or the selected window.
fn show_reply_view(state: &mut WorkerState, ui: &slint::Weak<AppWindow>, view: ReplyView) {
    push_reply_view(ui, &view, state.conn.security_session, true);
    state.panels.reply_view = Some(view);
}

/// Mirrors a reply view into the UI; `open` also switches to the reply
/// screen. An in-place refresh passes `false` so it never steals the screen.
/// `session` is the sign-in that received the reply.
fn push_reply_view(ui: &slint::Weak<AppWindow>, view: &ReplyView, session: i32, open: bool) {
    // Any avatar download that started for an earlier view is now stale.
    WHOIS_AVATAR_EPOCH.begin_view();
    let view = view.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| apply_reply_view(&ui, session, &view, open));
}

/// The window side of `push_reply_view`. A reply that is still queued when
/// its sign-in ends is dropped.
fn apply_reply_view(ui: &AppWindow, session: i32, view: &ReplyView, open: bool) {
    if ui.get_security_session() != session {
        return;
    }
    let kind = view.kind;
    let subject = view.subject.clone();
    let network = view.network.clone();
    let rows = view.rows.clone();
    // Only the message rows of the mentions summary (no label) lead anywhere.
    let mentions = kind == "mentions_bundle";
    // A WHOIS card opens as a popup over the current view, so the chat and
    // its scroll position stay where they are.
    let popup = kind == "whois_bundle";
    let rows: Vec<ReplyRow> = rows
        .into_iter()
        .map(|(label, value)| ReplyRow {
            jump: mentions && label.is_empty(),
            label: label.into(),
            value: value.into(),
        })
        .collect();
    ui.set_reply_rows(Rc::new(slint::VecModel::from(rows)).into());
    // A WHOIS avatar arrives after the card; any new view starts
    // without the previous one's picture.
    ui.set_reply_avatar_visible(false);
    ui.set_reply_kind(kind.into());
    ui.set_reply_subject(subject.into());
    ui.set_reply_network(network.into());
    if open && popup {
        // The popup and the reply screen share the reply properties:
        // leave a reply screen so it never shows the WHOIS card.
        if ui.get_screen() == "reply" {
            ui.set_screen("connected".into());
        }
        ui.set_whois_popup_open(true);
    } else if open {
        // A stale WHOIS popup must not draw over another reply.
        ui.set_whois_popup_open(false);
        ui.set_screen("reply".into());
    }
}

/// Closes the WHOIS popup and empties the reply properties that it shares
/// with the reply screen, when the sign-in ends.
pub(crate) fn reset_reply_view(ui: &AppWindow) {
    WHOIS_AVATAR_EPOCH.begin_view();
    ui.set_whois_popup_open(false);
    ui.set_reply_rows(slint::ModelRc::default());
    ui.set_reply_kind("".into());
    ui.set_reply_subject("".into());
    ui.set_reply_network("".into());
    ui.set_reply_avatar_visible(false);
    ui.set_reply_avatar(slint::Image::default());
}

/// How a held DCC offer left the server's held set (closed on the wire).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DccResolution {
    Accepted,
    Refused,
    Expired,
}

impl DccResolution {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "accepted" => Some(Self::Accepted),
            "refused" => Some(Self::Refused),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }

    fn status_kind(self) -> &'static str {
        match self {
            Self::Accepted => "dcc-accepted",
            Self::Refused => "dcc-refused",
            Self::Expired => "dcc-expired",
        }
    }
}

/// Binary-prefixed size with one decimal above a KiB (`512 B`, `1.5 MiB`).
fn format_file_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// Accepts or refuses a held offer over REST. The panel is not changed
/// here: the offer disappears only when `dcc_offer_resolved` arrives, so
/// every device agrees on what the server actually did.
async fn answer_dcc_offer(
    state: &WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: &str,
    offer_id: &str,
    accept: bool,
) {
    let (Some(client), Some(token)) = (state.conn.client.as_ref(), state.conn.token.as_deref())
    else {
        return;
    };
    let result = if accept {
        client.accept_dcc_offer(token, network, offer_id).await
    } else {
        client.refuse_dcc_offer(token, network, offer_id).await
    };
    let Err(err) = result else {
        return;
    };
    persistence::log_line(&format!("dcc offer answer failed: {err:?}"));
    let status = dcc_answer_error_status(err.status().map(|status| status.as_u16()));
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_status_kind(status.into());
    });
}

/// Status-bar key for a failed accept/refuse, by the documented statuses.
fn dcc_answer_error_status(status: Option<u16>) -> &'static str {
    match status {
        Some(404) => "dcc-offer-gone",
        Some(429) => "dcc-rate-limited",
        Some(503) => "dcc-not-connected",
        Some(507) => "dcc-no-space",
        _ => "dcc-action-failed",
    }
}

/// Opens the archive screen for `network` and loads its list.
async fn open_archive(state: &mut WorkerState, ui: &slint::Weak<AppWindow>, network: String) {
    state.panels.archive = Some(ArchiveView {
        network,
        entries: None,
        error: None,
    });
    push_archive(state, ui, true);
    load_archive(state, ui).await;
}

/// Refetches the open archive's list. The listing is metered upstream, so
/// it runs only when the screen opens or a push says the list changed.
async fn load_archive(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let (Some(client), Some(token), Some(view)) = (
        state.conn.client.clone(),
        state.conn.token.clone(),
        state.panels.archive.as_ref(),
    ) else {
        return;
    };
    let network = view.network.clone();
    let result = client.fetch_archive(&token, &network).await;
    let Some(view) = state.panels.archive.as_mut() else {
        return;
    };
    if view.network != network {
        return;
    }
    match result {
        Ok(entries) => {
            view.entries = Some(entries);
            view.error = None;
        }
        Err(err) => {
            persistence::log_line(&format!("archive fetch failed: {err:?}"));
            view.error = Some(archive_error_key(
                err.status().map(|status| status.as_u16()),
                "archive-fetch-failed",
            ));
        }
    }
    push_archive(state, ui, false);
}

/// Deletes one archived target's scrollback. The list is not edited here:
/// the server's `archive_purged` push drives the refresh on every device.
async fn delete_archive_target(state: &mut WorkerState, ui: &slint::Weak<AppWindow>, target: &str) {
    let (Some(client), Some(token), Some(view)) = (
        state.conn.client.clone(),
        state.conn.token.clone(),
        state.panels.archive.as_ref(),
    ) else {
        return;
    };
    let network = view.network.clone();
    let Err(err) = client.delete_archive_target(&token, &network, target).await else {
        return;
    };
    persistence::log_line(&format!("archive delete failed: {err:?}"));
    if let Some(view) = state.panels.archive.as_mut() {
        if view.network == network {
            view.error = Some(archive_error_key(
                err.status().map(|status| status.as_u16()),
                "archive-delete-failed",
            ));
        }
    }
    push_archive(state, ui, false);
}

/// `429` has its own message (the listing is rate limited upstream).
fn archive_error_key(status: Option<u16>, fallback: &'static str) -> &'static str {
    if status == Some(429) {
        "archive-rate-limited"
    } else {
        fallback
    }
}

/// Mirrors the open archive into the UI; `open` also switches to its screen
/// and clears any pending delete confirmation.
fn push_archive(state: &WorkerState, ui: &slint::Weak<AppWindow>, open: bool) {
    let Some(view) = state.panels.archive.as_ref() else {
        return;
    };
    let network = view.network.clone();
    let loaded = view.entries.is_some();
    let error = view.error.unwrap_or("");
    let rows: Vec<(String, String, String)> = view
        .entries
        .iter()
        .flatten()
        .map(|entry| {
            (
                entry.target.clone(),
                entry.kind.clone(),
                format_epoch_millis(entry.last_activity),
            )
        })
        .collect();
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        let rows: Vec<ArchiveRow> = rows
            .into_iter()
            .map(|(target, kind, last_activity)| ArchiveRow {
                target: target.into(),
                kind: kind.into(),
                last_activity: last_activity.into(),
            })
            .collect();
        ui.set_archive_rows(Rc::new(slint::VecModel::from(rows)).into());
        ui.set_archive_network(network.into());
        ui.set_archive_loaded(loaded);
        ui.set_archive_error(error.into());
        if open {
            ui.set_archive_confirm_target("".into());
            ui.set_screen("archive".into());
        }
    });
}

/// Local date and time of an epoch-millisecond timestamp; out-of-range
/// values are shown raw.
fn format_epoch_millis(millis: i64) -> String {
    chrono::DateTime::from_timestamp_millis(millis)
        .map(|parsed| dates::render_date_time(&parsed.with_timezone(&chrono::Local), false))
        .unwrap_or_else(|| millis.to_string())
}

/// One validated `presence_changed` transition.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PresenceChange {
    network_id: i64,
    nick: String,
    presence: Presence,
    /// Part of the first report after a (re)registration: update the dot,
    /// but don't announce it.
    initial: bool,
}

/// Peer-away key: the network plus the peer folded with that network's
/// casemapping, so `Alice` and `alice` share one message.
fn peer_away_key(state: &WorkerState, network: &str, peer: &str) -> (String, String) {
    let casemapping = state
        .networks
        .isupport_by_network
        .get(network)
        .map(|isupport| isupport.casemapping)
        .unwrap_or(cordiale_core::isupport::CaseMapping::Rfc1459);
    (network.to_string(), casemapping.fold(peer))
}

/// The peer-away key of the open private window, if one is open.
fn current_peer_away_key(state: &WorkerState) -> Option<(String, String)> {
    if !state.windows.current_query {
        return None;
    }
    let (network, nick) = state.windows.current_channel.as_ref()?;
    Some(peer_away_key(state, network, nick))
}

/// Shows the open private window's away message, or hides the banner. The
/// banner itself is only drawn while a private window is open.
fn push_peer_away_banner(state: &WorkerState, ui: &slint::Weak<AppWindow>) {
    let (peer, message) = current_peer_away_key(state)
        .and_then(|key| {
            let message = state.networks.peer_away.get(&key)?.clone();
            let peer = state
                .windows
                .current_channel
                .as_ref()
                .map(|(_, nick)| nick.clone())
                .unwrap_or_default();
            Some((peer, message))
        })
        .map_or((String::new(), None), |(peer, message)| {
            (peer, Some(message))
        });
    let visible = message.is_some();
    let message = message.unwrap_or_default();
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| {
        ui.set_peer_away_peer(peer.into());
        ui.set_peer_away_message(message.into());
        ui.set_peer_away_visible(visible);
    });
}

/// The per-file upload limits Grappa advertises, as shown in Settings.
#[derive(Clone, Debug, PartialEq, Eq)]
struct UploadLimits {
    /// `embedded` or `litterbox`.
    host: String,
    image_bytes: u64,
    video_bytes: u64,
    /// `None` when the server omits it (Cicchetto then uses its own default).
    video_seconds: Option<u64>,
    document_bytes: u64,
    audio_bytes: u64,
}

/// Message kinds of Grappa's scrollback (`Message.kind()`), the closed set a
/// mentions entry may carry.
const SCROLLBACK_MESSAGE_KINDS: [&str; 11] = [
    "privmsg",
    "notice",
    "action",
    "join",
    "part",
    "quit",
    "nick_change",
    "mode",
    "topic",
    "kick",
    "server_event",
];

/// `/list` alone or `/list <search>`; any other text is not this command.
fn parse_list_command(body: &str) -> Option<String> {
    let trimmed = body.trim();
    let (command, rest) = trimmed
        .split_once(char::is_whitespace)
        .unwrap_or((trimmed, ""));
    command
        .eq_ignore_ascii_case("/list")
        .then(|| rest.trim().to_string())
}

/// Closes the directory pane and gives the chat its place back.
fn close_directory(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let update = take_directory(state);
    let _ = ui.upgrade_in_event_loop(move |ui| update(&ui));
}

/// Drops the worker's directory and returns the window side of the close.
/// The window is cleared also when the worker has no directory: a new
/// session starts without one while the window can still show the old one.
fn take_directory(state: &mut WorkerState) -> fn(&AppWindow) {
    state.panels.directory = None;
    reset_directory_view
}

/// Closes the directory pane and removes all the data that it shows.
fn reset_directory_view(ui: &AppWindow) {
    ui.set_directory_open(false);
    ui.set_directory_network("".into());
    ui.set_directory_query("".into());
    ui.set_directory_rows(slint::ModelRc::default());
    ui.set_directory_sort("users".into());
    ui.set_directory_status("".into());
    ui.set_directory_total("".into());
    ui.set_directory_captured_at("".into());
    ui.set_directory_captured_epoch("".into());
    ui.set_directory_age_seconds(-1);
    ui.set_directory_error("".into());
    ui.set_directory_refresh_pending(false);
    ui.set_directory_failed_reason("".into());
    ui.set_directory_has_more(false);
}

/// A directory row: joined first when it isn't, then focused, like
/// Cicchetto (the intent follows the tap). A failed join stays on the pane.
/// A parked or failed network asks first.
async fn directory_activate(state: &mut WorkerState, ui: &slint::Weak<AppWindow>, channel: String) {
    let Some(network) = state
        .panels
        .directory
        .as_ref()
        .map(|view| view.network.clone())
    else {
        return;
    };
    if !state.networks.network_ids.contains_key(&network) {
        return;
    }
    // The directory keeps the server's `LIST` spelling; window states are
    // keyed ASCII-folded, like Cicchetto's `channelKey`.
    let joined = state
        .windows
        .window_states
        .get(&window_state_key(&network, &channel))
        == Some(&ChannelWindowState::Joined);
    if !joined {
        if network_needs_reconnect(state, &network) {
            return ask_reconnect_join(state, ui, network, channel, None, JoinOrigin::Link);
        }
        let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone())
        else {
            return;
        };
        if let Err(err) = client.join_channel(&token, &network, &channel, None).await {
            persistence::log_line(&format!("directory join failed: {err:?}"));
            if let Some(view) = state.panels.directory.as_mut() {
                view.error = Some(if is_invalid_channel(&err) {
                    "directory-join-invalid"
                } else if err.is_not_registered() {
                    NETWORK_CONNECTING
                } else {
                    "directory-join-failed"
                });
            }
            push_directory(state, ui, false);
            return;
        }
    }
    // Focus the sidebar's own spelling of the window when it has one.
    let key = window_state_key(&network, &channel);
    let channel = state
        .windows
        .channel_entries
        .iter()
        .find(|(known_network, known_channel, _)| {
            window_state_key(known_network, known_channel) == key
        })
        .map(|(_, known_channel, _)| known_channel.clone())
        .unwrap_or(channel);
    write_back_read_cursor(state);
    handle_select_channel(state, ui, network, channel).await;
}

/// What a click on a channel name in a chat row does, from the state of
/// the channel window on the row's network.
#[derive(Debug, PartialEq, Eq)]
enum ChannelLinkPlan {
    /// The window exists and is joined: open it, send nothing.
    Open,
    /// No joined window: send the join request, then open the window.
    Join,
    /// A join is pending: do nothing, so no second request goes out.
    Wait,
}

fn channel_link_plan(window: Option<&ChannelWindowState>) -> ChannelLinkPlan {
    match window {
        Some(ChannelWindowState::Joined) => ChannelLinkPlan::Open,
        Some(ChannelWindowState::Pending) => ChannelLinkPlan::Wait,
        _ => ChannelLinkPlan::Join,
    }
}

/// The join step of a channel link click. Returns true when the window
/// can open: it is joined, or the server accepted the join request. A
/// pending join and a failed request return false, so no second request
/// goes out and the current window stays open. A failure shows its error
/// in the status bar. A parked or failed network asks first.
async fn channel_link_join(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: &str,
    channel: &str,
) -> bool {
    if !state.networks.network_ids.contains_key(network) {
        return false;
    }
    let key = window_state_key(network, channel);
    match channel_link_plan(state.windows.window_states.get(&key)) {
        ChannelLinkPlan::Wait => false,
        ChannelLinkPlan::Open => true,
        ChannelLinkPlan::Join => {
            if network_needs_reconnect(state, network) {
                ask_reconnect_join(
                    state,
                    ui,
                    network.to_string(),
                    channel.to_string(),
                    None,
                    JoinOrigin::Link,
                );
                return false;
            }
            let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone())
            else {
                return false;
            };
            if let Err(err) = client.join_channel(&token, network, channel, None).await {
                persistence::log_line(&format!("channel link join failed: {err:?}"));
                if is_invalid_channel(&err) {
                    set_command_status(ui, "invalid-channel", channel.to_string());
                } else if err.is_not_registered() {
                    set_network_connecting_status(ui);
                } else {
                    set_command_status(ui, "command-failed", format!("Join {channel}"));
                }
                return false;
            }
            // The server events replace this state. Until they arrive, a
            // second click waits instead of sending a second request.
            // This also replaces a stale failed, kicked or invited state.
            set_pending_window_state(
                &mut state.windows.window_states,
                &mut state.windows.window_failures,
                &mut state.windows.window_kicks,
                &mut state.windows.invited_by,
                network,
                channel,
            );
            true
        }
    }
}

/// A channel name clicked in a chat row: joined on the row's network when
/// it is not joined, then focused. A failed join keeps the open window and
/// shows the error in the status bar.
async fn channel_link_activate(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: String,
    channel: String,
) {
    if !channel_link_join(state, ui, &network, &channel).await {
        return;
    }
    let key = window_state_key(&network, &channel);
    // Focus the sidebar's own spelling of the window when it has one.
    let channel = state
        .windows
        .channel_entries
        .iter()
        .find(|(known_network, known_channel, _)| {
            window_state_key(known_network, known_channel) == key
        })
        .map(|(_, known_channel, _)| known_channel.clone())
        .unwrap_or(channel);
    write_back_read_cursor(state);
    handle_select_channel(state, ui, network, channel).await;
}

/// Seconds since `captured_epoch` (Unix seconds as pushed to the UI), or
/// -1 when there is no capture; a clock behind the server reads as 0.
fn directory_age_seconds(captured_epoch: &str, now: i64) -> i32 {
    match captured_epoch.parse::<i64>() {
        Ok(captured) => (now - captured).clamp(0, i64::from(i32::MAX)) as i32,
        Err(_) => -1,
    }
}

/// Opens the directory pane for `network` and loads its first page.
async fn open_directory(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    network: String,
    query: String,
) {
    state.panels.directory = Some(DirectoryView::new(network, query));
    push_directory(state, ui, true);
    load_directory(state, ui).await;
}

/// Fetches the first page for the open directory's sort and search,
/// replacing any loaded rows (the snapshot may have been replaced).
async fn load_directory(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let (Some(client), Some(token), Some(view)) = (
        state.conn.client.clone(),
        state.conn.token.clone(),
        state.panels.directory.as_ref(),
    ) else {
        return;
    };
    let network = view.network.clone();
    let sort = view.sort;
    let query = view.query.clone();
    let result = client
        .fetch_directory(&token, &network, sort, &query, None)
        .await;
    let Some(view) = state.panels.directory.as_mut() else {
        return;
    };
    // The view may have changed network, sort or search meanwhile.
    if view.network != network || view.sort != sort || view.query != query {
        return;
    }
    match result {
        Ok(page) => {
            view.page = Some(page);
            view.error = None;
        }
        Err(err) => {
            persistence::log_line(&format!("directory fetch failed: {err:?}"));
            view.error = Some("directory-fetch-failed");
        }
    }
    push_directory(state, ui, false);
}

/// Appends the next page after the loaded rows, when the server has more.
async fn load_more_directory(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let (Some(client), Some(token), Some(view)) = (
        state.conn.client.clone(),
        state.conn.token.clone(),
        state.panels.directory.as_ref(),
    ) else {
        return;
    };
    let Some(cursor) = view.page.as_ref().and_then(|page| page.next_cursor.clone()) else {
        return;
    };
    let network = view.network.clone();
    let sort = view.sort;
    let query = view.query.clone();
    let result = client
        .fetch_directory(&token, &network, sort, &query, Some(&cursor))
        .await;
    let Some(view) = state.panels.directory.as_mut() else {
        return;
    };
    let same_cursor = view
        .page
        .as_ref()
        .and_then(|page| page.next_cursor.as_deref())
        == Some(cursor.as_str());
    if view.network != network || !same_cursor {
        return;
    }
    match result {
        Ok(next) => {
            if let Some(page) = view.page.as_mut() {
                page.entries.extend(next.entries);
                page.next_cursor = next.next_cursor;
                page.total = next.total;
                page.captured_at = next.captured_at;
                page.status = next.status;
            }
            view.error = None;
        }
        Err(err) => {
            persistence::log_line(&format!("directory page fetch failed: {err:?}"));
            view.error = Some("directory-fetch-failed");
        }
    }
    push_directory(state, ui, false);
}

/// Asks Grappa for a fresh `LIST`. The button stays disabled until a
/// `directory_*` push (or a failed request) releases it; the new rows are
/// fetched when those pushes arrive.
async fn refresh_directory(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let (Some(client), Some(token)) = (state.conn.client.clone(), state.conn.token.clone()) else {
        return;
    };
    let Some(view) = state.panels.directory.as_mut() else {
        return;
    };
    if view.refresh_pending {
        return;
    }
    view.refresh_pending = true;
    view.failed_reason = None;
    let network = view.network.clone();
    push_directory(state, ui, false);
    if let Err(err) = client.refresh_directory(&token, &network).await {
        persistence::log_line(&format!("directory refresh failed: {err:?}"));
        if let Some(view) = state.panels.directory.as_mut() {
            if view.network == network {
                view.refresh_pending = false;
                view.error = Some(if err.is_not_registered() {
                    NETWORK_CONNECTING
                } else {
                    "directory-refresh-failed"
                });
            }
        }
        push_directory(state, ui, false);
    }
}

/// Mirrors the open directory into the UI; `open` also shows its pane (and
/// the search text, which later pushes leave alone so typing isn't
/// overwritten by an answer to an earlier query). Nothing is pushed when no
/// directory is open.
fn push_directory(state: &WorkerState, ui: &slint::Weak<AppWindow>, open: bool) {
    if let Some(update) = directory_update(state, open) {
        let _ = ui.upgrade_in_event_loop(move |ui| update(&ui));
    }
}

/// The window side of `push_directory`. It does nothing when the session of
/// `state` ended before it runs, so a late reply can't restore old rows.
fn directory_update(
    state: &WorkerState,
    open: bool,
) -> Option<impl FnOnce(&AppWindow) + Send + 'static> {
    let view = state.panels.directory.as_ref()?;
    let session = state.prefs.prefs_session;
    let network = view.network.clone();
    let sort = view.sort;
    let query = view.query.clone();
    let error = view.error.unwrap_or("");
    let refresh_pending = view.refresh_pending;
    let failed_reason = view.failed_reason.clone().unwrap_or_default();
    let (rows, status, total, captured_at, captured_epoch, has_more) = match &view.page {
        Some(page) => (
            directory_rows(page, &network, &state.windows.window_states),
            page.status.clone(),
            page.total.to_string(),
            page.captured_at
                .as_deref()
                .map(format_iso_timestamp)
                .unwrap_or_default(),
            page.captured_at
                .as_deref()
                .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
                .map(|parsed| parsed.timestamp().to_string())
                .unwrap_or_default(),
            page.next_cursor.is_some(),
        ),
        None => (
            Vec::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            false,
        ),
    };
    let age = directory_age_seconds(&captured_epoch, chrono::Utc::now().timestamp());
    Some(move |ui: &AppWindow| {
        if !prefs_session_matches(session) {
            return;
        }
        ui.set_directory_rows(Rc::new(slint::VecModel::from(rows)).into());
        ui.set_directory_network(network.into());
        ui.set_directory_sort(sort.into());
        ui.set_directory_status(status.into());
        ui.set_directory_total(total.into());
        ui.set_directory_captured_at(captured_at.into());
        ui.set_directory_captured_epoch(captured_epoch.into());
        ui.set_directory_age_seconds(age);
        ui.set_directory_error(error.into());
        ui.set_directory_refresh_pending(refresh_pending);
        ui.set_directory_failed_reason(failed_reason.into());
        ui.set_directory_has_more(has_more);
        if open {
            ui.set_directory_query(query.into());
            ui.set_screen("connected".into());
            ui.set_directory_open(true);
        }
    })
}

/// The directory page as UI rows: the topic with its mIRC formatting
/// stripped, and `joined` from the network's window states.
fn directory_rows(
    page: &DirectoryPage,
    network: &str,
    window_states: &HashMap<(String, String), ChannelWindowState>,
) -> Vec<DirectoryRow> {
    page.entries
        .iter()
        .map(|entry| {
            let topic: String = entry
                .topic
                .as_deref()
                .map(|topic| {
                    cordiale_core::formatting::parse_mirc_text(topic)
                        .into_iter()
                        .map(|segment| segment.text)
                        .collect()
                })
                .unwrap_or_default();
            DirectoryRow {
                name: entry.name.clone().into(),
                users: entry.user_count.to_string().into(),
                topic: topic.into(),
                featured: entry.featured,
                joined: window_states.get(&window_state_key(network, &entry.name))
                    == Some(&ChannelWindowState::Joined),
            }
        })
        .collect()
}

/// Local-time rendering of an ISO-8601 timestamp; an unparsable value is
/// shown as sent.
fn format_iso_timestamp(raw: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(raw)
        .map(|parsed| dates::render_date_time(&parsed.with_timezone(&chrono::Local), false))
        .unwrap_or_else(|_| raw.to_string())
}

/// File extension Slint's image loader needs, from the avatar's
/// `Content-Type`; `None` for formats it can't decode.
fn avatar_extension(content_type: Option<&str>) -> Option<&'static str> {
    let mime = content_type?.split(';').next()?.trim();
    match mime {
        "image/png" => Some("png"),
        "image/jpeg" | "image/jpg" => Some("jpg"),
        "image/gif" => Some("gif"),
        "image/webp" => Some("webp"),
        "image/bmp" | "image/x-ms-bmp" => Some("bmp"),
        _ => None,
    }
}

/// The twelve LUSERS counters in display order, each with its reply label.
const LUSERS_COUNTERS: [(&str, &str); 12] = [
    ("total_users", "lusers-total-users"),
    ("invisible", "lusers-invisible"),
    ("servers", "lusers-servers"),
    ("operators", "lusers-operators"),
    ("unknown_connections", "lusers-unknown-connections"),
    ("channels_formed", "lusers-channels-formed"),
    ("local_clients", "lusers-local-clients"),
    ("local_servers", "lusers-local-servers"),
    ("current_local", "lusers-current-local"),
    ("max_local", "lusers-max-local"),
    ("current_global", "lusers-current-global"),
    ("max_global", "lusers-max-global"),
];

/// Common channel prefixes, used only to tell a channel argument from a mode
/// letter in `/banlist`. `+` is left out on purpose: `/banlist +e` means the
/// exception list, not a modeless `+e` channel.
fn looks_like_channel(name: &str) -> bool {
    name.starts_with(['#', '&', '!'])
}

/// A slash command sent as a user-topic verb and answered by a push (a
/// requester reply, or the `invite_ack` acknowledgement): the WS verb plus
/// its payload without `network_id` (added by `send_user_verb`), or `Usage`
/// when a required argument is missing.
#[derive(Debug, PartialEq)]
enum ReplyCommand {
    Request { verb: &'static str, payload: Value },
    Usage,
}

/// Parses the reply-producing slash commands. `current_target` is the open
/// window's channel (or query nick), used when an argument is optional.
fn parse_reply_command(body: &str, current_target: &str) -> Option<ReplyCommand> {
    let mut words = body.split_whitespace();
    let command = words.next()?.to_ascii_lowercase();
    let args: Vec<&str> = words.collect();
    match command.as_str() {
        "/who" => {
            let target = args.first().copied().unwrap_or(current_target);
            if target.is_empty() {
                return Some(ReplyCommand::Usage);
            }
            Some(ReplyCommand::Request {
                verb: "who",
                payload: serde_json::json!({ "channel": target }),
            })
        }
        "/info" => Some(ReplyCommand::Request {
            verb: "info",
            payload: serde_json::json!({}),
        }),
        "/version" => Some(ReplyCommand::Request {
            verb: "version",
            payload: serde_json::json!({}),
        }),
        // Same payload the member context menu sends; `server` asks a
        // specific server (the two-argument IRC form) or stays `null`.
        "/whois" => {
            let Some(nick) = args.first() else {
                return Some(ReplyCommand::Usage);
            };
            Some(ReplyCommand::Request {
                verb: "whois",
                payload: serde_json::json!({
                    "nick": nick,
                    "server": args.get(1),
                    "source": "user",
                }),
            })
        }
        "/whowas" => {
            let Some(nick) = args.first() else {
                return Some(ReplyCommand::Usage);
            };
            Some(ReplyCommand::Request {
                verb: "whowas",
                payload: serde_json::json!({ "nick": nick }),
            })
        }
        // `/banlist [#channel] [mode]`: the open channel by default, and the
        // server itself defaults the list to `b`, so the mode is sent only
        // when given.
        "/banlist" => {
            let (channel, rest) = match args.first() {
                Some(first) if looks_like_channel(first) => (*first, &args[1..]),
                _ => (current_target, &args[..]),
            };
            if !looks_like_channel(channel) {
                return Some(ReplyCommand::Usage);
            }
            let payload = match rest.first().map(|mode| mode.trim_start_matches('+')) {
                Some(mode) if !mode.is_empty() => {
                    serde_json::json!({ "channel": channel, "mode": mode })
                }
                _ => serde_json::json!({ "channel": channel }),
            };
            Some(ReplyCommand::Request {
                verb: "banlist",
                payload,
            })
        }
        // An optional server argument targets another server's MOTD/ADMIN.
        "/motd" | "/admin" => {
            let verb = if command == "/motd" { "motd" } else { "admin" };
            let payload = match args.first() {
                Some(target) => serde_json::json!({ "target": target }),
                None => serde_json::json!({}),
            };
            Some(ReplyCommand::Request { verb, payload })
        }
        // `/invite <nick> [#channel]`: the open channel by default. The ircd's
        // acknowledgement arrives as `invite_ack`; nothing is shown before it.
        "/invite" => {
            let Some(nick) = args.first() else {
                return Some(ReplyCommand::Usage);
            };
            let channel = args.get(1).copied().unwrap_or(current_target);
            if !looks_like_channel(channel) {
                return Some(ReplyCommand::Usage);
            }
            Some(ReplyCommand::Request {
                verb: "invite",
                payload: serde_json::json!({ "channel": channel, "nick": nick }),
            })
        }
        // `/lusers [mask [server]]`: both optional and positional, mask
        // first; a server is never sent without a mask.
        "/lusers" => {
            let mut payload = serde_json::Map::new();
            if let Some(mask) = args.first() {
                payload.insert("mask".to_string(), Value::from(*mask));
            }
            if let Some(server) = args.get(1) {
                payload.insert("server".to_string(), Value::from(*server));
            }
            Some(ReplyCommand::Request {
                verb: "lusers",
                payload: Value::Object(payload),
            })
        }
        _ => None,
    }
}

impl NetworkLifecycleKind {
    fn wire_name(self) -> &'static str {
        match self {
            Self::Attached => "network_attached",
            Self::Detached => "network_detached",
        }
    }

    fn parse(
        self,
        payload: &Value,
        carrier_topic: &str,
        identifier: &str,
    ) -> Option<(i64, String)> {
        parse_network_lifecycle_event(payload, carrier_topic, identifier, self.wire_name())
    }
}

enum QueryTopicResolution<'a> {
    Active(&'a QueryWindow),
    Stale,
    Untracked,
}

/// First protocol version where a nick change moves nothing server-side: a
/// renamed peer's next message opens a new query window and the old one
/// keeps its history, so there is no rename to infer.
const NICK_CHANGE_MOVES_NOTHING_PROTOCOL: u32 = 37;

fn load_remembered_server_url() -> String {
    persistence::load_servers_file()
        .ok()
        .and_then(|file| {
            file.selected_server_base_url
                .or_else(|| file.servers.first().map(|server| server.base_url.clone()))
        })
        .map(|url| normalize_server_url(&url))
        .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string())
}

/// Remembers the last server URL the user tried, regardless of whether the
/// connection attempt succeeds — so it's pre-filled again next launch.
fn remember_server_url(server_url: &str) {
    log_servers_update(persistence::update_servers_file(|file| {
        file.selected_server_base_url = Some(normalize_server_url(server_url));
    }));
}

/// Logs a failed `servers.json` update, without the error: it could quote
/// the file's content.
fn log_servers_update(result: Result<(), persistence::PersistenceError>) {
    if result.is_err() {
        persistence::log_line("servers.json was not updated");
    }
}

/// Shows the passkey origin saved for `server_url` in the origin field.
fn load_passkey_origin_field(ui: &AppWindow, server_url: &str) {
    let saved = persistence::load_passkey_origin_override(server_url).unwrap_or_default();
    ui.set_passkey_origin(saved.into());
    ui.set_passkey_origin_saved(false);
}

/// Saves what the origin field holds for `server_url` when signing in, so
/// the passkey ceremony that may follow uses it. An invalid entry is left
/// out: the connect screen doesn't let it through.
fn save_passkey_origin_field(ui: &AppWindow, server_url: &str) {
    let _ = persistence::save_passkey_origin_override(
        server_url,
        &check_override(&ui.get_passkey_origin()),
    );
}

/// Called only after a successful non-guest bootstrap. Grappa's returned
/// bearer is written to the CredentialStore under the server URL, while
/// `servers.json` records its kind. The typed password is kept separately
/// and only in the OS keyring (`remember_login_password`).
fn remember_profile(server_url: &str, identifier: &str, bearer: &str) {
    if let Ok(store) = resolve_credential_store() {
        let _ = store.set_secret(server_url, identifier, bearer);
    }

    log_servers_update(persistence::update_servers_file(|file| {
        file.remember_profile(server_url, identifier);
    }));
}

/// The saved profile for `server_url`, shared by the form prefill and the
/// automatic sign-in. It is the remembered profile that
/// `selected_profile_identifier` names. Fallback: when this server has no
/// such profile, it is the first remembered profile of the server.
fn select_saved_profile<'a>(
    file: &'a persistence::ServersFile,
    server_url: &str,
) -> Option<&'a Profile> {
    let remembered = || {
        file.profiles
            .iter()
            .filter(|profile| profile.server_base_url == server_url && profile.remembered)
    };
    remembered()
        .find(|profile| {
            file.selected_profile_identifier.as_deref() == Some(profile.identifier.as_str())
        })
        .or_else(|| remembered().next())
}

/// Anonymous visitor bearers are kept apart from account profiles. This
/// lets a returning guest reclaim the same nickname without adding a guest
/// to `servers.json` or replacing an account credential with the same name.
fn guest_bearer_service(server_url: &str) -> String {
    format!("{server_url}#guest-bearer")
}

fn remember_guest_bearer(server_url: &str, identifier: &str, bearer: &str) {
    if identifier.is_empty() || bearer.is_empty() {
        return;
    }
    let stored = resolve_credential_store()
        .and_then(|store| store.set_secret(&guest_bearer_service(server_url), identifier, bearer))
        .is_ok();
    if !stored {
        persistence::log_line(
            "guest bearer could not be persisted; reconnect may require a new nickname",
        );
    }
}

fn remembered_guest_bearer(server_url: &str, identifier: &str) -> Option<String> {
    if identifier.is_empty() {
        return None;
    }
    resolve_credential_store()
        .ok()?
        .get_secret(&guest_bearer_service(server_url), identifier)
        .ok()
        .flatten()
        .filter(|bearer| !bearer.is_empty())
}

fn forget_guest_bearer(server_url: &str, identifier: &str) {
    if identifier.is_empty() {
        return;
    }
    if let Ok(store) = resolve_credential_store() {
        let _ = store.delete_secret(&guest_bearer_service(server_url), identifier);
    }
}

/// The base URLs of every server previously connected to successfully, for
/// the connect screen's quick-switch list.
fn known_servers_model() -> slint::ModelRc<slint::SharedString> {
    let file = persistence::load_servers_file().unwrap_or_default();
    let urls: Vec<slint::SharedString> = file
        .servers
        .into_iter()
        .map(|server| server.base_url.into())
        .collect();
    Rc::new(slint::VecModel::from(urls)).into()
}

/// Pre-fills the identifier of the saved profile for `server_url` (see
/// `select_saved_profile`), and the password field from the login password
/// kept in the OS keyring.
/// The stored bearer is never shown; it is used by the saved-profile
/// sign-in and by the automatic sign-in at launch.
fn prefill_remembered_profile(ui: &AppWindow, server_url: &str) {
    clear_password_field(ui);
    ui.set_saved_profile_identifier("".into());
    ui.set_saved_profile_server_url("".into());
    let file = persistence::load_servers_file().unwrap_or_default();
    let Some(profile) = select_saved_profile(&file, server_url) else {
        return;
    };

    ui.set_identifier(profile.identifier.clone().into());
    // The kept login password fills the (masked) field, so Connect works
    // without typing it again; a blank field would mean guest sign-in.
    if let Some(password) = remembered_login_password(server_url, &profile.identifier) {
        fill_saved_password(ui, server_url, &profile.identifier, &password);
    }
    if matches!(
        remembered_profile_credential(server_url, &profile.identifier),
        RememberedProfileCredential::Bearer(_)
    ) {
        ui.set_saved_profile_identifier(profile.identifier.clone().into());
        ui.set_saved_profile_server_url(server_url.into());
    }
}

/// Puts a saved login password in the connect form, bound to its profile.
fn fill_saved_password(ui: &AppWindow, server_url: &str, identifier: &str, password: &str) {
    ui.set_password(password.into());
    ui.set_saved_password_server_url(server_url.into());
    ui.set_saved_password_identifier(identifier.into());
}

fn clear_password_field(ui: &AppWindow) {
    ui.set_password("".into());
    ui.set_saved_password_server_url("".into());
    ui.set_saved_password_identifier("".into());
}

/// False when the form holds a saved password of another server or account.
/// `server_url` is normalized. A typed password has no saved owner.
fn password_belongs_to(ui: &AppWindow, server_url: &str, identifier: &str) -> bool {
    let saved_server_url = ui.get_saved_password_server_url();
    saved_server_url.is_empty()
        || (normalize_server_url(&saved_server_url) == server_url
            && ui.get_saved_password_identifier() == identifier)
}

enum RememberedProfileCredential {
    None,
    NeedsReauthentication,
    Bearer(String),
}

/// Returns a saved Grappa bearer only when `servers.json` marks the value as
/// a bearer written by the current persistence flow. Older releases stored
/// the entered password/client token under the same key; those values are
/// never reused as bearer credentials and are removed on a form Connect.
fn remembered_profile_credential(
    server_url: &str,
    identifier: &str,
) -> RememberedProfileCredential {
    if identifier.is_empty() {
        return RememberedProfileCredential::None;
    }

    let file = persistence::load_servers_file().unwrap_or_default();
    let Some(profile) = file.profiles.iter().find(|profile| {
        profile.server_base_url == server_url
            && profile.identifier == identifier
            && profile.remembered
    }) else {
        return RememberedProfileCredential::None;
    };

    if profile.auth_method != AuthMethod::BearerToken {
        return RememberedProfileCredential::NeedsReauthentication;
    }

    let Ok(store) = resolve_credential_store() else {
        return RememberedProfileCredential::NeedsReauthentication;
    };
    match store.get_secret(server_url, identifier) {
        Ok(Some(bearer)) if !bearer.is_empty() => RememberedProfileCredential::Bearer(bearer),
        _ => RememberedProfileCredential::NeedsReauthentication,
    }
}

/// Removes a value written by the old implementation, which persisted the
/// form's password/client-token input under the same key now used for the
/// returned bearer. The profile metadata lets us distinguish it safely.
fn discard_legacy_profile_secret(server_url: &str, identifier: &str) {
    if identifier.is_empty() {
        return;
    }

    let file = persistence::load_servers_file().unwrap_or_default();
    let is_legacy_profile = file.profiles.iter().any(|profile| {
        profile.server_base_url == server_url
            && profile.identifier == identifier
            && profile.auth_method != AuthMethod::BearerToken
    });
    if is_legacy_profile {
        if let Ok(store) = resolve_credential_store() {
            let _ = store.delete_secret(server_url, identifier);
        }
    }
}

/// Best-effort removal of a bearer that Grappa has rejected. The profile's
/// marker remains so a later explicit saved-profile attempt requests fresh
/// credentials instead of interpreting it as a password or guest choice.
fn forget_remembered_bearer(server_url: &str, identifier: &str) {
    let file = persistence::load_servers_file().unwrap_or_default();
    let is_bearer_profile = file.profiles.iter().any(|profile| {
        profile.server_base_url == server_url
            && profile.identifier == identifier
            && profile.remembered
            && profile.auth_method == AuthMethod::BearerToken
    });
    if is_bearer_profile {
        if let Ok(store) = resolve_credential_store() {
            let _ = store.delete_secret(server_url, identifier);
        }
    }
}

/// Keyring service for a profile's login password (or client token), kept
/// apart from the bearer stored under the bare server URL.
fn login_password_service(server_url: &str) -> String {
    format!("{server_url}#login-password")
}

/// Keeps the password typed for a successful sign-in, only in the OS
/// keyring: the obfuscated file fallback is not safe enough for it, so
/// without a keyring nothing is stored.
fn remember_login_password(server_url: &str, identifier: &str, password: &str) {
    if identifier.is_empty() || password.is_empty() || !KeyringCredentialStore::is_available() {
        return;
    }
    let _ = KeyringCredentialStore.set_secret(
        &login_password_service(server_url),
        identifier,
        password,
    );
}

/// The login password kept for a profile, if the OS keyring has one.
fn remembered_login_password(server_url: &str, identifier: &str) -> Option<String> {
    if identifier.is_empty() || !KeyringCredentialStore::is_available() {
        return None;
    }
    KeyringCredentialStore
        .get_secret(&login_password_service(server_url), identifier)
        .ok()
        .flatten()
        .filter(|password| !password.is_empty())
}

/// Drops a kept login password Grappa no longer accepts.
fn forget_login_password(server_url: &str, identifier: &str) {
    if identifier.is_empty() || !KeyringCredentialStore::is_available() {
        return;
    }
    let _ = KeyringCredentialStore.delete_secret(&login_password_service(server_url), identifier);
}

/// The identifier to sign in with at launch on `server_url`: the one of the
/// saved profile (see `select_saved_profile`), if it has a stored bearer or a
/// kept login password.
fn auto_connect_identifier(server_url: &str) -> Option<String> {
    let file = persistence::load_servers_file().unwrap_or_default();
    let profile = select_saved_profile(&file, server_url)?;
    let has_bearer = matches!(
        remembered_profile_credential(server_url, &profile.identifier),
        RememberedProfileCredential::Bearer(_)
    );
    (has_bearer || remembered_login_password(server_url, &profile.identifier).is_some())
        .then(|| profile.identifier.clone())
}

fn set_auto_connect(enabled: bool) {
    if persistence::load_settings().is_ok_and(|settings| settings.auto_connect == enabled) {
        return;
    }
    let _ = persistence::update_settings(|settings| settings.auto_connect = enabled);
}

fn show_reauthentication_required(ui: &slint::Weak<AppWindow>) {
    let ui = ui.clone();
    let _ = ui.upgrade_in_event_loop(|ui| {
        ui.set_connecting(false);
        ui.set_saved_profile_identifier("".into());
        ui.set_saved_profile_server_url("".into());
        ui.set_status_kind("reauthentication-required".into());
        ui.set_status_message("".into());
    });
}

fn language_from_code(code: &str) -> Option<persistence::Language> {
    match code {
        "en" => Some(persistence::Language::En),
        "it" => Some(persistence::Language::It),
        "fr" => Some(persistence::Language::Fr),
        "de" => Some(persistence::Language::De),
        "es" => Some(persistence::Language::Es),
        _ => None,
    }
}

/// The bundled-translation directory name for a language — matches the
/// `crates/cordiale-ui/lang/<code>/LC_MESSAGES/cordiale-ui.po` layout.
/// English has no `.po` file: it's the untranslated source text, and
/// `select_bundled_translation` is simply never called for it.
fn language_code(language: persistence::Language) -> &'static str {
    match language {
        persistence::Language::En => "en",
        persistence::Language::It => "it",
        persistence::Language::Fr => "fr",
        persistence::Language::De => "de",
        persistence::Language::Es => "es",
    }
}

fn theme_to_slint(theme: Theme) -> slint::SharedString {
    match theme {
        Theme::Light => "light".into(),
        Theme::Dark => "dark".into(),
    }
}

/// The current calendar year, for Settings > Credits' copyright line.
/// Approximated from the Unix clock using the average Gregorian year
/// length — no `chrono` dependency needed for a value only ever shown to
/// a human, and the average-year approximation can be off by at most a
/// fraction of a day around a year boundary, never a whole year.
fn current_year() -> i32 {
    const SECONDS_PER_YEAR: f64 = 365.2425 * 86_400.0;
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    1970 + (seconds as f64 / SECONDS_PER_YEAR) as i32
}

/// Sets `status-kind` (and `status-protocol-version` where needed) so
/// `appwindow.slint`'s `status-text()` can render a translated message —
/// this function never produces English text itself, only a
/// machine-readable key.
fn apply_bootstrap_error(ui: &AppWindow, err: &BootstrapError) {
    match err {
        BootstrapError::IncompatibleServer(compat) => {
            ui.set_status_kind("protocol-too-old".into());
            ui.set_status_protocol_version(compat.protocol_version as i32);
        }
        BootstrapError::Config(_) => {
            ui.set_status_kind("unreachable".into());
        }
        BootstrapError::Login(LoginError::InvalidCredentials) => {
            ui.set_status_kind("wrong-credentials".into());
        }
        // Only reached without a TOTP challenge: a passkey is the account's
        // only second factor, and this platform can't run the ceremony.
        BootstrapError::Login(LoginError::TwoFactorRequired(_)) => {
            ui.set_status_kind("two-factor-passkey-only".into());
        }
        BootstrapError::TwoFactor(err) => {
            ui.set_status_kind(totp_error_key(err).into());
        }
        BootstrapError::Recovery(err) => {
            ui.set_status_kind(recovery_error_key(err).into());
        }
        BootstrapError::ShareToken(err) => {
            ui.set_status_kind(share_consume_error_key(err).into());
        }
        BootstrapError::Login(LoginError::TooManyAttempts) => {
            ui.set_status_kind("too-many-attempts".into());
        }
        BootstrapError::Login(LoginError::Refused {
            code: Some(code),
            retry_after,
            ..
        }) if login_refusal_kind(code).is_some() => {
            let kind = if code == "anon_collision" && retry_after.is_some_and(|secs| secs >= 3600) {
                "guest-nick-taken-hours"
            } else {
                login_refusal_kind(code).unwrap_or("login-failed")
            };
            ui.set_status_message(
                retry_after
                    .map(|secs| {
                        if kind == "guest-nick-taken-hours" {
                            secs.div_ceil(3600).to_string()
                        } else {
                            secs.to_string()
                        }
                    })
                    .unwrap_or_default()
                    .into(),
            );
            ui.set_status_kind(kind.into());
        }
        BootstrapError::Login(_) => {
            ui.set_status_kind("login-failed".into());
        }
        BootstrapError::BearerRejected => {
            ui.set_status_kind("reauthentication-required".into());
        }
        BootstrapError::Boot(_) | BootstrapError::Me(_) => {
            let (kind, message) = boot_failure_status(err.boot_failure_kind());
            ui.set_status_message(message.into());
            ui.set_status_kind(kind.into());
        }
    }
}

/// The status key and the `status-message` text for the last failure of
/// `/boot` or `/me`: the HTTP status number for a server status, nothing
/// for the other kinds.
fn boot_failure_status(kind: Option<FailureKind>) -> (&'static str, String) {
    match kind {
        Some(FailureKind::Status(code)) => ("boot-me-server-error", code.to_string()),
        Some(FailureKind::Timeout) => ("boot-me-timeout", String::new()),
        _ => ("boot-me-failed", String::new()),
    }
}

/// The status key for a login refusal Grappa names in its `error` field,
/// for the codes a guest sign-in can run into.
fn login_refusal_kind(code: &str) -> Option<&'static str> {
    match code {
        "anon_collision" => Some("guest-nick-taken"),
        "nick_in_use" => Some("guest-nick-in-use"),
        "malformed_nick" => Some("guest-nick-invalid"),
        "captcha_required" => Some("guest-captcha-required"),
        "too_many_sessions" | "ip_cap_exceeded" => Some("guest-too-many-sessions"),
        // The limit of the network, not of this source address.
        "network_busy" => Some("guest-network-full"),
        _ => None,
    }
}

/// Only terminal proof failures invalidate a visitor bearer. A rate limit,
/// session cap, server error or transport failure must leave it available
/// for a later retry of the same nickname.
fn stale_guest_bearer(error: &BootstrapError) -> bool {
    match error {
        BootstrapError::Login(LoginError::InvalidCredentials) => true,
        BootstrapError::Login(LoginError::Refused { status, code, .. }) => {
            status.as_u16() == 409 && code.as_deref() == Some("anon_collision")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod translation_tests;
