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

//! Typed payloads for the Grappa REST bootstrap and login endpoints.
//!
//! These are data shapes only: no HTTP transport lives here yet (see
//! `docs/protocol-notes.md` §1 for the endpoints and §7 for the bootstrap
//! sequencing this crate will eventually drive). Fields not explicitly
//! documented by the client protocol are kept as opaque JSON rather than
//! guessed at, per the project's rule that Grappa's actual contract is the
//! only authority for shape and capability.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::e2e_device_routes::check_compact_json;
use crate::e2e_wire::{
    as_object, check_addresses, is_did_shape, reject_unknown_fields, required_str, Verb, WireError,
    SEND_PAYLOAD_MAX_BYTES, SEND_PAYLOAD_MAX_LINES, WILDCARD,
};
use crate::persistence::Language;
use crate::slash::{is_channel, is_statusmsg_target};

/// Response body of `GET /api/config`, the first, unauthenticated call a
/// client makes.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ConfigResponse {
    pub server: String,
    /// Diagnostic only — never use this for compatibility decisions, use
    /// `protocol_version`/`min_protocol_version` instead.
    pub version: String,
    pub protocol_version: u32,
    pub min_protocol_version: u32,
    /// Absent on servers older than 2026-08-14: a missing value means "too
    /// old for encrypted push", not a decoding failure.
    #[serde(default)]
    pub push_content_encoding: Option<String>,
}

/// Request body of `POST /auth/login`.
///
/// `password` carries either an actual password or a per-client token —
/// both travel on the same wire field (see `docs/protocol-notes.md` §1).
/// The bearer returned by Grappa after a successful login is a separate
/// credential and must be sent directly as `Authorization: Bearer`, never
/// placed in this request field. An empty `password` is left out of the
/// body: that's a guest sign-in under the `identifier` nickname, the same
/// `{identifier}` body Cicchetto sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoginRequest {
    pub identifier: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
}

/// Successful (`200`) response body of `POST /auth/login`.
///
/// `subject`'s shape isn't documented by the client protocol, so it's kept
/// as opaque JSON rather than guessed at.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct LoginResponse {
    pub token: String,
    #[serde(default)]
    pub subject: Value,
}

/// Response body of `POST /me/share-token`: a single-use credential that
/// signs a second device into this same identity. `expires_at` is the
/// absolute ISO 8601 instant after which Grappa refuses it (ten minutes
/// after minting).
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct ShareTokenMint {
    pub token: String,
    pub expires_at: String,
}

// A share token is a credential: keep it out of any `{:?}` that ends up in
// a log line.
impl std::fmt::Debug for ShareTokenMint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareTokenMint")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// A WebAuthn ceremony Grappa started (`{challenge_id, public_key}`): the
/// id goes back with the authenticator's answer, `public_key` holds the
/// options in Grappa's snake_case spelling. Binary values are base64url
/// without padding, on the way in and out.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PasskeyOptions<T> {
    pub challenge_id: String,
    pub public_key: T,
}

/// A credential the authenticator may answer with.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PasskeyDescriptor {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
    #[serde(default)]
    pub transports: Vec<String>,
}

/// `public_key` of an assertion (sign-in or mode change). The
/// `clientDataJSON` challenge must be `challenge` as sent, and its origin
/// Grappa's passkey origin exactly, whose host is `rp_id`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PasskeyRequestOptions {
    pub challenge: String,
    pub rp_id: String,
    /// Milliseconds.
    pub timeout: Option<u64>,
    pub user_verification: Option<String>,
    /// Empty on the passwordless door, which only a discoverable credential
    /// can answer.
    #[serde(default)]
    pub allow_credentials: Vec<PasskeyDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PasskeyRelyingParty {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PasskeyUser {
    pub id: String,
    pub name: String,
    pub display_name: String,
}

/// An accepted key type: `-7` (ES256) or `-257` (RS256) today.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PasskeyCredentialParameter {
    #[serde(rename = "type")]
    pub kind: String,
    pub alg: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct PasskeyAuthenticatorSelection {
    pub resident_key: Option<String>,
    pub user_verification: Option<String>,
}

/// `public_key` of a registration. Grappa asks for `attestation: "none"`
/// and accepts nothing else in practice, so an attestation straight from
/// a device must be rewritten to the `none` format before it's sent.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PasskeyCreationOptions {
    pub challenge: String,
    pub rp: PasskeyRelyingParty,
    pub user: PasskeyUser,
    pub pub_key_cred_params: Vec<PasskeyCredentialParameter>,
    /// Milliseconds.
    pub timeout: Option<u64>,
    pub attestation: Option<String>,
    #[serde(default)]
    pub authenticator_selection: PasskeyAuthenticatorSelection,
}

/// An authenticator's assertion, as the passkey sign-in and mode doors
/// take it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PasskeyAssertion {
    pub challenge_id: String,
    pub raw_id: String,
    pub authenticator_data: String,
    /// The exact bytes the authenticator signed the hash of.
    pub client_data_json: String,
    pub signature: String,
    pub user_handle: Option<String>,
}

/// A newly created credential, for `POST /me/passkeys/registration`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PasskeyCredential {
    pub challenge_id: String,
    pub raw_id: String,
    pub attestation_object: String,
    pub client_data_json: String,
    pub transports: Vec<String>,
}

/// How the account uses its passkeys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyMode {
    Disabled,
    SecondFactor,
    Passwordless,
}

/// `GET /me/passkeys`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PasskeyStatus {
    pub mode: PasskeyMode,
    #[serde(default)]
    pub passkeys: Vec<PasskeySummary>,
}

/// One registered passkey; timestamps are ISO 8601 (UTC).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PasskeySummary {
    pub id: String,
    pub name: Option<String>,
    pub inserted_at: String,
    /// `None` until the passkey is first used.
    pub last_used_at: Option<String>,
}

/// `POST /me/passkeys/passwordless/recovery`: the recovery codes to show
/// before passwordless is armed, and the token (valid ten minutes) that
/// proves they were shown. The codes only become valid once the mode
/// change completes. No `Debug`: both fields are credentials.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct PasswordlessRecovery {
    pub recovery_codes: Vec<String>,
    pub recovery_token: String,
}

/// Response body of `GET /boot`, the cold-start aggregate endpoint.
///
/// `networks`, `channels` and `heads` don't have a fully published field
/// schema (see `docs/protocol-notes.md` §4), so each entry is kept as
/// opaque JSON: Cordiale reads what it needs from a specific entry once
/// that shape is confirmed, rather than guessing a rigid struct now.
#[derive(Debug, Clone, Deserialize)]
pub struct BootResponse {
    pub networks: Vec<Value>,
    /// Keyed by network slug; only present for a network the account owns.
    #[serde(default)]
    pub channels: HashMap<String, Vec<Value>>,
    /// Keyed by network slug, then channel; only present for a channel that
    /// actually has history.
    #[serde(default)]
    pub heads: HashMap<String, HashMap<String, Vec<Value>>>,
}

/// Response body of `GET /me`: read cursors, unread counts and badge count
/// in bulk, plus admin status. The first three have no published field
/// schema, so they stay opaque JSON. `is_admin` does have a confirmed
/// source: Cicchetto's real `MeResponse` type and its own comment pointing
/// at the server implementation (`lib/grappa_web/controllers/me_json.ex`,
/// `MeJSON.show/1`) — a top-level boolean here, never under `subject` on
/// the login/boot response, which doesn't carry it at all.
#[derive(Debug, Clone, Deserialize)]
pub struct MeResponse {
    #[serde(default)]
    pub read_cursors: Value,
    #[serde(default)]
    pub unread_counts: Value,
    #[serde(default)]
    pub badge_count: Value,
    #[serde(default)]
    pub is_admin: bool,
    /// `"user"` or `"visitor"`.
    #[serde(default)]
    pub kind: Option<String>,
    /// The subject id: a visitor's is the stable key of its topics.
    #[serde(default)]
    pub id: Option<Value>,
    /// The account name, for a user subject.
    #[serde(default)]
    pub name: Option<String>,
    /// A visitor's services registration (identity-wide: true when any of
    /// its networks holds a credential with a committed secret). Absent for
    /// a user.
    #[serde(default)]
    pub registered: Option<bool>,
    /// The home page's data (`home_data`), populated for both subject kinds.
    #[serde(default)]
    pub home_data: Option<HomeData>,
}

/// `home_data` on `GET /me`: the subject's attached networks as home rows,
/// plus the networks it may attach with one tap (`POST /session/networks`),
/// which includes its own detached bindings (protocol v28).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct HomeData {
    #[serde(default)]
    pub networks: Vec<HomeNetworkRow>,
    #[serde(default)]
    pub available_networks: Vec<AvailableNetworkRow>,
}

/// One attached network on the home page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct HomeNetworkRow {
    pub slug: String,
    #[serde(default)]
    pub nick: String,
    /// `connected`, `failing`, `parked` or `failed`.
    #[serde(default)]
    pub connection_state: String,
    #[serde(default)]
    pub connection_state_reason: Option<String>,
    /// The reason as a stable code (protocol 70). The set can grow.
    #[serde(default)]
    pub connection_state_code: Option<String>,
    /// What the IRC server said, beside the code (protocol 70).
    #[serde(default)]
    pub connection_state_detail: Option<String>,
    /// The credential carries a NickServ secret, so `/recover` has
    /// something to identify with.
    #[serde(default)]
    pub recoverable: bool,
}

/// A network the subject can attach from the home page.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AvailableNetworkRow {
    pub slug: String,
}

/// One operator-curated channel of `GET /networks/:slug/featured`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FeaturedChannel {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

/// Response body of `GET /networks/:slug/featured`.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct FeaturedChannelsResponse {
    #[serde(default)]
    pub(crate) channels: Vec<FeaturedChannel>,
}

impl MeResponse {
    /// The label Grappa builds the subject's realtime topics from
    /// (`grappa:user:<label>/...`, `Grappa.Subject.label/1`): the account
    /// name as stored for a user, `visitor:<id>` for a visitor. `None`
    /// when `/me` doesn't say.
    pub fn topic_label(&self) -> Option<String> {
        match self.kind.as_deref()? {
            "user" => self.name.clone().filter(|name| !name.is_empty()),
            "visitor" => {
                let id = match self.id.as_ref()? {
                    Value::String(id) => id.clone(),
                    Value::Number(id) => id.to_string(),
                    _ => return None,
                };
                (!id.is_empty()).then(|| format!("visitor:{id}"))
            }
            _ => None,
        }
    }
}

/// `GET .../messages/count` answer. A server without the `cap` parameter
/// also sends `messages` and `events`; only `count` matters here, the rest
/// is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct MessageCountResponse {
    pub count: u64,
}

/// Request body of `POST /networks/:network_id/channels/:channel_id/messages`.
///
/// `body` isn't documented in `CLIENT_PROTOCOL.md` itself — confirmed by
/// reading Cicchetto's real `sendMessage` call (`cicchetto/src/lib/api.ts`)
/// against the same endpoint, since the reference client necessarily gets
/// this right. `ctcp_target`/`notice_target` are documented and mutually
/// exclusive with each other (never both set); `statusmsg_target` is a
/// third relay kind seen in Cicchetto's code but not in the documented
/// contract — included for parity, not guaranteed stable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SendMessageRequest {
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ctcp_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statusmsg_target: Option<String>,
}

impl SendMessageRequest {
    /// A plain message, no CTCP/notice/statusmsg relay.
    pub fn plain(body: impl Into<String>) -> Self {
        SendMessageRequest {
            body: body.into(),
            ctcp_target: None,
            notice_target: None,
            statusmsg_target: None,
        }
    }

    /// A CTCP query (`VERSION`, `TIME`, `PING`, `CLIENTINFO`, `USERINFO`,
    /// `SOURCE`, ...) to `target` — wire shape confirmed from Cicchetto's
    /// own source (`lib/ctcpQuery.ts` + `lib/api.ts`): the CTCP framing
    /// (`\x01VERB[ args]\x01`) goes in `body` like any other message,
    /// with `ctcp_target` naming who it's actually for.
    pub fn ctcp(target: impl Into<String>, verb: &str, args: Option<&str>) -> Self {
        let body = match args {
            Some(args) => format!("\u{1}{verb} {args}\u{1}"),
            None => format!("\u{1}{verb}\u{1}"),
        };
        SendMessageRequest {
            body,
            ctcp_target: Some(target.into()),
            notice_target: None,
            statusmsg_target: None,
        }
    }

    /// A channel message addressed to a membership level such as `@#ops`.
    pub fn statusmsg(target: impl Into<String>, body: impl Into<String>) -> Self {
        SendMessageRequest {
            body: body.into(),
            ctcp_target: None,
            notice_target: None,
            statusmsg_target: Some(target.into()),
        }
    }
}

/// Body of `GET`/`PUT /me/settings/display-prefs`, per
/// `docs/protocol-notes.md` §1: 8 keys (v29), absent-tolerant in both directions
/// (a `GET` response may omit any of them, and a `PUT` only needs to carry
/// the ones being changed). `time_format` isn't touched by Cordiale's
/// Settings UI yet, and `presence_filter` (a per-channel map) is handled
/// by the `presence` module, so this struct only round-trips the
/// five boolean prefs and the date format Cordiale actually reads and writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayPrefs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub colored_nicklist: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_bottom_bar: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strip_formatting: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_event_badge: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bold_mentions: Option<bool>,
    /// Date notation (protocol v29). `None` when the server doesn't send
    /// it or sends a value outside the closed set: an unknown key is one
    /// the client drops, never a reason to lose the other preferences.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_date_format"
    )]
    pub date_format: Option<DateFormat>,
}

/// The preference object of a `/me/settings/display-prefs` reply: the
/// `display_prefs` member, or the reply itself when it has no wrapper. It
/// keeps every key, known or not. `None` when the reply is neither, so that
/// no save starts from a map that the server did not send.
pub fn display_prefs_map(body: &Value) -> Option<&serde_json::Map<String, Value>> {
    let object = body.as_object()?;
    match object.get("display_prefs") {
        Some(prefs) => prefs.as_object(),
        // An envelope or an error without the wrapper is not a preference map.
        None if ["persisted", "error", "field_errors"]
            .iter()
            .any(|key| object.contains_key(*key)) =>
        {
            None
        }
        None => Some(object),
    }
}

/// `display_prefs.language` (protocol v69). The server accepts any language
/// code, so it can hold one that Cordiale does not translate. It is not part
/// of [`DisplayPrefs`]: a save of another preference keeps the stored value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountLanguage {
    /// The server or the stored preferences have no `language` field.
    Absent,
    /// The account has no choice: the client decides.
    Auto,
    Known(Language),
    /// A code without a Cordiale translation.
    Unsupported,
}

impl AccountLanguage {
    /// Reads a reply that [`display_prefs_map`] accepts.
    pub fn from_response(body: &Value) -> Self {
        let language = display_prefs_map(body).and_then(|prefs| prefs.get("language"));
        match language.and_then(Value::as_str) {
            None => Self::Absent,
            Some("auto") => Self::Auto,
            Some(code) => Language::from_tag(code).map_or(Self::Unsupported, Self::Known),
        }
    }
}

/// `display_prefs.date_format` (protocol v29): the ORDER of a date's
/// fields, never its language. `Auto` is a real choice meaning "follow the
/// viewer's locale", not the absence of one; Grappa rejects anything else
/// with a 422 instead of coercing it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DateFormat {
    #[default]
    Auto,
    Dmy,
    Mdy,
    Ymd,
}

impl DateFormat {
    /// Settings order, which is also the order Grappa's contract lists.
    pub const ALL: [DateFormat; 4] = [
        DateFormat::Auto,
        DateFormat::Dmy,
        DateFormat::Mdy,
        DateFormat::Ymd,
    ];

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "dmy" => Some(Self::Dmy),
            "mdy" => Some(Self::Mdy),
            "ymd" => Some(Self::Ymd),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Dmy => "dmy",
            Self::Mdy => "mdy",
            Self::Ymd => "ymd",
        }
    }
}

fn lenient_date_format<'de, D>(deserializer: D) -> Result<Option<DateFormat>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    Ok(value
        .as_ref()
        .and_then(Value::as_str)
        .and_then(DateFormat::parse))
}

/// One channel of `GET /networks/:slug/directory`, as captured from the
/// ircd's `LIST` reply.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DirectoryEntry {
    pub name: String,
    pub topic: Option<String>,
    pub user_count: i64,
    #[serde(default)]
    pub featured: bool,
}

/// Response body of `GET /networks/:slug/directory`: one keyset page of the
/// last completed `LIST` snapshot. `status` stays the raw wire token
/// (`fresh | stale | no_results | unknown | loading`) so an additive value
/// doesn't fail the whole page; `captured_at` is ISO-8601 or `null`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DirectoryPage {
    pub entries: Vec<DirectoryEntry>,
    pub next_cursor: Option<String>,
    pub total: u64,
    pub captured_at: Option<String>,
    pub status: String,
}

/// One archived window of `GET /networks/:slug/archive`: a channel or query
/// target that still has scrollback but is no longer joined or open.
/// `kind` is the wire string (`channel` or `query`); `last_activity` is the
/// newest message's `server_time` in epoch milliseconds.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ArchiveEntry {
    pub target: String,
    pub kind: String,
    pub last_activity: i64,
}

/// Response body of `GET /networks/:slug/archive`, newest activity first.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ArchiveResponse {
    pub archive: Vec<ArchiveEntry>,
}

/// Response body of `POST /api/uploads` (201): the public URL carries the
/// file extension (`/uploads/<slug>.<ext>`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UploadResponse {
    pub slug: String,
    pub url: String,
    pub expires_at: String,
}

/// One theme of `GET /themes` or `GET /me/theme`. Only the fields Cordiale
/// uses are read; `payload.colors` is Grappa's closed 27-color map.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ThemeWire {
    pub id: i64,
    pub name: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub built_in: bool,
    /// Whether the viewer owns it (and so may edit, delete or publish it).
    #[serde(default)]
    pub mine: bool,
    #[serde(default)]
    pub published: bool,
    pub payload: ThemePayloadWire,
}

/// The token payload of a theme.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ThemePayloadWire {
    pub colors: HashMap<String, String>,
    #[serde(default)]
    pub font_family: String,
    #[serde(default)]
    pub background: Option<ThemeBackgroundWire>,
}

/// A theme's wallpaper: an uploaded image (`image_id`, served at
/// `/uploads/<id>`) or a built-in one (`builtin`, served at
/// `/backgrounds/<key>.webp`), drawn full-bleed (`size: "cover"`) or tiled
/// (`"repeat"`) at `opacity` (0 to 1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
pub struct ThemeBackgroundWire {
    #[serde(default)]
    pub image_id: Option<String>,
    #[serde(default)]
    pub builtin: Option<String>,
    #[serde(default)]
    pub size: Option<String>,
    #[serde(default)]
    pub opacity: Option<serde_json::Number>,
}

/// Response body of `GET /themes`: the public gallery.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ThemeIndex {
    pub themes: Vec<ThemeWire>,
}

/// Response body of `GET`/`PUT /me/theme`: the active day/night pair. A
/// `null` dark slot means the light theme applies in both modes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ActiveThemePair {
    pub light: Option<ThemeWire>,
    pub dark: Option<ThemeWire>,
}

/// Verb of the E2E send door: `POST /networks/:network_id/e2e/messages`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum E2eSendVerb {
    KeyReq,
    PkMsg,
    Msg,
    Nack,
}

impl E2eSendVerb {
    fn parse(text: &str) -> Result<Self, WireError> {
        match text {
            "keyreq" => Ok(Self::KeyReq),
            "pkmsg" => Ok(Self::PkMsg),
            "msg" => Ok(Self::Msg),
            "nack" => Ok(Self::Nack),
            _ => Err(WireError::BadVerb),
        }
    }

    /// The frame verb that sets which `from` and `to` pairs are valid.
    pub fn frame_verb(self) -> Verb {
        match self {
            Self::KeyReq => Verb::KeyReq,
            Self::PkMsg => Verb::PkMsg,
            Self::Msg => Verb::Msg,
            Self::Nack => Verb::Nack,
        }
    }
}

/// The lock sign in the UI label `🔒<user>` of an encrypted query window. It
/// is a label only and never part of a protocol value.
pub const QUERY_LOCK_LABEL: &str = "\u{1F512}";

/// Lane hint of the send door. Absent means `Text`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum E2eSendPriority {
    Control,
    Text,
    Reactive,
}

/// Request body of the E2E send door (`expires_at` from protocol 46).
///
/// `from` and `to` are device ids or `*`, as in the frame; the pair must
/// fit the verb. `payload` is compact JSON object text of at most
/// `SEND_PAYLOAD_MAX_BYTES` bytes and `SEND_PAYLOAD_MAX_LINES` lines.
/// `expires_at` is a positive Unix time in seconds. It is valid only on a
/// `control` `msg` or `pkmsg` that answers an order. `new` and `from_value`
/// enforce these rules. The target is a direct peer: never a channel or a
/// status-prefixed channel such as `@#ops`. It is a protocol value, never
/// the UI label of a query window. Build the JSON with `to_json`, never by
/// hand in UI code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct E2eSendRequest {
    target: String,
    verb: E2eSendVerb,
    from: String,
    to: String,
    payload: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    priority: Option<E2eSendPriority>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
}

/// Maximum opaque consent payload accepted by protocol 53.
pub const E2E_CONSENT_PAYLOAD_MAX_BYTES: usize = 1024;

/// State of one encrypted-chat consent request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E2eRequestState {
    Incoming,
    Outgoing,
    Accepted,
    Refused,
    Expired,
}

impl E2eRequestState {
    fn parse(text: &str) -> Result<Self, WireError> {
        match text {
            "incoming" => Ok(Self::Incoming),
            "outgoing" => Ok(Self::Outgoing),
            "accepted" => Ok(Self::Accepted),
            "refused" => Ok(Self::Refused),
            "expired" => Ok(Self::Expired),
            _ => Err(WireError::BadFieldType),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Incoming => "incoming",
            Self::Outgoing => "outgoing",
            Self::Accepted => "accepted",
            Self::Refused => "refused",
            Self::Expired => "expired",
        }
    }
}

/// One consent request returned by Grappa or pushed on the user topic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eRequest {
    pub id: u64,
    pub peer: String,
    pub state: E2eRequestState,
    pub payload: Option<String>,
    pub at: String,
    pub expires_at: Option<String>,
}

impl E2eRequest {
    const FIELDS: [&'static str; 6] = ["id", "peer", "state", "payload", "at", "expires_at"];

    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        let map = as_object(value)?;
        reject_unknown_fields(map, &Self::FIELDS)?;
        let id = map
            .get("id")
            .and_then(Value::as_u64)
            .filter(|id| *id > 0)
            .ok_or(WireError::MissingField)?;
        let peer = required_str(map, "peer")?;
        if !valid_e2e_peer_target(peer) {
            return Err(WireError::BadTarget);
        }
        let state = E2eRequestState::parse(required_str(map, "state")?)?;
        let payload = optional_payload(map, "payload")?;
        let at = required_str(map, "at")?;
        if at.is_empty() {
            return Err(WireError::MissingField);
        }
        let expires_at = optional_string(map, "expires_at")?;
        Ok(Self {
            id,
            peer: peer.to_string(),
            state,
            payload,
            at: at.to_string(),
            expires_at,
        })
    }
}

/// A validated list response. Requests are oldest first on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eRequestList {
    pub requests: Vec<E2eRequest>,
}

impl E2eRequestList {
    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        let map = as_object(value)?;
        reject_unknown_fields(map, &["requests"])?;
        let values = map
            .get("requests")
            .and_then(Value::as_array)
            .ok_or(WireError::MissingField)?;
        let requests = values
            .iter()
            .map(E2eRequest::from_value)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { requests })
    }
}

/// The public identity hint that accompanies a consent action. The hint is
/// not proof of identity; the normal Olm and SAS trust checks still apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct E2eConsentLine {
    pub from: String,
    pub payload: String,
}

impl E2eConsentLine {
    pub fn new(from: &str, payload: &str) -> Result<Self, WireError> {
        if !is_did_shape(from) {
            return Err(WireError::BadDid);
        }
        if payload.len() > E2E_CONSENT_PAYLOAD_MAX_BYTES {
            return Err(WireError::PayloadTooLarge);
        }
        check_compact_json(payload)?;
        Ok(Self {
            from: from.to_string(),
            payload: payload.to_string(),
        })
    }
}

/// Body of `POST /networks/:id/e2e/requests`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct E2eRequestCreate {
    pub target: String,
    pub from: String,
    pub payload: String,
}

impl E2eRequestCreate {
    pub fn new(target: &str, line: &E2eConsentLine) -> Result<Self, WireError> {
        if !valid_e2e_peer_target(target) {
            return Err(WireError::BadTarget);
        }
        Ok(Self {
            target: target.to_string(),
            from: line.from.clone(),
            payload: line.payload.clone(),
        })
    }
}

fn valid_e2e_peer_target(target: &str) -> bool {
    !target.is_empty()
        && !target.contains(QUERY_LOCK_LABEL)
        && !is_channel(target)
        && !is_statusmsg_target(target)
        && !target.contains(['\r', '\n', '\0', ' '])
}

fn optional_payload(
    map: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<Option<String>, WireError> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(payload)) if payload.len() <= E2E_CONSENT_PAYLOAD_MAX_BYTES => {
            Ok(Some(payload.clone()))
        }
        Some(Value::String(_)) => Err(WireError::PayloadTooLarge),
        Some(_) => Err(WireError::BadFieldType),
    }
}

fn optional_string(
    map: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<Option<String>, WireError> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(WireError::BadFieldType),
    }
}

impl E2eSendRequest {
    const FIELDS: [&'static str; 7] = [
        "target",
        "verb",
        "from",
        "to",
        "payload",
        "priority",
        "expires_at",
    ];

    /// Checks every field and builds the request. A payload over a limit is
    /// refused here, so no such request reaches the network.
    pub fn new(
        target: &str,
        verb: E2eSendVerb,
        from: &str,
        to: &str,
        payload: &str,
        priority: Option<E2eSendPriority>,
        expires_at: Option<u64>,
    ) -> Result<Self, WireError> {
        if target.is_empty()
            || target.contains(QUERY_LOCK_LABEL)
            || is_channel(target)
            || is_statusmsg_target(target)
            || target.contains(['\r', '\n', '\0', ' '])
        {
            return Err(WireError::BadTarget);
        }
        check_addresses(verb.frame_verb(), from, to)?;
        if payload.len() > SEND_PAYLOAD_MAX_BYTES {
            return Err(WireError::PayloadTooLarge);
        }
        if payload.lines().count() > SEND_PAYLOAD_MAX_LINES {
            return Err(WireError::TooManyLines);
        }
        check_compact_json(payload)?;
        if let Some(deadline) = expires_at {
            let allowed = priority == Some(E2eSendPriority::Control)
                && matches!(verb, E2eSendVerb::Msg | E2eSendVerb::PkMsg);
            if !allowed || deadline == 0 || deadline > i64::MAX as u64 {
                return Err(WireError::BadExpiry);
            }
        }
        Ok(Self {
            target: target.to_string(),
            verb,
            from: from.to_string(),
            to: to.to_string(),
            payload: payload.to_string(),
            priority,
            expires_at,
        })
    }

    /// Builds a channel message (protocol 62 and higher): the target is the
    /// channel, the verb is `msg` and `to` is always `*`. The payload is the
    /// group payload of the channel. A target that is not a plain channel is
    /// refused.
    pub fn channel_message(
        channel: &str,
        from: &str,
        payload: &str,
        priority: Option<E2eSendPriority>,
    ) -> Result<Self, WireError> {
        if !is_channel(channel)
            || is_statusmsg_target(channel)
            || channel.contains(QUERY_LOCK_LABEL)
            || channel.contains(['\r', '\n', '\0', ' ', ','])
        {
            return Err(WireError::BadTarget);
        }
        check_addresses(E2eSendVerb::Msg.frame_verb(), from, WILDCARD)?;
        if payload.len() > SEND_PAYLOAD_MAX_BYTES {
            return Err(WireError::PayloadTooLarge);
        }
        if payload.lines().count() > SEND_PAYLOAD_MAX_LINES {
            return Err(WireError::TooManyLines);
        }
        check_compact_json(payload)?;
        Ok(Self {
            target: channel.to_string(),
            verb: E2eSendVerb::Msg,
            from: from.to_string(),
            to: WILDCARD.to_string(),
            payload: payload.to_string(),
            priority,
            expires_at: None,
        })
    }

    /// Reads a request from JSON, strictly: a missing, unknown or wrongly
    /// typed field is an error. An integer is never read from a string, a
    /// boolean or a number with a fraction.
    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        let map = as_object(value)?;
        reject_unknown_fields(map, &Self::FIELDS)?;
        let verb = E2eSendVerb::parse(required_str(map, "verb")?)?;
        let priority = match map.get("priority") {
            None => None,
            Some(Value::String(text)) => Some(match text.as_str() {
                "control" => E2eSendPriority::Control,
                "text" => E2eSendPriority::Text,
                "reactive" => E2eSendPriority::Reactive,
                _ => return Err(WireError::BadPriority),
            }),
            Some(_) => return Err(WireError::BadFieldType),
        };
        let expires_at = match map.get("expires_at") {
            None => None,
            Some(Value::Number(number)) => Some(number.as_u64().ok_or(WireError::BadExpiry)?),
            Some(_) => return Err(WireError::BadFieldType),
        };
        Self::new(
            required_str(map, "target")?,
            verb,
            required_str(map, "from")?,
            required_str(map, "to")?,
            required_str(map, "payload")?,
            priority,
            expires_at,
        )
    }

    /// The compact JSON text for the request body.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a request of plain fields serializes")
    }

    /// Whether the order deadline is at or before `now_unix_secs`. Grappa
    /// answers such a request with `too_late`, so a caller may skip the send.
    pub fn deadline_passed(&self, now_unix_secs: u64) -> bool {
        self.expires_at
            .is_some_and(|deadline| deadline <= now_unix_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_wires_parse_and_ignore_unused_fields() {
        let json = r##"{"light": {"id": 3, "name": "sux", "author": "vjt", "built_in": true,
            "published": true, "apply_count": 9, "in_use": 2, "mine": false,
            "payload": {"colors": {"bg": "#000000"}, "font_family": "mono-default",
            "background": {"image_id": null}}, "inserted_at": "2026-09-23T10:00:00Z"},
            "dark": null}"##;
        let pair: ActiveThemePair = serde_json::from_str(json).expect("deserialize");
        let light = pair.light.expect("light");
        assert_eq!(light.id, 3);
        assert!(light.built_in);
        assert_eq!(
            light.payload.colors.get("bg").map(String::as_str),
            Some("#000000")
        );
        assert_eq!(pair.dark, None);
    }

    #[test]
    fn archive_response_parses_entries_in_order() {
        let json = r##"{"archive": [
            {"target": "#old", "kind": "channel", "last_activity": 1790000000000},
            {"target": "alice", "kind": "query", "last_activity": 1780000000000}
        ]}"##;

        let response: ArchiveResponse = serde_json::from_str(json).expect("deserialize");
        assert_eq!(response.archive.len(), 2);
        assert_eq!(response.archive[0].target, "#old");
        assert_eq!(response.archive[1].kind, "query");
    }

    #[test]
    fn directory_page_parses_rows_and_null_fields() {
        let json = r##"{
            "entries": [
                {"name": "#rust", "topic": null, "user_count": 42, "featured": true},
                {"name": "#cafe", "topic": "coffee", "user_count": 3, "featured": false}
            ],
            "next_cursor": null,
            "total": 2,
            "captured_at": "2026-09-23T10:00:00Z",
            "status": "fresh"
        }"##;

        let page: DirectoryPage = serde_json::from_str(json).expect("deserialize");
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.entries[0].topic, None);
        assert!(page.entries[0].featured);
        assert_eq!(page.entries[1].topic.as_deref(), Some("coffee"));
        assert_eq!(page.next_cursor, None);
        assert_eq!(page.status, "fresh");
    }

    #[test]
    fn config_response_parses_without_push_content_encoding() {
        let json = r#"{
            "server": "grappa",
            "version": "1.4.2-abc1234",
            "protocol_version": 26,
            "min_protocol_version": 1
        }"#;

        let config: ConfigResponse = serde_json::from_str(json).expect("deserialize");
        assert_eq!(config.protocol_version, 26);
        assert_eq!(config.push_content_encoding, None);
    }

    #[test]
    fn config_response_parses_with_push_content_encoding() {
        let json = r#"{
            "server": "grappa",
            "version": "1.4.2-abc1234",
            "protocol_version": 26,
            "min_protocol_version": 1,
            "push_content_encoding": "aes128gcm"
        }"#;

        let config: ConfigResponse = serde_json::from_str(json).expect("deserialize");
        assert_eq!(config.push_content_encoding, Some("aes128gcm".to_string()));
    }

    #[test]
    fn login_request_serializes_password_field_for_either_auth_method() {
        let request = LoginRequest {
            identifier: "vjt".to_string(),
            password: "either-a-password-or-a-client-token".to_string(),
        };

        let json = serde_json::to_string(&request).expect("serialize");
        assert!(json.contains("\"identifier\":\"vjt\""));
        assert!(json.contains("\"password\":\"either-a-password-or-a-client-token\""));
    }

    #[test]
    fn guest_login_request_sends_only_the_nickname() {
        let request = LoginRequest {
            identifier: "ada_guest".to_string(),
            password: String::new(),
        };

        let json = serde_json::to_string(&request).expect("serialize");
        assert_eq!(json, r#"{"identifier":"ada_guest"}"#);
    }

    #[test]
    fn login_response_keeps_subject_opaque() {
        let json = r#"{"token": "abc123", "subject": {"nick": "vjt", "extra_future_field": 1}}"#;
        let response: LoginResponse = serde_json::from_str(json).expect("deserialize");
        assert_eq!(response.token, "abc123");
        assert_eq!(
            response.subject.get("nick").and_then(|v| v.as_str()),
            Some("vjt")
        );
    }

    #[test]
    fn boot_response_tolerates_missing_channels_and_heads() {
        let json = r#"{"networks": [{"slug": "libera"}]}"#;
        let boot: BootResponse = serde_json::from_str(json).expect("deserialize");
        assert_eq!(boot.networks.len(), 1);
        assert!(boot.channels.is_empty());
        assert!(boot.heads.is_empty());
    }

    #[test]
    fn boot_response_parses_channels_and_heads() {
        let json = r##"{
            "networks": [{"slug": "libera"}],
            "channels": {"libera": [{"name": "#rust"}]},
            "heads": {"libera": {"#rust": [{"kind": "privmsg"}]}}
        }"##;
        let boot: BootResponse = serde_json::from_str(json).expect("deserialize");
        assert_eq!(boot.channels.get("libera").map(Vec::len), Some(1));
        assert!(boot.heads.contains_key("libera"));
    }

    #[test]
    fn me_response_tolerates_a_fully_empty_body() {
        let me: MeResponse = serde_json::from_str("{}").expect("deserialize");
        assert!(me.read_cursors.is_null());
        assert!(me.unread_counts.is_null());
        assert!(me.badge_count.is_null());
    }

    #[test]
    fn display_prefs_read_every_date_format_and_drop_an_unknown_one() {
        for format in DateFormat::ALL {
            let prefs: DisplayPrefs =
                serde_json::from_value(serde_json::json!({"date_format": format.as_str()}))
                    .expect("prefs");
            assert_eq!(prefs.date_format, Some(format));
        }
        let absent: DisplayPrefs = serde_json::from_str("{}").expect("absent");
        assert_eq!(absent.date_format, None);
        let unknown: DisplayPrefs = serde_json::from_value(serde_json::json!({
            "date_format": "dd-mm",
            "bold_mentions": false
        }))
        .expect("unknown value keeps the rest");
        assert_eq!(unknown.date_format, None);
        assert_eq!(unknown.bold_mentions, Some(false));
    }

    #[test]
    fn display_prefs_send_the_date_format_only_when_set() {
        let unset = serde_json::to_value(DisplayPrefs::default()).expect("serialize");
        assert_eq!(unset, serde_json::json!({}));
        let set = serde_json::to_value(DisplayPrefs {
            date_format: Some(DateFormat::Ymd),
            ..DisplayPrefs::default()
        })
        .expect("serialize");
        assert_eq!(set, serde_json::json!({"date_format": "ymd"}));
    }

    #[test]
    fn me_response_reads_home_data_rows_and_available_networks() {
        let me: MeResponse = serde_json::from_value(serde_json::json!({
            "kind": "visitor",
            "id": "v1",
            "registered": true,
            "home_data": {
                "networks": [{
                    "slug": "azzurra",
                    "nick": "guest",
                    "connection_state": "parked",
                    "connection_state_reason": "user requested",
                    "connection_state_changed_at": "2026-09-27T10:00:00Z",
                    "recoverable": true
                }],
                "available_networks": [{"slug": "libera"}]
            }
        }))
        .expect("deserialize");
        assert_eq!(me.registered, Some(true));
        let home = me.home_data.expect("home_data");
        assert_eq!(
            home.networks,
            vec![HomeNetworkRow {
                slug: "azzurra".into(),
                nick: "guest".into(),
                connection_state: "parked".into(),
                connection_state_reason: Some("user requested".into()),
                connection_state_code: None,
                connection_state_detail: None,
                recoverable: true,
            }]
        );
        assert_eq!(
            home.available_networks,
            vec![AvailableNetworkRow {
                slug: "libera".into()
            }]
        );
    }

    #[test]
    fn home_data_rows_read_the_connection_state_code_and_detail() {
        let row: HomeNetworkRow = serde_json::from_value(serde_json::json!({
            "slug": "azzurra",
            "connection_state": "failed",
            "connection_state_reason": "k-line: You are banned",
            "connection_state_code": "k_line",
            "connection_state_detail": "You are banned"
        }))
        .expect("deserialize");
        assert_eq!(row.connection_state_code.as_deref(), Some("k_line"));
        assert_eq!(
            row.connection_state_detail.as_deref(),
            Some("You are banned")
        );
    }

    #[test]
    fn me_response_without_home_data_has_none() {
        let me: MeResponse = serde_json::from_str(r#"{"kind":"user","name":"vjt"}"#).expect("me");
        assert_eq!(me.home_data, None);
        assert_eq!(me.registered, None);
    }

    #[test]
    fn send_message_request_plain_omits_relay_targets() {
        let request = SendMessageRequest::plain("hello there");
        let json = serde_json::to_string(&request).expect("serialize");
        assert_eq!(json, r#"{"body":"hello there"}"#);
    }

    #[test]
    fn send_message_request_includes_ctcp_target_when_set() {
        let request = SendMessageRequest {
            body: "\u{1}ACTION waves\u{1}".to_string(),
            ctcp_target: Some("vjt".to_string()),
            notice_target: None,
            statusmsg_target: None,
        };
        let json = serde_json::to_string(&request).expect("serialize");
        assert!(json.contains("\"ctcp_target\":\"vjt\""));
        assert!(!json.contains("notice_target"));
    }

    #[test]
    fn send_message_request_ctcp_frames_the_body_with_args() {
        let request = SendMessageRequest::ctcp("vjt", "PING", Some("123456"));
        assert_eq!(request.body, "\u{1}PING 123456\u{1}");
        assert_eq!(request.ctcp_target, Some("vjt".to_string()));
    }

    #[test]
    fn send_message_request_ctcp_frames_the_body_without_args() {
        let request = SendMessageRequest::ctcp("vjt", "VERSION", None);
        assert_eq!(request.body, "\u{1}VERSION\u{1}");
    }

    #[test]
    fn send_message_request_statusmsg_sets_only_the_status_target() {
        let request = SendMessageRequest::statusmsg("@+#rust", "hello ops and voices");
        let json = serde_json::to_string(&request).expect("serialize");
        assert_eq!(
            json,
            r#"{"body":"hello ops and voices","statusmsg_target":"@+#rust"}"#
        );
        assert_eq!(request.statusmsg_target.as_deref(), Some("@+#rust"));
        assert!(request.ctcp_target.is_none());
        assert!(request.notice_target.is_none());
    }

    #[test]
    fn display_prefs_tolerates_a_fully_empty_body() {
        let prefs: DisplayPrefs = serde_json::from_str("{}").expect("deserialize");
        assert_eq!(prefs, DisplayPrefs::default());
    }

    #[test]
    fn display_prefs_omits_unset_fields_when_serialized() {
        let prefs = DisplayPrefs {
            colored_nicklist: Some(false),
            ..DisplayPrefs::default()
        };
        let json = serde_json::to_string(&prefs).expect("serialize");
        assert_eq!(json, r#"{"colored_nicklist":false}"#);
    }

    #[test]
    fn e2e_send_request_fixtures() {
        let set: Value =
            serde_json::from_str(include_str!("../tests/fixtures/e2e/send_request.json"))
                .expect("fixture is valid JSON");
        for case in set["valid"].as_array().expect("valid list") {
            let request = E2eSendRequest::from_value(&case["request"]).expect("valid request");
            assert_eq!(Some(request.to_json().as_str()), case["wire"].as_str());
        }
        for case in set["invalid"].as_array().expect("invalid list") {
            let error = E2eSendRequest::from_value(&case["request"]).expect_err("invalid request");
            assert_eq!(format!("{error:?}"), case["error"], "{case}");
        }
    }

    #[test]
    fn a_channel_message_request_has_the_channel_target_and_wildcard_to() {
        let payload = r##"{"v":3,"ch":"#room","sid":"S","i":0,"body":"B"}"##;
        let request = E2eSendRequest::channel_message(
            "#room",
            "AAAAAAAAAAA",
            payload,
            Some(E2eSendPriority::Text),
        )
        .expect("channel request");
        let value: Value = serde_json::from_str(&request.to_json()).expect("json");
        assert_eq!(value["target"], "#room");
        assert_eq!(value["verb"], "msg");
        assert_eq!(value["to"], "*");
        assert_eq!(value["payload"], payload);
        // A query target, a status-prefixed channel, a wildcard sender and a
        // payload that is not compact JSON are refused.
        for target in ["bot", "@#room", "#a b", "\u{1F512}#room", "#a,#b"] {
            assert_eq!(
                E2eSendRequest::channel_message(target, "AAAAAAAAAAA", payload, None),
                Err(WireError::BadTarget),
                "{target}"
            );
        }
        assert!(E2eSendRequest::channel_message("#room", "*", payload, None).is_err());
        assert!(E2eSendRequest::channel_message("#room", "AAAAAAAAAAA", "not json", None).is_err());
        // The ordinary builder still refuses a channel.
        assert_eq!(
            E2eSendRequest::new(
                "#room",
                E2eSendVerb::Msg,
                "AAAAAAAAAAA",
                "*",
                payload,
                None,
                None
            ),
            Err(WireError::BadTarget)
        );
    }

    #[test]
    fn e2e_send_request_deadline_check() {
        let build = |deadline| {
            E2eSendRequest::new(
                "bot",
                E2eSendVerb::Msg,
                "AAAAAAAAAAA",
                "If4x36FUomE",
                r#"{"v":2}"#,
                Some(E2eSendPriority::Control),
                deadline,
            )
            .expect("valid request")
        };
        let request = build(Some(1_790_000_000));
        assert!(!request.deadline_passed(1_789_999_999));
        assert!(request.deadline_passed(1_790_000_000));
        assert!(!build(None).deadline_passed(u64::MAX));
    }

    fn request_with_payload(payload: &str) -> Result<E2eSendRequest, WireError> {
        E2eSendRequest::new(
            "bot",
            E2eSendVerb::Msg,
            "AAAAAAAAAAA",
            "If4x36FUomE",
            payload,
            None,
            None,
        )
    }

    #[test]
    fn e2e_send_request_payload_size_limit() {
        // `{"k":"` and `"}` take 8 bytes, so the filler sets the exact size.
        let sized = |len: usize| format!(r#"{{"k":"{}"}}"#, "a".repeat(len - 8));
        assert!(request_with_payload(&sized(SEND_PAYLOAD_MAX_BYTES)).is_ok());
        assert_eq!(
            request_with_payload(&sized(SEND_PAYLOAD_MAX_BYTES + 1)),
            Err(WireError::PayloadTooLarge)
        );
    }

    #[test]
    fn e2e_send_request_line_limit() {
        let lines = |count: usize| vec!["{}"; count].join("\n");
        assert_eq!(
            request_with_payload(&lines(SEND_PAYLOAD_MAX_LINES + 1)),
            Err(WireError::TooManyLines)
        );
        // Within the limit, a line break is still not compact JSON.
        assert_eq!(
            request_with_payload(&lines(SEND_PAYLOAD_MAX_LINES)),
            Err(WireError::BadJson)
        );
    }

    #[test]
    fn e2e_send_request_refuses_the_ui_lock_label_everywhere() {
        let label = format!("{QUERY_LOCK_LABEL}bob");
        let build = |target: &str, from: &str, to: &str| {
            E2eSendRequest::new(target, E2eSendVerb::Msg, from, to, "{}", None, None)
        };
        assert_eq!(
            build(&label, "AAAAAAAAAAA", "If4x36FUomE"),
            Err(WireError::BadTarget)
        );
        assert_eq!(
            build("bob", &label, "If4x36FUomE"),
            Err(WireError::BadAddress)
        );
        assert_eq!(
            build("bob", "AAAAAAAAAAA", &label),
            Err(WireError::BadAddress)
        );
    }
}
