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

//! Thin async REST client for the Grappa bootstrap and login endpoints.
//!
//! Plain `async fn`s only: no runtime, no threading model, no Slint
//! dependency here. `cordiale-ui` owns the tokio runtime and the thread
//! this eventually runs on.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use reqwest::Client;
/// HTTP status of a refusal, re-exported for `GrappaClientError` users.
pub use reqwest::StatusCode;

use serde_json::Value;

use crate::admin::{
    AdminNetworkMessageCount, AdminNetworksResponse, AdminOverview, AdminReaperRunResponse,
    AdminSessionLogResponse, AdminSessionsResponse, AdminUploadsResponse, AdminUsersResponse,
    AdminVisitorsResponse, CredentialSessionOutcome,
};
use crate::backoff::rate_limit_wait;
use crate::e2e_device_routes::{
    ClaimRequest, ClaimResponse, CopyAccepted, CopyRequest, InboxAckRequest, InboxRow,
};
use crate::e2e_identity_routes::{
    DeviceIdRequest, DeviceRecord, HeldList, KeysHeld, KeysUploadRequest, ListRequest,
};
use crate::e2e_pacing::{classify_send_response, parse_send_accepted, SendAnswer, SendResponse};
use crate::e2e_pairing::{
    CreateRequest, MessageEnvelope, MessagesEnvelope, PairingCallError, PairingOffer, PostPayload,
    RelayMessage, Rendezvous, RendezvousEnvelope,
};
use crate::e2e_protocol::{
    pairing_offer_available, E2eOperation, E2eRequestOperation, PairingOperation,
};
use crate::e2e_refusal::E2eRouteError;
use crate::e2e_wire::{pairing_message_fits, WireError};
use crate::presence::{PresencePins, PresencePref};
use crate::profile::{
    AddIgnoreRequest, AliasesView, IgnoreEntry, IgnoreMutationResponse, IgnoresResponse,
    NetworkIdentityRequest, NetworkProfileRequest, NotifyAddRequest, PerformUpdateRequest,
    PerformView, VhostSelectionRequest, VhostSettingsView,
};
use crate::rest::{
    display_prefs_map, AccountLanguage, ActiveThemePair, ArchiveEntry, ArchiveResponse,
    BootResponse, ConfigResponse, DirectoryPage, DisplayPrefs, E2eConsentLine, E2eRequest,
    E2eRequestCreate, E2eRequestList, E2eSendRequest, FeaturedChannel, FeaturedChannelsResponse,
    LoginRequest, LoginResponse, MeResponse, MessageCountResponse, PasskeyAssertion,
    PasskeyCreationOptions, PasskeyCredential, PasskeyMode, PasskeyOptions, PasskeyRequestOptions,
    PasskeyStatus, PasskeySummary, PasswordlessRecovery, SendMessageRequest, ShareTokenMint,
    ThemeIndex, ThemeWire, UploadResponse,
};

/// Refuses a history target that is never a complete channel name, so no
/// request is sent. The client does not know the CHANTYPES value of the
/// network: the caller opens no window for a name the network does not allow.
fn ensure_history_target(channel_name: &str) -> Result<(), GrappaClientError> {
    if crate::slash::is_incomplete_channel(channel_name, &[]) {
        return Err(GrappaClientError::InvalidUrl(
            "channel name has no name after its prefix".to_string(),
        ));
    }
    Ok(())
}

/// A history cut by time (protocol 40). Each value is decimal epoch
/// milliseconds, the unit of a row's `server_time`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryTimeCursor {
    /// Rows with `server_time` below the bound, newest first.
    Before(i64),
    /// Rows with `server_time` above the bound, oldest first.
    After(i64),
    /// Half the page at or below the bound, half above it, newest first.
    Around(i64),
}

impl HistoryTimeCursor {
    fn query_pair(self) -> (&'static str, i64) {
        match self {
            Self::Before(millis) => ("before_time", millis),
            Self::After(millis) => ("after_time", millis),
            Self::Around(millis) => ("around_time", millis),
        }
    }
}

/// A Grappa server reached over REST, identified by its base URL.
#[derive(Clone)]
pub struct GrappaClient {
    http: Client,
    /// Used only for the download of an encrypted file: it follows a redirect
    /// only inside the origin of the first request.
    download_http: Client,
    base_url: String,
}

/// Redirect rule of the download of an encrypted file. A hop to another
/// origin stops before the request goes out. Five hops at most.
fn same_origin_redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        let same_origin = attempt
            .previous()
            .first()
            .is_some_and(|first| first.origin() == attempt.url().origin());
        if attempt.previous().len() >= 5 {
            attempt.error("too many redirects")
        } else if same_origin {
            attempt.follow()
        } else {
            attempt.error("redirect to another origin")
        }
    })
}

/// The error token of an IRC write refused before registration, in a REST
/// body and in a Phoenix error reply.
pub const NOT_REGISTERED: &str = "not_registered";

/// Reply of both `dcc-auto-accept` routes.
#[derive(serde::Deserialize)]
struct DccAutoAcceptReply {
    enabled: bool,
}

/// One `JOIN`: a channel or a comma-separated list, with an optional key.
#[derive(Clone, Copy)]
pub struct JoinRequest<'a> {
    pub network_slug: &'a str,
    pub channels: &'a str,
    pub key: Option<&'a str>,
}

/// The step of a reconnect followed by a `JOIN` that failed.
#[derive(Debug)]
pub enum ReconnectJoinError {
    /// The reconnect was refused: no `JOIN` went out.
    Reconnect(GrappaClientError),
    Join(GrappaClientError),
}

#[derive(Debug)]
pub enum GrappaClientError {
    Http(reqwest::Error),
    InvalidUrl(String),
    /// A refusal whose body names the reason (`{"error": "<code>"}`), for
    /// the calls where the protocol tells codes apart under one status.
    Rejected {
        status: StatusCode,
        code: Option<String>,
        /// How long the server asked to wait before trying again: its
        /// `Retry-After` header, else the body's `retry_after_ms`.
        retry_after: Option<Duration>,
    },
    /// A download is larger than the limit set for its purpose.
    TooLarge {
        limit: usize,
    },
    /// A successful reply without the shape that the call needs.
    InvalidResponse(&'static str),
}

impl GrappaClientError {
    /// HTTP status when the server returned a non-success response.
    ///
    /// Callers use this only when the protocol assigns meaning to a
    /// specific status (for example, 401 means a presented bearer was
    /// rejected). Transport and URL errors have no status.
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            GrappaClientError::Http(err) => err.status(),
            GrappaClientError::InvalidUrl(_)
            | GrappaClientError::TooLarge { .. }
            | GrappaClientError::InvalidResponse(_) => None,
            GrappaClientError::Rejected { status, .. } => Some(*status),
        }
    }

    /// The server's error code, when the call reads it (`Rejected`).
    pub fn code(&self) -> Option<&str> {
        match self {
            GrappaClientError::Rejected { code, .. } => code.as_deref(),
            _ => None,
        }
    }

    /// Whether Grappa refused an IRC write because the network has not
    /// registered the session yet (`503 not_registered`, protocol 68, no
    /// `001`). Nothing was sent: try again once the network is connected.
    pub fn is_not_registered(&self) -> bool {
        self.status() == Some(StatusCode::SERVICE_UNAVAILABLE)
            && self.code() == Some(NOT_REGISTERED)
    }

    /// The wait the server asked for with a refusal (`Rejected`), when it
    /// gave one: a rate-limited write says how long to hold off.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            GrappaClientError::Rejected { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

/// Turns a non-success response into `Rejected` with its `error` code;
/// a success is passed through.
async fn reject_with_code(
    response: reqwest::Response,
) -> Result<reqwest::Response, GrappaClientError> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let header = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let body = response.json::<Value>().await.ok();
    let code = body
        .as_ref()
        .and_then(|body| body.get("error")?.as_str().map(str::to_string));
    let retry_after = rate_limit_wait(header.as_deref(), body.as_ref(), SystemTime::now());
    Err(GrappaClientError::Rejected {
        status,
        code,
        retry_after,
    })
}

/// Reads the body of a pairing answer. A missing body or a wrong shape is a
/// `WireError::BadJson`; the body is not kept in the error.
fn parse_pairing_answer<T: serde::de::DeserializeOwned>(
    body: Option<Value>,
) -> Result<T, PairingCallError> {
    let body = body.ok_or(WireError::BadJson)?;
    serde_json::from_value(body).map_err(|_| PairingCallError::Bad(WireError::BadJson))
}

impl From<reqwest::Error> for GrappaClientError {
    fn from(err: reqwest::Error) -> Self {
        GrappaClientError::Http(err)
    }
}

/// Outcome of `POST /auth/login`, per `docs/protocol-notes.md` §1.
#[derive(Debug)]
pub enum LoginError {
    /// `202 two_factor_required`: the password was right and a second
    /// factor is armed. With a TOTP challenge Cordiale completes it through
    /// `verify_totp_login`; a passkey-only account has none to offer.
    TwoFactorRequired(TwoFactorChallenge),
    /// `401 invalid_credentials`: also returned for a wrong per-client
    /// token — indistinguishable from a wrong password on the wire.
    InvalidCredentials,
    /// `429 too_many_attempts`: throttled, don't retry immediately.
    TooManyAttempts,
    Http(reqwest::Error),
    /// Any other refusal. `code` is Grappa's `error` field when the body
    /// has one (`anon_collision`, `nick_in_use`, `malformed_nick`...), and
    /// `retry_after` its `Retry-After` header in seconds.
    Refused {
        status: StatusCode,
        code: Option<String>,
        retry_after: Option<u64>,
    },
}

/// The body of a `202 two_factor_required`, in either of its shapes:
/// `{two_factor_required, challenge_token}` when TOTP is armed, or the
/// passkey one, `{..., passkey_options, totp_available, challenge_token}`,
/// whose `challenge_token` is `null` when a passkey is the only factor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TwoFactorChallenge {
    /// The short-lived (five minutes) token `POST /auth/totp/verify` takes;
    /// `None` when there is no TOTP path at all.
    pub challenge_token: Option<String>,
    /// A passkey ceremony was offered too.
    pub passkey_offered: bool,
    /// That ceremony, for `POST /auth/passkeys/second-factor`, when its
    /// options read as the expected shape. Boxed to keep `LoginError`
    /// small.
    pub passkey_options: Option<Box<PasskeyOptions<PasskeyRequestOptions>>>,
    /// TOTP is armed. `false` with a `challenge_token` means the code door
    /// only takes recovery codes. A TOTP-only reply doesn't send the field.
    pub totp_available: bool,
}

impl TwoFactorChallenge {
    fn from_body(body: &Value) -> Self {
        let challenge_token = body
            .get("challenge_token")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .map(str::to_string);
        let passkey_options = body
            .get("passkey_options")
            .and_then(|options| {
                serde_json::from_value::<PasskeyOptions<PasskeyRequestOptions>>(options.clone())
                    .ok()
            })
            .map(Box::new);
        TwoFactorChallenge {
            challenge_token,
            passkey_offered: body.get("passkey_options").is_some(),
            passkey_options,
            totp_available: body
                .get("totp_available")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        }
    }

    /// Only a passkey could finish this sign-in.
    pub fn passkey_only(&self) -> bool {
        self.challenge_token.is_none()
    }

    /// The code door is open but takes only recovery codes: a passkey is
    /// the account's factor and TOTP isn't armed.
    pub fn recovery_code_only(&self) -> bool {
        self.challenge_token.is_some() && self.passkey_offered && !self.totp_available
    }
}

#[derive(serde::Deserialize)]
struct UploadTtlReply {
    // `deserialize_with` makes the field required, although it can be `null`.
    #[serde(deserialize_with = "serde::Deserialize::deserialize")]
    upload_ttl_seconds: Option<i64>,
}

#[derive(serde::Deserialize)]
struct UploadConfirmReply {
    upload_confirm_enabled: bool,
}

#[derive(serde::Deserialize)]
struct PasskeyModeReply {
    mode: PasskeyMode,
}

/// `POST /me/totp/enrollment`: the unarmed secret and the token that
/// confirms it (valid ten minutes).
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct TotpEnrollment {
    pub enrollment_token: String,
    pub secret: String,
    /// `otpauth://totp/...`, what an authenticator app scans.
    pub provisioning_uri: String,
}

#[derive(serde::Deserialize)]
struct TotpStatus {
    enabled: bool,
}

#[derive(serde::Deserialize)]
struct TotpConfirmation {
    #[serde(default)]
    recovery_codes: Vec<String>,
}

impl From<reqwest::Error> for LoginError {
    fn from(err: reqwest::Error) -> Self {
        LoginError::Http(err)
    }
}

/// True when `url` parses and holds no user name, password, query or
/// fragment. Only such an address is safe to save, log and put in a link.
pub fn server_url_is_safe(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|url| {
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

/// `url` without user information, query and fragment, and without a
/// trailing slash. An address that does not parse keeps its text, except
/// for the trailing slash.
pub fn strip_url_secrets(url: &str) -> String {
    let Ok(mut parsed) = reqwest::Url::parse(url) else {
        return url.trim_end_matches('/').to_string();
    };
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_query(None);
    parsed.set_fragment(None);
    parsed.as_str().trim_end_matches('/').to_string()
}

/// Longest time to establish a connection to the server.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest time for a whole request, so a server that stops answering
/// can't stall the app's single worker indefinitely.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Shortest time limit for one file upload. The server sets the size cap
/// and the client does not know it, so a larger file gets more time from
/// [`upload_timeout`]. A longer time does not change an HTTP 413 answer.
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(600);
/// Slowest upload speed that [`upload_timeout`] accepts, in bytes per
/// second (512 KiB/s). A file of 500 MiB gets 1000 seconds at this speed.
const UPLOAD_MIN_BYTES_PER_SECOND: u64 = 512 * 1024;

/// Time limit for an upload of `len` bytes: [`UPLOAD_TIMEOUT`], or more
/// when the file needs more time at [`UPLOAD_MIN_BYTES_PER_SECOND`].
fn upload_timeout(len: usize) -> Duration {
    let by_size = Duration::from_secs((len as u64).div_ceil(UPLOAD_MIN_BYTES_PER_SECOND));
    UPLOAD_TIMEOUT.max(by_size)
}

/// Adds `chunk` to `bytes`, or gives `false` when the result is over `limit`.
/// The room doubles as in a normal `Vec`, but it stops at `limit`.
fn append_within(bytes: &mut Vec<u8>, chunk: &[u8], limit: usize) -> bool {
    if chunk.len() > limit.saturating_sub(bytes.len()) {
        return false;
    }
    let needed = bytes.len() + chunk.len();
    if needed > bytes.capacity() {
        let room = bytes.capacity().saturating_mul(2).clamp(needed, limit);
        bytes.reserve_exact(room - bytes.len());
    }
    bytes.extend_from_slice(chunk);
    true
}

impl GrappaClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        // Building only fails if the TLS backend can't initialise; the
        // default client then fails its first request the same way.
        let http = Client::builder()
            .user_agent(crate::GRAPPA_USER_AGENT)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .unwrap_or_else(|_| Client::new());
        let download_http = Client::builder()
            .user_agent(crate::GRAPPA_USER_AGENT)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(same_origin_redirects())
            .build()
            .unwrap_or_else(|_| Client::new());
        GrappaClient {
            http,
            download_http,
            base_url: base_url.into(),
        }
    }

    /// The normalized server URL this client was built with — the same key
    /// the remembered-profile store uses.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The connection destination for display, without credentials or URL tokens.
    pub fn display_destination(&self) -> String {
        let Ok(mut url) = reqwest::Url::parse(&self.base_url) else {
            return String::new();
        };
        let _ = url.set_username("");
        let _ = url.set_password(None);
        url.set_query(None);
        url.set_fragment(None);
        url.as_str().trim_end_matches('/').to_string()
    }

    /// `GET /api/config` — the first, unauthenticated call to a server.
    pub async fn fetch_config(&self) -> Result<ConfigResponse, GrappaClientError> {
        let url = format!("{}/api/config", self.base_url);
        let response = self.http.get(url).send().await?.error_for_status()?;
        Ok(response.json::<ConfigResponse>().await?)
    }

    /// `POST /auth/login` — `request.password` may hold either a real
    /// password or a per-client token (see `crate::domain::AuthMethod`).
    pub async fn login(&self, request: &LoginRequest) -> Result<LoginResponse, LoginError> {
        self.login_with_bearer(request, None).await
    }

    /// A returning anonymous visitor must prove ownership of the nickname
    /// with its previous bearer. Grappa rotates that bearer on success.
    pub async fn login_with_bearer(
        &self,
        request: &LoginRequest,
        previous_bearer: Option<&str>,
    ) -> Result<LoginResponse, LoginError> {
        let url = format!("{}/auth/login", self.base_url);
        let mut request_builder = self.http.post(url).json(request);
        if let Some(bearer) = previous_bearer {
            request_builder = request_builder.bearer_auth(bearer);
        }
        let response = request_builder.send().await?;

        match response.status() {
            StatusCode::OK => Ok(response.json::<LoginResponse>().await?),
            StatusCode::ACCEPTED => {
                let body = response.json::<Value>().await.unwrap_or(Value::Null);
                Err(LoginError::TwoFactorRequired(
                    TwoFactorChallenge::from_body(&body),
                ))
            }
            StatusCode::UNAUTHORIZED => Err(LoginError::InvalidCredentials),
            StatusCode::TOO_MANY_REQUESTS => Err(LoginError::TooManyAttempts),
            status => {
                let retry_after = response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.trim().parse().ok());
                // A body that isn't Grappa's JSON (a proxy's error page,
                // say) just leaves the code empty.
                let code = response
                    .json::<Value>()
                    .await
                    .ok()
                    .and_then(|body| body.get("error")?.as_str().map(str::to_string));
                Err(LoginError::Refused {
                    status,
                    code,
                    retry_after,
                })
            }
        }
    }

    /// `POST /auth/totp/verify` — completes a `202 two_factor_required` with a
    /// TOTP code or one of the account's recovery codes, and returns a
    /// full-session bearer. Refusals keep their code: 401
    /// `invalid_two_factor` (wrong code), 401 `two_factor_challenge_expired`
    /// (sign in again), 429 `too_many_attempts`.
    pub async fn verify_totp_login(
        &self,
        challenge_token: &str,
        code: &str,
    ) -> Result<LoginResponse, GrappaClientError> {
        let url = format!("{}/auth/totp/verify", self.base_url);
        let response = self
            .http
            .post(url)
            .json(&serde_json::json!({ "challenge_token": challenge_token, "code": code }))
            .send()
            .await?;
        let response = reject_with_code(response).await?;
        Ok(response.json::<LoginResponse>().await?)
    }

    /// `POST /me/share-token` — mints a single-use token (valid ten minutes)
    /// that signs another device into this same identity. It needs a full
    /// session: a per-client token is refused with 403 `client_token_scope`,
    /// and an incognito guest with 403 `forbidden`.
    pub async fn mint_share_token(&self, token: &str) -> Result<ShareTokenMint, GrappaClientError> {
        let url = format!("{}/me/share-token", self.base_url);
        let response = self.http.post(url).bearer_auth(token).send().await?;
        let response = reject_with_code(response).await?;
        Ok(response.json::<ShareTokenMint>().await?)
    }

    /// `POST /auth/share/consume` — unauthenticated: the share token is the
    /// credential. The answer has the shape of a login and carries a fresh
    /// full-session bearer for the shared identity. Refusals keep their
    /// code: 410 `share_token_expired` / `share_token_consumed`, 401 (a
    /// token Grappa didn't sign), 404 `not_found` (the identity is gone),
    /// 429 `too_many_attempts`.
    pub async fn consume_share_token(
        &self,
        share_token: &str,
    ) -> Result<LoginResponse, GrappaClientError> {
        let url = format!("{}/auth/share/consume", self.base_url);
        let response = self
            .http
            .post(url)
            .json(&serde_json::json!({ "token": share_token }))
            .send()
            .await?;
        let response = reject_with_code(response).await?;
        Ok(response.json::<LoginResponse>().await?)
    }

    /// `GET /me/totp` — whether TOTP is armed. A per-client token is refused
    /// with 403 `client_token_scope`: second factors need a full session.
    pub async fn fetch_totp_status(&self, token: &str) -> Result<bool, GrappaClientError> {
        let url = format!("{}/me/totp", self.base_url);
        let response = self.http.get(url).bearer_auth(token).send().await?;
        let response = reject_with_code(response).await?;
        Ok(response.json::<TotpStatus>().await?.enabled)
    }

    /// `POST /me/totp/enrollment` — re-authenticates with the account
    /// password and returns an unarmed secret. A 401 here means a wrong
    /// password, never a dead bearer; 409 `already_enabled`.
    pub async fn start_totp_enrollment(
        &self,
        token: &str,
        password: &str,
    ) -> Result<TotpEnrollment, GrappaClientError> {
        let url = format!("{}/me/totp/enrollment", self.base_url);
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "password": password }))
            .send()
            .await?;
        let response = reject_with_code(response).await?;
        Ok(response.json::<TotpEnrollment>().await?)
    }

    /// `POST /me/totp/enrollment/confirm` — arms TOTP with a first code and
    /// returns the recovery codes, the only time Grappa shows them. Other
    /// browser sessions are revoked; this one and client tokens survive.
    pub async fn confirm_totp_enrollment(
        &self,
        token: &str,
        enrollment_token: &str,
        code: &str,
    ) -> Result<Vec<String>, GrappaClientError> {
        let url = format!("{}/me/totp/enrollment/confirm", self.base_url);
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "enrollment_token": enrollment_token, "code": code }))
            .send()
            .await?;
        let response = reject_with_code(response).await?;
        Ok(response.json::<TotpConfirmation>().await?.recovery_codes)
    }

    /// `DELETE /me/totp` — disarms TOTP after re-authenticating with the
    /// account password (401 is a wrong password) and revokes the other
    /// sessions.
    pub async fn disable_totp(&self, token: &str, password: &str) -> Result<(), GrappaClientError> {
        let url = format!("{}/me/totp", self.base_url);
        let response = self
            .http
            .delete(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "password": password }))
            .send()
            .await?;
        reject_with_code(response).await?;
        Ok(())
    }

    /// POSTs `body` to a passkey route, with the bearer when there is one,
    /// keeping a refusal's code. On the passkey doors every failed
    /// assertion is an opaque 401 `invalid_two_factor`, while 503
    /// `db_unavailable` means Grappa accepted it but couldn't record it:
    /// callers must keep the two apart.
    async fn post_passkey<B, T>(
        &self,
        route: &str,
        token: Option<&str>,
        body: &B,
    ) -> Result<T, GrappaClientError>
    where
        B: serde::Serialize + ?Sized,
        T: serde::de::DeserializeOwned,
    {
        let url = format!("{}{route}", self.base_url);
        let mut request = self.http.post(url).json(body);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = reject_with_code(request.send().await?).await?;
        Ok(response.json::<T>().await?)
    }

    /// `POST /auth/passkeys/second-factor` — finishes a `202` with the
    /// assertion for its `passkey_options` and returns a full-session
    /// bearer.
    pub async fn verify_passkey_second_factor(
        &self,
        assertion: &PasskeyAssertion,
    ) -> Result<LoginResponse, GrappaClientError> {
        self.post_passkey("/auth/passkeys/second-factor", None, assertion)
            .await
    }

    /// `POST /auth/passkeys/options` — starts a passwordless sign-in. An
    /// account that isn't passwordless (or doesn't exist) is 401
    /// `invalid_credentials`; the door is throttled per address (429).
    pub async fn passkey_login_options(
        &self,
        identifier: &str,
    ) -> Result<PasskeyOptions<PasskeyRequestOptions>, GrappaClientError> {
        let body = serde_json::json!({ "identifier": identifier });
        self.post_passkey("/auth/passkeys/options", None, &body)
            .await
    }

    /// `POST /auth/passkeys/verify` — finishes a passwordless sign-in.
    pub async fn verify_passkey_login(
        &self,
        assertion: &PasskeyAssertion,
    ) -> Result<LoginResponse, GrappaClientError> {
        self.post_passkey("/auth/passkeys/verify", None, assertion)
            .await
    }

    /// `POST /auth/passkeys/recover` — signs a passwordless account in with
    /// one of its recovery codes, which is spent. A wrong code is 401
    /// `invalid_two_factor`, 429 `too_many_attempts` a throttle.
    pub async fn recover_passkey_login(
        &self,
        identifier: &str,
        recovery_code: &str,
    ) -> Result<LoginResponse, GrappaClientError> {
        let body = serde_json::json!({ "identifier": identifier, "recovery_code": recovery_code });
        self.post_passkey("/auth/passkeys/recover", None, &body)
            .await
    }

    /// `GET /me/passkeys` — the account's mode and passkeys. Like every
    /// `/me/passkeys*` route it needs a full session: a per-client token
    /// gets 403 `client_token_scope`.
    pub async fn fetch_passkeys(&self, token: &str) -> Result<PasskeyStatus, GrappaClientError> {
        let url = format!("{}/me/passkeys", self.base_url);
        let response = self.http.get(url).bearer_auth(token).send().await?;
        let response = reject_with_code(response).await?;
        Ok(response.json::<PasskeyStatus>().await?)
    }

    /// `POST /me/passkeys/registration/options` — re-authenticates with the
    /// password (401 is a wrong password) and starts a registration.
    pub async fn start_passkey_registration(
        &self,
        token: &str,
        password: &str,
        name: &str,
    ) -> Result<PasskeyOptions<PasskeyCreationOptions>, GrappaClientError> {
        let body = serde_json::json!({ "password": password, "name": name });
        self.post_passkey("/me/passkeys/registration/options", Some(token), &body)
            .await
    }

    /// `POST /me/passkeys/registration` — stores the new credential (201).
    pub async fn finish_passkey_registration(
        &self,
        token: &str,
        credential: &PasskeyCredential,
    ) -> Result<PasskeySummary, GrappaClientError> {
        self.post_passkey("/me/passkeys/registration", Some(token), credential)
            .await
    }

    /// `POST /me/passkeys/mode/options` — re-authenticates with the
    /// password and starts the assertion that switches to `mode`.
    /// Passwordless isn't accepted here (400): it has its own two-step door.
    pub async fn start_passkey_mode_change(
        &self,
        token: &str,
        password: &str,
        mode: PasskeyMode,
    ) -> Result<PasskeyOptions<PasskeyRequestOptions>, GrappaClientError> {
        let body = serde_json::json!({ "password": password, "mode": mode });
        self.post_passkey("/me/passkeys/mode/options", Some(token), &body)
            .await
    }

    /// `POST /me/passkeys/passwordless/recovery` — first step towards
    /// passwordless: the recovery codes to show the user before anything
    /// else, and the token for `start_passwordless_activation`.
    pub async fn prepare_passwordless(
        &self,
        token: &str,
        password: &str,
    ) -> Result<PasswordlessRecovery, GrappaClientError> {
        let body = serde_json::json!({ "password": password });
        self.post_passkey("/me/passkeys/passwordless/recovery", Some(token), &body)
            .await
    }

    /// `POST /me/passkeys/passwordless/options` — starts the assertion that
    /// arms passwordless. The token is bound to this session and expires
    /// after ten minutes (401 `invalid_two_factor`).
    pub async fn start_passwordless_activation(
        &self,
        token: &str,
        recovery_token: &str,
    ) -> Result<PasskeyOptions<PasskeyRequestOptions>, GrappaClientError> {
        let body = serde_json::json!({ "recovery_token": recovery_token });
        self.post_passkey("/me/passkeys/passwordless/options", Some(token), &body)
            .await
    }

    /// `POST /me/passkeys/mode` — finishes a mode change (or the
    /// passwordless activation) and returns the mode now in force. Grappa
    /// revokes the account's other sessions.
    pub async fn finish_passkey_mode_change(
        &self,
        token: &str,
        assertion: &PasskeyAssertion,
    ) -> Result<PasskeyMode, GrappaClientError> {
        let reply: PasskeyModeReply = self
            .post_passkey("/me/passkeys/mode", Some(token), assertion)
            .await?;
        Ok(reply.mode)
    }

    /// `DELETE /me/passkeys/:id` — removes a passkey after re-authenticating
    /// with the password (401). 409 `passkey_required` refuses the last
    /// passkey while a mode still needs it; 404 `not_found` is one that's
    /// already gone.
    pub async fn delete_passkey(
        &self,
        token: &str,
        id: &str,
        password: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["me", "passkeys", id]);
        let response = self
            .http
            .delete(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "password": password }))
            .send()
            .await?;
        reject_with_code(response).await?;
        Ok(())
    }

    /// Revoke the current bearer. An anonymous visitor's server-side
    /// session is also stopped and its nickname released by Grappa.
    pub async fn logout(&self, token: &str) -> Result<(), GrappaClientError> {
        let url = format!("{}/auth/logout", self.base_url);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /boot` — authenticated cold-start aggregate. Call `GET /me` in
    /// parallel, per `docs/protocol-notes.md` §7.
    pub async fn fetch_boot(&self, token: &str) -> Result<BootResponse, GrappaClientError> {
        let url = format!("{}/boot", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<BootResponse>().await?)
    }

    /// `GET /me` — authenticated bulk read-cursors/unread-counts/badge.
    pub async fn fetch_me(&self, token: &str) -> Result<MeResponse, GrappaClientError> {
        let url = format!("{}/me", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<MeResponse>().await?)
    }

    /// `GET /networks` — refreshes server-authoritative home-network rows
    /// after `connection_state_changed`. A link transition does not change
    /// the attachment set or channel projection, so this is distinct from
    /// refreshing `/boot` and `/me`.
    pub async fn fetch_networks(&self, token: &str) -> Result<Vec<Value>, GrappaClientError> {
        let url = format!("{}/networks", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<Vec<Value>>().await?)
    }

    /// `GET /networks/:network_slug/channels` — returns the authoritative
    /// channel envelopes for one network. Entries stay opaque until their
    /// complete server schema is published.
    pub async fn fetch_channels(
        &self,
        token: &str,
        network_slug: &str,
    ) -> Result<Vec<Value>, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "channels"]);

        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<Vec<Value>>().await?)
    }

    /// `POST /networks/:network_id/channels/:channel_id/messages` — sends a
    /// message, echoed back as opaque JSON (row shape not fully documented,
    /// see `docs/protocol-notes.md` §4).
    ///
    /// `network_id` and `channel_id` are percent-encoded as URL path
    /// segments (via `Url::path_segments_mut`), not string-interpolated:
    /// channel names routinely contain `#`, which is a URL fragment
    /// delimiter if left raw.
    pub async fn send_message(
        &self,
        token: &str,
        network_id: &str,
        channel_id: &str,
        request: &SendMessageRequest,
    ) -> Result<Value, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_id, "channels", channel_id, "messages"]);

        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(request)
            .send()
            .await?;
        let response = reject_with_code(response).await?;
        Ok(response.json::<Value>().await?)
    }

    /// `POST /networks/:network_id/e2e/messages` — sends one E2E relay
    /// request. A 202 means only that Grappa accepted the request: it is not
    /// a delivery. A 422 `too_late` and a 400 `bad_request` come back as
    /// `SendResponse::Failed`; any other refusal is `SendResponse::Unexpected`.
    /// Only a transport or URL failure is an `Err`. The `msgid` of the 202
    /// body is in `SendAnswer::msgid`; it is `None` when the body has none.
    pub async fn send_e2e_message(
        &self,
        token: &str,
        network_id: &str,
        request: &E2eSendRequest,
    ) -> Result<SendAnswer, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_id, "e2e", "messages"]);

        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(request)
            .send()
            .await?;
        match reject_with_code(response).await {
            Ok(response) => {
                let class = classify_send_response(response.status().as_u16(), None);
                let msgid = match class {
                    SendResponse::Accepted => response
                        .json::<Value>()
                        .await
                        .ok()
                        .and_then(|body| parse_send_accepted(&body).ok()),
                    _ => None,
                };
                Ok(SendAnswer {
                    response: class,
                    msgid,
                })
            }
            Err(GrappaClientError::Rejected { status, code, .. }) => Ok(SendAnswer {
                response: classify_send_response(status.as_u16(), code.as_deref()),
                msgid: None,
            }),
            Err(err) => Err(err),
        }
    }

    /// `GET /networks/:network_id/e2e/requests` — reads the current consent
    /// mirror. The route needs protocol 53; callers should run this on every
    /// session connect because pushes are not replayed.
    pub async fn fetch_e2e_requests(
        &self,
        token: &str,
        network_id: &str,
        server_protocol: Option<u32>,
    ) -> Result<Vec<E2eRequest>, E2eRouteError> {
        let url =
            self.e2e_request_url(E2eRequestOperation::List, network_id, None, server_protocol)?;
        let value = self
            .send_e2e_device_request(self.http.get(url).bearer_auth(token))
            .await?
            .ok_or(WireError::MissingField)?;
        Ok(E2eRequestList::from_value(&value)?.requests)
    }

    /// `POST /networks/:network_id/e2e/requests` — asks a peer to start an
    /// encrypted chat, or accepts a request that crosses this one.
    pub async fn create_e2e_request(
        &self,
        token: &str,
        network_id: &str,
        server_protocol: Option<u32>,
        request: &E2eRequestCreate,
    ) -> Result<E2eRequest, E2eRouteError> {
        let url = self.e2e_request_url(
            E2eRequestOperation::Create,
            network_id,
            None,
            server_protocol,
        )?;
        let value = self
            .send_e2e_device_request(self.http.post(url).bearer_auth(token).json(request))
            .await?
            .ok_or(WireError::MissingField)?;
        let request = value.get("request").ok_or(WireError::MissingField)?;
        Ok(E2eRequest::from_value(request)?)
    }

    /// `POST /networks/:network_id/e2e/requests/:id/accept` — accepts an
    /// incoming request and sends the local device's consent line.
    pub async fn accept_e2e_request(
        &self,
        token: &str,
        network_id: &str,
        request_id: u64,
        server_protocol: Option<u32>,
        line: &E2eConsentLine,
    ) -> Result<(), E2eRouteError> {
        let url = self.e2e_request_url(
            E2eRequestOperation::Accept,
            network_id,
            Some(request_id),
            server_protocol,
        )?;
        self.send_e2e_device_request(self.http.post(url).bearer_auth(token).json(line))
            .await?;
        Ok(())
    }

    /// `POST /networks/:network_id/e2e/requests/:id/refuse` — refusal does
    /// not need a local identity. Grappa sends it from `*` when no body is
    /// supplied.
    pub async fn refuse_e2e_request(
        &self,
        token: &str,
        network_id: &str,
        request_id: u64,
        server_protocol: Option<u32>,
    ) -> Result<(), E2eRouteError> {
        let url = self.e2e_request_url(
            E2eRequestOperation::Refuse,
            network_id,
            Some(request_id),
            server_protocol,
        )?;
        self.send_e2e_device_request(self.http.post(url).bearer_auth(token))
            .await?;
        Ok(())
    }

    /// `DELETE /networks/:network_id/e2e/requests/:id` — an outgoing live
    /// request needs the consent line for CANCEL. Dismissing any other state
    /// needs no body.
    pub async fn dismiss_e2e_request(
        &self,
        token: &str,
        network_id: &str,
        request_id: u64,
        server_protocol: Option<u32>,
        line: Option<&E2eConsentLine>,
    ) -> Result<(), E2eRouteError> {
        let url = self.e2e_request_url(
            E2eRequestOperation::Dismiss,
            network_id,
            Some(request_id),
            server_protocol,
        )?;
        let builder = self.http.delete(url).bearer_auth(token);
        let builder = match line {
            Some(line) => builder.json(line),
            None => builder,
        };
        self.send_e2e_device_request(builder).await?;
        Ok(())
    }

    /// Builds a protocol-gated URL for one consent route. Request IDs are
    /// numeric and appended as a separate path segment.
    fn e2e_request_url(
        &self,
        operation: E2eRequestOperation,
        network_id: &str,
        request_id: Option<u64>,
        server_protocol: Option<u32>,
    ) -> Result<reqwest::Url, E2eRouteError> {
        if !operation.available(server_protocol)
            || operation.needs_id() != request_id.is_some()
            || request_id.is_some_and(|id| id == 0)
        {
            return Err(E2eRouteError::Unavailable);
        }
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        let mut segments = url
            .path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?;
        segments.extend(["networks", network_id, "e2e", "requests"]);
        if let Some(id) = request_id {
            segments.push(&id.to_string());
        }
        let suffix = operation.suffix();
        if !suffix.is_empty() {
            segments.push(suffix);
        }
        drop(segments);
        Ok(url)
    }

    /// `POST /networks/:network_id/e2e/devices/:did/claim` — takes one key of
    /// the sibling device `did` for the device in the request. The answer is
    /// read with `ClaimResponse::from_value`. Protocol 50 at least. A
    /// refusal is an `E2eRouteError::Refused`.
    pub async fn claim_e2e_device_key(
        &self,
        token: &str,
        network_id: &str,
        did: &str,
        server_protocol: Option<u32>,
        request: &ClaimRequest,
    ) -> Result<ClaimResponse, E2eRouteError> {
        let url = self.e2e_device_url(E2eOperation::Claim, network_id, did, server_protocol)?;
        let value = self
            .send_e2e_device_request(self.http.post(url).bearer_auth(token).json(request))
            .await?
            .ok_or(WireError::MissingField)?;
        Ok(ClaimResponse::from_value(&value)?)
    }

    /// `POST /networks/:network_id/e2e/devices/:did/copies` — puts one
    /// encrypted copy in the inbox of the sibling device `did`. The answer is
    /// read with `CopyAccepted::from_value`. Protocol 50 at least. A 2xx
    /// answer is an acceptance, not a delivery.
    pub async fn send_e2e_copy(
        &self,
        token: &str,
        network_id: &str,
        did: &str,
        server_protocol: Option<u32>,
        request: &CopyRequest,
    ) -> Result<CopyAccepted, E2eRouteError> {
        let url = self.e2e_device_url(E2eOperation::Copy, network_id, did, server_protocol)?;
        let value = self
            .send_e2e_device_request(self.http.post(url).bearer_auth(token).json(request))
            .await?
            .ok_or(WireError::MissingField)?;
        Ok(CopyAccepted::from_value(&value)?)
    }

    /// `GET /networks/:network_id/e2e/devices/:did/inbox?after=<id>` — one
    /// page of the inbox of the device, oldest first, at most 100 rows. Page
    /// on with the last `id`. Protocol 49 at least; `own` needs protocol 50.
    pub async fn fetch_e2e_inbox(
        &self,
        token: &str,
        network_id: &str,
        did: &str,
        after: Option<u64>,
        server_protocol: Option<u32>,
    ) -> Result<Vec<InboxRow>, E2eRouteError> {
        let mut url =
            self.e2e_device_url(E2eOperation::InboxFetch, network_id, did, server_protocol)?;
        if let Some(after) = after {
            url.query_pairs_mut()
                .append_pair("after", &after.to_string());
        }
        let value = self
            .send_e2e_device_request(self.http.get(url).bearer_auth(token))
            .await?
            .ok_or(WireError::MissingField)?;
        Ok(InboxRow::page_from_value(&value, server_protocol)?)
    }

    /// `POST /networks/:network_id/e2e/devices/:did/inbox/ack` — deletes
    /// the acknowledged entries of the device. The request holds 1 to 100
    /// ids. Protocol 49 at least. The server answers 204.
    pub async fn ack_e2e_inbox(
        &self,
        token: &str,
        network_id: &str,
        did: &str,
        server_protocol: Option<u32>,
        request: &InboxAckRequest,
    ) -> Result<(), E2eRouteError> {
        let url = self.e2e_device_url(E2eOperation::InboxAck, network_id, did, server_protocol)?;
        self.send_e2e_device_request(self.http.post(url).bearer_auth(token).json(request))
            .await?;
        Ok(())
    }

    /// `POST /networks/:network_id/e2e/devices` — registers the id block of
    /// this device. Registering the same `ed25519` again replaces the id block
    /// and stays one device. Protocol 49 at least.
    pub async fn register_e2e_device(
        &self,
        token: &str,
        network_id: &str,
        server_protocol: Option<u32>,
        request: &DeviceIdRequest,
    ) -> Result<DeviceRecord, E2eRouteError> {
        let url = self.e2e_url(
            E2eOperation::DeviceRegister,
            network_id,
            None,
            server_protocol,
        )?;
        let value = self
            .send_e2e_device_request(self.http.post(url).bearer_auth(token).json(request))
            .await?
            .ok_or(WireError::MissingField)?;
        Ok(DeviceRecord::from_value(&value)?)
    }

    /// `GET /networks/:network_id/e2e/devices` — the devices of the account,
    /// oldest first, listed or not. Protocol 49 at least.
    pub async fn list_e2e_devices(
        &self,
        token: &str,
        network_id: &str,
        server_protocol: Option<u32>,
    ) -> Result<Vec<DeviceRecord>, E2eRouteError> {
        let url = self.e2e_url(E2eOperation::DeviceList, network_id, None, server_protocol)?;
        let value = self
            .send_e2e_device_request(self.http.get(url).bearer_auth(token))
            .await?
            .ok_or(WireError::MissingField)?;
        Ok(DeviceRecord::list_from_value(&value)?)
    }

    /// `DELETE /networks/:network_id/e2e/devices/:did` — drops a device that
    /// the list does not name. A listed device is a 409 `listed_device`.
    /// Protocol 49 at least. `did` is the unpadded Base64URL device id.
    pub async fn drop_e2e_device(
        &self,
        token: &str,
        network_id: &str,
        did: &str,
        server_protocol: Option<u32>,
    ) -> Result<(), E2eRouteError> {
        let url =
            self.e2e_device_url(E2eOperation::DeviceDrop, network_id, did, server_protocol)?;
        self.send_e2e_device_request(self.http.delete(url).bearer_auth(token))
            .await?;
        Ok(())
    }

    /// `PUT /networks/:network_id/e2e/list` — puts the signed list. The
    /// answer is the list as the server holds it. The very list held, put
    /// again, is a 200. Protocol 49 at least.
    pub async fn put_e2e_list(
        &self,
        token: &str,
        network_id: &str,
        server_protocol: Option<u32>,
        request: &ListRequest,
    ) -> Result<HeldList, E2eRouteError> {
        let url = self.e2e_url(E2eOperation::ListPut, network_id, None, server_protocol)?;
        let value = self
            .send_e2e_device_request(self.http.put(url).bearer_auth(token).json(request))
            .await?
            .ok_or(WireError::MissingField)?;
        Ok(HeldList::from_value(&value)?)
    }

    /// `GET /networks/:network_id/e2e/list` — the signed list. Before a list
    /// is put the answer is a 404 `not_found`. Protocol 49 at least.
    pub async fn fetch_e2e_list(
        &self,
        token: &str,
        network_id: &str,
        server_protocol: Option<u32>,
    ) -> Result<HeldList, E2eRouteError> {
        let url = self.e2e_url(E2eOperation::ListFetch, network_id, None, server_protocol)?;
        let value = self
            .send_e2e_device_request(self.http.get(url).bearer_auth(token))
            .await?
            .ok_or(WireError::MissingField)?;
        Ok(HeldList::from_value(&value)?)
    }

    /// `DELETE /networks/:network_id/e2e/keys` — drops the whole identity:
    /// every device with its keys and queue, and the list. Protocol 49 at
    /// least.
    pub async fn delete_e2e_identity(
        &self,
        token: &str,
        network_id: &str,
        server_protocol: Option<u32>,
    ) -> Result<(), E2eRouteError> {
        let url = self.e2e_url(
            E2eOperation::IdentityDelete,
            network_id,
            None,
            server_protocol,
        )?;
        self.send_e2e_device_request(self.http.delete(url).bearer_auth(token))
            .await?;
        Ok(())
    }

    /// `POST /networks/:network_id/e2e/devices/:did/keys` — adds one-time
    /// keys and replaces the fallback key of the device. The answer counts
    /// what the device has left to hand out. Protocol 49 at least.
    pub async fn publish_e2e_keys(
        &self,
        token: &str,
        network_id: &str,
        did: &str,
        server_protocol: Option<u32>,
        request: &KeysUploadRequest,
    ) -> Result<KeysHeld, E2eRouteError> {
        let url =
            self.e2e_device_url(E2eOperation::KeysPublish, network_id, did, server_protocol)?;
        let value = self
            .send_e2e_device_request(self.http.post(url).bearer_auth(token).json(request))
            .await?
            .ok_or(WireError::MissingField)?;
        Ok(KeysHeld::from_value(&value)?)
    }

    /// `GET /networks/:network_id/e2e/devices/:did/keys` — what the device
    /// has left to hand out. The keys themselves never come back. Protocol 49
    /// at least.
    pub async fn fetch_e2e_keys(
        &self,
        token: &str,
        network_id: &str,
        did: &str,
        server_protocol: Option<u32>,
    ) -> Result<KeysHeld, E2eRouteError> {
        let url = self.e2e_device_url(E2eOperation::KeysFetch, network_id, did, server_protocol)?;
        let value = self
            .send_e2e_device_request(self.http.get(url).bearer_auth(token))
            .await?
            .ok_or(WireError::MissingField)?;
        Ok(KeysHeld::from_value(&value)?)
    }

    /// `POST /e2e/pairings` — opens a rendezvous for X1 pairing. The caller
    /// is the creator. With protocol 55 or more, `curve` (the public
    /// ephemeral key) makes the server offer the rendezvous to the other
    /// devices of the account. An older server gets an empty body.
    pub async fn create_pairing(
        &self,
        token: &str,
        curve: Option<&str>,
        server_protocol: Option<u32>,
    ) -> Result<Rendezvous, PairingCallError> {
        let url = self.pairing_url(PairingOperation::Create, None, server_protocol, None)?;
        let request = self.http.post(url).bearer_auth(token);
        let request = match curve {
            Some(curve) if pairing_offer_available(server_protocol) => {
                request.json(&CreateRequest { curve })
            }
            _ => request.json(&serde_json::json!({})),
        };
        let body = self.send_pairing_request(request).await?;
        parse_pairing_answer::<RendezvousEnvelope>(body).map(|envelope| envelope.rendezvous)
    }

    /// `POST /e2e/pairings/:id/join` — joins the rendezvous of a pairing
    /// link. The caller is the joiner.
    pub async fn join_pairing(
        &self,
        token: &str,
        rendezvous_id: &str,
        server_protocol: Option<u32>,
    ) -> Result<Rendezvous, PairingCallError> {
        let url = self.pairing_url(
            PairingOperation::Join,
            Some(rendezvous_id),
            server_protocol,
            None,
        )?;
        let body = self
            .send_pairing_request(
                self.http
                    .post(url)
                    .bearer_auth(token)
                    .json(&serde_json::json!({})),
            )
            .await?;
        parse_pairing_answer::<RendezvousEnvelope>(body).map(|envelope| envelope.rendezvous)
    }

    /// `POST /e2e/pairings/:id/messages` — puts one sealed message in the
    /// rendezvous. `count` and `total_bytes` describe the messages the relay
    /// already holds. A payload over a limit is refused before any request.
    pub async fn post_pairing_message(
        &self,
        token: &str,
        rendezvous_id: &str,
        payload: &str,
        count: usize,
        total_bytes: usize,
        server_protocol: Option<u32>,
    ) -> Result<RelayMessage, PairingCallError> {
        if !pairing_message_fits(count, total_bytes, payload.len()) {
            return Err(PairingCallError::TooLarge);
        }
        let url = self.pairing_url(
            PairingOperation::Post,
            Some(rendezvous_id),
            server_protocol,
            None,
        )?;
        let body = self
            .send_pairing_request(
                self.http
                    .post(url)
                    .bearer_auth(token)
                    .json(&PostPayload { payload }),
            )
            .await?;
        parse_pairing_answer::<MessageEnvelope>(body).map(|envelope| envelope.message)
    }

    /// `GET /e2e/pairings/:id/messages?after=<seq>` — the messages after
    /// the last sequence the caller took in, oldest first.
    pub async fn fetch_pairing_messages(
        &self,
        token: &str,
        rendezvous_id: &str,
        after: u64,
        server_protocol: Option<u32>,
    ) -> Result<Vec<RelayMessage>, PairingCallError> {
        let url = self.pairing_url(
            PairingOperation::Fetch,
            Some(rendezvous_id),
            server_protocol,
            Some(after),
        )?;
        let body = self
            .send_pairing_request(self.http.get(url).bearer_auth(token))
            .await?;
        parse_pairing_answer::<MessagesEnvelope>(body).map(|envelope| envelope.messages)
    }

    /// `DELETE /e2e/pairings/:id` — closes the rendezvous.
    pub async fn close_pairing(
        &self,
        token: &str,
        rendezvous_id: &str,
        server_protocol: Option<u32>,
    ) -> Result<(), PairingCallError> {
        let url = self.pairing_url(
            PairingOperation::Close,
            Some(rendezvous_id),
            server_protocol,
            None,
        )?;
        self.send_pairing_request(self.http.delete(url).bearer_auth(token))
            .await?;
        Ok(())
    }

    /// `GET /e2e/pairings/offer` — the offered rendezvous of the account, or
    /// `None` when there is none. It needs protocol 55. The answer is only
    /// data: it starts no pairing.
    pub async fn fetch_pairing_offer(
        &self,
        token: &str,
        server_protocol: Option<u32>,
    ) -> Result<Option<PairingOffer>, PairingCallError> {
        let url = self.pairing_url(PairingOperation::Offer, None, server_protocol, None)?;
        let body = self
            .send_pairing_request(self.http.get(url).bearer_auth(token))
            .await?;
        Ok(body.as_ref().and_then(PairingOffer::from_answer))
    }

    /// The URL of a pairing route. The relay is at the root of the API, not
    /// below `/networks/:id`. The call is refused before any request when the
    /// server protocol is below 48 or the id has not the shape of an id.
    fn pairing_url(
        &self,
        operation: PairingOperation,
        rendezvous_id: Option<&str>,
        server_protocol: Option<u32>,
        after: Option<u64>,
    ) -> Result<reqwest::Url, PairingCallError> {
        if !operation.available(server_protocol) {
            return Err(PairingCallError::Unavailable);
        }
        let path = operation.path(rendezvous_id)?;
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(path.split('/').filter(|part| !part.is_empty()));
        if let Some(after) = after {
            url.query_pairs_mut()
                .append_pair("after", &after.to_string());
        }
        Ok(url)
    }

    /// Sends one pairing request. The answer is the JSON body, or `None`
    /// for an answer with no body (204).
    async fn send_pairing_request(
        &self,
        builder: reqwest::RequestBuilder,
    ) -> Result<Option<Value>, PairingCallError> {
        let response =
            reject_with_code(builder.send().await.map_err(GrappaClientError::from)?).await?;
        if response.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        let body = response
            .json::<Value>()
            .await
            .map_err(GrappaClientError::from)?;
        Ok(Some(body))
    }

    /// The URL of a per-device route below `/networks/:network_id`. The call
    /// is refused before any request when the server protocol does not have
    /// the route or when `did` is not a device id.
    fn e2e_device_url(
        &self,
        operation: E2eOperation,
        network_id: &str,
        did: &str,
        server_protocol: Option<u32>,
    ) -> Result<reqwest::Url, E2eRouteError> {
        self.e2e_url(operation, network_id, Some(did), server_protocol)
    }

    /// The URL of an E2E route below `/networks/:network_id`. `did` fills the
    /// device segment of a route that has one; a route without one ignores it.
    fn e2e_url(
        &self,
        operation: E2eOperation,
        network_id: &str,
        did: Option<&str>,
        server_protocol: Option<u32>,
    ) -> Result<reqwest::Url, E2eRouteError> {
        if !operation.available(server_protocol) {
            return Err(E2eRouteError::Unavailable);
        }
        let path = operation.path(did)?;
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_id])
            .extend(path.split('/').filter(|part| !part.is_empty()));
        Ok(url)
    }

    /// Sends one request of a per-device route. The answer is the JSON body,
    /// or `None` for an answer with no body (204).
    async fn send_e2e_device_request(
        &self,
        builder: reqwest::RequestBuilder,
    ) -> Result<Option<Value>, GrappaClientError> {
        let response = reject_with_code(builder.send().await?).await?;
        if response.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        Ok(Some(response.json::<Value>().await?))
    }

    /// `GET /networks/:network_slug/channels/:channel_name/messages` —
    /// returns a page of message rows as opaque JSON values. With no cursor,
    /// Grappa returns the latest page (used when opening a query/channel for
    /// the first time). With `after_id`, Grappa returns rows after that
    /// message ID in ascending order; callers commonly set `limit` to 200
    /// after a Phoenix join/rejoin ACK.
    pub async fn fetch_messages(
        &self,
        token: &str,
        network_slug: &str,
        channel_name: &str,
        after_id: Option<i64>,
        limit: Option<usize>,
    ) -> Result<Vec<Value>, GrappaClientError> {
        ensure_history_target(channel_name)?;
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend([
                "networks",
                network_slug,
                "channels",
                channel_name,
                "messages",
            ]);

        if after_id.is_some() || limit.is_some() {
            let mut query = url.query_pairs_mut();
            if let Some(after_id) = after_id {
                query.append_pair("after", &after_id.to_string());
            }
            if let Some(limit) = limit {
                query.append_pair("limit", &limit.to_string());
            }
        }

        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<Vec<Value>>().await?)
    }

    /// `GET /networks/:slug/channels/:channel/messages?before=<id>&limit=`
    /// — the page of history just older than message `before_id`, newest
    /// first (Grappa caps `limit` at 200). An empty page means the start of
    /// the history was reached.
    pub async fn fetch_messages_before(
        &self,
        token: &str,
        network_slug: &str,
        channel_name: &str,
        before_id: i64,
        limit: usize,
    ) -> Result<Vec<Value>, GrappaClientError> {
        ensure_history_target(channel_name)?;
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend([
                "networks",
                network_slug,
                "channels",
                channel_name,
                "messages",
            ]);
        url.query_pairs_mut()
            .append_pair("before", &before_id.to_string())
            .append_pair("limit", &limit.to_string());
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<Vec<Value>>().await?)
    }

    /// `GET /networks/:slug/channels/:channel/messages?around=<id>&limit=`
    /// — the page of history centred on message `around_id`, the cursor a
    /// mention jump needs. A message that is gone from the scrollback gives
    /// a page without it (or a 404): the caller checks for the id.
    pub async fn fetch_messages_around(
        &self,
        token: &str,
        network_slug: &str,
        channel_name: &str,
        around_id: i64,
        limit: usize,
    ) -> Result<Vec<Value>, GrappaClientError> {
        ensure_history_target(channel_name)?;
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend([
                "networks",
                network_slug,
                "channels",
                channel_name,
                "messages",
            ]);
        url.query_pairs_mut()
            .append_pair("around", &around_id.to_string())
            .append_pair("limit", &limit.to_string());
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<Vec<Value>>().await?)
    }

    /// `GET /networks/:slug/channels/:channel/messages?before_time=|after_time=|around_time=<ms>&limit=`
    /// (protocol 40) — a page of history cut at a time, for a caller that
    /// holds a timestamp and no message id (an IRCv3 `chathistory`
    /// selector). The cursor is a single [`HistoryTimeCursor`], so it can
    /// never be sent beside an id cursor (the server answers 400 for any two
    /// of the six). The bound is strict: rows stamped with the bound
    /// millisecond are left out, so page on by id after the first query.
    ///
    /// `server_protocol_version` is the version the server announced. A
    /// server below 40 would ignore the parameter and answer with the latest
    /// page, so the call is refused there and the caller keeps its id
    /// cursors. A negative bound is refused too (the server answers 400).
    pub async fn fetch_messages_by_time(
        &self,
        token: &str,
        network_slug: &str,
        channel_name: &str,
        cursor: HistoryTimeCursor,
        limit: usize,
        server_protocol_version: Option<u32>,
    ) -> Result<Vec<Value>, GrappaClientError> {
        ensure_history_target(channel_name)?;
        if !crate::protocol::supports_time_cursors(server_protocol_version) {
            return Err(GrappaClientError::InvalidUrl(
                "the server does not read time cursors before protocol 40".to_string(),
            ));
        }
        let (name, millis) = cursor.query_pair();
        if millis < 0 {
            return Err(GrappaClientError::InvalidUrl(
                "a time cursor is a count of milliseconds, never negative".to_string(),
            ));
        }
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend([
                "networks",
                network_slug,
                "channels",
                channel_name,
                "messages",
            ]);
        url.query_pairs_mut()
            .append_pair(name, &millis.to_string())
            .append_pair("limit", &limit.to_string());
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<Vec<Value>>().await?)
    }

    /// `GET /networks/:slug/channels/:channel/messages/count?after=<id>&cap=`
    /// — how many rows sit after message `after_id`: the gap probe behind a
    /// reconnect catch-up. With `cap` the server stops counting there (so
    /// `count == cap` reads "at least `cap`"); a server that predates the
    /// parameter ignores it and counts everything, which still answers the
    /// threshold correctly.
    pub async fn fetch_messages_count(
        &self,
        token: &str,
        network_slug: &str,
        channel_name: &str,
        after_id: i64,
        cap: Option<u64>,
    ) -> Result<u64, GrappaClientError> {
        ensure_history_target(channel_name)?;
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend([
                "networks",
                network_slug,
                "channels",
                channel_name,
                "messages",
                "count",
            ]);
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("after", &after_id.to_string());
            if let Some(cap) = cap {
                query.append_pair("cap", &cap.to_string());
            }
        }
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<MessageCountResponse>().await?.count)
    }

    /// `DELETE /networks/:network_slug/channels/:channel` — parts from an
    /// IRC channel and removes the joined/pseudo window on the server. A
    /// non-empty optional reason is sent as a query parameter, never a DELETE
    /// body; channel names are encoded as URL path segments because they
    /// commonly start with `#`.
    pub async fn part_channel(
        &self,
        token: &str,
        network_slug: &str,
        channel: &str,
        reason: Option<&str>,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "channels", channel]);
        if let Some(reason) = reason.filter(|reason| !reason.is_empty()) {
            url.query_pairs_mut().append_pair("reason", reason);
        }

        let response = self.http.delete(url).bearer_auth(token).send().await?;
        reject_with_code(response).await?;
        Ok(())
    }

    /// `DELETE /networks/:network_slug/invites/:channel` — declines a channel
    /// invite. Nothing is sent to IRC: the server drops the session's invited
    /// window (`200 {"ok": true}`) and the banner goes away through the
    /// `window_invite_declined` push, never from this response. `404`
    /// (`not_invited`) means the window already left the invited state.
    pub async fn decline_invite(
        &self,
        token: &str,
        network_slug: &str,
        channel: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "invites", channel]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /me/settings/display-prefs` — absent-tolerant, per
    /// `docs/protocol-notes.md` §1.
    pub async fn fetch_display_prefs(
        &self,
        token: &str,
    ) -> Result<DisplayPrefs, GrappaClientError> {
        let body = self.display_prefs_body(token).await?;
        let prefs = display_prefs_map(&body).cloned().unwrap_or_default();
        Ok(serde_json::from_value(Value::Object(prefs)).unwrap_or_default())
    }

    /// The reply of `GET /me/settings/display-prefs`, for every read and
    /// save. Grappa wraps the prefs: `{"display_prefs": {...}, "persisted":
    /// bool}`. A reply without a preference object is an error.
    async fn display_prefs_body(&self, token: &str) -> Result<Value, GrappaClientError> {
        let url = format!("{}/me/settings/display-prefs", self.base_url);
        let body = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        if display_prefs_map(&body).is_none() {
            return Err(GrappaClientError::InvalidResponse(
                "no display preference object",
            ));
        }
        Ok(body)
    }

    /// `PUT /me/settings/display-prefs` — only the fields set on `prefs` are
    /// sent, so this can update a single preference without clobbering the
    /// others.
    pub async fn update_display_prefs(
        &self,
        token: &str,
        prefs: &DisplayPrefs,
    ) -> Result<(), GrappaClientError> {
        self.put_display_prefs_merged(token, |merged| {
            if let Ok(Value::Object(changes)) = serde_json::to_value(prefs) {
                merged.extend(changes);
            }
            Ok(())
        })
        .await
    }

    /// The account language, from `GET /me/settings/display-prefs`.
    pub async fn fetch_account_language(
        &self,
        token: &str,
    ) -> Result<AccountLanguage, GrappaClientError> {
        let body = self.display_prefs_body(token).await?;
        Ok(AccountLanguage::from_response(&body))
    }

    /// Saves the account language with all the other stored preferences.
    /// Call it only for a server that stores the field (protocol v69).
    pub async fn update_account_language(
        &self,
        token: &str,
        code: &str,
    ) -> Result<(), GrappaClientError> {
        self.put_display_prefs_merged(token, |merged| {
            merged.insert("language".to_string(), Value::from(code));
            Ok(())
        })
        .await
    }

    /// The channels the account pinned Denoise on or off for, from
    /// `GET /me/settings/display-prefs`.
    pub async fn fetch_presence_pins(
        &self,
        token: &str,
    ) -> Result<PresencePins, GrappaClientError> {
        let body = self.display_prefs_body(token).await?;
        Ok(PresencePins::from_response(&body))
    }

    /// Adds `pins` to the account's `presence_filter` map and saves it.
    /// Pins for other channels, possibly set from another device, stay.
    pub async fn put_presence_pins(
        &self,
        token: &str,
        pins: &BTreeMap<String, PresencePref>,
    ) -> Result<(), GrappaClientError> {
        self.put_display_prefs_merged(token, |merged| {
            let mut filter = match merged.get("presence_filter") {
                Some(Value::Object(map)) => map.clone(),
                None | Some(Value::Null) => serde_json::Map::new(),
                Some(_) => {
                    return Err(GrappaClientError::InvalidResponse(
                        "presence_filter is not an object",
                    ))
                }
            };
            for (key, pref) in pins {
                filter.insert(key.clone(), Value::from(pref.as_str()));
            }
            merged.insert("presence_filter".to_string(), Value::Object(filter));
            Ok(())
        })
        .await
    }

    /// Reads the stored display preferences, lets `change` edit them and
    /// saves the result. The PUT replaces the whole stored map (wrapped under
    /// `display_prefs`), so the keys a caller doesn't edit (time format,
    /// presence filter, ...) are read back first and sent unchanged.
    async fn put_display_prefs_merged(
        &self,
        token: &str,
        change: impl FnOnce(&mut serde_json::Map<String, Value>) -> Result<(), GrappaClientError>,
    ) -> Result<(), GrappaClientError> {
        let current = self.display_prefs_body(token).await?;
        let mut merged = display_prefs_map(&current).cloned().unwrap_or_default();
        change(&mut merged)?;
        let url = format!("{}/me/settings/display-prefs", self.base_url);
        self.http
            .put(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "display_prefs": merged }))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /me/settings/<key>` for a single-value setting; the response is
    /// `{"<field>": value}`.
    async fn fetch_setting(
        &self,
        token: &str,
        key: &str,
        field: &str,
    ) -> Result<Value, GrappaClientError> {
        let url = format!("{}/me/settings/{key}", self.base_url);
        let body = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        Ok(body.get(field).cloned().unwrap_or(Value::Null))
    }

    /// `PUT /me/settings/<key>` with `{"<field>": value}`.
    async fn put_setting(
        &self,
        token: &str,
        key: &str,
        field: &str,
        value: Value,
    ) -> Result<(), GrappaClientError> {
        let url = format!("{}/me/settings/{key}", self.base_url);
        let mut body = serde_json::Map::new();
        body.insert(field.to_string(), value);
        self.http
            .put(url)
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// The remembered QUIT/PART message (`None`: the server's own).
    pub async fn fetch_quit_part_reason(
        &self,
        token: &str,
    ) -> Result<Option<String>, GrappaClientError> {
        let value = self
            .fetch_setting(token, "quit-part-reason", "quit_part_reason")
            .await?;
        Ok(value.as_str().map(str::to_string))
    }

    /// Stores the QUIT/PART message; `None` clears it.
    pub async fn set_quit_part_reason(
        &self,
        token: &str,
        reason: Option<&str>,
    ) -> Result<(), GrappaClientError> {
        self.put_setting(token, "quit-part-reason", "quit_part_reason", reason.into())
            .await
    }

    /// `GET /me/settings/ban-mask-form` (protocol v38): the account's
    /// default ban form. An absent or unknown value, and a server without
    /// the endpoint (404), read as `host`, the server default.
    pub async fn fetch_ban_mask_form(
        &self,
        token: &str,
    ) -> Result<crate::ban::BanType, GrappaClientError> {
        match self
            .fetch_setting(token, "ban-mask-form", "ban_mask_form")
            .await
        {
            Ok(value) => Ok(value
                .as_str()
                .and_then(crate::ban::BanType::from_wire_name)
                .unwrap_or_default()),
            Err(err) if err.status() == Some(StatusCode::NOT_FOUND) => {
                Ok(crate::ban::BanType::default())
            }
            Err(err) => Err(err),
        }
    }

    /// `PUT /me/settings/ban-mask-form`: returns the form the server
    /// stored, read from its response (the sent one if the response
    /// carries none).
    pub async fn set_ban_mask_form(
        &self,
        token: &str,
        ban_type: crate::ban::BanType,
    ) -> Result<crate::ban::BanType, GrappaClientError> {
        let url = format!("{}/me/settings/ban-mask-form", self.base_url);
        let body = serde_json::json!({ "ban_mask_form": ban_type.wire_name() });
        let response = self
            .http
            .put(url)
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        let stored = response
            .json::<Value>()
            .await
            .ok()
            .and_then(|body| {
                body.get("ban_mask_form")
                    .and_then(Value::as_str)
                    .and_then(crate::ban::BanType::from_wire_name)
            })
            .unwrap_or(ban_type);
        Ok(stored)
    }

    /// The text sent when the bouncer marks the user away (`None`: the
    /// server's own).
    pub async fn fetch_auto_away_reason(
        &self,
        token: &str,
    ) -> Result<Option<String>, GrappaClientError> {
        let value = self
            .fetch_setting(token, "auto-away-reason", "auto_away_reason")
            .await?;
        Ok(value.as_str().map(str::to_string))
    }

    /// Stores the auto-away text; `None` clears it. Live sessions already
    /// away pick it up at once.
    pub async fn set_auto_away_reason(
        &self,
        token: &str,
        reason: Option<&str>,
    ) -> Result<(), GrappaClientError> {
        self.put_setting(token, "auto-away-reason", "auto_away_reason", reason.into())
            .await
    }

    /// `GET /me/settings/away-nick-suffix` (protocol v32): the tail Grappa
    /// appends to the nick while it holds the subject auto-away, `None`
    /// when the rename is off (the default). Only Grappa knows whether a
    /// rename actually happened, so this is a setting, never a nick.
    pub async fn fetch_away_nick_suffix(
        &self,
        token: &str,
    ) -> Result<Option<String>, GrappaClientError> {
        let value = self
            .fetch_setting(token, "away-nick-suffix", "away_nick_suffix")
            .await?;
        Ok(value.as_str().map(str::to_string))
    }

    /// Stores the auto-away nick suffix; `None` switches the rename off.
    /// A tail that isn't legal in a nick is refused with a 422.
    pub async fn set_away_nick_suffix(
        &self,
        token: &str,
        suffix: Option<&str>,
    ) -> Result<(), GrappaClientError> {
        self.put_setting(token, "away-nick-suffix", "away_nick_suffix", suffix.into())
            .await
    }

    /// The auto-away delay: `None` for the server default, `Some(0)` when
    /// auto-away is off, otherwise seconds.
    pub async fn fetch_auto_away_debounce(
        &self,
        token: &str,
    ) -> Result<Option<i64>, GrappaClientError> {
        let value = self
            .fetch_setting(
                token,
                "auto-away-debounce-seconds",
                "auto_away_debounce_seconds",
            )
            .await?;
        Ok(value.as_i64())
    }

    /// Stores the auto-away delay, with the same `None`/`0` meanings.
    pub async fn set_auto_away_debounce(
        &self,
        token: &str,
        seconds: Option<i64>,
    ) -> Result<(), GrappaClientError> {
        self.put_setting(
            token,
            "auto-away-debounce-seconds",
            "auto_away_debounce_seconds",
            seconds.into(),
        )
        .await
    }

    /// Whether Grappa looks up other users' CTCP USERINFO profiles.
    pub async fn fetch_show_peer_profiles(&self, token: &str) -> Result<bool, GrappaClientError> {
        let value = self
            .fetch_setting(token, "show-peer-profiles", "show_peer_profiles")
            .await?;
        Ok(value.as_bool().unwrap_or(false))
    }

    /// Stores the peer-profile opt-in; it applies from the next session.
    pub async fn set_show_peer_profiles(
        &self,
        token: &str,
        enabled: bool,
    ) -> Result<(), GrappaClientError> {
        self.put_setting(
            token,
            "show-peer-profiles",
            "show_peer_profiles",
            enabled.into(),
        )
        .await
    }

    /// `GET /networks/:slug/dcc-auto-accept` — whether DCC files from peers
    /// with an open private window are accepted without asking. A reply
    /// without a boolean `enabled` is an error, never `false`.
    pub async fn fetch_dcc_auto_accept(
        &self,
        token: &str,
        network_slug: &str,
    ) -> Result<bool, GrappaClientError> {
        let url = self.dcc_auto_accept_url(network_slug)?;
        let reply = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?
            .json::<DccAutoAcceptReply>()
            .await?;
        Ok(reply.enabled)
    }

    /// `PUT /networks/:slug/dcc-auto-accept {enabled}`. Returns the value
    /// that the server stored.
    pub async fn set_dcc_auto_accept(
        &self,
        token: &str,
        network_slug: &str,
        enabled: bool,
    ) -> Result<bool, GrappaClientError> {
        let url = self.dcc_auto_accept_url(network_slug)?;
        let reply = self
            .http
            .put(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "enabled": enabled }))
            .send()
            .await?
            .error_for_status()?
            .json::<DccAutoAcceptReply>()
            .await?;
        Ok(reply.enabled)
    }

    fn dcc_auto_accept_url(&self, network_slug: &str) -> Result<reqwest::Url, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "dcc-auto-accept"]);
        Ok(url)
    }

    /// `GET /admin/overview` — requires `is_admin` and a full web session
    /// (a per-client token gets `403`, see `docs/protocol-notes.md` §4ter).
    pub async fn fetch_admin_overview(
        &self,
        token: &str,
    ) -> Result<AdminOverview, GrappaClientError> {
        let url = format!("{}/admin/overview", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<AdminOverview>().await?)
    }

    /// `GET /admin/sessions`.
    pub async fn fetch_admin_sessions(&self, token: &str) -> Result<Vec<Value>, GrappaClientError> {
        let url = format!("{}/admin/sessions", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<AdminSessionsResponse>().await?.sessions)
    }

    /// `POST /admin/sessions/:id/disconnect` — `id` is the composite
    /// `"<kind>:<subject_id>:<network_id>"` key, see
    /// `crate::admin::admin_session_id`.
    pub async fn disconnect_admin_session(
        &self,
        token: &str,
        session_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "sessions", session_id, "disconnect"]);

        self.http
            .post(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `POST /admin/sessions/:id/reconnect` — brings a downed visitor
    /// session back up (visitors only: a user subject is refused with 400,
    /// an account reconnects its own sessions). Idempotent on a live one.
    pub async fn reconnect_admin_session(
        &self,
        token: &str,
        session_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "sessions", session_id, "reconnect"]);

        self.http
            .post(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `DELETE /admin/sessions/:id` — force-stops the live session without
    /// touching the credential or visitor row, so the binding stays as it
    /// was. Idempotent; 422 when an admin targets their own session.
    pub async fn terminate_admin_session(
        &self,
        token: &str,
        session_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "sessions", session_id]);

        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /admin/users`.
    pub async fn fetch_admin_users(&self, token: &str) -> Result<Vec<Value>, GrappaClientError> {
        let url = format!("{}/admin/users", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<AdminUsersResponse>().await?.users)
    }

    /// `GET /admin/networks`.
    pub async fn fetch_admin_networks(&self, token: &str) -> Result<Vec<Value>, GrappaClientError> {
        let url = format!("{}/admin/networks", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<AdminNetworksResponse>().await?.networks)
    }

    /// `GET /admin/visitors`.
    pub async fn fetch_admin_visitors(&self, token: &str) -> Result<Vec<Value>, GrappaClientError> {
        let url = format!("{}/admin/visitors", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<AdminVisitorsResponse>().await?.visitors)
    }

    /// `DELETE /admin/visitors/:id`.
    pub async fn delete_admin_visitor(
        &self,
        token: &str,
        visitor_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "visitors", visitor_id]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /admin/uploads` — every upload, soft-deleted ones included,
    /// with live usage against the global budget. Admin with a full session
    /// only: a per-client token gets 403.
    pub async fn fetch_admin_uploads(
        &self,
        token: &str,
    ) -> Result<AdminUploadsResponse, GrappaClientError> {
        let url = format!("{}/admin/uploads", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<AdminUploadsResponse>().await?)
    }

    /// `DELETE /admin/uploads/:id` — unlinks a live upload before its
    /// expiry and soft-deletes its row, which stays listed. 204.
    pub async fn delete_admin_upload(
        &self,
        token: &str,
        upload_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "uploads", upload_id]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /admin/session_log?limit=N`.
    pub async fn fetch_admin_session_log(
        &self,
        token: &str,
        limit: u32,
    ) -> Result<Vec<Value>, GrappaClientError> {
        let url = format!("{}/admin/session_log?limit={limit}", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response
            .json::<AdminSessionLogResponse>()
            .await?
            .session_log)
    }

    /// `POST /admin/reaper/run`.
    pub async fn run_admin_reaper(
        &self,
        token: &str,
    ) -> Result<AdminReaperRunResponse, GrappaClientError> {
        let url = format!("{}/admin/reaper/run", self.base_url);
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<AdminReaperRunResponse>().await?)
    }

    /// `POST /admin/circuit/:network_id/reset`.
    pub async fn reset_admin_circuit(
        &self,
        token: &str,
        network_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "circuit", network_id, "reset"]);
        self.http
            .post(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `POST /admin/users {name, password, is_admin}` — creates an account.
    pub async fn create_admin_user(
        &self,
        token: &str,
        name: &str,
        password: &str,
        is_admin: bool,
    ) -> Result<(), GrappaClientError> {
        let url = format!("{}/admin/users", self.base_url);
        self.http
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "name": name, "password": password, "is_admin": is_admin }))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `PUT /admin/users/:id/password {password}` — also signs the user out
    /// everywhere, server-side.
    pub async fn set_admin_user_password(
        &self,
        token: &str,
        user_id: &str,
        password: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "users", user_id, "password"]);
        self.http
            .put(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "password": password }))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `POST /admin/networks {slug}` — 409 when the slug exists.
    pub async fn create_admin_network(
        &self,
        token: &str,
        slug: &str,
    ) -> Result<(), GrappaClientError> {
        let url = format!("{}/admin/networks", self.base_url);
        self.http
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "slug": slug }))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `PATCH /admin/networks/:slug` with any of `visitor_enabled`,
    /// `visitor_autoconnect`, `services_flavor` and the three caps (`null`
    /// for unlimited).
    pub async fn update_admin_network(
        &self,
        token: &str,
        slug: &str,
        settings: &Value,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "networks", slug]);
        self.http
            .patch(url)
            .bearer_auth(token)
            .json(settings)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `DELETE /admin/networks/:id` — since protocol v33 this also deletes
    /// the network's whole scrollback, for every subject. The one refusal
    /// left is 409 `credentials_present` while accounts are still bound.
    /// Ask `fetch_admin_network_message_count` first to say what goes.
    pub async fn delete_admin_network(
        &self,
        token: &str,
        network_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "networks", network_id]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /admin/networks/:id/message_count` — how many scrollback rows a
    /// network delete takes with it. `None` for a 404, which is a server
    /// older than v33 (no such route) or a network that is already gone:
    /// either way the count can't be confirmed, and is never zero.
    pub async fn fetch_admin_network_message_count(
        &self,
        token: &str,
        network_id: &str,
    ) -> Result<Option<u64>, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "networks", network_id, "message_count"]);
        let response = self.http.get(url).bearer_auth(token).send().await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let count = response
            .error_for_status()?
            .json::<AdminNetworkMessageCount>()
            .await?;
        Ok(Some(count.message_count))
    }

    /// `GET /admin/networks/:id/featured_channels` — every curated channel
    /// of the network, disabled ones included, by position then id.
    pub async fn fetch_admin_featured_channels(
        &self,
        token: &str,
        network_id: &str,
    ) -> Result<Vec<Value>, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "networks", network_id, "featured_channels"]);
        let body = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        Ok(body
            .get("featured_channels")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    /// `POST /admin/networks/:id/featured_channels` with `name` and, all
    /// optional, `description`, `position`, `enabled`. The server lowercases
    /// the name; 409 for a channel already featured, 422 for a name that
    /// isn't a channel.
    pub async fn add_admin_featured_channel(
        &self,
        token: &str,
        network_id: &str,
        channel: &Value,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "networks", network_id, "featured_channels"]);
        self.http
            .post(url)
            .bearer_auth(token)
            .json(channel)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `PUT /admin/networks/:id/featured_channels/:channel_id` with any of
    /// `name`, `description`, `position`, `enabled` (an unknown key is a
    /// 400). A disabled channel stays on the list but is not suggested.
    pub async fn update_admin_featured_channel(
        &self,
        token: &str,
        network_id: &str,
        channel_id: &str,
        changes: &Value,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend([
                "admin",
                "networks",
                network_id,
                "featured_channels",
                channel_id,
            ]);
        self.http
            .put(url)
            .bearer_auth(token)
            .json(changes)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `DELETE /admin/networks/:id/featured_channels/:channel_id`.
    pub async fn delete_admin_featured_channel(
        &self,
        token: &str,
        network_id: &str,
        channel_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend([
                "admin",
                "networks",
                network_id,
                "featured_channels",
                channel_id,
            ]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /admin/networks/:id/servers` — the network's IRC endpoints, in
    /// connection priority order.
    pub async fn fetch_admin_servers(
        &self,
        token: &str,
        network_id: &str,
    ) -> Result<Vec<Value>, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "networks", network_id, "servers"]);
        let body = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        Ok(body
            .get("servers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    /// `POST /admin/networks/:id/servers {host, port, tls}` — 409 for a
    /// duplicate endpoint.
    pub async fn add_admin_server(
        &self,
        token: &str,
        network_id: &str,
        host: &str,
        port: u16,
        tls: bool,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "networks", network_id, "servers"]);
        self.http
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "host": host, "port": port, "tls": tls }))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `PUT /admin/networks/:id/servers/:server_id` with any of `host`,
    /// `port`, `tls`, `enabled`, `priority`. Live sessions keep their
    /// connection until they next reconnect; 409 for a duplicate endpoint.
    pub async fn update_admin_server(
        &self,
        token: &str,
        network_id: &str,
        server_id: &str,
        changes: &Value,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "networks", network_id, "servers", server_id]);
        self.http
            .put(url)
            .bearer_auth(token)
            .json(changes)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `DELETE /admin/networks/:id/servers/:server_id` — live sessions keep
    /// their connection until they next reconnect.
    pub async fn delete_admin_server(
        &self,
        token: &str,
        network_id: &str,
        server_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "networks", network_id, "servers", server_id]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /admin/settings` — the server-wide `upload`, `dcc` and
    /// `addressing` settings, as the object under `settings`.
    pub async fn fetch_admin_settings(&self, token: &str) -> Result<Value, GrappaClientError> {
        let url = format!("{}/admin/settings", self.base_url);
        let body = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        Ok(body.get("settings").cloned().unwrap_or(Value::Null))
    }

    /// `PUT /admin/settings` — only the subtrees and keys present change;
    /// 422 names an invalid key, or refuses an unusable addressing mode.
    pub async fn update_admin_settings(
        &self,
        token: &str,
        settings: &Value,
    ) -> Result<(), GrappaClientError> {
        let url = format!("{}/admin/settings", self.base_url);
        self.http
            .put(url)
            .bearer_auth(token)
            .json(settings)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /admin/credentials` — every bound (user, network) credential.
    pub async fn fetch_admin_credentials(
        &self,
        token: &str,
    ) -> Result<Vec<Value>, GrappaClientError> {
        let url = format!("{}/admin/credentials", self.base_url);
        let body = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        Ok(body
            .get("credentials")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    /// `POST /admin/credentials` — binds an account to a network (`user_id`,
    /// `network_id`, `nick`, `auth_method` required, `password` optional);
    /// Grappa starts the session right away.
    pub async fn create_admin_credential(
        &self,
        token: &str,
        credential: &Value,
    ) -> Result<(), GrappaClientError> {
        let url = format!("{}/admin/credentials", self.base_url);
        self.http
            .post(url)
            .bearer_auth(token)
            .json(credential)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `PATCH /admin/credentials/:user_id/:network_id` with any of `nick`,
    /// `ident`, `realname`, `sasl_user`, `auth_method`,
    /// `auth_command_template`, `autojoin_channels` and `password` (any other
    /// key is a 400). Changing the password or the auth method stops a live
    /// session, since it authenticated with the old one. A success only means
    /// the edit was saved; the answer keeps the session result
    /// (`left_alone`, `spawned`, `stopped` with its token, unknown, missing).
    /// A new auth method needs a fresh password (422 without one).
    pub async fn update_admin_credential(
        &self,
        token: &str,
        user_id: &str,
        network_id: &str,
        changes: &Value,
    ) -> Result<CredentialSessionOutcome, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "credentials", user_id, network_id]);
        let body = self
            .http
            .patch(url)
            .bearer_auth(token)
            .json(changes)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        Ok(CredentialSessionOutcome::from_reply(&body))
    }

    /// `DELETE /admin/credentials/:user_id/:network_id` — unbinds and stops
    /// the live session.
    pub async fn delete_admin_credential(
        &self,
        token: &str,
        user_id: &str,
        network_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "credentials", user_id, network_id]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /admin/vhosts` — `{vhosts, grants, host_candidates}`.
    pub async fn fetch_admin_vhosts(&self, token: &str) -> Result<Value, GrappaClientError> {
        let url = format!("{}/admin/vhosts", self.base_url);
        Ok(self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?)
    }

    /// `POST /admin/vhosts {address, in_pool}` — 409 for a known address.
    pub async fn create_admin_vhost(
        &self,
        token: &str,
        address: &str,
        in_pool: bool,
    ) -> Result<(), GrappaClientError> {
        let url = format!("{}/admin/vhosts", self.base_url);
        self.http
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "address": address, "in_pool": in_pool }))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `PATCH /admin/vhosts/:id` with `in_pool` and/or `generally_available`.
    pub async fn update_admin_vhost(
        &self,
        token: &str,
        vhost_id: &str,
        changes: &Value,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "vhosts", vhost_id]);
        self.http
            .patch(url)
            .bearer_auth(token)
            .json(changes)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `DELETE /admin/vhosts/:id` — its grants go with it.
    pub async fn delete_admin_vhost(
        &self,
        token: &str,
        vhost_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "vhosts", vhost_id]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `POST /admin/vhosts/:id/grants {subject_type, subject_id}`, where the
    /// subject is a `"user"` or a `"visitor"`.
    pub async fn grant_admin_vhost(
        &self,
        token: &str,
        vhost_id: &str,
        subject_type: &str,
        subject_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "vhosts", vhost_id, "grants"]);
        self.http
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "subject_type": subject_type, "subject_id": subject_id }))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /admin/vhosts/subject_search?q=` — accounts and visitors whose
    /// name matches, as `{type, id, network, nick}` rows for a grant.
    pub async fn search_admin_subjects(
        &self,
        token: &str,
        query: &str,
    ) -> Result<Vec<Value>, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "vhosts", "subject_search"]);
        url.query_pairs_mut().append_pair("q", query);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        let body: Value = response.json().await?;
        Ok(body
            .get("results")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    /// `DELETE /admin/vhosts/grants/:grant_id` — idempotent.
    pub async fn revoke_admin_vhost_grant(
        &self,
        token: &str,
        grant_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "vhosts", "grants", grant_id]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `PATCH /admin/users/:id` — whitelist is just `is_admin` server-side.
    pub async fn set_admin_user_is_admin(
        &self,
        token: &str,
        user_id: &str,
        is_admin: bool,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "users", user_id]);
        self.http
            .patch(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "is_admin": is_admin }))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `DELETE /admin/users/:id`.
    pub async fn delete_admin_user(
        &self,
        token: &str,
        user_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["admin", "users", user_id]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `PATCH /networks/:slug/identity` — self-service, own profile only
    /// (scoped by the bearer token server-side, never an explicit user
    /// id). Only `nick`/`ident`/`realname`: SASL/autojoin stay admin-only,
    /// see `cordiale_core::profile`.
    pub async fn update_network_identity(
        &self,
        token: &str,
        network_slug: &str,
        request: &NetworkIdentityRequest,
    ) -> Result<Value, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "identity"]);
        let response = self
            .http
            .patch(url)
            .bearer_auth(token)
            .json(request)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<Value>().await?)
    }

    /// `PATCH /networks/:slug/profile` — the CTCP USERINFO fields (age,
    /// gender, location, languages, custom) of the caller's own
    /// credential. Omitted fields stay as they are, `""` clears one. It
    /// never reconnects the session. Returns the updated credential; 422
    /// when a value breaks the server's limits.
    pub async fn update_network_profile(
        &self,
        token: &str,
        network_slug: &str,
        request: &NetworkProfileRequest,
    ) -> Result<Value, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "profile"]);
        let response = self
            .http
            .patch(url)
            .bearer_auth(token)
            .json(request)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<Value>().await?)
    }

    /// `PUT /networks/:slug/avatar` — sets or replaces the caller's own
    /// avatar on a network (multipart field `file`, an image type within
    /// the server's image cap). Returns the updated credential, whose
    /// `avatar_url` is the new one. 415 for a non-image type, 413 over the
    /// cap, 507 when the server or the account is out of upload space.
    pub async fn upload_network_avatar(
        &self,
        token: &str,
        network_slug: &str,
        filename: &str,
        mime: &str,
        bytes: Vec<u8>,
    ) -> Result<Value, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "avatar"]);
        let part = reqwest::multipart::Part::bytes(bytes)
            .file_name(filename.to_string())
            .mime_str(mime)?;
        let form = reqwest::multipart::Form::new().part("file", part);
        let response = self
            .http
            .put(url)
            .bearer_auth(token)
            .timeout(UPLOAD_TIMEOUT)
            .multipart(form)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<Value>().await?)
    }

    /// `DELETE /networks/:slug/avatar` — removes the caller's own avatar
    /// on a network. Returns the updated credential; removing when there
    /// is none is a success, not an error.
    pub async fn delete_network_avatar(
        &self,
        token: &str,
        network_slug: &str,
    ) -> Result<Value, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "avatar"]);
        let response = self
            .http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<Value>().await?)
    }

    /// `GET /me/settings/vhost`.
    pub async fn fetch_vhost_settings(
        &self,
        token: &str,
    ) -> Result<VhostSettingsView, GrappaClientError> {
        let url = format!("{}/me/settings/vhost", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<VhostSettingsView>().await?)
    }

    /// `PUT /me/settings/vhost` — the user always self-selects from the
    /// granted set; there's no separate admin "pin" to fight with.
    pub async fn update_vhost_selection(
        &self,
        token: &str,
        selection: Vec<String>,
    ) -> Result<VhostSettingsView, GrappaClientError> {
        let url = format!("{}/me/settings/vhost", self.base_url);
        let response = self
            .http
            .put(url)
            .bearer_auth(token)
            .json(&VhostSelectionRequest { selection })
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<VhostSettingsView>().await?)
    }

    /// `GET /networks/:slug/ignores` — the rules as `(mask, text_pattern)`
    /// pairs (protocol v31), or mask-only from an older server.
    pub async fn fetch_ignores(
        &self,
        token: &str,
        network_slug: &str,
    ) -> Result<Vec<IgnoreEntry>, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "ignores"]);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<IgnoresResponse>().await?.into_entries())
    }

    /// `POST /networks/:slug/ignores` — adds the `(mask, text_pattern)`
    /// rule; no pattern is the plain mask rule. A blank or CR/LF-bearing
    /// pattern is refused as 422 `invalid_text_pattern`, a bad mask as 422
    /// `invalid_mask`: both come back as `Rejected` with their code.
    pub async fn add_ignore(
        &self,
        token: &str,
        network_slug: &str,
        mask: &str,
        text_pattern: Option<&str>,
    ) -> Result<IgnoreMutationResponse, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "ignores"]);
        let request = AddIgnoreRequest {
            mask: mask.to_string(),
            text_pattern: text_pattern.map(str::to_string),
        };
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&request)
            .send()
            .await?;
        let response = reject_with_code(response).await?;
        Ok(response.json::<IgnoreMutationResponse>().await?)
    }

    /// `DELETE /networks/:slug/ignores/:mask[?text_pattern=...]` — removes
    /// exactly that pair. Without a pattern Grappa removes the rule with NO
    /// pattern, never every rule sharing the mask.
    pub async fn remove_ignore(
        &self,
        token: &str,
        network_slug: &str,
        mask: &str,
        text_pattern: Option<&str>,
    ) -> Result<IgnoreMutationResponse, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "ignores", mask]);
        if let Some(pattern) = text_pattern {
            url.query_pairs_mut().append_pair("text_pattern", pattern);
        }
        let response = self.http.delete(url).bearer_auth(token).send().await?;
        let response = reject_with_code(response).await?;
        Ok(response.json::<IgnoreMutationResponse>().await?)
    }

    /// `GET /me/settings/aliases`.
    pub async fn fetch_aliases(
        &self,
        token: &str,
    ) -> Result<std::collections::HashMap<String, String>, GrappaClientError> {
        let url = format!("{}/me/settings/aliases", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<AliasesView>().await?.aliases)
    }

    /// `PUT /me/settings/aliases` — full-map replace, not a diff.
    pub async fn update_aliases(
        &self,
        token: &str,
        aliases: std::collections::HashMap<String, String>,
    ) -> Result<(), GrappaClientError> {
        let url = format!("{}/me/settings/aliases", self.base_url);
        self.http
            .put(url)
            .bearer_auth(token)
            .json(&AliasesView { aliases })
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /networks/:slug/perform`.
    pub async fn fetch_perform(
        &self,
        token: &str,
        network_slug: &str,
    ) -> Result<PerformView, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "perform"]);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<PerformView>().await?)
    }

    /// `PUT /networks/:slug/perform`.
    pub async fn update_perform(
        &self,
        token: &str,
        network_slug: &str,
        request: &PerformUpdateRequest,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "perform"]);
        self.http
            .put(url)
            .bearer_auth(token)
            .json(request)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `POST /networks/:slug/notify` — adds nicks to the presence
    /// watchlist. There's no self-service `GET`: the current list arrives
    /// over the WS `notify_list` snapshot instead (Cicchetto has no REST
    /// read path either, by design — see `docs/protocol-notes.md` §4quater).
    pub async fn add_notify_nicks(
        &self,
        token: &str,
        network_slug: &str,
        nicks: Vec<String>,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "notify"]);
        self.http
            .post(url)
            .bearer_auth(token)
            .json(&NotifyAddRequest { nicks })
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /networks/:slug/directory` — one page of the last completed
    /// `LIST` snapshot, sorted by `sort` (`users` or `name`), filtered by
    /// `query` when non-empty and continued from `cursor`. The server starts
    /// the first capture on its own when it has none yet.
    pub async fn fetch_directory(
        &self,
        token: &str,
        network_slug: &str,
        sort: &str,
        query: &str,
        cursor: Option<&str>,
    ) -> Result<DirectoryPage, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "directory"]);
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("sort", sort);
            if !query.is_empty() {
                pairs.append_pair("q", query);
            }
            if let Some(cursor) = cursor {
                pairs.append_pair("cursor", cursor);
            }
        }
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<DirectoryPage>().await?)
    }

    /// `POST /networks/:slug/directory/refresh` — asks for a fresh `LIST`
    /// capture. `202` both when it starts and when one is already running;
    /// progress then arrives as `directory_*` pushes.
    pub async fn refresh_directory(
        &self,
        token: &str,
        network_slug: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "directory", "refresh"]);
        let response = self.http.post(url).bearer_auth(token).send().await?;
        reject_with_code(response).await?;
        Ok(())
    }

    /// `POST /networks/:slug/dcc_offers/:offer_id/accept` — consents to a
    /// held DCC offer. `202`: the transfer runs on the server and the offer
    /// leaves the held set through a `dcc_offer_resolved` push, never here.
    pub async fn accept_dcc_offer(
        &self,
        token: &str,
        network_slug: &str,
        offer_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "dcc_offers", offer_id, "accept"]);
        self.http
            .post(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `DELETE /networks/:slug/dcc_offers/:offer_id` — refuses a held DCC
    /// offer. Nothing is sent to the peer; the removal still arrives as a
    /// `dcc_offer_resolved` push.
    pub async fn refuse_dcc_offer(
        &self,
        token: &str,
        network_slug: &str,
        offer_id: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "dcc_offers", offer_id]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /networks/:slug/archive` — windows with scrollback that are no
    /// longer joined or open, newest first. Metered by the server: an empty
    /// bucket answers `429`.
    pub async fn fetch_archive(
        &self,
        token: &str,
        network_slug: &str,
    ) -> Result<Vec<ArchiveEntry>, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "archive"]);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<ArchiveResponse>().await?.archive)
    }

    /// `DELETE /networks/:slug/archive/:target` — drops the bouncer's
    /// scrollback for one archived target (`204`). The IRC channel itself
    /// is untouched; the change arrives as an `archive_purged` push.
    pub async fn delete_archive_target(
        &self,
        token: &str,
        network_slug: &str,
        target: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "archive", target]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /me/settings/notification-prefs` — the full push-notification
    /// map (the server fills in its defaults), as the object under
    /// `notification_prefs`.
    pub async fn fetch_notification_prefs(
        &self,
        token: &str,
    ) -> Result<serde_json::Map<String, Value>, GrappaClientError> {
        let url = format!("{}/me/settings/notification-prefs", self.base_url);
        let body = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        Ok(match body.get("notification_prefs") {
            Some(Value::Object(prefs)) => prefs.clone(),
            _ => serde_json::Map::new(),
        })
    }

    /// `PUT /me/settings/notification-prefs` — the full map, NOT wrapped.
    /// Every boolean must be present, and at least one message trigger
    /// must stay on, else 422.
    pub async fn set_notification_prefs(
        &self,
        token: &str,
        prefs: &serde_json::Map<String, Value>,
    ) -> Result<(), GrappaClientError> {
        let url = format!("{}/me/settings/notification-prefs", self.base_url);
        self.http
            .put(url)
            .bearer_auth(token)
            .json(prefs)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// Downloads a file Grappa serves behind authentication (a cached WHOIS
    /// avatar): `path_or_url` is a server path (`/…`) or a URL on the same
    /// server. The bearer token is never sent anywhere else, so any other
    /// URL is refused. Returns the bytes, the `Content-Type` (if any) and
    /// whether the file was cut. The body is read in chunks and stops at
    /// `max_bytes`: a larger file is cut there when `cut_when_larger` is set
    /// (text) and is refused with `TooLarge` otherwise. A `Content-Length`
    /// over the limit is refused before any byte is read.
    pub async fn fetch_server_file(
        &self,
        token: &str,
        path_or_url: &str,
        max_bytes: usize,
        cut_when_larger: bool,
    ) -> Result<(Vec<u8>, Option<String>, bool), GrappaClientError> {
        let base = self.base_url.trim_end_matches('/');
        let url = if path_or_url.starts_with('/') {
            format!("{base}{path_or_url}")
        } else if path_or_url.starts_with(&format!("{base}/")) {
            path_or_url.to_string()
        } else {
            return Err(GrappaClientError::InvalidUrl(path_or_url.to_string()));
        };
        let mut response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let too_large = GrappaClientError::TooLarge { limit: max_bytes };
        if !cut_when_larger
            && response
                .content_length()
                .is_some_and(|length| length > max_bytes as u64)
        {
            return Err(too_large);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            bytes.extend_from_slice(&chunk);
            if bytes.len() > max_bytes {
                if cut_when_larger {
                    bytes.truncate(max_bytes);
                    return Ok((bytes, content_type, true));
                }
                return Err(too_large);
            }
        }
        Ok((bytes, content_type, false))
    }

    /// `GET /themes` — the public theme gallery (published themes and
    /// Grappa's built-ins, which include irssi-derived color sets).
    pub async fn fetch_themes(&self, token: &str) -> Result<Vec<ThemeWire>, GrappaClientError> {
        let url = format!("{}/themes", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<ThemeIndex>().await?.themes)
    }

    /// `GET /me/themes` — the account's own themes, published or not.
    pub async fn fetch_my_themes(&self, token: &str) -> Result<Vec<ThemeWire>, GrappaClientError> {
        let url = format!("{}/me/themes", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<ThemeIndex>().await?.themes)
    }

    /// `POST /themes {name, payload}` (a new theme) or `PATCH /themes/:id`.
    pub async fn save_theme(
        &self,
        token: &str,
        theme_id: Option<i64>,
        name: &str,
        payload: &Value,
    ) -> Result<ThemeWire, GrappaClientError> {
        let body = serde_json::json!({ "name": name, "payload": payload });
        let request = match theme_id {
            Some(id) => self.http.patch(format!("{}/themes/{id}", self.base_url)),
            None => self.http.post(format!("{}/themes", self.base_url)),
        };
        let response = request
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<ThemeWire>().await?)
    }

    /// `DELETE /themes/:id`.
    pub async fn delete_theme(&self, token: &str, theme_id: i64) -> Result<(), GrappaClientError> {
        self.http
            .delete(format!("{}/themes/{theme_id}", self.base_url))
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `POST /themes/:id/publish` or `/unpublish`.
    pub async fn set_theme_published(
        &self,
        token: &str,
        theme_id: i64,
        published: bool,
    ) -> Result<ThemeWire, GrappaClientError> {
        let verb = if published { "publish" } else { "unpublish" };
        let response = self
            .http
            .post(format!("{}/themes/{theme_id}/{verb}", self.base_url))
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<ThemeWire>().await?)
    }

    /// `POST /themes/:id/copy` — an editable copy owned by the account.
    pub async fn copy_theme(
        &self,
        token: &str,
        theme_id: i64,
    ) -> Result<ThemeWire, GrappaClientError> {
        let response = self
            .http
            .post(format!("{}/themes/{theme_id}/copy", self.base_url))
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<ThemeWire>().await?)
    }

    /// `GET /themes/backgrounds` — Grappa's built-in wallpapers as
    /// `(key, name)`.
    pub async fn fetch_theme_backgrounds(
        &self,
        token: &str,
    ) -> Result<Vec<(String, String)>, GrappaClientError> {
        let response = self
            .http
            .get(format!("{}/themes/backgrounds", self.base_url))
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        let body = response.json::<Value>().await?;
        Ok(body
            .get("backgrounds")
            .and_then(Value::as_array)
            .map(|rows| {
                rows.iter()
                    .filter_map(|row| {
                        let key = row.get("key")?.as_str()?.to_string();
                        let name = row
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or(&key)
                            .to_string();
                        Some((key, name))
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    /// `POST /themes/background` with a picked image (multipart `file`);
    /// Grappa re-encodes it and returns its `image_id`.
    pub async fn upload_theme_background(
        &self,
        token: &str,
        filename: &str,
        mime: &str,
        bytes: Vec<u8>,
    ) -> Result<String, GrappaClientError> {
        let part = reqwest::multipart::Part::bytes(bytes)
            .file_name(filename.to_string())
            .mime_str(mime)?;
        let form = reqwest::multipart::Form::new().part("file", part);
        let response = self
            .http
            .post(format!("{}/themes/background", self.base_url))
            .bearer_auth(token)
            .timeout(UPLOAD_TIMEOUT)
            .multipart(form)
            .send()
            .await?
            .error_for_status()?;
        let body = response.json::<Value>().await?;
        body.get("image_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| GrappaClientError::InvalidUrl("no image_id in the reply".to_string()))
    }

    /// `GET /me/theme` — the account's active theme pair.
    pub async fn fetch_active_theme(
        &self,
        token: &str,
    ) -> Result<ActiveThemePair, GrappaClientError> {
        let url = format!("{}/me/theme", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<ActiveThemePair>().await?)
    }

    /// `PUT /me/theme`: `light` is the day theme, and `dark` the night one;
    /// without a night theme the day one applies in both modes.
    pub async fn set_active_theme(
        &self,
        token: &str,
        light: i64,
        dark: Option<i64>,
    ) -> Result<ActiveThemePair, GrappaClientError> {
        let url = format!("{}/me/theme", self.base_url);
        let response = self
            .http
            .put(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "light": light, "dark": dark }))
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<ActiveThemePair>().await?)
    }

    /// `POST /api/uploads` — uploads one file (multipart field `file`),
    /// kept for `expire` seconds or the server's default lifetime. `mime`
    /// must be one of Grappa's allowlisted types (else 415); the per-file
    /// cap by category gives 413. A 507 means either the instance is out of
    /// space or the subject hit its own upload cap (protocol v26): the two
    /// are indistinguishable on the wire. Large files get a longer timeout
    /// than the client default. A 413 is final: this method never sends the
    /// file again.
    pub async fn upload_file(
        &self,
        token: &str,
        filename: &str,
        mime: &str,
        bytes: Vec<u8>,
        expire: Option<i64>,
    ) -> Result<UploadResponse, GrappaClientError> {
        let url = format!("{}/api/uploads", self.base_url);
        let timeout = upload_timeout(bytes.len());
        let part = reqwest::multipart::Part::bytes(bytes)
            .file_name(filename.to_string())
            .mime_str(mime)?;
        let mut form = reqwest::multipart::Form::new().part("file", part);
        if let Some(expire) = expire {
            form = form.text("expire", expire.to_string());
        }
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .timeout(timeout)
            .multipart(form)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<UploadResponse>().await?)
    }

    /// `POST /api/uploads/encrypted` (protocol 58) — uploads the ciphertext
    /// of a file of an encrypted query. The part has a neutral name and the
    /// type `application/octet-stream`: the server ignores both, and the real
    /// name and type go to the peer inside the Olm message only. Nothing is
    /// stripped or checked by the server, so the caller seals the file after
    /// cleaning it. A 413 is final: this method never sends the file again.
    pub async fn upload_encrypted_file(
        &self,
        token: &str,
        ciphertext: Vec<u8>,
        expire: Option<i64>,
    ) -> Result<UploadResponse, GrappaClientError> {
        let url = format!("{}/api/uploads/encrypted", self.base_url);
        let timeout = upload_timeout(ciphertext.len());
        let part = reqwest::multipart::Part::bytes(ciphertext)
            .file_name("blob")
            .mime_str("application/octet-stream")?;
        let mut form = reqwest::multipart::Form::new().part("file", part);
        if let Some(expire) = expire {
            form = form.text("expire", expire.to_string());
        }
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .timeout(timeout)
            .multipart(form)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<UploadResponse>().await?)
    }

    /// `GET /uploads/:slug` of a checked descriptor. The route has no
    /// authentication, so no token goes with the request. The answer must
    /// have exactly the length of the ciphertext and must come from the same
    /// origin as the request: a redirect to another host is refused.
    pub async fn fetch_encrypted_file(
        &self,
        file: &crate::e2e_file::ValidFile,
    ) -> Result<Vec<u8>, GrappaClientError> {
        let expected = usize::try_from(file.ciphertext_len())
            .map_err(|_| GrappaClientError::TooLarge { limit: usize::MAX })?;
        let too_large = GrappaClientError::TooLarge { limit: expected };
        let mut response = self
            .download_http
            .get(file.url.clone())
            .timeout(upload_timeout(expected))
            .send()
            .await?
            .error_for_status()?;
        if response.url().origin() != file.url.origin() {
            return Err(GrappaClientError::InvalidUrl(file.url.to_string()));
        }
        if response
            .content_length()
            .is_some_and(|length| length != expected as u64)
        {
            return Err(too_large);
        }
        // Reserve the whole length only when the server declares it too. The
        // buffer never gets more room than that length. A drop of this future
        // stops the read and frees the buffer.
        let mut bytes = Vec::with_capacity(response.content_length().map_or(0, |_| expected));
        while let Some(chunk) = response.chunk().await? {
            if !append_within(&mut bytes, &chunk, expected) {
                return Err(too_large);
            }
        }
        Ok(bytes)
    }

    /// `GET /me/settings/upload-ttl-seconds` — the lifetime given to new
    /// uploads, `None` for the server's default. A response without the
    /// value is an error: only an explicit `null` means the default.
    pub async fn fetch_upload_ttl(&self, token: &str) -> Result<Option<i64>, GrappaClientError> {
        let url = format!("{}/me/settings/upload-ttl-seconds", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        let body = response.json::<UploadTtlReply>().await?;
        Ok(body.upload_ttl_seconds)
    }

    /// `PUT /me/settings/upload-ttl-seconds`; `None` restores the default.
    pub async fn set_upload_ttl(
        &self,
        token: &str,
        seconds: Option<i64>,
    ) -> Result<(), GrappaClientError> {
        let url = format!("{}/me/settings/upload-ttl-seconds", self.base_url);
        self.http
            .put(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "upload_ttl_seconds": seconds }))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `GET /me/settings/upload-confirm-enabled` — whether to ask before
    /// each upload (off by default). A response without a boolean is an
    /// error, not "off".
    pub async fn fetch_upload_confirm(&self, token: &str) -> Result<bool, GrappaClientError> {
        let url = format!("{}/me/settings/upload-confirm-enabled", self.base_url);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        let body = response.json::<UploadConfirmReply>().await?;
        Ok(body.upload_confirm_enabled)
    }

    /// `PUT /me/settings/upload-confirm-enabled`.
    pub async fn set_upload_confirm(
        &self,
        token: &str,
        enabled: bool,
    ) -> Result<(), GrappaClientError> {
        let url = format!("{}/me/settings/upload-confirm-enabled", self.base_url);
        self.http
            .put(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "upload_confirm_enabled": enabled }))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `POST /networks/:slug/channels` — joins one channel, or a
    /// comma-separated list, with an optional key. Grappa answers 202 and
    /// the join itself arrives as channel events.
    pub async fn join_channel(
        &self,
        token: &str,
        network_slug: &str,
        name: &str,
        key: Option<&str>,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "channels"]);
        let mut body = serde_json::json!({ "name": name });
        if let Some(key) = key.filter(|key| !key.is_empty()) {
            body["key"] = Value::from(key);
        }
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?;
        reject_with_code(response).await?;
        Ok(())
    }

    /// Connects a network when `reconnect` is set, then sends one `JOIN`.
    /// No wait is necessary between the two: Grappa starts the session
    /// before it answers the reconnect, and it keeps a `JOIN` until the
    /// network registers the session (`001`).
    pub async fn reconnect_and_join(
        &self,
        token: &str,
        join: JoinRequest<'_>,
        reconnect: bool,
    ) -> Result<(), ReconnectJoinError> {
        if reconnect {
            self.set_connection_state(token, join.network_slug, "connected", None)
                .await
                .map_err(ReconnectJoinError::Reconnect)?;
        }
        self.join_channel(token, join.network_slug, join.channels, join.key)
            .await
            .map_err(ReconnectJoinError::Join)
    }

    /// `POST /networks/:slug/channels/:channel/topic` — sets the topic.
    pub async fn set_topic(
        &self,
        token: &str,
        network_slug: &str,
        channel: &str,
        topic: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "channels", channel, "topic"]);
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "body": topic }))
            .send()
            .await?;
        reject_with_code(response).await?;
        Ok(())
    }

    /// `POST /networks/:slug/nick` — asks the network for a new nick.
    pub async fn change_nick(
        &self,
        token: &str,
        network_slug: &str,
        nick: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "nick"]);
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "nick": nick }))
            .send()
            .await?;
        reject_with_code(response).await?;
        Ok(())
    }

    /// `PATCH /networks/:slug` with `connection_state` `"parked"` or
    /// `"connected"`; a reason goes with a park only.
    pub async fn set_connection_state(
        &self,
        token: &str,
        network_slug: &str,
        connection_state: &str,
        reason: Option<&str>,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug]);
        let mut body = serde_json::json!({ "connection_state": connection_state });
        if let Some(reason) = reason.filter(|reason| !reason.is_empty()) {
            body["reason"] = Value::from(reason);
        }
        self.http
            .patch(url)
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `POST /session/networks` — attaches a network to the caller's own
    /// session (a one-tap connect from the home page, or the re-attach of a
    /// detached binding with everything it was detached with). The outcome
    /// reaches every client as `network_attached`. A refusal keeps its
    /// `error` code.
    pub async fn attach_network(
        &self,
        token: &str,
        network_slug: &str,
    ) -> Result<(), GrappaClientError> {
        let url = format!("{}/session/networks", self.base_url);
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "network": network_slug }))
            .send()
            .await?;
        reject_with_code(response).await?;
        Ok(())
    }

    /// `GET /networks/:slug/featured` — the operator-curated channels the
    /// home page suggests for one network.
    pub async fn fetch_featured_channels(
        &self,
        token: &str,
        network_slug: &str,
    ) -> Result<Vec<FeaturedChannel>, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "featured"]);
        let response = self
            .http
            .get(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json::<FeaturedChannelsResponse>().await?.channels)
    }

    /// `DELETE /session/networks/:slug` (protocol v28) — detaches a network
    /// from the caller's own session: Grappa parks and quits it, then marks
    /// the binding detached. Nick, SASL user, secrets, perform list and
    /// autojoin all survive, and `POST /session/networks` on the same slug
    /// restores them, so this is a remove, not a delete. 204 on success;
    /// 404 for a slug the deployment doesn't carry or the caller doesn't
    /// hold attached (one answer for both, by design); 403 for a visitor.
    /// The outcome reaches every client as `network_detached`.
    pub async fn detach_network(
        &self,
        token: &str,
        network_slug: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["session", "networks", network_slug]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// `POST /networks/:slug/channels/:channel/read-cursor` — marks the
    /// window read up to `message_id` (a query window uses the peer's nick
    /// as `channel`). Grappa answers with the stored cursor and broadcasts
    /// `read_cursor_set` on the window's topic. Returns `None` when the
    /// answer has no integer cursor, so it confirms nothing.
    pub async fn set_read_cursor(
        &self,
        token: &str,
        network_slug: &str,
        channel: &str,
        message_id: i64,
    ) -> Result<Option<i64>, GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "channels", channel, "read-cursor"]);
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "message_id": message_id }))
            .send()
            .await?;
        let response = reject_with_code(response).await?;
        let body = response.json::<Value>().await?;
        Ok(body.get("last_read_message_id").and_then(Value::as_i64))
    }

    /// `DELETE /networks/:slug/notify/:nick`.
    pub async fn remove_notify_nick(
        &self,
        token: &str,
        network_slug: &str,
        nick: &str,
    ) -> Result<(), GrappaClientError> {
        let mut url = reqwest::Url::parse(&self.base_url)
            .map_err(|err| GrappaClientError::InvalidUrl(err.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| GrappaClientError::InvalidUrl(self.base_url.clone()))?
            .extend(["networks", network_slug, "notify", nick]);
        self.http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::e2e_device_routes::CopyVerb;
    use crate::e2e_identity_routes::SignedKey;
    use crate::e2e_refusal::E2eRefusal;
    use wiremock::matchers::{
        body_json, body_string, body_string_contains, header, header_regex, method, path,
        query_param,
    };
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn a_server_url_is_safe_only_without_user_information_query_or_fragment() {
        let secret = format!("pw{}", 6 * 7);
        assert!(server_url_is_safe("https://irc.example:8443/grappa"));
        assert!(!server_url_is_safe("https://alice@irc.example"));
        assert!(!server_url_is_safe(&format!(
            "https://:{secret}@irc.example"
        )));
        assert!(!server_url_is_safe(&format!(
            "https://alice:{secret}@irc.example"
        )));
        assert!(!server_url_is_safe("https://irc.example?x=1"));
        assert!(!server_url_is_safe("https://irc.example/#frag"));
        assert!(!server_url_is_safe("not a url"));
    }

    #[test]
    fn strip_url_secrets_keeps_only_scheme_host_port_and_path() {
        let secret = format!("pw{}", 6 * 7);
        let url = format!("https://alice:{secret}@irc.example:8443/grappa/?x=1#frag");
        assert_eq!(strip_url_secrets(&url), "https://irc.example:8443/grappa");
        assert_eq!(
            strip_url_secrets("https://irc.example/"),
            "https://irc.example"
        );
    }

    #[test]
    fn display_destination_preserves_the_endpoint_without_url_secrets() {
        let client = GrappaClient::new(
            "https://alice:password@server.grappa.tls:8443/grappa?token=secret#private",
        );
        assert_eq!(
            client.display_destination(),
            "https://server.grappa.tls:8443/grappa"
        );
        assert_eq!(
            GrappaClient::new("https://server.grappa.tls").display_destination(),
            "https://server.grappa.tls"
        );
        assert_eq!(GrappaClient::new("invalid url").display_destination(), "");
    }

    #[tokio::test]
    async fn fetch_config_parses_a_successful_response() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "server": "grappa",
                "version": "1.4.2-abc1234",
                "protocol_version": 26,
                "min_protocol_version": 1
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let config = client.fetch_config().await.expect("fetch_config");

        assert_eq!(config.protocol_version, 26);
        assert_eq!(config.server, "grappa");
    }

    /// Offline check only: a mock server is not a live Grappa server. It runs
    /// the real config parser on the current targets (66 to 70, all with
    /// minimum 1) and checks that the client declaration reaches the minimum.
    #[tokio::test]
    async fn fetch_config_accepts_servers_at_protocol_66_to_70() {
        for server_protocol in 66..=70 {
            let mock_server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/api/config"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "server": "grappa",
                    "version": "test",
                    "protocol_version": server_protocol,
                    "min_protocol_version": 1
                })))
                .mount(&mock_server)
                .await;

            let config = GrappaClient::new(mock_server.uri())
                .fetch_config()
                .await
                .expect("fetch_config");

            assert_eq!(config.protocol_version, server_protocol);
            assert_eq!(config.min_protocol_version, 1);
            assert!(config.min_protocol_version <= crate::protocol::CLIENT_PROTOCOL_VERSION);
            assert!(crate::protocol::ServerCompatibility {
                protocol_version: config.protocol_version,
                min_protocol_version: config.min_protocol_version,
            }
            .supported_by_cordiale());
        }
    }

    #[tokio::test]
    async fn login_returns_token_on_success() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/login"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "abc123",
                "subject": {"nick": "vjt"}
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let request = LoginRequest {
            identifier: "vjt".to_string(),
            password: "s3cr3t".to_string(),
        };
        let response = client.login(&request).await.expect("login");

        assert_eq!(response.token, "abc123");
    }

    #[tokio::test]
    async fn login_identifies_the_client_build_to_grappa() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/login"))
            .and(header("user-agent", crate::GRAPPA_USER_AGENT))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "abc123",
                "subject": {"nick": "vjt"}
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let request = LoginRequest {
            identifier: "vjt".to_string(),
            password: "s3cr3t".to_string(),
        };
        client.login(&request).await.expect("login");
    }

    #[tokio::test]
    async fn returning_guest_login_proves_the_nickname_with_its_bearer() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/login"))
            .and(header("authorization", "Bearer previous-bearer"))
            .and(body_json(serde_json::json!({"identifier": "guest_nick"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "rotated-bearer",
                "subject": {"kind": "visitor"}
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let request = LoginRequest {
            identifier: "guest_nick".to_string(),
            password: String::new(),
        };
        let response = client
            .login_with_bearer(&request, Some("previous-bearer"))
            .await
            .expect("returning guest login");
        assert_eq!(response.token, "rotated-bearer");
    }

    #[tokio::test]
    async fn logout_revokes_the_current_bearer() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/auth/logout"))
            .and(header("authorization", "Bearer guest-bearer"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&mock_server)
            .await;

        GrappaClient::new(mock_server.uri())
            .logout("guest-bearer")
            .await
            .expect("guest logout");
    }

    #[tokio::test]
    async fn failed_logout_keeps_the_server_error_visible_to_the_caller() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/auth/logout"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&mock_server)
            .await;

        let error = GrappaClient::new(mock_server.uri())
            .logout("guest-bearer")
            .await
            .expect_err("server did not confirm logout");
        assert_eq!(error.status(), Some(StatusCode::SERVICE_UNAVAILABLE));
    }

    #[tokio::test]
    async fn login_maps_401_to_invalid_credentials() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/login"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let request = LoginRequest {
            identifier: "vjt".to_string(),
            password: "wrong".to_string(),
        };
        let error = client.login(&request).await.expect_err("should fail");

        assert!(matches!(error, LoginError::InvalidCredentials));
    }

    #[tokio::test]
    async fn login_maps_202_to_two_factor_required() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/login"))
            .respond_with(ResponseTemplate::new(202))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let request = LoginRequest {
            identifier: "vjt".to_string(),
            password: "s3cr3t".to_string(),
        };
        let error = client.login(&request).await.expect_err("should fail");

        // No body at all: no challenge to complete.
        match error {
            LoginError::TwoFactorRequired(challenge) => assert!(challenge.passkey_only()),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn login_202_carries_the_totp_challenge_in_both_shapes() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/login"))
            .and(body_json(
                serde_json::json!({"identifier": "totp", "password": "pw"}),
            ))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "two_factor_required": true,
                "challenge_token": "ch-1"
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/login"))
            .and(body_json(
                serde_json::json!({"identifier": "both", "password": "pw"}),
            ))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "two_factor_required": true,
                "passkey_options": {
                    "challenge_id": "p",
                    "public_key": {
                        "challenge": "q2x0Y2hhbGxlbmdl",
                        "rp_id": "irc.example.org",
                        "timeout": 300_000,
                        "user_verification": "required",
                        "allow_credentials": [
                            {"type": "public-key", "id": "Y3JlZA", "transports": ["usb"]}
                        ]
                    }
                },
                "totp_available": true,
                "challenge_token": "ch-2"
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/login"))
            .and(body_json(
                serde_json::json!({"identifier": "codes", "password": "pw"}),
            ))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "two_factor_required": true,
                "passkey_options": {"challenge_id": "p", "public_key": {}},
                "totp_available": false,
                "challenge_token": "ch-3"
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/login"))
            .and(body_json(
                serde_json::json!({"identifier": "passkey", "password": "pw"}),
            ))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "two_factor_required": true,
                "passkey_options": {"challenge_id": "p", "public_key": {}},
                "totp_available": false,
                "challenge_token": null
            })))
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());
        let challenge = |identifier: &str| {
            let request = LoginRequest {
                identifier: identifier.to_string(),
                password: "pw".to_string(),
            };
            let client = client.clone();
            async move {
                match client.login(&request).await {
                    Err(LoginError::TwoFactorRequired(challenge)) => challenge,
                    other => panic!("unexpected {other:?}"),
                }
            }
        };

        let totp = challenge("totp").await;
        assert_eq!(totp.challenge_token.as_deref(), Some("ch-1"));
        assert!(!totp.passkey_offered);
        assert!(totp.totp_available && !totp.recovery_code_only());
        let both = challenge("both").await;
        assert_eq!(both.challenge_token.as_deref(), Some("ch-2"));
        assert!(both.passkey_offered && !both.passkey_only());
        assert!(!both.recovery_code_only());
        let options = both.passkey_options.expect("typed passkey options");
        assert_eq!(options.challenge_id, "p");
        assert_eq!(options.public_key.rp_id, "irc.example.org");
        assert_eq!(
            options.public_key.user_verification.as_deref(),
            Some("required")
        );
        assert_eq!(options.public_key.allow_credentials[0].id, "Y3JlZA");
        assert_eq!(options.public_key.allow_credentials[0].transports, ["usb"]);
        // A passkey plus recovery codes and no TOTP: the code door only
        // takes recovery codes. Options that don't read still count as a
        // passkey offer.
        let codes = challenge("codes").await;
        assert!(codes.recovery_code_only());
        assert!(codes.passkey_offered && codes.passkey_options.is_none());
        let passkey = challenge("passkey").await;
        assert!(passkey.passkey_only() && !passkey.recovery_code_only());
    }

    #[tokio::test]
    async fn verify_totp_login_returns_the_bearer_and_keeps_refusal_codes() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/totp/verify"))
            .and(body_json(
                serde_json::json!({"challenge_token": "ch", "code": "123456"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "full-session",
                "subject": {"kind": "user", "name": "vjt"}
            })))
            .mount(&mock_server)
            .await;
        for (code, status, error) in [
            ("000000", 401, "invalid_two_factor"),
            ("111111", 401, "two_factor_challenge_expired"),
            ("222222", 429, "too_many_attempts"),
        ] {
            Mock::given(method("POST"))
                .and(path("/auth/totp/verify"))
                .and(body_json(
                    serde_json::json!({"challenge_token": "ch", "code": code}),
                ))
                .respond_with(
                    ResponseTemplate::new(status)
                        .set_body_json(serde_json::json!({"error": error})),
                )
                .mount(&mock_server)
                .await;
        }
        let client = GrappaClient::new(mock_server.uri());

        let login = client
            .verify_totp_login("ch", "123456")
            .await
            .expect("verify");
        assert_eq!(login.token, "full-session");
        for (code, status, error) in [
            ("000000", StatusCode::UNAUTHORIZED, "invalid_two_factor"),
            (
                "111111",
                StatusCode::UNAUTHORIZED,
                "two_factor_challenge_expired",
            ),
            ("222222", StatusCode::TOO_MANY_REQUESTS, "too_many_attempts"),
        ] {
            let refused = client.verify_totp_login("ch", code).await.unwrap_err();
            assert_eq!(refused.status(), Some(status));
            assert_eq!(refused.code(), Some(error));
        }
    }

    #[tokio::test]
    async fn mint_share_token_sends_the_bearer_and_reads_the_token() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/me/share-token"))
            .and(header("authorization", "Bearer full"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "SFMyNTY.payload.sig",
                "expires_at": "2026-09-30T12:10:00Z"
            })))
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());

        let minted = client.mint_share_token("full").await.expect("mint");
        assert_eq!(minted.token, "SFMyNTY.payload.sig");
        assert_eq!(minted.expires_at, "2026-09-30T12:10:00Z");
        assert!(!format!("{minted:?}").contains("SFMyNTY"));
    }

    #[tokio::test]
    async fn mint_share_token_keeps_refusal_codes() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/me/share-token"))
            .and(header("authorization", "Bearer per-client"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(serde_json::json!({"error": "client_token_scope"})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/me/share-token"))
            .and(header("authorization", "Bearer incognito"))
            .respond_with(
                ResponseTemplate::new(403).set_body_json(serde_json::json!({"error": "forbidden"})),
            )
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());

        let scope = client.mint_share_token("per-client").await.unwrap_err();
        assert_eq!(scope.status(), Some(StatusCode::FORBIDDEN));
        assert_eq!(scope.code(), Some("client_token_scope"));
        let incognito = client.mint_share_token("incognito").await.unwrap_err();
        assert_eq!(incognito.code(), Some("forbidden"));
    }

    #[tokio::test]
    async fn consume_share_token_returns_a_login_shaped_answer_without_a_bearer() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/share/consume"))
            .and(body_json(serde_json::json!({"token": "share-1"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token": "new-session",
                "subject": {"kind": "user", "id": "u-1", "name": "vjt"}
            })))
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());

        let login = client
            .consume_share_token("share-1")
            .await
            .expect("consume");
        assert_eq!(login.token, "new-session");
        assert_eq!(login.subject["name"], "vjt");
        let requests = mock_server.received_requests().await.expect("requests");
        assert!(requests[0].headers.get("authorization").is_none());
    }

    #[tokio::test]
    async fn consume_share_token_keeps_refusal_codes() {
        let mock_server = MockServer::start().await;
        for (token, status, error) in [
            ("old", 410, "share_token_expired"),
            ("used", 410, "share_token_consumed"),
            ("forged", 401, "unauthorized"),
            ("orphan", 404, "not_found"),
            ("spray", 429, "too_many_attempts"),
        ] {
            Mock::given(method("POST"))
                .and(path("/auth/share/consume"))
                .and(body_json(serde_json::json!({"token": token})))
                .respond_with(
                    ResponseTemplate::new(status)
                        .set_body_json(serde_json::json!({"error": error})),
                )
                .mount(&mock_server)
                .await;
        }
        let client = GrappaClient::new(mock_server.uri());

        for (token, status, error) in [
            ("old", StatusCode::GONE, "share_token_expired"),
            ("used", StatusCode::GONE, "share_token_consumed"),
            ("forged", StatusCode::UNAUTHORIZED, "unauthorized"),
            ("orphan", StatusCode::NOT_FOUND, "not_found"),
            ("spray", StatusCode::TOO_MANY_REQUESTS, "too_many_attempts"),
        ] {
            let refused = client.consume_share_token(token).await.unwrap_err();
            assert_eq!(refused.status(), Some(status));
            assert_eq!(refused.code(), Some(error));
        }
    }

    /// A per-run stand-in for the account password in the TOTP tests, built
    /// from the process id alone: no string literal in the source becomes a
    /// credential, which is what code scanning looks for.
    fn test_password() -> String {
        std::process::id().to_string()
    }

    #[tokio::test]
    async fn totp_settings_enroll_confirm_and_disable() {
        let password = test_password();
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/totp"))
            .and(header("authorization", "Bearer tok"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"enabled": false})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/me/totp/enrollment"))
            .and(body_json(serde_json::json!({"password": password})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "enrollment_token": "enr",
                "secret": "JBSWY3DPEHPK3PXP",
                "provisioning_uri": "otpauth://totp/Grappa:vjt?secret=JBSWY3DPEHPK3PXP&issuer=Grappa"
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/me/totp/enrollment/confirm"))
            .and(body_json(
                serde_json::json!({"enrollment_token": "enr", "code": "123456"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "enabled": true,
                "recovery_codes": ["aaaa-bbbb", "cccc-dddd"]
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/me/totp"))
            .and(body_json(serde_json::json!({"password": password})))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"enabled": false})),
            )
            .expect(1)
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());

        assert!(!client.fetch_totp_status("tok").await.expect("status"));
        let enrollment = client
            .start_totp_enrollment("tok", &password)
            .await
            .expect("start");
        assert_eq!(enrollment.enrollment_token, "enr");
        assert!(enrollment.provisioning_uri.starts_with("otpauth://totp/"));
        let codes = client
            .confirm_totp_enrollment("tok", "enr", "123456")
            .await
            .expect("confirm");
        assert_eq!(
            codes,
            vec!["aaaa-bbbb".to_string(), "cccc-dddd".to_string()]
        );
        client
            .disable_totp("tok", &password)
            .await
            .expect("disable");
    }

    #[tokio::test]
    async fn totp_settings_refusals_keep_their_codes() {
        let password = test_password();
        // The refusals below don't depend on which password is sent.
        let wrong_password = test_password();
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/totp"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(serde_json::json!({"error": "client_token_scope"})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/me/totp/enrollment"))
            .respond_with(
                ResponseTemplate::new(409)
                    .set_body_json(serde_json::json!({"error": "already_enabled"})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/me/totp"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(serde_json::json!({"error": "invalid_credentials"})),
            )
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());

        let scope = client.fetch_totp_status("tok").await.unwrap_err();
        assert_eq!(scope.status(), Some(StatusCode::FORBIDDEN));
        assert_eq!(scope.code(), Some("client_token_scope"));
        let already = client
            .start_totp_enrollment("tok", &password)
            .await
            .unwrap_err();
        assert_eq!(already.code(), Some("already_enabled"));
        let wrong = client
            .disable_totp("tok", &wrong_password)
            .await
            .unwrap_err();
        assert_eq!(wrong.status(), Some(StatusCode::UNAUTHORIZED));
        assert_eq!(wrong.code(), Some("invalid_credentials"));
    }

    /// An assertion as an authenticator would hand it back, base64url.
    fn test_assertion(challenge_id: &str) -> PasskeyAssertion {
        PasskeyAssertion {
            challenge_id: challenge_id.to_string(),
            raw_id: "Y3JlZA".to_string(),
            authenticator_data: "YXV0aA".to_string(),
            client_data_json: "e30".to_string(),
            signature: "c2ln".to_string(),
            user_handle: None,
        }
    }

    fn assertion_body(challenge_id: &str) -> Value {
        serde_json::json!({
            "challenge_id": challenge_id,
            "raw_id": "Y3JlZA",
            "authenticator_data": "YXV0aA",
            "client_data_json": "e30",
            "signature": "c2ln",
            "user_handle": null
        })
    }

    #[tokio::test]
    async fn passkey_sign_in_doors_return_the_bearer_and_keep_refusal_codes() {
        // Recovery codes built at run time, like the test passwords.
        let good_code = format!("{}-good", test_password());
        let spent_code = format!("{}-spent", test_password());
        let mock_server = MockServer::start().await;
        let login = serde_json::json!({"token": "full-session", "subject": {"kind": "user"}});
        Mock::given(method("POST"))
            .and(path("/auth/passkeys/second-factor"))
            .and(body_json(assertion_body("second")))
            .respond_with(ResponseTemplate::new(200).set_body_json(login.clone()))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/passkeys/second-factor"))
            .and(body_json(assertion_body("busy")))
            .respond_with(
                ResponseTemplate::new(503)
                    .set_body_json(serde_json::json!({"error": "db_unavailable"})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/passkeys/options"))
            .and(body_json(serde_json::json!({"identifier": "vjt"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "challenge_id": "pwless",
                "public_key": {
                    "challenge": "Y2hhbA",
                    "rp_id": "irc.example.org",
                    "timeout": 300_000,
                    "user_verification": "required"
                }
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/passkeys/verify"))
            .and(body_json(assertion_body("pwless")))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(serde_json::json!({"error": "invalid_two_factor"})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/passkeys/recover"))
            .and(body_json(
                serde_json::json!({"identifier": "vjt", "recovery_code": good_code}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(login))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth/passkeys/recover"))
            .and(body_json(
                serde_json::json!({"identifier": "vjt", "recovery_code": spent_code}),
            ))
            .respond_with(
                ResponseTemplate::new(429)
                    .set_body_json(serde_json::json!({"error": "too_many_attempts"})),
            )
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());

        let second = client
            .verify_passkey_second_factor(&test_assertion("second"))
            .await
            .expect("second factor");
        assert_eq!(second.token, "full-session");
        // A saturated database is not a bad authenticator.
        let busy = client
            .verify_passkey_second_factor(&test_assertion("busy"))
            .await
            .unwrap_err();
        assert_eq!(busy.status(), Some(StatusCode::SERVICE_UNAVAILABLE));
        assert_eq!(busy.code(), Some("db_unavailable"));

        let options = client.passkey_login_options("vjt").await.expect("options");
        assert_eq!(options.challenge_id, "pwless");
        // The passwordless door never names the account's credentials.
        assert!(options.public_key.allow_credentials.is_empty());
        let refused = client
            .verify_passkey_login(&test_assertion("pwless"))
            .await
            .unwrap_err();
        assert_eq!(refused.status(), Some(StatusCode::UNAUTHORIZED));
        assert_eq!(refused.code(), Some("invalid_two_factor"));

        let recovered = client
            .recover_passkey_login("vjt", &good_code)
            .await
            .expect("recover");
        assert_eq!(recovered.token, "full-session");
        let throttled = client
            .recover_passkey_login("vjt", &spent_code)
            .await
            .unwrap_err();
        assert_eq!(throttled.status(), Some(StatusCode::TOO_MANY_REQUESTS));
        assert_eq!(throttled.code(), Some("too_many_attempts"));
    }

    #[tokio::test]
    async fn passkey_settings_follow_the_grappa_contract() {
        let password = test_password();
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/passkeys"))
            .and(header("authorization", "Bearer tok"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "mode": "second_factor",
                "passkeys": [
                    {
                        "id": "0b6f0c5e-0000-4000-8000-000000000001",
                        "name": "YubiKey",
                        "inserted_at": "2026-09-01T10:00:00.000000Z",
                        "last_used_at": null
                    }
                ]
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/me/passkeys/registration/options"))
            .and(header("authorization", "Bearer tok"))
            .and(body_json(
                serde_json::json!({"password": password, "name": "Laptop"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "challenge_id": "reg",
                "public_key": {
                    "challenge": "Y2hhbA",
                    "rp": {"id": "irc.example.org", "name": "Grappa"},
                    "user": {"id": "dWlk", "name": "vjt", "display_name": "vjt"},
                    "pub_key_cred_params": [
                        {"type": "public-key", "alg": -7},
                        {"type": "public-key", "alg": -257}
                    ],
                    "timeout": 300_000,
                    "attestation": "none",
                    "authenticator_selection": {
                        "resident_key": "preferred",
                        "user_verification": "required"
                    }
                }
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/me/passkeys/registration"))
            .and(body_json(serde_json::json!({
                "challenge_id": "reg",
                "raw_id": "Y3JlZA",
                "attestation_object": "b2Jq",
                "client_data_json": "e30",
                "transports": ["usb"]
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "id": "0b6f0c5e-0000-4000-8000-000000000002",
                "name": "Laptop",
                "inserted_at": "2026-09-30T10:00:00.000000Z",
                "last_used_at": null
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/me/passkeys/mode/options"))
            .and(body_json(
                serde_json::json!({"password": password, "mode": "disabled"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "challenge_id": "mode",
                "public_key": {"challenge": "Y2hhbA", "rp_id": "irc.example.org"}
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/me/passkeys/passwordless/recovery"))
            .and(body_json(serde_json::json!({"password": password})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "recovery_codes": ["aaaa-bbbb", "cccc-dddd"],
                "recovery_token": "sealed"
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/me/passkeys/passwordless/options"))
            .and(body_json(serde_json::json!({"recovery_token": "sealed"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "challenge_id": "activate",
                "public_key": {"challenge": "Y2hhbA", "rp_id": "irc.example.org"}
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/me/passkeys/mode"))
            .and(body_json(assertion_body("activate")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"mode": "passwordless"})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/me/passkeys/0b6f0c5e-0000-4000-8000-000000000001"))
            .and(body_json(serde_json::json!({"password": password})))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/me/passkeys/last"))
            .respond_with(
                ResponseTemplate::new(409)
                    .set_body_json(serde_json::json!({"error": "passkey_required"})),
            )
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());

        let status = client.fetch_passkeys("tok").await.expect("status");
        assert_eq!(status.mode, PasskeyMode::SecondFactor);
        assert_eq!(status.passkeys.len(), 1);
        assert_eq!(status.passkeys[0].name.as_deref(), Some("YubiKey"));
        assert_eq!(status.passkeys[0].last_used_at, None);

        let registration = client
            .start_passkey_registration("tok", &password, "Laptop")
            .await
            .expect("registration options");
        assert_eq!(registration.challenge_id, "reg");
        assert_eq!(registration.public_key.rp.id, "irc.example.org");
        let algorithms: Vec<i64> = registration
            .public_key
            .pub_key_cred_params
            .iter()
            .map(|param| param.alg)
            .collect();
        assert_eq!(algorithms, [-7, -257]);
        assert_eq!(registration.public_key.attestation.as_deref(), Some("none"));
        assert_eq!(
            registration
                .public_key
                .authenticator_selection
                .user_verification
                .as_deref(),
            Some("required")
        );
        let credential = PasskeyCredential {
            challenge_id: "reg".to_string(),
            raw_id: "Y3JlZA".to_string(),
            attestation_object: "b2Jq".to_string(),
            client_data_json: "e30".to_string(),
            transports: vec!["usb".to_string()],
        };
        let added = client
            .finish_passkey_registration("tok", &credential)
            .await
            .expect("registration");
        assert_eq!(added.name.as_deref(), Some("Laptop"));

        let mode = client
            .start_passkey_mode_change("tok", &password, PasskeyMode::Disabled)
            .await
            .expect("mode options");
        assert_eq!(mode.challenge_id, "mode");
        assert!(mode.public_key.allow_credentials.is_empty());

        let recovery = client
            .prepare_passwordless("tok", &password)
            .await
            .expect("recovery codes");
        assert_eq!(recovery.recovery_codes.len(), 2);
        let activation = client
            .start_passwordless_activation("tok", &recovery.recovery_token)
            .await
            .expect("activation options");
        assert_eq!(
            client
                .finish_passkey_mode_change("tok", &test_assertion(&activation.challenge_id))
                .await
                .expect("mode"),
            PasskeyMode::Passwordless
        );

        client
            .delete_passkey("tok", "0b6f0c5e-0000-4000-8000-000000000001", &password)
            .await
            .expect("delete");
        let last = client
            .delete_passkey("tok", "last", &password)
            .await
            .unwrap_err();
        assert_eq!(last.status(), Some(StatusCode::CONFLICT));
        assert_eq!(last.code(), Some("passkey_required"));
    }

    #[tokio::test]
    async fn passkey_settings_refuse_a_client_token() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/passkeys"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(serde_json::json!({"error": "client_token_scope"})),
            )
            .expect(1)
            .mount(&mock_server)
            .await;

        let scope = GrappaClient::new(mock_server.uri())
            .fetch_passkeys("client-token")
            .await
            .unwrap_err();
        assert_eq!(scope.status(), Some(StatusCode::FORBIDDEN));
        assert_eq!(scope.code(), Some("client_token_scope"));
    }

    #[tokio::test]
    async fn login_maps_429_to_too_many_attempts() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/login"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let request = LoginRequest {
            identifier: "vjt".to_string(),
            password: "s3cr3t".to_string(),
        };
        let error = client.login(&request).await.expect_err("should fail");

        assert!(matches!(error, LoginError::TooManyAttempts));
    }

    #[tokio::test]
    async fn login_reads_the_refusal_code_and_retry_after() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/login"))
            .and(body_json(serde_json::json!({"identifier": "ada_guest"})))
            .respond_with(
                ResponseTemplate::new(409)
                    .insert_header("retry-after", "42")
                    .set_body_json(serde_json::json!({"error": "anon_collision"})),
            )
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let request = LoginRequest {
            identifier: "ada_guest".to_string(),
            password: String::new(),
        };
        let error = client.login(&request).await.expect_err("should fail");

        match error {
            LoginError::Refused {
                status,
                code,
                retry_after,
            } => {
                assert_eq!(status, StatusCode::CONFLICT);
                assert_eq!(code.as_deref(), Some("anon_collision"));
                assert_eq!(retry_after, Some(42));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    async fn send_hello(mock_server: &MockServer) -> GrappaClientError {
        let client = GrappaClient::new(mock_server.uri());
        let request = crate::rest::SendMessageRequest::plain("hello");
        client
            .send_message("abc123", "libera", "#rust", &request)
            .await
            .expect_err("should be refused")
    }

    #[tokio::test]
    async fn a_rate_limited_write_exposes_the_wait_the_server_asks_for() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/channels/%23rust/messages"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "3")
                    .set_body_json(serde_json::json!({
                        "error": "rate_limited",
                        "retry_after_ms": 1500
                    })),
            )
            .mount(&mock_server)
            .await;

        let error = send_hello(&mock_server).await;

        assert_eq!(error.status(), Some(StatusCode::TOO_MANY_REQUESTS));
        assert_eq!(error.code(), Some("rate_limited"));
        // The header wins over the body's milliseconds.
        assert_eq!(error.retry_after(), Some(Duration::from_secs(3)));
    }

    #[tokio::test]
    async fn a_rate_limited_e2e_claim_keeps_the_wait_the_server_asks_for() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/e2e/devices/AAAAAAAAAAA/claim"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "3")
                    .set_body_json(serde_json::json!({
                        "error": "rate_limited",
                        "retry_after_ms": 1500
                    })),
            )
            .mount(&mock_server)
            .await;

        let from = ClaimRequest::new("If4x36FUomE").expect("claim request");
        let error = GrappaClient::new(mock_server.uri())
            .claim_e2e_device_key("abc123", "libera", "AAAAAAAAAAA", Some(50), &from)
            .await
            .expect_err("should be refused");

        assert_eq!(error.retry_after(), Some(Duration::from_secs(3)));
        assert!(matches!(
            error,
            E2eRouteError::Refused {
                refusal: E2eRefusal::RateLimited,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn a_rate_limited_write_without_a_header_falls_back_to_the_body() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/channels/%23rust/messages"))
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({
                "error": "rate_limited",
                "retry_after_ms": 1500
            })))
            .mount(&mock_server)
            .await;

        let error = send_hello(&mock_server).await;

        assert_eq!(error.retry_after(), Some(Duration::from_millis(1500)));
    }

    #[tokio::test]
    async fn a_refusal_without_a_wait_hint_has_no_retry_after() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/channels/%23rust/messages"))
            .respond_with(ResponseTemplate::new(503).set_body_string("<html>busy</html>"))
            .mount(&mock_server)
            .await;

        let error = send_hello(&mock_server).await;

        assert_eq!(error.status(), Some(StatusCode::SERVICE_UNAVAILABLE));
        assert_eq!(error.retry_after(), None);
        // Transport and URL errors have none either.
        assert_eq!(
            GrappaClientError::InvalidUrl("x".to_string()).retry_after(),
            None
        );
    }

    #[tokio::test]
    async fn login_refusal_without_a_json_body_has_no_code() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/login"))
            .respond_with(ResponseTemplate::new(502).set_body_string("<html>bad gateway</html>"))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let request = LoginRequest {
            identifier: "vjt".to_string(),
            password: "s3cr3t".to_string(),
        };
        let error = client.login(&request).await.expect_err("should fail");

        match error {
            LoginError::Refused {
                status,
                code,
                retry_after,
            } => {
                assert_eq!(status, StatusCode::BAD_GATEWAY);
                assert_eq!(code, None);
                assert_eq!(retry_after, None);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn fetch_boot_sends_the_bearer_token_and_parses_the_response() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/boot"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "networks": [{"slug": "libera"}],
                "channels": {"libera": [{"name": "#rust"}]}
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let boot = client.fetch_boot("abc123").await.expect("fetch_boot");

        assert_eq!(boot.networks.len(), 1);
        assert_eq!(boot.channels.get("libera").map(Vec::len), Some(1));
    }

    #[tokio::test]
    async fn fetch_networks_sends_the_bearer_token_and_parses_network_rows() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "id": 7,
                    "slug": "libera",
                    "connection_state": "connected",
                    "connection_state_reason": null,
                    "connection_state_changed_at": null
                }
            ])))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let networks = client
            .fetch_networks("abc123")
            .await
            .expect("fetch_networks");

        assert_eq!(networks.len(), 1);
        assert_eq!(networks[0]["slug"], "libera");
        assert_eq!(networks[0]["connection_state"], "connected");
    }

    #[tokio::test]
    async fn fetch_channels_uses_the_slug_path_and_bearer_token() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera%20chat/channels"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"name": "#rust", "joined": true},
                {"name": "#cordiale", "joined": false}
            ])))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let channels = client
            .fetch_channels("abc123", "libera chat")
            .await
            .expect("fetch_channels");

        assert_eq!(channels.len(), 2);
        assert_eq!(channels[0]["name"], "#rust");
    }

    #[tokio::test]
    async fn fetch_me_sends_the_bearer_token_and_parses_the_response() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "badge_count": 3
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let me = client.fetch_me("abc123").await.expect("fetch_me");

        assert_eq!(me.badge_count, serde_json::json!(3));
    }

    #[tokio::test]
    async fn send_message_percent_encodes_a_channel_name_with_a_hash() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/channels/%23rust/messages"))
            .and(header("authorization", "Bearer abc123"))
            .and(body_json(serde_json::json!({"body": "hello there"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "kind": "privmsg"
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let request = crate::rest::SendMessageRequest::plain("hello there");
        let response = client
            .send_message("abc123", "libera", "#rust", &request)
            .await
            .expect("send_message");

        assert_eq!(
            response.get("kind").and_then(|k| k.as_str()),
            Some("privmsg")
        );
    }

    fn e2e_request() -> E2eSendRequest {
        E2eSendRequest::new(
            "bob",
            crate::rest::E2eSendVerb::Msg,
            "AAAAAAAAAAA",
            "If4x36FUomE",
            r#"{"v":2}"#,
            Some(crate::rest::E2eSendPriority::Control),
            Some(1_790_000_000),
        )
        .expect("request")
    }

    async fn e2e_answer(template: ResponseTemplate) -> SendAnswer {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/e2e/messages"))
            .and(header("authorization", "Bearer abc123"))
            .and(body_json(serde_json::json!({
                "target": "bob",
                "verb": "msg",
                "from": "AAAAAAAAAAA",
                "to": "If4x36FUomE",
                "payload": "{\"v\":2}",
                "priority": "control",
                "expires_at": 1_790_000_000
            })))
            .respond_with(template)
            .mount(&mock_server)
            .await;
        GrappaClient::new(mock_server.uri())
            .send_e2e_message("abc123", "libera", &e2e_request())
            .await
            .expect("send_e2e_message")
    }

    #[tokio::test]
    async fn e2e_device_routes_use_the_network_device_paths() {
        const BASE: &str = "/networks/libera/e2e/devices/AAAAAAAAAAA";
        let row = serde_json::json!({
            "kind": "e2e_message", "network": "libera", "id": 7,
            "from": "alice", "from_did": "If4x36FUomE", "to_did": "AAAAAAAAAAA",
            "verb": "msg", "msgid": "m1", "payload": "{}", "own": true
        });
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("{BASE}/claim")))
            .and(header("authorization", "Bearer abc123"))
            .and(body_string(r#"{"from_did":"If4x36FUomE"}"#))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"keys": r#"{"ver":2}"#})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("{BASE}/copies")))
            .and(body_string(
                r#"{"from_did":"If4x36FUomE","verb":"msg","payload":"{\"a\":1}"}"#,
            ))
            .respond_with(
                ResponseTemplate::new(202)
                    .set_body_json(serde_json::json!({"id": 9, "msgid": "m2"})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{BASE}/inbox")))
            .and(query_param("after", "6"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"messages": [row]})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("{BASE}/inbox/ack")))
            .and(body_string(r#"{"ids":[7,8]}"#))
            .respond_with(ResponseTemplate::new(204))
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());
        let did = "AAAAAAAAAAA";
        let from = ClaimRequest::new("If4x36FUomE").expect("claim request");
        let claim = client
            .claim_e2e_device_key("abc123", "libera", did, Some(50), &from)
            .await
            .expect("claim");
        assert_eq!(claim.keys(), r#"{"ver":2}"#);
        let copy = CopyRequest::new("If4x36FUomE", CopyVerb::Msg, r#"{"a":1}"#).expect("copy");
        let accepted = client
            .send_e2e_copy("abc123", "libera", did, Some(50), &copy)
            .await
            .expect("copies");
        assert_eq!((accepted.id(), accepted.msgid()), (9, "m2"));
        let rows = client
            .fetch_e2e_inbox("abc123", "libera", did, Some(6), Some(50))
            .await
            .expect("inbox");
        assert_eq!(rows.len(), 1);
        assert!(rows[0].own);
        let ack = InboxAckRequest::new(&[7, 8]).expect("ack request");
        client
            .ack_e2e_inbox("abc123", "libera", did, Some(49), &ack)
            .await
            .expect("ack");
    }

    /// A device and a master with well-formed values for the identity routes.
    struct IdentityFixture {
        device: vodozemac::olm::Account,
        master: vodozemac::olm::Account,
        did: String,
    }

    impl IdentityFixture {
        fn new() -> Self {
            let device = vodozemac::olm::Account::new();
            let did =
                crate::e2e_wire::did_from_key_text(&device.identity_keys().ed25519.to_base64())
                    .expect("did");
            Self {
                device,
                master: vodozemac::olm::Account::new(),
                did,
            }
        }

        fn ed25519(&self) -> String {
            self.device.identity_keys().ed25519.to_base64()
        }

        fn curve25519(&self) -> String {
            self.device.identity_keys().curve25519.to_base64()
        }

        fn id_request(&self) -> DeviceIdRequest {
            let master = self.master.identity_keys().ed25519.to_base64();
            let text = crate::e2e_wire::device_id_signed_text(&self.curve25519(), &master);
            let sig = self.device.sign(text.as_bytes()).to_base64();
            DeviceIdRequest::new(&self.ed25519(), &self.curve25519(), &sig).expect("id block")
        }

        fn record(&self) -> serde_json::Value {
            let mut record: serde_json::Value =
                serde_json::from_str(&self.id_request().to_json()).expect("json");
            record["did"] = serde_json::json!(self.did);
            record
        }

        fn list_request(&self, version: u32) -> ListRequest {
            let keys = vec![self.ed25519()];
            let signature = crate::e2e_device::build_signed_list_signature(version, &keys, |t| {
                self.master.sign(t).to_base64()
            })
            .expect("list signature");
            let list = crate::e2e_manage::SignedList {
                version,
                keys,
                signature,
            };
            ListRequest::new(&self.master.identity_keys().ed25519.to_base64(), &list)
                .expect("list request")
        }

        fn keys_request(&self) -> KeysUploadRequest {
            let key = SignedKey::new(&self.curve25519(), &self.device.sign(b"text").to_base64())
                .expect("signed key");
            KeysUploadRequest::new(vec![key.clone()], Some(key)).expect("keys")
        }
    }

    #[tokio::test]
    async fn e2e_identity_routes_use_the_documented_methods_paths_and_bodies() {
        let fixture = IdentityFixture::new();
        let did = fixture.did.clone();
        let id_request = fixture.id_request();
        let list_request = fixture.list_request(1);
        let list_answer: serde_json::Value =
            serde_json::from_str(&list_request.to_json()).expect("json");
        let keys_request = fixture.keys_request();
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/e2e/devices"))
            .and(header("authorization", "Bearer abc123"))
            .and(body_string(id_request.to_json()))
            .respond_with(ResponseTemplate::new(200).set_body_json(fixture.record()))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/e2e/devices"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"devices": [fixture.record()]})),
            )
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/networks/libera/e2e/list"))
            .and(body_string(list_request.to_json()))
            .respond_with(ResponseTemplate::new(200).set_body_json(list_answer.clone()))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/e2e/list"))
            .respond_with(ResponseTemplate::new(200).set_body_json(list_answer))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!("/networks/libera/e2e/devices/{did}")))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/networks/libera/e2e/keys"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/networks/libera/e2e/devices/{did}/keys")))
            .and(body_string(keys_request.to_json()))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"one_time_keys": 1, "fallback": true})),
            )
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/networks/libera/e2e/devices/{did}/keys")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"one_time_keys": 50, "fallback": false})),
            )
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let registered = client
            .register_e2e_device("abc123", "libera", Some(49), &id_request)
            .await
            .expect("register");
        assert_eq!(registered.did, did);
        assert!(registered.matches(&id_request));
        let devices = client
            .list_e2e_devices("abc123", "libera", Some(49))
            .await
            .expect("devices");
        assert_eq!(devices.len(), 1);
        let held = client
            .put_e2e_list("abc123", "libera", Some(49), &list_request)
            .await
            .expect("put list");
        assert_eq!(held.list.version, 1);
        let fetched = client
            .fetch_e2e_list("abc123", "libera", Some(49))
            .await
            .expect("list");
        assert_eq!(fetched, held);
        client
            .drop_e2e_device("abc123", "libera", &did, Some(49))
            .await
            .expect("drop");
        client
            .delete_e2e_identity("abc123", "libera", Some(49))
            .await
            .expect("delete");
        let published = client
            .publish_e2e_keys("abc123", "libera", &did, Some(49), &keys_request)
            .await
            .expect("publish");
        assert_eq!((published.one_time_keys, published.fallback), (1, true));
        let left = client
            .fetch_e2e_keys("abc123", "libera", &did, Some(49))
            .await
            .expect("keys");
        assert_eq!((left.one_time_keys, left.fallback), (50, false));
    }

    const INVITE_ID: &str = "AbCdEfGhIjKlMnOpQrStUv";
    const INVITE_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[tokio::test]
    async fn create_pairing_sends_the_curve_only_with_protocol_55() {
        let mock_server = MockServer::start().await;
        let answer = serde_json::json!({"rendezvous": {
            "id": INVITE_ID, "role": "creator", "expires_at": "2026-10-23T10:00:00Z"
        }});
        Mock::given(method("POST"))
            .and(path("/e2e/pairings"))
            .and(body_json(serde_json::json!({"curve": INVITE_KEY})))
            .respond_with(ResponseTemplate::new(201).set_body_json(answer.clone()))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/e2e/pairings"))
            .and(body_json(serde_json::json!({})))
            .respond_with(ResponseTemplate::new(201).set_body_json(answer))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .create_pairing("abc123", Some(INVITE_KEY), Some(55))
            .await
            .expect("offered");
        client
            .create_pairing("abc123", Some(INVITE_KEY), Some(54))
            .await
            .expect("not offered");
    }

    #[tokio::test]
    async fn fetch_pairing_offer_reads_the_offer_or_nothing() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/e2e/pairings/offer"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "offer": {
                    "rendezvous_id": INVITE_ID,
                    "curve": INVITE_KEY,
                    "expires_at": "2026-10-23T10:00:00Z",
                }
            })))
            .up_to_n_times(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/e2e/pairings/offer"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"offer": null})),
            )
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let offer = client
            .fetch_pairing_offer("abc123", Some(55))
            .await
            .expect("offer")
            .expect("some");
        assert_eq!(offer.rendezvous_id(), INVITE_ID);
        assert!(client
            .fetch_pairing_offer("abc123", Some(55))
            .await
            .expect("none")
            .is_none());
    }

    #[tokio::test]
    async fn fetch_pairing_offer_refuses_below_protocol_55() {
        let mock_server = MockServer::start().await;
        let client = GrappaClient::new(mock_server.uri());
        for protocol in [None, Some(48), Some(54)] {
            assert!(matches!(
                client.fetch_pairing_offer("abc123", protocol).await,
                Err(PairingCallError::Unavailable)
            ));
        }
        assert!(mock_server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn e2e_identity_routes_refuse_before_the_request() {
        let fixture = IdentityFixture::new();
        let mock_server = MockServer::start().await;
        let client = GrappaClient::new(mock_server.uri());
        let id_request = fixture.id_request();
        let list_request = fixture.list_request(1);
        let keys_request = fixture.keys_request();
        let did = fixture.did.as_str();

        assert!(matches!(
            client
                .register_e2e_device("abc123", "libera", Some(48), &id_request)
                .await,
            Err(E2eRouteError::Unavailable)
        ));
        assert!(matches!(
            client.list_e2e_devices("abc123", "libera", None).await,
            Err(E2eRouteError::Unavailable)
        ));
        assert!(matches!(
            client
                .put_e2e_list("abc123", "libera", Some(48), &list_request)
                .await,
            Err(E2eRouteError::Unavailable)
        ));
        assert!(matches!(
            client.fetch_e2e_list("abc123", "libera", Some(1)).await,
            Err(E2eRouteError::Unavailable)
        ));
        assert!(matches!(
            client
                .delete_e2e_identity("abc123", "libera", Some(0))
                .await,
            Err(E2eRouteError::Unavailable)
        ));
        assert!(matches!(
            client
                .drop_e2e_device("abc123", "libera", did, Some(48))
                .await,
            Err(E2eRouteError::Unavailable)
        ));
        assert!(matches!(
            client
                .publish_e2e_keys("abc123", "libera", did, None, &keys_request)
                .await,
            Err(E2eRouteError::Unavailable)
        ));
        assert!(matches!(
            client
                .fetch_e2e_keys("abc123", "libera", did, Some(48))
                .await,
            Err(E2eRouteError::Unavailable)
        ));

        // A padded or standard-Base64 id, or the UI label of a query, is no
        // device id and never reaches a path.
        for bad in [
            "If4x36FUomE=",
            "AAAAAAAAAAA=",
            "AAAAAA+/AAA",
            "🔒alice",
            "../keys",
        ] {
            assert!(matches!(
                client
                    .drop_e2e_device("abc123", "libera", bad, Some(49))
                    .await,
                Err(E2eRouteError::Wire(WireError::BadDid))
            ));
            assert!(matches!(
                client
                    .publish_e2e_keys("abc123", "libera", bad, Some(49), &keys_request)
                    .await,
                Err(E2eRouteError::Wire(WireError::BadDid))
            ));
            assert!(matches!(
                client
                    .fetch_e2e_keys("abc123", "libera", bad, Some(49))
                    .await,
                Err(E2eRouteError::Wire(WireError::BadDid))
            ));
        }
        assert!(mock_server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
    }

    #[tokio::test]
    async fn the_canonical_11_character_did_is_accepted_in_a_device_route() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/networks/libera/e2e/devices/_Uw_z3-OAsk"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&mock_server)
            .await;
        GrappaClient::new(mock_server.uri())
            .drop_e2e_device("abc123", "libera", "_Uw_z3-OAsk", Some(49))
            .await
            .expect("drop");
    }

    #[tokio::test]
    async fn e2e_identity_refusals_are_typed() {
        let fixture = IdentityFixture::new();
        let device_route = format!("/networks/libera/e2e/devices/{}", fixture.did);
        let keys_route = format!("{device_route}/keys");
        let mock_server = MockServer::start().await;
        for (verb, route, status, token) in [
            ("GET", "/networks/libera/e2e/list", 404, "not_found"),
            ("PUT", "/networks/libera/e2e/list", 409, "stale_list"),
            (
                "POST",
                "/networks/libera/e2e/devices",
                409,
                "too_many_devices",
            ),
            ("DELETE", device_route.as_str(), 409, "listed_device"),
            ("POST", keys_route.as_str(), 413, "too_large"),
        ] {
            Mock::given(method(verb))
                .and(path(route))
                .respond_with(
                    ResponseTemplate::new(status)
                        .set_body_json(serde_json::json!({"error": token})),
                )
                .mount(&mock_server)
                .await;
        }
        let client = GrappaClient::new(mock_server.uri());
        let refusal = |error: E2eRouteError| match error {
            E2eRouteError::Refused { refusal, .. } => refusal,
            other => panic!("not a refusal: {other:?}"),
        };
        let fetch = client
            .fetch_e2e_list("abc123", "libera", Some(49))
            .await
            .expect_err("404");
        assert_eq!(refusal(fetch), E2eRefusal::NotFound);
        let put = client
            .put_e2e_list("abc123", "libera", Some(49), &fixture.list_request(1))
            .await
            .expect_err("409");
        assert_eq!(refusal(put), E2eRefusal::StaleList);
        let register = client
            .register_e2e_device("abc123", "libera", Some(49), &fixture.id_request())
            .await
            .expect_err("409");
        assert_eq!(refusal(register), E2eRefusal::TooManyDevices);
        let dropped = client
            .drop_e2e_device("abc123", "libera", &fixture.did, Some(49))
            .await
            .expect_err("409");
        assert_eq!(refusal(dropped), E2eRefusal::ListedDevice);
        let publish = client
            .publish_e2e_keys(
                "abc123",
                "libera",
                &fixture.did,
                Some(49),
                &fixture.keys_request(),
            )
            .await
            .expect_err("413");
        assert_eq!(refusal(publish), E2eRefusal::TooLarge);
    }

    #[tokio::test]
    async fn a_claim_refused_with_keyless_device_or_key_taken_is_typed() {
        use crate::e2e_refusal::ClaimRetry;
        let mock_server = MockServer::start().await;
        for (did, token) in [
            ("AAAAAAAAAAA", "keyless_device"),
            ("BBBBBBBBBBA", "key_taken"),
        ] {
            Mock::given(method("POST"))
                .and(path(format!("/networks/libera/e2e/devices/{did}/claim")))
                .respond_with(
                    ResponseTemplate::new(409).set_body_json(serde_json::json!({"error": token})),
                )
                .mount(&mock_server)
                .await;
        }
        let client = GrappaClient::new(mock_server.uri());
        let from = ClaimRequest::new("If4x36FUomE").expect("claim request");
        let keyless = client
            .claim_e2e_device_key("abc123", "libera", "AAAAAAAAAAA", Some(50), &from)
            .await
            .expect_err("keyless");
        assert_eq!(keyless.claim_retry(), Some(ClaimRetry::WaitForKeys));
        let taken = client
            .claim_e2e_device_key("abc123", "libera", "BBBBBBBBBBA", Some(50), &from)
            .await
            .expect_err("taken");
        assert_eq!(taken.claim_retry(), Some(ClaimRetry::Again));
    }

    #[tokio::test]
    async fn e2e_device_routes_refuse_before_the_request() {
        let mock_server = MockServer::start().await;
        let client = GrappaClient::new(mock_server.uri());
        let from = ClaimRequest::new("If4x36FUomE").expect("claim request");
        let claim = client
            .claim_e2e_device_key("abc123", "libera", "AAAAAAAAAAA", Some(49), &from)
            .await;
        assert!(matches!(claim, Err(E2eRouteError::Unavailable)));
        let inbox = client
            .fetch_e2e_inbox("abc123", "libera", "AAAAAAAAAAA", None, None)
            .await;
        assert!(matches!(inbox, Err(E2eRouteError::Unavailable)));
        let bad = client
            .claim_e2e_device_key("abc123", "libera", "../x", Some(50), &from)
            .await;
        assert!(matches!(bad, Err(E2eRouteError::Wire(WireError::BadDid))));
        let over: Vec<u64> = (1..=101).collect();
        assert!(InboxAckRequest::new(&over).is_err());
        assert!(mock_server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
    }

    #[tokio::test]
    async fn an_inbox_row_with_own_from_protocol_49_is_refused() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/e2e/devices/AAAAAAAAAAA/inbox"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "messages": [{
                    "kind": "e2e_message", "network": "libera", "id": 7,
                    "from": "alice", "from_did": "If4x36FUomE", "to_did": "AAAAAAAAAAA",
                    "verb": "msg", "msgid": "m1", "payload": "{}", "own": true
                }]
            })))
            .mount(&mock_server)
            .await;
        let result = GrappaClient::new(mock_server.uri())
            .fetch_e2e_inbox("abc123", "libera", "AAAAAAAAAAA", None, Some(49))
            .await;
        assert!(matches!(
            result,
            Err(E2eRouteError::Wire(WireError::UnknownField))
        ));
    }

    #[tokio::test]
    async fn an_e2e_copy_refusal_is_typed() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/e2e/devices/AAAAAAAAAAA/copies"))
            .respond_with(
                ResponseTemplate::new(413)
                    .set_body_json(serde_json::json!({"error": "inbox_full"})),
            )
            .mount(&mock_server)
            .await;
        let copy = CopyRequest::new("If4x36FUomE", CopyVerb::PkMsg, "{}").expect("copy");
        let err = GrappaClient::new(mock_server.uri())
            .send_e2e_copy("abc123", "libera", "AAAAAAAAAAA", Some(50), &copy)
            .await
            .expect_err("copies refusal");
        assert!(matches!(
            err,
            E2eRouteError::Refused {
                refusal: E2eRefusal::InboxFull,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn send_e2e_message_202_is_accepted_not_delivered() {
        let template = ResponseTemplate::new(202)
            .set_body_json(serde_json::json!({"id": 3, "msgid": "q83vEjRWeJA"}));
        let answer = e2e_answer(template).await;
        assert_eq!(answer.response, SendResponse::Accepted);
        assert_eq!(answer.msgid.as_deref(), Some("q83vEjRWeJA"));
    }

    #[tokio::test]
    async fn send_e2e_message_202_without_a_msgid_is_still_only_accepted() {
        for template in [
            ResponseTemplate::new(202),
            ResponseTemplate::new(202).set_body_json(serde_json::json!({"msgid": ""})),
        ] {
            let answer = e2e_answer(template).await;
            assert_eq!(answer.response, SendResponse::Accepted);
            assert_eq!(answer.msgid, None);
        }
    }

    #[tokio::test]
    async fn send_e2e_message_422_too_late_is_a_failure() {
        let template =
            ResponseTemplate::new(422).set_body_json(serde_json::json!({"error": "too_late"}));
        let answer = e2e_answer(template).await;
        assert_eq!(
            answer.response,
            SendResponse::Failed(crate::e2e_pacing::SendFailure::TooLate)
        );
        assert_eq!(answer.msgid, None);
    }

    #[tokio::test]
    async fn send_e2e_message_other_refusal_is_unexpected() {
        let template = ResponseTemplate::new(500);
        assert_eq!(
            e2e_answer(template).await.response,
            SendResponse::Unexpected(500)
        );
    }

    #[tokio::test]
    async fn fetch_messages_without_cursor_requests_the_latest_page() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/channels/%23rust/messages"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id": 812, "body": "latest"},
                {"id": 811, "body": "older"}
            ])))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let messages = client
            .fetch_messages("abc123", "libera", "#rust", None, None)
            .await
            .expect("fetch latest messages");

        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0]["id"], 812);
    }

    #[tokio::test]
    async fn history_fetches_for_an_incomplete_channel_send_no_request() {
        let mock_server = MockServer::start().await;
        let client = GrappaClient::new(mock_server.uri());

        assert!(client
            .fetch_messages("abc123", "libera", "!", None, None)
            .await
            .is_err());
        assert!(client
            .fetch_messages_before("abc123", "libera", "+", 5, 50)
            .await
            .is_err());
        assert!(client
            .fetch_messages_around("abc123", "libera", "!", 5, 50)
            .await
            .is_err());
        assert!(client
            .fetch_messages_count("abc123", "libera", "+", 5, None)
            .await
            .is_err());
        assert!(mock_server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
    }

    #[tokio::test]
    async fn history_fetches_for_a_single_character_channel_send_the_request() {
        let mock_server = MockServer::start().await;
        for channel in ["%23", "&"] {
            Mock::given(method("GET"))
                .and(path(format!(
                    "/networks/libera/channels/{channel}/messages"
                )))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
                .expect(1)
                .mount(&mock_server)
                .await;
        }

        let client = GrappaClient::new(mock_server.uri());
        for channel in ["#", "&"] {
            client
                .fetch_messages("abc123", "libera", channel, None, None)
                .await
                .expect("fetch history");
        }
    }

    #[tokio::test]
    async fn history_http_400_is_one_final_error() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/channels/%23rust/messages"))
            .respond_with(ResponseTemplate::new(400))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let error = client
            .fetch_messages("abc123", "libera", "#rust", None, None)
            .await
            .expect_err("HTTP 400 is an error");

        assert_eq!(error.status(), Some(StatusCode::BAD_REQUEST));
    }

    #[tokio::test]
    async fn fetch_messages_after_cursor_sends_cursor_and_limit() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/channels/vjt/messages"))
            .and(query_param("after", "812"))
            .and(query_param("limit", "200"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id": 813, "body": "newer"}
            ])))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let messages = client
            .fetch_messages("abc123", "libera", "vjt", Some(812), Some(200))
            .await
            .expect("fetch messages after cursor");

        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0]["id"], 813);
    }

    #[tokio::test]
    async fn part_channel_uses_encoded_path_and_omits_empty_reason() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/networks/libera/channels/%23rust"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(202))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .part_channel("abc123", "libera", "#rust", None)
            .await
            .expect("part_channel");
    }

    #[tokio::test]
    async fn part_channel_percent_encodes_optional_reason() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/networks/libera/channels/%23rust"))
            .and(query_param("reason", "away for now & later"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(202))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .part_channel("abc123", "libera", "#rust", Some("away for now & later"))
            .await
            .expect("part_channel with reason");
    }

    #[tokio::test]
    async fn channel_calls_keep_the_invalid_channel_code() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/channels"))
            .respond_with(
                ResponseTemplate::new(422)
                    .set_body_json(serde_json::json!({"error": "invalid_channel"})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/channels/bad/topic"))
            .respond_with(
                ResponseTemplate::new(422)
                    .set_body_json(serde_json::json!({"error": "invalid_channel"})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/networks/libera/channels/bad"))
            .respond_with(
                ResponseTemplate::new(422)
                    .set_body_json(serde_json::json!({"error": "invalid_channel"})),
            )
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let join = client
            .join_channel("abc123", "libera", "bad", None)
            .await
            .expect_err("422 invalid_channel");
        assert_eq!(join.status(), Some(StatusCode::UNPROCESSABLE_ENTITY));
        assert_eq!(join.code(), Some("invalid_channel"));
        let topic = client
            .set_topic("abc123", "libera", "bad", "text")
            .await
            .expect_err("422 invalid_channel");
        assert_eq!(topic.code(), Some("invalid_channel"));
        let part = client
            .part_channel("abc123", "libera", "bad", None)
            .await
            .expect_err("422 invalid_channel");
        assert_eq!(part.code(), Some("invalid_channel"));
    }

    #[tokio::test]
    async fn decline_invite_deletes_the_encoded_invite_and_surfaces_not_invited() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/networks/libera/invites/%23rust"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/networks/libera/invites/%23gone"))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_json(serde_json::json!({"error": "not_invited"})),
            )
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .decline_invite("abc123", "libera", "#rust")
            .await
            .expect("decline_invite");
        let err = client
            .decline_invite("abc123", "libera", "#gone")
            .await
            .expect_err("404 not_invited");
        assert_eq!(err.status(), Some(StatusCode::NOT_FOUND));
    }

    #[tokio::test]
    async fn fetch_display_prefs_tolerates_a_partial_response() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/display-prefs"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "display_prefs": {"colored_nicklist": false},
                "persisted": true
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let prefs = client
            .fetch_display_prefs("abc123")
            .await
            .expect("fetch_display_prefs");

        assert_eq!(prefs.colored_nicklist, Some(false));
        assert_eq!(prefs.bold_mentions, None);
    }

    /// Serves `stored` as the display preferences and accepts a `PUT` of
    /// `saved` only.
    async fn display_prefs_server(stored: Value, saved: Value) -> MockServer {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/display-prefs"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"display_prefs": stored})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/display-prefs"))
            .and(body_json(serde_json::json!({"display_prefs": saved})))
            .respond_with(ResponseTemplate::new(200))
            .mount(&mock_server)
            .await;
        mock_server
    }

    #[tokio::test]
    async fn fetch_account_language_reads_the_stored_choice() {
        use crate::persistence::Language;

        for (stored, expected) in [
            (serde_json::json!({}), AccountLanguage::Absent),
            (
                serde_json::json!({"language": "auto"}),
                AccountLanguage::Auto,
            ),
            (
                serde_json::json!({"language": "it"}),
                AccountLanguage::Known(Language::It),
            ),
            (
                serde_json::json!({"language": "de-AT"}),
                AccountLanguage::Known(Language::De),
            ),
            (
                serde_json::json!({"language": "pt-BR"}),
                AccountLanguage::Unsupported,
            ),
        ] {
            let mock_server = display_prefs_server(stored, Value::Null).await;
            let language = GrappaClient::new(mock_server.uri())
                .fetch_account_language("tok")
                .await
                .expect("fetch");
            assert_eq!(language, expected);
        }
    }

    #[tokio::test]
    async fn update_account_language_keeps_the_other_preferences() {
        let mock_server = display_prefs_server(
            serde_json::json!({"language": "auto", "bold_mentions": true, "new_key": 1}),
            serde_json::json!({"language": "fr", "bold_mentions": true, "new_key": 1}),
        )
        .await;

        GrappaClient::new(mock_server.uri())
            .update_account_language("tok", "fr")
            .await
            .expect("update");
    }

    #[tokio::test]
    async fn another_save_keeps_an_unknown_account_language() {
        let mock_server = display_prefs_server(
            serde_json::json!({"language": "pt-BR"}),
            serde_json::json!({"language": "pt-BR", "bold_mentions": true}),
        )
        .await;

        let prefs = DisplayPrefs {
            bold_mentions: Some(true),
            ..DisplayPrefs::default()
        };
        GrappaClient::new(mock_server.uri())
            .update_display_prefs("tok", &prefs)
            .await
            .expect("update");
    }

    #[tokio::test]
    async fn update_display_prefs_keeps_the_keys_it_does_not_edit() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/display-prefs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "display_prefs": {"time_format": "24h", "bold_mentions": false},
                "persisted": true
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/display-prefs"))
            .and(header("authorization", "Bearer abc123"))
            .and(body_json(serde_json::json!({
                "display_prefs": {"time_format": "24h", "bold_mentions": true}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let prefs = crate::rest::DisplayPrefs {
            bold_mentions: Some(true),
            ..crate::rest::DisplayPrefs::default()
        };
        client
            .update_display_prefs("abc123", &prefs)
            .await
            .expect("update_display_prefs");
    }

    /// Serves `reply` as it is and expects `puts` `PUT` requests.
    async fn display_prefs_reply(reply: Value, puts: u64) -> MockServer {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/display-prefs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(reply))
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/display-prefs"))
            .respond_with(ResponseTemplate::new(200))
            .expect(puts)
            .mount(&mock_server)
            .await;
        mock_server
    }

    #[tokio::test]
    async fn every_save_keeps_all_keys_of_both_reply_shapes() {
        let stored = serde_json::json!({
            "language": "it",
            "bold_mentions": "not a boolean",
            "new_key": {"nested": [1]},
            "presence_filter": {"libera #other": "hide"}
        });
        let wrapped = serde_json::json!({"display_prefs": stored, "persisted": true});
        let pins = BTreeMap::from([("libera #rust".to_string(), PresencePref::Show)]);
        let prefs = DisplayPrefs {
            colored_nicklist: Some(true),
            ..DisplayPrefs::default()
        };

        for reply in [stored.clone(), wrapped] {
            let mock_server = display_prefs_reply(reply, 3).await;
            let client = GrappaClient::new(mock_server.uri());
            client.update_display_prefs("tok", &prefs).await.expect("a");
            client
                .update_account_language("tok", "fr")
                .await
                .expect("b");
            client.put_presence_pins("tok", &pins).await.expect("c");

            let sent: Vec<Value> = mock_server
                .received_requests()
                .await
                .expect("requests")
                .iter()
                .filter(|request| request.method.as_str() == "PUT")
                .map(|request| serde_json::from_slice(&request.body).expect("json"))
                .collect();
            let mut nicklist = stored.clone();
            nicklist["colored_nicklist"] = Value::from(true);
            let mut language = stored.clone();
            language["language"] = Value::from("fr");
            let mut filter = stored.clone();
            filter["presence_filter"]["libera #rust"] = Value::from("show");
            assert_eq!(
                sent,
                [nicklist, language, filter].map(|map| serde_json::json!({"display_prefs": map}))
            );
        }
    }

    #[tokio::test]
    async fn a_save_on_a_valid_empty_object_sends_only_the_change() {
        for reply in [
            serde_json::json!({}),
            serde_json::json!({"display_prefs": {}, "persisted": false}),
        ] {
            let mock_server = display_prefs_reply(reply, 1).await;
            GrappaClient::new(mock_server.uri())
                .update_account_language("tok", "fr")
                .await
                .expect("update");
            let requests = mock_server.received_requests().await.expect("requests");
            let sent: Value = serde_json::from_slice(&requests[1].body).expect("json");
            assert_eq!(
                sent,
                serde_json::json!({"display_prefs": {"language": "fr"}})
            );
        }
    }

    #[tokio::test]
    async fn an_invalid_reply_sends_no_put() {
        let pins = BTreeMap::from([("libera #rust".to_string(), PresencePref::Show)]);
        for reply in [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!("prefs"),
            serde_json::json!({"display_prefs": null}),
            serde_json::json!({"display_prefs": "all"}),
            serde_json::json!({"display_prefs": []}),
            serde_json::json!({"persisted": true}),
            serde_json::json!({"error": "unavailable"}),
        ] {
            let mock_server = display_prefs_reply(reply.clone(), 0).await;
            let client = GrappaClient::new(mock_server.uri());
            let results = [
                client
                    .update_display_prefs("tok", &DisplayPrefs::default())
                    .await,
                client.update_account_language("tok", "fr").await,
                client.put_presence_pins("tok", &pins).await,
                client.fetch_display_prefs("tok").await.map(drop),
                client.fetch_account_language("tok").await.map(drop),
                client.fetch_presence_pins("tok").await.map(drop),
            ];
            for result in results {
                assert!(
                    matches!(result, Err(GrappaClientError::InvalidResponse(_))),
                    "a call accepts the invalid reply {reply}"
                );
            }
        }
    }

    #[tokio::test]
    async fn put_presence_pins_does_not_replace_a_filter_of_the_wrong_type() {
        let mock_server = display_prefs_reply(
            serde_json::json!({"display_prefs": {"presence_filter": "all"}}),
            0,
        )
        .await;
        let pins = BTreeMap::from([("libera #rust".to_string(), PresencePref::Show)]);
        let result = GrappaClient::new(mock_server.uri())
            .put_presence_pins("tok", &pins)
            .await;
        assert!(matches!(result, Err(GrappaClientError::InvalidResponse(_))));
    }

    /// Runs two single-field updates in the given order against a server
    /// that keeps state, and returns the stored map.
    async fn run_two_device_updates(first_is_bold: bool) -> serde_json::Value {
        use std::sync::{Arc, Mutex};
        use wiremock::{Request, Respond};

        struct Store(Arc<Mutex<serde_json::Value>>);
        impl Respond for Store {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                if request.method.as_str() == "PUT" {
                    let body: serde_json::Value =
                        serde_json::from_slice(&request.body).expect("json body");
                    *self.0.lock().expect("lock") = body["display_prefs"].clone();
                }
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"display_prefs": *self.0.lock().expect("lock")}),
                )
            }
        }

        let store = Arc::new(Mutex::new(
            serde_json::json!({"bold_mentions": false, "colored_nicklist": false}),
        ));
        let mock_server = MockServer::start().await;
        Mock::given(path("/me/settings/display-prefs"))
            .respond_with(Store(store.clone()))
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());
        let bold = DisplayPrefs {
            bold_mentions: Some(true),
            ..DisplayPrefs::default()
        };
        let nicklist = DisplayPrefs {
            colored_nicklist: Some(true),
            ..DisplayPrefs::default()
        };
        let (a, b) = if first_is_bold {
            (&bold, &nicklist)
        } else {
            (&nicklist, &bold)
        };
        client.update_display_prefs("tok", a).await.expect("first");
        client.update_display_prefs("tok", b).await.expect("second");
        let stored = store.lock().expect("lock");
        stored.clone()
    }

    #[tokio::test]
    async fn two_devices_update_different_display_prefs_in_either_order() {
        let expected = serde_json::json!({"bold_mentions": true, "colored_nicklist": true});
        assert_eq!(run_two_device_updates(true).await, expected);
        assert_eq!(run_two_device_updates(false).await, expected);
    }

    #[tokio::test]
    async fn personal_settings_use_their_wire_keys() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/auto-away-debounce-seconds"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "auto_away_debounce_seconds": 0 })),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/quit-part-reason"))
            .and(body_json(serde_json::json!({ "quit_part_reason": null })))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "quit_part_reason": null })),
            )
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/networks/libera/dcc-auto-accept"))
            .and(body_json(serde_json::json!({ "enabled": true })))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "enabled": true })),
            )
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        assert_eq!(
            client
                .fetch_auto_away_debounce("t")
                .await
                .expect("debounce"),
            Some(0)
        );
        client
            .set_quit_part_reason("t", None)
            .await
            .expect("quit reason");
        assert!(client
            .set_dcc_auto_accept("t", "libera", true)
            .await
            .expect("dcc"));
    }

    #[tokio::test]
    async fn dcc_auto_accept_reads_only_a_boolean_value() {
        for (body, expected) in [
            (serde_json::json!({ "enabled": true }), Some(true)),
            (serde_json::json!({ "enabled": false }), Some(false)),
            (serde_json::json!({}), None),
            (serde_json::json!({ "enabled": null }), None),
            (serde_json::json!({ "enabled": "false" }), None),
        ] {
            let mock_server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/networks/libera/dcc-auto-accept"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
                .mount(&mock_server)
                .await;
            let reply = GrappaClient::new(mock_server.uri())
                .fetch_dcc_auto_accept("t", "libera")
                .await;
            assert_eq!(reply.ok(), expected, "{body}");
        }
    }

    #[tokio::test]
    async fn dcc_auto_accept_reports_a_refused_request() {
        let mock_server = MockServer::start().await;
        for verb in ["GET", "PUT"] {
            Mock::given(method(verb))
                .and(path("/networks/libera/dcc-auto-accept"))
                .respond_with(ResponseTemplate::new(403))
                .mount(&mock_server)
                .await;
        }
        let client = GrappaClient::new(mock_server.uri());
        let read = client.fetch_dcc_auto_accept("t", "libera").await;
        assert_eq!(
            read.expect_err("GET 403").status(),
            Some(reqwest::StatusCode::FORBIDDEN)
        );
        let write = client.set_dcc_auto_accept("t", "libera", false).await;
        assert_eq!(
            write.expect_err("PUT 403").status(),
            Some(reqwest::StatusCode::FORBIDDEN)
        );
    }

    #[tokio::test]
    async fn dcc_auto_accept_reports_a_timeout() {
        let mock_server = MockServer::start().await;
        for verb in ["GET", "PUT"] {
            Mock::given(method(verb))
                .and(path("/networks/libera/dcc-auto-accept"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "enabled": true }))
                        .set_delay(Duration::from_secs(5)),
                )
                .mount(&mock_server)
                .await;
        }
        let mut client = GrappaClient::new(mock_server.uri());
        client.http = Client::builder()
            .timeout(Duration::from_millis(100))
            .build()
            .expect("client");
        assert!(client.fetch_dcc_auto_accept("t", "libera").await.is_err());
        assert!(client
            .set_dcc_auto_accept("t", "libera", true)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn ban_mask_form_reads_and_saves_all_three_forms() {
        use crate::ban::BanType;
        for (wire, expected) in [
            ("nick", BanType::Nick),
            ("host", BanType::Host),
            ("user_host", BanType::UserHost),
        ] {
            let mock_server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/me/settings/ban-mask-form"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "ban_mask_form": wire })),
                )
                .mount(&mock_server)
                .await;
            Mock::given(method("PUT"))
                .and(path("/me/settings/ban-mask-form"))
                .and(body_json(serde_json::json!({ "ban_mask_form": wire })))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "ban_mask_form": wire })),
                )
                .expect(1)
                .mount(&mock_server)
                .await;
            let client = GrappaClient::new(mock_server.uri());
            assert_eq!(
                client.fetch_ban_mask_form("t").await.expect("get"),
                expected
            );
            assert_eq!(
                client.set_ban_mask_form("t", expected).await.expect("put"),
                expected
            );
        }
    }

    #[tokio::test]
    async fn ban_mask_form_falls_back_to_host_and_reports_failures() {
        use crate::ban::BanType;
        // Pre-38 server: no endpoint at all.
        let old_server = MockServer::start().await;
        let client = GrappaClient::new(old_server.uri());
        assert_eq!(
            client.fetch_ban_mask_form("t").await.expect("404 is host"),
            BanType::Host
        );
        assert!(client.set_ban_mask_form("t", BanType::Nick).await.is_err());

        // Absent or unknown value reads as host.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/ban-mask-form"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        let client = GrappaClient::new(server.uri());
        assert_eq!(
            client.fetch_ban_mask_form("t").await.expect("absent"),
            BanType::Host
        );

        // Any other failure is an error, not a silent host.
        let failing = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/ban-mask-form"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&failing)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/ban-mask-form"))
            .respond_with(ResponseTemplate::new(422))
            .mount(&failing)
            .await;
        let client = GrappaClient::new(failing.uri());
        assert!(client.fetch_ban_mask_form("t").await.is_err());
        assert!(client
            .set_ban_mask_form("t", BanType::UserHost)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn admin_account_and_network_writes_use_their_contracts() {
        // Built at run time: the test only checks the value is passed
        // through, and a literal would read as a hard-coded credential.
        let password = format!("pw-{}", std::process::id());
        let new_password = format!("{password}-new");
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/admin/users"))
            .and(body_json(
                serde_json::json!({"name": "ada", "password": password, "is_admin": false}),
            ))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/admin/users/u-1/password"))
            .and(body_json(serde_json::json!({"password": new_password})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/admin/networks"))
            .and(body_json(serde_json::json!({"slug": "oftc"})))
            .respond_with(ResponseTemplate::new(409))
            .mount(&mock_server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/admin/networks/libera"))
            .and(body_json(
                serde_json::json!({"visitor_enabled": true, "max_per_ip": null}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/admin/networks/7"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .create_admin_user("t", "ada", &password, false)
            .await
            .expect("create user");
        client
            .set_admin_user_password("t", "u-1", &new_password)
            .await
            .expect("password");
        let err = client
            .create_admin_network("t", "oftc")
            .await
            .expect_err("duplicate");
        assert_eq!(err.status(), Some(StatusCode::CONFLICT));
        client
            .update_admin_network(
                "t",
                "libera",
                &serde_json::json!({"visitor_enabled": true, "max_per_ip": null}),
            )
            .await
            .expect("update network");
        client
            .delete_admin_network("t", "7")
            .await
            .expect("delete network");
    }

    #[tokio::test]
    async fn admin_servers_and_settings_use_their_contracts() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin/networks/7/servers"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "servers": [{"id": 3, "host": "irc.example", "port": 6697, "tls": true}]
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/admin/networks/7/servers"))
            .and(body_json(
                serde_json::json!({"host": "irc2.example", "port": 6667, "tls": false}),
            ))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/admin/networks/7/servers/3"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"network_session_count": 0})),
            )
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/admin/settings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "settings": {"dcc": {"max_transfer_bytes": 1024}}
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/admin/settings"))
            .and(body_json(
                serde_json::json!({"dcc": {"max_transfer_bytes": 2048}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let servers = client.fetch_admin_servers("t", "7").await.expect("servers");
        assert_eq!(servers.len(), 1);
        client
            .add_admin_server("t", "7", "irc2.example", 6667, false)
            .await
            .expect("add server");
        client
            .delete_admin_server("t", "7", "3")
            .await
            .expect("delete server");
        let settings = client.fetch_admin_settings("t").await.expect("settings");
        assert_eq!(settings["dcc"]["max_transfer_bytes"], 1024);
        client
            .update_admin_settings(
                "t",
                &serde_json::json!({"dcc": {"max_transfer_bytes": 2048}}),
            )
            .await
            .expect("save settings");
    }

    #[tokio::test]
    async fn admin_credentials_and_vhosts_use_their_contracts() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin/credentials"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "credentials": [{"user_id": "u-1", "network_id": 7}]
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/admin/credentials/u-1/7"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/admin/vhosts/4"))
            .and(body_json(serde_json::json!({"in_pool": false})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/admin/vhosts/4/grants"))
            .and(body_json(
                serde_json::json!({"subject_type": "user", "subject_id": "u-1"}),
            ))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/admin/vhosts/grants/9"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        assert_eq!(
            client
                .fetch_admin_credentials("t")
                .await
                .expect("list")
                .len(),
            1
        );
        client
            .delete_admin_credential("t", "u-1", "7")
            .await
            .expect("unbind");
        client
            .update_admin_vhost("t", "4", &serde_json::json!({"in_pool": false}))
            .await
            .expect("toggle");
        client
            .grant_admin_vhost("t", "4", "user", "u-1")
            .await
            .expect("grant");
        client
            .revoke_admin_vhost_grant("t", "9")
            .await
            .expect("revoke");
    }

    #[tokio::test]
    async fn fetch_admin_overview_parses_the_response() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin/overview"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sessions": 3,
                "visitors": {"total": 2, "live": 1},
                "hostname": "grappa-01",
                "loadavg": 0.42,
                "version": "1.4.2-abc1234"
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let overview = client
            .fetch_admin_overview("abc123")
            .await
            .expect("fetch_admin_overview");

        assert_eq!(overview.sessions, 3);
        assert_eq!(overview.visitors.total, 2);
        assert_eq!(overview.hostname, "grappa-01");
    }

    #[tokio::test]
    async fn fetch_admin_sessions_unwraps_the_sessions_array() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin/sessions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sessions": [{"subject_kind": "user", "subject_id": "vjt"}]
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let sessions = client
            .fetch_admin_sessions("abc123")
            .await
            .expect("fetch_admin_sessions");

        assert_eq!(sessions.len(), 1);
    }

    #[tokio::test]
    async fn update_display_prefs_merges_the_date_format_into_the_stored_map() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/display-prefs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "display_prefs": {"time_format": "hms", "presence_filter": "all", "bold_mentions": true},
                "persisted": true
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/display-prefs"))
            .and(body_json(serde_json::json!({
                "display_prefs": {
                    "time_format": "hms",
                    "presence_filter": "all",
                    "bold_mentions": true,
                    "date_format": "dmy"
                }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;

        let prefs = DisplayPrefs {
            date_format: Some(crate::rest::DateFormat::Dmy),
            ..DisplayPrefs::default()
        };
        GrappaClient::new(mock_server.uri())
            .update_display_prefs("tok", &prefs)
            .await
            .expect("update");
    }

    #[tokio::test]
    async fn fetch_presence_pins_reads_the_map_and_whether_it_was_saved() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/display-prefs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "display_prefs": {"presence_filter": {"libera #rust": "hide", "libera #x": 1}},
                "persisted": true
            })))
            .mount(&mock_server)
            .await;

        let pins = GrappaClient::new(mock_server.uri())
            .fetch_presence_pins("tok")
            .await
            .expect("pins");
        assert!(pins.persisted);
        assert_eq!(
            pins.pins,
            BTreeMap::from([("libera #rust".to_string(), PresencePref::Hide)])
        );
    }

    #[tokio::test]
    async fn put_presence_pins_adds_to_the_stored_map_and_keeps_the_rest() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/display-prefs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "display_prefs": {
                    "bold_mentions": false,
                    "presence_filter": {"libera #other": "hide", "libera #rust": "hide"}
                },
                "persisted": true
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/display-prefs"))
            .and(body_json(serde_json::json!({
                "display_prefs": {
                    "bold_mentions": false,
                    "presence_filter": {"libera #other": "hide", "libera #rust": "show"}
                }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;

        let pins = BTreeMap::from([("libera #rust".to_string(), PresencePref::Show)]);
        GrappaClient::new(mock_server.uri())
            .put_presence_pins("tok", &pins)
            .await
            .expect("put");
    }

    #[tokio::test]
    async fn put_presence_pins_starts_a_map_when_the_account_has_none() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/display-prefs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "display_prefs": {"time_format": "hms"},
                "persisted": false
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/display-prefs"))
            .and(body_json(serde_json::json!({
                "display_prefs": {
                    "time_format": "hms",
                    "presence_filter": {"libera #rust": "hide"}
                }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;

        let pins = BTreeMap::from([("libera #rust".to_string(), PresencePref::Hide)]);
        GrappaClient::new(mock_server.uri())
            .put_presence_pins("tok", &pins)
            .await
            .expect("put");
    }

    #[tokio::test]
    async fn update_display_prefs_reports_a_rejected_value_as_422() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/display-prefs"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"display_prefs": {}})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/display-prefs"))
            .respond_with(ResponseTemplate::new(422).set_body_json(serde_json::json!({
                "error": "invalid",
                "field_errors": {"display_prefs": ["date_format is invalid"]}
            })))
            .mount(&mock_server)
            .await;

        let error = GrappaClient::new(mock_server.uri())
            .update_display_prefs("tok", &DisplayPrefs::default())
            .await
            .unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::UNPROCESSABLE_ENTITY));
    }

    fn not_registered() -> ResponseTemplate {
        ResponseTemplate::new(503).set_body_json(serde_json::json!({"error": "not_registered"}))
    }

    const JOIN: JoinRequest<'static> = JoinRequest {
        network_slug: "libera",
        channels: "#grappa",
        key: None,
    };

    #[tokio::test]
    async fn irc_writes_report_not_registered() {
        let mock_server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(not_registered())
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let send = client
            .send_message("t", "libera", "#grappa", &SendMessageRequest::plain("hi"))
            .await
            .map(|_| ());
        // Grappa keeps a JOIN and accepts a PART before registration, so
        // neither is in this list.
        for result in [
            send,
            client.set_topic("t", "libera", "#grappa", "text").await,
            client.change_nick("t", "libera", "nick").await,
            client.refresh_directory("t", "libera").await,
        ] {
            assert!(result.expect_err("503").is_not_registered());
        }
    }

    #[tokio::test]
    async fn another_503_is_not_a_registration_refusal() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(503)
                    .set_body_json(serde_json::json!({"error": "db_unavailable"})),
            )
            .mount(&mock_server)
            .await;

        let error = GrappaClient::new(mock_server.uri())
            .join_channel("t", "libera", "#grappa", None)
            .await
            .expect_err("503");
        assert!(!error.is_not_registered());
    }

    #[tokio::test]
    async fn reconnect_and_join_connects_and_then_joins() {
        let mock_server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/networks/libera"))
            .and(body_json(
                serde_json::json!({"connection_state": "connected"}),
            ))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/channels"))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&mock_server)
            .await;

        GrappaClient::new(mock_server.uri())
            .reconnect_and_join("t", JOIN, true)
            .await
            .expect("joined");
        let requests = mock_server.received_requests().await.expect("requests");
        assert_eq!(requests[0].method.as_str(), "PATCH");
    }

    #[tokio::test]
    async fn a_refused_join_is_sent_once() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(not_registered())
            .expect(1)
            .mount(&mock_server)
            .await;

        let error = GrappaClient::new(mock_server.uri())
            .reconnect_and_join("t", JOIN, false)
            .await
            .expect_err("refused");
        assert!(matches!(
            error,
            ReconnectJoinError::Join(err) if err.is_not_registered()
        ));
    }

    #[tokio::test]
    async fn a_refused_reconnect_sends_no_join() {
        let mock_server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(202))
            .expect(0)
            .mount(&mock_server)
            .await;

        let error = GrappaClient::new(mock_server.uri())
            .reconnect_and_join("t", JOIN, true)
            .await
            .expect_err("reconnect refused");
        assert!(matches!(error, ReconnectJoinError::Reconnect(_)));
    }

    #[tokio::test]
    async fn an_attach_refusal_keeps_its_reason() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/session/networks"))
            .respond_with(
                ResponseTemplate::new(503)
                    .set_body_json(serde_json::json!({"error": "too_many_sessions"})),
            )
            .mount(&mock_server)
            .await;

        let error = GrappaClient::new(mock_server.uri())
            .attach_network("tok", "libera")
            .await
            .expect_err("refused");
        assert_eq!(error.code(), Some("too_many_sessions"));
    }

    #[tokio::test]
    async fn attach_network_posts_the_slug() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/session/networks"))
            .and(header("authorization", "Bearer tok"))
            .and(body_json(serde_json::json!({"network": "libera"})))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;

        GrappaClient::new(mock_server.uri())
            .attach_network("tok", "libera")
            .await
            .expect("attach");
    }

    #[tokio::test]
    async fn fetch_featured_channels_reads_names_and_optional_descriptions() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/featured"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "channels": [
                    {"name": "#grappa", "description": "Support"},
                    {"name": "#lobby", "description": null}
                ]
            })))
            .mount(&mock_server)
            .await;

        let channels = GrappaClient::new(mock_server.uri())
            .fetch_featured_channels("tok", "libera")
            .await
            .expect("featured");
        assert_eq!(
            channels,
            vec![
                FeaturedChannel {
                    name: "#grappa".into(),
                    description: Some("Support".into()),
                },
                FeaturedChannel {
                    name: "#lobby".into(),
                    description: None,
                },
            ]
        );
    }

    #[tokio::test]
    async fn detach_network_deletes_the_session_binding() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/session/networks/libera"))
            .and(header("authorization", "Bearer tok"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&mock_server)
            .await;

        GrappaClient::new(mock_server.uri())
            .detach_network("tok", "libera")
            .await
            .expect("detach");
    }

    #[tokio::test]
    async fn detach_network_reports_visitor_and_unknown_refusals_by_status() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/session/networks/libera"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/session/networks/gone"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());

        let forbidden = client.detach_network("tok", "libera").await.unwrap_err();
        assert_eq!(forbidden.status(), Some(StatusCode::FORBIDDEN));
        let missing = client.detach_network("tok", "gone").await.unwrap_err();
        assert_eq!(missing.status(), Some(StatusCode::NOT_FOUND));
    }

    #[tokio::test]
    async fn away_nick_suffix_reads_null_as_rename_off() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/away-nick-suffix"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"away_nick_suffix": null})),
            )
            .mount(&mock_server)
            .await;

        let suffix = GrappaClient::new(mock_server.uri())
            .fetch_away_nick_suffix("tok")
            .await
            .expect("suffix");
        assert_eq!(suffix, None);
    }

    #[tokio::test]
    async fn away_nick_suffix_is_an_error_on_a_server_without_it() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/away-nick-suffix"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&mock_server)
            .await;

        // The caller hides the setting rather than showing "off".
        let error = GrappaClient::new(mock_server.uri())
            .fetch_away_nick_suffix("tok")
            .await
            .unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::NOT_FOUND));
    }

    #[tokio::test]
    async fn set_away_nick_suffix_sends_the_tail_or_null() {
        let mock_server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/away-nick-suffix"))
            .and(body_json(serde_json::json!({"away_nick_suffix": "|away"})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"away_nick_suffix": "|away"})),
            )
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/away-nick-suffix"))
            .and(body_json(serde_json::json!({"away_nick_suffix": null})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"away_nick_suffix": null})),
            )
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/away-nick-suffix"))
            .and(body_json(serde_json::json!({"away_nick_suffix": "a b"})))
            .respond_with(ResponseTemplate::new(422).set_body_json(serde_json::json!({
                "error": "invalid",
                "field_errors": {"away_nick_suffix": ["is invalid"]}
            })))
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());

        client
            .set_away_nick_suffix("tok", Some("|away"))
            .await
            .expect("set");
        client
            .set_away_nick_suffix("tok", None)
            .await
            .expect("clear");
        let refused = client
            .set_away_nick_suffix("tok", Some("a b"))
            .await
            .unwrap_err();
        assert_eq!(refused.status(), Some(StatusCode::UNPROCESSABLE_ENTITY));
    }

    #[tokio::test]
    async fn fetch_admin_uploads_keeps_soft_deleted_rows_and_the_budget() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin/uploads"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "uploads": [
                    {"id": "u1", "slug": "abcdefghijklmnopqrstuvwxyz", "mime": "image/png",
                     "bytes": 2048, "original_filename": "cat.png", "subject_kind": "user",
                     "subject_id": "s1", "expires_at": "2026-10-01T00:00:00Z",
                     "deleted_at": null, "inserted_at": "2026-09-27T00:00:00Z"},
                    {"id": "u2", "slug": "zyxwvutsrqponmlkjihgfedcba", "mime": "text/plain",
                     "bytes": 10, "original_filename": null, "subject_kind": "visitor",
                     "subject_id": "v1", "expires_at": null,
                     "deleted_at": "2026-09-27T10:00:00Z", "inserted_at": null}
                ],
                "live_bytes_sum": 2048,
                "global_cap_bytes": 1073741824
            })))
            .mount(&mock_server)
            .await;

        let view = GrappaClient::new(mock_server.uri())
            .fetch_admin_uploads("tok")
            .await
            .expect("uploads");
        assert_eq!(view.uploads.len(), 2);
        assert!(view.uploads[0].is_live());
        assert_eq!(view.uploads[0].display_name(), "cat.png");
        assert!(!view.uploads[1].is_live());
        assert_eq!(view.uploads[1].display_name(), "zyxwvutsrqponmlkjihgfedcba");
        assert_eq!(view.live_bytes_sum, 2048);
        assert_eq!(view.global_cap_bytes, 1_073_741_824);
    }

    #[tokio::test]
    async fn admin_uploads_are_refused_to_a_client_token() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin/uploads"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/admin/uploads/u1"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());

        let list = client.fetch_admin_uploads("tok").await.unwrap_err();
        assert_eq!(list.status(), Some(StatusCode::FORBIDDEN));
        let delete = client.delete_admin_upload("tok", "u1").await.unwrap_err();
        assert_eq!(delete.status(), Some(StatusCode::FORBIDDEN));
    }

    #[tokio::test]
    async fn delete_admin_upload_targets_the_row_id() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/admin/uploads/u1"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&mock_server)
            .await;

        GrappaClient::new(mock_server.uri())
            .delete_admin_upload("tok", "u1")
            .await
            .expect("delete");
    }

    #[tokio::test]
    async fn disconnect_admin_session_posts_to_the_composite_key_path() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/admin/sessions/user:vjt:1/disconnect"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .disconnect_admin_session("abc123", "user:vjt:1")
            .await
            .expect("disconnect_admin_session");
    }

    #[tokio::test]
    async fn reconnect_and_terminate_address_the_composite_key() {
        let mock_server = MockServer::start().await;
        let visitor = "visitor:3f2a9c1e-0000-4000-8000-000000000001:7";
        Mock::given(method("POST"))
            .and(path(format!("/admin/sessions/{visitor}/reconnect")))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/admin/sessions/user:vjt:1"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/admin/sessions/user:self:2"))
            .respond_with(ResponseTemplate::new(422))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .reconnect_admin_session("abc123", visitor)
            .await
            .expect("reconnect");
        client
            .terminate_admin_session("abc123", "user:vjt:1")
            .await
            .expect("terminate");
        let refused = client
            .terminate_admin_session("abc123", "user:self:2")
            .await
            .expect_err("own session");
        assert_eq!(refused.status(), Some(StatusCode::UNPROCESSABLE_ENTITY));
    }

    #[tokio::test]
    async fn network_message_count_distinguishes_zero_from_unknown() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin/networks/7/message_count"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"message_count": 1234})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/admin/networks/8/message_count"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"message_count": 0})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/admin/networks/9/message_count"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/admin/networks/10/message_count"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        assert_eq!(
            client
                .fetch_admin_network_message_count("abc123", "7")
                .await
                .expect("count"),
            Some(1234)
        );
        assert_eq!(
            client
                .fetch_admin_network_message_count("abc123", "8")
                .await
                .expect("empty"),
            Some(0)
        );
        assert_eq!(
            client
                .fetch_admin_network_message_count("abc123", "9")
                .await
                .expect("older server"),
            None
        );
        let refused = client
            .fetch_admin_network_message_count("abc123", "10")
            .await
            .expect_err("not an admin");
        assert_eq!(refused.status(), Some(StatusCode::FORBIDDEN));
    }

    #[tokio::test]
    async fn featured_channels_admin_crud_uses_its_contracts() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin/networks/7/featured_channels"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "featured_channels": [
                    {"id": 4, "network_id": 7, "name": "#grappa", "description": null,
                     "position": 0, "enabled": false}
                ]
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/admin/networks/7/featured_channels"))
            .and(body_json(
                serde_json::json!({"name": "#lobby", "description": "Hello"}),
            ))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({"id": 5})))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/admin/networks/7/featured_channels/4"))
            .and(body_json(serde_json::json!({"enabled": true})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"id": 4})))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/admin/networks/7/featured_channels/4"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let listed = client
            .fetch_admin_featured_channels("t", "7")
            .await
            .expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["name"], "#grappa");
        client
            .add_admin_featured_channel(
                "t",
                "7",
                &serde_json::json!({"name": "#lobby", "description": "Hello"}),
            )
            .await
            .expect("add");
        client
            .update_admin_featured_channel("t", "7", "4", &serde_json::json!({"enabled": true}))
            .await
            .expect("update");
        client
            .delete_admin_featured_channel("t", "7", "4")
            .await
            .expect("delete");
    }

    #[tokio::test]
    async fn edit_server_and_credential_send_only_the_changes() {
        // Built at run time, like the other credential tests: the value is
        // only passed through.
        let rotated = format!("pw-{}", std::process::id());
        let mock_server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/admin/networks/7/servers/3"))
            .and(body_json(
                serde_json::json!({"host": "irc3.example", "port": 6667}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"id": 3})))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/admin/credentials/u-1/7"))
            .and(body_json(serde_json::json!({"realname": "Ada"})))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"nick": "ada", "session_action": "left_alone"}),
                ),
            )
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/admin/credentials/u-1/8"))
            .and(body_json(serde_json::json!({"password": rotated})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "nick": "ada",
                "session_action": "stopped",
                "session_error": "capacity_exceeded"
            })))
            .expect(1)
            .mount(&mock_server)
            .await;
        for (net, body) in [
            ("9", serde_json::json!({"session_action": "spawned"})),
            ("10", serde_json::json!({"session_action": "paused"})),
            ("11", serde_json::json!({"nick": "ada"})),
        ] {
            Mock::given(method("PATCH"))
                .and(path(format!("/admin/credentials/u-1/{net}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&mock_server)
                .await;
        }

        let client = GrappaClient::new(mock_server.uri());
        client
            .update_admin_server(
                "t",
                "7",
                "3",
                &serde_json::json!({"host": "irc3.example", "port": 6667}),
            )
            .await
            .expect("edit server");
        assert_eq!(
            client
                .update_admin_credential("t", "u-1", "7", &serde_json::json!({"realname": "Ada"}))
                .await
                .expect("cosmetic edit"),
            CredentialSessionOutcome::LeftAlone
        );
        assert_eq!(
            client
                .update_admin_credential("t", "u-1", "8", &serde_json::json!({"password": rotated}))
                .await
                .expect("password edit"),
            CredentialSessionOutcome::Stopped {
                session_error: "capacity_exceeded".into()
            }
        );
        for (net, expected) in [
            ("9", CredentialSessionOutcome::Spawned),
            ("10", CredentialSessionOutcome::Unknown("paused".into())),
            ("11", CredentialSessionOutcome::Missing),
        ] {
            assert_eq!(
                client
                    .update_admin_credential("t", "u-1", net, &serde_json::json!({"nick": "x"}))
                    .await
                    .expect("edit"),
                expected
            );
        }
    }

    #[tokio::test]
    async fn run_admin_reaper_parses_the_response() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/admin/reaper/run"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "swept_count": 3,
                "swept_at": "2026-09-19T10:00:00Z"
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let result = client
            .run_admin_reaper("abc123")
            .await
            .expect("run_admin_reaper");

        assert_eq!(result.swept_count, 3);
    }

    #[tokio::test]
    async fn set_admin_user_is_admin_sends_the_whitelisted_field() {
        let mock_server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/admin/users/42"))
            .and(body_json(serde_json::json!({"is_admin": true})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .set_admin_user_is_admin("abc123", "42", true)
            .await
            .expect("set_admin_user_is_admin");
    }

    #[tokio::test]
    async fn delete_admin_visitor_deletes_by_id() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/admin/visitors/abc"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .delete_admin_visitor("abc123", "abc")
            .await
            .expect("delete_admin_visitor");
    }

    #[tokio::test]
    async fn update_network_identity_sends_only_set_fields() {
        let mock_server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/networks/libera/identity"))
            .and(body_json(serde_json::json!({"nick": "vjt2"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let request = crate::profile::NetworkIdentityRequest {
            nick: Some("vjt2".to_string()),
            ..crate::profile::NetworkIdentityRequest::default()
        };
        client
            .update_network_identity("abc123", "libera", &request)
            .await
            .expect("update_network_identity");
    }

    #[tokio::test]
    async fn update_network_identity_reports_a_refusal_with_its_status() {
        let mock_server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/networks/libera/identity"))
            .respond_with(ResponseTemplate::new(422))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let err = client
            .update_network_identity(
                "abc123",
                "libera",
                &crate::profile::NetworkIdentityRequest::default(),
            )
            .await
            .expect_err("a refusal is an error");
        assert_eq!(err.status().map(|status| status.as_u16()), Some(422));
    }

    #[tokio::test]
    async fn update_network_identity_reports_a_connection_failure_without_status() {
        let client = GrappaClient::new("http://127.0.0.1:1".to_string());
        let err = client
            .update_network_identity(
                "abc123",
                "libera",
                &crate::profile::NetworkIdentityRequest::default(),
            )
            .await
            .expect_err("a connection failure is an error");
        assert!(err.status().is_none());
    }

    #[tokio::test]
    async fn update_network_profile_sends_only_set_fields() {
        let mock_server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/networks/libera/profile"))
            .and(header("authorization", "Bearer abc123"))
            .and(body_json(
                serde_json::json!({"gender": "female", "custom": ""}),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"gender": "female", "custom": null})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/networks/libera/profile"))
            .and(header("authorization", "Bearer invalid"))
            .respond_with(ResponseTemplate::new(422))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let request = crate::profile::NetworkProfileRequest {
            gender: Some("female".to_string()),
            custom: Some(String::new()),
            ..crate::profile::NetworkProfileRequest::default()
        };
        let credential = client
            .update_network_profile("abc123", "libera", &request)
            .await
            .expect("update_network_profile");
        assert_eq!(credential["gender"], "female");
        let err = client
            .update_network_profile("invalid", "libera", &request)
            .await
            .expect_err("422");
        assert_eq!(err.status(), Some(StatusCode::UNPROCESSABLE_ENTITY));
    }

    #[tokio::test]
    async fn upload_network_avatar_puts_multipart_and_returns_the_credential() {
        let mock_server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/networks/libera/avatar"))
            .and(header("authorization", "Bearer abc123"))
            .and(header_regex("content-type", "^multipart/form-data"))
            .and(body_string_contains("name=\"file\""))
            .and(body_string_contains("image/png"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "avatar_url": "https://irc.example/uploads/abcd.png"
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/networks/libera/avatar"))
            .and(header("authorization", "Bearer toolarge"))
            .respond_with(ResponseTemplate::new(413))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let credential = client
            .upload_network_avatar("abc123", "libera", "me.png", "image/png", vec![1, 2, 3])
            .await
            .expect("upload_network_avatar");
        assert_eq!(
            credential["avatar_url"],
            "https://irc.example/uploads/abcd.png"
        );
        let err = client
            .upload_network_avatar("toolarge", "libera", "me.png", "image/png", vec![1, 2, 3])
            .await
            .expect_err("413");
        assert_eq!(err.status(), Some(StatusCode::PAYLOAD_TOO_LARGE));
    }

    #[tokio::test]
    async fn delete_network_avatar_returns_the_credential() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/networks/libera/avatar"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"avatar_url": null})),
            )
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let credential = client
            .delete_network_avatar("abc123", "libera")
            .await
            .expect("delete_network_avatar");
        assert!(credential["avatar_url"].is_null());
    }

    #[tokio::test]
    async fn fetch_vhost_settings_parses_the_response() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/vhost"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "available": [
                    {"address": "1.2.3.4", "in_pool": true, "granted": true, "name": "eu-1"}
                ],
                "selection": []
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let view = client
            .fetch_vhost_settings("abc123")
            .await
            .expect("fetch_vhost_settings");
        assert_eq!(view.available.len(), 1);
    }

    #[tokio::test]
    async fn update_vhost_selection_sends_the_selection_list() {
        let mock_server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/vhost"))
            .and(body_json(serde_json::json!({"selection": ["1.2.3.4"]})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "available": [],
                "selection": ["1.2.3.4"]
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .update_vhost_selection("abc123", vec!["1.2.3.4".to_string()])
            .await
            .expect("update_vhost_selection");
    }

    #[tokio::test]
    async fn add_ignore_posts_the_mask() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/ignores"))
            .and(body_json(
                serde_json::json!({"mask": "*!*@spammer.example"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "masks": ["*!*@spammer.example"],
                "mask": "*!*@spammer.example",
                "outcome": "added"
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let response = client
            .add_ignore("abc123", "libera", "*!*@spammer.example", None)
            .await
            .expect("add_ignore");
        assert_eq!(response.outcome, "added");
        // An older server answers with masks only: they read as plain rules.
        assert_eq!(
            response.entries(),
            vec![IgnoreEntry {
                mask: "*!*@spammer.example".into(),
                text_pattern: None
            }]
        );
    }

    #[tokio::test]
    async fn fetch_ignores_keeps_two_rules_sharing_a_mask_apart() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/ignores"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "masks": ["relay!*@*", "relay!*@*", "*!*@spam"],
                "entries": [
                    {"mask": "relay!*@*", "text_pattern": "<A>*"},
                    {"mask": "relay!*@*", "text_pattern": "<B> says *"},
                    {"mask": "*!*@spam", "text_pattern": null}
                ]
            })))
            .mount(&mock_server)
            .await;

        let entries = GrappaClient::new(mock_server.uri())
            .fetch_ignores("tok", "libera")
            .await
            .expect("ignores");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].text_pattern.as_deref(), Some("<A>*"));
        assert_eq!(entries[1].text_pattern.as_deref(), Some("<B> says *"));
        assert_eq!(entries[2].text_pattern, None);
    }

    #[tokio::test]
    async fn fetch_ignores_falls_back_to_masks_on_an_older_server() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/ignores"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"masks": ["*!*@spam"]})),
            )
            .mount(&mock_server)
            .await;

        let entries = GrappaClient::new(mock_server.uri())
            .fetch_ignores("tok", "libera")
            .await
            .expect("ignores");
        assert_eq!(
            entries,
            vec![IgnoreEntry {
                mask: "*!*@spam".into(),
                text_pattern: None
            }]
        );
    }

    #[tokio::test]
    async fn add_ignore_posts_the_pair_and_reads_invalid_text_pattern() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/ignores"))
            .and(body_json(
                serde_json::json!({"mask": "relay!*@*", "text_pattern": "<A>*"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "masks": ["relay!*@*"],
                "entries": [{"mask": "relay!*@*", "text_pattern": "<A>*"}],
                "mask": "relay!*@*",
                "text_pattern": "<A>*",
                "outcome": "added"
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/ignores"))
            .and(body_json(
                serde_json::json!({"mask": "relay!*@*", "text_pattern": "  "}),
            ))
            .respond_with(
                ResponseTemplate::new(422)
                    .set_body_json(serde_json::json!({"error": "invalid_text_pattern"})),
            )
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());

        let added = client
            .add_ignore("tok", "libera", "relay!*@*", Some("<A>*"))
            .await
            .expect("add");
        assert_eq!(added.text_pattern.as_deref(), Some("<A>*"));

        let refused = client
            .add_ignore("tok", "libera", "relay!*@*", Some("  "))
            .await
            .unwrap_err();
        assert_eq!(refused.status(), Some(StatusCode::UNPROCESSABLE_ENTITY));
        assert_eq!(refused.code(), Some("invalid_text_pattern"));
    }

    #[tokio::test]
    async fn remove_ignore_sends_the_pattern_as_an_encoded_query() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/networks/libera/ignores/relay!*@*"))
            .and(query_param("text_pattern", "<B> says *"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "masks": [],
                "entries": [],
                "mask": "relay!*@*",
                "text_pattern": "<B> says *",
                "outcome": "removed"
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        GrappaClient::new(mock_server.uri())
            .remove_ignore("tok", "libera", "relay!*@*", Some("<B> says *"))
            .await
            .expect("remove");
    }

    #[tokio::test]
    async fn remove_ignore_without_a_pattern_sends_no_query() {
        let mock_server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/networks/libera/ignores/*!*@spam"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "masks": [],
                "mask": "*!*@spam",
                "outcome": "removed"
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        GrappaClient::new(mock_server.uri())
            .remove_ignore("tok", "libera", "*!*@spam", None)
            .await
            .expect("remove");
        let requests = mock_server.received_requests().await.expect("requests");
        assert_eq!(requests[0].url.query(), None);
    }

    #[tokio::test]
    async fn fetch_aliases_unwraps_the_map() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/aliases"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "aliases": {"hi": "PRIVMSG $1 :hello!"}
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let aliases = client.fetch_aliases("abc123").await.expect("fetch_aliases");
        assert_eq!(aliases.get("hi"), Some(&"PRIVMSG $1 :hello!".to_string()));
    }

    #[tokio::test]
    async fn fetch_perform_parses_the_response() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/perform"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "perform_list": "MODE $me +i",
                "oper_pass_set": false
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let view = client
            .fetch_perform("abc123", "libera")
            .await
            .expect("fetch_perform");
        assert_eq!(view.perform_list, Some("MODE $me +i".to_string()));
    }

    #[tokio::test]
    async fn add_notify_nicks_posts_to_the_network_scoped_path() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/notify"))
            .and(body_json(serde_json::json!({"nicks": ["vjt"]})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .add_notify_nicks("abc123", "libera", vec!["vjt".to_string()])
            .await
            .expect("add_notify_nicks");
    }
    #[tokio::test]
    async fn fetch_directory_sends_sort_query_and_cursor() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/directory"))
            .and(query_param("sort", "name"))
            .and(query_param("q", "rust"))
            .and(query_param("cursor", "c2"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "entries": [{"name": "#rust", "topic": null, "user_count": 9, "featured": false}],
                "next_cursor": null,
                "total": 1,
                "captured_at": null,
                "status": "loading"
            })))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let page = client
            .fetch_directory("abc123", "libera", "name", "rust", Some("c2"))
            .await
            .expect("fetch_directory");
        assert_eq!(page.entries[0].name, "#rust");
        assert_eq!(page.status, "loading");
    }

    #[tokio::test]
    async fn dcc_offer_answers_use_the_offer_path() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/dcc_offers/off-1/accept"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({"ok": true})))
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/networks/libera/dcc_offers/off-2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/networks/libera/dcc_offers/gone"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .accept_dcc_offer("abc123", "libera", "off-1")
            .await
            .expect("accept_dcc_offer");
        client
            .refuse_dcc_offer("abc123", "libera", "off-2")
            .await
            .expect("refuse_dcc_offer");
        let err = client
            .refuse_dcc_offer("abc123", "libera", "gone")
            .await
            .expect_err("404");
        assert_eq!(err.status(), Some(StatusCode::NOT_FOUND));
    }

    #[tokio::test]
    async fn archive_list_and_delete_encode_the_target() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/archive"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "archive": [{"target": "#old", "kind": "channel", "last_activity": 1790000000000_i64}]
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/networks/libera/archive/%23old"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let entries = client
            .fetch_archive("abc123", "libera")
            .await
            .expect("fetch_archive");
        assert_eq!(entries[0].target, "#old");
        client
            .delete_archive_target("abc123", "libera", "#old")
            .await
            .expect("delete_archive_target");
    }

    #[tokio::test]
    async fn notification_prefs_read_wrapped_and_write_bare() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/notification-prefs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "notification_prefs": {"channel_mentions": true, "muted_targets": {}}
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/notification-prefs"))
            .and(body_json(
                serde_json::json!({"channel_mentions": false, "muted_targets": {}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let mut prefs = client
            .fetch_notification_prefs("t")
            .await
            .expect("notification prefs");
        assert_eq!(prefs["channel_mentions"], serde_json::json!(true));
        prefs.insert("channel_mentions".to_string(), Value::Bool(false));
        client
            .set_notification_prefs("t", &prefs)
            .await
            .expect("save");
    }

    #[tokio::test]
    async fn server_files_stay_on_the_server() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/avatars/bob.png"))
            .and(header("authorization", "Bearer t"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/png")
                    .set_body_bytes(vec![1, 2, 3]),
            )
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let (bytes, content_type, cut) = client
            .fetch_server_file("t", "/avatars/bob.png", 1024, false)
            .await
            .expect("path");
        assert_eq!(bytes, vec![1, 2, 3]);
        assert_eq!(content_type.as_deref(), Some("image/png"));
        assert!(!cut);
        let same_server = format!("{}/avatars/bob.png", mock_server.uri());
        assert!(client
            .fetch_server_file("t", &same_server, 1024, false)
            .await
            .is_ok());
        assert!(client
            .fetch_server_file("t", "https://elsewhere.example/a.png", 1024, false)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn server_files_obey_the_byte_limit() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/files/ten"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![7u8; 10]))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let below = client.fetch_server_file("t", "/files/ten", 11, false).await;
        assert_eq!(below.expect("below the limit").0.len(), 10);
        let at = client.fetch_server_file("t", "/files/ten", 10, false).await;
        assert_eq!(at.expect("at the limit").0.len(), 10);
        let above = client.fetch_server_file("t", "/files/ten", 9, false).await;
        assert!(matches!(
            above,
            Err(GrappaClientError::TooLarge { limit: 9 })
        ));
        let (bytes, _, cut) = client
            .fetch_server_file("t", "/files/ten", 9, true)
            .await
            .expect("cut text");
        assert_eq!(bytes.len(), 9);
        assert!(cut);
    }

    #[tokio::test]
    async fn theme_endpoints_use_the_documented_paths() {
        let mock_server = MockServer::start().await;
        let theme = serde_json::json!({
            "id": 7, "name": "irssi-dark", "author": "system", "built_in": true,
            "payload": {"colors": {}, "font_family": "mono-default"}
        });
        Mock::given(method("GET"))
            .and(path("/themes"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"themes": [theme]})),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/theme"))
            .and(body_json(serde_json::json!({"light": 7, "dark": null})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"light": theme, "dark": null})),
            )
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let themes = client.fetch_themes("abc123").await.expect("fetch_themes");
        assert_eq!(themes[0].name, "irssi-dark");
        let pair = client
            .set_active_theme("abc123", 7, None)
            .await
            .expect("set_active_theme");
        assert_eq!(pair.light.map(|theme| theme.id), Some(7));
    }

    #[tokio::test]
    async fn slash_command_endpoints_send_the_documented_bodies() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/channels"))
            .and(body_json(
                serde_json::json!({ "name": "#a,#b", "key": "k" }),
            ))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({"ok": true})))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/channels/%23rust/topic"))
            .and(body_json(serde_json::json!({ "body": "new topic" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/nick"))
            .and(body_json(serde_json::json!({ "nick": "neo" })))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/networks/libera"))
            .and(body_json(
                serde_json::json!({ "connection_state": "parked", "reason": "bye" }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .join_channel("t", "libera", "#a,#b", Some("k"))
            .await
            .expect("join");
        client
            .set_topic("t", "libera", "#rust", "new topic")
            .await
            .expect("topic");
        client
            .change_nick("t", "libera", "neo")
            .await
            .expect("nick");
        client
            .set_connection_state("t", "libera", "parked", Some("bye"))
            .await
            .expect("park");
    }

    #[tokio::test]
    async fn upload_prefs_round_trip() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/me/settings/upload-ttl-seconds"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "upload_ttl_seconds": null })),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/upload-ttl-seconds"))
            .and(body_json(serde_json::json!({ "upload_ttl_seconds": 3600 })))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "upload_ttl_seconds": 3600 })),
            )
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/me/settings/upload-confirm-enabled"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "upload_confirm_enabled": true })),
            )
            .mount(&mock_server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/me/settings/upload-confirm-enabled"))
            .and(body_json(
                serde_json::json!({ "upload_confirm_enabled": false }),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "upload_confirm_enabled": false })),
            )
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        assert_eq!(client.fetch_upload_ttl("t").await.expect("ttl"), None);
        client
            .set_upload_ttl("t", Some(3600))
            .await
            .expect("set ttl");
        assert!(client.fetch_upload_confirm("t").await.expect("confirm"));
        client
            .set_upload_confirm("t", false)
            .await
            .expect("set confirm");
    }

    #[tokio::test]
    async fn upload_prefs_reject_a_response_without_a_valid_value() {
        for body in [
            serde_json::json!({}),
            serde_json::json!({ "upload_ttl_seconds": "3600", "upload_confirm_enabled": null }),
        ] {
            let mock_server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&mock_server)
                .await;
            let client = GrappaClient::new(mock_server.uri());
            assert!(client.fetch_upload_ttl("t").await.is_err());
            assert!(client.fetch_upload_confirm("t").await.is_err());
        }
    }

    #[tokio::test]
    async fn set_read_cursor_posts_the_message_id() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/channels/%23rust/read-cursor"))
            .and(body_json(serde_json::json!({ "message_id": 42 })))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "last_read_message_id": 42 })),
            )
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let cursor = client
            .set_read_cursor("t", "libera", "#rust", 42)
            .await
            .expect("read cursor");
        assert_eq!(cursor, Some(42));
    }

    async fn read_cursor_reply(reply: ResponseTemplate) -> Result<Option<i64>, GrappaClientError> {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/channels/%23rust/read-cursor"))
            .respond_with(reply)
            .expect(1)
            .mount(&mock_server)
            .await;

        GrappaClient::new(mock_server.uri())
            .set_read_cursor("t", "libera", "#rust", 42)
            .await
    }

    #[tokio::test]
    async fn set_read_cursor_does_not_invent_a_missing_cursor() {
        for body in [
            serde_json::json!({}),
            serde_json::json!({ "last_read_message_id": null }),
            serde_json::json!({ "last_read_message_id": "42" }),
        ] {
            let reply = ResponseTemplate::new(200).set_body_json(body);
            assert_eq!(read_cursor_reply(reply).await.expect("reply"), None);
        }
    }

    #[tokio::test]
    async fn set_read_cursor_rejects_an_empty_body() {
        assert!(read_cursor_reply(ResponseTemplate::new(200)).await.is_err());
    }

    #[tokio::test]
    async fn set_read_cursor_returns_a_lower_cursor_unchanged() {
        let reply = ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({ "last_read_message_id": 7 }));
        assert_eq!(read_cursor_reply(reply).await.expect("reply"), Some(7));
    }

    #[tokio::test]
    async fn set_read_cursor_keeps_the_no_query_window_code() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/channels/alice/read-cursor"))
            .respond_with(
                ResponseTemplate::new(422)
                    .set_body_json(serde_json::json!({ "error": "no_query_window" })),
            )
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let err = client
            .set_read_cursor("t", "libera", "alice", 42)
            .await
            .expect_err("rejected");
        assert_eq!(err.status(), Some(StatusCode::UNPROCESSABLE_ENTITY));
        assert_eq!(err.code(), Some("no_query_window"));
    }

    #[tokio::test]
    async fn upload_file_posts_multipart_to_api_uploads() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/uploads"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "slug": "abcd",
                "url": "https://irc.example/uploads/abcd.png",
                "expires_at": "2026-09-25T10:00:00Z"
            })))
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/uploads"))
            .and(header("authorization", "Bearer toolarge"))
            .respond_with(ResponseTemplate::new(413))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let uploaded = client
            .upload_file("abc123", "cat.png", "image/png", vec![1, 2, 3], None)
            .await
            .expect("upload_file");
        assert_eq!(uploaded.url, "https://irc.example/uploads/abcd.png");
        let err = client
            .upload_file(
                "toolarge",
                "cat.png",
                "image/png",
                vec![1, 2, 3],
                Some(3600),
            )
            .await
            .expect_err("413");
        assert_eq!(err.status(), Some(StatusCode::PAYLOAD_TOO_LARGE));
    }

    #[tokio::test]
    async fn upload_file_sends_a_rejected_file_only_once() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/uploads"))
            .respond_with(ResponseTemplate::new(413))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let err = client
            .upload_file("t", "clip.mp4", "video/mp4", vec![0; 16], None)
            .await
            .expect_err("413");
        assert_eq!(err.status(), Some(StatusCode::PAYLOAD_TOO_LARGE));
        // The mock server checks on drop that it got exactly one request.
    }

    #[tokio::test]
    async fn encrypted_upload_sends_only_ciphertext_with_a_neutral_part() {
        use crate::e2e_file::seal;
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/uploads/encrypted"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "slug": "abcd",
                "url": "https://irc.example/uploads/abcd",
                "expires_at": "2026-09-25T10:00:00Z"
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let plain = b"plain-marker-bytes-of-a-private-file".to_vec();
        let sealed = seal(&plain).expect("seal");
        let client = GrappaClient::new(mock_server.uri());
        let uploaded = client
            .upload_encrypted_file("abc123", sealed.ciphertext.clone(), Some(3600))
            .await
            .expect("encrypted upload");
        assert_eq!(uploaded.url, "https://irc.example/uploads/abcd");
        let requests = mock_server.received_requests().await.expect("requests");
        let body = &requests[0].body;
        let has = |needle: &[u8]| body.windows(needle.len()).any(|w| w == needle);
        assert!(has(&sealed.ciphertext));
        assert!(!has(&plain));
        assert!(has(b"application/octet-stream"));
        assert!(has(b"filename=\"blob\""));
    }

    #[tokio::test]
    async fn encrypted_upload_failure_is_final_and_names_the_status() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/uploads/encrypted"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&mock_server)
            .await;
        // The plain door must never see a request from this call.
        Mock::given(method("POST"))
            .and(path("/api/uploads"))
            .respond_with(ResponseTemplate::new(201))
            .expect(0)
            .mount(&mock_server)
            .await;
        let client = GrappaClient::new(mock_server.uri());
        let err = client
            .upload_encrypted_file("t", vec![0; 32], None)
            .await
            .expect_err("404");
        assert_eq!(err.status(), Some(StatusCode::NOT_FOUND));
    }

    #[tokio::test]
    async fn encrypted_download_checks_length_and_sends_no_token() {
        use crate::e2e_file::{seal, FileDescriptor};
        use crate::upload::UploadCategory;
        let mock_server = MockServer::start().await;
        let plain = b"hello encrypted world".to_vec();
        let sealed = seal(&plain).expect("seal");
        Mock::given(method("GET"))
            .and(path("/uploads/good"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(sealed.ciphertext.clone()))
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/uploads/long"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0u8; 500]))
            .mount(&mock_server)
            .await;
        let make = |slug: &str| {
            FileDescriptor::for_sealed(
                &sealed,
                &format!("{}/uploads/{slug}", mock_server.uri()),
                "2099-01-01T00:00:00Z",
                ("a.txt", "text/plain", UploadCategory::Document),
            )
            .validate(&mock_server.uri(), 1_000)
            .expect("valid")
        };
        let client = GrappaClient::new(mock_server.uri());
        let bytes = client
            .fetch_encrypted_file(&make("good"))
            .await
            .expect("download");
        assert_eq!(make("good").open(&bytes).expect("open"), plain);
        let err = client
            .fetch_encrypted_file(&make("long"))
            .await
            .expect_err("wrong length");
        assert!(matches!(err, GrappaClientError::TooLarge { .. }));
        let requests = mock_server.received_requests().await.expect("requests");
        assert!(requests
            .iter()
            .all(|request| !request.headers.contains_key("authorization")));
    }

    #[test]
    fn a_buffer_that_grows_by_chunks_never_gets_more_room_than_the_limit() {
        const LIMIT: usize = 64 * 1024 + 16;
        let mut bytes = Vec::new();
        for _ in 0..64 {
            assert!(append_within(&mut bytes, &[1; 1024], LIMIT));
            assert!(bytes.capacity() <= LIMIT);
        }
        assert!(!append_within(&mut bytes, &[1; 17], LIMIT));
        assert!(append_within(&mut bytes, &[1; 16], LIMIT));
        assert_eq!(bytes.len(), LIMIT);
        assert_eq!(bytes.capacity(), LIMIT);
        assert!(!append_within(&mut bytes, &[1], LIMIT));
        assert!(append_within(&mut bytes, &[], LIMIT));
    }

    #[tokio::test]
    async fn encrypted_download_without_a_declared_length_keeps_a_bounded_buffer() {
        use crate::e2e_file::{seal, FileDescriptor};
        use crate::upload::UploadCategory;
        use std::io::{Read, Write};
        let plain = vec![7u8; 100_000];
        let sealed = seal(&plain).expect("seal");
        let body = sealed.ciphertext.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("address"));
        // The mock server always declares a length, so this one is by hand.
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = Vec::new();
            let mut part = [0u8; 1024];
            while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                let read = stream.read(&mut part).expect("request");
                assert_ne!(read, 0, "request cut");
                request.extend_from_slice(&part[..read]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .expect("head");
            for chunk in body.chunks(1024) {
                write!(stream, "{:x}\r\n", chunk.len()).expect("chunk size");
                stream.write_all(chunk).expect("chunk");
                stream.write_all(b"\r\n").expect("chunk end");
            }
            stream.write_all(b"0\r\n\r\n").expect("end");
        });
        let valid = FileDescriptor::for_sealed(
            &sealed,
            &format!("{base}/uploads/chunked"),
            "2099-01-01T00:00:00Z",
            ("a.txt", "text/plain", UploadCategory::Document),
        )
        .validate(&base, 1_000)
        .expect("valid");
        let bytes = GrappaClient::new(base)
            .fetch_encrypted_file(&valid)
            .await
            .expect("download");
        server.join().expect("server");
        assert_eq!(bytes.capacity(), sealed.ciphertext.len());
        assert_eq!(valid.open(&bytes).expect("open"), plain);
    }

    #[tokio::test]
    async fn encrypted_download_refuses_a_redirect_to_another_origin_before_it_goes_out() {
        use crate::e2e_file::{seal, FileDescriptor};
        use crate::upload::UploadCategory;
        let other = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0u8; 26]))
            .expect(0)
            .mount(&other)
            .await;
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/uploads/moved"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/uploads/moved", other.uri())),
            )
            .mount(&mock_server)
            .await;
        let sealed = seal(b"0123456789").expect("seal");
        let valid = FileDescriptor::for_sealed(
            &sealed,
            &format!("{}/uploads/moved", mock_server.uri()),
            "2099-01-01T00:00:00Z",
            ("a.txt", "text/plain", UploadCategory::Document),
        )
        .validate(&mock_server.uri(), 1_000)
        .expect("valid");
        let client = GrappaClient::new(mock_server.uri());
        client
            .fetch_encrypted_file(&valid)
            .await
            .expect_err("cross-origin redirect");
        // The mock server of the other origin checks on drop that it got no
        // request.
        assert!(other
            .received_requests()
            .await
            .expect("requests")
            .is_empty());
    }

    #[test]
    fn upload_timeout_grows_with_the_file_size() {
        const MIB: usize = 1024 * 1024;
        assert_eq!(upload_timeout(0), UPLOAD_TIMEOUT);
        assert_eq!(upload_timeout(128 * MIB), UPLOAD_TIMEOUT);
        assert_eq!(upload_timeout(500 * MIB), Duration::from_secs(1000));
        assert!(upload_timeout(2048 * MIB) > upload_timeout(500 * MIB));
    }

    #[tokio::test]
    async fn fetch_messages_before_sends_the_cursor() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/channels/%23rust/messages"))
            .and(query_param("before", "120"))
            .and(query_param("limit", "100"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!([{ "id": 119 }])),
            )
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let rows = client
            .fetch_messages_before("t", "libera", "#rust", 120, 100)
            .await
            .expect("older page");
        assert_eq!(rows.len(), 1);
    }

    #[tokio::test]
    async fn fetch_messages_by_time_sends_one_time_cursor_in_milliseconds() {
        use wiremock::matchers::query_param_is_missing;

        let cases = [
            (HistoryTimeCursor::Before(1_791_712_800_000), "before_time"),
            (HistoryTimeCursor::After(0), "after_time"),
            (HistoryTimeCursor::Around(i64::MAX), "around_time"),
        ];
        for (cursor, name) in cases {
            let (_, millis) = cursor.query_pair();
            let mock_server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/networks/libera/channels/%23rust/messages"))
                .and(query_param(name, millis.to_string()))
                .and(query_param("limit", "50"))
                .and(query_param_is_missing("before"))
                .and(query_param_is_missing("after"))
                .and(query_param_is_missing("around"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(serde_json::json!([{ "id": 7 }])),
                )
                .expect(1)
                .mount(&mock_server)
                .await;

            let client = GrappaClient::new(mock_server.uri());
            let rows = client
                .fetch_messages_by_time("t", "libera", "#rust", cursor, 50, Some(40))
                .await
                .expect(name);
            assert_eq!(rows.len(), 1, "{name}");
        }
    }

    #[tokio::test]
    async fn fetch_messages_by_time_refuses_without_sending_a_request() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .expect(0)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        // A server below 40 would answer with the latest page, so the id
        // cursors stay in use there; an unknown version counts as older.
        for version in [None, Some(39)] {
            let err = client
                .fetch_messages_by_time(
                    "t",
                    "libera",
                    "#rust",
                    HistoryTimeCursor::Before(1),
                    50,
                    version,
                )
                .await
                .expect_err("older server");
            assert!(matches!(err, GrappaClientError::InvalidUrl(_)));
        }
        // A negative bound is a 400 on the server, so it is not sent.
        let err = client
            .fetch_messages_by_time(
                "t",
                "libera",
                "#rust",
                HistoryTimeCursor::After(-1),
                50,
                Some(40),
            )
            .await
            .expect_err("negative bound");
        assert!(matches!(err, GrappaClientError::InvalidUrl(_)));
    }

    #[tokio::test]
    async fn fetch_messages_around_sends_the_cursor() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/channels/%23rust/messages"))
            .and(query_param("around", "120"))
            .and(query_param("limit", "50"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!([{ "id": 120 }])),
            )
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let rows = client
            .fetch_messages_around("t", "libera", "#rust", 120, 50)
            .await
            .expect("page around the message");
        assert_eq!(rows.len(), 1);
    }

    #[tokio::test]
    async fn fetch_messages_count_sends_the_anchor_and_cap() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/channels/%23rust/messages/count"))
            .and(query_param("after", "812"))
            .and(query_param("cap", "201"))
            .and(header("authorization", "Bearer abc123"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"count": 42})),
            )
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let count = client
            .fetch_messages_count("abc123", "libera", "#rust", 812, Some(201))
            .await
            .expect("gap probe");
        assert_eq!(count, 42);
    }

    #[tokio::test]
    async fn fetch_messages_count_reads_count_from_a_three_key_body() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/channels/vjt/messages/count"))
            .and(query_param("after", "7"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"count": 3, "messages": 2, "events": 1})),
            )
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let count = client
            .fetch_messages_count("t", "libera", "vjt", 7, None)
            .await
            .expect("uncapped gap probe");
        assert_eq!(count, 3);
    }

    #[tokio::test]
    async fn fetch_messages_count_reports_a_missing_route() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/networks/libera/channels/%23rust/messages/count"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        let err = client
            .fetch_messages_count("t", "libera", "#rust", 1, Some(201))
            .await
            .expect_err("404");
        assert_eq!(err.status(), Some(StatusCode::NOT_FOUND));
    }

    #[tokio::test]
    async fn refresh_directory_accepts_202() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/networks/libera/directory/refresh"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({})))
            .mount(&mock_server)
            .await;

        let client = GrappaClient::new(mock_server.uri());
        client
            .refresh_directory("abc123", "libera")
            .await
            .expect("refresh_directory");
    }
}
