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

//! Grappa wire protocol compatibility contract.
//!
//! See `docs/protocol-notes.md` §3 for the full rationale. Two rules drive
//! everything here: compare `protocol_version` with `>=`, never `==`; and
//! never fail to parse a message just because it carries a field or event
//! kind we don't recognize yet.

use serde::{Deserialize, Serialize};

/// The lowest Grappa `protocol_version` this build of Cordiale can talk to.
///
/// Cordiale doesn't rely on any field the server only started sending at a
/// later version, so this starts at the protocol's own floor. Raise it only
/// when Cordiale starts requiring a field a server below some version might
/// not send — and record the `protocol_version` that introduced it (see
/// `docs/protocol-notes.md` §7).
pub const MIN_SUPPORTED_PROTOCOL_VERSION: u32 = 1;

/// The Grappa `protocol_version` Cordiale declares as `client_proto` on the
/// WebSocket upgrade.
///
/// Not the same as `MIN_SUPPORTED_PROTOCOL_VERSION`: that is the oldest
/// server this build can talk to, this is the protocol revision this build
/// was last checked against (by reading the server source). Bump it only
/// after re-checking the wire contract at the newer version. It must stay a
/// plain integer: the server silently discards a value it can't read as one
/// and still accepts the connect.
///
/// 35 adds `id` and `dm_with` to the rows of `mentions_bundle` (Cordiale
/// reads `dm_with` to find a mention's window and `id` to land on it); 36 adds `dm_with` to every
/// scrollback row; 37 removes `dm_conversation_id` from scrollback rows and
/// `query_windows_list` entries, and a nick change moves nothing server-side
/// any more (a renamed peer's next message opens a new window). Last
/// re-checked against the Grappa source at tag `v1.5.12`, the first release
/// that speaks 37.
///
/// 38 to 41 add the ban mask form, the auto-away site default, the time
/// cursors and the `truncated` mark of the away bundle; 42 to 50 add the
/// end-to-end encrypted queries (relay, offline queue, key bundle, pacer and
/// `expires_at`, network name, pairing, devices, copies to other devices),
/// explicit encrypted-chat consent (53), and `no_such_nick` (54). Protocol 51
/// also restarts the live session after an admin credential edit. Protocol 55
/// adds the pairing offer: `curve` on `POST /e2e/pairings`, the
/// `e2e_pairing_offered` event and `GET /e2e/pairings/offer`. Protocols 56 to
/// 58 add only fields and an upload route that this client does not need.
/// Protocol 59 adds the `e2e_incoming` and `e2e_incoming_lost` events. The
/// server sends them only to a client that declares 59. Protocol 60 adds
/// nothing this client reads. Protocol 61 adds the command-count route that
/// this client does not use. Protocol 62 adds the channel send door and the
/// address fields of `whois_bundle`, which this client ignores. Protocol 63
/// adds `channel` on `e2e_message` rows. Protocol 64 adds the `keep_nick`
/// setting and its `keep_nick_changed` event, which this client ignores.
/// Protocol 65 makes a DM read cursor need its query window (`422
/// no_query_window`). Protocol 66 adds `meta.member_modes` on live `mode`
/// events. Protocol 67 changes generated protocol views and error token names,
/// not the JSON wire data. Protocol 68 refuses an IRC write with
/// `not_registered` while the network has not registered the session; this
/// client shows that the network is still connecting. Protocol 69 adds the
/// account language (`display_prefs.language`). Protocol 70 adds
/// `connection_state_code` and `connection_state_detail` on network rows, and
/// `meta.event` on DCC result rows and a code in `meta.link_failure` of a
/// `$server` row. It also adds a code to Web Push payloads, which this client
/// does not read. This client uses the highest Grappa protocol version it
/// implements and tests.
pub const CLIENT_PROTOCOL_VERSION: u32 = 70;

/// The first Grappa `protocol_version` that sends `meta.member_modes` on a
/// `mode` event. From this version the field is the only source of member
/// prefix changes.
pub const MEMBER_MODES_MIN_PROTOCOL_VERSION: u32 = 66;

/// Whether a server that announced `protocol_version` sends
/// `meta.member_modes`. An unknown version (`None`) counts as no: the client
/// keeps the `PREFIX` and `CHANMODES` walker.
pub fn sends_member_modes(protocol_version: Option<u32>) -> bool {
    protocol_version.is_some_and(|version| version >= MEMBER_MODES_MIN_PROTOCOL_VERSION)
}

/// The first Grappa `protocol_version` that reads the `before_time`,
/// `after_time` and `around_time` history cursors. An older server ignores
/// them and answers with the latest page, so a client must not send them
/// there.
pub const TIME_CURSOR_MIN_PROTOCOL_VERSION: u32 = 40;

/// Whether a server that announced `protocol_version` reads the time
/// cursors. An unknown version (`None`) counts as no: keep the id cursors.
pub fn supports_time_cursors(protocol_version: Option<u32>) -> bool {
    protocol_version.is_some_and(|version| version >= TIME_CURSOR_MIN_PROTOCOL_VERSION)
}

/// The first Grappa `protocol_version` that restarts a live session after a
/// credential edit. An older server only stops the session and replies
/// `session_action: "stopped"` without a restart attempt.
pub const CREDENTIAL_RESTART_MIN_PROTOCOL_VERSION: u32 = 51;

/// Whether a server that announced `protocol_version` restarts credential
/// sessions. An unknown version (`None`) counts as no.
pub fn restarts_credential_sessions(protocol_version: Option<u32>) -> bool {
    protocol_version.is_some_and(|version| version >= CREDENTIAL_RESTART_MIN_PROTOCOL_VERSION)
}

/// The first Grappa `protocol_version` that stores `display_prefs.language`.
pub const ACCOUNT_LANGUAGE_MIN_PROTOCOL_VERSION: u32 = 69;

/// Whether a server that announced `protocol_version` stores the account
/// language. An unknown version (`None`) counts as no.
pub fn stores_account_language(protocol_version: Option<u32>) -> bool {
    protocol_version.is_some_and(|version| version >= ACCOUNT_LANGUAGE_MIN_PROTOCOL_VERSION)
}

/// The bootstrap compatibility fields from `GET /api/config`, and echoed
/// again in the WebSocket user-topic join response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerCompatibility {
    /// What the server speaks right now.
    pub protocol_version: u32,
    /// The floor the server enforces on `client_proto` during the WS
    /// handshake; unrelated to what Cordiale itself requires.
    pub min_protocol_version: u32,
}

impl ServerCompatibility {
    /// Whether this build of Cordiale can understand what the server emits.
    ///
    /// Deliberately ignores `min_protocol_version`: that field constrains
    /// what a *client* must declare over the wire, not whether Cordiale can
    /// parse the server's current shape.
    pub fn supported_by_cordiale(&self) -> bool {
        self.protocol_version >= MIN_SUPPORTED_PROTOCOL_VERSION
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_protocol_version_is_supported() {
        let compat = ServerCompatibility {
            protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
            min_protocol_version: 1,
        };
        assert!(compat.supported_by_cordiale());
    }

    #[test]
    fn newer_protocol_version_is_still_supported() {
        let compat = ServerCompatibility {
            protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION + 25,
            min_protocol_version: 1,
        };
        assert!(compat.supported_by_cordiale());
    }

    #[test]
    fn member_modes_need_a_server_at_version_66_or_newer() {
        assert!(!sends_member_modes(None));
        assert!(!sends_member_modes(Some(65)));
        assert!(sends_member_modes(Some(66)));
        assert!(sends_member_modes(Some(67)));
    }

    #[test]
    fn client_declares_protocol_70_with_the_channel_rows() {
        use crate::e2e_protocol::{
            channel_allowed, channel_door_allowed, PairingOperation, CHANNEL_DOOR_MIN_PROTOCOL,
            CHANNEL_MIN_PROTOCOL, PAIRING_OFFER_MIN_PROTOCOL,
        };
        assert_eq!(CLIENT_PROTOCOL_VERSION, 70);
        assert!(stores_account_language(Some(CLIENT_PROTOCOL_VERSION)));
        assert_eq!(CHANNEL_DOOR_MIN_PROTOCOL, 62);
        assert_eq!(CHANNEL_MIN_PROTOCOL, 63);
        assert!(channel_allowed(Some(CLIENT_PROTOCOL_VERSION)));
        assert!(channel_door_allowed(Some(CHANNEL_DOOR_MIN_PROTOCOL)));
        assert!(!channel_door_allowed(Some(CHANNEL_DOOR_MIN_PROTOCOL - 1)));
        assert!(!channel_allowed(Some(CHANNEL_MIN_PROTOCOL - 1)));
        assert!(!channel_allowed(None));
        assert_eq!(MIN_SUPPORTED_PROTOCOL_VERSION, 1);
        assert_eq!(PAIRING_OFFER_MIN_PROTOCOL, 55);
        assert!(PairingOperation::Offer.available(Some(CLIENT_PROTOCOL_VERSION)));
        assert!(PairingOperation::Offer.available(Some(PAIRING_OFFER_MIN_PROTOCOL)));
        assert!(!PairingOperation::Offer.available(Some(PAIRING_OFFER_MIN_PROTOCOL - 1)));
    }

    #[test]
    fn time_cursors_need_a_server_at_version_40_or_newer() {
        assert!(!supports_time_cursors(None));
        assert!(!supports_time_cursors(Some(39)));
        assert!(supports_time_cursors(Some(40)));
        assert!(supports_time_cursors(Some(46)));
    }

    #[test]
    fn credential_restart_needs_a_server_at_version_51_or_newer() {
        assert!(!restarts_credential_sessions(None));
        assert!(!restarts_credential_sessions(Some(50)));
        assert!(restarts_credential_sessions(Some(51)));
    }

    #[test]
    fn older_protocol_version_is_not_supported() {
        let compat = ServerCompatibility {
            protocol_version: 0,
            min_protocol_version: 0,
        };
        assert!(!compat.supported_by_cordiale());
    }
}
