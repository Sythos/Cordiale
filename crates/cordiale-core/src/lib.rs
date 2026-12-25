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

//! Shared core of Cordiale.
//!
//! This crate hosts the domain model, the Grappa protocol, persistence and
//! network services. The GUI depends on the core, never the other way
//! around.

#![forbid(unsafe_code)]

/// Initial client version, distinct from the Grappa protocol version.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Build ID baked in by `build.rs` from the packaging workflows' `BUILD_ID`
/// (the GitHub Actions run ID), `"0"` for builds made outside them.
pub const BUILD_ID: &str = env!("CORDIALE_BUILD_ID");

/// User-Agent for every request to Grappa (REST and the WebSocket
/// handshake), so the bouncer can tell which client and exact build opened
/// a session: `Cordiale/<major.minor.patch>.<build ID>` (issue #102).
pub const GRAPPA_USER_AGENT: &str = concat!(
    "Cordiale/",
    env!("CARGO_PKG_VERSION"),
    ".",
    env!("CORDIALE_BUILD_ID")
);

/// User-Agent for requests to third-party hosts (radio feeds, link
/// previews): the plain version, without the build ID Grappa gets.
pub const EXTERNAL_USER_AGENT: &str = concat!("Cordiale/", env!("CARGO_PKG_VERSION"));

pub mod admin;
pub mod backoff;
pub mod ban;
pub mod bootstrap;
pub mod channel_mentions;
pub mod cleartext;
pub mod client;
pub mod credentials;
pub mod diagnostics;
pub mod domain;
pub mod e2e_account;
pub mod e2e_channel;
pub mod e2e_device;
pub mod e2e_device_routes;
pub mod e2e_engine;
pub mod e2e_file;
pub mod e2e_identity_routes;
pub mod e2e_list_migration;
pub mod e2e_manage;
pub mod e2e_pacing;
pub mod e2e_pairing;
pub mod e2e_pairing_flow;
pub mod e2e_peer;
pub mod e2e_protocol;
pub mod e2e_provision;
pub mod e2e_refusal;
pub mod e2e_revoke;
pub mod e2e_sas;
pub mod e2e_selfcopy;
pub mod e2e_state;
pub mod e2e_store;
pub mod e2e_trust;
pub mod e2e_wire;
pub mod formatting;
pub mod input_history_store;
pub mod isupport;
pub mod links;
pub mod media;
pub mod metadata_strip;
pub mod passkey_origin;
pub mod persistence;
pub mod phoenix;
pub mod presence;
pub mod profile;
pub mod protocol;
pub mod radio;
pub mod release;
pub mod rest;
pub mod security_key;
pub mod session;
pub mod share;
pub mod slash;
pub mod theme;
pub mod upload;
pub mod video_processing;
pub mod websocket;
pub mod wire_event;

/// Runs two copies of the file tests at the same time (issue #1128).
#[cfg(test)]
mod temp_isolation_tests {
    use std::process::{Command, Stdio};

    #[test]
    fn two_copies_of_the_file_tests_pass_and_leave_no_files() {
        // Both copies get the same temp folder, so a shared name collides.
        let temp = tempfile::tempdir().expect("test folder");
        let copy = || {
            Command::new(std::env::current_exe().expect("test binary"))
                .args([
                    "credentials::tests::",
                    "input_history_store::tests::",
                    "persistence::tests::",
                ])
                .env("TMPDIR", temp.path())
                .env("TMP", temp.path())
                .env("TEMP", temp.path())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("start a copy")
        };

        for child in [copy(), copy()] {
            let output = child.wait_with_output().expect("wait for a copy");
            let report = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{report}");
            assert!(!report.contains("running 0 tests"), "{report}");
        }
        let left: Vec<_> = std::fs::read_dir(temp.path())
            .expect("read the temp folder")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grappa_user_agent_carries_the_version_and_a_numeric_build_id() {
        let version = GRAPPA_USER_AGENT
            .strip_prefix("Cordiale/")
            .expect("Cordiale/ prefix");
        let parts: Vec<&str> = version.split('.').collect();
        assert_eq!(parts.len(), 4, "{GRAPPA_USER_AGENT}");
        assert!(parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())));
        assert_eq!(parts[..3].join("."), APP_VERSION);
        assert_eq!(parts[3], BUILD_ID);
    }

    #[test]
    fn external_user_agent_omits_the_build_id() {
        assert_eq!(EXTERNAL_USER_AGENT, format!("Cordiale/{APP_VERSION}"));
    }
}
