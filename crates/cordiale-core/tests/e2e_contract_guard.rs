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

//! Keeps the E2E contract document and the E2E modules in step.
//!
//! The contract in `docs/e2e-contract.md` names the tests that prove each
//! point. These checks fail when a named test is renamed or removed, and when a
//! candidate marker comes back into an E2E module.

use std::fs;
use std::path::{Path, PathBuf};

fn core_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn workspace_crates_dir() -> PathBuf {
    core_dir()
        .parent()
        .expect("the core crate lives in the crates directory")
        .to_path_buf()
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("directory can be read") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name == "target") {
                continue;
            }
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_e2e_module_keeps_a_candidate_marker() {
    let mut checked = 0;
    for entry in fs::read_dir(core_dir().join("src")).expect("src can be read") {
        let path = entry.expect("directory entry").path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_string();
        if !(name.starts_with("e2e_") && name.ends_with(".rs")) {
            continue;
        }
        let source = fs::read_to_string(&path).expect("module can be read");
        assert!(
            !source.to_lowercase().contains("candidat"),
            "{name} still has a candidate marker"
        );
        checked += 1;
    }
    assert!(checked >= 10, "only {checked} E2E modules found");
}

#[test]
fn the_contract_states_the_current_protocol_version() {
    let contract = fs::read_to_string(
        workspace_crates_dir()
            .parent()
            .expect("the workspace root")
            .join("docs/e2e-contract.md"),
    )
    .expect("the contract document exists");
    let expected = format!(
        "`CLIENT_PROTOCOL_VERSION` is {}.",
        cordiale_core::protocol::CLIENT_PROTOCOL_VERSION
    );
    assert!(
        contract.contains(&expected),
        "the contract must contain: {expected}"
    );
}

/// The other records of the declared version. Each one must hold the text that
/// follows from the constants, so a stale record fails.
#[test]
fn every_protocol_record_states_the_current_versions() {
    use cordiale_core::protocol::{CLIENT_PROTOCOL_VERSION, MIN_SUPPORTED_PROTOCOL_VERSION};

    let root = workspace_crates_dir()
        .parent()
        .expect("the workspace root")
        .to_path_buf();
    let records = [
        (
            "docs/e2e-contract.md",
            format!("The minimum supported version is {MIN_SUPPORTED_PROTOCOL_VERSION}."),
        ),
        (
            "docs/protocol-notes.md",
            format!(
                "| Cordiale `main` | {CLIENT_PROTOCOL_VERSION} | {MIN_SUPPORTED_PROTOCOL_VERSION} |"
            ),
        ),
        (
            "docs/protocol-notes.md",
            format!("**Cordiale** dichiara `client_proto={CLIENT_PROTOCOL_VERSION}`"),
        ),
        (
            "docs/feature-matrix.md",
            format!(
                "Declared protocol {CLIENT_PROTOCOL_VERSION}, minimum {MIN_SUPPORTED_PROTOCOL_VERSION}"
            ),
        ),
        (
            "docs/feature-matrix.md",
            format!("Cordiale dichiara `client_proto={CLIENT_PROTOCOL_VERSION}`"),
        ),
        ("README.md", format!("`client_proto={CLIENT_PROTOCOL_VERSION}`")),
    ];
    for (file, expected) in records {
        let text = fs::read_to_string(root.join(file)).expect("the record exists");
        assert!(text.contains(&expected), "{file} must contain: {expected}");
    }
}

/// The protocol 59 note also states the declared version and names a test. The
/// check reads only this section, so historical records stay valid.
#[test]
fn the_protocol_59_note_states_the_current_version() {
    let notes = fs::read_to_string(
        workspace_crates_dir()
            .parent()
            .expect("the workspace root")
            .join("docs/protocol-notes.md"),
    )
    .expect("the protocol notes exist");
    let (_, after_heading) = notes
        .split_once("\n## E2E protocollo 59")
        .expect("the protocol 59 section exists");
    let section = after_heading
        .split_once("\n## ")
        .map_or(after_heading, |(section, _)| section);
    let expected = format!(
        "Cordiale dichiara {} (`CLIENT_PROTOCOL_VERSION`)",
        cordiale_core::protocol::CLIENT_PROTOCOL_VERSION
    );
    assert!(
        section.contains(&expected),
        "the protocol 59 section must contain: {expected}"
    );

    let names = named_tests(section);
    assert!(!names.is_empty(), "the protocol 59 section names no test");
    assert_declared(&names, "the protocol 59 section");
}

/// The user guide must name the minimum version that the client enforces for
/// encrypted channels.
#[test]
fn the_user_guide_states_the_channel_e2e_minimum_version() {
    let guide = fs::read_to_string(
        workspace_crates_dir()
            .parent()
            .expect("the workspace root")
            .join("docs/e2e-user-guide.md"),
    )
    .expect("the user guide exists");
    let expected = format!(
        "The server must use protocol {} or later.",
        cordiale_core::e2e_protocol::CHANNEL_MIN_PROTOCOL
    );
    assert!(
        guide.contains(&expected),
        "the user guide must contain: {expected}"
    );
}

#[test]
fn every_test_that_the_contract_names_exists() {
    let contract = fs::read_to_string(
        workspace_crates_dir()
            .parent()
            .expect("the workspace root")
            .join("docs/e2e-contract.md"),
    )
    .expect("the contract document exists");

    let names = named_tests(&contract);
    assert!(
        names.len() >= 15,
        "the contract names only {} tests",
        names.len()
    );
    assert_declared(&names, "the contract");
}

/// A name is a code span of lowercase words joined by at least three
/// underscores, for example `a_202_answer_sets_the_accepted_state_only`.
fn named_tests(document: &str) -> Vec<&str> {
    let mut names: Vec<&str> = document
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|span| {
            span.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
                && span.matches('_').count() >= 3
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

fn assert_declared(names: &[&str], document: &str) {
    let mut files = Vec::new();
    rust_sources(&workspace_crates_dir(), &mut files);
    let sources: Vec<String> = files
        .iter()
        .map(|path| fs::read_to_string(path).expect("source can be read"))
        .collect();
    for name in names {
        let declaration = format!("fn {name}(");
        assert!(
            sources.iter().any(|source| source.contains(&declaration)),
            "{document} names `{name}` but no test or function has that name"
        );
    }
}
