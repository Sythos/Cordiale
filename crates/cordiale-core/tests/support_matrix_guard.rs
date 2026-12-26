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

//! Keeps the current support claims in agreement with the package matrix.
//!
//! The README states that macOS support ended. The package workflow, the
//! current package claims and the current file tables must agree with that
//! notice. The guard reads only those tables, so a dated historical note
//! outside them can still name an old platform.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

const NOTICE: &str = "**macOS support ended on 25 December 2026.**";
const REASON: &str = "The macOS runners on the current GitHub Free plan are difficult to maintain.";
const PACKAGE_LIST: &str = "packages get this feature as follows:\n";
/// Each document with a current table of local files, and the text before it.
const FILE_TABLES: &[(&str, &str)] = &[
    ("docs/protocol-notes.md", "**File locali, nelle cartelle"),
    ("docs/installation.md", "## Where Cordiale keeps its files"),
];

fn read(path: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::read_to_string(root.join(path))
        .expect("the file exists")
        .replace("\r\n", "\n")
}

/// The platforms of the Rust targets in the package matrix.
fn matrix_platforms() -> BTreeSet<&'static str> {
    read(".github/workflows/packages.yml")
        .lines()
        .filter_map(|line| line.trim().strip_prefix("- target: "))
        .map(|target| {
            if target.contains("-linux-") {
                "Linux"
            } else if target.contains("-windows-") {
                "Windows"
            } else if target.ends_with("-apple-darwin") {
                "macOS"
            } else {
                panic!("unknown package target: {target}")
            }
        })
        .collect()
}

/// The first column of the first table after `marker`, without the header.
fn table_platforms<'a>(document: &'a str, marker: &str) -> BTreeSet<&'a str> {
    let (_, rest) = document
        .split_once(marker)
        .expect("the document has the text before the table");
    rest.lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .skip(2)
        .filter_map(|row| row.split('|').nth(1))
        .map(str::trim)
        .collect()
}

#[test]
fn the_file_tables_list_the_platforms_of_the_package_matrix() {
    for (path, marker) in FILE_TABLES {
        let document = read(path);
        assert_eq!(
            table_platforms(&document, marker),
            matrix_platforms(),
            "wrong platforms in the file table of {path}"
        );
    }
}

#[test]
fn the_readme_keeps_the_end_of_macos_support_notice() {
    let readme = read("README.md");
    let notice = readme
        .split("\n\n")
        .find(|paragraph| paragraph.starts_with(NOTICE))
        .expect("the README states the end of macOS support")
        .replace('\n', " ");
    assert!(notice.contains(REASON), "the notice must state: {REASON}");
}

#[test]
fn the_package_matrix_does_not_build_for_macos() {
    let platforms = matrix_platforms();
    assert!(!platforms.is_empty(), "no package target found");
    assert!(
        !platforms.contains("macOS"),
        "the README says that macOS support ended"
    );
}

#[test]
fn the_readme_lists_the_platforms_of_the_package_matrix() {
    let readme = read("README.md");
    let (_, rest) = readme
        .split_once(PACKAGE_LIST)
        .expect("the README has the release package list");
    let listed: BTreeSet<&str> = rest
        .lines()
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.trim().strip_prefix("- "))
        .filter_map(|item| item.split([' ', ':']).next())
        .collect();
    assert_eq!(listed, matrix_platforms());
}

#[test]
fn the_readme_names_macos_only_in_the_end_of_support_notice() {
    for paragraph in read("README.md").split("\n\n") {
        assert!(
            paragraph.starts_with(NOTICE) || !paragraph.to_lowercase().contains("macos"),
            "current text must not name macOS: {paragraph}"
        );
    }
}
