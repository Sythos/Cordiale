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

//! Keeps the package version of the release notes a placeholder, and the
//! package list equal to the package matrix.
//!
//! The package workflow fills in the value, so a fixed version in a template
//! can differ from the version of the published artifacts.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn no_release_notes_template_has_a_fixed_package_version() {
    let mut checked = 0;
    for entry in fs::read_dir(workspace_root().join("docs/release-notes"))
        .expect("the release notes directory exists")
    {
        let path = entry.expect("directory entry").path();
        let text = fs::read_to_string(&path)
            .expect("template can be read")
            .to_lowercase();
        let all = text.matches("package version:").count();
        let placeholders = text
            .matches("package version: `${package_version}`")
            .count();
        assert!(
            all > 0 && all == placeholders,
            "{} must state: Package version: `${{PACKAGE_VERSION}}`",
            path.display()
        );
        checked += 1;
    }
    assert!(checked >= 40, "only {checked} templates found");
}

/// Older notes describe releases that had other packages.
const FIRST_CHECKED_VERSION: (u32, u32, u32) = (1, 0, 32);
const PACKAGE_HEADING: &str = "## Choose one package for your system\n";

/// The version in a file name such as `v1.0.32.md`.
fn note_version(file_name: &str) -> Option<(u32, u32, u32)> {
    let mut parts = file_name
        .strip_prefix('v')?
        .strip_suffix(".md")?
        .split('.')
        .map(|part| part.parse().ok());
    Some((parts.next()??, parts.next()??, parts.next()??))
}

/// The platforms of the Rust targets in the package matrix, and the source
/// archive.
fn expected_packages() -> BTreeSet<String> {
    let workflow = fs::read_to_string(workspace_root().join(".github/workflows/packages.yml"))
        .expect("the package workflow can be read");
    let mut packages: BTreeSet<String> = workflow
        .lines()
        .filter_map(|line| line.trim().strip_prefix("- target: "))
        .map(|target| {
            if target.contains("-linux-") {
                "Linux".to_string()
            } else if target.contains("-windows-") {
                "Windows".to_string()
            } else {
                panic!("unsupported package target: {target}")
            }
        })
        .collect();
    assert!(!packages.is_empty(), "no package target found");
    packages.insert("Source".to_string());
    packages
}

/// The names in the package list of a release note. Fails on a line that
/// does not have the form `* **Name:** text`.
fn listed_packages(note: &str) -> Option<BTreeSet<String>> {
    let note = note.replace("\r\n", "\n");
    let (_, rest) = note.split_once(PACKAGE_HEADING)?;
    rest.lines()
        .skip_while(|line| line.is_empty())
        .take_while(|line| !line.is_empty())
        .map(|line| {
            let (name, _) = line.strip_prefix("* **")?.split_once(":**")?;
            Some(name.to_string())
        })
        .collect()
}

#[test]
fn new_release_notes_list_only_the_packages_of_the_package_matrix() {
    let expected = expected_packages();
    let mut checked = 0;
    for entry in fs::read_dir(workspace_root().join("docs/release-notes"))
        .expect("the release notes directory exists")
    {
        let path = entry.expect("directory entry").path();
        let version = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(note_version)
            .expect("the file name is v<version>.md");
        if version < FIRST_CHECKED_VERSION {
            continue;
        }
        let note = fs::read_to_string(&path).expect("template can be read");
        assert_eq!(
            listed_packages(&note).as_ref(),
            Some(&expected),
            "wrong package list in {}",
            path.display()
        );
        checked += 1;
    }
    assert!(checked >= 1, "no release note was checked");
}

#[test]
fn the_package_list_check_finds_a_macos_package() {
    let note = format!(
        "{PACKAGE_HEADING}\n* **Windows:** installer.\n* **macOS:** disk image.\n\
         * **Linux:** archive.\n* **Source:** source archive.\n"
    );
    let listed = listed_packages(&note).expect("the list can be read");
    assert!(listed.contains("macOS"));
    assert_ne!(listed, expected_packages());
}

/// The script that the package workflow runs before it publishes the notes.
#[cfg(target_os = "linux")]
mod render_script {
    use super::*;
    use std::path::Path;
    use std::process::Command;

    const PACKAGE_VERSION: &str = "1.0.31.12345";

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cordiale-release-notes-{name}-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("scratch directory");
        dir
    }

    fn render(template: &Path, output: &Path, assets: Option<&Path>) -> bool {
        Command::new("bash")
            .arg(workspace_root().join("packaging/render-release-notes.sh"))
            .arg(template)
            .arg(output)
            .args(assets)
            .env("VERSION", "1.0.31")
            .env("PACKAGE_VERSION", PACKAGE_VERSION)
            .env("BUILD_ID", "12345")
            .env("BUILD_ATTEMPT", "1")
            .status()
            .expect("bash runs")
            .success()
    }

    #[test]
    fn renders_the_package_version_and_the_tag_version() {
        let dir = scratch_dir("render");
        let output = dir.join("notes.md");
        let archive = dir.join(format!("cordiale-linux-amd64-{PACKAGE_VERSION}.tar.gz"));
        fs::write(&archive, "").expect("archive");

        let template = workspace_root().join("docs/release-notes/v1.0.31.md");
        assert!(render(&template, &output, Some(&dir)));
        let notes = fs::read_to_string(&output).expect("rendered notes");
        assert!(notes.contains("Package version: `1.0.31.12345`. Tag version: `v1.0.31`."));

        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn renders_every_template_without_a_leftover_placeholder() {
        let dir = scratch_dir("all");
        let output = dir.join("notes.md");

        for entry in fs::read_dir(workspace_root().join("docs/release-notes"))
            .expect("the release notes directory exists")
        {
            let template = entry.expect("directory entry").path();
            assert!(
                render(&template, &output, None),
                "{} does not render",
                template.display()
            );
            let notes = fs::read_to_string(&output).expect("rendered notes");
            assert!(
                !notes.contains("${"),
                "{} keeps a placeholder",
                template.display()
            );
        }

        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn rejects_an_unknown_placeholder() {
        let dir = scratch_dir("unknown");
        let output = dir.join("notes.md");
        let template = dir.join("template.md");

        fs::write(
            &template,
            "Package version: `${PACKAGE_VERSION}`. Run `${RUN_ID}`.\n",
        )
        .expect("template");
        assert!(!render(&template, &output, None));

        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn rejects_a_fixed_version_and_a_different_archive_version() {
        let dir = scratch_dir("reject");
        let output = dir.join("notes.md");
        let template = dir.join("template.md");

        fs::write(&template, "Package version: `1.0.31`.\n").expect("template");
        assert!(!render(&template, &output, None));

        fs::write(&template, "Package version: `${PACKAGE_VERSION}`.\n").expect("template");
        fs::write(dir.join("cordiale-windows-x64-1.0.31.999.zip"), "").expect("archive");
        assert!(!render(&template, &output, Some(&dir)));

        fs::remove_dir_all(dir).expect("cleanup");
    }
}
