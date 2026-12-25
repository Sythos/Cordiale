//! Keeps the version in the security policy equal to the package version.

const POLICY: &str = include_str!("../../../SECURITY.md");
const UI_MANIFEST: &str = include_str!("../../cordiale-ui/Cargo.toml");

#[test]
fn the_security_policy_states_the_current_version() {
    let expected = format!(
        "The current version of Cordiale is {}.",
        env!("CARGO_PKG_VERSION")
    );
    assert!(
        POLICY.lines().any(|line| line == expected),
        "SECURITY.md must contain the line: {expected}"
    );
}

#[test]
fn the_package_manifests_state_the_same_version() {
    let expected = format!("version = \"{}\"", env!("CARGO_PKG_VERSION"));
    assert!(
        UI_MANIFEST.lines().any(|line| line == expected),
        "crates/cordiale-ui/Cargo.toml must contain the line: {expected}"
    );
}
