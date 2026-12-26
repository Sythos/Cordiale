//! Keeps the Perform protocol note in step with the UI and the request type.

use cordiale_core::profile::PerformUpdateRequest;

const NOTES: &str = include_str!("../../../docs/protocol-notes.md");
const UI: &str = include_str!("../../cordiale-ui/ui/appwindow.slint");

/// The Perform paragraph of the protocol notes, on one line.
fn perform_note() -> String {
    NOTES
        .lines()
        .skip_while(|line| !line.starts_with("**Perform**"))
        .take_while(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The Perform settings section of the UI.
fn perform_section() -> &'static str {
    let (_, rest) = UI
        .split_once(r#"if settings-section == "perform" : SectionCard"#)
        .expect("Perform section");
    let (section, _) = rest
        .split_once("if settings-section ==")
        .expect("section after Perform");
    section
}

#[test]
fn note_and_ui_describe_one_command_per_line() {
    let note = perform_note();
    assert!(note.contains("`TextEdit` multi-riga"));
    assert!(note.contains("un comando IRC per riga"));
    assert!(!note.contains(';'));

    let section = perform_section();
    assert!(section.contains("TextEdit {"));
    assert!(section.contains("one IRC command per line"));
    assert!(!section.contains("oper"));
}

#[test]
fn request_keeps_the_lines_and_omits_oper_pass() {
    let request = PerformUpdateRequest {
        perform_list: Some("MODE $me +i\nJOIN #cordiale".to_string()),
        oper_pass: None,
    };
    let json = serde_json::to_string(&request).expect("serialize");
    assert_eq!(json, r#"{"perform_list":"MODE $me +i\nJOIN #cordiale"}"#);
}
