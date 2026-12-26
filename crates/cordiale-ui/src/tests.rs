use super::*;

use cordiale_core::slash::SlashCommand;

mod member_binding;
mod send_binding;
mod theme_sessions;

#[test]
fn a_late_video_preview_is_dropped() {
    let path = std::path::Path::new("clip.mp4");
    let other = std::path::Path::new("other.mp4");
    // The same confirmation and the same file: the poster shows.
    assert!(preview_is_current(Some(path), path, 3, 3));
    // A newer confirmation or a cancel moved the number on.
    assert!(!preview_is_current(Some(path), path, 3, 4));
    // A different file is pending now.
    assert!(!preview_is_current(Some(other), path, 3, 3));
    // Nothing is pending: the dialog is closed.
    assert!(!preview_is_current(None, path, 3, 3));
    let first = next_preview_generation();
    assert_ne!(first, next_preview_generation());
}

#[test]
fn a_video_preview_needs_a_small_readable_video() {
    let dir = tempfile::tempdir().expect("test folder");
    let missing = dir.path().join("missing-video.mp4");
    assert!(video_preview_pixels(&missing).is_none());
    let corrupt = dir.path().join("corrupt-video.webm");
    std::fs::write(&corrupt, [0u8; 64]).expect("write");
    assert!(video_preview_pixels(&corrupt).is_none());
}

#[test]
fn a_video_preview_reads_real_mp4_mov_m4v_and_webm_files() {
    let dir = tempfile::tempdir().expect("test folder");
    let (width, height) = media_fixtures::PICTURE_SIZE;
    let mp4 = media_fixtures::mp4_h264();
    for name in ["clip.mp4", "clip.mov", "clip.m4v"] {
        let path = dir.path().join(name);
        std::fs::write(&path, &mp4).expect("write");
        let (w, h, rgba) = video_preview_pixels(&path).expect(name);
        // The ratio of the picture stays, and the thumbnail fits the bounds.
        assert_eq!(w * height, h * width, "{name}");
        assert!(w <= 640 && h <= 360, "{name}");
        assert_eq!(rgba.len(), (w * h * 4) as usize);
        // The left of the picture is darker than its right.
        let row = w as usize * 4;
        assert!(rgba[0] < rgba[row - 4], "{name}");
    }
    let path = dir.path().join("clip.webm");
    std::fs::write(&path, media_fixtures::webm_vp8()).expect("write");
    let (w, h, rgba) = video_preview_pixels(&path).expect("webm");
    assert_eq!(w * height, h * width);
    assert!(w <= 640 && h <= 360);
    assert_eq!(rgba.len(), (w * h * 4) as usize);
}

#[test]
fn a_video_preview_refuses_a_file_over_the_size_limit() {
    assert_eq!(PREVIEW_VIDEO_MAX_BYTES, 256 * 1024 * 1024);
    assert!(video_preview_fits(0));
    assert!(video_preview_fits(PREVIEW_VIDEO_MAX_BYTES));
    assert!(!video_preview_fits(PREVIEW_VIDEO_MAX_BYTES + 1));
    assert!(!video_preview_fits(u64::MAX));
}

#[test]
fn a_video_preview_refuses_a_video_that_is_cut_short() {
    let dir = tempfile::tempdir().expect("test folder");
    let mp4 = media_fixtures::mp4_h264();
    let path = dir.path().join("cut.mp4");
    std::fs::write(&path, &mp4[..mp4.len() - 200]).expect("write");
    assert!(video_preview_pixels(&path).is_none());
    // A file with no extension has no known container.
    let bare = dir.path().join("clip");
    std::fs::write(&bare, &mp4).expect("write");
    assert!(video_preview_pixels(&bare).is_none());
}

#[test]
fn an_image_preview_keeps_its_ratio_inside_the_bounds() {
    let dir = tempfile::tempdir().expect("test folder");
    let path = dir.path().join("wide.png");
    image::RgbaImage::from_pixel(1280, 320, image::Rgba([10, 20, 30, 255]))
        .save(&path)
        .expect("write png");
    let (width, height, rgba) = image_preview_pixels(&path).expect("preview");
    assert!(width <= 640 && height <= 360);
    assert_eq!(width, 4 * height);
    assert_eq!(rgba.len(), width as usize * height as usize * 4);
    // A file that is not an image has no thumbnail.
    let text = dir.path().join("note.png");
    std::fs::write(&text, b"not an image").expect("write");
    assert!(image_preview_pixels(&text).is_none());
    assert!(image_preview_pixels(&dir.path().join("missing.png")).is_none());
}

#[test]
fn an_image_preview_refuses_a_file_over_the_limit() {
    assert!(image_preview_fits(PREVIEW_MAX_BYTES));
    assert!(!image_preview_fits(PREVIEW_MAX_BYTES + 1));
}

#[test]
fn a_delayed_image_preview_is_dropped_after_cancel_or_replacement() {
    let dir = tempfile::tempdir().expect("test folder");
    let path = dir.path().join("slow.png");
    image::RgbaImage::from_pixel(64, 64, image::Rgba([1, 2, 3, 255]))
        .save(&path)
        .expect("write png");
    let started = next_preview_generation();
    let (tx, rx) = std::sync::mpsc::channel();
    let worker_path = path.clone();
    let handle = std::thread::spawn(move || {
        // The worker waits until the test has moved the request on.
        rx.recv().expect("go");
        image_preview_pixels(&worker_path)
    });
    // Cancel: the number moves on while the worker still waits.
    let cancelled = next_preview_generation();
    tx.send(()).expect("send");
    let pixels = handle.join().expect("worker");
    assert!(pixels.is_some());
    assert!(!preview_is_current(Some(&path), &path, started, cancelled));
    // Replacement: another file is pending with the newest number.
    let other = dir.path().join("other.png");
    assert!(!preview_is_current(
        Some(&other),
        &path,
        cancelled,
        cancelled
    ));
    // The same request still shows its own result.
    assert!(preview_is_current(Some(&path), &path, cancelled, cancelled));
}

#[test]
fn the_upload_popup_blocks_only_an_encrypted_video_without_the_encoder() {
    for kind in ["video", "image", "audio", "document"] {
        for e2e in [false, true] {
            for encoder in [false, true] {
                let expected = kind == "video" && e2e && !encoder;
                assert_eq!(upload_confirm_blocked(kind, e2e, encoder), expected);
            }
        }
    }
}

#[test]
fn the_upload_popup_is_encrypted_only_in_an_open_locked_query() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    ui.set_pref_upload_confirm(true);
    // Send needs a private copy of the file, so the file must exist.
    let dir = tempfile::tempdir().expect("test folder");
    let path = dir.path().join("clip.mp4");
    std::fs::write(&path, [0u8; 64]).expect("write");
    for encoder in [false, true] {
        ui.set_video_shrink_available(encoder);
        // (query open, locked flag): the last two are a plain query and a
        // channel opened after a locked query.
        for (query, locked) in [(true, true), (false, true), (true, false), (false, false)] {
            ui.set_current_query(query);
            ui.set_current_query_locked(locked);
            let encrypted = query && locked;
            attach_to(&ui, &tx, path.clone(), test_target("bob", encrypted));
            assert!(ui.get_upload_confirm_open());
            assert_eq!(ui.get_upload_confirm_e2e(), encrypted);
            assert!(!ui.get_upload_confirm_ready());
            // No event loop runs here: hand over the size and the private
            // copy directly.
            let generation = PREVIEW_GENERATION.with(std::cell::Cell::get);
            finish_preflight(&ui, path.clone(), generation, attach_file_len(&path));
            // An encrypted video without the encoder gets no copy.
            let copying = ATTACH_REQUEST.with(|request| request.borrow().copying.is_some());
            assert_eq!(copying, !encrypted || encoder);
            let captured = reviewed_file::ReviewedFile::capture(path.clone());
            finish_capture(&ui, path.clone(), generation, captured);
            assert!(ui.get_upload_confirm_ready());
            finish_upload_confirm(&ui, &tx, true);
            if encrypted && !encoder {
                assert!(ui.get_upload_confirm_open());
                assert!(rx.try_recv().is_err());
                finish_upload_confirm(&ui, &tx, false);
            } else {
                assert!(!ui.get_upload_confirm_open());
                assert!(matches!(rx.try_recv(), Ok(WorkerCommand::AttachFile(..))));
            }
            assert!(!ui.get_upload_confirm_open());
        }
    }
}

#[test]
fn a_text_only_channel_refuses_a_file_before_the_copy() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let dir = tempfile::tempdir().expect("test folder");
    let path = dir.path().join("notes.txt");
    std::fs::write(&path, b"notes").expect("write");
    ui.set_current_query(true);
    ui.set_current_query_locked(true);
    // The paperclip and the drop zone, with and without the question.
    for confirm in [false, true] {
        ui.set_pref_upload_confirm(confirm);
        ui.set_current_query_peer_nick("#chan".into());
        ui.set_status_kind("".into());
        assert!(refuse_text_only_upload(&ui));
        attach_to(&ui, &tx, path.clone(), test_target("#chan", true));
        assert_eq!(ui.get_status_kind(), "e2e-file-text-only");
        assert!(!ui.get_upload_confirm_open());
        assert!(rx.try_recv().is_err());
    }
    // An encrypted private query takes the file.
    ui.set_pref_upload_confirm(false);
    ui.set_upload_confirm_state("confirmed".into());
    ui.set_current_query_peer_nick("bob".into());
    assert!(!refuse_text_only_upload(&ui));
    attach_to(&ui, &tx, path.clone(), test_target("bob", true));
    assert!(matches!(rx.try_recv(), Ok(WorkerCommand::AttachFile(..))));
}

fn upload_read_error() -> cordiale_core::client::GrappaClientError {
    cordiale_core::client::GrappaClientError::InvalidUrl("test".to_string())
}

/// Attaches `path` and says whether the confirmation opened. An upload that
/// starts at once must carry `lifetime`.
fn attach_asks_first(ui: &AppWindow, path: &std::path::Path, lifetime: Option<i64>) -> bool {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    attach_to(ui, &tx, path.to_path_buf(), test_target("#chan", false));
    let asked = ui.get_upload_confirm_open();
    match rx.try_recv() {
        Ok(WorkerCommand::AttachFile(_, options, _)) => {
            assert!(!asked);
            assert_eq!(options.expire, lifetime);
        }
        _ => assert!(asked),
    }
    finish_upload_confirm(ui, &tx, false);
    asked
}

#[test]
fn an_upload_asks_until_the_question_is_confirmed_off() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let dir = tempfile::tempdir().expect("test folder");
    let path = dir.path().join("notes.txt");
    std::fs::write(&path, b"notes").expect("write");
    // Startup delay: no answer yet.
    upload_prefs::reset(&ui);
    assert!(attach_asks_first(&ui, &path, None));
    // The lifetime read fails alone: the confirmed "off" counts.
    upload_prefs::apply_ttl(&ui, 1, 1, &Err(upload_read_error()));
    upload_prefs::apply_confirm(&ui, 1, 1, &Ok(false));
    assert_eq!(ui.get_upload_ttl_state(), "failed");
    assert!(!attach_asks_first(&ui, &path, None));
    // The question read fails alone: the lifetime counts.
    upload_prefs::reset(&ui);
    upload_prefs::apply_ttl(&ui, 1, 1, &Ok(Some(3600)));
    upload_prefs::apply_confirm(&ui, 1, 1, &Err(upload_read_error()));
    assert_eq!(ui.get_upload_ttl_state(), "confirmed");
    assert_eq!(ui.get_upload_confirm_state(), "failed");
    assert!(attach_asks_first(&ui, &path, None));
    assert_eq!(ui.get_upload_confirm_ttl_index(), 1);
    // Both reads fail.
    upload_prefs::reset(&ui);
    upload_prefs::apply_ttl(&ui, 1, 1, &Err(upload_read_error()));
    upload_prefs::apply_confirm(&ui, 1, 1, &Err(upload_read_error()));
    assert!(attach_asks_first(&ui, &path, None));
    // A retry reads the failed ones again, and the upload still asks.
    assert_eq!(upload_prefs::start_retry(&ui), (true, true));
    assert_eq!(ui.get_upload_ttl_state(), "loading");
    assert!(attach_asks_first(&ui, &path, None));
    assert_eq!(upload_prefs::start_retry(&ui), (false, false));
    // A confirmed "off" sends at once with the confirmed lifetime.
    upload_prefs::apply_ttl(&ui, 1, 1, &Ok(Some(3600)));
    upload_prefs::apply_confirm(&ui, 1, 1, &Ok(false));
    assert!(!attach_asks_first(&ui, &path, Some(3600)));
}

#[test]
fn upload_preferences_never_cross_accounts() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    // Account A: a short lifetime and no question.
    upload_prefs::reset(&ui);
    upload_prefs::apply_ttl(&ui, 1, 1, &Ok(Some(3600)));
    upload_prefs::apply_confirm(&ui, 1, 1, &Ok(false));
    // Logout while a request of A still runs: its answers change nothing.
    upload_prefs::reset(&ui);
    upload_prefs::apply_ttl(&ui, 1, 2, &Ok(Some(3600)));
    upload_prefs::apply_confirm(&ui, 1, 2, &Ok(false));
    assert_eq!(ui.get_upload_ttl_state(), "loading");
    assert_eq!(ui.get_upload_confirm_state(), "loading");
    assert_eq!(ui.get_pref_upload_ttl_index(), 0);
    assert!(upload_prefs::needs_confirmation(&ui));
    // Account B has the opposite settings; a late failure of A is dropped.
    upload_prefs::apply_ttl(&ui, 3, 3, &Ok(None));
    upload_prefs::apply_confirm(&ui, 3, 3, &Ok(true));
    upload_prefs::apply_confirm(&ui, 1, 3, &Err(upload_read_error()));
    upload_prefs::apply_confirm(&ui, 1, 3, &Ok(false));
    assert_eq!(ui.get_upload_confirm_state(), "confirmed");
    assert_eq!(upload_prefs::saved_ttl_index(&ui), 0);
    assert!(upload_prefs::needs_confirmation(&ui));
}

/// A window with the confirmed values `confirm` and one hour.
fn window_with_upload_prefs(confirm: bool) -> AppWindow {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    upload_prefs::reset(&ui);
    upload_prefs::apply_ttl(&ui, 1, 1, &Ok(Some(3600)));
    upload_prefs::apply_confirm(&ui, 1, 1, &Ok(confirm));
    ui
}

#[test]
fn an_upload_uses_only_the_saved_preferences() {
    use crate::upload_prefs::{SaveOutcome, UploadPrefChange};

    let ui = window_with_upload_prefs(true);
    let dir = tempfile::tempdir().expect("test folder");
    let path = dir.path().join("notes.txt");
    std::fs::write(&path, b"notes").expect("write");
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let ttl = UploadPrefChange::Ttl(Some(86_400));
    let off = UploadPrefChange::Confirm(false);

    // The user changes both fields at once: both wait for the server.
    ui.set_pref_upload_ttl_index(3);
    upload_prefs::request_save(&ui, &tx, ttl);
    ui.set_pref_upload_confirm(false);
    upload_prefs::request_save(&ui, &tx, off);
    for _ in 0..2 {
        assert!(matches!(
            rx.try_recv(),
            Ok(WorkerCommand::UploadPrefChanged { .. })
        ));
    }
    assert_eq!(ui.get_upload_ttl_state(), "saving");
    assert!(attach_asks_first(&ui, &path, None));
    assert_eq!(upload_prefs::saved_ttl_index(&ui), 1);

    // Both are refused: the controls show the saved values again.
    upload_prefs::apply_save(&ui, 1, 1, ttl, SaveOutcome::NotSaved);
    upload_prefs::apply_save(&ui, 1, 1, off, SaveOutcome::NotSaved);
    assert_eq!(ui.get_upload_ttl_state(), "save-failed");
    assert_eq!(ui.get_upload_confirm_state(), "save-failed");
    assert_eq!(ui.get_pref_upload_ttl_index(), 1);
    assert!(ui.get_pref_upload_confirm());
    assert!(attach_asks_first(&ui, &path, None));
    assert_eq!(upload_prefs::saved_ttl_index(&ui), 1);

    // Retry sends the two proposed values again.
    upload_prefs::retry_saves(&ui, &tx);
    for expected in [ttl, off] {
        assert!(matches!(
            rx.try_recv(),
            Ok(WorkerCommand::UploadPrefChanged { change, .. }) if change == expected
        ));
    }
    upload_prefs::apply_save(&ui, 1, 1, ttl, SaveOutcome::Saved);
    upload_prefs::apply_save(&ui, 1, 1, off, SaveOutcome::Saved);
    assert_eq!(ui.get_upload_confirm_state(), "confirmed");
    assert!(!attach_asks_first(&ui, &path, Some(86_400)));
}

#[test]
fn a_refused_question_change_keeps_the_saved_behaviour() {
    use crate::upload_prefs::{SaveOutcome, UploadPrefChange};

    let ui = window_with_upload_prefs(false);
    let on = UploadPrefChange::Confirm(true);
    upload_prefs::apply_save(&ui, 1, 1, on, SaveOutcome::NotSaved);
    assert!(!upload_prefs::needs_confirmation(&ui));
    // Without a clear answer, Cordiale asks.
    upload_prefs::apply_save(&ui, 1, 1, on, SaveOutcome::Unknown);
    assert_eq!(ui.get_upload_confirm_state(), "save-unknown");
    assert!(upload_prefs::needs_confirmation(&ui));
    // A refused retry does not end the doubt.
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    upload_prefs::retry_saves(&ui, &tx);
    assert_eq!(ui.get_upload_confirm_state(), "saving");
    upload_prefs::apply_save(&ui, 1, 1, on, SaveOutcome::NotSaved);
    assert_eq!(ui.get_upload_confirm_state(), "save-unknown");
    assert!(upload_prefs::needs_confirmation(&ui));
    // The new read shows that the server has the value.
    upload_prefs::apply_save(&ui, 1, 1, on, SaveOutcome::Read(on));
    assert_eq!(ui.get_upload_confirm_state(), "confirmed");
    assert!(upload_prefs::needs_confirmation(&ui));
}

#[test]
fn a_stopped_worker_fails_the_upload_preference_save() {
    let ui = window_with_upload_prefs(true);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    drop(rx);
    ui.set_pref_upload_confirm(false);
    upload_prefs::request_save(&ui, &tx, upload_prefs::UploadPrefChange::Confirm(false));
    assert_eq!(ui.get_upload_confirm_state(), "save-failed");
    assert!(ui.get_pref_upload_confirm());
    assert!(upload_prefs::needs_confirmation(&ui));
}

#[test]
fn a_save_answer_of_an_earlier_session_changes_nothing() {
    use crate::upload_prefs::{SaveOutcome, UploadPrefChange};

    let ui = window_with_upload_prefs(true);
    let off = UploadPrefChange::Confirm(false);
    upload_prefs::apply_save(&ui, 1, 2, off, SaveOutcome::Saved);
    upload_prefs::apply_save(&ui, 1, 2, UploadPrefChange::Ttl(None), SaveOutcome::Saved);
    assert!(upload_prefs::needs_confirmation(&ui));
    assert_eq!(upload_prefs::saved_ttl_index(&ui), 1);
}

#[test]
fn a_rejected_upload_preference_put_is_not_saved() {
    use crate::upload_prefs::{SaveOutcome, UploadPrefChange};

    let off = UploadPrefChange::Confirm(false);
    network_test_runtime().block_on(async {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(wiremock::ResponseTemplate::new(422))
            .mount(&server)
            .await;
        let client = GrappaClient::new(server.uri());
        let token = placeholder_password();
        let outcome = upload_prefs::send_save(&client, &token, off).await;
        assert_eq!(outcome, SaveOutcome::NotSaved);
    });
}

#[test]
fn a_timed_out_upload_preference_put_reads_the_value_again() {
    use crate::upload_prefs::{SaveOutcome, UploadPrefChange};
    use std::io::{Read, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let (received, arrived) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut received = Some(received);
        // The PUT stays open and gets no answer. The GET gets one.
        let mut open = Vec::new();
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                return;
            };
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            if request.starts_with(b"PUT") {
                if let Some(received) = received.take() {
                    let _ = received.send(());
                }
            } else {
                let body = r#"{"upload_confirm_enabled":true}"#;
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
            open.push(stream);
        }
    });
    let client = GrappaClient::new(url);
    let token = placeholder_password();
    network_test_runtime().block_on(async {
        let save = upload_prefs::send_save(&client, &token, UploadPrefChange::Confirm(false));
        let expire = async {
            arrived.await.expect("the request arrives");
            tokio::time::pause();
            tokio::time::advance(std::time::Duration::from_secs(31)).await;
            tokio::time::resume();
        };
        let (outcome, ()) = tokio::join!(save, expire);
        assert_eq!(outcome, SaveOutcome::Read(UploadPrefChange::Confirm(true)));
    });
}

/// Gives `path` to the upload of the locked window of `name` on `libera`.
async fn attach_in_locked_window(
    state: &mut WorkerState,
    name: &str,
    path: std::path::PathBuf,
    worker: &tokio::sync::mpsc::UnboundedSender<WorkerCommand>,
) {
    state.windows.current_query = true;
    state.windows.current_channel = Some((
        "libera".to_string(),
        cordiale_core::e2e_engine::locked_label(name),
    ));
    let target = attach_target(state).expect("destination");
    handle_attach_file(
        state,
        &slint::Weak::<AppWindow>::default(),
        reviewed_file::ReviewedFile::unreviewed(path),
        (upload_options(0, false), target),
        (worker, Arc::default()),
    )
    .await;
}

#[test]
fn only_an_encrypted_private_query_posts_a_file() {
    let (url, seen) = recording_server_with(|_| (500, ""));
    let (mut state, dir) = key_request_state(&url);
    state.conn.server_protocol_version = Some(e2e_files::ENCRYPTED_UPLOAD_PROTOCOL);
    let path = dir.path().join("notes.txt");
    std::fs::write(&path, b"notes").expect("write");
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    network_test_runtime().block_on(async {
        attach_in_locked_window(&mut state, "#chan", path.clone(), &tx).await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(seen.lock().expect("log").is_empty());

        attach_in_locked_window(&mut state, "bob", path.clone(), &tx).await;
        for _ in 0..500 {
            if !seen.lock().expect("log").is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    let log = seen.lock().expect("log");
    assert_eq!(log.len(), 1);
    assert!(log[0].0.starts_with("POST /api/uploads/encrypted "));
}

#[test]
fn the_upload_options_follow_the_lifetime_menu_and_the_shrink_switch() {
    assert_eq!(
        upload_options(0, false),
        UploadOptions {
            expire: None,
            shrink: false
        }
    );
    assert_eq!(
        upload_options(2, true),
        UploadOptions {
            expire: Some(43_200),
            shrink: true
        }
    );
    // An entry the menu does not offer means the server default.
    assert_eq!(upload_options(99, true).expire, None);
}

#[test]
fn only_send_starts_an_upload() {
    let path = std::path::PathBuf::from("clip.mp4");
    let file = reviewed_file::ReviewedFile::unreviewed(path.clone());
    let options = upload_options(3, true);
    // Send hands the pending file and the chosen options to the worker.
    let target = test_target("#chan", false);
    match upload_command(Some(file.clone()), Some(target.clone()), options, true) {
        Some(WorkerCommand::AttachFile(sent, sent_options, sent_target)) => {
            assert_eq!(*sent_target, target);
            assert_eq!(sent.path(), path);
            assert_eq!(sent_options, options);
        }
        _ => panic!("send must start the upload"),
    }
    // Cancel starts nothing, and nor does Send with no pending file.
    assert!(upload_command(Some(file), Some(target.clone()), options, false).is_none());
    assert!(upload_command(None, Some(target), options, true).is_none());
}

#[test]
fn services_console_captures_only_fresh_notices_from_its_service() {
    let console = ServiceConsoleState::new("libera".into(), "NickServ".into(), Some(40));
    let casemapping = cordiale_core::isupport::CaseMapping::Rfc1459;
    let reply = serde_json::json!({
        "id": 41,
        "kind": "notice",
        "from": "NICKSERV",
        "body": "*** NickServ Help ***"
    });
    assert_eq!(
        service_console_notice_content(&console, "libera", "$server", casemapping, &reply),
        Some((41, "*** NickServ Help ***".into()))
    );

    let old_reply = serde_json::json!({
        "id": 40,
        "kind": "notice",
        "from": "NickServ",
        "body": "old"
    });
    assert_eq!(
        service_console_notice_content(&console, "libera", "$server", casemapping, &old_reply),
        None
    );
    let wrong_sender = serde_json::json!({
        "id": 42,
        "kind": "notice",
        "from": "ChanServ",
        "body": "other service"
    });
    assert_eq!(
        service_console_notice_content(&console, "libera", "$server", casemapping, &wrong_sender),
        None
    );
    let private_message = serde_json::json!({
        "id": 42,
        "kind": "message",
        "from": "NickServ",
        "body": "not a notice"
    });
    assert_eq!(
        service_console_notice_content(
            &console,
            "libera",
            "$server",
            casemapping,
            &private_message
        ),
        None
    );
    assert_eq!(
        service_console_notice_content(&console, "other", "$server", casemapping, &reply),
        None
    );
    assert_eq!(
        service_console_notice_content(&console, "libera", "#help", casemapping, &reply),
        None
    );
    assert_eq!(
        service_console_notice_content(&console, "libera", "nicksErv", casemapping, &reply),
        Some((41, "*** NickServ Help ***".into()))
    );
}

#[test]
fn services_console_does_not_append_the_same_message_twice() {
    let mut console = ServiceConsoleState::new("libera".into(), "ChanServ".into(), None);
    assert_eq!(
        record_service_console_line(&mut console, 71, "First line".into()),
        Some("First line".into())
    );
    assert_eq!(
        record_service_console_line(&mut console, 71, "Duplicate line".into()),
        None
    );
    assert_eq!(
        console.lines,
        VecDeque::from([(71, "First line".to_string())])
    );
}

#[test]
fn services_console_bounds_its_deduplication_state() {
    let mut console = ServiceConsoleState::new("libera".into(), "ChanServ".into(), None);
    let total = 5_000;
    for id in 1..=total {
        assert!(record_service_console_line(&mut console, id, format!("line {id}")).is_some());
        assert!(console.lines.len() <= SERVICE_CONSOLE_LINE_LIMIT);
    }
    let oldest_kept = total - SERVICE_CONSOLE_LINE_LIMIT as i64 + 1;
    assert_eq!(console.lines.len(), SERVICE_CONSOLE_LINE_LIMIT);
    assert_eq!(console.since_id, Some(oldest_kept - 1));

    // Duplicates in the window and replays of removed IDs add nothing.
    for id in [total, oldest_kept, oldest_kept - 1, 1] {
        assert_eq!(
            record_service_console_line(&mut console, id, "again".into()),
            None,
            "{id}"
        );
    }
    assert_eq!(console.lines.len(), SERVICE_CONSOLE_LINE_LIMIT);

    // A new console starts with no deduplication state.
    let mut console = ServiceConsoleState::new("libera".into(), "ChanServ".into(), None);
    assert_eq!(
        record_service_console_line(&mut console, 1, "First line".into()),
        Some("First line".into())
    );
}

#[test]
fn services_console_accepts_out_of_order_replies_above_the_removed_ids() {
    let mut console = ServiceConsoleState::new("libera".into(), "ChanServ".into(), None);
    let limit = SERVICE_CONSOLE_LINE_LIMIT as i64;
    // Even IDs only, so that unseen IDs exist below and above the limit.
    for index in 1..=limit + 1 {
        assert!(record_service_console_line(&mut console, index * 2, "line".into()).is_some());
    }
    assert_eq!(console.since_id, Some(2));
    assert_eq!(
        record_service_console_line(&mut console, 1, "too old".into()),
        None
    );
    assert!(record_service_console_line(&mut console, 7, "late".into()).is_some());
}

#[test]
fn services_console_clears_only_the_command_that_was_submitted() {
    assert!(should_clear_service_console_draft(
        "identify", "identify", true
    ));
    assert!(!should_clear_service_console_draft("help", "help", false));
    assert!(!should_clear_service_console_draft(
        "identify new",
        "identify",
        true
    ));
}

#[test]
fn services_history_keeps_sixteen_commands_and_walks_both_ways() {
    let mut history = ServiceCommandHistory::default();
    for index in 0..18 {
        history.record(&format!("info {index}"));
    }
    assert_eq!(SERVICE_HISTORY_LIMIT, 16);
    assert_eq!(history.entries.len(), SERVICE_HISTORY_LIMIT);
    assert_eq!(history.entries[0], "info 2");
    assert_eq!(history.older("draft").as_deref(), Some("info 17"));
    assert_eq!(history.older("info 17").as_deref(), Some("info 16"));
    let mut shown = "info 16".to_string();
    for _ in 0..20 {
        if let Some(text) = history.older(&shown) {
            shown = text;
        }
    }
    assert_eq!(shown, "info 2");
    assert_eq!(history.newer(&shown).as_deref(), Some("info 3"));
}

#[test]
fn services_history_is_saved_for_each_account_network_and_service() {
    let (_dir, path) = history_store_path("services");
    let writer = history_writer(&path);
    let mut history = ServiceCommandHistory::default();
    history.open_with(writer.clone(), "account-a", "libera", "NickServ");
    history.record("info alice");
    history.record("identify swordfish");
    history.record("info bob");
    assert!(writer.flush(std::time::Duration::from_secs(30)));
    assert!(!std::fs::read_to_string(&path)
        .unwrap()
        .contains("swordfish"));
    history.clear();

    // A new console of the same account, network and service recalls them.
    let mut again = ServiceCommandHistory::default();
    again.open_with(history_writer(&path), "account-a", "libera", "nickserv");
    assert_eq!(again.older("draft").as_deref(), Some("info bob"));
    assert_eq!(again.older("info bob").as_deref(), Some("info alice"));
    assert_eq!(again.newer("info alice").as_deref(), Some("info bob"));
    assert_eq!(again.newer("info bob").as_deref(), Some("draft"));

    for (account, network, service) in [
        ("account-b", "libera", "NickServ"),
        ("account-a", "oftc", "NickServ"),
        ("account-a", "libera", "ChanServ"),
    ] {
        let mut other = ServiceCommandHistory::default();
        other.open_with(history_writer(&path), account, network, service);
        assert_eq!(other.older(""), None, "{network} {service}");
    }
}

#[test]
fn services_history_keeps_the_draft_when_a_pending_send_is_recorded() {
    let mut history = ServiceCommandHistory::default();
    history.record("info one");
    assert_eq!(history.older("my draft").as_deref(), Some("info one"));
    history.record("info two");
    assert_eq!(history.newer("info one").as_deref(), Some("info two"));
    assert_eq!(history.newer("info two").as_deref(), Some("my draft"));
}

#[test]
fn services_history_returns_the_draft_after_the_newest_command() {
    let mut history = ServiceCommandHistory::default();
    history.record("info one");
    history.record("info two");
    assert_eq!(history.newer("half typed"), None);
    assert_eq!(history.older("half typed").as_deref(), Some("info two"));
    assert_eq!(history.older("info two").as_deref(), Some("info one"));
    assert_eq!(history.newer("info one").as_deref(), Some("info two"));
    assert_eq!(history.newer("info two").as_deref(), Some("half typed"));
    assert_eq!(history.newer("half typed"), None);
}

#[test]
fn services_history_treats_an_edited_input_as_the_new_draft() {
    let mut history = ServiceCommandHistory::default();
    history.record("info one");
    history.record("info two");
    assert_eq!(history.older("a").as_deref(), Some("info two"));
    assert_eq!(history.older("edited").as_deref(), Some("info two"));
    assert_eq!(history.newer("info two").as_deref(), Some("edited"));
}

#[test]
fn services_history_is_empty_without_commands() {
    let mut history = ServiceCommandHistory::default();
    assert_eq!(history.older("draft"), None);
    assert_eq!(history.newer("draft"), None);
}

#[test]
fn services_history_drops_commands_with_secrets() {
    let mut history = ServiceCommandHistory::default();
    for command in [
        "identify secret",
        "IDENTIFY mynick secret",
        "set password secret",
        "register secret me@example.org",
        "/msg NickServ ghost nick secret",
        "login secret",
        "group Alice s3cr3t",
    ] {
        history.record(command);
    }
    assert!(history.entries.is_empty());
    history.record("info #rust");
    history.record("info #rust");
    assert_eq!(history.entries, vec!["info #rust".to_string()]);
}

#[test]
fn statusmsg_targets_peel_the_longest_prefix_run() {
    let prefixes = cordiale_core::isupport::prefix_symbol_order(None);
    assert_eq!(
        peel_statusmsg_target("+#rust", &prefixes),
        Some(StatusmsgTarget {
            channel: "#rust".to_string(),
            level: "+".to_string(),
        })
    );
    assert_eq!(
        peel_statusmsg_target("@#rust", &prefixes),
        Some(StatusmsgTarget {
            channel: "#rust".to_string(),
            level: "@".to_string(),
        })
    );
    assert_eq!(
        peel_statusmsg_target("@+#rust", &prefixes),
        Some(StatusmsgTarget {
            channel: "#rust".to_string(),
            level: "@+".to_string(),
        })
    );
    assert_eq!(peel_statusmsg_target("+rust", &prefixes), None);
    assert_eq!(peel_statusmsg_target("#rust", &prefixes), None);
    assert_eq!(peel_statusmsg_target("alice", &prefixes), None);
}

#[test]
fn foreground_needs_focus_and_no_minimize() {
    assert!(window_in_foreground(true, Some(false)));
    assert!(window_in_foreground(true, None));
    assert!(!window_in_foreground(true, Some(true)));
    assert!(!window_in_foreground(false, Some(false)));
    assert!(!window_in_foreground(false, None));
}

#[test]
fn startup_opens_on_the_splash_and_hands_off_by_language() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    assert_eq!(ui.get_screen(), "splash");
    assert_eq!(startup_next_screen(false), "language");
    assert_eq!(startup_next_screen(true), "connect");
    let logo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../resources/branding/cordiale.png");
    assert!(std::fs::metadata(logo).unwrap().len() > 0);
}

/// Rust cannot read the icon of a window, so the test reads the definitions:
/// the splash and the main window use the same Cordiale icon.
#[test]
fn splash_and_main_window_share_the_cordiale_icon() {
    let slint = include_str!("../ui/appwindow.slint");
    let icon = r#"icon: @image-url("../../../resources/branding/cordiale_icona_256.png");"#;
    for window in ["SplashWindow", "AppWindow"] {
        let definition = slint
            .split(&format!("export component {window} inherits Window {{"))
            .nth(1)
            .and_then(|rest| rest.split("export component ").next())
            .expect("window definition");
        assert!(
            definition.lines().any(|line| line.trim() == icon),
            "{window} must set the Cordiale icon"
        );
    }
}

#[test]
fn splash_hold_reads_milliseconds_with_a_limit() {
    use std::time::Duration;
    assert_eq!(startup::splash_hold(None), Duration::ZERO);
    assert_eq!(startup::splash_hold(Some("")), Duration::ZERO);
    assert_eq!(startup::splash_hold(Some("-1")), Duration::ZERO);
    assert_eq!(startup::splash_hold(Some("soon")), Duration::ZERO);
    assert_eq!(
        startup::splash_hold(Some(" 1500 ")),
        Duration::from_millis(1500)
    );
    assert_eq!(
        startup::splash_hold(Some("3600000")),
        Duration::from_secs(60)
    );
}

#[test]
fn splash_follows_the_startup_and_hands_off_once() {
    // A thread of its own: a thread takes one platform.
    std::thread::spawn(|| {
        let _clipboard = set_manual_clock_platform();
        let ui = AppWindow::new().unwrap();
        ui.set_next_screen("language".into());
        let splash = SplashWindow::new().unwrap();
        startup::begin(splash.clone_strong(), None);
        // The main window stays hidden and on no screen while the startup runs.
        startup::advance(&ui, startup::StartupStage::LoadingSettings);
        startup::advance(&ui, startup::StartupStage::SigningIn);
        assert_eq!(ui.get_screen(), "splash");
        assert_eq!(splash.get_stage(), 2);
        assert!(splash.get_progress() < 1.0);
        // The account is ready: the main window opens and the bar is full.
        ui.set_screen("connected".into());
        startup::finish(&ui, startup::startup_completed(&ui.get_screen()));
        assert_eq!(ui.get_screen(), "connected");
        assert_eq!(splash.get_progress(), 1.0);
        assert!(startup::take_window_saver().is_some());
        // The handoff runs once: a later call changes nothing.
        ui.set_screen("settings".into());
        startup::finish(&ui, true);
        assert_eq!(ui.get_screen(), "settings");
    })
    .join()
    .unwrap();
}

#[test]
fn failed_startup_opens_the_next_screen_without_a_full_bar() {
    std::thread::spawn(|| {
        let _clipboard = set_manual_clock_platform();
        let ui = AppWindow::new().unwrap();
        ui.set_next_screen("connect".into());
        let splash = SplashWindow::new().unwrap();
        startup::begin(splash.clone_strong(), None);
        startup::advance(&ui, startup::StartupStage::SigningIn);
        startup::advance(&ui, startup::StartupStage::LoadingAccount);
        // The account load failed: no screen was chosen, so the next one opens.
        assert!(!startup::startup_completed(&ui.get_screen()));
        startup::finish(&ui, false);
        assert_eq!(ui.get_screen(), "connect");
        assert!(splash.get_progress() < 1.0);
        assert_eq!(splash.get_stage(), 3);
    })
    .join()
    .unwrap();
}

#[test]
fn startup_stages_start_in_order_and_never_fill_the_bar() {
    use cordiale_core::bootstrap::BootstrapStage;
    use startup::StartupStage;
    let stages = [
        StartupStage::LoadingSettings,
        StartupStage::StartingServices,
        StartupStage::SigningIn,
        StartupStage::LoadingAccount,
        StartupStage::OpeningMainWindow,
    ];
    for pair in stages.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].progress() < pair[1].progress());
        assert_eq!(pair[0].index() + 1, pair[1].index());
    }
    assert_eq!(stages[0].progress(), 0.0);
    assert!(stages[4].progress() < 1.0);
    assert_eq!(
        StartupStage::from_bootstrap(BootstrapStage::SigningIn),
        StartupStage::SigningIn
    );
    assert_eq!(
        StartupStage::from_bootstrap(BootstrapStage::LoadingAccount),
        StartupStage::LoadingAccount
    );
}

#[test]
fn startup_handoff_keeps_a_screen_the_sign_in_chose() {
    assert_eq!(
        startup::screen_after_startup("splash", "connect"),
        "connect"
    );
    assert_eq!(
        startup::screen_after_startup("splash", "language"),
        "language"
    );
    assert_eq!(startup::screen_after_startup("totp", "connect"), "totp");
    assert_eq!(
        startup::screen_after_startup("connected", "connect"),
        "connected"
    );
    assert!(startup::startup_completed("connected"));
    assert!(!startup::startup_completed("splash"));
    assert!(!startup::startup_completed("connect"));
    assert!(!startup::startup_completed("totp"));
}

#[test]
fn splash_window_is_centered_on_its_monitor() {
    assert_eq!(
        centered_position(((0, 0), (1920, 1080)), (900, 600)),
        (510, 240)
    );
    assert_eq!(
        centered_position(((-1280, 100), (1280, 720)), (900, 600)),
        (-1090, 160)
    );
    // A window larger than the monitor stays at the monitor corner.
    assert_eq!(
        centered_position(((10, 20), (800, 600)), (900, 700)),
        (10, 20)
    );
}

#[test]
fn guest_login_refusals_get_their_own_status() {
    assert_eq!(
        login_refusal_kind("anon_collision"),
        Some("guest-nick-taken")
    );
    assert_eq!(login_refusal_kind("nick_in_use"), Some("guest-nick-in-use"));
    assert_eq!(
        login_refusal_kind("malformed_nick"),
        Some("guest-nick-invalid")
    );
    assert_eq!(
        login_refusal_kind("captcha_required"),
        Some("guest-captcha-required")
    );
    assert_eq!(login_refusal_kind("internal"), None);
    assert_eq!(
        login_refusal_kind("too_many_sessions"),
        Some("guest-too-many-sessions")
    );
    assert_eq!(
        login_refusal_kind("network_busy"),
        Some("guest-network-full")
    );
}

#[test]
fn blank_connect_form_is_guest_but_saved_profile_is_explicit() {
    assert!(ConnectCredential::FormValue(String::new()).is_guest_attempt());
    assert!(!ConnectCredential::FormValue("new-password".into()).is_guest_attempt());
    assert!(!ConnectCredential::SavedProfile.is_guest_attempt());
}

#[test]
fn guest_bearers_have_a_separate_server_scoped_credential_namespace() {
    let first = guest_bearer_service("https://one.example");
    let second = guest_bearer_service("https://two.example");
    assert_ne!(first, second);
    assert_ne!(first, "https://one.example");
    assert_ne!(first, login_password_service("https://one.example"));
}

#[test]
fn transient_guest_login_failures_preserve_the_previous_bearer() {
    let refused = |status: &str, code: &str| {
        BootstrapError::Login(LoginError::Refused {
            status: status.parse().expect("valid HTTP status"),
            code: Some(code.to_string()),
            retry_after: None,
        })
    };
    assert!(!stale_guest_bearer(&refused("503", "too_many_sessions")));
    assert!(!stale_guest_bearer(&refused("503", "network_busy")));
    assert!(!stale_guest_bearer(&refused("429", "too_many_attempts")));
    assert!(stale_guest_bearer(&refused("409", "anon_collision")));
    assert!(stale_guest_bearer(&BootstrapError::Login(
        LoginError::InvalidCredentials
    )));
}

#[test]
fn current_year_is_in_a_sane_range() {
    // Not pinned to an exact year (the test suite outlives any single
    // year): just guards against a unit mixup collapsing everything
    // to 1970 or overflowing wildly.
    let year = current_year();
    assert!((2020..2100).contains(&year));
}

#[test]
fn channel_topic_has_the_documented_shape() {
    assert_eq!(
        channel_topic("vjt", "libera", "#rust"),
        "grappa:user:vjt/network:libera/channel:#rust"
    );
}

#[test]
fn query_topic_uses_the_channel_segment_and_ascii_folded_nick() {
    assert_eq!(
        query_topic("vjt", "libera", "FrIeNd"),
        "grappa:user:vjt/network:libera/channel:friend"
    );
    assert_eq!(
        query_from_topic("vjt", "grappa:user:vjt/network:libera/channel:friend"),
        Some(("libera".to_string(), "friend".to_string()))
    );
    assert_eq!(
        query_from_topic("other", "grappa:user:vjt/network:libera/channel:friend"),
        None
    );
    assert_eq!(
        query_from_topic("vjt", "grappa:user:vjt/network:libera/channel:#rust"),
        Some(("libera".to_string(), "#rust".to_string()))
    );
    assert_eq!(
        query_from_topic("vjt", "grappa:user:vjt/network:libera/channel:"),
        None
    );
    assert_eq!(
        query_from_topic("vjt", "grappa:user:vjt/network:libera/channel:friend/extra"),
        None
    );
}

#[test]
fn boot_seeds_current_nicks_per_network_and_skips_missing_or_blank_values() {
    let nicks = network_nicks_from_entries(&[
        serde_json::json!({"slug": "libera", "nick": "OldNick"}),
        serde_json::json!({"slug": "azzurra", "nick": "  "}),
        serde_json::json!({"slug": "oftc"}),
        serde_json::json!({"nick": "orphan"}),
    ]);

    let expected: HashMap<String, String> = [("libera".to_string(), "OldNick".to_string())]
        .into_iter()
        .collect();
    assert_eq!(nicks, expected);
}

#[test]
fn own_nick_changed_maps_only_known_positive_network_ids() {
    let network_slugs: HashMap<i64, String> =
        [(7, "libera".to_string()), (9, "azzurra".to_string())]
            .into_iter()
            .collect();
    let valid = serde_json::json!({
        "kind": "own_nick_changed",
        "network_id": 7,
        "nick": "NewNick",
        "future_field": true
    });
    assert_eq!(
        parse_own_nick_changed(&valid, &network_slugs),
        Some(("libera".to_string(), "NewNick".to_string()))
    );

    for invalid in [
        serde_json::json!({"kind": "own_nick_changed", "network_id": 77, "nick": "NewNick"}),
        serde_json::json!({"kind": "own_nick_changed", "network_id": 0, "nick": "NewNick"}),
        serde_json::json!({"kind": "own_nick_changed", "network_id": 7, "nick": "  "}),
        serde_json::json!({"kind": "other_kind", "network_id": 7, "nick": "NewNick"}),
    ] {
        assert_eq!(parse_own_nick_changed(&invalid, &network_slugs), None);
    }
}

#[test]
fn away_confirmed_maps_present_and_away_for_known_networks() {
    let known_networks: HashMap<String, i64> =
        [("libera".to_string(), 7), ("azzurra".to_string(), 9)]
            .into_iter()
            .collect();

    for (state, expected) in [("present", AwayStatus::Present), ("away", AwayStatus::Away)] {
        let payload = serde_json::json!({
            "kind": "away_confirmed",
            "network": "libera",
            "state": state,
            "future_field": true
        });
        assert_eq!(
            parse_away_confirmed(&payload, &known_networks),
            Some(("libera".to_string(), expected))
        );
    }
}

#[test]
fn away_confirmed_rejects_unknown_network_and_invalid_state() {
    let known_networks: HashMap<String, i64> = [("libera".to_string(), 7)].into_iter().collect();

    for invalid in [
        serde_json::json!({
            "kind": "away_confirmed",
            "network": "unknown",
            "state": "away"
        }),
        serde_json::json!({
            "kind": "away_confirmed",
            "network": "libera",
            "state": "unknown"
        }),
        serde_json::json!({
            "kind": "away_confirmed",
            "network": "libera",
            "state": "awayish"
        }),
        serde_json::json!({
            "kind": "other_kind",
            "network": "libera",
            "state": "away"
        }),
        serde_json::json!({
            "kind": "away_confirmed",
            "network": "   ",
            "state": "present"
        }),
    ] {
        assert_eq!(parse_away_confirmed(&invalid, &known_networks), None);
    }
}

#[test]
fn session_identity_changed_preserves_true_with_null_account() {
    let network_slugs: HashMap<i64, String> = [(7, "libera".to_string())].into_iter().collect();
    let payload = serde_json::json!({
        "kind": "session_identity_changed",
        "network_id": 7,
        "identified": true,
        "account": null,
        "future_field": {"is_ignored": true}
    });

    assert_eq!(
        parse_session_identity_changed(&payload, &network_slugs),
        Some((
            "libera".to_string(),
            SessionIdentity {
                identified: true,
                account: None,
            }
        ))
    );
}

#[test]
fn session_identity_changed_rejects_unknown_network_and_invalid_fields() {
    let network_slugs: HashMap<i64, String> = [(7, "libera".to_string())].into_iter().collect();

    for invalid in [
        serde_json::json!({
            "kind": "session_identity_changed",
            "network_id": 8,
            "identified": true,
            "account": "vjt"
        }),
        serde_json::json!({
            "kind": "session_identity_changed",
            "network_id": "7",
            "identified": true,
            "account": "vjt"
        }),
        serde_json::json!({
            "kind": "session_identity_changed",
            "network_id": 7,
            "identified": "true",
            "account": "vjt"
        }),
        serde_json::json!({
            "kind": "session_identity_changed",
            "network_id": 7,
            "identified": true
        }),
        serde_json::json!({
            "kind": "session_identity_changed",
            "network_id": 7,
            "identified": true,
            "account": 42
        }),
        serde_json::json!({
            "kind": "other_kind",
            "network_id": 7,
            "identified": true,
            "account": null
        }),
    ] {
        assert_eq!(
            parse_session_identity_changed(&invalid, &network_slugs),
            None
        );
    }
}

#[test]
fn session_identity_changed_is_user_carrier_scoped_and_per_network() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("vjt".to_string());
    state.networks.network_ids = [("libera".to_string(), 7), ("azzurra".to_string(), 9)]
        .into_iter()
        .collect();
    let message_key = ("libera".to_string(), "#rust".to_string());
    state.transcript.messages.insert(
        message_key.clone(),
        vec![render_message(
            &serde_json::json!({"kind": "privmsg", "sender": "Alice", "body": "hello"}),
            None,
        )],
    );
    let identified_without_account = serde_json::json!({
        "kind": "session_identity_changed",
        "network_id": 7,
        "identified": true,
        "account": null
    });

    handle_session_identity_changed(
        &mut state,
        "grappa:user:vjt/network:libera/channel:#rust",
        &identified_without_account,
    );
    assert!(state.networks.session_identities.is_empty());

    handle_session_identity_changed(
        &mut state,
        "grappa:user:vjt",
        &serde_json::json!({
            "kind": "session_identity_changed",
            "network_id": 99,
            "identified": true,
            "account": "unknown"
        }),
    );
    assert!(state.networks.session_identities.is_empty());

    handle_session_identity_changed(&mut state, "grappa:user:vjt", &identified_without_account);
    handle_session_identity_changed(
        &mut state,
        "grappa:user:vjt",
        &serde_json::json!({
            "kind": "session_identity_changed",
            "network_id": 9,
            "identified": false,
            "account": "descriptive-account"
        }),
    );

    assert_eq!(
        state.networks.session_identities.get("libera"),
        Some(&SessionIdentity {
            identified: true,
            account: None,
        })
    );
    assert_eq!(
        state.networks.session_identities.get("azzurra"),
        Some(&SessionIdentity {
            identified: false,
            account: Some("descriptive-account".to_string()),
        })
    );
    assert_eq!(
        state.transcript.messages.get(&message_key).map(Vec::len),
        Some(1)
    );
}

fn isupport_payload(network_id: i64, casemapping: &str, frame_budget_base: u64) -> Value {
    serde_json::json!({
        "kind": "isupport_changed",
        "network_id": network_id,
        "chanmodes_a": ["b"],
        "chanmodes_b": ["k"],
        "chanmodes_c": ["l"],
        "chanmodes_d": ["i", "m"],
        "list_modes_queryable": ["b"],
        "prefix": {"o": "@", "v": "+"},
        "prefix_order": ["o", "v"],
        "chantypes": ["#"],
        "casemapping": casemapping,
        "maxlist": {"b": 100},
        "nicklen": 30,
        "channellen": null,
        "topiclen": 390,
        "frame_budget_base": frame_budget_base,
        "future_field": ["ignored"]
    })
}

/// An ISUPPORT snapshot with the CHANTYPES value `chantypes`.
pub(crate) fn isupport_with_chantypes(chantypes: &[&str]) -> IsupportState {
    let mut payload = isupport_payload(7, "rfc1459", 4096);
    payload["chantypes"] = serde_json::json!(chantypes);
    parse_isupport_changed(&payload)
        .expect("valid isupport payload")
        .state
}

#[test]
fn isupport_changed_is_user_carrier_scoped_and_replaces_only_its_network() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("vjt".to_string());
    state.networks.network_ids = [("libera".to_string(), 7), ("azzurra".to_string(), 9)]
        .into_iter()
        .collect();

    handle_isupport_changed(
        &mut state,
        "grappa:user:vjt",
        &isupport_payload(7, "rfc1459", 4096),
    );
    handle_isupport_changed(
        &mut state,
        "grappa:user:vjt",
        &isupport_payload(9, "ascii", 2048),
    );
    let azzurra = state
        .networks
        .isupport_by_network
        .get("azzurra")
        .expect("second network snapshot")
        .clone();

    handle_isupport_changed(
        &mut state,
        "grappa:user:vjt",
        &isupport_payload(7, "rfc1459_strict", 8192),
    );

    assert_eq!(
        state
            .networks
            .isupport_by_network
            .get("libera")
            .map(|state| state.frame_budget_base),
        Some(8192)
    );
    assert_eq!(
        state.networks.isupport_by_network.get("azzurra"),
        Some(&azzurra)
    );
}

#[test]
fn isupport_changed_rejects_bad_carrier_network_and_payload_without_mutation() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("vjt".to_string());
    state.networks.network_ids = [("libera".to_string(), 7)].into_iter().collect();

    handle_isupport_changed(
        &mut state,
        "grappa:user:vjt/network:libera/channel:#rust",
        &isupport_payload(7, "rfc1459", 4096),
    );
    handle_isupport_changed(
        &mut state,
        "grappa:user:vjt",
        &isupport_payload(99, "rfc1459", 4096),
    );
    handle_isupport_changed(
        &mut state,
        "grappa:user:vjt",
        &isupport_payload(7, "unicode", 4096),
    );

    assert!(state.networks.isupport_by_network.is_empty());

    handle_isupport_changed(
        &mut state,
        "grappa:user:vjt",
        &isupport_payload(7, "rfc1459", 4096),
    );
    let accepted = state.networks.isupport_by_network.clone();
    let mut invalid = isupport_payload(7, "rfc1459", 4096);
    invalid["maxlist"] = serde_json::json!({"b": 0});
    handle_isupport_changed(&mut state, "grappa:user:vjt", &invalid);

    assert_eq!(state.networks.isupport_by_network, accepted);
}

#[test]
fn umode_changed_preserves_ordered_set_and_replays_as_replacement() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("vjt".to_string());
    state.networks.network_ids = [("libera".to_string(), 7), ("azzurra".to_string(), 9)]
        .into_iter()
        .collect();

    let libera = serde_json::json!({
        "kind": "umode_changed",
        "network_id": 7,
        "modes": ["i", "w", "s"],
        "future_field": true
    });
    handle_umode_changed(&mut state, "grappa:user:vjt", &libera);
    handle_umode_changed(&mut state, "grappa:user:vjt", &libera);
    handle_umode_changed(
        &mut state,
        "grappa:user:vjt",
        &serde_json::json!({
            "kind": "umode_changed",
            "network_id": 9,
            "modes": ["w", "i"]
        }),
    );

    assert_eq!(state.networks.user_modes_by_network.len(), 2);
    assert_eq!(
        state.networks.user_modes_by_network["libera"],
        ["i", "w", "s"]
    );
    assert_eq!(state.networks.user_modes_by_network["azzurra"], ["w", "i"]);

    handle_umode_changed(
        &mut state,
        "grappa:user:vjt",
        &serde_json::json!({
            "kind": "umode_changed",
            "network_id": 7,
            "modes": []
        }),
    );
    assert!(state.networks.user_modes_by_network["libera"].is_empty());
    assert_eq!(state.networks.user_modes_by_network["azzurra"], ["w", "i"]);
}

#[test]
fn umode_changed_rejects_bad_carrier_network_and_payload_without_mutation() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("vjt".to_string());
    state.networks.network_ids = [("libera".to_string(), 7)].into_iter().collect();
    let accepted = serde_json::json!({
        "kind": "umode_changed",
        "network_id": 7,
        "modes": ["i", "w"]
    });

    handle_umode_changed(
        &mut state,
        "grappa:user:vjt/network:libera/channel:#rust",
        &accepted,
    );
    assert!(state.networks.user_modes_by_network.is_empty());

    handle_umode_changed(&mut state, "grappa:user:vjt", &accepted);
    let original = state.networks.user_modes_by_network.clone();
    for invalid in [
        serde_json::json!({"kind": "umode_changed", "network_id": 99, "modes": ["i"]}),
        serde_json::json!({"kind": "umode_changed", "network_id": 0, "modes": ["i"]}),
        serde_json::json!({"kind": "umode_changed", "network_id": "7", "modes": ["i"]}),
        serde_json::json!({"kind": "umode_changed", "network_id": 7, "modes": "iw"}),
        serde_json::json!({"kind": "umode_changed", "network_id": 7, "modes": ["i", 1]}),
        serde_json::json!({"kind": "umode_changed", "network_id": 7, "modes": ["i", "i"]}),
        serde_json::json!({"kind": "umode_changed", "network_id": 7, "modes": ["+i"]}),
        serde_json::json!({"kind": "umode_changed", "network_id": 7, "modes": [""]}),
        serde_json::json!({"kind": "other_kind", "network_id": 7, "modes": ["s"]}),
    ] {
        handle_umode_changed(&mut state, "grappa:user:vjt", &invalid);
        assert_eq!(state.networks.user_modes_by_network, original);
    }
}

#[test]
fn supported_umodes_changed_is_separate_ordered_per_network_and_replays_as_replacement() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("vjt".to_string());
    state.networks.network_ids = [("libera".to_string(), 7), ("azzurra".to_string(), 9)]
        .into_iter()
        .collect();

    handle_umode_changed(
        &mut state,
        "grappa:user:vjt",
        &serde_json::json!({
            "kind": "umode_changed",
            "network_id": 7,
            "modes": ["i"]
        }),
    );
    let libera = serde_json::json!({
        "kind": "supported_umodes_changed",
        "network_id": 7,
        "modes": ["i", "w", "s"],
        "future_field": true
    });
    handle_supported_umodes_changed(&mut state, "grappa:user:vjt", &libera);
    handle_supported_umodes_changed(&mut state, "grappa:user:vjt", &libera);
    handle_supported_umodes_changed(
        &mut state,
        "grappa:user:vjt",
        &serde_json::json!({
            "kind": "supported_umodes_changed",
            "network_id": 9,
            "modes": ["w", "i"]
        }),
    );

    assert_eq!(state.networks.supported_user_modes_by_network.len(), 2);
    assert_eq!(
        state.networks.supported_user_modes_by_network["libera"],
        ["i", "w", "s"]
    );
    assert_eq!(
        state.networks.supported_user_modes_by_network["azzurra"],
        ["w", "i"]
    );
    assert_eq!(state.networks.user_modes_by_network["libera"], ["i"]);

    handle_supported_umodes_changed(
        &mut state,
        "grappa:user:vjt",
        &serde_json::json!({
            "kind": "supported_umodes_changed",
            "network_id": 7,
            "modes": []
        }),
    );
    assert!(state.networks.supported_user_modes_by_network["libera"].is_empty());
    assert_eq!(
        state.networks.supported_user_modes_by_network["azzurra"],
        ["w", "i"]
    );
    assert_eq!(state.networks.user_modes_by_network["libera"], ["i"]);
}

#[test]
fn supported_umodes_changed_rejects_bad_carrier_network_and_payload_without_mutation() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("vjt".to_string());
    state.networks.network_ids = [("libera".to_string(), 7)].into_iter().collect();
    let accepted = serde_json::json!({
        "kind": "supported_umodes_changed",
        "network_id": 7,
        "modes": ["i", "w"]
    });

    handle_supported_umodes_changed(
        &mut state,
        "grappa:user:vjt/network:libera/channel:#rust",
        &accepted,
    );
    assert!(state.networks.supported_user_modes_by_network.is_empty());

    handle_supported_umodes_changed(&mut state, "grappa:user:vjt", &accepted);
    let original = state.networks.supported_user_modes_by_network.clone();
    for invalid in [
        serde_json::json!({"kind": "supported_umodes_changed", "network_id": 99, "modes": ["i"]}),
        serde_json::json!({"kind": "supported_umodes_changed", "network_id": 0, "modes": ["i"]}),
        serde_json::json!({"kind": "supported_umodes_changed", "network_id": "7", "modes": ["i"]}),
        serde_json::json!({"kind": "supported_umodes_changed", "network_id": 7, "modes": "iw"}),
        serde_json::json!({"kind": "supported_umodes_changed", "network_id": 7, "modes": ["i", 1]}),
        serde_json::json!({"kind": "supported_umodes_changed", "network_id": 7, "modes": ["i", "i"]}),
        serde_json::json!({"kind": "supported_umodes_changed", "network_id": 7, "modes": ["+i"]}),
        serde_json::json!({"kind": "supported_umodes_changed", "network_id": 7, "modes": ["-i"]}),
        serde_json::json!({"kind": "supported_umodes_changed", "network_id": 7, "modes": [""]}),
        serde_json::json!({"kind": "other_kind", "network_id": 7, "modes": ["s"]}),
    ] {
        handle_supported_umodes_changed(&mut state, "grappa:user:vjt", &invalid);
        assert_eq!(state.networks.supported_user_modes_by_network, original);
    }
}

#[test]
fn late_away_confirmation_updates_one_network_without_resetting_other_state() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("vjt".to_string());
    state.networks.network_ids = [("libera".to_string(), 7), ("azzurra".to_string(), 9)]
        .into_iter()
        .collect();
    state
        .networks
        .away_states
        .insert("azzurra".to_string(), AwayStatus::Present);

    // `mentions_bundle` remains an independent gap. This models existing
    // message state and ensures an away ACK can't clear broader UI state.
    let message_key = ("libera".to_string(), "#rust".to_string());
    let existing_messages = vec![render_message(
        &serde_json::json!({"kind": "privmsg", "sender": "Alice", "body": "hello"}),
        None,
    )];
    state
        .transcript
        .messages
        .insert(message_key.clone(), existing_messages.clone());

    let away_payload = serde_json::json!({
        "kind": "away_confirmed",
        "network": "libera",
        "state": "away"
    });
    handle_away_confirmed(
        &mut state,
        "grappa:user:vjt/network:libera/channel:#rust",
        &away_payload,
    );
    assert!(!state.networks.away_states.contains_key("libera"));

    handle_away_confirmed(&mut state, "grappa:user:vjt", &away_payload);

    assert_eq!(
        state.networks.away_states.get("libera"),
        Some(&AwayStatus::Away)
    );
    assert_eq!(
        state.networks.away_states.get("azzurra"),
        Some(&AwayStatus::Present)
    );
    assert_eq!(
        state.transcript.messages.get(&message_key).map(Vec::len),
        Some(existing_messages.len())
    );
    assert_eq!(
        state
            .transcript
            .messages
            .get(&message_key)
            .and_then(|messages| messages.first())
            .map(|message| message.text.as_str()),
        Some("hello")
    );

    // A late repeat is idempotent; a later server-confirmed return to
    // present is a normal per-network state transition.
    assert!(!apply_away_confirmed(
        &mut state.networks.away_states,
        "libera",
        AwayStatus::Away
    ));
    assert!(apply_away_confirmed(
        &mut state.networks.away_states,
        "libera",
        AwayStatus::Present
    ));
    assert_eq!(
        state.networks.away_states.get("libera"),
        Some(&AwayStatus::Present)
    );
    assert_eq!(
        state.transcript.messages.get(&message_key).map(Vec::len),
        Some(existing_messages.len())
    );
    assert_eq!(
        state
            .transcript
            .messages
            .get(&message_key)
            .and_then(|messages| messages.first())
            .map(|message| message.text.as_str()),
        Some("hello")
    );
}

#[test]
fn channels_changed_signal_requires_exact_kind_and_user_topic() {
    let payload = serde_json::json!({"kind": "channels_changed"});
    assert!(is_channels_changed_signal(
        "vjt",
        "grappa:user:vjt",
        &payload
    ));
    assert!(!is_channels_changed_signal(
        "vjt",
        "grappa:user:someone-else",
        &payload
    ));
    assert!(!is_channels_changed_signal(
        "vjt",
        "grappa:user:vjt/network:libera/channel:#rust",
        &payload
    ));
    assert!(!is_channels_changed_signal(
        "vjt",
        "grappa:user:vjt",
        &serde_json::json!({"kind": "message"})
    ));
}

#[test]
fn channels_changed_reconciles_authoritative_topics_idempotently() {
    let entry = |channel: &str| {
        (
            "libera".to_string(),
            channel.to_string(),
            channel.to_string(),
        )
    };
    let user = "vjt";
    let mut state = WorkerState::new();
    let initial = vec![entry("#alpha"), entry("#beta")];

    assert_eq!(
        reconcile_channel_entries(&mut state, user, initial.clone()),
        vec![
            ChannelTopicAction::Join(channel_topic(user, "libera", "#alpha")),
            ChannelTopicAction::Join(channel_topic(user, "libera", "#beta")),
        ]
    );
    assert_eq!(state.windows.channel_entries, initial);
    assert!(reconcile_channel_entries(&mut state, user, initial).is_empty());

    let updated = vec![entry("#beta"), entry("#gamma")];
    assert_eq!(
        reconcile_channel_entries(&mut state, user, updated.clone()),
        vec![
            ChannelTopicAction::Leave(channel_topic(user, "libera", "#alpha")),
            ChannelTopicAction::Join(channel_topic(user, "libera", "#gamma")),
        ]
    );
    assert_eq!(state.windows.channel_entries, updated);
    assert_eq!(state.windows.channel_topics.len(), 2);
    assert!(reconcile_channel_entries(&mut state, user, updated).is_empty());
}

#[test]
fn channels_changed_keeps_topics_owned_by_queries_and_own_nick_listener() {
    let user = "vjt";
    let mut state = WorkerState::new();
    state.transcript.query_windows.push(QueryWindow {
        network: "libera".to_string(),
        target_nick: "Peer".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    });
    state
        .transcript
        .stale_query_topics
        .insert(query_window_key("libera", "FormerPeer"));
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "OwnNick".to_string());

    let active_query_topic = query_topic(user, "libera", "Peer");
    let stale_query_topic = query_topic(user, "libera", "FormerPeer");
    let own_topic = own_nick_listener_topic(user, "libera", "OwnNick");
    let channel_only_topic = channel_topic(user, "libera", "orphan");
    state.windows.channel_topics.extend([
        active_query_topic.clone(),
        stale_query_topic.clone(),
        own_topic.clone(),
        channel_only_topic.clone(),
    ]);
    state.conn.joined_topics = state.windows.channel_topics.clone();

    assert_eq!(
        reconcile_channel_entries(&mut state, user, Vec::new()),
        vec![ChannelTopicAction::Leave(channel_only_topic.clone())]
    );
    assert!(state.conn.joined_topics.contains(&active_query_topic));
    assert!(state.conn.joined_topics.contains(&stale_query_topic));
    assert!(state.conn.joined_topics.contains(&own_topic));
    assert!(!state.conn.joined_topics.contains(&channel_only_topic));
    assert!(state.windows.channel_topics.is_empty());
}

#[test]
fn own_nick_rename_leaves_old_topic_before_joining_new_topic() {
    let mut state = WorkerState::new();
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "OldNick".to_string());
    state
        .networks
        .own_nicks
        .insert("azzurra".to_string(), "AwayNick".to_string());
    let old_topic = own_nick_listener_topic("vjt", "libera", "OldNick");
    let new_topic = own_nick_listener_topic("vjt", "libera", "NewNick");
    let other_topic = own_nick_listener_topic("vjt", "azzurra", "AwayNick");
    state
        .conn
        .joined_topics
        .extend([old_topic.clone(), other_topic.clone()]);
    state.conn.own_listener_ready.insert(old_topic.clone());
    state.conn.own_listener_ready.insert(other_topic.clone());

    let actions = apply_own_nick_change(&mut state, "vjt", "libera", "NewNick");

    assert_eq!(
        actions,
        vec![
            OwnNickListenerAction::Leave(old_topic.clone()),
            OwnNickListenerAction::Join(new_topic.clone()),
        ]
    );
    assert!(!state.conn.joined_topics.contains(&old_topic));
    assert!(state.conn.joined_topics.contains(&new_topic));
    assert!(!state.conn.own_listener_ready.contains(&old_topic));
    assert!(!state.conn.own_listener_ready.contains(&new_topic));
    assert!(state.conn.joined_topics.contains(&other_topic));
    assert!(state.conn.own_listener_ready.contains(&other_topic));
    assert_eq!(
        state.networks.own_nicks.get("libera").map(String::as_str),
        Some("NewNick")
    );
    assert_eq!(
        state.networks.own_nicks.get("azzurra").map(String::as_str),
        Some("AwayNick")
    );
}

#[test]
fn own_nick_rename_keeps_old_topic_when_an_open_query_owns_it() {
    let mut state = WorkerState::new();
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "OldNick".to_string());
    state.conn.identifier = Some("vjt".to_string());
    state.transcript.query_windows.push(QueryWindow {
        network: "libera".to_string(),
        target_nick: "OldNick".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    });
    let old_topic = own_nick_listener_topic("vjt", "libera", "OldNick");
    let new_topic = own_nick_listener_topic("vjt", "libera", "NewNick");
    let old_query = query_window_key("libera", "OldNick");
    state.conn.joined_topics.insert(old_topic.clone());
    state.conn.own_listener_ready.insert(old_topic.clone());
    state.transcript.query_joined.insert(old_query.clone());
    state.transcript.query_ready.insert(old_query.clone());

    let actions = apply_own_nick_change(&mut state, "vjt", "libera", "NewNick");

    assert_eq!(
        actions,
        vec![OwnNickListenerAction::Join(new_topic.clone())]
    );
    assert!(state.conn.joined_topics.contains(&old_topic));
    assert!(!state.conn.own_listener_ready.contains(&old_topic));
    assert!(state.conn.joined_topics.contains(&new_topic));
    assert!(!state.conn.own_listener_ready.contains(&new_topic));
    assert!(state.transcript.query_joined.contains(&old_query));
    assert!(state.transcript.query_ready.contains(&old_query));
    assert_eq!(
        own_nick_listener_network_for_topic(&state, &old_topic),
        None
    );
    assert!(matches!(
        resolve_query_topic(
            &state.transcript.query_windows,
            &state.transcript.stale_query_topics,
            "libera",
            "OldNick"
        ),
        QueryTopicResolution::Active(_)
    ));
}

#[test]
fn own_nick_case_only_change_updates_spelling_without_rejoining() {
    let mut state = WorkerState::new();
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "Foo".to_string());
    let topic = own_nick_listener_topic("vjt", "libera", "Foo");
    state.conn.joined_topics.insert(topic.clone());
    state.conn.own_listener_ready.insert(topic.clone());

    let actions = apply_own_nick_change(&mut state, "vjt", "libera", "fOO");

    assert!(actions.is_empty());
    assert_eq!(
        state.networks.own_nicks.get("libera").map(String::as_str),
        Some("fOO")
    );
    assert!(state.conn.joined_topics.contains(&topic));
    assert!(state.conn.own_listener_ready.contains(&topic));
}

fn home_nick_state() -> WorkerState {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("vjt".to_string());
    for (network, id, nick) in [("libera", 1, "Foo"), ("oftc", 2, "Bar")] {
        state.networks.network_ids.insert(network.to_string(), id);
        state
            .networks
            .own_nicks
            .insert(network.to_string(), nick.to_string());
    }
    state
}

fn home_nick_of(state: &WorkerState, network: &str) -> String {
    home::home_rows(&state.home, home_row_inputs(state))
        .into_iter()
        .find(|row| row.network == network)
        .map(|row| row.nick)
        .unwrap_or_default()
}

fn own_nick_changed_payload(network_id: i64, nick: &str) -> Value {
    serde_json::json!({"kind": "own_nick_changed", "network_id": network_id, "nick": nick})
}

#[test]
fn own_nick_change_reaches_only_the_affected_home_row() {
    let mut state = home_nick_state();

    let network = handle_own_nick_changed(
        &mut state,
        "grappa:user:vjt",
        &own_nick_changed_payload(1, "NewNick"),
    );

    assert_eq!(network.as_deref(), Some("libera"));
    assert_eq!(home_nick_of(&state, "libera"), "NewNick");
    assert_eq!(home_nick_of(&state, "oftc"), "Bar");
}

#[test]
fn own_nick_case_change_reaches_the_home_row() {
    let mut state = home_nick_state();

    let network = handle_own_nick_changed(
        &mut state,
        "grappa:user:vjt",
        &own_nick_changed_payload(1, "fOO"),
    );

    assert_eq!(network.as_deref(), Some("libera"));
    assert_eq!(home_nick_of(&state, "libera"), "fOO");
    assert_eq!(home_nick_of(&state, "oftc"), "Bar");
}

#[test]
fn invalid_own_nick_change_leaves_home_rows_unchanged() {
    let mut state = home_nick_state();
    let invalid = [
        ("grappa:user:other", own_nick_changed_payload(1, "NewNick")),
        ("grappa:user:vjt", own_nick_changed_payload(99, "NewNick")),
        ("grappa:user:vjt", own_nick_changed_payload(0, "NewNick")),
        ("grappa:user:vjt", own_nick_changed_payload(1, "  ")),
        (
            "grappa:user:vjt",
            serde_json::json!({"kind": "other", "network_id": 1, "nick": "NewNick"}),
        ),
        (
            "grappa:user:vjt",
            serde_json::json!({"kind": "own_nick_changed", "nick": "NewNick"}),
        ),
    ];

    for (topic, payload) in invalid {
        assert_eq!(handle_own_nick_changed(&mut state, topic, &payload), None);
    }

    assert_eq!(home_nick_of(&state, "libera"), "Foo");
    assert_eq!(home_nick_of(&state, "oftc"), "Bar");
}

#[test]
fn own_nick_listener_readiness_requires_ack_and_fails_closed_without_it() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("vjt".to_string());
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "OldNick".to_string());
    let old_topic = own_nick_listener_topic("vjt", "libera", "OldNick");
    let new_topic = own_nick_listener_topic("vjt", "libera", "NewNick");
    state.conn.joined_topics.insert(old_topic.clone());
    state.conn.own_listener_ready.insert(old_topic.clone());

    assert_eq!(
        apply_own_nick_change(&mut state, "vjt", "libera", "NewNick"),
        vec![
            OwnNickListenerAction::Leave(old_topic.clone()),
            OwnNickListenerAction::Join(new_topic.clone()),
        ]
    );
    // A join with no reply (including a timeout) never reaches the
    // positive-ACK transition and must remain unusable for DM routing.
    assert!(!state.conn.own_listener_ready.contains(&new_topic));
    assert_eq!(
        handle_own_nick_listener_join_reply(&mut state, &new_topic, Some("error")),
        OwnNickListenerJoinReply::Rejected
    );
    assert!(!state.conn.own_listener_ready.contains(&new_topic));
    assert_eq!(
        handle_own_nick_listener_join_reply(&mut state, &new_topic, None),
        OwnNickListenerJoinReply::Rejected
    );
    assert!(!state.conn.own_listener_ready.contains(&new_topic));
    assert_eq!(
        handle_own_nick_listener_join_reply(&mut state, &new_topic, Some("ok")),
        OwnNickListenerJoinReply::Accepted
    );
    assert!(state.conn.own_listener_ready.contains(&new_topic));
    assert_eq!(
        handle_own_nick_listener_join_reply(&mut state, &old_topic, Some("ok")),
        OwnNickListenerJoinReply::Untracked
    );
    assert!(!state.conn.own_listener_ready.contains(&old_topic));
}

#[test]
fn own_nick_listener_accepts_privmsg_and_action() {
    assert!(own_nick_listener_accepts_inbound_dm(&serde_json::json!({
        "kind": "privmsg"
    })));
    assert!(own_nick_listener_accepts_inbound_dm(&serde_json::json!({
        "kind": "action"
    })));
}

#[test]
fn own_nick_listener_rejects_non_dm_kinds() {
    assert!(!own_nick_listener_accepts_inbound_dm(&serde_json::json!({
        "kind": "notice"
    })));
}

#[test]
fn own_nick_dm_is_appended_only_to_an_authoritative_existing_query() {
    let mut state = WorkerState::new();
    state.transcript.query_windows = vec![QueryWindow {
        network: "libera".to_string(),
        target_nick: "Peer".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    }];
    let inbound = serde_json::json!({
        "kind": "privmsg",
        "sender": "peer",
        "body": "inbound DM",
        "id": 41
    });

    let key = own_nick_dm_query_key(&state, "libera", &inbound).unwrap();
    assert_eq!(key, ("libera".to_string(), "Peer".to_string()));
    let identity = query_window_key(&key.0, &key.1);
    require_query_full_history_if_unready(&mut state, &key);
    assert!(append_query_live_message(&mut state, &key, &inbound, Some("message")).is_some());
    assert_eq!(
        state.transcript.messages.get(&key).unwrap()[0]
            .text
            .as_str(),
        "inbound DM"
    );
    assert_eq!(
        query_history_fetch_window(&state, &identity, &key),
        (None, None)
    );

    let unknown_sender = serde_json::json!({
        "kind": "privmsg",
        "sender": "not-listed",
        "body": "do not invent a query",
        "id": 42
    });
    assert_eq!(
        own_nick_dm_query_key(&state, "libera", &unknown_sender),
        None
    );
    assert_eq!(own_nick_dm_query_key(&state, "azzurra", &inbound), None);
    assert_eq!(state.transcript.query_windows.len(), 1);
    assert_eq!(state.transcript.messages.len(), 1);
}

#[test]
fn own_nick_dm_fifo_waits_for_snapshot_then_merges_with_history_by_id() {
    let mut state = WorkerState::new();
    let first = serde_json::json!({
        "kind": "privmsg",
        "sender": "peer",
        "body": "first buffered",
        "id": 41,
        "server_time": 2_000
    });
    let second = serde_json::json!({
        "kind": "privmsg",
        "sender": "peer",
        "body": "second buffered",
        "id": 42,
        "server_time": 3_000
    });

    assert_eq!(own_nick_dm_query_key(&state, "libera", &first), None);
    buffer_pending_own_nick_dm(&mut state, "libera", &first, "message");
    buffer_pending_own_nick_dm(&mut state, "libera", &second, "message");
    assert_eq!(state.transcript.pending_own_nick_dms.len(), 2);
    assert!(state.transcript.messages.is_empty());

    let query = QueryWindow {
        network: "libera".to_string(),
        target_nick: "Peer".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    };
    assert!(!apply_query_windows_snapshot(&mut state, vec![query]));
    drain_pending_own_nick_dms(&mut state);

    let key = ("libera".to_string(), "Peer".to_string());
    let identity = query_window_key(&key.0, &key.1);
    assert!(state.transcript.pending_own_nick_dms.is_empty());
    assert!(state
        .transcript
        .query_full_history_required
        .contains(&identity));
    assert_eq!(
        query_history_fetch_window(&state, &identity, &key),
        (None, None)
    );
    assert_eq!(
        state.transcript.messages[&key]
            .iter()
            .filter_map(|message| message.message_id)
            .collect::<Vec<_>>(),
        vec![41, 42]
    );

    merge_query_history(
        &mut state,
        &key,
        &[
            serde_json::json!({
                "kind": "privmsg",
                "sender": "peer",
                "body": "older history",
                "id": 40,
                "server_time": 1_000
            }),
            serde_json::json!({
                "kind": "privmsg",
                "sender": "peer",
                "body": "duplicate history row",
                "id": 41,
                "server_time": 2_000
            }),
        ],
    );

    let messages = &state.transcript.messages[&key];
    assert_eq!(
        messages
            .iter()
            .filter_map(|message| message.message_id)
            .collect::<Vec<_>>(),
        vec![40, 41, 42]
    );
    assert_eq!(messages[1].text, "first buffered");
    state
        .transcript
        .query_full_history_required
        .remove(&identity);
    assert_eq!(
        query_history_fetch_window(&state, &identity, &key),
        (Some(42), Some(200))
    );
}

#[test]
fn own_nick_dm_buffer_is_bounded_and_unconfirmed_queries_are_discarded() {
    let mut state = WorkerState::new();
    for id in 0..(MAX_PENDING_OWN_NICK_DMS + 2) {
        let payload = serde_json::json!({
            "kind": "privmsg",
            "sender": "unlisted",
            "body": format!("message {id}"),
            "id": id as i64,
            "server_time": id as i64
        });
        buffer_pending_own_nick_dm(&mut state, "libera", &payload, "message");
    }
    assert_eq!(
        state.transcript.pending_own_nick_dms.len(),
        MAX_PENDING_OWN_NICK_DMS
    );
    assert_eq!(
        state
            .transcript
            .pending_own_nick_dms
            .front()
            .unwrap()
            .payload["id"]
            .as_i64(),
        Some(2)
    );
    // The overflow is recovered from history if the query opens.
    let identity = query_window_key("libera", "unlisted");
    assert!(state
        .transcript
        .query_full_history_required
        .contains(&identity));

    assert!(!apply_query_windows_snapshot(&mut state, Vec::new()));
    drain_pending_own_nick_dms(&mut state);
    assert!(state.transcript.pending_own_nick_dms.is_empty());
    assert!(!state
        .transcript
        .query_full_history_required
        .contains(&identity));
    assert!(state.transcript.query_windows.is_empty());
    assert!(state.transcript.messages.is_empty());
}

#[test]
fn channel_shaped_topics_distinguish_active_stale_and_normal_windows() {
    let active = QueryWindow {
        network: "libera".to_string(),
        target_nick: "peer".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    };
    let stale: std::collections::HashSet<(String, String)> =
        [query_window_key("libera", "oldpeer")]
            .into_iter()
            .collect();
    let windows = vec![active.clone()];

    assert!(matches!(
        resolve_query_topic(&windows, &stale, "libera", "PEER"),
        QueryTopicResolution::Active(query) if query == &active
    ));
    assert!(matches!(
        resolve_query_topic(&windows, &stale, "libera", "oldpeer"),
        QueryTopicResolution::Stale
    ));
    assert!(matches!(
        resolve_query_topic(&windows, &stale, "libera", "#rust"),
        QueryTopicResolution::Untracked
    ));
}

#[test]
fn query_windows_snapshot_maps_ids_and_preserves_server_order() {
    let network_slugs: HashMap<i64, String> =
        [(1, "libera".to_string()), (2, "azzurra".to_string())]
            .into_iter()
            .collect();
    let payload = serde_json::json!({
        "kind": "query_windows_list",
        "windows": {
            "1": [
                {"network_id": 1, "target_nick": "older", "opened_at": "2026-09-21T10:00:00Z"},
                {"network_id": 1, "target_nick": "newer", "opened_at": "2026-09-21T11:00:00Z"}
            ],
            "2": [
                {"network_id": 2, "target_nick": "peer", "opened_at": "2026-09-21T12:00:00+02:00"}
            ]
        },
        "future_field": true
    });

    let queries = parse_query_windows_list(&payload, &network_slugs).unwrap();
    assert_eq!(queries.len(), 3);
    assert_eq!(queries[0].network, "libera");
    assert_eq!(queries[0].target_nick, "older");
    assert_eq!(queries[1].target_nick, "newer");
    assert_eq!(queries[2].network, "azzurra");

    let grouped = network_groups_data(
        &[],
        &queries,
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::new(),
    );
    let libera = grouped.iter().find(|group| group.0 == "libera").unwrap();
    assert_eq!(libera.3[0].0, "older");
    assert_eq!(libera.3[1].0, "newer");
}

#[test]
fn query_windows_snapshot_accepts_empty_and_rejects_invalid_rows_atomically() {
    let network_slugs: HashMap<i64, String> = [(1, "libera".to_string())].into_iter().collect();
    let empty = serde_json::json!({"kind": "query_windows_list", "windows": {}});
    assert_eq!(
        parse_query_windows_list(&empty, &network_slugs),
        Some(Vec::new())
    );

    let bad_timestamp = serde_json::json!({
        "kind": "query_windows_list",
        "windows": {"1": [{
            "network_id": 1,
            "target_nick": "peer",
            "opened_at": "not-rfc3339"
        }]}
    });
    assert_eq!(
        parse_query_windows_list(&bad_timestamp, &network_slugs),
        None
    );

    let mismatched_id = serde_json::json!({
        "kind": "query_windows_list",
        "windows": {"1": [{
            "network_id": 2,
            "target_nick": "peer",
            "opened_at": "2026-09-21T10:00:00Z"
        }]}
    });
    assert_eq!(
        parse_query_windows_list(&mismatched_id, &network_slugs),
        None
    );

    let unknown_network = serde_json::json!({
        "kind": "query_windows_list",
        "windows": {"9": []}
    });
    assert_eq!(
        parse_query_windows_list(&unknown_network, &network_slugs),
        None
    );

    let duplicate_folded_nick = serde_json::json!({
        "kind": "query_windows_list",
        "windows": {"1": [
            {"network_id": 1, "target_nick": "Peer", "opened_at": "2026-09-21T10:00:00Z"},
            {"network_id": 1, "target_nick": "peer", "opened_at": "2026-09-21T11:00:00Z"}
        ]}
    });
    assert_eq!(
        parse_query_windows_list(&duplicate_folded_nick, &network_slugs),
        None
    );
}

#[test]
fn query_windows_snapshot_replaces_state_and_migrates_unambiguous_rename() {
    let old = QueryWindow {
        network: "libera".to_string(),
        target_nick: "oldnick".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    };
    let renamed = QueryWindow {
        network: "libera".to_string(),
        target_nick: "newnick".to_string(),
        opened_at: "2026-09-21T12:00:00+02:00".to_string(),
        dm_conversation_id: None,
    };
    let old_key = (old.network.clone(), old.target_nick.clone());
    let new_key = (renamed.network.clone(), renamed.target_nick.clone());
    let mut state = WorkerState::new();
    state.transcript.query_windows = vec![old.clone()];
    state
        .transcript
        .query_joined
        .insert(query_window_key(&old.network, &old.target_nick));
    state
        .transcript
        .query_ready
        .insert(query_window_key(&old.network, &old.target_nick));
    state.windows.current_query = true;
    state.windows.current_query_ready = true;
    state.windows.current_channel = Some(old_key.clone());
    state
        .transcript
        .messages
        .insert(old_key.clone(), Vec::new());
    state
        .transcript
        .drafts
        .insert(old_key.clone(), "unsent draft".to_string());

    let previous = state.transcript.query_windows.clone();
    assert!(!apply_query_windows_snapshot(
        &mut state,
        vec![renamed.clone()]
    ));
    reconcile_query_topic_tracking(&mut state, &previous);
    assert_eq!(state.transcript.query_windows, vec![renamed]);
    assert_eq!(state.windows.current_channel, Some(new_key.clone()));
    assert!(!state.windows.current_query_ready);
    assert!(state
        .transcript
        .query_joined
        .contains(&query_window_key(&old.network, &old.target_nick)));
    assert!(!state
        .transcript
        .query_ready
        .contains(&query_window_key(&old.network, &old.target_nick)));
    assert!(state
        .transcript
        .stale_query_topics
        .contains(&query_window_key(&old.network, &old.target_nick)));
    assert!(state.transcript.messages.contains_key(&new_key));
    assert_eq!(
        state.transcript.drafts.get(&new_key).map(String::as_str),
        Some("unsent draft")
    );

    let previous = state.transcript.query_windows.clone();
    assert!(apply_query_windows_snapshot(&mut state, Vec::new()));
    reconcile_query_topic_tracking(&mut state, &previous);
    assert!(state.transcript.query_windows.is_empty());
    assert!(!state.windows.current_query);
    assert_eq!(state.windows.current_channel, None);
}

#[test]
fn query_windows_snapshot_migrates_cache_on_case_only_nick_change() {
    let old = QueryWindow {
        network: "libera".to_string(),
        target_nick: "foo".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    };
    let recased = QueryWindow {
        network: "libera".to_string(),
        target_nick: "Foo".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    };
    let old_key = (old.network.clone(), old.target_nick.clone());
    let recased_key = (recased.network.clone(), recased.target_nick.clone());
    let identity = query_window_key(&old.network, &old.target_nick);
    let topic = query_topic("vjt", &old.network, &old.target_nick);
    let mut state = WorkerState::new();
    state.transcript.query_windows = vec![old.clone()];
    state.transcript.query_joined.insert(identity.clone());
    state.transcript.query_ready.insert(identity.clone());
    state.conn.joined_topics.insert(topic.clone());
    state.transcript.messages.insert(
        old_key.clone(),
        vec![RenderedMessage {
            timestamp: "10:00".to_string(),
            nick: Some("foo".to_string()),
            text: "retained history".to_string(),
            italic: false,
            message_id: Some(1),
            server_time: Some(1),
            presence_noise: false,
            rename_to: None,
            event_nick: None,
            nick_spans: Vec::new(),
            encrypted: false,
            dcc_result: None,
        }],
    );
    state
        .transcript
        .drafts
        .insert(old_key.clone(), "unsent draft".to_string());

    let previous = state.transcript.query_windows.clone();
    assert!(!apply_query_windows_snapshot(
        &mut state,
        vec![recased.clone()]
    ));
    reconcile_query_topic_tracking(&mut state, &previous);

    assert_eq!(state.transcript.query_windows, vec![recased]);
    assert!(!state.transcript.messages.contains_key(&old_key));
    assert_eq!(
        state.transcript.messages[&recased_key][0].text,
        "retained history"
    );
    assert!(!state.transcript.drafts.contains_key(&old_key));
    assert_eq!(
        state
            .transcript
            .drafts
            .get(&recased_key)
            .map(String::as_str),
        Some("unsent draft")
    );
    assert!(state.transcript.query_joined.contains(&identity));
    assert!(state.transcript.query_ready.contains(&identity));
    assert!(state.conn.joined_topics.contains(&topic));
    assert!(!state.transcript.stale_query_topics.contains(&identity));
}

#[test]
fn query_window_rename_matching_refuses_ambiguous_open_times() {
    let old_one = QueryWindow {
        network: "libera".to_string(),
        target_nick: "old-one".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    };
    let old_two = QueryWindow {
        network: "libera".to_string(),
        target_nick: "old-two".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    };
    let new_one = QueryWindow {
        network: "libera".to_string(),
        target_nick: "new-one".to_string(),
        opened_at: "2026-09-21T12:00:00+02:00".to_string(),
        dm_conversation_id: None,
    };
    let new_two = QueryWindow {
        network: "libera".to_string(),
        target_nick: "new-two".to_string(),
        opened_at: "2026-09-21T12:00:00+02:00".to_string(),
        dm_conversation_id: None,
    };

    assert!(query_window_renames(&[old_one, old_two], &[new_one, new_two]).is_empty());
}

#[test]
fn query_window_rename_matching_uses_conversation_id_over_open_time() {
    let window = |nick: &str, id: Option<i64>| QueryWindow {
        network: "libera".to_string(),
        target_nick: nick.to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: id,
    };
    // Same opening instant makes these ambiguous without ids.
    let previous = [window("old-one", Some(1)), window("old-two", Some(2))];
    let next = [window("new-one", Some(1)), window("new-two", Some(2))];
    let renames = query_window_renames(&previous, &next);
    assert_eq!(renames.len(), 2);
    assert!(renames
        .iter()
        .any(|(old, new)| old.target_nick == "old-one" && new.target_nick == "new-one"));
    assert!(renames
        .iter()
        .any(|(old, new)| old.target_nick == "old-two" && new.target_nick == "new-two"));

    // A different id under the same opening instant is not a rename.
    assert!(query_window_renames(&[window("old", Some(1))], &[window("new", Some(2))]).is_empty());
    // A window without an id still falls back to the opening instant.
    assert_eq!(
        query_window_renames(&[window("old", None)], &[window("new", Some(3))]).len(),
        1
    );
}

#[test]
fn rename_inference_applies_below_protocol_37_and_when_unknown() {
    assert!(rename_inference_applies(None));
    assert!(rename_inference_applies(Some(1)));
    assert!(rename_inference_applies(Some(34)));
    assert!(rename_inference_applies(Some(36)));
    assert!(!rename_inference_applies(Some(37)));
    assert!(!rename_inference_applies(Some(38)));
}

/// A state holding one selected query for `old_nick` with a cached line
/// and a draft, as the snapshot tests below start from.
fn state_with_selected_query(
    old: &QueryWindow,
    server_protocol_version: Option<u32>,
) -> WorkerState {
    let old_key = (old.network.clone(), old.target_nick.clone());
    let mut state = WorkerState::new();
    state.conn.server_protocol_version = server_protocol_version;
    state.transcript.query_windows = vec![old.clone()];
    state.windows.current_query = true;
    state.windows.current_channel = Some(old_key.clone());
    state.transcript.messages.insert(
        old_key.clone(),
        vec![RenderedMessage {
            timestamp: "10:00".to_string(),
            nick: Some(old.target_nick.clone()),
            text: "history under the old nick".to_string(),
            italic: false,
            message_id: Some(1),
            server_time: Some(1),
            presence_noise: false,
            rename_to: None,
            event_nick: None,
            nick_spans: Vec::new(),
            encrypted: false,
            dcc_result: None,
        }],
    );
    state
        .transcript
        .drafts
        .insert(old_key, "unsent draft".to_string());
    state
}

#[test]
fn protocol_37_snapshot_keeps_old_and_new_window_of_a_renamed_peer() {
    let window = |nick: &str, id: Option<i64>| QueryWindow {
        network: "libera".to_string(),
        target_nick: nick.to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: id,
    };
    // Even with the same opening instant (and a stray id) that would
    // read as a rename on an older server, nothing moves from v37 on.
    let old = window("alice", Some(7));
    let new = window("alice_", Some(7));
    let old_key = ("libera".to_string(), "alice".to_string());
    let new_key = ("libera".to_string(), "alice_".to_string());
    let mut state = state_with_selected_query(&old, Some(37));

    assert!(!apply_query_windows_snapshot(
        &mut state,
        vec![old.clone(), new.clone()]
    ));
    assert_eq!(state.transcript.query_windows, vec![old, new]);
    assert_eq!(state.windows.current_channel, Some(old_key.clone()));
    assert!(state.windows.current_query);
    assert_eq!(
        state.transcript.messages[&old_key][0].text,
        "history under the old nick"
    );
    assert!(!state.transcript.messages.contains_key(&new_key));
    assert_eq!(
        state.transcript.drafts.get(&old_key).map(String::as_str),
        Some("unsent draft")
    );
    assert!(!state.transcript.drafts.contains_key(&new_key));
}

#[test]
fn protocol_37_snapshot_does_not_follow_a_vanished_selection_to_a_new_window() {
    let window = |nick: &str| QueryWindow {
        network: "libera".to_string(),
        target_nick: nick.to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    };
    let old = window("alice");
    let mut state = state_with_selected_query(&old, Some(37));

    // The old window is really closed and another one opens in the same
    // second: a real close, so the selection is dropped, not moved.
    assert!(apply_query_windows_snapshot(
        &mut state,
        vec![window("bob")]
    ));
    assert_eq!(state.windows.current_channel, None);
    assert!(!state.windows.current_query);
    let bob_key = ("libera".to_string(), "bob".to_string());
    assert!(!state.transcript.messages.contains_key(&bob_key));
    assert!(!state.transcript.drafts.contains_key(&bob_key));
}

#[test]
fn protocol_37_snapshot_still_moves_a_case_only_change() {
    let window = |nick: &str| QueryWindow {
        network: "libera".to_string(),
        target_nick: nick.to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    };
    let old = window("foo");
    let recased_key = ("libera".to_string(), "Foo".to_string());
    let mut state = state_with_selected_query(&old, Some(37));

    assert!(!apply_query_windows_snapshot(
        &mut state,
        vec![window("Foo")]
    ));
    assert_eq!(state.windows.current_channel, Some(recased_key.clone()));
    assert_eq!(
        state.transcript.messages[&recased_key][0].text,
        "history under the old nick"
    );
    assert_eq!(
        state
            .transcript
            .drafts
            .get(&recased_key)
            .map(String::as_str),
        Some("unsent draft")
    );
}

#[test]
fn pre_37_and_unknown_servers_still_follow_an_id_based_rename() {
    let window = |nick: &str, id: Option<i64>, opened_at: &str| QueryWindow {
        network: "libera".to_string(),
        target_nick: nick.to_string(),
        opened_at: opened_at.to_string(),
        dm_conversation_id: id,
    };
    for version in [None, Some(34), Some(36)] {
        let old = window("alice", Some(7), "2026-09-21T10:00:00Z");
        // A different opening instant: only the id ties the two together.
        let new = window("alice_", Some(7), "2026-09-21T10:30:00Z");
        let new_key = ("libera".to_string(), "alice_".to_string());
        let mut state = state_with_selected_query(&old, version);

        assert!(!apply_query_windows_snapshot(&mut state, vec![new.clone()]));
        assert_eq!(state.transcript.query_windows, vec![new]);
        assert_eq!(state.windows.current_channel, Some(new_key.clone()));
        assert_eq!(
            state.transcript.messages[&new_key][0].text,
            "history under the old nick"
        );
        assert_eq!(
            state.transcript.drafts.get(&new_key).map(String::as_str),
            Some("unsent draft")
        );
    }
}

#[test]
fn pre_37_and_unknown_servers_still_fall_back_to_the_opening_instant() {
    let window = |nick: &str| QueryWindow {
        network: "libera".to_string(),
        target_nick: nick.to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    };
    for version in [None, Some(33), Some(35)] {
        let old = window("alice");
        let new = window("alice_");
        let new_key = ("libera".to_string(), "alice_".to_string());
        let mut state = state_with_selected_query(&old, version);

        assert!(!apply_query_windows_snapshot(&mut state, vec![new.clone()]));
        assert_eq!(state.windows.current_channel, Some(new_key.clone()));
        assert_eq!(state.transcript.messages[&new_key].len(), 1);
        assert_eq!(
            state.transcript.drafts.get(&new_key).map(String::as_str),
            Some("unsent draft")
        );
    }
}

#[test]
fn query_windows_list_reads_optional_conversation_id() {
    let network_slugs = HashMap::from([(1, "libera".to_string())]);
    let payload = serde_json::json!({
        "kind": "query_windows_list",
        "windows": {"1": [
            {"network_id": 1, "target_nick": "with", "opened_at": "2026-09-21T10:00:00Z", "dm_conversation_id": 42},
            {"network_id": 1, "target_nick": "null", "opened_at": "2026-09-21T10:00:00Z", "dm_conversation_id": null},
            {"network_id": 1, "target_nick": "absent", "opened_at": "2026-09-21T10:00:00Z"}
        ]}
    });
    let queries = parse_query_windows_list(&payload, &network_slugs).unwrap();
    let ids: Vec<Option<i64>> = queries.iter().map(|q| q.dm_conversation_id).collect();
    assert_eq!(ids, vec![Some(42), None, None]);
}

#[test]
fn closing_and_reopening_query_reuses_join_but_reloads_tail_before_ready() {
    let query = QueryWindow {
        network: "libera".to_string(),
        target_nick: "peer".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    };
    let identity = query_window_key(&query.network, &query.target_nick);
    let topic = query_topic("vjt", &query.network, &query.target_nick);
    let mut state = WorkerState::new();
    state.transcript.query_windows = vec![query.clone()];
    state.conn.joined_topics.insert(topic.clone());
    record_query_join_success(&mut state, &identity);
    state.transcript.query_ready.insert(identity.clone());

    let previous = state.transcript.query_windows.clone();
    assert!(!apply_query_windows_snapshot(&mut state, Vec::new()));
    reconcile_query_topic_tracking(&mut state, &previous);
    assert!(state.transcript.stale_query_topics.contains(&identity));
    assert!(state.conn.joined_topics.contains(&topic));
    assert!(state.transcript.query_joined.contains(&identity));
    assert!(!state.transcript.query_ready.contains(&identity));

    let previous = state.transcript.query_windows.clone();
    assert!(!apply_query_windows_snapshot(
        &mut state,
        vec![query.clone()]
    ));
    reconcile_query_topic_tracking(&mut state, &previous);
    assert!(!state.transcript.stale_query_topics.contains(&identity));
    assert!(state.conn.joined_topics.contains(&topic));
    assert!(state.transcript.query_joined.contains(&identity));
    assert!(!state.transcript.query_ready.contains(&identity));
    state.windows.current_query = true;
    state.windows.current_channel = Some(("libera".to_string(), "peer".to_string()));
    mark_query_ready_after_history(&mut state, &identity);
    assert!(state.transcript.query_ready.contains(&identity));
    assert!(state.windows.current_query_ready);
}

#[test]
fn reopening_query_after_reconnect_waits_for_ack_and_history_again() {
    let query = QueryWindow {
        network: "libera".to_string(),
        target_nick: "peer".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    };
    let identity = query_window_key(&query.network, &query.target_nick);
    let topic = query_topic("vjt", &query.network, &query.target_nick);
    let mut state = WorkerState::new();
    state.transcript.query_windows = vec![query.clone()];
    state.conn.joined_topics.insert(topic);
    record_query_join_success(&mut state, &identity);
    state.transcript.query_ready.insert(identity.clone());

    let previous = state.transcript.query_windows.clone();
    assert!(!apply_query_windows_snapshot(&mut state, Vec::new()));
    reconcile_query_topic_tracking(&mut state, &previous);
    reset_query_session_readiness(&mut state);
    assert!(state.transcript.query_joined.is_empty());
    assert!(state.transcript.query_ready.is_empty());

    // The session rejoins the retained stale topic after reconnect; its
    // successful ACK is remembered even though the snapshot still omits it.
    record_query_join_success(&mut state, &identity);
    let previous = state.transcript.query_windows.clone();
    assert!(!apply_query_windows_snapshot(&mut state, vec![query]));
    reconcile_query_topic_tracking(&mut state, &previous);
    assert!(state.transcript.query_joined.contains(&identity));
    assert!(!state.transcript.query_ready.contains(&identity));

    state.windows.current_query = true;
    state.windows.current_channel = Some(("libera".to_string(), "peer".to_string()));
    mark_query_ready_after_history(&mut state, &identity);
    assert!(state.transcript.query_ready.contains(&identity));
    assert!(state.windows.current_query_ready);
}

#[test]
fn failed_query_join_clears_readiness_and_allows_a_retry() {
    let identity = query_window_key("libera", "peer");
    let topic = query_topic("vjt", "libera", "peer");
    let mut state = WorkerState::new();
    state.conn.joined_topics.insert(topic.clone());
    state.transcript.query_joined.insert(identity.clone());
    state.transcript.query_ready.insert(identity.clone());
    state.windows.current_query = true;
    state.windows.current_query_ready = true;
    state.windows.current_channel = Some(("libera".to_string(), "peer".to_string()));

    assert!(reset_query_join_failure(&mut state, &identity, &topic));
    assert!(!state.transcript.query_joined.contains(&identity));
    assert!(!state.transcript.query_ready.contains(&identity));
    assert!(!state.conn.joined_topics.contains(&topic));
    assert!(!state.windows.current_query_ready);
}

#[test]
fn query_history_merges_tail_and_after_pages_by_time_then_id() {
    let key = ("libera".to_string(), "peer".to_string());
    let mut state = WorkerState::new();
    let tail = vec![
        serde_json::json!({
            "id": 12,
            "server_time": 200,
            "kind": "privmsg",
            "sender": "peer",
            "body": "second"
        }),
        serde_json::json!({
            "id": 10,
            "server_time": 100,
            "kind": "privmsg",
            "sender": "peer",
            "body": "first"
        }),
    ];
    merge_query_history(&mut state, &key, &tail);

    let live = serde_json::json!({
        "id": 13,
        "server_time": 300,
        "kind": "privmsg",
        "sender": "peer",
        "body": "third"
    });
    assert_eq!(
        append_query_live_message(&mut state, &key, &live, None),
        Some(LiveInsert::Appended)
    );
    let after = vec![
        live,
        serde_json::json!({
            "id": 14,
            "server_time": 300,
            "kind": "privmsg",
            "sender": "peer",
            "body": "fourth"
        }),
    ];
    merge_query_history(&mut state, &key, &after);

    let messages = &state.transcript.messages[&key];
    assert_eq!(
        messages
            .iter()
            .filter_map(|message| message.message_id)
            .collect::<Vec<_>>(),
        vec![10, 12, 13, 14]
    );
    assert_eq!(query_high_water_id(&state, &key), Some(14));
}

#[test]
fn channel_from_topic_round_trips_a_channel_topic() {
    let topic = channel_topic("vjt", "libera", "#rust");
    assert_eq!(
        channel_from_topic(&topic),
        Some(("libera".to_string(), "#rust".to_string()))
    );
}

#[test]
fn channel_from_topic_rejects_the_user_topic() {
    assert_eq!(channel_from_topic("grappa:user:vjt"), None);
}

#[test]
fn normalize_server_url_strips_a_trailing_slash() {
    assert_eq!(
        normalize_server_url("https://irc.sythos.dev/"),
        "https://irc.sythos.dev"
    );
}

#[test]
fn normalize_server_url_strips_whitespace_and_multiple_slashes() {
    assert_eq!(
        normalize_server_url("  https://irc.sythos.dev//  "),
        "https://irc.sythos.dev"
    );
}

#[test]
fn parse_topic_changed_reads_the_nested_text_field() {
    // Real shape, confirmed via a live frame and
    // github.com/vjt/grappa-irc/issues/2260 — `topic` is an object,
    // not the plain string an earlier version of this code assumed.
    let payload = serde_json::json!({
        "channel": "#grappa",
        "kind": "topic_changed",
        "network": "azzurra",
        "topic": {
            "set_at": "2026-09-14T21:42:44Z",
            "set_by": "vjt",
            "text": "Welcome to #grappa"
        }
    });
    assert_eq!(
        parse_topic_changed(&payload),
        Some((
            ("azzurra".to_string(), "#grappa".to_string()),
            "Welcome to #grappa".to_string()
        ))
    );
}

#[test]
fn parse_topic_changed_rejects_a_plain_string_topic() {
    let payload = serde_json::json!({
        "channel": "#grappa",
        "network": "azzurra",
        "topic": "not an object"
    });
    assert_eq!(parse_topic_changed(&payload), None);
}

#[test]
fn channel_modes_changed_replaces_the_complete_channel_snapshot() {
    let mut state = WorkerState::new();
    let first = serde_json::json!({
        "kind": "channel_modes_changed",
        "network": "libera",
        "channel": "#cordiale",
        "modes": {"modes": ["n", "t", "k"], "params": {"k": "secret", "l": null}},
        "future_field": true
    });
    assert_eq!(
        apply_channel_modes_changed(
            &mut state,
            &channel_topic("sythos", "libera", "#cordiale"),
            &first
        ),
        Some((
            ("libera".to_string(), "#cordiale".to_string()),
            "+ntk".to_string(),
        ))
    );
    let key = ("libera".to_string(), "#cordiale".to_string());
    assert_eq!(
        state.transcript.channel_modes[&key].params.get("k"),
        Some(&Some("secret".to_string()))
    );
    assert_eq!(
        state.transcript.channel_modes[&key].params.get("l"),
        Some(&None)
    );

    let replacement = serde_json::json!({
        "kind": "channel_modes_changed",
        "network": "libera",
        "channel": "#cordiale",
        "modes": {"modes": ["i"], "params": {}}
    });
    assert_eq!(
        apply_channel_modes_changed(
            &mut state,
            &channel_topic("sythos", "libera", "#cordiale"),
            &replacement
        ),
        Some((
            ("libera".to_string(), "#cordiale".to_string()),
            "+i".to_string(),
        ))
    );
    assert_eq!(state.transcript.channel_modes.len(), 1);
    assert_eq!(
        state.transcript.channel_modes[&key].modes,
        vec!["i".to_string()]
    );
    assert!(state.transcript.channel_modes[&key].params.is_empty());
}

#[test]
fn channel_modes_changed_preserves_known_empty_and_rejects_bad_params() {
    let mut state = WorkerState::new();
    let empty = serde_json::json!({
        "network": "libera",
        "channel": "#empty",
        "modes": {"modes": [], "params": {}}
    });
    assert_eq!(
        apply_channel_modes_changed(
            &mut state,
            &channel_topic("sythos", "libera", "#empty"),
            &empty
        ),
        Some((("libera".to_string(), "#empty".to_string()), String::new(),))
    );
    assert!(state
        .transcript
        .channel_modes
        .contains_key(&("libera".to_string(), "#empty".to_string())));

    let malformed = serde_json::json!({
        "network": "libera",
        "channel": "#empty",
        "modes": {"modes": ["n"], "params": {"limit": 42}}
    });
    assert_eq!(
        apply_channel_modes_changed(
            &mut state,
            &channel_topic("sythos", "libera", "#empty"),
            &malformed
        ),
        None
    );
    assert!(
        state.transcript.channel_modes[&("libera".to_string(), "#empty".to_string())]
            .modes
            .is_empty()
    );
}

#[test]
fn channel_modes_changed_requires_the_matching_channel_topic() {
    let payload = serde_json::json!({
        "network": "libera",
        "channel": "#cordiale",
        "modes": {"modes": ["n"], "params": {}}
    });
    let mut state = WorkerState::new();

    assert_eq!(
        apply_channel_modes_changed(&mut state, "grappa:user:sythos", &payload),
        None
    );
    assert_eq!(
        apply_channel_modes_changed(
            &mut state,
            &channel_topic("sythos", "libera", "#different"),
            &payload
        ),
        None
    );
    assert!(state.transcript.channel_modes.is_empty());
}

#[test]
fn window_counts_updates_messages_and_mentions_for_each_known_window() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("sythos".to_string());
    state.windows.channel_entries = vec![(
        "libera".to_string(),
        "#Cordiale".to_string(),
        "#Cordiale".to_string(),
    )];
    state.transcript.query_windows = vec![QueryWindow {
        network: "libera".to_string(),
        target_nick: "Peer".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    }];

    let channel_payload = serde_json::json!({
        "kind": "window_counts",
        "channel": "#CORDIALE",
        "messages": 9,
        "mentions": 3,
        "events": 2,
        "severity": "mention",
        "future_field": "ignored"
    });
    assert!(apply_window_counts(
        &mut state,
        &channel_topic("sythos", "libera", "#cordiale"),
        &channel_payload
    ));
    assert_eq!(
        state
            .windows
            .window_mentions
            .get(&window_counts_key("libera", "#cordiale")),
        Some(&3)
    );
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "#cordiale")),
        Some(&9)
    );

    let query_payload = serde_json::json!({
        "kind": "window_counts",
        "channel": "peer",
        "messages": 4,
        "mentions": 1,
        "events": 0,
        "severity": "mention"
    });
    assert!(apply_window_counts(
        &mut state,
        &query_topic("sythos", "libera", "PEER"),
        &query_payload
    ));
    assert_eq!(
        state
            .windows
            .window_mentions
            .get(&window_counts_key("libera", "Peer")),
        Some(&1)
    );
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "Peer")),
        Some(&4)
    );
    assert_eq!(state.windows.window_mentions.len(), 2);
    assert_eq!(state.windows.window_messages.len(), 2);

    // Snapshots are absolute and last-arrival-wins, even when the count
    // decreases (for example, when an older queued snapshot arrives late).
    let lower_snapshot = serde_json::json!({
        "kind": "window_counts",
        "channel": "#cordiale",
        "messages": 2,
        "mentions": 2,
        "events": 1,
        "severity": "none"
    });
    assert!(apply_window_counts(
        &mut state,
        &channel_topic("sythos", "libera", "#cordiale"),
        &lower_snapshot
    ));
    assert_eq!(
        state
            .windows
            .window_mentions
            .get(&window_counts_key("libera", "#cordiale")),
        Some(&2)
    );
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "#cordiale")),
        Some(&2)
    );

    let cleared = serde_json::json!({
        "kind": "window_counts",
        "channel": "#cordiale",
        "messages": 0,
        "mentions": 0,
        "events": 0,
        "severity": "none"
    });
    assert!(apply_window_counts(
        &mut state,
        &channel_topic("sythos", "libera", "#cordiale"),
        &cleared
    ));
    assert!(!state
        .windows
        .window_mentions
        .contains_key(&window_counts_key("libera", "#cordiale")));
    assert_eq!(
        state
            .windows
            .window_mentions
            .get(&window_counts_key("libera", "Peer")),
        Some(&1)
    );
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "#cordiale")),
        Some(&0)
    );
    assert_eq!(mention_count_labels(0), (String::new(), String::new()));
    assert_eq!(
        mention_count_labels(3),
        (" (3)".to_string(), " — 3 mentions".to_string())
    );
    assert_eq!(
        unread_message_count_labels(None),
        (String::new(), String::new())
    );
    assert_eq!(
        unread_message_count_labels(Some(0)),
        (String::new(), "0 unread messages".to_string())
    );
    assert_eq!(
        unread_message_count_labels(Some(12)),
        ("12".to_string(), "12 unread messages".to_string())
    );
}

#[test]
fn active_window_counts_clear_only_when_the_latest_row_is_visible() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("sythos".to_string());
    let channel = ("libera".to_string(), "#Cordiale".to_string());
    state.windows.channel_entries = vec![
        (
            "libera".to_string(),
            "#Cordiale".to_string(),
            "#Cordiale".to_string(),
        ),
        (
            "libera".to_string(),
            "#other".to_string(),
            "#other".to_string(),
        ),
        (
            "oftc".to_string(),
            "#other".to_string(),
            "#other".to_string(),
        ),
    ];
    state.transcript.query_windows = vec![QueryWindow {
        network: "libera".to_string(),
        target_nick: "Peer".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    }];
    let line = |id| RenderedMessage {
        timestamp: "10:00".to_string(),
        nick: Some("Peer".to_string()),
        text: "hello".to_string(),
        italic: false,
        message_id: Some(id),
        server_time: Some(id),
        presence_noise: false,
        rename_to: None,
        event_nick: None,
        nick_spans: Vec::new(),
        encrypted: false,
        dcc_result: None,
    };
    state.windows.current_channel = Some(channel.clone());
    state.windows.chat_visible = true;
    state.windows.chat_follow_bottom = true;

    let active_snapshot = serde_json::json!({
        "kind": "window_counts",
        "channel": "#CORDIALE",
        "messages": 6,
        "mentions": 2,
        "events": 1,
        "severity": "mention"
    });
    assert!(apply_window_counts(
        &mut state,
        &channel_topic("sythos", "libera", "#Cordiale"),
        &serde_json::json!({
            "kind": "window_counts",
            "channel": "#Cordiale",
            "messages": 8,
            "mentions": 1,
            "events": 1,
            "severity": "message"
        })
    ));
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "#Cordiale")),
        Some(&8)
    );

    state
        .transcript
        .messages
        .insert(channel.clone(), vec![line(12)]);
    assert!(apply_window_counts(
        &mut state,
        &channel_topic("sythos", "libera", "#Cordiale"),
        &active_snapshot
    ));
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "#Cordiale")),
        Some(&0)
    );
    assert_eq!(
        state
            .windows
            .window_mentions
            .get(&window_counts_key("libera", "#Cordiale")),
        Some(&2)
    );

    let other_snapshot = serde_json::json!({
        "kind": "window_counts",
        "channel": "#other",
        "messages": 3,
        "mentions": 0,
        "events": 1,
        "severity": "message"
    });
    assert!(apply_window_counts(
        &mut state,
        &channel_topic("sythos", "oftc", "#other"),
        &other_snapshot
    ));
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("oftc", "#other")),
        Some(&3)
    );

    state.windows.chat_follow_bottom = false;
    let scrolled_snapshot = serde_json::json!({
        "kind": "window_counts",
        "channel": "#cordiale",
        "messages": 2,
        "mentions": 1,
        "events": 1,
        "severity": "mention"
    });
    assert!(apply_window_counts(
        &mut state,
        &channel_topic("sythos", "libera", "#cordiale"),
        &scrolled_snapshot
    ));
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "#Cordiale")),
        Some(&2)
    );

    let plain =
        crate::e2e_view::LocalQuery::new("libera", crate::e2e_view::QueryLane::Plain, "Peer").key();
    let locked =
        crate::e2e_view::LocalQuery::new("libera", crate::e2e_view::QueryLane::Locked, "Peer")
            .key();
    state.windows.current_channel = Some(plain.clone());
    state.windows.current_query = true;
    state.windows.chat_follow_bottom = true;
    state.transcript.messages.insert(plain, vec![line(20)]);
    let query_snapshot = serde_json::json!({
        "kind": "window_counts",
        "channel": "Peer",
        "messages": 4,
        "mentions": 0,
        "events": 1,
        "severity": "message"
    });
    assert!(apply_window_counts(
        &mut state,
        &query_topic("sythos", "libera", "Peer"),
        &query_snapshot
    ));
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "Peer")),
        Some(&0)
    );

    state.windows.current_channel = Some(locked);
    state.e2e.add_locked("libera", "Peer");
    assert!(apply_window_counts(
        &mut state,
        &query_topic("sythos", "libera", "Peer"),
        &serde_json::json!({
            "kind": "window_counts",
            "channel": "Peer",
            "messages": 5,
            "mentions": 0,
            "events": 1,
            "severity": "message"
        })
    ));
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "Peer")),
        Some(&5)
    );
}

#[test]
fn window_counts_from_me_seeds_channel_and_query_counts() {
    let unread_counts = serde_json::json!({
        "libera": {
            "#Cordiale": {
                "messages": 12,
                "mentions": 4,
                "events": 2,
                "severity": "mention"
            },
            "Peer": {
                "messages": 3,
                "mentions": 1,
                "events": 0,
                "severity": "message"
            },
            "#invalid": {
                "messages": 1,
                "mentions": -1,
                "events": 0,
                "severity": "mention"
            }
        },
        "": {
            "#ignored": {
                "messages": 1,
                "mentions": 1,
                "events": 0,
                "severity": "mention"
            }
        }
    });

    let mentions = window_mentions_from_me(&unread_counts);
    assert_eq!(mentions.len(), 2);
    assert_eq!(
        mentions.get(&window_counts_key("libera", "#cordiale")),
        Some(&4)
    );
    assert_eq!(mentions.get(&window_counts_key("libera", "peer")), Some(&1));
    let messages = window_messages_from_me(&unread_counts);
    assert_eq!(messages.len(), 2);
    assert_eq!(
        messages.get(&window_counts_key("libera", "#cordiale")),
        Some(&12)
    );
    assert_eq!(messages.get(&window_counts_key("libera", "peer")), Some(&3));
}

#[test]
fn window_counts_seed_from_channel_query_and_own_nick_join_replies() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("sythos".to_string());
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "Sythos".to_string());
    state
        .windows
        .window_mentions
        .insert(window_counts_key("libera", "#cordiale"), 8);

    let reply = serde_json::json!({
        "status": "ok",
        "response": {
            "read_cursor": 17,
            "window_counts": {
                "messages": 9,
                "mentions": 3,
                "events": 2,
                "severity": "mention"
            }
        }
    });
    for topic in [
        channel_topic("sythos", "libera", "#Cordiale"),
        query_topic("sythos", "libera", "Peer"),
        own_nick_listener_topic("sythos", "libera", "Sythos"),
    ] {
        assert!(apply_window_counts_join_reply(
            &mut state,
            &topic,
            &reply,
            Some("ok")
        ));
    }

    assert_eq!(
        state
            .windows
            .window_mentions
            .get(&window_counts_key("libera", "#cordiale")),
        Some(&3)
    );
    assert_eq!(
        state
            .windows
            .window_mentions
            .get(&window_counts_key("libera", "Peer")),
        Some(&3)
    );
    assert_eq!(
        state
            .windows
            .window_mentions
            .get(&window_counts_key("libera", "Sythos")),
        Some(&3)
    );
    for target in ["#cordiale", "Peer", "Sythos"] {
        assert_eq!(
            state
                .windows
                .window_messages
                .get(&window_counts_key("libera", target)),
            Some(&9)
        );
    }

    let no_counts = serde_json::json!({"status": "ok", "response": {}});
    assert!(apply_window_counts_join_reply(
        &mut state,
        &query_topic("sythos", "libera", "Peer"),
        &no_counts,
        Some("ok")
    ));
    assert!(!state
        .windows
        .window_mentions
        .contains_key(&window_counts_key("libera", "Peer")));
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "Peer")),
        Some(&0)
    );

    assert!(!apply_window_counts_join_reply(
        &mut state,
        &channel_topic("someone-else", "libera", "#Cordiale"),
        &reply,
        Some("ok")
    ));
    assert!(!apply_window_counts_join_reply(
        &mut state,
        &channel_topic("sythos", "libera", "#Cordiale"),
        &reply,
        Some("error")
    ));
}

#[test]
fn window_counts_on_own_nick_listener_updates_only_own_nick_window() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("sythos".to_string());
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "Sythos".to_string());
    state.transcript.query_windows = vec![QueryWindow {
        network: "libera".to_string(),
        target_nick: "Peer".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    }];
    state
        .windows
        .window_mentions
        .insert(window_counts_key("libera", "Sythos"), 1);
    state
        .windows
        .window_mentions
        .insert(window_counts_key("libera", "Peer"), 2);
    let payload = serde_json::json!({
        "kind": "window_counts",
        "channel": "sythos",
        "messages": 1,
        "mentions": 0,
        "events": 0,
        "severity": "message"
    });
    let own_nick_topic = own_nick_listener_topic("sythos", "libera", "Sythos");

    assert!(apply_window_counts(&mut state, &own_nick_topic, &payload));
    assert!(!state
        .windows
        .window_mentions
        .contains_key(&window_counts_key("libera", "Sythos")));
    assert_eq!(
        state
            .windows
            .window_mentions
            .get(&window_counts_key("libera", "Peer")),
        Some(&2)
    );
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "Sythos")),
        Some(&1)
    );

    let unrelated = serde_json::json!({
        "kind": "window_counts",
        "channel": "Peer",
        "messages": 1,
        "mentions": 1,
        "events": 0,
        "severity": "mention"
    });
    assert!(!apply_window_counts(
        &mut state,
        &own_nick_topic,
        &unrelated
    ));
    assert_eq!(state.windows.window_mentions.len(), 1);
}

#[test]
fn window_counts_rejects_invalid_or_unrelated_snapshots() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("sythos".to_string());
    state.windows.channel_entries = vec![(
        "libera".to_string(),
        "#cordiale".to_string(),
        "#cordiale".to_string(),
    )];

    let valid = serde_json::json!({
        "kind": "window_counts",
        "channel": "#cordiale",
        "messages": 3,
        "mentions": 2,
        "events": 1,
        "severity": "mention"
    });
    for (topic, payload) in [
        (
            channel_topic("someone-else", "libera", "#cordiale"),
            valid.clone(),
        ),
        (
            channel_topic("sythos", "libera", "#different"),
            valid.clone(),
        ),
        (
            channel_topic("sythos", "libera", "#cordiale"),
            serde_json::json!({
                "kind": "window_counts",
                "channel": "#cordiale",
                "messages": -1,
                "mentions": 2,
                "events": 1,
                "severity": "mention"
            }),
        ),
        (
            channel_topic("sythos", "libera", "#cordiale"),
            serde_json::json!({
                "kind": "window_counts",
                "channel": "#cordiale",
                "messages": 3,
                "mentions": -1,
                "events": 1,
                "severity": "mention"
            }),
        ),
        (
            channel_topic("sythos", "libera", "#cordiale"),
            serde_json::json!({
                "kind": "window_counts",
                "channel": "#cordiale",
                "messages": 3,
                "mentions": 2,
                "events": 1,
                "severity": 42
            }),
        ),
        (
            channel_topic("sythos", "libera", "#cordiale"),
            serde_json::json!({
                "kind": "window_counts",
                "channel": "#cordiale",
                "messages": 3,
                "mentions": 2,
                "severity": "mention"
            }),
        ),
        (
            channel_topic("sythos", "libera", "#not-open"),
            serde_json::json!({
                "kind": "window_counts",
                "channel": "#not-open",
                "messages": 3,
                "mentions": 2,
                "events": 1,
                "severity": "mention"
            }),
        ),
    ] {
        assert!(
            !apply_window_counts(&mut state, &topic, &payload),
            "unrelated or malformed window_counts payload must be ignored"
        );
    }
    assert!(state.windows.window_mentions.is_empty());
    assert!(state.windows.window_messages.is_empty());
}

#[test]
fn window_counts_preserves_mentions_when_severity_is_missing_or_unknown() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("sythos".to_string());
    state.windows.channel_entries = vec![
        (
            "libera".to_string(),
            "#unknown-severity".to_string(),
            "#unknown-severity".to_string(),
        ),
        (
            "libera".to_string(),
            "#missing-severity".to_string(),
            "#missing-severity".to_string(),
        ),
    ];

    let unknown = serde_json::json!({
        "kind": "window_counts",
        "channel": "#unknown-severity",
        "messages": 3,
        "mentions": 2,
        "events": 1,
        "severity": "future-severity"
    });
    assert!(apply_window_counts(
        &mut state,
        &channel_topic("sythos", "libera", "#unknown-severity"),
        &unknown
    ));

    let missing = serde_json::json!({
        "kind": "window_counts",
        "channel": "#missing-severity",
        "messages": 5,
        "mentions": 4,
        "events": 2
    });
    assert!(apply_window_counts(
        &mut state,
        &channel_topic("sythos", "libera", "#missing-severity"),
        &missing
    ));

    assert_eq!(
        state
            .windows
            .window_mentions
            .get(&window_counts_key("libera", "#unknown-severity")),
        Some(&2)
    );
    assert_eq!(
        state
            .windows
            .window_mentions
            .get(&window_counts_key("libera", "#missing-severity")),
        Some(&4)
    );
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "#unknown-severity")),
        Some(&3)
    );
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "#missing-severity")),
        Some(&5)
    );
}

#[test]
fn window_counts_removes_closed_query_counters_but_keeps_channels() {
    let mut state = WorkerState::new();
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "Sythos".to_string());
    state.windows.channel_entries = vec![(
        "libera".to_string(),
        "#cordiale".to_string(),
        "#cordiale".to_string(),
    )];
    state.transcript.query_windows = vec![QueryWindow {
        network: "libera".to_string(),
        target_nick: "Peer".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    }];
    state
        .windows
        .window_mentions
        .insert(window_counts_key("libera", "#cordiale"), 2);
    state
        .windows
        .window_mentions
        .insert(window_counts_key("libera", "Peer"), 1);
    state
        .windows
        .window_mentions
        .insert(window_counts_key("libera", "Sythos"), 2);
    state
        .windows
        .window_messages
        .insert(window_counts_key("libera", "#cordiale"), 9);
    state
        .windows
        .window_messages
        .insert(window_counts_key("libera", "Peer"), 3);
    state
        .windows
        .window_messages
        .insert(window_counts_key("libera", "Sythos"), 4);

    state.transcript.query_windows.clear();
    retain_window_counts_for_open_windows(&mut state);

    assert_eq!(
        state
            .windows
            .window_mentions
            .get(&window_counts_key("libera", "#cordiale")),
        Some(&2)
    );
    assert!(!state
        .windows
        .window_mentions
        .contains_key(&window_counts_key("libera", "Peer")));
    assert_eq!(
        state
            .windows
            .window_mentions
            .get(&window_counts_key("libera", "Sythos")),
        Some(&2)
    );
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "#cordiale")),
        Some(&9)
    );
    assert!(!state
        .windows
        .window_messages
        .contains_key(&window_counts_key("libera", "Peer")));
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key("libera", "Sythos")),
        Some(&4)
    );
}

#[test]
fn parse_joined_event_accepts_live_and_channel_snapshot_topics() {
    let payload = serde_json::json!({
        "kind": "joined",
        "network": "libera",
        "channel": "#cordiale",
        "state": "joined",
        "future_field": true
    });
    let expected = Some(("libera".to_string(), "#cordiale".to_string()));

    assert_eq!(
        parse_joined_event(&payload, "grappa:user:sythos", "sythos"),
        expected
    );
    assert_eq!(
        parse_joined_event(
            &payload,
            &channel_topic("sythos", "libera", "#CoRdIaLe"),
            "sythos"
        ),
        expected
    );
    assert_eq!(ascii_fold_channel("#CAFÉ[1]"), "#cafÉ[1]");
}

/// The window events of `channel`, as the user topic delivers them.
fn window_event_payloads(channel: &str) -> [Value; 5] {
    [
        serde_json::json!({
            "kind": "window_pending",
            "network": "libera",
            "channel": channel,
            "state": "pending"
        }),
        serde_json::json!({
            "kind": "window_invited",
            "network": "libera",
            "channel": channel,
            "state": "invited",
            "inviter": "alice"
        }),
        serde_json::json!({
            "kind": "joined",
            "network": "libera",
            "channel": channel,
            "state": "joined"
        }),
        serde_json::json!({
            "kind": "join_failed",
            "network": "libera",
            "channel": channel,
            "state": "failed",
            "reason": null,
            "numeric": null
        }),
        serde_json::json!({
            "kind": "kicked",
            "network": "libera",
            "channel": channel,
            "state": "kicked",
            "by": null,
            "reason": null
        }),
    ]
}

/// Which of the window event parsers accept `channel`.
fn parsed_window_events(channel: &str) -> [bool; 5] {
    let [pending, invited, joined, failed, kicked] = window_event_payloads(channel);
    let topic = "grappa:user:sythos";
    [
        parse_window_pending_event(&pending, topic, "sythos").is_some(),
        parse_window_invited_event(&invited, topic, "sythos").is_some(),
        parse_joined_event(&joined, topic, "sythos").is_some(),
        parse_join_failed_event(&failed, topic, "sythos").is_some(),
        parse_kicked_event(&kicked, topic, "sythos").is_some(),
    ]
}

#[test]
fn window_events_keep_single_character_channels_and_reject_incomplete_names() {
    for name in ["#", "&"] {
        assert_eq!(parsed_window_events(name), [true; 5], "{name}");
    }
    for name in ["!", "+"] {
        assert_eq!(parsed_window_events(name), [false; 5], "{name}");
    }
}

#[test]
fn live_window_events_follow_the_chantypes_of_the_network() {
    let ui = slint::Weak::<AppWindow>::default();
    let runtime = network_test_runtime();
    for index in 0..5 {
        for (channel, accepted) in [("#", true), ("&", false)] {
            let mut state = WorkerState::new();
            state.conn.identifier = Some("sythos".to_string());
            state.networks.network_ids.insert("libera".to_string(), 7);
            state
                .networks
                .isupport_by_network
                .insert("libera".to_string(), isupport_with_chantypes(&["#"]));
            let payload = window_event_payloads(channel)[index].clone();
            runtime.block_on(frames::handle_frame(
                &mut state,
                &ui,
                cordiale_core::phoenix::PhoenixMessage {
                    join_ref: None,
                    message_ref: None,
                    topic: "grappa:user:sythos".to_string(),
                    event: "event".to_string(),
                    payload,
                },
            ));

            let key = window_state_key("libera", channel);
            assert_eq!(
                state.windows.window_states.contains_key(&key),
                accepted,
                "event {index} for {channel}"
            );
            assert_eq!(
                state.windows.channel_entries.len(),
                usize::from(accepted),
                "event {index} for {channel}"
            );
        }
    }
}

#[test]
fn channel_snapshots_follow_the_chantypes_of_the_network() {
    let channels = HashMap::from([(
        "libera".to_string(),
        ["#", "&", "!", "+", "#rust"]
            .map(|name| serde_json::json!({"name": name, "joined": true}))
            .to_vec(),
    )]);
    let hash_only = HashMap::from([("libera".to_string(), isupport_with_chantypes(&["#"]))]);

    for (isupport, expected) in [
        (HashMap::new(), vec!["#", "&", "#rust"]),
        (hash_only, vec!["#", "#rust"]),
    ] {
        let names: Vec<String> = channel_entries_from_channels(&channels, &isupport)
            .into_iter()
            .map(|(_, channel, _)| channel)
            .collect();
        assert_eq!(names, expected);
        assert_eq!(
            joined_window_states_from_boot_channels(&channels, &isupport).len(),
            expected.len()
        );
    }
}

#[test]
fn parse_window_pending_accepts_only_live_user_topic_and_exact_fields() {
    let payload = serde_json::json!({
        "kind": "window_pending",
        "network": "libera",
        "channel": "#cordiale",
        "state": "pending",
        "future_field": true
    });
    let expected = Some(("libera".to_string(), "#cordiale".to_string()));

    assert_eq!(
        parse_window_pending_event(&payload, "grappa:user:sythos", "sythos"),
        expected
    );
    assert_eq!(
        parse_window_pending_event(
            &payload,
            &channel_topic("sythos", "libera", "#cordiale"),
            "sythos"
        ),
        None
    );
    assert_eq!(
        parse_window_pending_event(&payload, "grappa:user:other", "sythos"),
        None
    );

    for malformed in [
        serde_json::json!({
            "kind": "window_pending",
            "network": "libera",
            "channel": "#cordiale",
            "state": "joined"
        }),
        serde_json::json!({
            "kind": "window_pending",
            "network": "libera",
            "state": "pending"
        }),
        serde_json::json!({
            "kind": "window_pending",
            "network": 7,
            "channel": "#cordiale",
            "state": "pending"
        }),
        serde_json::json!({
            "kind": "window_pending",
            "network": "libera",
            "channel": "",
            "state": "pending"
        }),
    ] {
        assert_eq!(
            parse_window_pending_event(&malformed, "grappa:user:sythos", "sythos"),
            None
        );
    }
}

#[test]
fn parse_window_invited_accepts_only_the_user_topic_and_required_fields() {
    let payload = serde_json::json!({
        "kind": "window_invited",
        "network": "libera",
        "channel": "#cordiale",
        "state": "invited",
        "inviter": "*",
        "future_field": true
    });
    let expected = Some((
        "libera".to_string(),
        "#cordiale".to_string(),
        "*".to_string(),
    ));

    assert_eq!(
        parse_window_invited_event(&payload, "grappa:user:sythos", "sythos"),
        expected
    );
    assert_eq!(
        parse_window_invited_event(
            &payload,
            &channel_topic("sythos", "libera", "#cordiale"),
            "sythos"
        ),
        None
    );
    assert_eq!(
        parse_window_invited_event(&payload, "grappa:user:other", "sythos"),
        None
    );

    for malformed in [
        serde_json::json!({
            "kind": "window_invited",
            "network": "libera",
            "channel": "#cordiale",
            "state": "pending",
            "inviter": "ChanServ"
        }),
        serde_json::json!({
            "kind": "window_invited",
            "network": "libera",
            "channel": "#cordiale",
            "state": "invited"
        }),
        serde_json::json!({
            "kind": "window_invited",
            "network": "libera",
            "channel": "#cordiale",
            "state": "invited",
            "inviter": null
        }),
        serde_json::json!({
            "kind": "window_invited",
            "network": "",
            "channel": "#cordiale",
            "state": "invited",
            "inviter": "ChanServ"
        }),
        serde_json::json!({
            "kind": "window_invited",
            "network": "libera",
            "channel": "",
            "state": "invited",
            "inviter": "ChanServ"
        }),
        serde_json::json!({
            "kind": "window_invited",
            "network": "libera",
            "channel": "#cordiale",
            "state": "invited",
            "inviter": ""
        }),
        serde_json::json!({
            "kind": "window_invited",
            "network": 7,
            "channel": "#cordiale",
            "state": "invited",
            "inviter": "ChanServ"
        }),
    ] {
        assert_eq!(
            parse_window_invited_event(&malformed, "grappa:user:sythos", "sythos"),
            None
        );
    }
}

#[test]
fn parse_window_invite_declined_accepts_only_the_user_topic_without_state() {
    let payload = serde_json::json!({
        "kind": "window_invite_declined",
        "network": "libera",
        "channel": "#cordiale",
        "future_field": true
    });
    let expected = Some(("libera".to_string(), "#cordiale".to_string()));

    assert_eq!(
        parse_window_invite_declined_event(&payload, "grappa:user:sythos", "sythos"),
        expected
    );
    assert_eq!(
        parse_window_invite_declined_event(
            &payload,
            &channel_topic("sythos", "libera", "#cordiale"),
            "sythos"
        ),
        None
    );
    assert_eq!(
        parse_window_invite_declined_event(&payload, "grappa:user:other", "sythos"),
        None
    );

    for malformed in [
        serde_json::json!({
            "kind": "window_invited",
            "network": "libera",
            "channel": "#cordiale"
        }),
        serde_json::json!({
            "kind": "window_invite_declined",
            "channel": "#cordiale"
        }),
        serde_json::json!({
            "kind": "window_invite_declined",
            "network": "libera"
        }),
        serde_json::json!({
            "kind": "window_invite_declined",
            "network": 7,
            "channel": "#cordiale"
        }),
        serde_json::json!({
            "kind": "window_invite_declined",
            "network": "   ",
            "channel": "#cordiale"
        }),
        serde_json::json!({
            "kind": "window_invite_declined",
            "network": "libera",
            "channel": ""
        }),
    ] {
        assert_eq!(
            parse_window_invite_declined_event(&malformed, "grappa:user:sythos", "sythos"),
            None
        );
    }
}

#[test]
fn invited_window_is_idempotent_and_replaces_stale_state() {
    let key = window_state_key("libera", "#cordiale");
    let mut states = HashMap::from([(key.clone(), ChannelWindowState::Failed)]);
    let mut failures = HashMap::from([(
        key.clone(),
        WindowFailure {
            reason: Some("old failure".to_string()),
            numeric: Some(Number::from(473)),
        },
    )]);
    let mut kicks = HashMap::from([(
        key.clone(),
        WindowKick {
            by: Some("old actor".to_string()),
            reason: None,
        },
    )]);
    let mut invited_by = HashMap::new();
    let mut joined_topics = std::collections::HashSet::new();
    let mut channel_topics = std::collections::HashSet::new();
    let topic = channel_topic("sythos", "libera", "#cordiale");

    assert!(set_invited_window_state(
        &mut states,
        &mut failures,
        &mut kicks,
        &mut invited_by,
        "libera",
        "#CoRdIaLe",
        "ChanServ".to_string(),
    ));
    assert_eq!(states.get(&key), Some(&ChannelWindowState::Invited));
    assert!(failures.is_empty());
    assert!(kicks.is_empty());
    assert_eq!(invited_by.get(&key).map(String::as_str), Some("ChanServ"));
    assert!(register_pending_channel_topic(
        &mut joined_topics,
        &mut channel_topics,
        topic.clone()
    ));
    assert!(!register_pending_channel_topic(
        &mut joined_topics,
        &mut channel_topics,
        topic.clone()
    ));
    assert_eq!(
        joined_topics,
        std::collections::HashSet::from([topic.clone()])
    );
    assert_eq!(channel_topics, std::collections::HashSet::from([topic]));

    assert!(!set_invited_window_state(
        &mut states,
        &mut failures,
        &mut kicks,
        &mut invited_by,
        "libera",
        "#cordiale",
        "ChanServ".to_string(),
    ));
    assert_eq!(invited_by.get(&key).map(String::as_str), Some("ChanServ"));

    // A later inviter value is a real state replacement, not a duplicate;
    // the required banner metadata follows the latest server frame.
    assert!(set_invited_window_state(
        &mut states,
        &mut failures,
        &mut kicks,
        &mut invited_by,
        "libera",
        "#cordiale",
        "*".to_string(),
    ));
    assert_eq!(invited_by.get(&key).map(String::as_str), Some("*"));
}

#[test]
fn declined_window_removes_invited_and_pending_state_and_sidebar_row() {
    let key = window_state_key("libera", "#cordiale");
    let mut state = WorkerState::new();
    state
        .windows
        .window_states
        .insert(key.clone(), ChannelWindowState::Pending);
    state.windows.window_failures.insert(
        key.clone(),
        WindowFailure {
            reason: Some("stale failure".to_string()),
            numeric: Some(Number::from(473)),
        },
    );
    state.windows.window_kicks.insert(
        key.clone(),
        WindowKick {
            by: Some("stale actor".to_string()),
            reason: Some("stale reason".to_string()),
        },
    );
    state
        .windows
        .invited_by
        .insert(key.clone(), "ChanServ".to_string());
    state.windows.channel_entries.push((
        "libera".to_string(),
        "#cordiale".to_string(),
        "#cordiale".to_string(),
    ));
    state
        .transcript
        .members
        .insert(key.clone(), vec![("sythos".to_string(), "@".to_string())]);
    state.transcript.messages.insert(key.clone(), Vec::new());
    state
        .transcript
        .drafts
        .insert(key.clone(), "draft".to_string());
    state
        .transcript
        .topics
        .insert(key.clone(), "topic".to_string());
    let topic = channel_topic("sythos", "libera", "#cordiale");
    state.windows.channel_topics.insert(topic.clone());
    state.conn.joined_topics.insert(topic.clone());

    assert!(remove_declined_window(&mut state, "libera", "#CoRdIaLe"));
    assert!(!state.windows.window_states.contains_key(&key));
    assert!(!state.windows.window_failures.contains_key(&key));
    assert!(!state.windows.window_kicks.contains_key(&key));
    assert!(!state.windows.invited_by.contains_key(&key));
    assert!(state.windows.channel_entries.is_empty());
    // Lifecycle cleanup does not discard cached content or topic data.
    assert!(state.transcript.members.contains_key(&key));
    assert!(state.transcript.messages.contains_key(&key));
    assert_eq!(
        state.transcript.drafts.get(&key).map(String::as_str),
        Some("draft")
    );
    assert_eq!(
        state.transcript.topics.get(&key).map(String::as_str),
        Some("topic")
    );
    assert!(remove_declined_channel_subscription(
        &mut state,
        "sythos",
        "libera",
        "#CoRdIaLe"
    ));
    assert!(state.windows.channel_topics.is_empty());
    assert!(state.conn.joined_topics.is_empty());

    assert!(!remove_declined_window(&mut state, "libera", "#cordiale"));
    assert!(!remove_declined_channel_subscription(
        &mut state,
        "sythos",
        "libera",
        "#cordiale"
    ));
}

#[test]
fn pending_window_is_idempotent_subscribes_once_and_transitions_to_joined() {
    let key = window_state_key("libera", "#cordiale");
    let mut states = HashMap::from([(key.clone(), ChannelWindowState::Failed)]);
    let mut failures = HashMap::from([(
        key.clone(),
        WindowFailure {
            reason: Some("old failure".to_string()),
            numeric: Some(Number::from(473)),
        },
    )]);
    let mut kicks = HashMap::from([(
        key.clone(),
        WindowKick {
            by: Some("old actor".to_string()),
            reason: None,
        },
    )]);
    let mut invited_by = HashMap::from([(key.clone(), "ChanServ".to_string())]);
    let mut joined_topics = std::collections::HashSet::new();
    let mut channel_topics = std::collections::HashSet::new();
    let topic = channel_topic("sythos", "libera", "#cordiale");

    assert!(set_pending_window_state(
        &mut states,
        &mut failures,
        &mut kicks,
        &mut invited_by,
        "libera",
        "#CoRdIaLe"
    ));
    assert_eq!(states.get(&key), Some(&ChannelWindowState::Pending));
    assert!(failures.is_empty());
    assert!(kicks.is_empty());
    assert!(invited_by.is_empty());
    assert!(register_pending_channel_topic(
        &mut joined_topics,
        &mut channel_topics,
        topic.clone()
    ));

    assert!(!set_pending_window_state(
        &mut states,
        &mut failures,
        &mut kicks,
        &mut invited_by,
        "libera",
        "#cordiale"
    ));
    assert!(!register_pending_channel_topic(
        &mut joined_topics,
        &mut channel_topics,
        topic.clone()
    ));
    assert_eq!(
        joined_topics,
        std::collections::HashSet::from([topic.clone()])
    );
    assert_eq!(channel_topics, std::collections::HashSet::from([topic]));

    assert!(set_joined_window_state(
        &mut states,
        &mut failures,
        &mut kicks,
        &mut invited_by,
        "libera",
        "#cordiale"
    ));
    assert_eq!(states.get(&key), Some(&ChannelWindowState::Joined));
}

#[test]
fn boot_seeds_only_channels_with_an_explicit_true_joined_flag() {
    let channels = HashMap::from([(
        "libera".to_string(),
        vec![
            serde_json::json!({"name": "#ACTIVE-AUTOJOIN", "joined": true, "source": "autojoin"}),
            serde_json::json!({"name": "#active-dynamic", "joined": true, "source": "joined"}),
            serde_json::json!({"name": "#configured-only", "joined": false, "source": "autojoin"}),
            serde_json::json!({"name": "#missing-joined", "source": "joined"}),
            serde_json::json!({"name": "#malformed-joined", "joined": "true"}),
            serde_json::json!({"joined": true, "source": "joined"}),
        ],
    )]);

    let states = joined_window_states_from_boot_channels(&channels, &HashMap::new());
    let expected = HashMap::from([
        (
            ("libera".to_string(), "#active-autojoin".to_string()),
            ChannelWindowState::Joined,
        ),
        (
            ("libera".to_string(), "#active-dynamic".to_string()),
            ChannelWindowState::Joined,
        ),
    ]);

    assert_eq!(states, expected);
}

#[test]
fn parse_joined_event_rejects_malformed_state_and_unrelated_topics() {
    let valid = serde_json::json!({
        "kind": "joined",
        "network": "libera",
        "channel": "#cordiale",
        "state": "joined"
    });
    assert_eq!(
        parse_joined_event(&valid, "grappa:user:someone-else", "sythos"),
        None
    );
    assert_eq!(
        parse_joined_event(
            &valid,
            &channel_topic("sythos", "libera", "#other"),
            "sythos"
        ),
        None
    );

    let wrong_state = serde_json::json!({
        "kind": "joined",
        "network": "libera",
        "channel": "#cordiale",
        "state": "pending"
    });
    assert_eq!(
        parse_joined_event(&wrong_state, "grappa:user:sythos", "sythos"),
        None
    );

    let missing_channel = serde_json::json!({
        "kind": "joined",
        "network": "libera",
        "state": "joined"
    });
    assert_eq!(
        parse_joined_event(&missing_channel, "grappa:user:sythos", "sythos"),
        None
    );
}

#[test]
fn parse_join_failed_accepts_live_and_matching_channel_snapshot_topics() {
    let payload = serde_json::json!({
        "kind": "join_failed",
        "network": "libera",
        "channel": "#cordiale",
        "state": "failed",
        "reason": "invite only",
        "numeric": 473,
        "future_field": true
    });
    let expected = Some((
        "libera".to_string(),
        "#cordiale".to_string(),
        WindowFailure {
            reason: Some("invite only".to_string()),
            numeric: Some(Number::from(473)),
        },
    ));

    assert_eq!(
        parse_join_failed_event(&payload, "grappa:user:sythos", "sythos"),
        expected
    );
    assert_eq!(
        parse_join_failed_event(
            &payload,
            &channel_topic("sythos", "libera", "#CoRdIaLe"),
            "sythos"
        ),
        expected
    );
}

#[test]
fn parse_join_failed_preserves_required_nullable_fields_and_rejects_bad_payloads() {
    let nullable = serde_json::json!({
        "kind": "join_failed",
        "network": "libera",
        "channel": "#cordiale",
        "state": "failed",
        "reason": null,
        "numeric": null
    });
    assert_eq!(
        parse_join_failed_event(&nullable, "grappa:user:sythos", "sythos"),
        Some((
            "libera".to_string(),
            "#cordiale".to_string(),
            WindowFailure {
                reason: None,
                numeric: None,
            },
        ))
    );

    let wrong_state = serde_json::json!({
        "kind": "join_failed",
        "network": "libera",
        "channel": "#cordiale",
        "state": "joined",
        "reason": null,
        "numeric": null
    });
    assert_eq!(
        parse_join_failed_event(&wrong_state, "grappa:user:sythos", "sythos"),
        None
    );

    let missing_reason = serde_json::json!({
        "kind": "join_failed",
        "network": "libera",
        "channel": "#cordiale",
        "state": "failed",
        "numeric": null
    });
    assert_eq!(
        parse_join_failed_event(&missing_reason, "grappa:user:sythos", "sythos"),
        None
    );

    let malformed_numeric = serde_json::json!({
        "kind": "join_failed",
        "network": "libera",
        "channel": "#cordiale",
        "state": "failed",
        "reason": null,
        "numeric": "473"
    });
    assert_eq!(
        parse_join_failed_event(&malformed_numeric, "grappa:user:sythos", "sythos"),
        None
    );

    assert_eq!(
        parse_join_failed_event(&nullable, "grappa:user:other", "sythos"),
        None
    );
    assert_eq!(
        parse_join_failed_event(
            &nullable,
            &channel_topic("sythos", "libera", "#other"),
            "sythos"
        ),
        None
    );
    assert_eq!(
        parse_join_failed_event(
            &nullable,
            "grappa:user:sythos/network:libera/query:friend",
            "sythos"
        ),
        None
    );
}

#[test]
fn parse_kicked_accepts_live_and_matching_channel_snapshot_topics() {
    let payload = serde_json::json!({
        "kind": "kicked",
        "network": "libera",
        "channel": "#cordiale",
        "state": "kicked",
        "by": "ChanServ",
        "reason": "policy",
        "future_field": true
    });
    let expected = Some((
        "libera".to_string(),
        "#cordiale".to_string(),
        WindowKick {
            by: Some("ChanServ".to_string()),
            reason: Some("policy".to_string()),
        },
    ));

    assert_eq!(
        parse_kicked_event(&payload, "grappa:user:sythos", "sythos"),
        expected
    );
    assert_eq!(
        parse_kicked_event(
            &payload,
            &channel_topic("sythos", "libera", "#CoRdIaLe"),
            "sythos"
        ),
        expected
    );
}

#[test]
fn parse_kicked_preserves_required_nullable_fields_and_rejects_bad_payloads() {
    let nullable = serde_json::json!({
        "kind": "kicked",
        "network": "libera",
        "channel": "#cordiale",
        "state": "kicked",
        "by": null,
        "reason": null
    });
    assert_eq!(
        parse_kicked_event(&nullable, "grappa:user:sythos", "sythos"),
        Some((
            "libera".to_string(),
            "#cordiale".to_string(),
            WindowKick {
                by: None,
                reason: None,
            },
        ))
    );

    let wrong_state = serde_json::json!({
        "kind": "kicked",
        "network": "libera",
        "channel": "#cordiale",
        "state": "joined",
        "by": null,
        "reason": null
    });
    assert_eq!(
        parse_kicked_event(&wrong_state, "grappa:user:sythos", "sythos"),
        None
    );

    let missing_by = serde_json::json!({
        "kind": "kicked",
        "network": "libera",
        "channel": "#cordiale",
        "state": "kicked",
        "reason": null
    });
    assert_eq!(
        parse_kicked_event(&missing_by, "grappa:user:sythos", "sythos"),
        None
    );

    let missing_reason = serde_json::json!({
        "kind": "kicked",
        "network": "libera",
        "channel": "#cordiale",
        "state": "kicked",
        "by": null
    });
    assert_eq!(
        parse_kicked_event(&missing_reason, "grappa:user:sythos", "sythos"),
        None
    );

    let malformed_by = serde_json::json!({
        "kind": "kicked",
        "network": "libera",
        "channel": "#cordiale",
        "state": "kicked",
        "by": 7,
        "reason": null
    });
    assert_eq!(
        parse_kicked_event(&malformed_by, "grappa:user:sythos", "sythos"),
        None
    );

    let malformed_reason = serde_json::json!({
        "kind": "kicked",
        "network": "libera",
        "channel": "#cordiale",
        "state": "kicked",
        "by": null,
        "reason": false
    });
    assert_eq!(
        parse_kicked_event(&malformed_reason, "grappa:user:sythos", "sythos"),
        None
    );

    assert_eq!(
        parse_kicked_event(&nullable, "grappa:user:other", "sythos"),
        None
    );
    assert_eq!(
        parse_kicked_event(
            &nullable,
            &channel_topic("sythos", "libera", "#other"),
            "sythos"
        ),
        None
    );
    assert_eq!(
        parse_kicked_event(
            &nullable,
            "grappa:user:sythos/network:libera/query:friend",
            "sythos"
        ),
        None
    );
}

#[test]
fn upsert_channel_entry_is_idempotent_for_live_and_snapshot_delivery() {
    let mut entries = vec![(
        "libera".to_string(),
        "#cordiale".to_string(),
        "#cordiale".to_string(),
    )];

    assert!(!upsert_channel_entry(
        &mut entries,
        "libera".to_string(),
        "#CoRdIaLe".to_string()
    ));
    assert!(upsert_channel_entry(
        &mut entries,
        "libera".to_string(),
        "#rust".to_string()
    ));
    assert!(!upsert_channel_entry(
        &mut entries,
        "libera".to_string(),
        "#rust".to_string()
    ));
    assert_eq!(
        entries,
        vec![
            (
                "libera".to_string(),
                "#cordiale".to_string(),
                "#cordiale".to_string()
            ),
            (
                "libera".to_string(),
                "#rust".to_string(),
                "#rust".to_string()
            )
        ]
    );
}

#[test]
fn set_joined_window_state_records_transition_and_deduplicates_delivery() {
    let key = window_state_key("libera", "#cordiale");
    let mut states = HashMap::new();
    let mut failures = HashMap::from([(
        key.clone(),
        WindowFailure {
            reason: Some("old failure".to_string()),
            numeric: Some(Number::from(473)),
        },
    )]);
    let mut kicks = HashMap::from([(
        key.clone(),
        WindowKick {
            by: Some("old actor".to_string()),
            reason: None,
        },
    )]);
    let mut invited_by = HashMap::from([(key.clone(), "ChanServ".to_string())]);

    assert!(set_joined_window_state(
        &mut states,
        &mut failures,
        &mut kicks,
        &mut invited_by,
        &key.0,
        "#CoRdIaLe"
    ));
    assert_eq!(states.get(&key), Some(&ChannelWindowState::Joined));
    assert!(!failures.contains_key(&key));
    assert!(!kicks.contains_key(&key));
    assert!(!invited_by.contains_key(&key));

    assert!(!set_joined_window_state(
        &mut states,
        &mut failures,
        &mut kicks,
        &mut invited_by,
        &key.0,
        &key.1
    ));
    assert_eq!(states.len(), 1);
    assert_eq!(states.get(&key), Some(&ChannelWindowState::Joined));
}

#[test]
fn set_failed_window_state_keeps_metadata_clears_invite_and_is_idempotent() {
    let key = window_state_key("libera", "#cordiale");
    let failure = WindowFailure {
        reason: Some("invite only".to_string()),
        numeric: Some(Number::from(473)),
    };
    let mut states = HashMap::from([(key.clone(), ChannelWindowState::Joined)]);
    let mut failures = HashMap::new();
    let mut kicks = HashMap::from([(
        key.clone(),
        WindowKick {
            by: None,
            reason: Some("stale".to_string()),
        },
    )]);
    let mut invited_by = HashMap::from([(key.clone(), "ChanServ".to_string())]);

    assert!(set_failed_window_state(
        &mut states,
        &mut failures,
        &mut kicks,
        &mut invited_by,
        "libera",
        "#CoRdIaLe",
        failure.clone()
    ));
    assert_eq!(states.get(&key), Some(&ChannelWindowState::Failed));
    assert!(window_is_failed(&states, "libera", "#CoRdIaLe"));
    assert_eq!(failures.get(&key), Some(&failure));
    assert!(!kicks.contains_key(&key));
    assert!(!invited_by.contains_key(&key));

    assert!(!set_failed_window_state(
        &mut states,
        &mut failures,
        &mut kicks,
        &mut invited_by,
        "libera",
        "#cordiale",
        failure
    ));
}

#[test]
fn set_kicked_window_state_keeps_metadata_clears_prior_state_and_is_idempotent() {
    let key = window_state_key("libera", "#cordiale");
    let kick = WindowKick {
        by: Some("ChanServ".to_string()),
        reason: Some("policy".to_string()),
    };
    let mut states = HashMap::from([(key.clone(), ChannelWindowState::Failed)]);
    let mut failures = HashMap::from([(
        key.clone(),
        WindowFailure {
            reason: Some("old failure".to_string()),
            numeric: Some(Number::from(473)),
        },
    )]);
    let mut kicks = HashMap::new();
    let mut invited_by = HashMap::from([(key.clone(), "ChanServ".to_string())]);

    assert!(set_kicked_window_state(
        &mut states,
        &mut failures,
        &mut kicks,
        &mut invited_by,
        "libera",
        "#CoRdIaLe",
        kick.clone(),
    ));
    assert_eq!(states.get(&key), Some(&ChannelWindowState::Kicked));
    assert!(window_is_kicked(&states, "libera", "#CoRdIaLe"));
    assert!(!failures.contains_key(&key));
    assert_eq!(kicks.get(&key), Some(&kick));
    assert!(!invited_by.contains_key(&key));

    assert!(!set_kicked_window_state(
        &mut states,
        &mut failures,
        &mut kicks,
        &mut invited_by,
        "libera",
        "#cordiale",
        kick,
    ));
}

#[test]
fn force_parted_kicked_window_clears_only_lifecycle_metadata() {
    let key = window_state_key("libera", "#cordiale");
    let mut state = WorkerState::new();
    state
        .windows
        .window_states
        .insert(key.clone(), ChannelWindowState::Kicked);
    state.windows.window_failures.insert(
        key.clone(),
        WindowFailure {
            reason: Some("old failure".to_string()),
            numeric: Some(Number::from(473)),
        },
    );
    state.windows.window_kicks.insert(
        key.clone(),
        WindowKick {
            by: Some("ChanServ".to_string()),
            reason: Some("policy".to_string()),
        },
    );
    state
        .windows
        .invited_by
        .insert(key.clone(), "ChanServ".to_string());
    state.windows.channel_entries.push((
        "libera".to_string(),
        "#cordiale".to_string(),
        "#cordiale".to_string(),
    ));
    state
        .transcript
        .members
        .insert(key.clone(), vec![("sythos".to_string(), "@".to_string())]);
    state.transcript.messages.insert(key.clone(), Vec::new());
    state
        .transcript
        .drafts
        .insert(key.clone(), "draft".to_string());
    state
        .transcript
        .topics
        .insert(key.clone(), "topic".to_string());
    state.transcript.channel_modes.insert(
        key.clone(),
        ChannelModes {
            modes: vec!["n".to_string()],
            params: HashMap::new(),
        },
    );
    state
        .windows
        .recent_channels
        .push(("libera".to_string(), "#cordiale".to_string()));

    assert!(force_parted_kicked_window(
        &mut state,
        "libera",
        "#CoRdIaLe"
    ));
    assert!(!state.windows.window_states.contains_key(&key));
    assert!(!state.windows.window_failures.contains_key(&key));
    assert!(!state.windows.window_kicks.contains_key(&key));
    assert!(!state.windows.invited_by.contains_key(&key));
    assert!(!state.transcript.channel_modes.contains_key(&key));
    assert_eq!(state.windows.channel_entries.len(), 1);
    assert!(state.transcript.members.contains_key(&key));
    assert!(state.transcript.messages.contains_key(&key));
    assert_eq!(
        state.transcript.drafts.get(&key).map(String::as_str),
        Some("draft")
    );
    assert_eq!(
        state.transcript.topics.get(&key).map(String::as_str),
        Some("topic")
    );
    assert_eq!(state.windows.recent_channels.len(), 1);
}

#[test]
fn force_parted_kicked_window_is_a_noop_for_other_window_states() {
    let key = window_state_key("libera", "#cordiale");
    let mut state = WorkerState::new();
    state
        .windows
        .window_states
        .insert(key.clone(), ChannelWindowState::Failed);
    state.windows.window_failures.insert(
        key.clone(),
        WindowFailure {
            reason: Some("invite only".to_string()),
            numeric: Some(Number::from(473)),
        },
    );
    state.windows.window_kicks.insert(
        key.clone(),
        WindowKick {
            by: Some("ChanServ".to_string()),
            reason: Some("stale".to_string()),
        },
    );
    state
        .windows
        .invited_by
        .insert(key.clone(), "ChanServ".to_string());
    let expected_states = state.windows.window_states.clone();
    let expected_failures = state.windows.window_failures.clone();
    let expected_kicks = state.windows.window_kicks.clone();
    let expected_invites = state.windows.invited_by.clone();

    assert!(!force_parted_kicked_window(
        &mut state,
        "libera",
        "#cordiale"
    ));
    assert_eq!(state.windows.window_states, expected_states);
    assert_eq!(state.windows.window_failures, expected_failures);
    assert_eq!(state.windows.window_kicks, expected_kicks);
    assert_eq!(state.windows.invited_by, expected_invites);
}

#[test]
fn dismiss_kicked_window_locally_removes_row_and_preserves_selection_state() {
    let key = window_state_key("libera", "#cordiale");
    let mut state = WorkerState::new();
    state
        .windows
        .window_states
        .insert(key.clone(), ChannelWindowState::Kicked);
    state.windows.window_kicks.insert(
        key.clone(),
        WindowKick {
            by: Some("ChanServ".to_string()),
            reason: Some("policy".to_string()),
        },
    );
    state
        .windows
        .invited_by
        .insert(key.clone(), "ChanServ".to_string());
    state.windows.channel_entries.push((
        "libera".to_string(),
        "#cordiale".to_string(),
        "#cordiale".to_string(),
    ));
    state.windows.current_channel = Some(key.clone());
    state.windows.recent_channels.push(key.clone());
    state
        .transcript
        .members
        .insert(key.clone(), vec![("sythos".to_string(), "@".to_string())]);

    assert_eq!(
        dismiss_kicked_window_locally(&mut state, "libera", "#CoRdIaLe"),
        Some(true)
    );
    assert!(state.windows.channel_entries.is_empty());
    assert!(!state.windows.window_states.contains_key(&key));
    assert!(!state.windows.window_failures.contains_key(&key));
    assert!(!state.windows.window_kicks.contains_key(&key));
    assert!(!state.windows.invited_by.contains_key(&key));
    assert_eq!(state.windows.current_channel, Some(key.clone()));
    assert_eq!(state.windows.recent_channels, vec![key.clone()]);
    assert!(state.transcript.members.contains_key(&key));
}

fn channel_row(network: &str, channel: &str) -> (String, String, String) {
    (
        network.to_string(),
        channel.to_string(),
        channel.to_string(),
    )
}

fn empty_me() -> MeResponse {
    MeResponse {
        read_cursors: serde_json::json!({}),
        unread_counts: serde_json::json!({}),
        badge_count: serde_json::json!(0),
        is_admin: false,
        kind: None,
        id: None,
        name: None,
        registered: None,
        home_data: None,
    }
}

#[test]
fn kicked_row_survives_a_channel_list_refresh_until_dismissed() {
    let user = "sythos";
    let mut state = WorkerState::new();
    state.networks.network_ids.insert("libera".to_string(), 7);
    let kicked_topic = channel_topic(user, "libera", "#Cordiale");
    reconcile_channel_entries(
        &mut state,
        user,
        vec![
            channel_row("libera", "#alpha"),
            channel_row("libera", "#Cordiale"),
        ],
    );
    set_joined_window_state(
        &mut state.windows.window_states,
        &mut state.windows.window_failures,
        &mut state.windows.window_kicks,
        &mut state.windows.invited_by,
        "libera",
        "#Cordiale",
    );

    // Grappa pushes `kicked`, then `channels_changed`, and the REST list
    // no longer has the channel: it was not an autojoin one.
    let kick = WindowKick {
        by: Some("ChanServ".to_string()),
        reason: Some("policy".to_string()),
    };
    set_kicked_window_state(
        &mut state.windows.window_states,
        &mut state.windows.window_failures,
        &mut state.windows.window_kicks,
        &mut state.windows.invited_by,
        "libera",
        "#cordiale",
        kick.clone(),
    );
    let actions =
        reconcile_channel_entries(&mut state, user, vec![channel_row("libera", "#alpha")]);

    assert!(actions.is_empty(), "no topic is left for a kicked row");
    assert_eq!(
        state.windows.channel_entries,
        vec![
            channel_row("libera", "#alpha"),
            channel_row("libera", "#Cordiale")
        ]
    );
    let key = window_state_key("libera", "#cordiale");
    assert_eq!(
        state.windows.window_states.get(&key),
        Some(&ChannelWindowState::Kicked)
    );
    assert_eq!(state.windows.window_kicks.get(&key), Some(&kick));
    assert!(state.windows.channel_topics.contains(&kicked_topic));
    assert!(state.conn.joined_topics.contains(&kicked_topic));
    let groups = network_groups_data(
        &state.windows.channel_entries,
        &state.transcript.query_windows,
        &state.windows.expanded_networks,
        &state.networks.network_connection_states,
        &state.networks.network_ids,
    );
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0].2,
        vec![
            ("#Cordiale".to_string(), "#Cordiale".to_string()),
            ("#alpha".to_string(), "#alpha".to_string()),
        ]
    );

    // A second refresh changes nothing.
    assert!(
        reconcile_channel_entries(&mut state, user, vec![channel_row("libera", "#alpha")],)
            .is_empty()
    );
    assert_eq!(state.windows.channel_entries.len(), 2);

    // The x removes the row; the next refresh then drops its topic.
    assert_eq!(
        dismiss_kicked_window_locally(&mut state, "libera", "#cordiale"),
        Some(false)
    );
    assert_eq!(
        state.windows.channel_entries,
        vec![channel_row("libera", "#alpha")]
    );
    assert_eq!(
        reconcile_channel_entries(&mut state, user, vec![channel_row("libera", "#alpha")]),
        vec![ChannelTopicAction::Leave(kicked_topic)]
    );
    assert_eq!(
        state.windows.channel_entries,
        vec![channel_row("libera", "#alpha")]
    );
}

#[test]
fn pending_invited_and_failed_rows_survive_a_channel_list_refresh() {
    let user = "sythos";
    let mut state = WorkerState::new();
    state.networks.network_ids.insert("libera".to_string(), 7);
    for (channel, window_state) in [
        ("#pending", ChannelWindowState::Pending),
        ("#invited", ChannelWindowState::Invited),
        ("#failed", ChannelWindowState::Failed),
        ("#joined", ChannelWindowState::Joined),
    ] {
        state
            .windows
            .channel_entries
            .push(channel_row("libera", channel));
        state
            .windows
            .window_states
            .insert(window_state_key("libera", channel), window_state);
    }
    // A row of a network the account no longer has is not kept.
    state
        .windows
        .channel_entries
        .push(channel_row("gone", "#failed"));
    state.windows.window_states.insert(
        window_state_key("gone", "#failed"),
        ChannelWindowState::Failed,
    );

    reconcile_channel_entries(&mut state, user, vec![channel_row("libera", "#alpha")]);

    assert_eq!(
        state.windows.channel_entries,
        vec![
            channel_row("libera", "#alpha"),
            channel_row("libera", "#pending"),
            channel_row("libera", "#invited"),
            channel_row("libera", "#failed"),
        ]
    );
}

#[test]
fn network_refresh_keeps_kicked_failed_and_invited_windows_of_remaining_networks() {
    let user = "sythos";
    let mut state = WorkerState::new();
    state.conn.identifier = Some(user.to_string());
    state.networks.network_ids.insert("libera".to_string(), 7);
    state.networks.network_ids.insert("gone".to_string(), 9);
    let kicked = window_state_key("libera", "#kicked");
    let failed = window_state_key("libera", "#failed");
    let invited = window_state_key("libera", "#invited");
    let rejoined = window_state_key("libera", "#rejoined");
    let gone = window_state_key("gone", "#kicked");
    let kick = WindowKick {
        by: Some("ChanServ".to_string()),
        reason: Some("policy".to_string()),
    };
    let failure = WindowFailure {
        reason: Some("banned".to_string()),
        numeric: None,
    };
    for (key, window_state) in [
        (&kicked, ChannelWindowState::Kicked),
        (&failed, ChannelWindowState::Failed),
        (&invited, ChannelWindowState::Invited),
        (&rejoined, ChannelWindowState::Kicked),
        (&gone, ChannelWindowState::Kicked),
    ] {
        state
            .windows
            .window_states
            .insert(key.clone(), window_state);
        state
            .windows
            .channel_entries
            .push(channel_row(&key.0, &key.1));
    }
    state
        .windows
        .window_kicks
        .insert(kicked.clone(), kick.clone());
    state
        .windows
        .window_kicks
        .insert(rejoined.clone(), kick.clone());
    state
        .windows
        .window_kicks
        .insert(gone.clone(), kick.clone());
    state
        .windows
        .window_failures
        .insert(failed.clone(), failure.clone());
    state
        .windows
        .invited_by
        .insert(invited.clone(), "alice".to_string());
    let boot = BootResponse {
        networks: vec![serde_json::json!({"id": 7, "slug": "libera", "nick": "sythos"})],
        channels: HashMap::from([(
            "libera".to_string(),
            vec![serde_json::json!({"name": "#rejoined", "joined": true})],
        )]),
        heads: HashMap::new(),
    };

    apply_network_rest_refresh(&mut state, user, &boot, &empty_me());

    assert_eq!(
        state.windows.window_states.get(&kicked),
        Some(&ChannelWindowState::Kicked)
    );
    assert_eq!(state.windows.window_kicks.get(&kicked), Some(&kick));
    assert_eq!(
        state.windows.window_states.get(&failed),
        Some(&ChannelWindowState::Failed)
    );
    assert_eq!(state.windows.window_failures.get(&failed), Some(&failure));
    assert_eq!(
        state.windows.window_states.get(&invited),
        Some(&ChannelWindowState::Invited)
    );
    assert_eq!(
        state.windows.invited_by.get(&invited),
        Some(&"alice".to_string())
    );
    // The boot snapshot has the channel joined again: it wins.
    assert_eq!(
        state.windows.window_states.get(&rejoined),
        Some(&ChannelWindowState::Joined)
    );
    assert!(!state.windows.window_kicks.contains_key(&rejoined));
    // A removed network takes its windows with it.
    assert!(!state.windows.window_states.contains_key(&gone));
    assert!(!state.windows.window_kicks.contains_key(&gone));
    let mut rows = state.windows.channel_entries.clone();
    rows.sort();
    assert_eq!(
        rows,
        vec![
            channel_row("libera", "#failed"),
            channel_row("libera", "#invited"),
            channel_row("libera", "#kicked"),
            channel_row("libera", "#rejoined"),
        ]
    );
    for channel in ["#kicked", "#failed", "#invited"] {
        assert!(state
            .windows
            .channel_topics
            .contains(&channel_topic(user, "libera", channel)));
    }
}

#[test]
fn remove_sidebar_channel_entry_matches_only_network_and_ascii_folded_channel() {
    let mut entries = vec![
        (
            "libera".to_string(),
            "#cordiale".to_string(),
            "#cordiale".to_string(),
        ),
        (
            "other".to_string(),
            "#cordiale".to_string(),
            "#cordiale".to_string(),
        ),
        (
            "libera".to_string(),
            "#rust".to_string(),
            "#rust".to_string(),
        ),
    ];

    assert!(remove_sidebar_channel_entry(
        &mut entries,
        "libera",
        "#CoRdIaLe"
    ));
    assert_eq!(
        entries,
        vec![
            (
                "other".to_string(),
                "#cordiale".to_string(),
                "#cordiale".to_string()
            ),
            (
                "libera".to_string(),
                "#rust".to_string(),
                "#rust".to_string()
            )
        ]
    );
    assert!(!remove_sidebar_channel_entry(
        &mut entries,
        "libera",
        "#cordiale"
    ));
}

#[test]
fn render_message_reads_the_message_envelopes_inner_row() {
    // `handle_frame` unwraps `payload.message` before calling this —
    // this test locks in what that inner row looks like, confirmed
    // via a real live frame: {"kind": "message", "message": {"kind":
    // "privmsg", "sender", "body", ...}}.
    let inner = serde_json::json!({
        "kind": "privmsg",
        "sender": "vjt",
        "body": "hello from the real channel",
        "channel": "#grappa",
        "network": "azzurra",
        "id": 40172,
    });
    let rendered = render_message(&inner, None);
    assert_eq!(rendered.nick.as_deref(), Some("vjt"));
    assert_eq!(rendered.text, "hello from the real channel");
    assert!(!rendered.italic);
}

#[test]
fn render_message_appends_the_event_mask_to_join_part_and_quit() {
    let join = serde_json::json!({
        "kind": "join", "sender": "TestNick", "channel": "#example",
        "meta": {"userhost": "~user@192.0.2.15"}
    });
    assert_eq!(
        render_message(&join, None).text,
        "→ TestNick has joined #example (~user@192.0.2.15)"
    );
    let part = serde_json::json!({
        "kind": "part", "sender": "TestNick", "channel": "#example",
        "body": "Leaving the channel", "meta": {"user": "~user", "host": "192.0.2.15"}
    });
    assert_eq!(
        render_message(&part, None).text,
        "← TestNick has left #example (Leaving the channel) (~user@192.0.2.15)"
    );
    let part_plain = serde_json::json!({
        "kind": "part", "sender": "TestNick", "channel": "#example",
        "body": "", "userhost": "~user@192.0.2.15"
    });
    assert_eq!(
        render_message(&part_plain, None).text,
        "← TestNick has left #example (~user@192.0.2.15)"
    );
    let quit = serde_json::json!({
        "kind": "quit", "sender": "TestNick", "body": "Quit: Client closed",
        "meta": {"userhost": "~user@2001:db8::1"}
    });
    assert_eq!(
        render_message(&quit, None).text,
        "⇐ TestNick has quit (Quit: Client closed) (~user@2001:db8::1)"
    );
    let quit_plain = serde_json::json!({
        "kind": "quit", "sender": "TestNick",
        "meta": {"user": "~user", "host": "2001:db8::1"}
    });
    assert_eq!(
        render_message(&quit_plain, None).text,
        "⇐ TestNick has quit (~user@2001:db8::1)"
    );
}

#[test]
fn render_message_shows_no_mask_when_the_event_has_none() {
    let join = serde_json::json!({"kind": "join", "sender": "TestNick", "channel": "#example"});
    assert_eq!(
        render_message(&join, None).text,
        "→ TestNick has joined #example"
    );
    let part = serde_json::json!({
        "kind": "part", "sender": "TestNick", "channel": "#example", "body": "bye",
        "meta": {"host": "192.0.2.15"}
    });
    assert_eq!(
        render_message(&part, None).text,
        "← TestNick has left #example (bye)"
    );
    let quit = serde_json::json!({"kind": "quit", "sender": "TestNick", "meta": {"mask": "no-at"}});
    assert_eq!(render_message(&quit, None).text, "⇐ TestNick has quit");
}

#[test]
fn render_message_reads_part_quit_and_kick_reasons_from_the_body() {
    let part = serde_json::json!({"kind": "part", "sender": "vjt", "body": "bye"});
    assert_eq!(render_message(&part, None).text, "← vjt has left (bye)");
    let quit = serde_json::json!({"kind": "quit", "sender": "vjt", "body": ""});
    assert_eq!(render_message(&quit, None).text, "⇐ vjt has quit");

    let kick = serde_json::json!({
        "kind": "kick",
        "sender": "op",
        "body": null,
        "meta": {"target": "spammer"}
    });
    let rendered = render_message(&kick, None);
    assert_eq!(rendered.text, "⊘ spammer was kicked by op");
    assert!(rendered.italic);
    let kick_with_reason = serde_json::json!({
        "kind": "kick",
        "sender": "op",
        "body": "flood",
        "meta": {"target": "spammer"}
    });
    assert_eq!(
        render_message(&kick_with_reason, None).text,
        "⊘ spammer was kicked by op (flood)"
    );
}

#[test]
fn render_message_formats_topic_and_server_events() {
    let topic = serde_json::json!({"kind": "topic", "sender": "vjt", "body": "Rust talk"});
    assert_eq!(
        render_message(&topic, None).text,
        "* vjt changed the topic to: Rust talk"
    );
    let cleared = serde_json::json!({"kind": "topic", "sender": "vjt", "body": ""});
    assert_eq!(
        render_message(&cleared, None).text,
        "* vjt cleared the topic"
    );

    let server_event = serde_json::json!({
        "kind": "server_event",
        "sender": "irc.example.org",
        "body": "Server going down"
    });
    let rendered = render_message(&server_event, None);
    assert_eq!(rendered.nick.as_deref(), Some("irc.example.org"));
    assert_eq!(rendered.text, "Server going down");
    assert!(rendered.italic);
}

#[test]
fn chat_nick_prefix_follows_the_current_channel_roster() {
    use cordiale_core::isupport::CaseMapping;

    let message = render_message(
        &serde_json::json!({"kind": "privmsg", "sender": "{alice}", "body": "hello"}),
        None,
    );
    let messages = vec![message];
    let mut members = vec![("[Alice]".to_string(), "@".to_string())];
    let original_nick = messages[0].nick.clone();

    let op = chat_lines_model_with_roster(&messages, false, &members, CaseMapping::Rfc1459, false);
    assert_eq!(op[0].nick.to_string(), "{alice}");
    assert_eq!(op[0].nick_prefix.to_string(), "@");

    members[0].1 = "+".to_string();
    let voice =
        chat_lines_model_with_roster(&messages, false, &members, CaseMapping::Rfc1459, false);
    assert_eq!(voice[0].nick_prefix.to_string(), "+");
    assert_eq!(messages[0].nick, original_nick);

    let ascii = chat_lines_model_with_roster(&messages, false, &members, CaseMapping::Ascii, false);
    assert_eq!(ascii[0].nick_prefix.to_string(), "");
    let query = chat_lines_model(&messages, false);
    assert_eq!(query[0].nick_prefix.to_string(), "");
}

fn presence_row(kind: &str) -> RenderedMessage {
    render_message(
        &serde_json::json!({"kind": kind, "sender": "alice", "body": "x", "id": 1}),
        None,
    )
}

#[test]
fn rendered_rows_know_whether_denoise_hides_them() {
    for kind in ["join", "part", "quit", "nick_change", "mode"] {
        assert!(presence_row(kind).presence_noise, "{kind}");
    }
    for kind in [
        "privmsg",
        "notice",
        "action",
        "topic",
        "kick",
        "server_event",
    ] {
        assert!(!presence_row(kind).presence_noise, "{kind}");
    }
    let structural = render_message(
        &serde_json::json!({"kind": "mode", "sender": "op", "meta": {"modes": "+b", "structural": true}}),
        None,
    );
    assert!(!structural.presence_noise);
    let status = render_message(
        &serde_json::json!({"kind": "mode", "sender": "op", "meta": {"modes": "+o", "structural": "yes"}}),
        None,
    );
    assert!(status.presence_noise);
}

#[test]
fn denoise_leaves_the_lines_out_of_the_model_but_keeps_them_stored() {
    use cordiale_core::isupport::CaseMapping;

    let messages = vec![
        presence_row("join"),
        presence_row("privmsg"),
        presence_row("quit"),
    ];
    let hidden = chat_lines_model_with_roster(&messages, false, &[], CaseMapping::Rfc1459, true);
    assert_eq!(hidden.len(), 1);
    assert_eq!(hidden[0].reply_body.to_string(), "x");
    let shown = chat_lines_model_with_roster(&messages, false, &[], CaseMapping::Rfc1459, false);
    assert_eq!(shown.len(), 3);
    assert_eq!(messages.len(), 3);
}

#[test]
fn denoise_follows_the_choice_then_the_channel_size() {
    let mut state = WorkerState::new();
    state.prefs.presence_pins.clear();
    let key = ("libera".to_string(), "#Rust".to_string());
    assert!(!state.denoise_active(&key));

    state.transcript.members.insert(
        key.clone(),
        vec![("nick".to_string(), String::new()); cordiale_core::presence::LARGE_CHANNEL_THRESHOLD],
    );
    assert!(state.denoise_active(&key));

    state
        .prefs
        .presence_pins
        .insert("libera #rust".to_string(), PresencePref::Show);
    assert!(!state.denoise_active(&key));

    state.transcript.members.remove(&key);
    state
        .prefs
        .presence_pins
        .insert("libera #rust".to_string(), PresencePref::Hide);
    assert!(state.denoise_active(&key));
    assert!(!state.denoise_active(&("libera".to_string(), "#other".to_string())));
}

#[test]
fn a_live_presence_line_reaches_the_transcript_only_without_denoise() {
    let mut state = WorkerState::new();
    state.prefs.presence_pins.clear();
    let key = ("libera".to_string(), "#rust".to_string());
    let join = presence_row("join");
    let chat = presence_row("privmsg");
    assert!(state.transcript_shows(&key, &join));

    state
        .prefs
        .presence_pins
        .insert("libera #rust".to_string(), PresencePref::Hide);
    assert!(!state.transcript_shows(&key, &join));
    assert!(state.transcript_shows(&key, &chat));

    state
        .prefs
        .presence_pins
        .insert("libera #rust".to_string(), PresencePref::Show);
    assert!(state.transcript_shows(&key, &join));
}

#[test]
fn theme_choices_need_a_complete_palette() {
    let builtins = builtin_theme_choices();
    assert_eq!(builtins[0].key, "builtin:irssi-dark");
    assert!(builtins.iter().any(|choice| choice.key == "builtin:sux"));

    let mut colors: HashMap<String, String> = HashMap::new();
    for (index, key) in cordiale_core::theme::BASE_COLOR_KEYS.iter().enumerate() {
        colors.insert(key.to_string(), format!("#{:02x}0000", index));
    }
    for index in 0..16 {
        colors.insert(format!("nick_{index}"), "#00ff00".to_string());
    }
    let mut theme = cordiale_core::rest::ThemeWire {
        id: 12,
        name: "custom".to_string(),
        author: "vjt".to_string(),
        built_in: false,
        payload: cordiale_core::rest::ThemePayloadWire {
            colors,
            font_family: "hack".to_string(),
            background: None,
        },
        mine: true,
        published: false,
    };
    let choice = server_theme_choice(&theme).expect("complete palette");
    assert_eq!(choice.key, "server:12");
    assert_eq!(choice.font_family, "hack");

    theme.payload.colors.remove("bg");
    assert!(server_theme_choice(&theme).is_none());
}

fn group_with_channels(network: &str, labels: &[&str]) -> NetworkGroup {
    let channels = labels
        .iter()
        .map(|label| ChannelEntry {
            label: (*label).into(),
            ..Default::default()
        })
        .collect::<Vec<_>>();
    NetworkGroup {
        network: network.into(),
        channels: Rc::new(slint::VecModel::from(channels)).into(),
        ..Default::default()
    }
}

#[test]
fn sidebar_shortest_label_picks_the_shortest_row() {
    let groups = vec![
        group_with_channels("libera", &["#a-much-longer-channel", "#rust", "#mid-size"]),
        NetworkGroup {
            network: "azzurra".into(),
            parked: true,
            ..Default::default()
        },
    ];
    assert_eq!(sidebar_shortest_label(&groups), "● #rust");
}

#[test]
fn sidebar_shortest_label_includes_queries_and_skips_network_rows() {
    let queries = vec![QueryEntry {
        label: "ab".into(),
        ..Default::default()
    }];
    let mut group = group_with_channels("n", &["#abc"]);
    group.queries = Rc::new(slint::VecModel::from(queries)).into();
    assert_eq!(sidebar_shortest_label(&[group]), "● #abc");
    let queries = vec![QueryEntry {
        label: "a".into(),
        ..Default::default()
    }];
    let mut group = group_with_channels("a-very-long-network-name", &["#abc"]);
    group.queries = Rc::new(slint::VecModel::from(queries)).into();
    assert_eq!(sidebar_shortest_label(&[group]), "● ↳ a");
}

#[test]
fn sidebar_shortest_label_is_empty_without_rows() {
    assert_eq!(sidebar_shortest_label(&[]), "");
    let parked = NetworkGroup {
        network: "azzurra".into(),
        parked: true,
        ..Default::default()
    };
    assert_eq!(sidebar_shortest_label(&[parked]), "");
}

#[test]
fn sidebar_shortest_label_keeps_the_first_row_on_a_tie() {
    let groups = vec![group_with_channels("n", &["#aaa", "#bbb"])];
    assert_eq!(sidebar_shortest_label(&groups), "● #aaa");
}

#[test]
fn sidebar_shortest_label_counts_wide_characters_twice() {
    // "#ab🎉🎉" is 7 columns wide, "#abcde" is 6.
    let groups = vec![group_with_channels("n", &["#ab🎉🎉", "#abcde"])];
    assert_eq!(sidebar_shortest_label(&groups), "● #abcde");
}

#[test]
fn sidebar_shortest_label_ignores_joiners_and_combining_marks() {
    // Zero-width joiners and combining marks add no columns: the first
    // label has more characters and bytes, but is 6 columns wide against 7.
    let groups = vec![group_with_channels(
        "n",
        &[
            "#abcdef",
            "#a\u{200d}\u{200d}\u{200d}e\u{301}e\u{301}e\u{301}e\u{301}",
        ],
    )];
    assert!(sidebar_shortest_label(&groups).starts_with("● #a\u{200d}"));
}

#[test]
fn fit_columns_keeps_wide_windows_unchanged() {
    let fitted = fit_columns(1200.0, 220.0, 160.0, 200.0, 125.0, 316.0, 360.0);
    assert_eq!(fitted.sidebar, 220.0);
    assert_eq!(fitted.members, 160.0);
}

#[test]
fn fit_columns_shrinks_members_before_the_sidebar() {
    // 800 - 316 leaves 484 for both columns: members give 36.
    let fitted = fit_columns(800.0, 300.0, 220.0, 200.0, 125.0, 316.0, 360.0);
    assert_eq!(fitted.sidebar, 300.0);
    assert_eq!(fitted.members, 184.0);
    // 700 - 316 leaves 384: members reach 125, the sidebar gives the rest.
    let fitted = fit_columns(700.0, 300.0, 220.0, 200.0, 125.0, 316.0, 360.0);
    assert_eq!(fitted.members, 125.0);
    assert_eq!(fitted.sidebar, 259.0);
}

#[test]
fn fit_columns_never_goes_below_the_minimums() {
    let fitted = fit_columns(300.0, 400.0, 50.0, 200.0, 125.0, 316.0, 360.0);
    assert_eq!(fitted.sidebar, 200.0);
    assert_eq!(fitted.members, 125.0);
}

#[test]
fn fit_columns_caps_the_sidebar_and_ignores_an_unknown_window() {
    let fitted = fit_columns(2000.0, 900.0, 160.0, 200.0, 125.0, 316.0, 720.0);
    assert_eq!(fitted.sidebar, 720.0);
    let fitted = fit_columns(0.0, 250.0, 160.0, 200.0, 125.0, 316.0, 720.0);
    assert_eq!(fitted.sidebar, 250.0);
    assert_eq!(fitted.members, 160.0);
    // A minimum above the cap wins over the cap.
    let fitted = fit_columns(2000.0, 500.0, 160.0, 800.0, 125.0, 316.0, 720.0);
    assert_eq!(fitted.sidebar, 800.0);
}

#[test]
fn fit_columns_allows_a_sidebar_between_360_and_720() {
    let fitted = fit_columns(2000.0, 500.0, 160.0, 200.0, 125.0, 316.0, 720.0);
    assert_eq!(fitted.sidebar, 500.0);
    assert_eq!(fitted.members, 160.0);
}

#[test]
fn fit_columns_keeps_a_wide_sidebar_inside_a_narrow_window() {
    // 900 - 316 leaves 584: members reach 125, the sidebar keeps 459.
    let fitted = fit_columns(900.0, 700.0, 160.0, 200.0, 125.0, 316.0, 720.0);
    assert_eq!(fitted.members, 125.0);
    assert_eq!(fitted.sidebar, 459.0);
}

#[test]
fn sidebar_row_labels_lists_every_row_and_follows_updates() {
    let groups = vec![group_with_channels("n", &["#rust", "#long-channel"])];
    assert_eq!(sidebar_row_labels(&groups), ["● #rust", "● #long-channel"]);
    let groups = vec![group_with_channels(
        "n",
        &["#rust", "#long-channel", "#new"],
    )];
    assert_eq!(
        sidebar_row_labels(&groups),
        ["● #rust", "● #long-channel", "● #new"]
    );
    assert!(sidebar_row_labels(&[]).is_empty());
}

#[test]
fn members_average_probe_counts_the_bracketed_prefix() {
    assert_eq!(members_average_probe(&[]), "");
    let rows = vec![
        MemberRow {
            name: "Sythos".into(),
            prefix: "@".into(),
            ..Default::default()
        },
        MemberRow {
            name: "vjt".into(),
            ..Default::default()
        },
    ];
    // "[@] Sythos" is 10 characters and "vjt" 3: the average rounds up to 7.
    assert_eq!(members_average_probe(&rows), "nnnnnnn");
}

/// Applies the responses in the given order and returns the account whose
/// values are on screen, as the UI closures do with the session check.
fn shown_account(responses: &[(u64, &'static str)], current: u64) -> Option<&'static str> {
    let mut shown = None;
    for (session, account) in responses {
        if prefs_session_is_current(*session, current) {
            shown = Some(*account);
        }
    }
    shown
}

#[test]
fn slow_response_of_account_a_is_ignored_after_login_of_b() {
    // Login A is session 1, logout is 2, login B is 3. B answers first.
    let responses = [(3, "B"), (1, "A")];
    assert_eq!(shown_account(&responses, 3), Some("B"));
}

#[test]
fn fast_response_of_account_a_is_ignored_after_login_of_b() {
    // A answers, the user logs out and logs in as B, B has not answered yet.
    let responses = [(1, "A")];
    assert_eq!(shown_account(&responses, 3), None);
    let responses = [(1, "A"), (3, "B")];
    assert_eq!(shown_account(&responses, 3), Some("B"));
}

#[test]
fn response_after_logout_is_ignored() {
    assert!(!prefs_session_is_current(1, 2));
    assert!(prefs_session_is_current(2, 2));
}

/// Each test that starts a preference session holds this lock, so parallel
/// tests cannot change the global counter.
pub(crate) static PREFS_SESSION_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn prefs_session_counter_and_loaded_session_follow_login_and_logout() {
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let first = begin_prefs_session();
    assert!(prefs_session_matches(first));
    // Account A answers fast: its values are loaded and Save is allowed.
    assert!(mark_prefs_loaded(first));
    assert_eq!(loaded_prefs_session(), Some(first));
    // Logout and login as B: A is stale and Save has no loaded session.
    begin_prefs_session();
    let second = begin_prefs_session();
    assert!(!prefs_session_matches(first));
    assert!(prefs_session_matches(second));
    assert_eq!(loaded_prefs_session(), None);
    // A late response of A cannot mark the preferences as loaded.
    assert!(!mark_prefs_loaded(first));
    assert_eq!(loaded_prefs_session(), None);
    // B answers: only B can be saved.
    assert!(mark_prefs_loaded(second));
    assert_eq!(loaded_prefs_session(), Some(second));
    assert!(!mark_prefs_loaded(first));
    assert_eq!(loaded_prefs_session(), Some(second));
}

#[test]
fn away_delay_text_round_trips() {
    assert_eq!(away_delay_text(None), "");
    assert_eq!(away_delay_text(Some(0)), "0");
    assert_eq!(parse_away_delay(" "), Ok(None));
    assert_eq!(parse_away_delay("300"), Ok(Some(300)));
    assert_eq!(parse_away_delay("0"), Ok(Some(0)));
    assert_eq!(parse_away_delay("-5"), Err(()));
    assert_eq!(parse_away_delay("soon"), Err(()));
    assert_eq!(AutoAwayDebounce::Disabled.edit_text(), "0");
    assert_eq!(AutoAwayDebounce::ServerDefault.edit_text(), "");
}

#[test]
fn upload_ttl_menu_maps_both_ways() {
    assert_eq!(upload_ttl_for_index(0), None);
    assert_eq!(upload_ttl_for_index(3), Some(86_400));
    assert_eq!(upload_ttl_for_index(9), None);
    assert_eq!(upload_ttl_for_index(-1), None);
    assert_eq!(upload_ttl_index(Some(43_200)), 2);
    assert_eq!(upload_ttl_index(Some(7)), 0);
    assert_eq!(upload_ttl_index(None), 0);
}

#[test]
fn window_note_explains_a_kick_or_a_failed_join() {
    let mut state = WorkerState::new();
    assert_eq!(window_note(&state), ("", String::new(), String::new()));
    state.windows.current_channel = Some(("libera".to_string(), "#Rust".to_string()));
    state.windows.window_kicks.insert(
        window_state_key("libera", "#Rust"),
        WindowKick {
            by: Some("op".to_string()),
            reason: None,
        },
    );
    assert_eq!(
        window_note(&state),
        ("kicked", "op".to_string(), String::new())
    );
    state.windows.window_kicks.clear();
    state.windows.window_failures.insert(
        window_state_key("libera", "#rust"),
        WindowFailure {
            reason: None,
            numeric: Some(Number::from(474)),
        },
    );
    assert_eq!(
        window_note(&state),
        ("failed", String::new(), "474".to_string())
    );
    state.windows.current_query = true;
    assert_eq!(window_note(&state), ("", String::new(), String::new()));
}

#[test]
fn notification_toggles_keep_the_rest_of_the_map() {
    let mut prefs = serde_json::json!({
        "channel_mentions": true,
        "channel_messages_only": ["#rust"],
        "notification_sound": "chime"
    })
    .as_object()
    .cloned()
    .unwrap();
    let toggles = NotificationToggles::from_prefs(&prefs);
    assert!(toggles.channel_mentions && toggles.private_messages_all);
    assert!(!toggles.presence_online);
    NotificationToggles {
        presence_online: true,
        ..toggles
    }
    .apply_to(&mut prefs);
    assert_eq!(prefs["presence_online"], serde_json::json!(true));
    assert_eq!(prefs["private_messages_all"], serde_json::json!(true));
    assert_eq!(prefs["notification_sound"], serde_json::json!("chime"));
    assert_eq!(prefs["channel_messages_only"], serde_json::json!(["#rust"]));
}

#[test]
fn only_refused_user_topic_commands_are_reported() {
    let frame = |topic: &str, message_ref: Option<&str>, payload: Value| {
        cordiale_core::phoenix::PhoenixMessage {
            join_ref: Some("1".to_string()),
            message_ref: message_ref.map(str::to_string),
            topic: topic.to_string(),
            event: "phx_reply".to_string(),
            payload,
        }
    };
    let refused = serde_json::json!({"status": "error", "response": {"error": "no_session"}});
    assert_eq!(
        command_error_reason(&frame("grappa:user:vjt", Some("7"), refused.clone()), "vjt"),
        Some("no_session".to_string())
    );
    // The join reply, other topics and successes are not command errors.
    assert_eq!(
        command_error_reason(&frame("grappa:user:vjt", Some("1"), refused.clone()), "vjt"),
        None
    );
    assert_eq!(
        command_error_reason(&frame("grappa:user:other", Some("7"), refused), "vjt"),
        None
    );
    assert_eq!(
        command_error_reason(
            &frame(
                "grappa:user:vjt",
                Some("7"),
                serde_json::json!({"status": "ok", "response": {}})
            ),
            "vjt"
        ),
        None
    );
    assert_eq!(
        command_error_reason(
            &frame(
                "grappa:user:vjt",
                Some("8"),
                serde_json::json!({"status": "error"})
            ),
            "vjt"
        ),
        Some("error".to_string())
    );
    // The registration refusal of a push, under either response key.
    for key in ["error", "reason"] {
        let refused = serde_json::json!({"status": "error", "response": {key: "not_registered"}});
        assert_eq!(
            command_error_reason(&frame("grappa:user:vjt", Some("9"), refused), "vjt").as_deref(),
            Some(NOT_REGISTERED)
        );
    }
}

/// A session whose `libera` network is parked.
fn parked_network_state(base_url: &str) -> WorkerState {
    let mut state = channel_link_state(base_url);
    state.networks.network_connection_states.insert(
        "libera".to_string(),
        NetworkConnectionSnapshot {
            status: NetworkConnectionStatus::Parked,
            reason: None,
            code: None,
            detail: None,
            changed_at: None,
        },
    );
    state
}

fn join_command(state: &mut WorkerState, runtime: &tokio::runtime::Runtime) {
    let ui = slint::Weak::<AppWindow>::default();
    runtime.block_on(run_slash_command(
        state,
        &ui,
        "libera".to_string(),
        "#current".to_string(),
        cordiale_core::slash::SlashCommand::Join {
            channels: "#cordiale".to_string(),
            key: None,
        },
        "/join".to_string(),
    ));
}

#[test]
fn a_join_on_a_parked_network_asks_before_any_request() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server_with(|_| (202, "{}"));
    let mut state = parked_network_state(&url);
    let runtime = network_test_runtime();

    join_command(&mut state, &runtime);
    let pending = state.home.reconnect_join.take().expect("question");
    assert_eq!(pending.origin, JoinOrigin::Command);

    runtime.block_on(home_open_featured(
        &mut state,
        &ui,
        "libera".to_string(),
        "#cordiale".to_string(),
    ));
    let pending = state.home.reconnect_join.take().expect("question");
    assert_eq!(pending.origin, JoinOrigin::Featured);

    // No answer, or a cancel: no request and the same network state.
    assert!(seen.lock().expect("log").is_empty());
    assert!(network_needs_reconnect(&state, "libera"));
    assert!(state.home.reconnecting.is_empty());
}

#[test]
fn an_accepted_reconnect_connects_and_then_joins() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server_with(|_| (202, "{}"));
    let mut state = parked_network_state(&url);
    let runtime = network_test_runtime();
    join_command(&mut state, &runtime);

    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let done = runtime.block_on(async {
        reconnect_join_accept(&mut state, &ui, &worker_tx);
        worker_rx.recv().await
    });
    assert!(matches!(
        done,
        Some(WorkerCommand::ReconnectJoinDone {
            outcome: ReconnectJoinOutcome::Joined,
            ..
        })
    ));
    let lines: Vec<String> = seen
        .lock()
        .expect("log")
        .iter()
        .map(|(line, _)| line.split(' ').take(2).collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(
        lines,
        [
            "PATCH /networks/libera".to_string(),
            "POST /networks/libera/channels".to_string()
        ]
    );
    // The question is answered: a second yes sends nothing.
    assert!(state.home.reconnect_join.is_none());
}

#[test]
fn two_accepted_joins_on_one_network_both_run() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server_with(|_| (202, "{}"));
    let mut state = parked_network_state(&url);
    let runtime = network_test_runtime();
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    // The second question comes before the first operation ends.
    for _ in 0..2 {
        join_command(&mut state, &runtime);
        runtime.block_on(async { reconnect_join_accept(&mut state, &ui, &worker_tx) });
    }
    // Only the tasks hold a sender now: an aborted task cannot block the wait.
    drop(worker_tx);

    // The first result leaves the other operation and the row state in place.
    for left in [1, 0] {
        let Some(WorkerCommand::ReconnectJoinDone {
            id,
            pending,
            outcome,
        }) = runtime.block_on(worker_rx.recv())
        else {
            panic!("no result of an accepted join");
        };
        assert_eq!(outcome, ReconnectJoinOutcome::Joined);
        runtime.block_on(reconnect_join_done(&mut state, &ui, id, pending, outcome));
        assert_eq!(state.home.reconnect_tasks.len(), left);
        assert_eq!(state.home.reconnecting.contains("libera"), left > 0);
    }
    assert_eq!(join_request_paths(&seen).len(), 2);
}

#[test]
fn a_queued_result_of_a_detached_network_changes_nothing() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, _seen) = recording_server_with(|_| (202, "{}"));
    let mut state = parked_network_state(&url);
    state.conn.identifier = Some("alice".to_string());
    let runtime = network_test_runtime();
    join_command(&mut state, &runtime);

    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let done = runtime.block_on(async {
        reconnect_join_accept(&mut state, &ui, &worker_tx);
        worker_rx.recv().await
    });
    let Some(WorkerCommand::ReconnectJoinDone {
        id, mut pending, ..
    }) = done
    else {
        panic!("no result of an accepted join");
    };
    // This origin opens a window and marks its row on a failure.
    pending.origin = JoinOrigin::Featured;
    // The detach comes before the worker reads the result.
    state.networks.network_ids.remove("libera");
    state
        .home
        .retain_networks(&std::collections::HashSet::from(["oftc"]));

    for outcome in [
        ReconnectJoinOutcome::Joined,
        ReconnectJoinOutcome::ReconnectFailed,
        ReconnectJoinOutcome::JoinFailed,
    ] {
        let pending = pending.clone();
        runtime.block_on(reconnect_join_done(&mut state, &ui, id, pending, outcome));
    }
    assert_eq!(
        state.windows.current_channel,
        Some(("oftc".to_string(), "#current".to_string()))
    );
    assert!(state.windows.recent_channels.is_empty());
    assert!(state.home.row_errors.is_empty());
    assert!(state.home.featured_errors.is_empty());
}

#[test]
fn a_reconnect_answer_after_an_account_change_sends_nothing() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server_with(|_| (202, "{}"));
    let mut state = parked_network_state(&url);
    let runtime = network_test_runtime();
    join_command(&mut state, &runtime);
    state.conn.token = Some("another-token".to_string());

    let (worker_tx, _worker_rx) = tokio::sync::mpsc::unbounded_channel();
    reconnect_join_accept(&mut state, &ui, &worker_tx);
    assert!(state.home.reconnect_tasks.is_empty());
    assert!(seen.lock().expect("log").is_empty());
}

#[test]
fn a_channel_link_and_a_directory_row_on_a_parked_network_ask_first() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server_with(|_| (202, "{}"));
    let mut state = parked_network_state(&url);
    let runtime = network_test_runtime();

    let opens = runtime.block_on(channel_link_join(&mut state, &ui, "libera", "#cordiale"));
    assert!(!opens);
    let pending = state.home.reconnect_join.take().expect("question");
    assert_eq!(pending.origin, JoinOrigin::Link);

    state.panels.directory = Some(DirectoryView::new("libera".to_string(), String::new()));
    runtime.block_on(directory_activate(&mut state, &ui, "#cordiale".to_string()));
    let pending = state.home.reconnect_join.take().expect("question");
    assert_eq!(pending.origin, JoinOrigin::Link);

    assert!(seen.lock().expect("log").is_empty());
}

#[test]
fn an_invite_join_on_a_network_parked_meanwhile_asks_to_reconnect() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server_with(|_| (202, "{}"));
    let mut state = parked_network_state(&url);
    state.home.invite_pending = Some(invite_link::PendingInvite {
        target: invite_link::InviteTarget {
            network: "libera".to_string(),
            channel: "#cordiale".to_string(),
        },
        token: "test-token".to_string(),
        base_url: state
            .conn
            .client
            .as_ref()
            .expect("client")
            .base_url()
            .to_string(),
    });

    network_test_runtime().block_on(invite_join_accept(&mut state, &ui));
    let pending = state.home.reconnect_join.take().expect("question");
    assert_eq!(pending.origin, JoinOrigin::Invite);
    assert!(state.home.invite_pending.is_none());
    assert!(seen.lock().expect("log").is_empty());
}

#[test]
fn a_join_on_a_failing_network_goes_out_without_a_question() {
    let (url, seen) = recording_server_with(|_| (202, "{}"));
    let mut state = parked_network_state(&url);
    state.networks.network_connection_states.insert(
        "libera".to_string(),
        NetworkConnectionSnapshot {
            status: NetworkConnectionStatus::Failing,
            reason: None,
            code: None,
            detail: None,
            changed_at: None,
        },
    );
    let runtime = network_test_runtime();

    join_command(&mut state, &runtime);
    assert!(state.home.reconnect_join.is_none());
    assert_eq!(join_request_paths(&seen).len(), 1);
}

#[test]
fn fan_out_reaches_only_joined_channels_of_the_network() {
    let mut state = WorkerState::new();
    state.windows.channel_entries = vec![
        ("libera".to_string(), "#a".to_string(), String::new()),
        ("libera".to_string(), "#b".to_string(), String::new()),
        ("oftc".to_string(), "#c".to_string(), String::new()),
    ];
    for (network, channel) in [("libera", "#a"), ("oftc", "#c")] {
        state.windows.window_states.insert(
            window_state_key(network, channel),
            ChannelWindowState::Joined,
        );
    }
    assert_eq!(joined_channels(&state, "libera"), vec!["#a".to_string()]);
}

fn vhost_view(addresses: &[(&str, Option<&str>)], selection: &[&str]) -> VhostSettingsView {
    VhostSettingsView {
        available: addresses
            .iter()
            .map(|(address, name)| cordiale_core::profile::VhostOption {
                address: address.to_string(),
                in_pool: true,
                granted: true,
                name: name.map(str::to_string),
            })
            .collect(),
        selection: selection
            .iter()
            .map(|address| address.to_string())
            .collect(),
    }
}

#[test]
fn vhost_panel_selects_exactly_the_server_current_address() {
    let view = vhost_view(
        &[
            ("1.2.3.4", Some("eu-1.example")),
            ("2001:db8::1", None),
            ("5.6.7.8", None),
        ],
        &["2001:db8::1", "5.6.7.8"],
    );
    let (rows, state, error) = vhost_panel(Ok(view));
    assert_eq!(state, VHOST_STATE_READY);
    assert!(error.is_empty());
    assert_eq!(rows.len(), 3);
    assert_eq!(rows.iter().filter(|row| row.selected).count(), 1);
    assert!(rows[1].selected);
    assert_eq!(rows[0].family.as_str(), "IPv4");
    assert_eq!(rows[1].family.as_str(), "IPv6");
    assert_eq!(rows[0].label.as_str(), "1.2.3.4 (eu-1.example)");
    assert_eq!(rows[1].label.as_str(), "2001:db8::1");
}

#[test]
fn vhost_panel_selects_nothing_without_a_usable_current_address() {
    let view = vhost_view(&[("1.2.3.4", None)], &["9.9.9.9"]);
    let (rows, state, _) = vhost_panel(Ok(view));
    assert_eq!(state, VHOST_STATE_READY);
    assert!(rows.iter().all(|row| !row.selected));
}

#[test]
fn vhost_panel_reports_empty_and_error_states() {
    let (rows, state, _) = vhost_panel(Ok(vhost_view(&[], &[])));
    assert!(rows.is_empty());
    assert_eq!(state, VHOST_STATE_EMPTY);

    let (rows, state, detail) = vhost_panel(Err(GrappaClientError::InvalidUrl("x".into())));
    assert!(rows.is_empty());
    assert_eq!(state, VHOST_STATE_ERROR);
    assert!(detail.is_empty());
}

#[test]
fn admin_vhost_label_shows_the_server_name() {
    let label = cordiale_core::admin::admin_vhost_label(&serde_json::json!({
        "address": "10.0.0.4", "name": "eu-1.example", "in_pool": true
    }));
    assert_eq!(label, "10.0.0.4 (eu-1.example) · pool");
}

#[test]
fn admin_vhost_rows_match_the_settings_options() {
    // The same address and server name read the same in both lists.
    let view = vhost_view(
        &[("1.2.3.4", Some("eu-1.example")), ("2001:db8::1", None)],
        &["1.2.3.4"],
    );
    let (vhosts, _) = admin_vhost_rows(&serde_json::json!({
        "vhosts": [
            {"id": 1, "address": "1.2.3.4", "name": "eu-1.example", "in_pool": false,
             "generally_available": false},
            {"id": 2, "address": "2001:db8::1", "in_pool": false, "generally_available": false}
        ],
        "grants": []
    }));
    assert_eq!(vhosts.len(), view.available.len());
    for ((label, _, _, _), option) in vhosts.iter().zip(&view.available) {
        assert_eq!(label, &option.display_label());
    }
    assert_eq!(vhosts[0].0, "1.2.3.4 (eu-1.example)");
    assert_eq!(vhosts[1].0, "2001:db8::1");
}

#[test]
fn vhost_rows_name_their_grants() {
    let (vhosts, grants) = admin_vhost_rows(&serde_json::json!({
        "vhosts": [{"id": 4, "address": "10.0.0.4", "in_pool": true}],
        "grants": [{"id": 9, "vhost_id": 4, "subject_label": "ada"}]
    }));
    assert_eq!(
        vhosts,
        vec![("10.0.0.4 · pool".to_string(), "4".to_string(), true, false)]
    );
    assert_eq!(
        grants,
        vec![("10.0.0.4 → ada".to_string(), "9".to_string())]
    );
}

#[test]
fn admin_settings_round_trip_and_leave_addressing_alone() {
    let loaded = serde_json::json!({
        "upload": {"active_host": "litterbox", "image_per_file_cap_bytes": 10485760},
        "dcc": {"max_transfer_bytes": 1048576},
        "addressing": {"mode": "pool_with_reservations", "static_mapping_prefix": null}
    });
    let mut form = admin_settings_form(&loaded);
    assert_eq!(form.host_index, 1);
    assert_eq!(form.sizes[0], "10");
    assert_eq!(form.sizes[7], "1");
    form.sizes[7] = "2".to_string();
    let body = admin_settings_body(&form, Some(&loaded)).expect("valid");
    assert_eq!(body["dcc"]["max_transfer_bytes"], 2 * 1024 * 1024);
    assert_eq!(body["upload"]["active_host"], "litterbox");
    assert!(body.get("addressing").is_none());
    form.mode_index = 1;
    form.prefix = "64".to_string();
    let body = admin_settings_body(&form, Some(&loaded)).expect("valid");
    assert_eq!(
        body["addressing"]["mode"],
        "static_mapping_with_reservations"
    );
    form.sizes[0] = "-1".to_string();
    assert!(admin_settings_body(&form, Some(&loaded)).is_none());
}

#[test]
fn credential_outcome_maps_to_a_status_without_an_online_claim() {
    use cordiale_core::admin::CredentialSessionOutcome as O;
    let status = |outcome: &O| admin_credential_outcome_status(outcome, Some(51));
    assert_eq!(
        status(&O::LeftAlone),
        ("admin-credential-left-alone", String::new())
    );
    assert_eq!(
        status(&O::Spawned),
        ("admin-credential-spawned", String::new())
    );
    let refused = O::Stopped {
        session_error: "capacity_exceeded".into(),
    };
    assert_eq!(
        status(&refused),
        ("admin-credential-stopped", "capacity_exceeded".to_string())
    );
    // An older server stops the session without a restart attempt.
    let neutral = ("admin-credential-session-stopped", String::new());
    assert_eq!(admin_credential_outcome_status(&refused, Some(50)), neutral);
    assert_eq!(admin_credential_outcome_status(&refused, None), neutral);
    let no_token = O::Stopped {
        session_error: String::new(),
    };
    assert_eq!(status(&no_token), neutral);
    let unknown = ("admin-credential-unknown", String::new());
    assert_eq!(status(&O::Unknown("x".into())), unknown);
    assert_eq!(status(&O::Missing), unknown);
    for outcome in [O::Spawned, O::Missing, O::Unknown("x".into()), no_token] {
        let (kind, _) = status(&outcome);
        assert!(!kind.contains("connected") && !kind.contains("registered"));
    }
}

#[test]
fn a_refused_admin_write_is_told_apart() {
    assert_eq!(admin_failure_kind(Some(403), false), "admin-forbidden");
    assert_eq!(admin_failure_kind(Some(403), true), "admin-forbidden");
    assert_eq!(admin_failure_kind(Some(409), true), "admin-network-in-use");
    // A 409 elsewhere is a duplicate, not a network in use.
    assert_eq!(admin_failure_kind(Some(409), false), "admin-action-failed");
    assert_eq!(admin_failure_kind(Some(422), false), "admin-action-failed");
    assert_eq!(admin_failure_kind(None, true), "admin-action-failed");
}

#[test]
fn a_failed_admin_action_reports_a_refusal_and_a_lost_connection() {
    use cordiale_core::client::StatusCode;
    let writes = [
        AdminWrite::SetUserIsAdmin {
            user_id: "7".into(),
            is_admin: true,
        },
        AdminWrite::DeleteUser("7".into()),
        AdminWrite::ResetCircuit("3".into()),
        AdminWrite::RunReaper,
        AdminWrite::DisconnectSession("user:a:1".into()),
    ];
    for write in &writes {
        let refused = GrappaClientError::Rejected {
            status: StatusCode::FORBIDDEN,
            code: None,
            retry_after: None,
        };
        assert_eq!(
            admin_write_failure(write, &refused),
            ("403".to_string(), "admin-forbidden")
        );
        let invalid = GrappaClientError::Rejected {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            code: None,
            retry_after: None,
        };
        assert_eq!(
            admin_write_failure(write, &invalid),
            ("422".to_string(), "admin-action-failed")
        );
        // No HTTP status: a timeout or a dropped connection.
        let lost = GrappaClientError::InvalidUrl("x".into());
        assert_eq!(
            admin_write_failure(write, &lost),
            ("network error".to_string(), "admin-action-failed")
        );
    }
}

#[test]
fn a_failed_visitor_delete_says_to_retry() {
    // Timeouts and dropped connections look like a slow bulk delete.
    for status in [Some(500), Some(503), None] {
        assert_eq!(
            admin_visitor_delete_failure_kind(status),
            "admin-visitor-delete-failed"
        );
    }
    assert_eq!(
        admin_visitor_delete_failure_kind(Some(403)),
        "admin-forbidden"
    );
    assert_eq!(
        admin_visitor_delete_failure_kind(Some(404)),
        "admin-action-failed"
    );
}

#[test]
fn network_delete_needs_a_count_for_that_network() {
    let mut state = WorkerState::new();
    // No count answered yet (counting, 404 or any failure): refused.
    assert!(!admin_network_delete_armed(&state, "7"));
    // A successful count, zero included, arms only its own network.
    state.panels.admin_network_count_for = Some("7".to_string());
    assert!(admin_network_delete_armed(&state, "7"));
    assert!(!admin_network_delete_armed(&state, "8"));
    // A new count request clears the previous answer.
    state.panels.admin_network_count_for = None;
    assert!(!admin_network_delete_armed(&state, "7"));
}

fn pending_kickban(ban_type: cordiale_core::ban::BanType) -> PendingKickBan {
    PendingKickBan {
        network: "libera".to_string(),
        channel: "#rust".to_string(),
        nick: "troll".to_string(),
        kick_reason: Some("bye".to_string()),
        ban_type,
        deadline: std::time::Instant::now() + KICKBAN_LOOKUP_TIMEOUT,
    }
}

/// A state with one pending host lookup under the ref `t1`.
fn pending_lookup_state() -> (WorkerState, PendingKickBan) {
    let pending = pending_kickban(cordiale_core::ban::BanType::Host);
    let mut state = WorkerState::new();
    state
        .panels
        .pending_kickbans
        .insert("t1".to_string(), pending.clone());
    (state, pending)
}

#[test]
fn a_reply_in_time_completes_the_host_lookup_once() {
    let (mut state, pending) = pending_lookup_state();
    let now = std::time::Instant::now();
    assert_eq!(
        frames::take_kickban_reply(&mut state, "t2", now),
        frames::KickBanReply::Unrelated
    );
    assert_eq!(
        frames::take_kickban_reply(&mut state, "t1", now),
        frames::KickBanReply::Live(pending)
    );
    assert!(state.panels.pending_kickbans.is_empty());
    assert_eq!(frames::next_kickban_deadline(&state), None);
}

#[test]
fn an_unanswered_host_lookup_expires_at_its_deadline() {
    let ui = slint::Weak::<AppWindow>::default();
    let (mut state, pending) = pending_lookup_state();
    assert_eq!(
        frames::next_kickban_deadline(&state),
        Some(pending.deadline)
    );

    let early = pending.deadline - std::time::Duration::from_millis(1);
    frames::expire_kickban_lookups(&mut state, &ui, early);
    assert_eq!(state.panels.pending_kickbans.len(), 1);

    frames::expire_kickban_lookups(&mut state, &ui, pending.deadline);
    assert!(state.panels.pending_kickbans.is_empty());
    assert_eq!(frames::next_kickban_deadline(&state), None);
    // The late reply finds no action to start.
    assert_eq!(
        frames::take_kickban_reply(&mut state, "t1", pending.deadline),
        frames::KickBanReply::Late
    );
}

#[test]
fn a_reply_after_the_deadline_does_not_complete_the_lookup() {
    let (mut state, pending) = pending_lookup_state();
    let deadline = pending.deadline;
    assert_eq!(
        frames::take_kickban_reply(&mut state, "t1", deadline),
        frames::KickBanReply::TimedOut(pending)
    );
    assert!(state.panels.pending_kickbans.is_empty());
}

#[test]
fn a_disconnect_clears_the_host_lookups_and_ignores_late_replies() {
    let ui = slint::Weak::<AppWindow>::default();
    let (mut state, _) = pending_lookup_state();
    frames::drop_kickban_lookups(&mut state, &ui);
    assert!(state.conn.socket_down);
    assert!(state.panels.pending_kickbans.is_empty());
    assert_eq!(state.panels.dropped_kickbans, ["troll"]);

    // A late error reply is consumed: it is not a "command refused".
    let runtime = network_test_runtime();
    runtime.block_on(frames::handle_frame(
        &mut state,
        &ui,
        cordiale_core::phoenix::PhoenixMessage {
            join_ref: None,
            message_ref: Some("t1".to_string()),
            topic: "grappa:user:ada".to_string(),
            event: "phx_reply".to_string(),
            payload: serde_json::json!({
                "status": "error",
                "response": {"error": "not_cached"}
            }),
        },
    ));
    assert!(state.panels.expired_kickbans.is_empty());

    frames::report_dropped_kickban_lookups(&mut state, &ui);
    assert!(!state.conn.socket_down);
    assert!(state.panels.dropped_kickbans.is_empty());
}

#[test]
fn no_host_lookup_starts_without_a_connection() {
    use cordiale_core::ban::BanType;
    let ui = slint::Weak::<AppWindow>::default();
    let runtime = network_test_runtime();
    let _guard = runtime.enter();
    let (session, _events) = spawn_session(
        "ws://127.0.0.1:9/socket".to_string(),
        "token".to_string(),
        "ada".to_string(),
    );
    let mut state = WorkerState::new();
    state.conn.session = Some(session);
    state.conn.identifier = Some("ada".to_string());
    state.networks.network_ids.insert("libera".to_string(), 1);
    // The slash commands and the member menu share this entry point.
    let start = |state: &mut WorkerState| {
        slash::start_kickban(
            state,
            &ui,
            "libera",
            "#rust".to_string(),
            "troll".to_string(),
            None,
            BanType::Host,
        );
    };

    frames::drop_kickban_lookups(&mut state, &ui);
    start(&mut state);
    assert!(state.panels.pending_kickbans.is_empty());

    frames::report_dropped_kickban_lookups(&mut state, &ui);
    start(&mut state);
    assert_eq!(state.panels.pending_kickbans.len(), 1);
}

#[test]
fn an_ended_session_keeps_no_host_lookup() {
    let (mut state, _) = pending_lookup_state();
    state
        .panels
        .expired_kickbans
        .insert("t2".to_string(), std::time::Instant::now());
    state.panels.dropped_kickbans.push("troll".to_string());
    state.conn.socket_down = true;
    frames::forget_kickban_lookups(&mut state);
    assert!(state.panels.pending_kickbans.is_empty());
    assert!(state.panels.expired_kickbans.is_empty());
    assert!(state.panels.dropped_kickbans.is_empty());
    assert!(!state.conn.socket_down);
}

#[test]
fn thousands_of_timed_out_host_lookups_stay_bounded() {
    use super::expired_refs::{EXPIRED_REF_LIMIT, PENDING_REF_LIMIT};
    let ui = slint::Weak::<AppWindow>::default();
    let mut state = WorkerState::new();
    let pending = pending_kickban(cordiale_core::ban::BanType::Host);
    let deadline = pending.deadline;
    let count = PENDING_REF_LIMIT * 16;
    for index in 0..count {
        let ended = frames::track_kickban_lookup(
            &mut state,
            format!("t{index}"),
            pending.clone(),
            deadline,
        );
        assert_eq!(ended.is_some(), index >= PENDING_REF_LIMIT);
    }
    assert_eq!(state.panels.pending_kickbans.len(), PENDING_REF_LIMIT);
    frames::expire_kickban_lookups(&mut state, &ui, deadline);
    assert!(state.panels.pending_kickbans.is_empty());
    assert_eq!(state.panels.expired_kickbans.len(), EXPIRED_REF_LIMIT);

    // Each ref has the same deadline, so take the refs that stayed.
    let kept = (0..count)
        .filter(|index| {
            frames::take_kickban_reply(&mut state, &format!("t{index}"), deadline)
                == frames::KickBanReply::Late
        })
        .count();
    assert_eq!(kept, EXPIRED_REF_LIMIT);
    assert!(state.panels.expired_kickbans.is_empty());
}

#[test]
fn a_host_lookup_reply_after_the_time_limit_is_unrelated() {
    use super::expired_refs::EXPIRED_REF_TTL;
    let ui = slint::Weak::<AppWindow>::default();
    let (mut state, pending) = pending_lookup_state();
    frames::expire_kickban_lookups(&mut state, &ui, pending.deadline);
    assert_eq!(
        frames::take_kickban_reply(&mut state, "t1", pending.deadline + EXPIRED_REF_TTL),
        frames::KickBanReply::Unrelated
    );
    assert!(state.panels.expired_kickbans.is_empty());
}

#[test]
fn kickban_mask_follows_the_captured_ban_type() {
    use cordiale_core::ban::BanType;
    let reply = serde_json::json!({
        "status": "ok",
        "response": {"user": "~u", "host": "spam.example"}
    });
    assert_eq!(
        kickban_mask(&pending_kickban(BanType::Host), &reply),
        Some("*!*@spam.example".to_string())
    );
    assert_eq!(
        kickban_mask(&pending_kickban(BanType::UserHost), &reply),
        Some("*!~u@spam.example".to_string())
    );
    assert_eq!(
        kickban_mask(&pending_kickban(BanType::Nick), &reply),
        Some("troll!*@*".to_string())
    );
}

#[test]
fn kickban_mask_never_falls_back_to_another_form() {
    use cordiale_core::ban::BanType;
    let not_cached = serde_json::json!({
        "status": "error",
        "response": {"error": "not_cached"}
    });
    let no_user = serde_json::json!({
        "status": "ok",
        "response": {"host": "spam.example"}
    });
    let no_host = serde_json::json!({
        "status": "ok",
        "response": {"user": "~u", "host": ""}
    });
    for ban_type in [BanType::Host, BanType::UserHost] {
        assert_eq!(kickban_mask(&pending_kickban(ban_type), &not_cached), None);
        assert_eq!(kickban_mask(&pending_kickban(ban_type), &no_host), None);
    }
    assert_eq!(
        kickban_mask(&pending_kickban(BanType::UserHost), &no_user),
        None
    );
    assert_eq!(
        kickban_mask(&pending_kickban(BanType::Host), &no_user),
        Some("*!*@spam.example".to_string())
    );
}

#[test]
fn explicit_ban_masks_have_fixed_shapes() {
    use cordiale_core::ban::BanType;
    assert_eq!(ban_nick_mask("ada"), "ada!*@*");
    assert_eq!(
        kickban_mask(
            &pending_kickban(BanType::Host),
            &serde_json::json!({
                "status": "ok",
                "response": {"user": "~u", "host": "spam.example"}
            })
        ),
        Some("*!*@spam.example".to_string())
    );
    assert_eq!(
        kickban_mask(
            &pending_kickban(BanType::Host),
            &serde_json::json!({
                "status": "ok",
                "response": {"user": "~u", "host": ""}
            })
        ),
        None
    );
}

#[test]
fn the_mention_context_follows_the_network_of_the_line() {
    let mut state = WorkerState::new();
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "Sythos".to_string());
    state
        .networks
        .own_nicks
        .insert("oftc".to_string(), "Enya".to_string());
    state.windows.current_channel = Some(("libera".to_string(), "#a".to_string()));
    let oftc = mention_context_for(&state, "oftc");
    let libera = mention_context_for(&state, "libera");
    assert!(is_mention("hi Enya", Some("ada"), &oftc));
    assert!(!is_mention("hi Enya", Some("ada"), &libera));
    assert!(!is_mention("hi Sythos", Some("ada"), &oftc));
}

#[test]
fn mentions_follow_cicchettos_word_rule() {
    let context = MentionContext {
        own_nick: Some("Sythos".to_string()),
        patterns: vec!["cordiale".to_string(), "c++".to_string()],
    };
    assert!(is_mention("hey sythos, ping", Some("ada"), &context));
    assert!(is_mention("\u{2}Sythos\u{2}: look", Some("ada"), &context));
    assert!(!is_mention("sythosian ideas", Some("ada"), &context));
    assert!(!is_mention("sythos said hi", Some("SYTHOS"), &context));
    assert!(is_mention("the Cordiale client", None, &context));
    assert!(is_mention("I like c++.", Some("ada"), &context));
    assert!(!is_mention(
        "anything",
        Some("ada"),
        &MentionContext::default()
    ));
    assert!(contains_word("a_b sythos", "sythos"));
    assert!(!contains_word("a_sythos", "sythos"));
}

#[test]
fn chat_links_become_markdown_links() {
    let markdown = linked_markdown("see https://x.io/a_b. now");
    assert!(markdown.starts_with("see ["));
    assert!(markdown.contains("](<https://x.io/a_b>)"));
    assert!(markdown.ends_with(". now"));
    assert!(slint::StyledText::from_markdown(&markdown).is_ok());
    let runs = vec![("www.rust-lang.org!".to_string(), (0, 0, 0), true)];
    let bold = message_markdown(&runs, false);
    assert!(bold.contains("**["));
    assert!(bold.contains("](<https://www.rust-lang.org>)"));
    assert!(slint::StyledText::from_markdown(&bold).is_ok());
    let entity_query = linked_markdown("https://x.io/?a=1&copy;=2");
    assert!(entity_query.contains("](<https://x.io/?a=1&amp;copy;=2>)"));
    assert!(slint::StyledText::from_markdown(&entity_query).is_ok());
}

#[test]
fn chat_links_sit_outside_the_run_color_tag() {
    let runs = vec![("see https://x.io/a_b. now".to_string(), (1, 2, 3), false)];
    let markdown = message_markdown(&runs, false);
    assert!(markdown.starts_with("<font color=\"#010203\">see </font>["));
    assert!(markdown.contains("](<https://x.io/a_b>)<font color=\"#010203\">"));
    assert!(markdown.ends_with(" now</font>"));
    assert!(slint::StyledText::from_markdown(&markdown).is_ok());
    let two = vec![(
        "https://a.io/x and https://b.io/y".to_string(),
        (1, 2, 3),
        true,
    )];
    let markdown = message_markdown(&two, false);
    assert_eq!(markdown.matches("](<https://").count(), 2);
    assert!(slint::StyledText::from_markdown(&markdown).is_ok());
}

#[test]
fn chat_markdown_keeps_the_spaces_of_the_text_once() {
    let strip = |markdown: &str| -> String {
        let mut text = String::new();
        let mut in_tag = false;
        for ch in markdown.chars() {
            match ch {
                '<' => in_tag = true,
                '>' if in_tag => in_tag = false,
                _ if in_tag => {}
                _ => text.push(ch),
            }
        }
        text
    };
    let spaces = |markdown: &str| markdown.matches(' ').count();
    for (input, bold) in [
        ("https://a.io/x https://b.io/y", false),
        ("https://a.io/x https://b.io/y", true),
        ("  see https://a.io/x  now  ", false),
        ("   ", false),
    ] {
        let runs = vec![(input.to_string(), (1, 2, 3), bold)];
        let markdown = message_markdown(&runs, false);
        // Link destinations hold no space, so every space is text.
        assert_eq!(spaces(&strip(&markdown)), spaces(input), "{input:?}");
        assert!(slint::StyledText::from_markdown(&markdown).is_ok());
    }
    assert_eq!(split_padding("  a b "), ("  ", "a b", " "));
    assert_eq!(split_padding("   "), ("   ", "", ""));
    assert_eq!(split_padding(""), ("", "", ""));
}

#[test]
fn link_at_offset_finds_the_link_under_the_cursor() {
    let text = "see https://a.io/x_y. and www.b.io/z!";
    // Inside the first link.
    assert_eq!(link_at_offset(text, 10), "https://a.io/x_y");
    // The edges belong to the text around the link.
    assert_eq!(link_at_offset(text, 4), "");
    assert_eq!(link_at_offset(text, 20), "");
    // Trailing punctuation and plain text are no link.
    assert_eq!(link_at_offset(text, 21), "");
    assert_eq!(link_at_offset(text, 0), "");
    // The second link is the one clicked.
    assert_eq!(link_at_offset(text, 30), "https://www.b.io/z");
    assert_eq!(link_at_offset(text, -1), "");
    assert_eq!(link_at_offset(text, 500), "");
}

/// The weight of a text, as the hover hit-test measures it.
fn hover_weight(text: &str) -> f32 {
    text.chars().map(link_hover::glyph_weight).sum()
}

#[test]
fn link_hover_shows_the_link_only_over_its_characters() {
    // The measured width of the row equals its weight: one unit per unit.
    let text = "see https://a.io/x and more";
    let total = hover_weight(text);
    let before = hover_weight("see ");
    let link = hover_weight("https://a.io/x");
    let at =
        |x: f32, y: f32| link_hover::link_at_point(text, x, y, total + 50.0, 10.0, total, None);
    // Plain text before the link keeps the text cursor.
    assert_eq!(at(before - 0.5, 5.0), "");
    assert_eq!(at(1.0, 5.0), "");
    // The cursor changes at the two edges of the link.
    assert_eq!(at(before + 0.1, 5.0), "https://a.io/x");
    assert_eq!(at(before + link / 2.0, 5.0), "https://a.io/x");
    assert_eq!(at(before + link - 0.1, 5.0), "https://a.io/x");
    assert_eq!(at(before + link + 0.1, 5.0), "");
    // Empty space after the text and below it has no link cursor.
    assert_eq!(at(total + 20.0, 5.0), "");
    assert_eq!(at(before + 1.0, 25.0), "");
    assert_eq!(at(-1.0, 5.0), "");
    assert_eq!(at(before + 1.0, -1.0), "");
}

#[test]
fn link_hover_follows_a_wrapped_link_and_ignores_bad_sizes() {
    let text = "aaaa bbbb https://a.io/x";
    let total = hover_weight(text);
    let link = hover_weight("https://a.io/x");
    // A row that is too narrow for the words and the link together: the link
    // starts the second line.
    let width = link + 1.0;
    let at = |x: f32, y: f32| link_hover::link_at_point(text, x, y, width, 10.0, total, None);
    assert_eq!(at(1.0, 5.0), "");
    assert_eq!(at(1.0, 15.0), "https://a.io/x");
    assert_eq!(at(link - 0.5, 15.0), "https://a.io/x");
    assert_eq!(at(link + 0.5, 15.0), "");
    // The first line has no link where the link used to be.
    assert_eq!(at(hover_weight("aaaa bbbb ") + 1.0, 5.0), "");
    // A row with no link, or a size that is not usable, gives no link.
    assert_eq!(
        link_hover::link_at_point("plain text", 1.0, 5.0, 100.0, 10.0, 20.0, None),
        ""
    );
    assert_eq!(
        link_hover::link_at_point(text, 1.0, 15.0, 0.0, 10.0, total, None),
        ""
    );
    assert_eq!(
        link_hover::link_at_point(text, f32::NAN, 5.0, width, 10.0, total, None),
        ""
    );
}

#[test]
fn link_hover_offset_is_the_nearest_edge_and_stays_inside_a_link() {
    let text = "see https://a.io/x and more";
    let total = hover_weight(text);
    let before = hover_weight("see ");
    let link = hover_weight("https://a.io/x");
    let at =
        |x: f32, y: f32| link_hover::offset_at_point(text, x, y, total + 50.0, 10.0, total, None);
    // Plain text: the nearest edge of the character.
    assert_eq!(at(-5.0, 5.0), 0);
    assert_eq!(at(before - 0.2, 5.0), 4);
    // On the first and last character of the link the offset stays inside it,
    // so a click there reads the link.
    assert_eq!(at(before + 0.1, 5.0), 5);
    assert_eq!(at(before + link - 0.1, 5.0), 17);
    assert_eq!(at(before + hover_weight("https://") + 0.1, 5.0), 12);
    // The text right after the link is no link: its edge is the link's end.
    assert_eq!(at(before + link + 0.1, 5.0), 18);
    // Past the end of the line and below the text: the end of the text.
    assert_eq!(at(total + 10.0, 5.0), text.len());
    assert_eq!(at(before, 25.0), text.len());
    // A size that is not usable gives the start.
    assert_eq!(
        link_hover::offset_at_point(text, 1.0, 5.0, 0.0, 10.0, total, None),
        0
    );
}

fn channel_context(network: &str) -> ChannelLinkContext {
    ChannelLinkContext {
        network: network.to_string(),
        chantypes: vec!["#".to_string()],
        channellen: None,
    }
}

#[test]
fn row_links_make_a_channel_name_a_link_on_the_row_network() {
    let text = "This is a chat line about #cordiale on IRC.";
    let context = channel_context("libera");
    let links = row_links(text, Some(&context));
    assert_eq!(links.len(), 1);
    assert_eq!(&text[links[0].range.clone()], "#cordiale");
    assert_eq!(
        parse_channel_link(&links[0].href),
        Some(("libera".to_string(), "#cordiale".to_string()))
    );
    // Another network gives another target for the same text.
    let other = row_links(text, Some(&channel_context("oftc")));
    assert_eq!(
        parse_channel_link(&other[0].href),
        Some(("oftc".to_string(), "#cordiale".to_string()))
    );
    // No context: the name stays plain text.
    assert!(row_links(text, None).is_empty());
}

#[test]
fn row_links_keep_boundaries_punctuation_and_urls_apart() {
    let context = channel_context("libera");
    let names = |text: &str| -> Vec<String> {
        row_links(text, Some(&context))
            .iter()
            .filter_map(|link| parse_channel_link(&link.href))
            .map(|(_, channel)| channel)
            .collect()
    };
    assert_eq!(
        names("Join #cordiale, #two. and (#three)"),
        ["#cordiale", "#two", "#three"]
    );
    assert!(names("word#cordiale").is_empty());
    assert!(names("see https://host.example/page#section").is_empty());
    let mixed = row_links("https://host.example/page#section #real", Some(&context));
    assert_eq!(mixed.len(), 2);
    assert_eq!(mixed[0].href, "https://host.example/page#section");
    assert!(parse_channel_link(&mixed[1].href).is_some());
}

#[test]
fn channel_links_round_trip_and_never_read_as_urls() {
    let href = channel_link_href("net work", "#a/b%c");
    assert_eq!(
        parse_channel_link(&href),
        Some(("net work".to_string(), "#a/b%c".to_string()))
    );
    assert_eq!(parse_channel_link("https://example.org/#x"), None);
    assert_eq!(parse_channel_link("cordiale-channel:"), None);
    assert_eq!(parse_channel_link("cordiale-channel:net/"), None);
    assert!(cordiale_core::media::validated_url(&href).is_err());
}

#[test]
fn a_channel_name_is_found_under_the_cursor_and_in_the_markup() {
    let context = channel_context("libera");
    let text = "go #cordiale now";
    let href = channel_link_href("libera", "#cordiale");
    assert_eq!(link_at_offset_in(text, 5, Some(&context)), href);
    assert_eq!(link_at_offset_in(text, 3, Some(&context)), "");
    assert_eq!(link_at_offset_in(text, 5, None), "");
    assert_eq!(
        all_row_links(text, Some(&context)),
        std::slice::from_ref(&href)
    );
    let runs = vec![(text.to_string(), (0, 0, 0), false)];
    let markdown = message_markdown_with(&runs, false, Some(&context));
    assert!(markdown.contains(&href));
    assert!(!message_markdown_with(&runs, false, None).contains("cordiale-channel"));
    // A row with a channel link keeps its styled text, so it stays an overlay row.
    assert_eq!(selectable_body_text_with(&runs, Some(&context)), None);
    assert_eq!(
        selectable_body_text_with(&runs, None).as_deref(),
        Some(text)
    );
}

#[test]
fn a_row_looks_up_channel_links_with_its_own_network() {
    // The lookup reads the fields of the row, never the shared context.
    let context = row_channel_context("libera", "#&", 0);
    let href = link_at_offset_in("go #cordiale now", 5, context.as_ref());
    assert_eq!(
        parse_channel_link(&href),
        Some(("libera".to_string(), "#cordiale".to_string()))
    );
    let context = row_channel_context("libera", "#&", 5).unwrap();
    assert_eq!(context.chantypes, ["#", "&"]);
    assert_eq!(context.channellen, Some(5));
    assert!(row_channel_context("", "#", 0).is_none());
}

#[test]
fn a_channel_click_joins_only_a_channel_that_is_not_joined_or_pending() {
    assert_eq!(
        channel_link_plan(Some(&ChannelWindowState::Joined)),
        ChannelLinkPlan::Open
    );
    assert_eq!(
        channel_link_plan(Some(&ChannelWindowState::Pending)),
        ChannelLinkPlan::Wait
    );
    for state in [
        None,
        Some(&ChannelWindowState::Failed),
        Some(&ChannelWindowState::Kicked),
        Some(&ChannelWindowState::Invited),
    ] {
        assert_eq!(channel_link_plan(state), ChannelLinkPlan::Join);
    }
}

/// A signed-in state against `base_url` that knows the `libera` and `oftc`
/// networks, with `#current` open on `oftc`.
fn channel_link_state(base_url: &str) -> WorkerState {
    let mut state = WorkerState::new();
    state.conn.client = Some(GrappaClient::new(base_url));
    state.conn.token = Some("test-token".to_string());
    state.networks.network_ids.insert("libera".to_string(), 1);
    state.networks.network_ids.insert("oftc".to_string(), 2);
    state.windows.current_channel = Some(("oftc".to_string(), "#current".to_string()));
    state
}

/// The paths of the join requests the test server saw.
fn join_request_paths(seen: &RequestLog) -> Vec<String> {
    seen.lock()
        .expect("log")
        .iter()
        .filter(|(line, _)| line.starts_with("POST ") && line.contains("/channels"))
        .map(|(line, _)| line.split(' ').nth(1).unwrap_or_default().to_string())
        .collect()
}

#[test]
fn a_channel_link_joins_on_the_network_of_its_row_and_then_opens() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server_with(|_| (202, "{}"));
    let mut state = channel_link_state(&url);
    let opens =
        network_test_runtime().block_on(channel_link_join(&mut state, &ui, "libera", "#cordiale"));
    assert!(opens);
    // The request names the network of the row, not the selected window's.
    assert_eq!(
        join_request_paths(&seen),
        ["/networks/libera/channels".to_string()]
    );
    let body: Value = serde_json::from_str(&seen.lock().expect("log")[0].1).expect("json body");
    assert_eq!(body["name"], "#cordiale");
    // The open window stays the current one until the focus step runs.
    assert_eq!(
        state.windows.current_channel,
        Some(("oftc".to_string(), "#current".to_string()))
    );
}

#[test]
fn a_channel_link_on_a_joined_channel_opens_it_without_a_join_request() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server_with(|_| (202, "{}"));
    let mut state = channel_link_state(&url);
    state.windows.window_states.insert(
        window_state_key("libera", "#Cordiale"),
        ChannelWindowState::Joined,
    );
    let opens =
        network_test_runtime().block_on(channel_link_join(&mut state, &ui, "libera", "#cordiale"));
    assert!(opens);
    assert!(join_request_paths(&seen).is_empty());
}

#[test]
fn a_rejected_channel_link_join_does_not_open_or_mark_the_channel() {
    let ui = slint::Weak::<AppWindow>::default();
    for (status, body) in [(422, r#"{"error":"invalid_channel"}"#), (500, "{}")] {
        let (url, seen) = recording_server_with(move |_| (status, body));
        let mut state = channel_link_state(&url);
        let opens = network_test_runtime().block_on(channel_link_join(
            &mut state,
            &ui,
            "libera",
            "#cordiale",
        ));
        assert!(!opens, "{status}");
        assert_eq!(join_request_paths(&seen).len(), 1, "{status}");
        assert!(state.windows.window_states.is_empty(), "{status}");
        assert_eq!(
            state.windows.current_channel,
            Some(("oftc".to_string(), "#current".to_string())),
            "{status}"
        );
    }
}

#[test]
fn repeated_channel_link_clicks_send_one_join_request() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server_with(|_| (202, "{}"));
    let mut state = channel_link_state(&url);
    let runtime = network_test_runtime();
    let first = runtime.block_on(channel_link_join(&mut state, &ui, "libera", "#cordiale"));
    // The server events have not arrived: the window state is pending.
    let second = runtime.block_on(channel_link_join(&mut state, &ui, "libera", "#CORDIALE"));
    assert!(first);
    assert!(!second);
    assert_eq!(join_request_paths(&seen).len(), 1);
    // A failed window state allows a new attempt.
    state.windows.window_states.insert(
        window_state_key("libera", "#cordiale"),
        ChannelWindowState::Failed,
    );
    assert!(runtime.block_on(channel_link_join(&mut state, &ui, "libera", "#cordiale")));
    assert_eq!(join_request_paths(&seen).len(), 2);
}

/// Puts a stale window state with its metadata on `libera` `#cordiale`.
fn set_stale_link_state(state: &mut WorkerState, window: ChannelWindowState) {
    let key = window_state_key("libera", "#cordiale");
    state.windows.window_states.insert(key.clone(), window);
    state.windows.window_failures.insert(
        key.clone(),
        WindowFailure {
            reason: None,
            numeric: None,
        },
    );
    state.windows.window_kicks.insert(
        key.clone(),
        WindowKick {
            by: None,
            reason: None,
        },
    );
    state.windows.invited_by.insert(key, "nick".to_string());
}

#[test]
fn quick_channel_link_clicks_on_a_stale_state_send_one_join_request() {
    let ui = slint::Weak::<AppWindow>::default();
    let runtime = network_test_runtime();
    for stale in [
        ChannelWindowState::Failed,
        ChannelWindowState::Kicked,
        ChannelWindowState::Invited,
    ] {
        let (url, seen) = recording_server_with(|_| (202, "{}"));
        let mut state = channel_link_state(&url);
        set_stale_link_state(&mut state, stale);
        // The server accepts the request, but no server event arrived yet.
        assert!(runtime.block_on(channel_link_join(&mut state, &ui, "libera", "#cordiale")));
        assert!(!runtime.block_on(channel_link_join(&mut state, &ui, "libera", "#cordiale")));
        assert_eq!(join_request_paths(&seen).len(), 1, "{stale:?}");
        let key = window_state_key("libera", "#cordiale");
        assert_eq!(
            state.windows.window_states.get(&key),
            Some(&ChannelWindowState::Pending),
            "{stale:?}"
        );
        assert!(!state.windows.window_failures.contains_key(&key));
        assert!(!state.windows.window_kicks.contains_key(&key));
        assert!(!state.windows.invited_by.contains_key(&key));
    }
}

#[test]
fn a_refused_channel_link_join_keeps_a_stale_state() {
    let ui = slint::Weak::<AppWindow>::default();
    let runtime = network_test_runtime();
    for stale in [
        ChannelWindowState::Failed,
        ChannelWindowState::Kicked,
        ChannelWindowState::Invited,
    ] {
        let (url, seen) = recording_server_with(|_| (500, "{}"));
        let mut state = channel_link_state(&url);
        set_stale_link_state(&mut state, stale);
        assert!(!runtime.block_on(channel_link_join(&mut state, &ui, "libera", "#cordiale")));
        assert_eq!(join_request_paths(&seen).len(), 1, "{stale:?}");
        let key = window_state_key("libera", "#cordiale");
        assert_eq!(state.windows.window_states.get(&key), Some(&stale));
        assert!(state.windows.window_failures.contains_key(&key));
        assert!(state.windows.window_kicks.contains_key(&key));
        assert!(state.windows.invited_by.contains_key(&key));
    }
}

#[test]
fn a_channel_link_on_an_unknown_network_or_without_a_session_sends_nothing() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server_with(|_| (202, "{}"));
    let mut state = channel_link_state(&url);
    let runtime = network_test_runtime();
    assert!(!runtime.block_on(channel_link_join(&mut state, &ui, "gone", "#cordiale")));
    state.conn.token = None;
    assert!(!runtime.block_on(channel_link_join(&mut state, &ui, "libera", "#cordiale")));
    assert!(join_request_paths(&seen).is_empty());
}

#[test]
fn topic_links_are_clickable_with_normalized_targets() {
    for prefix in ["", "    ", "\t"] {
        let topic = format!("{prefix}https://example.org/a_b. Caffè 🙂 www.rust-lang.org!");
        let markdown = topic_markdown(&topic);
        let markdown_prefix = match prefix {
            "" => "",
            "    " => "&#32;&#32;&#32;&#32;",
            "\t" => "&#9;",
            _ => unreachable!(),
        };
        assert!(markdown.starts_with(markdown_prefix));
        assert!(markdown.contains("](<https://example.org/a_b>)"));
        assert!(markdown.contains("](<https://www.rust-lang.org/>)"));
        assert!(slint::StyledText::from_markdown(&markdown).is_ok());
        assert_eq!(
            topic_link_targets(&topic)
                .iter()
                .map(|href| href.as_str())
                .collect::<Vec<_>>(),
            ["https://example.org/a_b", "https://www.rust-lang.org/"]
        );
    }

    let topic = "https://example.org/?a=1&copy;=2";
    let markdown = topic_markdown(topic);
    assert!(markdown.contains("](<https://example.org/?a=1&amp;copy;=2>)"));
    assert!(slint::StyledText::from_markdown(&markdown).is_ok());
    assert_eq!(
        topic_link_targets(topic)
            .iter()
            .map(|href| href.as_str())
            .collect::<Vec<_>>(),
        [topic]
    );

    let backslash_topic = r"https://example.org/?q=\*";
    assert_eq!(
        topic_link_targets(backslash_topic)
            .first()
            .expect("validated URL target")
            .as_str(),
        backslash_topic
    );
    let backslash_markdown = topic_markdown(backslash_topic);
    assert!(backslash_markdown.contains(r"](<https://example.org/?q=\\*>)"));
}

#[test]
fn topic_text_keeps_markup_and_non_web_schemes_literal() {
    for topic in [
        "",
        "  plain   text 🙂 ",
        "No topic set",
        "*literal* <b>text</b> [title](target)",
        "file:///tmp/test javascript:alert(1) mailto:me@example.org",
        "https://user:password@example.org/",
    ] {
        let markdown = topic_markdown(topic);
        assert!(!markdown.contains("](<"));
        assert!(slint::StyledText::from_markdown(&markdown).is_ok());
    }
}

#[test]
fn sidebar_selection_keeps_scrolled_channel_in_place() {
    use slint::platform::{PointerEventButton, WindowEvent};
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.set_screen("connected".into());
    let groups = |selected: &str| {
        vec![
            NetworkGroup {
                network: "first".into(),
                ..Default::default()
            },
            NetworkGroup {
                network: "test".into(),
                expanded: true,
                channels: Rc::new(slint::VecModel::from(
                    (0..50)
                        .map(|i| {
                            let name = format!("#channel-{i:02}");
                            ChannelEntry {
                                network: "test".into(),
                                channel: name.as_str().into(),
                                label: name.as_str().into(),
                                selected: name == selected,
                                joined: true,
                                ..Default::default()
                            }
                        })
                        .collect::<Vec<_>>(),
                ))
                .into(),
                ..Default::default()
            },
        ]
    };
    set_sidebar_probes(&ui, &groups(""));
    show_network_groups(&ui, groups(""));
    let selected = Rc::new(RefCell::new(String::new()));
    let record = selected.clone();
    ui.on_channel_selected(move |_, channel| *record.borrow_mut() = channel.to_string());
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(1200., 800.));
    let click = |y| {
        let position = slint::LogicalPosition::new(80., y);
        let button = PointerEventButton::Left;
        ui.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        ui.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
    };
    ui.window().take_snapshot().unwrap();
    let mut last_y = None;
    for _ in 0..3 {
        ui.window().dispatch_event(WindowEvent::PointerScrolled {
            position: slint::LogicalPosition::new(80., 400.),
            delta_x: 0.,
            delta_y: -10000.,
        });
        ui.window().take_snapshot().unwrap();
        last_y = (100..790).step_by(4).find(|y| {
            click(*y as f32);
            *selected.borrow() == "#channel-49"
        });
        if last_y.is_some() {
            break;
        }
    }
    let y = last_y.unwrap_or_else(|| panic!("last channel unreachable: {}", selected.borrow()));
    // Selecting a channel rebuilds the sidebar model in refresh_network_groups.
    show_network_groups(&ui, groups("#channel-49"));
    ui.window().take_snapshot().unwrap();
    selected.borrow_mut().clear();
    click(y as f32);
    assert_eq!(
        *selected.borrow(),
        "#channel-49",
        "selection moved the sidebar viewport"
    );
}

/// Horizontal hit spans (first and last whole pixel that reacts to a click)
/// of every control on the sidebar row at `y`, keyed by the event it raises.
fn sidebar_hit_spans(
    ui: &AppWindow,
    log: &Rc<RefCell<Vec<String>>>,
    y: f32,
    max_x: u32,
) -> std::collections::BTreeMap<String, (f32, f32)> {
    use slint::platform::{PointerEventButton, WindowEvent};
    let mut spans = std::collections::BTreeMap::new();
    let mut last_hit = None;
    for x in 0..max_x {
        // Stop after the last control of the row: more than the unread cell
        // and its two gaps (36) without any hit.
        if last_hit.is_some_and(|last| x - last > 40) {
            break;
        }
        let position = slint::LogicalPosition::new(x as f32, y);
        let button = PointerEventButton::Left;
        log.borrow_mut().clear();
        ui.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        ui.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
        for event in log.borrow().iter() {
            last_hit = Some(x);
            let span = spans.entry(event.clone()).or_insert((x as f32, x as f32));
            span.1 = x as f32;
        }
    }
    spans
}

#[test]
fn sidebar_rows_share_the_left_and_right_edges_of_the_network_button() {
    use slint::platform::{PointerEventButton, WindowEvent};
    set_headless_software_platform();
    const LONG: &str = "#a-very-long-channel-name-that-has-to-be-elided";
    let entry = |network: &str, name: &str, unread: &str| ChannelEntry {
        network: network.into(),
        channel: name.into(),
        label: name.into(),
        joined: true,
        unread_count: unread.into(),
        unread_description: if unread.is_empty() {
            "".into()
        } else {
            format!("{unread} unread").into()
        },
        ..Default::default()
    };
    let group = |network: &str, entries: Vec<ChannelEntry>| NetworkGroup {
        network: network.into(),
        expanded: true,
        channels: Rc::new(slint::VecModel::from(entries)).into(),
        ..Default::default()
    };
    // A network without unread counts, and one with them; long names in both.
    let plain_names = ["#a", LONG, "#c"];
    let busy_names = ["#d", "#e", LONG];
    let groups = vec![
        group(
            "plain",
            plain_names.iter().map(|n| entry("plain", n, "")).collect(),
        ),
        group(
            "busy",
            vec![
                entry("busy", busy_names[0], "3"),
                entry("busy", busy_names[1], ""),
                entry("busy", busy_names[2], "99+"),
            ],
        ),
    ];
    for width in [1200., 700.] {
        let ui = AppWindow::new().unwrap();
        // The sidebar width comes from the same fitting as in the app.
        ui.on_fit_column_widths(
            |window, sidebar, members, sidebar_min, members_min, reserved, sidebar_max| {
                let fitted = fit_columns(
                    window,
                    sidebar,
                    members,
                    sidebar_min,
                    members_min,
                    reserved,
                    sidebar_max,
                );
                ColumnWidths {
                    sidebar: fitted.sidebar,
                    members: fitted.members,
                }
            },
        );
        ui.set_screen("connected".into());
        set_sidebar_probes(&ui, &groups);
        show_network_groups(&ui, groups.clone());
        let log = Rc::new(RefCell::new(Vec::<String>::new()));
        let record = |prefix: &'static str| {
            let log = log.clone();
            move |network: slint::SharedString| {
                log.borrow_mut().push(format!("{prefix}:{network}"));
            }
        };
        ui.on_network_selected(record("network"));
        ui.on_network_toggle_requested(record("toggle"));
        ui.on_directory_open_requested(record("directory"));
        let record_channel = |prefix: &'static str| {
            let log = log.clone();
            move |network: slint::SharedString, channel: slint::SharedString| {
                log.borrow_mut()
                    .push(format!("{prefix}:{network}:{channel}"));
            }
        };
        ui.on_channel_selected(record_channel("channel"));
        ui.on_channel_part_requested(record_channel("leave"));
        ui.show().unwrap();
        ui.window().set_size(slint::LogicalSize::new(width, 800.));
        ui.window().take_snapshot().unwrap();

        // Find the top of every row by scanning down the sidebar. The scan
        // starts under the icon row (its buttons change the screen) and
        // clicks at x=64: the rows start at x=56 (sidebar padding 16 + 8,
        // arrow 28, spacing 4), so the click hits a name or label button.
        let mut tops = std::collections::BTreeMap::new();
        for y in (64..790).step_by(2) {
            let position = slint::LogicalPosition::new(64., y as f32);
            let button = PointerEventButton::Left;
            log.borrow_mut().clear();
            ui.window()
                .dispatch_event(WindowEvent::PointerPressed { position, button });
            ui.window()
                .dispatch_event(WindowEvent::PointerReleased { position, button });
            for event in log.borrow().iter() {
                tops.entry(event.clone()).or_insert(y as f32);
            }
        }
        let spans_of = |event: &str| {
            let top = *tops
                .get(event)
                .unwrap_or_else(|| panic!("row {event} not found at width {width}"));
            sidebar_hit_spans(&ui, &log, top + 8., 600)
        };
        let mut cells: Vec<(f32, f32)> = Vec::new();
        let mut labels: Vec<(f32, f32)> = Vec::new();
        for (network, names) in [("plain", plain_names), ("busy", busy_names)] {
            let header = spans_of(&format!("network:{network}"));
            let (guide_left, guide_right) = header[&format!("network:{network}")];
            // The arrow stays a separate control left of the name button.
            let arrow = header[&format!("toggle:{network}")];
            assert!(arrow.1 < guide_left, "arrow overlaps the name: {arrow:?}");
            assert!(arrow.1 - arrow.0 >= 26., "arrow is not whole: {arrow:?}");

            let directory = spans_of(&format!("directory:{network}"));
            let directory = directory[&format!("directory:{network}")];
            assert_eq!(directory.0, guide_left, "Channels left edge, {network}");
            assert_eq!(directory.1, guide_right, "Channels right edge, {network}");

            for name in names {
                let row = spans_of(&format!("channel:{network}:{name}"));
                let label = row[&format!("channel:{network}:{name}")];
                let leave = row[&format!("leave:{network}:{name}")];
                assert_eq!(label.0, guide_left, "label left edge of {name}");
                assert!(
                    (leave.1 - guide_right).abs() <= 1.,
                    "[X] right edge of {name}: {leave:?} against {guide_right}"
                );
                assert!(
                    leave.1 - leave.0 <= 28.,
                    "[X] wider than its cell: {leave:?}"
                );
                // The unread cell (28) and two gaps (4) sit between label and [X].
                let gap = leave.0 - label.1;
                assert!((35. ..=37.).contains(&gap), "gap of {name}: {gap}");
                cells.push(leave);
                labels.push(label);
            }
        }
        for (cell, label) in cells.iter().zip(&labels) {
            assert_eq!(cell, &cells[0], "[X] cells are not in one column");
            assert_eq!(label, &labels[0], "label buttons differ in width");
        }
    }
}

#[test]
fn copy_text_view_preserves_text_and_supports_read_only_copy() {
    std::thread::spawn(|| {
        use slint::platform::{
            software_renderer::*, Clipboard, Platform, WindowAdapter, WindowEvent,
        };
        struct Headless(Rc<RefCell<String>>);
        impl Platform for Headless {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
                Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
            }
            fn set_clipboard_text(&self, text: &str, clipboard: Clipboard) {
                if clipboard == Clipboard::DefaultClipboard {
                    *self.0.borrow_mut() = text.to_owned();
                }
            }
            fn clipboard_text(&self, _: Clipboard) -> Option<String> {
                Some(self.0.borrow().clone())
            }
        }
        let clipboard = Rc::new(RefCell::new(String::new()));
        slint::platform::set_platform(Box::new(Headless(clipboard.clone()))).unwrap();
        let lines: slint::ModelRc<ChatLine> = Rc::new(slint::VecModel::from(vec![
            ChatLine {
                timestamp: "12:00".into(),
                nick: "Alice".into(),
                reply_body: "\x02Caffè 🙂\x02  https://example.org/a_b".into(),
                ..Default::default()
            },
            ChatLine {
                timestamp: "12:01".into(),
                reply_body: "*literal* <text>".into(),
                ..Default::default()
            },
        ]))
        .into();
        let expected =
            "[12:00] <Alice> Caffè 🙂  https://example.org/a_b\n[12:01] *literal* <text>";
        assert_eq!(chat_copy_text(&lines), expected);
        assert!(chat_copy_text(&Default::default()).is_empty());
        let ui = AppWindow::new().unwrap();
        ui.set_chat_copy_text(chat_copy_text(&lines).into());
        ui.set_screen("copy-text".into());
        ui.show().unwrap();
        ui.window().set_size(slint::LogicalSize::new(900., 600.));
        ui.window().take_snapshot().unwrap();
        let key = |text: slint::SharedString| {
            ui.window()
                .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
            ui.window()
                .dispatch_event(WindowEvent::KeyReleased { text });
        };
        key("X".into()); // Typing must not modify a read-only snapshot.
        let copy_modifier = slint::platform::Key::Control;
        ui.window().dispatch_event(WindowEvent::KeyPressed {
            text: copy_modifier.into(),
        });
        key("a".into());
        key("c".into());
        ui.window().dispatch_event(WindowEvent::KeyReleased {
            text: copy_modifier.into(),
        });
        assert_eq!(clipboard.borrow().as_str(), expected);
        ui.window().dispatch_event(WindowEvent::KeyPressed {
            text: slint::platform::Key::Shift.into(),
        });
        key(slint::platform::Key::Tab.into());
        ui.window().dispatch_event(WindowEvent::KeyReleased {
            text: slint::platform::Key::Shift.into(),
        });
        key(slint::platform::Key::Escape.into());
        assert_eq!(ui.get_screen(), "connected");
        slint::platform::update_timers_and_animations();
        ui.window().take_snapshot().unwrap();
        assert!(ui.get_chat_copy_text().is_empty());
    })
    .join()
    .unwrap();
}

#[test]
fn chat_row_text_copies_only_its_own_row_in_full() {
    let first = ChatLine {
        timestamp: "12:00".into(),
        nick: "Alice".into(),
        reply_body: "\x02Caffè\x02 https://example.org/a_b *not markup*".into(),
        ..Default::default()
    };
    let second = ChatLine {
        timestamp: "12:01".into(),
        nick: "Bob".into(),
        reply_body: "second".into(),
        ..Default::default()
    };
    let system = ChatLine {
        timestamp: "12:02".into(),
        reply_body: "joined".into(),
        ..Default::default()
    };
    assert_eq!(
        chat_row_text(&first),
        "[12:00] <Alice> Caffè https://example.org/a_b *not markup*"
    );
    assert_eq!(chat_row_text(&second), "[12:01] <Bob> second");
    assert_eq!(chat_row_text(&system), "[12:02] joined");
    // The row text is the matching line of the whole-chat snapshot.
    let lines: slint::ModelRc<ChatLine> =
        Rc::new(slint::VecModel::from(vec![first.clone(), second.clone()])).into();
    assert_eq!(
        chat_copy_text(&lines),
        format!("{}\n{}", chat_row_text(&first), chat_row_text(&second))
    );
}

#[test]
fn chat_range_text_copies_the_picked_rows_in_full() {
    let row = |time: &str, nick: &str, body: &str| ChatLine {
        timestamp: time.into(),
        nick: nick.into(),
        reply_body: body.into(),
        ..Default::default()
    };
    let lines: slint::ModelRc<ChatLine> = Rc::new(slint::VecModel::from(vec![
        row("12:00", "Alice", "Caff\u{e8} \u{1f642}"),
        row("12:01", "Bob", "\x02two\x02 lines"),
        row("12:02", "", "joined"),
        row("12:03", "Carol", "last"),
    ]))
    .into();
    assert_eq!(
        chat_range_text(&lines, 0, 1),
        "[12:00] <Alice> Caff\u{e8} \u{1f642}\n[12:01] <Bob> two lines"
    );
    // The order of the two ends does not matter, and rows outside the
    // range stay out.
    assert_eq!(
        chat_range_text(&lines, 2, 1),
        "[12:01] <Bob> two lines\n[12:02] joined"
    );
    assert_eq!(chat_range_text(&lines, 3, 9), "[12:03] <Carol> last");
    use slint::Model as _;
    assert_eq!(
        chat_range_text(&lines, -1, 0),
        chat_row_text(&lines.row_data(0).unwrap())
    );
    assert_eq!(chat_range_text(&lines, 7, 9), "");
}

#[test]
fn nick_right_click_opens_menu_without_opening_query() {
    use slint::platform::{PointerEventButton, WindowEvent};
    set_headless_software_platform();
    for roster in [false, true] {
        let ui = AppWindow::new().unwrap();
        ui.set_screen("connected".into());
        ui.set_has_selected_channel(true);
        ui.set_current_window_is_joined(true);
        if roster {
            ui.set_channel_members(
                Rc::new(slint::VecModel::from(vec![MemberRow {
                    name: "Alice".into(),
                    ..Default::default()
                }]))
                .into(),
            );
        } else {
            show_chat_lines(
                &ui,
                chat_lines_model(&[e2e_row(1, Some("Alice"), false, false)], true),
            );
        }
        let queries = Rc::new(std::cell::Cell::new(0));
        let record = queries.clone();
        ui.on_member_nickname_clicked(move |_, _, _| record.set(record.get() + 1));
        ui.show().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1200., 800.));
        ui.window().take_snapshot().unwrap();
        let click = |position, button| {
            ui.window()
                .dispatch_event(WindowEvent::PointerPressed { position, button });
            ui.window()
                .dispatch_event(WindowEvent::PointerReleased { position, button });
        };
        let mut nick = None;
        'scan: for y in (16..760).step_by(8) {
            for x in (180..1180).step_by(8) {
                let position = slint::LogicalPosition::new(x as f32, y as f32);
                click(position, PointerEventButton::Left);
                if queries.get() > 0 {
                    nick = Some(position);
                    break 'scan;
                }
            }
        }
        let nick =
            nick.unwrap_or_else(|| panic!("nickname must accept a left click: roster={roster}"));
        ui.window()
            .dispatch_event(WindowEvent::PointerMoved { position: nick });
        let before = ui.window().take_snapshot().unwrap();
        let count = queries.get();
        click(nick, PointerEventButton::Right);
        let after = ui.window().take_snapshot().unwrap();
        assert_eq!(queries.get(), count, "right click opened a query");
        assert!(
            before.as_bytes() != after.as_bytes(),
            "right click did not show the menu: roster={roster}"
        );
    }
}

/// A connected window that shows `rows` in the chat pane, 1200x800.
fn chat_row_window(rows: &[RenderedMessage]) -> AppWindow {
    let ui = AppWindow::new().unwrap();
    ui.set_screen("connected".into());
    ui.set_has_selected_channel(true);
    ui.set_current_window_is_joined(true);
    show_chat_lines(&ui, chat_lines_model(rows, true));
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(1200., 800.));
    ui.window().take_snapshot().unwrap();
    ui
}

fn chat_row_click(
    ui: &AppWindow,
    position: slint::LogicalPosition,
    button: slint::platform::PointerEventButton,
) {
    use slint::platform::WindowEvent;
    ui.window()
        .dispatch_event(WindowEvent::PointerPressed { position, button });
    ui.window()
        .dispatch_event(WindowEvent::PointerReleased { position, button });
}

/// Finds a point on the nick of the first row: the only part of it that
/// opens a query on a left click.
fn chat_row_nick_point(rows: &[RenderedMessage]) -> slint::LogicalPosition {
    let ui = chat_row_window(rows);
    let queries = Rc::new(std::cell::Cell::new(0));
    let record = queries.clone();
    ui.on_member_nickname_clicked(move |_, _, _| record.set(record.get() + 1));
    for y in (16..760).step_by(8) {
        for x in (180..1180).step_by(8) {
            let position = slint::LogicalPosition::new(x as f32, y as f32);
            chat_row_click(&ui, position, slint::platform::PointerEventButton::Left);
            if queries.get() > 0 {
                return position;
            }
        }
    }
    panic!("nickname must accept a left click");
}

#[test]
fn chat_row_right_click_opens_menu_from_every_part_of_the_row() {
    use slint::platform::{PointerEventButton, WindowEvent};
    set_headless_software_platform();
    let sender = vec![e2e_row(1, Some("Alice"), false, false)];
    let system = vec![e2e_row(2, None, true, false)];
    let nick = chat_row_nick_point(&sender);
    // The time, the message text and the unused space of the same row.
    let parts = [
        ("time", nick.x - 40.),
        ("text", nick.x + 70.),
        ("unused space", nick.x + 400.),
    ];
    for (rows, opens) in [(&sender, true), (&system, false)] {
        for (part, x) in parts {
            let ui = chat_row_window(rows);
            let queries = Rc::new(std::cell::Cell::new(0));
            let record = queries.clone();
            ui.on_member_nickname_clicked(move |_, _, _| record.set(record.get() + 1));
            let position = slint::LogicalPosition::new(x, nick.y);
            ui.window()
                .dispatch_event(WindowEvent::PointerMoved { position });
            let before = ui.window().take_snapshot().unwrap();
            chat_row_click(&ui, position, PointerEventButton::Right);
            let after = ui.window().take_snapshot().unwrap();
            assert_eq!(queries.get(), 0, "right click on the {part} opened a query");
            assert_eq!(
                before.as_bytes() != after.as_bytes(),
                opens,
                "menu from the {part}: sender row={opens}"
            );
        }
    }
}

#[test]
fn chat_row_right_click_on_a_link_opens_the_row_menu() {
    use slint::platform::{PointerEventButton, WindowEvent};
    set_headless_software_platform();
    let link_row = RenderedMessage {
        text: "see https://example.org/x".to_string(),
        ..e2e_row(1, Some("Alice"), false, false)
    };
    let lines = chat_lines_model(std::slice::from_ref(&link_row), true);
    // A row with a link and a sender keeps its styled text and gets a
    // transparent text input over it. The input takes the left clicks, so
    // the link opens from the cursor a click leaves in it (see the click
    // tests below) and from the row menu.
    assert!(!lines[0].selectable, "a row with a link is not plain text");
    assert_eq!(
        lines[0].overlay_body.as_str(),
        "see 🌐 https://example.org/x"
    );
    assert_eq!(
        nth_link(lines[0].overlay_body.as_str(), 0),
        "https://example.org/x"
    );
    let nick = chat_row_nick_point(std::slice::from_ref(&link_row));

    // A right click on the text of the row opens its menu.
    let ui = chat_row_window(std::slice::from_ref(&link_row));
    let position = slint::LogicalPosition::new(nick.x + 70., nick.y);
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position });
    let before = ui.window().take_snapshot().unwrap();
    chat_row_click(&ui, position, PointerEventButton::Right);
    let after = ui.window().take_snapshot().unwrap();
    assert!(
        before.as_bytes() != after.as_bytes(),
        "right click on the link row did not show the menu"
    );

    // A left click on the time or the unused space opens no query.
    let plain = e2e_row(2, Some("Alice"), false, false);
    let ui = chat_row_window(std::slice::from_ref(&plain));
    let queries = Rc::new(std::cell::Cell::new(0));
    let record = queries.clone();
    ui.on_member_nickname_clicked(move |_, _, _| record.set(record.get() + 1));
    for x in [nick.x - 40., nick.x + 400.] {
        let position = slint::LogicalPosition::new(x, nick.y);
        chat_row_click(&ui, position, slint::platform::PointerEventButton::Left);
    }
    assert_eq!(
        queries.get(),
        0,
        "left click outside the nick opened a query"
    );
}

std::thread_local! {
    static MANUAL_CLOCK: std::cell::Cell<std::time::Duration> =
        const { std::cell::Cell::new(std::time::Duration::ZERO) };
}

/// Installs a headless platform with a clipboard and a clock that moves only
/// when the test says so, and returns the clipboard text. Call it in a thread
/// of its own: a thread takes one platform.
fn set_manual_clock_platform() -> Rc<RefCell<String>> {
    use slint::platform::{software_renderer::*, Clipboard, Platform, WindowAdapter};
    struct Manual(Rc<RefCell<String>>);
    impl Platform for Manual {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
            Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
        }
        fn duration_since_start(&self) -> std::time::Duration {
            MANUAL_CLOCK.with(|clock| clock.get())
        }
        fn set_clipboard_text(&self, text: &str, clipboard: Clipboard) {
            if clipboard == Clipboard::DefaultClipboard {
                *self.0.borrow_mut() = text.to_owned();
            }
        }
        fn clipboard_text(&self, _: Clipboard) -> Option<String> {
            Some(self.0.borrow().clone())
        }
    }
    let clipboard = Rc::new(RefCell::new(String::new()));
    slint::platform::set_platform(Box::new(Manual(clipboard.clone()))).unwrap();
    clipboard
}

/// Lets the timers of the window run for a while on the manual clock: the
/// chat row opens a link when its timer ends after a click.
fn settle_chat_row(ui: &AppWindow) {
    slint::platform::update_timers_and_animations();
    // A frame makes every timer of the window read its state.
    ui.window().take_snapshot().unwrap();
    for _ in 0..8 {
        MANUAL_CLOCK.with(|clock| clock.set(clock.get() + std::time::Duration::from_millis(50)));
        slint::platform::update_timers_and_animations();
    }
}

/// Registers the callbacks that a chat row needs to open a link, and returns
/// the list of the links it opens.
fn record_chat_links(ui: &AppWindow) -> Rc<RefCell<Vec<String>>> {
    let opened = Rc::new(RefCell::new(Vec::<String>::new()));
    let record = opened.clone();
    ui.on_chat_link_clicked(move |href| record.borrow_mut().push(href.to_string()));
    ui.on_chat_link_at(|text, offset, network, types, len| {
        let context = row_channel_context(&network, &types, len);
        link_at_offset_in(&text, offset, context.as_ref()).into()
    });
    opened
}

/// One left click at a point of the first chat row, with the pointer moved
/// there first like a mouse does. Returns the links that the click opened.
fn click_chat_link(ui: &AppWindow, opened: &RefCell<Vec<String>>, x: f32, y: f32) -> Vec<String> {
    opened.borrow_mut().clear();
    let position = slint::LogicalPosition::new(x, y);
    ui.window()
        .dispatch_event(slint::platform::WindowEvent::PointerMoved { position });
    chat_row_click(ui, position, slint::platform::PointerEventButton::Left);
    settle_chat_row(ui);
    opened.borrow().clone()
}

/// A click at each step along the text of the first row. The result pairs
/// every x with the links its click opened.
fn scan_chat_links(
    ui: &AppWindow,
    opened: &RefCell<Vec<String>>,
    nick: slint::LogicalPosition,
) -> Vec<(f32, Vec<String>)> {
    (nick.x as i32 + 40..nick.x as i32 + 560)
        .step_by(6)
        .map(|x| (x as f32, click_chat_link(ui, opened, x as f32, nick.y)))
        .collect()
}

#[test]
fn chat_row_links_open_on_one_left_click_and_only_the_clicked_link_opens() {
    std::thread::spawn(|| {
        set_manual_clock_platform();
        let text = "see https://example.org/a_b, and https://example.net/c now";
        let expected = ["https://example.org/a_b", "https://example.net/c"];
        // A message in a channel, and the same message in an E2E query.
        for encrypted in [false, true] {
            let rows = vec![RenderedMessage {
                text: text.to_string(),
                ..e2e_row(1, Some("Alice"), false, encrypted)
            }];
            let nick = chat_row_nick_point(&rows);
            let ui = chat_row_window(&rows);
            let opened = record_chat_links(&ui);
            let hits = scan_chat_links(&ui, &opened, nick);
            assert!(
                hits.iter().all(|(_, links)| links.len() <= 1),
                "a click opened more than one link: encrypted={encrypted}"
            );
            // The underscore stays in the first link, the comma and the
            // plain words stay out of both, and each link opens alone.
            let mut order: Vec<&str> = hits
                .iter()
                .filter_map(|(_, links)| links.first().map(String::as_str))
                .collect();
            order.dedup();
            assert_eq!(order, expected, "encrypted={encrypted}: {hits:?}");
            let last_first = hits
                .iter()
                .rposition(|(_, links)| links.first().map(String::as_str) == Some(expected[0]))
                .unwrap();
            let first_second = hits
                .iter()
                .position(|(_, links)| links.first().map(String::as_str) == Some(expected[1]))
                .unwrap();
            assert!(
                first_second > last_first + 1
                    && hits[last_first + 1..first_second]
                        .iter()
                        .all(|(_, links)| links.is_empty()),
                "a click on the text between the links opened one: encrypted={encrypted}"
            );
            // Past the end of the text nothing opens.
            assert!(
                click_chat_link(&ui, &opened, nick.x + 700., nick.y).is_empty(),
                "a click past the text opened a link: encrypted={encrypted}"
            );
        }
    })
    .join()
    .unwrap();
}

#[test]
fn chat_row_drag_over_links_and_text_selects_without_opening_a_link() {
    std::thread::spawn(|| {
        use slint::platform::{Key, PointerEventButton, WindowEvent};
        let clipboard = set_manual_clock_platform();
        let text = "see https://example.org/a_b, and https://example.net/c now";
        let rows = vec![RenderedMessage {
            text: text.to_string(),
            ..e2e_row(1, Some("Alice"), false, false)
        }];
        let nick = chat_row_nick_point(&rows);
        let ui = chat_row_window(&rows);
        let opened = record_chat_links(&ui);
        let hits = scan_chat_links(&ui, &opened, nick);
        let link_x = hits
            .iter()
            .find(|(_, links)| !links.is_empty())
            .expect("a click must open the first link")
            .0;
        let last_link = hits
            .iter()
            .rposition(|(_, links)| !links.is_empty())
            .unwrap();
        // The drag starts on the first link, then on the text after the last.
        let after_x = hits[last_link].0 + 6.;
        for (label, start) in [("link", link_x), ("text after the links", after_x)] {
            let ui = chat_row_window(&rows);
            let opened = record_chat_links(&ui);
            clipboard.borrow_mut().clear();
            let from = slint::LogicalPosition::new(start, nick.y);
            let to = slint::LogicalPosition::new(start + 90., nick.y);
            ui.window()
                .dispatch_event(WindowEvent::PointerMoved { position: from });
            ui.window().dispatch_event(WindowEvent::PointerPressed {
                position: from,
                button: PointerEventButton::Left,
            });
            ui.window()
                .dispatch_event(WindowEvent::PointerMoved { position: to });
            ui.window().dispatch_event(WindowEvent::PointerReleased {
                position: to,
                button: PointerEventButton::Left,
            });
            settle_chat_row(&ui);
            assert!(
                opened.borrow().is_empty(),
                "a drag from the {label} opened a link: {:?}",
                opened.borrow()
            );
            // Control and C copy what the drag selected.
            let shortcut = Key::Control;
            ui.window().dispatch_event(WindowEvent::KeyPressed {
                text: shortcut.into(),
            });
            ui.window()
                .dispatch_event(WindowEvent::KeyPressed { text: "c".into() });
            ui.window()
                .dispatch_event(WindowEvent::KeyReleased { text: "c".into() });
            ui.window().dispatch_event(WindowEvent::KeyReleased {
                text: shortcut.into(),
            });
            let copied = clipboard.borrow().clone();
            assert!(
                !copied.is_empty() && text.contains(copied.as_str()),
                "a drag from the {label} did not select text: {copied:?}"
            );
        }
    })
    .join()
    .unwrap();
}

#[test]
fn chat_row_links_with_other_schemes_do_not_open() {
    std::thread::spawn(|| {
        set_manual_clock_platform();
        // The valid link keeps the overlay alive, so its click opens it.
        let text =
            "javascript:alert(1) https://example.org/ok file:///etc/passwd mailto:me@example.org";
        let rows = vec![RenderedMessage {
            text: text.to_string(),
            ..e2e_row(1, Some("Alice"), false, false)
        }];
        let nick = chat_row_nick_point(&rows);
        let ui = chat_row_window(&rows);
        let opened = record_chat_links(&ui);
        let hits = scan_chat_links(&ui, &opened, nick);
        let links: Vec<&str> = hits
            .iter()
            .flat_map(|(_, links)| links.iter().map(String::as_str))
            .collect();
        assert!(!links.is_empty(), "the valid link did not open");
        assert!(
            links.iter().all(|href| *href == "https://example.org/ok"),
            "a link with another scheme opened: {links:?}"
        );
    })
    .join()
    .unwrap();
}

#[test]
fn chat_row_links_use_the_link_color_of_the_theme() {
    std::thread::spawn(|| {
        set_manual_clock_platform();
        let count = |ui: &AppWindow, [r, g, b]: [u8; 3]| {
            ui.window()
                .take_snapshot()
                .unwrap()
                .as_bytes()
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|pixel| {
                    pixel[0].abs_diff(r) <= 12
                        && pixel[1].abs_diff(g) <= 12
                        && pixel[2].abs_diff(b) <= 12
                })
                .count()
        };
        for (theme, color) in [("dark", [0x8a, 0xb4, 0xf8]), ("light", [0x1a, 0x5f, 0xb4])] {
            let mut counts = Vec::new();
            for text in ["see https://example.org/a_b now", "see example now"] {
                let rows = vec![RenderedMessage {
                    text: text.to_string(),
                    ..e2e_row(1, Some("Alice"), false, false)
                }];
                let ui = chat_row_window(&rows);
                ui.set_theme(theme.into());
                show_chat_lines(&ui, chat_lines_model(&rows, theme == "dark"));
                counts.push(count(&ui, color));
            }
            assert!(
                counts[0] >= counts[1] + 20,
                "the link of a chat row has no link color in the {theme} theme: {counts:?}"
            );
        }
    })
    .join()
    .unwrap();
}

#[test]
fn chat_row_text_can_still_be_selected_and_copied() {
    std::thread::spawn(|| {
        use slint::platform::{
            software_renderer::*, Clipboard, Platform, PointerEventButton, WindowAdapter,
            WindowEvent,
        };
        struct Headless(Rc<RefCell<String>>);
        impl Platform for Headless {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
                Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
            }
            fn set_clipboard_text(&self, text: &str, clipboard: Clipboard) {
                if clipboard == Clipboard::DefaultClipboard {
                    *self.0.borrow_mut() = text.to_owned();
                }
            }
            fn clipboard_text(&self, _: Clipboard) -> Option<String> {
                Some(self.0.borrow().clone())
            }
        }
        let clipboard = Rc::new(RefCell::new(String::new()));
        slint::platform::set_platform(Box::new(Headless(clipboard.clone()))).unwrap();
        let rows = vec![e2e_row(1, Some("Alice"), false, false)];
        let nick = chat_row_nick_point(&rows);
        let ui = chat_row_window(&rows);
        // A click on the message text gives the text input the focus. The
        // text input is as wide as its text, so look for the click that
        // reaches it: a click on the time copies the time, and a click on
        // the nick copies nothing. Then select all and copy.
        let control = slint::platform::Key::Control;
        for x in (nick.x as i32 + 40..nick.x as i32 + 200).step_by(4) {
            clipboard.borrow_mut().clear();
            let position = slint::LogicalPosition::new(x as f32, nick.y);
            chat_row_click(&ui, position, PointerEventButton::Left);
            ui.window().dispatch_event(WindowEvent::KeyPressed {
                text: control.into(),
            });
            for key in ["a", "c"] {
                ui.window()
                    .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
                ui.window()
                    .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
            }
            ui.window().dispatch_event(WindowEvent::KeyReleased {
                text: control.into(),
            });
            if clipboard.borrow().as_str() == "row 1" {
                break;
            }
        }
        assert_eq!(
            clipboard.borrow().as_str(),
            "row 1",
            "no click on the text of the row copied its message"
        );
    })
    .join()
    .unwrap();
}

#[test]
fn chat_row_keyboard_and_mouse_selection_copy_only_the_selected_text() {
    std::thread::spawn(|| {
        use slint::platform::{
            software_renderer::*, Clipboard, Key, Platform, PointerEventButton, WindowAdapter,
            WindowEvent,
        };
        struct Headless(Rc<RefCell<String>>);
        impl Platform for Headless {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
                Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
            }
            fn set_clipboard_text(&self, text: &str, clipboard: Clipboard) {
                if clipboard == Clipboard::DefaultClipboard {
                    *self.0.borrow_mut() = text.to_owned();
                }
            }
            fn clipboard_text(&self, _: Clipboard) -> Option<String> {
                Some(self.0.borrow().clone())
            }
        }
        // Holds the modifier, taps the key, then lets both go.
        fn chord(ui: &AppWindow, modifier: Key, key: impl Into<slint::SharedString>) {
            let key = key.into();
            ui.window().dispatch_event(WindowEvent::KeyPressed {
                text: modifier.into(),
            });
            ui.window()
                .dispatch_event(WindowEvent::KeyPressed { text: key.clone() });
            ui.window()
                .dispatch_event(WindowEvent::KeyReleased { text: key });
            ui.window().dispatch_event(WindowEvent::KeyReleased {
                text: modifier.into(),
            });
        }
        fn tap(ui: &AppWindow, key: Key) {
            ui.window()
                .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
            ui.window()
                .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
        }
        let shortcut = Key::Control;
        let clipboard = Rc::new(RefCell::new(String::new()));
        slint::platform::set_platform(Box::new(Headless(clipboard.clone()))).unwrap();
        // A message in a channel, and the same message in an E2E query.
        for encrypted in [false, true] {
            let rows = vec![e2e_row(1, Some("Alice"), false, encrypted)];
            let nick = chat_row_nick_point(&rows);
            let ui = chat_row_window(&rows);
            let queries = Rc::new(std::cell::Cell::new(0));
            let record = queries.clone();
            ui.on_member_nickname_clicked(move |_, _, _| record.set(record.get() + 1));
            let links = Rc::new(std::cell::Cell::new(0));
            let record = links.clone();
            ui.on_chat_link_clicked(move |_| record.set(record.get() + 1));
            let xs = nick.x as i32 + 40..nick.x as i32 + 200;

            // Keyboard: click in the text, go to its start with the left
            // arrow, then Shift and the right arrow pick the first three
            // characters.
            for x in xs.clone().step_by(4) {
                clipboard.borrow_mut().clear();
                let position = slint::LogicalPosition::new(x as f32, nick.y);
                chat_row_click(&ui, position, PointerEventButton::Left);
                for _ in 0..8 {
                    tap(&ui, Key::LeftArrow);
                }
                for _ in 0..3 {
                    chord(&ui, Key::Shift, Key::RightArrow);
                }
                chord(&ui, shortcut, "c");
                if clipboard.borrow().as_str() == "row" {
                    break;
                }
            }
            assert_eq!(
                clipboard.borrow().as_str(),
                "row",
                "Shift and the arrow keys must select part of the text: encrypted={encrypted}"
            );

            // Mouse: a drag from a point of the text to past its end picks
            // the end of the text, without the time or the nick.
            let mut dragged = String::new();
            for x in xs.step_by(4) {
                clipboard.borrow_mut().clear();
                let start = slint::LogicalPosition::new(x as f32, nick.y);
                let end = slint::LogicalPosition::new(x as f32 + 300., nick.y);
                ui.window().dispatch_event(WindowEvent::PointerPressed {
                    position: start,
                    button: PointerEventButton::Left,
                });
                ui.window()
                    .dispatch_event(WindowEvent::PointerMoved { position: end });
                ui.window().dispatch_event(WindowEvent::PointerReleased {
                    position: end,
                    button: PointerEventButton::Left,
                });
                chord(&ui, shortcut, "c");
                let copied = clipboard.borrow().clone();
                if !copied.is_empty() && "row 1".ends_with(copied.as_str()) && copied != "row 1" {
                    dragged = copied;
                    break;
                }
            }
            assert!(
                !dragged.is_empty(),
                "a drag over part of the text must copy only that part: encrypted={encrypted}"
            );
            assert_eq!(queries.get(), 0, "a selection opened a nick action");
            assert_eq!(links.get(), 0, "a selection opened a link");
        }
    })
    .join()
    .unwrap();
}

#[test]
fn query_layout_fills_window_and_separator_can_be_dragged() {
    use slint::platform::{PointerEventButton, WindowEvent};
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.on_fit_column_widths(
        |window, sidebar, members, sidebar_min, members_min, reserved, sidebar_max| {
            let fitted = fit_columns(
                window,
                sidebar,
                members,
                sidebar_min,
                members_min,
                reserved,
                sidebar_max,
            );
            ColumnWidths {
                sidebar: fitted.sidebar,
                members: fitted.members,
            }
        },
    );
    ui.set_theme("dark".into());
    ui.set_screen("connected".into());
    ui.set_has_selected_channel(true);
    ui.set_current_query(true);
    ui.set_current_query_ready(true);
    ui.set_current_query_e2e_state("e2e-chat-clear".into());
    ui.set_shared_channels(
        Rc::new(slint::VecModel::from(vec!["#one".into(), "#two".into()])).into(),
    );
    ui.show().unwrap();
    let bounds = || {
        let snapshot = ui.window().take_snapshot().unwrap();
        let mut bounds = (u32::MAX, 0, u32::MAX, 0);
        for (i, pixel) in snapshot.as_bytes().as_chunks::<4>().0.iter().enumerate() {
            if pixel[..3] == [0x1f, 0x2f, 0x3a] {
                let (x, y) = (i as u32 % snapshot.width(), i as u32 / snapshot.width());
                bounds = (
                    bounds.0.min(x),
                    bounds.1.max(x),
                    bounds.2.min(y),
                    bounds.3.max(y),
                );
            }
        }
        assert_ne!(bounds.0, u32::MAX, "query banner must be visible");
        bounds
    };
    for width in [900, 1920] {
        ui.window()
            .set_size(slint::LogicalSize::new(width as f32, 1000.));
        let (left, right, top, bottom) = bounds();
        assert!(
            right - left > width - 756,
            "query did not fill the available width"
        );
        assert!(
            bottom - top < 160,
            "query banner consumed the transcript height"
        );
        let drag = |x: f32, delta: f32| {
            let position = slint::LogicalPosition::new(x, 700.);
            let button = PointerEventButton::Left;
            ui.window()
                .dispatch_event(WindowEvent::PointerPressed { position, button });
            let position = slint::LogicalPosition::new(x + delta, 700.);
            ui.window()
                .dispatch_event(WindowEvent::PointerMoved { position });
            ui.window().take_snapshot().unwrap();
            ui.window()
                .dispatch_event(WindowEvent::PointerReleased { position, button });
        };
        let separator = |edge: u32, left_side: bool| {
            let snapshot = ui.window().take_snapshot().unwrap();
            let pixels = snapshot.as_bytes();
            let mut xs: Box<dyn Iterator<Item = u32>> = if left_side {
                Box::new((0..edge).rev())
            } else {
                Box::new(edge + 1..snapshot.width())
            };
            xs.find(|x| {
                let offset = (700 * snapshot.width() + x) as usize * 4;
                pixels[offset..offset + 3] == [128, 128, 128]
            })
            .expect("rendered separator") as f32
        };
        drag(separator(left, true), 60.);
        let after_sidebar = bounds();
        assert!(
            after_sidebar.0 > left + 40,
            "sidebar separator did not move"
        );
        drag(separator(after_sidebar.1, false), -60.);
        let after_members = bounds();
        assert!(
            after_members.1 + 40 < after_sidebar.1,
            "member separator did not move"
        );
    }
    for (encrypted, state) in [
        (false, "e2e-chat-clear"),
        (true, "e2e-chat-active"),
        (true, "e2e-chat-keys"),
    ] {
        ui.set_current_query_e2e(encrypted);
        ui.set_current_query_e2e_can_start(true);
        ui.set_current_query_e2e_state(state.into());
        let (left, right, top, bottom) = bounds();
        assert!(
            right - left > 1100,
            "action row constrained query width: {state}"
        );
        assert!(
            bottom - top < 160,
            "action row expanded the notice: {state}"
        );
    }
}

#[test]
fn sidebar_separator_moves_with_a_long_channel_label() {
    use slint::platform::{PointerEventButton, WindowEvent};
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.on_fit_column_widths(
        |window, sidebar, members, sidebar_min, members_min, reserved, sidebar_max| {
            let fitted = fit_columns(
                window,
                sidebar,
                members,
                sidebar_min,
                members_min,
                reserved,
                sidebar_max,
            );
            ColumnWidths {
                sidebar: fitted.sidebar,
                members: fitted.members,
            }
        },
    );
    ui.set_theme("dark".into());
    ui.set_screen("connected".into());
    ui.set_has_selected_channel(true);
    ui.set_current_query(true);
    ui.set_current_query_ready(true);
    ui.set_current_query_e2e_state("e2e-chat-clear".into());
    let long_label = format!("#{}", "w".repeat(60));
    set_sidebar_probes(&ui, &[group_with_channels("test", &[long_label.as_str()])]);
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(900., 1000.));
    let banner_left = || {
        let snapshot = ui.window().take_snapshot().unwrap();
        snapshot
            .as_bytes()
            .as_chunks::<4>()
            .0
            .iter()
            .position(|pixel| pixel[..3] == [0x1f, 0x2f, 0x3a])
            .map(|i| i as u32 % snapshot.width())
            .expect("query banner must be visible")
    };
    let before = banner_left();
    let snapshot = ui.window().take_snapshot().unwrap();
    let pixels = snapshot.as_bytes();
    let separator = (0..before)
        .rev()
        .find(|x| {
            let offset = (700 * snapshot.width() + x) as usize * 4;
            pixels[offset..offset + 3] == [128, 128, 128]
        })
        .expect("rendered separator") as f32;
    let button = PointerEventButton::Left;
    let position = slint::LogicalPosition::new(separator, 700.);
    ui.window()
        .dispatch_event(WindowEvent::PointerPressed { position, button });
    // The sidebar opens fitted to the long label, so it can only shrink.
    let position = slint::LogicalPosition::new(separator - 60., 700.);
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position });
    ui.window().take_snapshot().unwrap();
    ui.window()
        .dispatch_event(WindowEvent::PointerReleased { position, button });
    assert!(
        banner_left() + 40 < before,
        "sidebar separator did not move"
    );
}

/// A connected window with a query open, so its banner marks the chat
/// column. The sidebar probes hold the rows of `labels`.
fn sidebar_width_window(labels: &[&str], width: f32) -> AppWindow {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.on_fit_column_widths(
        |window, sidebar, members, sidebar_min, members_min, reserved, sidebar_max| {
            let fitted = fit_columns(
                window,
                sidebar,
                members,
                sidebar_min,
                members_min,
                reserved,
                sidebar_max,
            );
            ColumnWidths {
                sidebar: fitted.sidebar,
                members: fitted.members,
            }
        },
    );
    ui.set_theme("dark".into());
    ui.set_screen("connected".into());
    ui.set_has_selected_channel(true);
    ui.set_current_query(true);
    ui.set_current_query_ready(true);
    ui.set_current_query_e2e_state("e2e-chat-clear".into());
    if !labels.is_empty() {
        set_sidebar_probes(&ui, &[group_with_channels("test", labels)]);
    }
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(width, 1000.));
    ui
}

/// Left and right pixel of the query banner, after the layout settles. The
/// left edge moves one pixel for each pixel of sidebar width.
fn chat_edges(ui: &AppWindow) -> (u32, u32) {
    let mut edges = (0, 0);
    for _ in 0..3 {
        slint::platform::update_timers_and_animations();
        let snapshot = ui.window().take_snapshot().unwrap();
        let mut left = u32::MAX;
        let mut right = 0;
        for (i, pixel) in snapshot.as_bytes().as_chunks::<4>().0.iter().enumerate() {
            if pixel[..3] == [0x1f, 0x2f, 0x3a] {
                let x = i as u32 % snapshot.width();
                left = left.min(x);
                right = right.max(x);
            }
        }
        assert_ne!(left, u32::MAX, "query banner must be visible");
        edges = (left, right);
    }
    edges
}

#[test]
fn sidebar_opens_fitted_to_a_row_wider_than_360() {
    let icons_only = chat_edges(&sidebar_width_window(&[], 1920.)).0;
    let wide_label = format!("#{}", "w".repeat(40));
    let fitted = chat_edges(&sidebar_width_window(&[wide_label.as_str()], 1920.)).0;
    // The icon-only sidebar is 120 wide: the fitted one passes 360 and
    // stays under the 720 cap.
    assert!(fitted > icons_only + 240, "row wider than 360 is cut");
    assert!(fitted < icons_only + 600, "row below the cap hit the cap");
}

#[test]
fn sidebar_width_stops_at_720_for_a_longer_row() {
    let icons_only = chat_edges(&sidebar_width_window(&[], 1920.)).0;
    let long_label = format!("#{}", "w".repeat(80));
    let longer_label = format!("#{}", "w".repeat(120));
    let (capped, _) = chat_edges(&sidebar_width_window(&[long_label.as_str()], 1920.));
    let (longer, _) = chat_edges(&sidebar_width_window(&[longer_label.as_str()], 1920.));
    // 720 minus the 120 of the icon-only sidebar.
    assert_eq!(capped, icons_only + 600);
    assert_eq!(longer, capped);
}

#[test]
fn sidebar_keeps_the_chat_inside_a_narrow_window() {
    let wide = chat_edges(&sidebar_width_window(&[], 1920.)).0;
    let long_label = format!("#{}", "w".repeat(80));
    let ui = sidebar_width_window(&[long_label.as_str()], 800.);
    let (left, right) = chat_edges(&ui);
    // The sidebar gave way: it is far from the 720 it needs.
    assert!(left < wide + 600, "sidebar kept its full width");
    assert!(right < 800, "chat left the window");
    assert!(right - left > 100, "chat lost its width");
    // The member column keeps room right of the chat.
    assert!(800 - right > 100, "member column left the window");
}

#[test]
fn sidebar_width_follows_new_and_refreshed_rows() {
    let ui = sidebar_width_window(&["#rust"], 1920.);
    let short = chat_edges(&ui).0;
    let medium_label = format!("#{}", "w".repeat(30));
    set_sidebar_probes(
        &ui,
        &[group_with_channels("test", &["#rust", &medium_label])],
    );
    let medium = chat_edges(&ui).0;
    assert!(
        medium > short + 100,
        "a new wider row did not widen the sidebar"
    );
    let wider_label = format!("#{}", "w".repeat(45));
    set_sidebar_probes(
        &ui,
        &[group_with_channels(
            "test",
            &["#rust", &medium_label, &wider_label],
        )],
    );
    let wider = chat_edges(&ui).0;
    assert!(
        wider > medium + 50,
        "a refreshed row did not widen the sidebar"
    );
    // Even the first short row widens the icon-only sidebar.
    let empty = chat_edges(&sidebar_width_window(&[], 1920.)).0;
    assert!(
        short > empty,
        "the first row did not widen the icon-only sidebar"
    );
}

#[test]
fn plain_query_e2e_actions_are_available_in_the_right_pane() {
    use slint::platform::{PointerEventButton, WindowEvent};
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.on_fit_column_widths(
        |window, sidebar, members, sidebar_min, members_min, reserved, sidebar_max| {
            let fitted = fit_columns(
                window,
                sidebar,
                members,
                sidebar_min,
                members_min,
                reserved,
                sidebar_max,
            );
            ColumnWidths {
                sidebar: fitted.sidebar,
                members: fitted.members,
            }
        },
    );
    ui.set_theme("dark".into());
    ui.set_screen("connected".into());
    ui.set_has_selected_channel(true);
    ui.set_current_query(true);
    ui.set_current_query_ready(true);
    ui.set_current_query_peer_nick("Alice".into());
    ui.set_window_source_network("test-network".into());
    ui.set_current_query_e2e_state("e2e-chat-clear".into());
    ui.set_current_query_e2e_can_start(true);

    let actions = Rc::new(std::cell::RefCell::new(Vec::new()));
    let recorded = actions.clone();
    ui.on_e2e_request_action(move |action, network, peer, request_id| {
        recorded.borrow_mut().push((
            action.to_string(),
            network.to_string(),
            peer.to_string(),
            request_id.to_string(),
        ));
    });

    ui.show().unwrap();
    for width in [900, 1920] {
        ui.set_current_query_e2e_has_locked(false);
        ui.set_current_query_e2e_request_state("".into());
        ui.set_current_query_e2e_request_id("".into());
        ui.set_current_query_e2e_can_start(true);
        ui.set_current_query_e2e_start_confirm_open(false);
        ui.window()
            .set_size(slint::LogicalSize::new(width as f32, 1000.));
        let snapshot = ui.window().take_snapshot().unwrap();
        let mut right = None;
        for (i, pixel) in snapshot.as_bytes().as_chunks::<4>().0.iter().enumerate() {
            if pixel[..3] == [0x1f, 0x2f, 0x3a] {
                let x = i as u32 % snapshot.width();
                right = Some(right.map_or(x, |edge: u32| edge.max(x)));
            }
        }
        let right = right.expect("plain query E2E status banner must be visible");
        let pixels = snapshot.as_bytes();
        let divider = (right + 1..snapshot.width())
            .find(|&x| {
                let offset = (700 * snapshot.width() + x) as usize * 4;
                pixels[offset..offset + 3] == [128, 128, 128]
            })
            .expect("query side-pane divider must be visible");
        let click = || {
            let position = slint::LogicalPosition::new((divider + 28) as f32, 32.);
            for event in [
                WindowEvent::PointerPressed {
                    position,
                    button: PointerEventButton::Left,
                },
                WindowEvent::PointerReleased {
                    position,
                    button: PointerEventButton::Left,
                },
            ] {
                ui.window().dispatch_event(event);
            }
        };

        ui.set_current_query_e2e_has_locked(false);
        ui.set_current_query_e2e_request_state("".into());
        ui.set_current_query_e2e_can_start(true);
        ui.set_current_query_e2e_start_confirm_open(false);
        ui.window().take_snapshot().unwrap();
        click();
        assert!(
            ui.get_current_query_e2e_start_confirm_open(),
            "Start encrypted chat must open its existing confirmation in a {width}px window"
        );

        ui.set_current_query_e2e_start_confirm_open(false);
        ui.set_current_query_e2e_can_start(false);
        ui.window().take_snapshot().unwrap();
        click();
        assert!(
            ui.get_current_query_e2e_start_confirm_open(),
            "Start encrypted chat must stay available when local start is false in a {width}px window"
        );

        ui.set_current_query_e2e_start_confirm_open(false);
        ui.set_current_query_e2e_has_locked(true);
        ui.window().take_snapshot().unwrap();
        click();
        assert_eq!(
            actions.borrow().last(),
            Some(&(
                "open".into(),
                "test-network".into(),
                "Alice".into(),
                "".into()
            )),
            "Open encrypted chat must use the selected peer and network"
        );

        ui.set_current_query_e2e_has_locked(false);
        ui.set_current_query_e2e_request_state("accepted".into());
        ui.set_current_query_e2e_request_id("42".into());
        ui.window().take_snapshot().unwrap();
        click();
        assert_eq!(
            actions.borrow().last(),
            Some(&(
                "open".into(),
                "test-network".into(),
                "Alice".into(),
                "42".into()
            )),
            "An accepted request must open its encrypted query"
        );

        let action_count = actions.borrow().len();
        ui.set_current_query_e2e_request_state("outgoing".into());
        ui.set_current_query_e2e_can_start(true);
        ui.set_current_query_e2e_start_confirm_open(false);
        ui.window().take_snapshot().unwrap();
        click();
        assert_eq!(
            actions.borrow().len(),
            action_count,
            "A pending request must not create another E2E action"
        );
        assert!(
            !ui.get_current_query_e2e_start_confirm_open(),
            "A pending request must not open the start confirmation"
        );
    }
}

pub(crate) fn set_headless_software_platform() {
    std::thread_local! {
        static SETUP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    SETUP.with(|setup| {
        if setup.get() {
            return;
        }
        use slint::platform::{software_renderer::*, Platform, WindowAdapter};
        struct Headless;
        impl Platform for Headless {
            fn create_window_adapter(
                &self,
            ) -> Result<std::rc::Rc<dyn WindowAdapter>, slint::PlatformError> {
                Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
            }
        }
        slint::platform::set_platform(Box::new(Headless)).unwrap();
        setup.set(true);
    });
}
#[test]
fn directory_topic_plain_text_activates_row_and_focused_link_is_distinct() {
    let topic = "before https://example.org/a middle https://example.org/b after";
    let text_color = slint::Color::from_rgb_u8(64, 96, 128);
    let markdown = topic_markdown_with_state(topic, 1, Some(text_color), true);

    assert_eq!(markdown.matches(DIRECTORY_ROW_ACTION_HREF).count(), 3);
    assert!(markdown.contains(
        "<font color=\"#406080\">[before&#32;\u{2060}](<cordiale-internal:activate-directory-row>)</font>"
    ));
    assert!(markdown.contains("](<https://example.org/a>)"));
    let focused_link_start = markdown.find("<u>**[").expect("focused link marker");
    assert!(markdown[focused_link_start..].contains("](<https://example.org/b>)**</u>"));
    assert!(slint::StyledText::from_markdown(&markdown).is_ok());

    let no_link_topic = "plain topic text";
    let no_link_markdown = topic_markdown_with_state(no_link_topic, -1, Some(text_color), true);
    assert_eq!(
        no_link_markdown.matches(DIRECTORY_ROW_ACTION_HREF).count(),
        1
    );
    assert!(slint::StyledText::from_markdown(&no_link_markdown).is_ok());

    let normal_chat_markdown = topic_markdown_with_state(topic, 1, Some(text_color), false);
    assert!(!normal_chat_markdown.contains(DIRECTORY_ROW_ACTION_HREF));
    assert!(normal_chat_markdown.contains("<u>**["));
    assert!(normal_chat_markdown.contains("](<https://example.org/b>)**</u>"));
}

#[test]
fn topic_links_preserve_visual_order_and_keyboard_actions() {
    use slint::platform::WindowEvent;
    set_headless_software_platform();
    let row = AppWindow::new().unwrap();
    row.set_screen("connected".into());
    row.set_has_selected_channel(true);
    row.set_directory_network("test".into());
    let topic = "plain https://example.org/a https://example.org/b tail";
    row.on_format_topic(
        |topic, focused_link_index, text_color, activate_row_on_plain_click| {
            topic_styled_text_with_state(
                &topic,
                focused_link_index,
                text_color,
                activate_row_on_plain_click,
            )
        },
    );
    row.on_format_topic_links(|topic| {
        Rc::new(slint::VecModel::from(topic_link_targets(&topic))).into()
    });
    let opened = Rc::new(RefCell::new(Vec::new()));
    let activated = Rc::new(std::cell::Cell::new(0));
    let focused_links = Rc::new(RefCell::new(Vec::new()));
    let record = opened.clone();
    row.on_topic_link_clicked(move |href| record.borrow_mut().push(href.to_string()));
    let count = activated.clone();
    row.on_directory_channel_activated(move |_| count.set(count.get() + 1));
    let focus_record = focused_links.clone();
    row.on_topic_link_focus_changed(move |index| {
        if index >= 0 {
            focus_record.borrow_mut().push(index as usize);
        }
    });
    row.show().unwrap();
    let click = |x, y| {
        let position = slint::LogicalPosition::new(x, y);
        let button = slint::platform::PointerEventButton::Left;
        row.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        row.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
    };
    for (directory, width, prefix) in [
        (true, 1200, ""),
        (false, 1200, ""),
        (true, 800, "    "),
        (false, 800, "    "),
        (true, 800, "\t"),
        (false, 800, "\t"),
    ] {
        let topic = format!("{prefix}{topic}");
        row.set_current_topic(topic.as_str().into());
        row.set_directory_rows(
            Rc::new(slint::VecModel::from(vec![DirectoryRow {
                name: "#test".into(),
                topic: topic.as_str().into(),
                users: "2".into(),
                featured: false,
                joined: false,
            }]))
            .into(),
        );
        row.window()
            .set_size(slint::LogicalSize::new(width as f32, 800.));
        row.set_directory_open(directory);
        opened.borrow_mut().clear();
        let mut first_link = None;
        let mut link_ranges = std::collections::HashMap::<String, (f32, f32)>::new();
        let start_y = if directory { 150 } else { 16 };
        for y in (start_y..400).step_by(8) {
            for x in (180..width - 16).step_by(8) {
                let before = opened.borrow().len();
                let row_before = activated.get();
                click(x as f32, y as f32);
                assert_eq!(row.get_directory_open(), directory);
                if opened.borrow().len() > before {
                    assert_eq!(activated.get(), row_before, "link click activated the row");
                    first_link.get_or_insert((x as f32, y as f32));
                    let href = opened.borrow().last().unwrap().clone();
                    let range = link_ranges.entry(href).or_insert((x as f32, x as f32));
                    range.0 = range.0.min(x as f32);
                    range.1 = range.1.max(x as f32);
                }
            }
            if first_link.is_some_and(|(_, link_y)| y as f32 > link_y + 24.) {
                break;
            }
        }
        assert!(
            opened
                .borrow()
                .iter()
                .any(|href| href == "https://example.org/a"),
            "directory={directory}"
        );
        assert!(opened
            .borrow()
            .iter()
            .any(|href| href == "https://example.org/b"));
        if width == 1200 && prefix.is_empty() {
            let first = link_ranges.get("https://example.org/a").unwrap();
            let second = link_ranges.get("https://example.org/b").unwrap();
            assert!(
                first.1 < second.0,
                "LTR link order changed in directory={directory}: {first:?}, {second:?}"
            );
        }
        if directory && width == 1200 && prefix.is_empty() {
            let first_url_x = link_ranges
                .get("https://example.org/a")
                .expect("first link bounds")
                .0;
            let topic_line_y = first_link.expect("first link position").1;
            let activation_before = activated.get();
            let opened_before = opened.borrow().len();
            let search_start = (first_url_x - 72.0).max(180.0) as i32;
            let search_end = (first_url_x - 8.0).max(search_start as f32) as i32;
            for x in (search_start..search_end).step_by(4) {
                click(x as f32, topic_line_y);
                if activated.get() > activation_before {
                    break;
                }
            }
            assert_eq!(
                activated.get(),
                activation_before + 1,
                "plain topic text did not activate directory={directory}"
            );
            assert_eq!(opened.borrow().len(), opened_before);

            row.set_directory_rows(
                Rc::new(slint::VecModel::from(vec![DirectoryRow {
                    name: "#plain".into(),
                    topic: "plain topic text without links".into(),
                    users: "2".into(),
                    featured: false,
                    joined: false,
                }]))
                .into(),
            );
            let activation_before = activated.get();
            for x in 180..width - 16 {
                click(x as f32, topic_line_y);
                if activated.get() > activation_before {
                    break;
                }
            }
            assert_eq!(
                activated.get(),
                activation_before + 1,
                "plain topic without URLs did not activate the directory row"
            );
            row.set_directory_rows(
                Rc::new(slint::VecModel::from(vec![DirectoryRow {
                    name: "#test".into(),
                    topic: topic.as_str().into(),
                    users: "2".into(),
                    featured: false,
                    joined: false,
                }]))
                .into(),
            );
        }
        let (x, y) = first_link.unwrap();
        let activation_before = activated.get();
        let links_before = opened.borrow().len();
        click(x, y);
        assert_eq!(opened.borrow().len(), links_before + 1);
        assert_eq!(activated.get(), activation_before);
        if directory && width == 1200 {
            let mut channel_name = None;
            // Search the list area only. Scanning from the top can click the
            // directory's Close button and hide the row before we reach it.
            for row_y in (120..240).step_by(8) {
                for row_x in (180..width - 16).step_by(8) {
                    let row_before = activated.get();
                    click(row_x as f32, row_y as f32);
                    if activated.get() > row_before {
                        channel_name = Some((row_x as f32, row_y as f32));
                        break;
                    }
                }
                if channel_name.is_some() {
                    break;
                }
            }
            let (name_x, name_y) = channel_name.expect("channel row action remains clickable");
            let activation_before = activated.get();
            let links_before = opened.borrow().len();
            click(name_x, name_y);
            assert_eq!(activated.get(), activation_before + 1);
            row.window().dispatch_event(WindowEvent::KeyPressed {
                text: slint::platform::Key::Return.into(),
            });
            assert_eq!(activated.get(), activation_before + 2);
            assert_eq!(opened.borrow().len(), links_before);
        }
    }

    // Markdown must preserve entity-like ampersands and literal backslashes
    // in validated URLs. Mouse clicks in both topic views must open that URL.
    for topic in [
        "https://example.org/?a=1&copy;=2",
        r"https://example.org/?q=\*",
    ] {
        let target = topic_link_targets(topic)
            .first()
            .expect("validated URL target")
            .to_string();
        assert_eq!(target, topic);
        for directory in [true, false] {
            row.set_current_topic(topic.into());
            row.set_directory_rows(
                Rc::new(slint::VecModel::from(vec![DirectoryRow {
                    name: "#encoded-url".into(),
                    topic: topic.into(),
                    users: "2".into(),
                    featured: false,
                    joined: false,
                }]))
                .into(),
            );
            row.window().set_size(slint::LogicalSize::new(1200., 800.));
            row.set_directory_open(directory);
            opened.borrow_mut().clear();
            let start_y = if directory { 150 } else { 16 };
            let mut clicked = false;
            for y in (start_y..320).step_by(8) {
                for x in (180..1184).step_by(8) {
                    let before = opened.borrow().len();
                    let row_before = activated.get();
                    click(x as f32, y as f32);
                    if opened.borrow().len() > before {
                        assert_eq!(activated.get(), row_before);
                        assert_eq!(opened.borrow().last().unwrap(), &target);
                        clicked = true;
                        break;
                    }
                }
                if clicked {
                    break;
                }
            }
            assert!(
                clicked,
                "URL with Markdown-sensitive query was not clickable; directory={directory}"
            );
        }
    }

    // Repeated URLs still create separate keyboard stops. The sequence A/B/A
    // must reach indices 0, 1 and 2 in order, even though A occurs twice.
    let repeated_topic = "https://example.org/a https://example.org/b https://example.org/a";
    let repeated_targets = topic_link_targets(repeated_topic)
        .iter()
        .map(|href| href.to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        repeated_targets,
        vec![
            "https://example.org/a".to_string(),
            "https://example.org/b".to_string(),
            "https://example.org/a".to_string()
        ]
    );
    row.set_current_topic(repeated_topic.into());
    row.set_directory_rows(
        Rc::new(slint::VecModel::from(vec![DirectoryRow {
            name: "#duplicates".into(),
            topic: repeated_topic.into(),
            users: "2".into(),
            featured: false,
            joined: false,
        }]))
        .into(),
    );
    row.set_directory_open(false);
    focused_links.borrow_mut().clear();
    opened.borrow_mut().clear();
    for _ in 0..256 {
        let focus_count = focused_links.borrow().len();
        row.window().dispatch_event(WindowEvent::KeyPressed {
            text: slint::platform::Key::Tab.into(),
        });
        let focused_index = focused_links.borrow().get(focus_count).copied();
        if let Some(index) = focused_index {
            let key = if index == 1 {
                " ".into()
            } else {
                slint::platform::Key::Return.into()
            };
            row.window()
                .dispatch_event(WindowEvent::KeyPressed { text: key });
            if focused_links
                .borrow()
                .windows(3)
                .any(|indices| indices == [0, 1, 2])
            {
                break;
            }
        }
    }
    assert!(focused_links
        .borrow()
        .windows(3)
        .any(|indices| indices == [0, 1, 2]));
    let observed_links = focused_links
        .borrow()
        .iter()
        .map(|index| repeated_targets[*index].clone())
        .collect::<Vec<_>>();
    assert_eq!(opened.borrow().as_slice(), observed_links.as_slice());

    // These positions come from clicks against the rendered anchors. The
    // first URL in each RTL paragraph must appear to the right of the second
    // URL, in both topic views; a joined-string check cannot detect this bug.
    for (script, rtl_topic) in [
        (
            "Hebrew",
            "שלום,  https://example.org/a! עולם:  https://example.org/b? סוף.",
        ),
        (
            "Arabic",
            "مرحبا،  https://example.org/a! عالم:  https://example.org/b? نهاية.",
        ),
    ] {
        for directory in [true, false] {
            row.set_current_topic(rtl_topic.into());
            row.set_directory_rows(
                Rc::new(slint::VecModel::from(vec![DirectoryRow {
                    name: "#rtl".into(),
                    topic: rtl_topic.into(),
                    users: "2".into(),
                    featured: false,
                    joined: false,
                }]))
                .into(),
            );
            row.window().set_size(slint::LogicalSize::new(1200., 800.));
            row.set_directory_open(directory);
            opened.borrow_mut().clear();
            let mut link_ranges = std::collections::HashMap::<String, (f32, f32)>::new();
            let mut first_link = None;
            let row_y = if directory { 150 } else { 16 };
            for y in (row_y..400).step_by(8) {
                for x in (180..1184).step_by(8) {
                    let before = opened.borrow().len();
                    let row_before = activated.get();
                    click(x as f32, y as f32);
                    if opened.borrow().len() > before {
                        assert_eq!(
                            activated.get(),
                            row_before,
                            "{script} RTL link click activated the row"
                        );
                        first_link.get_or_insert((x as f32, y as f32));
                        let href = opened.borrow().last().unwrap().clone();
                        let range = link_ranges.entry(href).or_insert((x as f32, x as f32));
                        range.0 = range.0.min(x as f32);
                        range.1 = range.1.max(x as f32);
                    }
                }
                if first_link.is_some_and(|(_, link_y)| y as f32 > link_y + 24.) {
                    break;
                }
            }
            let first = link_ranges.get("https://example.org/a").unwrap_or_else(|| {
                panic!("first {script} RTL link was not rendered; directory={directory}")
            });
            let second = link_ranges.get("https://example.org/b").unwrap_or_else(|| {
                panic!("second {script} RTL link was not rendered; directory={directory}")
            });
            assert!(
                first.0 > second.1,
                "{script} RTL link order is wrong in directory={directory}: {first:?}, {second:?}"
            );
        }
    }

    fn marker_x_bounds(
        pixels: &[u8],
        width: usize,
        matches: fn(u8, u8, u8) -> bool,
    ) -> Option<(usize, usize)> {
        let mut bounds: Option<(usize, usize)> = None;
        for (index, pixel) in pixels.as_chunks::<4>().0.iter().enumerate() {
            if matches(pixel[0], pixel[1], pixel[2]) {
                let x = index % width;
                let span = bounds.get_or_insert((x, x));
                span.0 = span.0.min(x);
                span.1 = span.1.max(x);
            }
        }
        bounds
    }

    // Use color only as a test marker. The topic has no URL, so this checks
    // the rendered word order of plain Hebrew and Arabic text directly.
    for (script, first_word, second_word) in [("Hebrew", "אבגד", "שלום"), ("Arabic", "سلام", "عالم")]
    {
        let topic = format!("{first_word} {second_word}");
        assert!(topic_link_targets(&topic).is_empty());
        let styled = slint::StyledText::from_markdown(&format!(
            "<font color=\"#ff00ff\">{first_word}</font> <font color=\"#00ffff\">{second_word}</font>"
        ))
        .expect("test marker text");
        row.on_format_topic(move |_, _, _, _| styled.clone());

        for directory in [true, false] {
            row.set_current_topic(topic.as_str().into());
            row.set_directory_rows(
                Rc::new(slint::VecModel::from(vec![DirectoryRow {
                    name: "#rtl-plain".into(),
                    topic: topic.as_str().into(),
                    users: "2".into(),
                    featured: false,
                    joined: false,
                }]))
                .into(),
            );
            row.window().set_size(slint::LogicalSize::new(1200., 800.));
            row.set_directory_open(directory);

            let snapshot = row
                .window()
                .take_snapshot()
                .expect("rendered topic snapshot");
            let width = snapshot.width() as usize;
            let pixels = snapshot.as_bytes();
            let first_word_bounds = marker_x_bounds(pixels, width, |r, g, b| {
                r > 96 && b > 96 && g < r / 2 && g < b / 2
            })
            .unwrap_or_else(|| panic!("first {script} word was not rendered"));
            let second_word_bounds = marker_x_bounds(pixels, width, |r, g, b| {
                g > 96 && b > 96 && r < g / 2 && r < b / 2
            })
            .unwrap_or_else(|| panic!("second {script} word was not rendered"));
            assert!(
                first_word_bounds.0 > second_word_bounds.1,
                "plain {script} word order is wrong in directory={directory}: {first_word_bounds:?}, {second_word_bounds:?}"
            );
        }
    }
}

#[test]
fn software_renderer_preserves_topics_and_compact_button_hit_areas() {
    use slint::platform::WindowEvent;
    set_headless_software_platform();
    let row = AppWindow::new().unwrap();
    row.set_screen("connected".into());
    row.set_has_selected_channel(true);
    row.set_directory_network("test".into());
    let topic = "plain https://example.org/a https://example.org/b tail";
    row.on_format_topic(
        |topic, focused_link_index, text_color, activate_row_on_plain_click| {
            topic_styled_text_with_state(
                &topic,
                focused_link_index,
                text_color,
                activate_row_on_plain_click,
            )
        },
    );
    row.on_format_topic_links(|topic| {
        Rc::new(slint::VecModel::from(topic_link_targets(&topic))).into()
    });
    let opened = Rc::new(RefCell::new(Vec::new()));
    let activated = Rc::new(std::cell::Cell::new(0));
    let focused_links = Rc::new(RefCell::new(Vec::new()));
    let record = opened.clone();
    row.on_topic_link_clicked(move |href| record.borrow_mut().push(href.to_string()));
    let count = activated.clone();
    row.on_directory_channel_activated(move |_| count.set(count.get() + 1));
    let focus_record = focused_links.clone();
    row.on_topic_link_focus_changed(move |index| {
        if index >= 0 {
            focus_record.borrow_mut().push(index as usize);
        }
    });
    row.show().unwrap();
    let click = |x, y| {
        let position = slint::LogicalPosition::new(x, y);
        let button = slint::platform::PointerEventButton::Left;
        row.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        row.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
    };
    let focus_link = |expected: usize| {
        for _ in 0..256 {
            let focus_count = focused_links.borrow().len();
            row.window().dispatch_event(WindowEvent::KeyPressed {
                text: slint::platform::Key::Tab.into(),
            });
            if focused_links.borrow().get(focus_count).copied() == Some(expected) {
                return;
            }
        }
        panic!("topic link {expected} did not receive keyboard focus");
    };
    for (directory, width, prefix) in [
        (true, 1200, ""),
        (false, 1200, ""),
        (true, 800, "    "),
        (false, 800, "    "),
        (true, 800, "\t"),
        (false, 800, "\t"),
    ] {
        let topic = format!("{prefix}{topic}");
        row.set_current_topic(topic.as_str().into());
        row.set_directory_rows(
            Rc::new(slint::VecModel::from(vec![DirectoryRow {
                name: "#test".into(),
                topic: topic.into(),
                users: "2".into(),
                featured: false,
                joined: false,
            }]))
            .into(),
        );
        row.window()
            .set_size(slint::LogicalSize::new(width as f32, 800.));
        row.set_directory_open(directory);
        opened.borrow_mut().clear();
        let mut first_link = None;
        let mut plain_x: Option<f32> = None;
        let start_y = if directory { 150 } else { 16 };
        for y in (start_y..400).step_by(8) {
            for x in (180..width - 16).step_by(8) {
                let before = opened.borrow().len();
                let row_before = activated.get();
                click(x as f32, y as f32);
                assert_eq!(row.get_directory_open(), directory);
                if opened.borrow().len() > before {
                    assert_eq!(activated.get(), row_before, "link click activated the row");
                    first_link.get_or_insert((x as f32, y as f32));
                } else if activated.get() > row_before {
                    plain_x = Some(plain_x.map_or(x as f32, |left| left.min(x as f32)));
                }
            }
            if first_link.is_some_and(|(_, link_y)| y as f32 > link_y + 24.) {
                break;
            }
        }
        assert!(
            opened
                .borrow()
                .iter()
                .any(|href| href == "https://example.org/a"),
            "directory={directory}"
        );
        assert!(opened
            .borrow()
            .iter()
            .any(|href| href == "https://example.org/b"));
        let (x, y) = first_link.unwrap();
        click(x, y);
        let before = activated.get();
        let links_before = opened.borrow().len();
        focus_link(0);
        for text in [slint::platform::Key::Return.into(), " ".into()] {
            row.window()
                .dispatch_event(WindowEvent::KeyPressed { text });
            assert_eq!(opened.borrow().last().unwrap(), "https://example.org/a");
        }
        assert_eq!(opened.borrow().len(), links_before + 2);
        focus_link(1);
        row.window().dispatch_event(WindowEvent::KeyPressed {
            text: slint::platform::Key::Return.into(),
        });
        assert_eq!(opened.borrow().len(), links_before + 3);
        assert_eq!(opened.borrow().last().unwrap(), "https://example.org/b");
        assert_eq!(activated.get(), before);
        if directory {
            let links_before = opened.borrow().len();
            click(plain_x.unwrap() + 12., y);
            assert_eq!(
                activated.get(),
                before + 1,
                "ordinary topic text must activate the row"
            );
            row.window().dispatch_event(WindowEvent::KeyPressed {
                text: slint::platform::Key::Return.into(),
            });
            assert_eq!(activated.get(), before + 2);
            assert_eq!(opened.borrow().len(), links_before);
        }
    }

    // A tall Settings card must not stretch its Admin navigation or actions.
    row.set_screen("settings".into());
    row.set_is_admin(true);
    row.set_settings_section("admin".into());
    row.set_admin_section("sessions".into());
    row.window().set_size(slint::LogicalSize::new(1200., 1200.));
    let mut users_x = None;
    'find_users: for y in (0..220).step_by(4) {
        for x in (250..800).step_by(4) {
            row.set_admin_section("sessions".into());
            click(x as f32, y as f32);
            if row.get_admin_section() == "users" {
                users_x = Some(x);
                break 'find_users;
            }
        }
    }
    let users_x = users_x.expect("the Admin Users button is clickable");
    let mut user_hits = Vec::new();
    for y in (0..1200).step_by(4) {
        row.set_admin_section("sessions".into());
        click(users_x as f32, y as f32);
        if row.get_admin_section() == "users" {
            user_hits.push(y);
        }
    }
    assert!(!user_hits.is_empty(), "Admin Users remains clickable");
    assert!(
        user_hits.last().unwrap() - user_hits.first().unwrap() <= 48,
        "the Admin navigation button must keep its compact hit area: {user_hits:?}"
    );

    let refreshes = Rc::new(std::cell::Cell::new(0));
    let refresh_count = refreshes.clone();
    row.on_admin_refresh_requested(move || refresh_count.set(refresh_count.get() + 1));
    let mut refresh_x = None;
    'find_refresh: for y in (0..400).step_by(4) {
        for x in (250..800).step_by(4) {
            let before = refreshes.get();
            click(x as f32, y as f32);
            if refreshes.get() > before {
                refresh_x = Some(x);
                break 'find_refresh;
            }
        }
    }
    let refresh_x = refresh_x.expect("the Admin Refresh button is clickable");
    let mut refresh_hits = Vec::new();
    for y in (0..1200).step_by(4) {
        let before = refreshes.get();
        click(refresh_x as f32, y as f32);
        if refreshes.get() > before {
            refresh_hits.push(y);
        }
    }
    assert!(!refresh_hits.is_empty(), "Admin Refresh remains clickable");
    assert!(
        refresh_hits.last().unwrap() - refresh_hits.first().unwrap() <= 48,
        "the Admin action button must keep its compact hit area: {refresh_hits:?}"
    );

    // A long station name makes the Radio row tall, but its Delete button stays compact.
    row.set_settings_section("radio".into());
    row.set_radio_custom_stations(
        Rc::new(slint::VecModel::from(vec![CustomRadioRow {
            name: "Long station details ".repeat(40).into(),
            url: "https://radio.example/live".into(),
            codec_index: 0,
            codec_label: "MP3".into(),
        }]))
        .into(),
    );
    let deletes = Rc::new(std::cell::Cell::new(0));
    let delete_count = deletes.clone();
    row.on_radio_station_delete(move |_| delete_count.set(delete_count.get() + 1));
    let mut delete_x = None;
    'find_delete: for y in (0..600).step_by(8) {
        for x in (400..1200).step_by(8) {
            let before = deletes.get();
            click(x as f32, y as f32);
            if deletes.get() > before {
                delete_x = Some(x);
                break 'find_delete;
            }
        }
    }
    let delete_x = delete_x.expect("the Radio Delete button is clickable");
    let mut delete_hits = Vec::new();
    for y in (0..1200).step_by(4) {
        let before = deletes.get();
        click(delete_x as f32, y as f32);
        if deletes.get() > before {
            delete_hits.push(y);
        }
    }
    assert!(!delete_hits.is_empty(), "Radio Delete remains clickable");
    assert!(
        delete_hits.last().unwrap() - delete_hits.first().unwrap() <= 48,
        "a wrapped Radio detail must not stretch its action button: {delete_hits:?}"
    );

    // The media header keeps its compact height in every loading and error state.
    row.set_screen("connected".into());
    row.set_media_error("A detailed media failure message ".repeat(40).into());
    row.set_media_text("Media text line ".repeat(100).into());
    row.window().set_size(slint::LogicalSize::new(1200., 1200.));
    for kind in ["loading", "image", "text", "gone", "failed"] {
        row.set_media_kind(kind.into());
        let mut close_x = None;
        for x in (100..1100).step_by(4) {
            row.set_media_open(true);
            click(x as f32, 48.);
            if !row.get_media_open() {
                close_x = Some(x);
                break;
            }
        }
        let close_x = close_x.expect("the media Close button is clickable");
        let mut close_hits = Vec::new();
        for y in (0..1200).step_by(4) {
            row.set_media_open(true);
            click(close_x as f32, y as f32);
            if !row.get_media_open() {
                close_hits.push(y);
            }
        }
        assert!(
            !close_hits.is_empty(),
            "media Close remains clickable in {kind}"
        );
        assert!(
            close_hits.last().unwrap() - close_hits.first().unwrap() <= 48,
            "media buttons must keep their compact hit area in {kind}: {close_hits:?}"
        );
    }
    row.set_media_open(false);

    // Check actual layout from the rendered links:
    // Slint can exclude trailing spaces from a text span before a link.
    for directory in [false, true] {
        row.set_directory_open(directory);
        row.window().set_size(slint::LogicalSize::new(1200., 800.));
        let mut positions = Vec::new();
        for spaces in [1, 2, 4] {
            let topic = format!("word{}https://example.org/a", " ".repeat(spaces));

            row.set_current_topic(topic.as_str().into());
            row.set_directory_rows(
                Rc::new(slint::VecModel::from(vec![DirectoryRow {
                    name: "#test".into(),
                    topic: topic.into(),
                    users: "2".into(),
                    featured: false,
                    joined: false,
                }]))
                .into(),
            );
            let mut first = None;
            'scan: for y in (if directory { 150 } else { 16 }..400).step_by(4) {
                for x in 180..1184 {
                    opened.borrow_mut().clear();
                    click(x as f32, y as f32);
                    if !opened.borrow().is_empty() {
                        first = Some(x);
                        break 'scan;
                    }
                }
            }
            positions.push(first.expect("topic link must remain clickable"));
        }
        assert!(
            positions[1] > positions[0],
            "one space lost: {positions:?}, directory={directory}"
        );
        assert!(
            positions[2] > positions[1],
            "repeated spaces lost: {positions:?}, directory={directory}"
        );
    }
}

#[test]
fn closing_the_media_viewer_keeps_the_chat_scroll_and_draft() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.window().set_size(slint::LogicalSize::new(1200., 800.));
    ui.set_screen("connected".into());
    ui.set_current_channel_label("#rust".into());
    ui.set_compose_text("a draft that is not sent yet".into());
    ui.set_chat_scroll_y(-420.0);
    ui.set_chat_follow_bottom(false);
    // The pane may clamp what was set; the viewer must not change the result.
    let scroll = ui.get_chat_scroll_y();
    let follow = ui.get_chat_follow_bottom();
    for kind in ["loading", "image", "failed"] {
        ui.set_media_kind(kind.into());
        ui.set_media_open(true);
        // The chat is still in place behind the popup.
        assert_eq!(ui.get_current_channel_label().as_str(), "#rust");
        assert_eq!(
            ui.get_compose_text().as_str(),
            "a draft that is not sent yet"
        );
        ui.set_media_open(false);
        assert_eq!(ui.get_screen().as_str(), "connected");
        assert_eq!(ui.get_current_channel_label().as_str(), "#rust");
        assert_eq!(
            ui.get_compose_text().as_str(),
            "a draft that is not sent yet"
        );
        assert_eq!(ui.get_chat_scroll_y(), scroll);
        assert_eq!(ui.get_chat_follow_bottom(), follow);
    }
}

#[test]
fn theme_backgrounds_resolve_like_cicchetto() {
    use cordiale_core::rest::ThemeBackgroundWire;
    let builtin = ThemeBackgroundWire {
        builtin: Some("aurora".to_string()),
        image_id: Some("01hzzzzzzzzzzzzzzzzzzzzzzz".to_string()),
        size: Some("repeat".to_string()),
        opacity: serde_json::Number::from_f64(0.35),
    };
    assert_eq!(
        theme_background(Some(&builtin)),
        Some(ThemeBackground {
            path: "/backgrounds/aurora.webp".to_string(),
            tile: true,
            opacity: 35,
        })
    );
    let upload = ThemeBackgroundWire {
        image_id: Some("01habc".to_string()),
        ..ThemeBackgroundWire::default()
    };
    let resolved = theme_background(Some(&upload)).expect("an upload");
    assert_eq!(resolved.path, "/uploads/01habc");
    assert!(!resolved.tile);
    assert_eq!(resolved.opacity, 100);
    let unsafe_key = ThemeBackgroundWire {
        builtin: Some("../etc".to_string()),
        ..ThemeBackgroundWire::default()
    };
    assert_eq!(theme_background(Some(&unsafe_key)), None);
    assert_eq!(theme_background(None), None);
}

#[test]
fn avatar_extension_follows_the_content_type() {
    assert_eq!(avatar_extension(Some("image/png")), Some("png"));
    assert_eq!(
        avatar_extension(Some("image/jpeg; charset=binary")),
        Some("jpg")
    );
    assert_eq!(avatar_extension(Some("image/webp")), Some("webp"));
    assert_eq!(avatar_extension(Some("image/gif")), Some("gif"));
    assert_eq!(avatar_extension(Some("image/svg+xml")), None);
    assert_eq!(avatar_extension(None), None);
}

#[test]
fn whois_avatar_epoch_drops_a_late_result_of_an_older_view() {
    let epoch = WhoisAvatarEpoch::new();
    // Alice's view starts a slow download, then Bob's view replaces it.
    epoch.begin_view();
    let alice = epoch.current();
    epoch.begin_view();
    let bob = epoch.current();
    // Bob's download ends first and applies; Alice's ends later and is dropped.
    assert!(epoch.is_current(bob));
    assert!(!epoch.is_current(alice));
}

#[test]
fn whois_avatar_applies_only_to_the_open_current_whois_view() {
    let epoch = WhoisAvatarEpoch::new();
    // Alice's view starts a slow download; Bob's view starts a fast one.
    let alice = epoch.begin_view();
    let bob = epoch.begin_view();
    // Out of order: Bob's result lands first, then Alice's late result.
    assert!(whois_avatar_applies(&epoch, bob, true, "whois_bundle"));
    assert!(!whois_avatar_applies(&epoch, alice, true, "whois_bundle"));
    // A closed card or another kind of view never takes an avatar.
    assert!(!whois_avatar_applies(&epoch, bob, false, "whois_bundle"));
    assert!(!whois_avatar_applies(&epoch, bob, true, "mentions_bundle"));
    // Replacing the view makes the earlier download stale.
    epoch.begin_view();
    assert!(!whois_avatar_applies(&epoch, bob, true, "whois_bundle"));
}

#[test]
fn whois_avatar_epoch_keeps_the_current_result() {
    let epoch = WhoisAvatarEpoch::new();
    epoch.begin_view();
    let alice = epoch.current();
    assert!(epoch.is_current(alice));
    // A new view (or a refresh) makes the earlier download stale.
    epoch.begin_view();
    assert!(!epoch.is_current(alice));
}

#[test]
fn message_markdown_escapes_text_and_keeps_every_run() {
    let runs = vec![
        (
            "# 1. *not* <b>markup</b> & [x](y) ".to_string(),
            (255, 0, 0),
            false,
        ),
        ("bold!".to_string(), (0, 0, 0), true),
        ("   ".to_string(), (0, 0, 0), false),
        ("- tail_\u{e541}".to_string(), (0, 128, 0), false),
    ];
    let markdown = message_markdown(&runs, false);
    assert!(markdown.starts_with("<font color=\"#ff0000\">\\# 1\\. \\*not\\*"));
    assert!(markdown.contains("<font color=\"#000000\">**bold\\!**</font>"));
    assert!(!markdown.contains('\u{e541}'));
    assert!(slint::StyledText::from_markdown(&markdown).is_ok());
    let italic = message_markdown(&runs, true);
    assert!(italic.contains("***bold\\!***"));
    assert!(slint::StyledText::from_markdown(&italic).is_ok());
    let multiline = message_markdown(&[("a\n    b".to_string(), (0, 0, 0), false)], false);
    assert!(slint::StyledText::from_markdown(&multiline).is_ok());
}

#[test]
fn message_text_keeps_crosses_accents_and_mirc_formatting() {
    let crosses =
        "\u{2020}\u{2021}\u{2626}\u{2628}\u{2629}\u{271d}\u{271e}\u{271f}\u{2720}\u{1f547}";
    let raw = format!("\u{2}caf\u{e9}\u{2} {crosses} \u{3}04rosso \u{e8}\u{f}\u{1f600}");
    let segments = cordiale_core::formatting::parse_mirc_text(&raw);
    let plain: String = segments.iter().map(|s| s.text.as_str()).collect();
    assert_eq!(plain, format!("caf\u{e9} {crosses} rosso \u{e8}\u{1f600}"));
    assert!(segments.iter().any(|s| s.bold && s.text == "caf\u{e9}"));
    assert!(segments.iter().any(|s| s.color.is_some()));

    let runs: Vec<(String, (u8, u8, u8), bool)> = segments
        .into_iter()
        .map(|s| (s.text, s.color.unwrap_or((0, 0, 0)), s.bold))
        .collect();
    let markdown = message_markdown(&runs, false);
    for ch in crosses.chars() {
        assert!(markdown.contains(ch), "U+{:04X} was dropped", ch as u32);
    }
    assert!(markdown.contains("caf\u{e9}"));
    assert!(markdown.contains('\u{1f600}'));
    assert!(slint::StyledText::from_markdown(&markdown).is_ok());
}

#[test]
fn crosses_stay_the_same_from_json_frame_to_copy_text() {
    let crosses =
        "\u{2020}\u{2021}\u{2626}\u{2628}\u{2629}\u{271d}\u{271e}\u{271f}\u{2720}\u{1f547}";
    let body = format!("\u{2}caf\u{e9}\u{2} {crosses} \u{3}04rosso \u{e8}\u{f}\u{1f600}");
    let frame = serde_json::json!([
        null,
        null,
        "grappa:user:me/network:azzurra/channel:#convento",
        "event",
        {
            "kind": "message",
            "message": {
                "kind": "privmsg",
                "sender": "vjt",
                "body": body,
                "channel": "#convento",
                "network": "azzurra",
                "id": 1,
            },
        },
    ])
    .to_string();
    let parsed = cordiale_core::phoenix::PhoenixMessage::from_json(&frame).unwrap();
    let inner = parsed.payload.get("message").unwrap();
    let rendered = render_message(inner, None);
    assert_eq!(rendered.text, body);

    let lines: slint::ModelRc<ChatLine> = Rc::new(slint::VecModel::from(vec![ChatLine {
        timestamp: "12:00".into(),
        nick: "vjt".into(),
        reply_body: rendered.text.as_str().into(),
        ..Default::default()
    }]))
    .into();
    assert_eq!(
        chat_copy_text(&lines),
        format!("[12:00] <vjt> caf\u{e9} {crosses} rosso \u{e8}\u{1f600}")
    );
}

#[test]
fn member_prefixes_keep_every_role_highest_first() {
    let order: Vec<String> = ["@", "%", "+"].iter().map(|s| s.to_string()).collect();
    assert_eq!(update_member_prefix("+", "@", true, &order), "@+");
    assert_eq!(update_member_prefix("@+", "@", false, &order), "+");
    assert_eq!(update_member_prefix("@", "@", true, &order), "@");
    assert_eq!(highest_prefix("@+"), "@");
    assert_eq!(highest_prefix(""), "");
    assert_eq!(
        member_from_entry(&serde_json::json!("@+ada"), &order, None),
        Some(("ada".to_string(), "@+".to_string()))
    );
}

#[test]
fn member_from_entry_reads_sigils_from_modes() {
    // Real wire shape: `modes` holds role sigils (`~&@%+`), not mode
    // letters — see Grappa's `Session.Wire.member/1`. Fall back to the
    // default `~&@%+` order, same as before any ISUPPORT snapshot.
    let order = cordiale_core::isupport::prefix_symbol_order(None);
    assert_eq!(
        member_from_entry(
            &serde_json::json!({"nick": "bob", "modes": ["+", "@"]}),
            &order,
            None
        ),
        Some(("bob".to_string(), "@+".to_string()))
    );
    assert_eq!(
        member_from_entry(
            &serde_json::json!({"nick": "ann", "modes": []}),
            &order,
            None
        ),
        Some(("ann".to_string(), String::new()))
    );
    assert_eq!(
        member_from_entry(
            &serde_json::json!({"nick": "eve", "modes": ["~"]}),
            &order,
            None
        ),
        Some(("eve".to_string(), "~".to_string()))
    );
    // Mode letters are still accepted for backwards compatibility.
    assert_eq!(
        member_from_entry(
            &serde_json::json!({"nick": "cy", "modes": ["v", "o"]}),
            &order,
            None
        ),
        Some(("cy".to_string(), "@+".to_string()))
    );
    // Unknown entries in `modes` are ignored rather than kept verbatim.
    assert_eq!(
        member_from_entry(
            &serde_json::json!({"nick": "gus", "modes": ["x"]}),
            &order,
            None
        ),
        Some(("gus".to_string(), String::new()))
    );
}

#[test]
fn member_from_entry_maps_owner_and_admin_letters_before_a_snapshot() {
    let order = cordiale_core::isupport::prefix_symbol_order(None);
    assert_eq!(
        member_from_entry(
            &serde_json::json!({"nick": "own", "modes": ["o", "a", "q"]}),
            &order,
            None
        ),
        Some(("own".to_string(), "~&@".to_string()))
    );
}

/// A snapshot whose PREFIX holds exactly these `(letter, symbol)` pairs,
/// highest first.
fn network_with_prefix(pairs: &[(&str, &str)]) -> IsupportState {
    let mut state = parse_isupport_changed(&isupport_payload(7, "rfc1459", 4096))
        .expect("valid snapshot")
        .state;
    state.prefix = pairs
        .iter()
        .map(|(letter, symbol)| (letter.to_string(), symbol.to_string()))
        .collect();
    state.prefix_order = pairs.iter().map(|(letter, _)| letter.to_string()).collect();
    state
}

/// Seeds `entries` through `members_seeded` on a network with this
/// snapshot and returns the stored roster.
fn seeded_roster(isupport: &IsupportState, entries: Value) -> Vec<MemberEntry> {
    let mut state = WorkerState::new();
    state
        .networks
        .isupport_by_network
        .insert("net".to_string(), isupport.clone());
    let key = apply_members_seeded(
        &mut state,
        &serde_json::json!({"network": "net", "channel": "#c", "members": entries}),
    )
    .expect("members_seeded applies");
    state
        .transcript
        .members
        .get(&key)
        .cloned()
        .unwrap_or_default()
}

fn roster(pairs: &[(&str, &str)]) -> Vec<MemberEntry> {
    pairs
        .iter()
        .map(|(name, prefix)| (name.to_string(), prefix.to_string()))
        .collect()
}

#[test]
fn member_roles_on_a_full_prefix_ladder() {
    let network =
        network_with_prefix(&[("q", "~"), ("a", "&"), ("o", "@"), ("h", "%"), ("v", "+")]);
    let members = seeded_roster(
        &network,
        serde_json::json!([
            {"nick": "zed", "modes": []},
            {"nick": "vic", "modes": ["+"]},
            {"nick": "hal", "modes": ["h"]},
            {"nick": "opy", "modes": ["+", "o"]},
            {"nick": "adm", "modes": ["&"]},
            {"nick": "own", "modes": ["q"]},
        ]),
    );
    assert_eq!(
        members,
        roster(&[
            ("own", "~"),
            ("adm", "&"),
            ("opy", "@+"),
            ("hal", "%"),
            ("vic", "+"),
            ("zed", ""),
        ])
    );
    let ranking = MemberRanking::new(Some(&network));
    for (nick, can_moderate) in [
        ("own", true),
        ("adm", true),
        ("opy", true),
        ("hal", false),
        ("vic", false),
        ("zed", false),
    ] {
        assert_eq!(
            is_own_nick_an_op(
                &members,
                nick,
                cordiale_core::isupport::CaseMapping::Rfc1459,
                &ranking
            ),
            can_moderate,
            "{nick}"
        );
    }
    let shown: Vec<&str> = members
        .iter()
        .map(|(_, prefix)| highest_prefix(prefix))
        .collect();
    assert_eq!(shown, ["~", "&", "@", "%", "+", ""]);
}

#[test]
fn member_roles_on_an_ohv_network_drop_levels_it_lacks() {
    let network = network_with_prefix(&[("o", "@"), ("h", "%"), ("v", "+")]);
    let members = seeded_roster(
        &network,
        serde_json::json!([
            {"nick": "own", "modes": ["~"]},
            {"nick": "qq", "modes": ["q"]},
            {"nick": "hal", "modes": ["%"]},
            {"nick": "opy", "modes": ["o"]},
        ]),
    );
    assert_eq!(
        members,
        roster(&[("opy", "@"), ("hal", "%"), ("own", ""), ("qq", "")])
    );
    let ranking = MemberRanking::new(Some(&network));
    assert!(is_own_nick_an_op(
        &members,
        "opy",
        cordiale_core::isupport::CaseMapping::Rfc1459,
        &ranking
    ));
    assert!(!is_own_nick_an_op(
        &members,
        "hal",
        cordiale_core::isupport::CaseMapping::Rfc1459,
        &ranking
    ));
    assert!(!is_own_nick_an_op(
        &members,
        "own",
        cordiale_core::isupport::CaseMapping::Rfc1459,
        &ranking
    ));
}

#[test]
fn moderation_gate_uses_the_nick_of_the_selected_network() {
    use cordiale_core::isupport::CaseMapping;
    let mut rfc = network_with_prefix(&[("o", "@"), ("v", "+")]);
    rfc.casemapping = CaseMapping::Rfc1459;
    let mut ascii = rfc.clone();
    ascii.casemapping = CaseMapping::Ascii;
    let mut state = WorkerState::new();
    state.conn.identifier = Some("account".to_string());
    state
        .networks
        .isupport_by_network
        .insert("a".to_string(), rfc.clone());
    state
        .networks
        .isupport_by_network
        .insert("b".to_string(), ascii);
    state
        .networks
        .own_nicks
        .insert("a".to_string(), "Boss[".to_string());
    state
        .networks
        .own_nicks
        .insert("b".to_string(), "Other".to_string());
    let ranking = MemberRanking::new(Some(&rfc));

    // The account identifier is a member, but only the network nick counts.
    let members = roster(&[("account", "@"), ("boss{", "@"), ("other", "+")]);
    // Rfc1459 folds `[` to `{` and case: "Boss[" is "boss{".
    assert!(can_moderate_members(&state, "a", &members, &ranking));
    // Same roster on network "b": "Other" is only voiced.
    assert!(!can_moderate_members(&state, "b", &members, &ranking));
    // Another channel where the nick has no role.
    let elsewhere = roster(&[("account", "@"), ("boss{", "")]);
    assert!(!can_moderate_members(&state, "a", &elsewhere, &ranking));
    // Ascii mapping does not fold brackets.
    state
        .networks
        .own_nicks
        .insert("b".to_string(), "Boss[".to_string());
    assert!(!can_moderate_members(&state, "b", &members, &ranking));
    // A network without a known nick gets nothing.
    assert!(!can_moderate_members(&state, "c", &members, &ranking));
}

#[test]
fn moderation_gate_follows_an_own_nick_change() {
    let isupport = network_with_prefix(&[("o", "@"), ("v", "+")]);
    let ranking = MemberRanking::new(Some(&isupport));
    let mut state = WorkerState::new();
    state.conn.identifier = Some("account".to_string());
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "Old".to_string());
    state
        .networks
        .own_nicks
        .insert("azzurra".to_string(), "Old".to_string());
    let key = ("libera".to_string(), "#c".to_string());
    let other = ("azzurra".to_string(), "#c".to_string());
    state
        .transcript
        .members
        .insert(key.clone(), roster(&[("Old", "@")]));
    state
        .transcript
        .members
        .insert(other.clone(), roster(&[("Old", "@")]));
    let change = serde_json::json!({
        "kind": "nick_change",
        "from": "Old",
        "meta": {"new_nick": "New"},
    });
    assert!(update_members_from_frame(&mut state, &key, &change));
    let members = state.transcript.members[&key].clone();
    // The roster has the new nick before the own-nick frame arrives.
    assert!(!can_moderate_members(&state, "libera", &members, &ranking));
    let _ = apply_own_nick_change(&mut state, "account", "libera", "New");
    assert!(can_moderate_members(&state, "libera", &members, &ranking));
    // The other network keeps its own nick and roster.
    let others = state.transcript.members[&other].clone();
    assert!(can_moderate_members(&state, "azzurra", &others, &ranking));
}

#[test]
fn members_refresh_key_is_scoped_to_the_selected_channel() {
    let mut state = WorkerState::new();
    assert_eq!(members_refresh_key(&state, "libera"), None);
    let key = ("libera".to_string(), "#c".to_string());
    state.windows.current_channel = Some(key.clone());
    assert_eq!(members_refresh_key(&state, "libera"), Some(key));
    assert_eq!(members_refresh_key(&state, "azzurra"), None);
    state.windows.current_query = true;
    assert_eq!(members_refresh_key(&state, "libera"), None);
}

#[test]
fn member_roles_on_an_ov_network() {
    let network = network_with_prefix(&[("o", "@"), ("v", "+")]);
    let members = seeded_roster(
        &network,
        serde_json::json!([
            {"nick": "cy", "modes": ["h"]},
            {"nick": "ann", "modes": ["v"]},
            {"nick": "bob", "modes": ["@"]},
        ]),
    );
    assert_eq!(members, roster(&[("bob", "@"), ("ann", "+"), ("cy", "")]));
    let ranking = MemberRanking::new(Some(&network));
    assert!(is_own_nick_an_op(
        &members,
        "bob",
        cordiale_core::isupport::CaseMapping::Rfc1459,
        &ranking
    ));
    assert!(!is_own_nick_an_op(
        &members,
        "ann",
        cordiale_core::isupport::CaseMapping::Rfc1459,
        &ranking
    ));
    // `~` is not a role here, so it never reaches the moderation gate.
    assert!(!ranking.is_op_or_above("~"));
    let order = cordiale_core::isupport::prefix_symbol_order(Some(&network));
    assert_eq!(
        member_from_entry(&serde_json::json!("~@ada"), &order, Some(&network)),
        Some(("~@ada".to_string(), String::new()))
    );
}

#[test]
fn member_roles_on_a_network_with_an_extra_sigil() {
    let network = network_with_prefix(&[
        ("Y", "!"),
        ("q", "~"),
        ("a", "&"),
        ("o", "@"),
        ("h", "%"),
        ("v", "+"),
    ]);
    let members = seeded_roster(
        &network,
        serde_json::json!([
            {"nick": "plain", "modes": []},
            {"nick": "vic", "modes": ["+"]},
            {"nick": "opy", "modes": ["@"]},
            {"nick": "own", "modes": ["q"]},
            {"nick": "boss", "modes": ["~", "!"]},
            {"nick": "lord", "modes": ["Y"]},
            {"nick": "odd", "modes": ["x"]},
        ]),
    );
    assert_eq!(
        members,
        roster(&[
            ("boss", "!~"),
            ("lord", "!"),
            ("own", "~"),
            ("opy", "@"),
            ("vic", "+"),
            ("odd", ""),
            ("plain", ""),
        ])
    );
    assert_eq!(highest_prefix(&members[0].1), "!");
    let ranking = MemberRanking::new(Some(&network));
    assert!(is_own_nick_an_op(
        &members,
        "boss",
        cordiale_core::isupport::CaseMapping::Rfc1459,
        &ranking
    ));
    assert!(is_own_nick_an_op(
        &members,
        "lord",
        cordiale_core::isupport::CaseMapping::Rfc1459,
        &ranking
    ));
    assert!(is_own_nick_an_op(
        &members,
        "opy",
        cordiale_core::isupport::CaseMapping::Rfc1459,
        &ranking
    ));
    assert!(!is_own_nick_an_op(
        &members,
        "vic",
        cordiale_core::isupport::CaseMapping::Rfc1459,
        &ranking
    ));
    assert!(!ranking.is_op_or_above("x"));

    let order = cordiale_core::isupport::prefix_symbol_order(Some(&network));
    assert_eq!(
        member_from_entry(&serde_json::json!("!~@ada"), &order, Some(&network)),
        Some(("ada".to_string(), "!~@".to_string()))
    );

    // A live MODE grants the extra level and the member sorts above the ops.
    let key = ("net".to_string(), "#c".to_string());
    let mut state = WorkerState::new();
    state
        .networks
        .isupport_by_network
        .insert("net".to_string(), network);
    state
        .transcript
        .members
        .insert(key.clone(), roster(&[("opy", "@"), ("vic", "+")]));
    let mode = serde_json::json!({
        "kind": "mode",
        "meta": {"modes": "+Y", "args": ["vic"]}
    });
    assert!(update_members_from_frame(&mut state, &key, &mode));
    assert_eq!(
        state.transcript.members.get(&key),
        Some(&roster(&[("vic", "!+"), ("opy", "@")]))
    );
}

#[test]
fn live_mode_grants_owner_before_a_snapshot() {
    let key = ("net".to_string(), "#c".to_string());
    let mut state = WorkerState::new();
    state
        .transcript
        .members
        .insert(key.clone(), roster(&[("ann", ""), ("bob", "@")]));
    let mode = serde_json::json!({
        "kind": "mode",
        "meta": {"modes": "+q", "args": ["ann"]}
    });
    assert!(update_members_from_frame(&mut state, &key, &mode));
    assert_eq!(
        state.transcript.members.get(&key),
        Some(&roster(&[("ann", "~"), ("bob", "@")]))
    );
}

#[test]
fn member_modes_set_the_absolute_prefix_from_protocol_66() {
    let key = ("net".to_string(), "#c".to_string());
    let mut state = WorkerState::new();
    state.conn.server_protocol_version = Some(66);
    state
        .transcript
        .members
        .insert(key.clone(), roster(&[("ann", ""), ("bob", "@")]));
    let mode = serde_json::json!({
        "kind": "mode",
        "meta": {
            "modes": "+o-o",
            "args": ["ann", "bob"],
            "member_modes": {"ANN": ["@"], "bob": []}
        }
    });
    assert!(update_members_from_frame(&mut state, &key, &mode));
    assert_eq!(
        state.transcript.members.get(&key),
        Some(&roster(&[("ann", "@"), ("bob", "")]))
    );
}

#[test]
fn mode_without_member_modes_leaves_the_roster_from_protocol_66() {
    let key = ("net".to_string(), "#c".to_string());
    let mut state = WorkerState::new();
    state.conn.server_protocol_version = Some(67);
    state
        .transcript
        .members
        .insert(key.clone(), roster(&[("alice", "")]));
    let mode = serde_json::json!({
        "kind": "mode",
        "meta": {"modes": "+o!x", "args": ["alice"]}
    });
    assert!(!update_members_from_frame(&mut state, &key, &mode));
    assert_eq!(
        state.transcript.members.get(&key),
        Some(&roster(&[("alice", "")]))
    );
}

#[test]
fn mode_below_protocol_66_still_uses_the_prefix_walker() {
    let key = ("net".to_string(), "#c".to_string());
    let mut state = WorkerState::new();
    state.conn.server_protocol_version = Some(65);
    state
        .transcript
        .members
        .insert(key.clone(), roster(&[("ann", "")]));
    let mode = serde_json::json!({
        "kind": "mode",
        "meta": {"modes": "+o", "args": ["ann"], "member_modes": {"ann": ["+"]}}
    });
    assert!(update_members_from_frame(&mut state, &key, &mode));
    assert_eq!(
        state.transcript.members.get(&key),
        Some(&roster(&[("ann", "@")]))
    );
}

#[test]
fn sort_members_by_rank_groups_by_role_then_alphabetically() {
    let mut members: Vec<MemberEntry> = vec![
        ("bob".to_string(), String::new()),
        ("Zoe".to_string(), "@".to_string()),
        ("ada".to_string(), "@".to_string()),
        ("cy".to_string(), "+".to_string()),
        ("Hal".to_string(), "%".to_string()),
        ("root".to_string(), "~".to_string()),
        ("Amy".to_string(), String::new()),
    ];
    let order = cordiale_core::isupport::prefix_symbol_order(None);
    sort_members_by_rank(&mut members, &order);
    let names: Vec<&str> = members.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["root", "ada", "Zoe", "Hal", "cy", "Amy", "bob"]);
}

#[test]
fn theme_pair_follows_the_system_scheme() {
    let mut themes = builtin_theme_choices().into_iter();
    let day = themes.next().expect("a built-in theme");
    let night = themes.next().expect("a second built-in theme");
    let single = (day.clone(), None);
    assert_eq!(pair_theme_for(&single, true).key, day.key);
    let pair = (day.clone(), Some(night.clone()));
    assert_eq!(pair_theme_for(&pair, false).key, day.key);
    assert_eq!(pair_theme_for(&pair, true).key, night.key);
}

#[test]
fn umode_rows_follow_the_advertised_set() {
    let strings = |letters: &[&str]| -> Vec<String> {
        letters.iter().map(|letter| letter.to_string()).collect()
    };
    let rows = umode_rows(&strings(&["r", "i"]), &strings(&["o", "i", "w"]));
    assert_eq!(
        rows,
        vec![
            ("i".to_string(), true, true),
            ("w".to_string(), true, false),
            ("o".to_string(), false, false),
            ("r".to_string(), false, true),
        ]
    );
    let fallback = umode_rows(&[], &[]);
    assert_eq!(fallback.len(), KNOWN_UMODES.len());
    assert!(fallback[..SETTABLE_UMODES.len()].iter().all(|row| row.1));
}

#[test]
fn current_mute_reads_permanent_and_timed_entries() {
    let prefs = serde_json::json!({
        "muted_targets": {
            "libera #rust": {"until": null},
            "libera #slint": {"until": 5_000},
            "libera #bare": {},
            "libera #old": {"until": 900},
            "libera #bad": {"until": "soon"},
            "libera #flat": null
        }
    })
    .as_object()
    .cloned()
    .unwrap();
    let none = std::collections::BTreeMap::new();
    let mute = |key: &str| current_mute(&prefs, key, &none, 1_000);
    assert_eq!(
        mute("libera #rust"),
        Some(MuteBar {
            key: "libera #rust".to_string(),
            since: None,
            until: None
        })
    );
    assert_eq!(mute("libera #slint").unwrap().until, Some(5_000));
    assert_eq!(mute("libera #bare").unwrap().until, None);
    assert_eq!(mute("libera #old"), None);
    assert_eq!(mute("libera #bad"), None);
    assert_eq!(mute("libera #flat"), None);
    assert_eq!(mute("libera #missing"), None);
    assert_eq!(
        current_mute(&serde_json::Map::new(), "libera #rust", &none, 1),
        None
    );
}

#[test]
fn current_mute_uses_the_local_record_only_when_it_fits() {
    let prefs = serde_json::json!({
        "muted_targets": {
            "libera #rust": {"until": null},
            "libera #slint": {"until": 5_000}
        }
    })
    .as_object()
    .cloned()
    .unwrap();
    let since = |key: &str, at: i64| std::collections::BTreeMap::from([(key.to_string(), at)]);
    let found = |key: &str, at: i64| current_mute(&prefs, key, &since(key, at), 1_000);
    assert_eq!(found("libera #rust", 400).unwrap().since, Some(400));
    assert_eq!(found("libera #slint", 400).unwrap().since, Some(400));
    // From the future, or not before the end of the mute: not believed.
    assert_eq!(found("libera #rust", 1_001).unwrap().since, None);
    assert_eq!(found("libera #slint", 5_000).unwrap().since, None);
    // The record of another conversation is not this one's.
    assert_eq!(
        current_mute(&prefs, "libera #rust", &since("libera #slint", 400), 1_000)
            .unwrap()
            .since,
        None
    );
}

#[test]
fn mute_lookup_folds_the_target_like_the_stored_key() {
    let prefs = serde_json::json!({"muted_targets": {"libera #rust": {"until": null}}})
        .as_object()
        .cloned()
        .unwrap();
    let none = std::collections::BTreeMap::new();
    let key = muted_key("libera", "#RUST");
    assert_eq!(key, "libera #rust");
    assert!(current_mute(&prefs, &key, &none, 1).is_some());
}

#[test]
fn mute_remaining_rounds_up_and_switches_to_hours_after_an_hour() {
    assert_eq!(mute_remaining(100, 100), None);
    assert_eq!(mute_remaining(100, 200), None);
    assert_eq!(mute_remaining(101, 100), Some((0, 1)));
    assert_eq!(mute_remaining(160, 100), Some((0, 1)));
    assert_eq!(mute_remaining(161, 100), Some((0, 2)));
    assert_eq!(mute_remaining(3_599 + 100, 100), Some((0, 60)));
    assert_eq!(mute_remaining(3_600 + 100, 100), Some((0, 60)));
    assert_eq!(mute_remaining(3_601 + 100, 100), Some((1, 1)));
    assert_eq!(mute_remaining(7_200 + 100, 100), Some((2, 0)));
    assert_eq!(mute_remaining(28_800 + 100, 100), Some((8, 0)));
    assert_eq!(
        mute_remaining(i64::MAX, 0),
        Some((i32::MAX / 60, i32::MAX % 60))
    );
}

#[test]
fn local_clock_time_is_hours_and_minutes() {
    let text = local_clock_time(1_700_000_000);
    assert_eq!(text.len(), 5);
    assert_eq!(text.as_bytes()[2], b':');
    assert_eq!(local_clock_time(i64::MAX), "");
}

#[test]
fn lifted_mutes_lose_their_local_record() {
    let prefs = serde_json::json!({"muted_targets": {"libera #rust": {"until": null}}})
        .as_object()
        .cloned()
        .unwrap();
    let mut since = std::collections::BTreeMap::from([
        ("libera #rust".to_string(), 10),
        ("libera #gone".to_string(), 20),
    ]);
    assert!(forget_lifted_mutes(&mut since, &prefs));
    assert_eq!(since.len(), 1);
    assert!(since.contains_key("libera #rust"));
    assert!(!forget_lifted_mutes(&mut since, &prefs));
    assert!(forget_lifted_mutes(&mut since, &serde_json::Map::new()));
    assert!(since.is_empty());
}

#[test]
fn notification_edits_change_only_their_field() {
    let mut prefs = serde_json::json!({
        "channel_messages_only": ["#rust"],
        "muted_targets": {"libera #old": {"until": null}},
        "notification_sound": "none",
        "channel_mentions": true
    })
    .as_object()
    .cloned()
    .unwrap();
    assert!(apply_notification_edit(
        &mut prefs,
        &NotificationEdit::AddToList("channel".to_string(), " #Slint ".to_string())
    ));
    assert_eq!(
        prefs["channel_messages_only"],
        serde_json::json!(["#rust", "#slint"])
    );
    assert!(apply_notification_edit(
        &mut prefs,
        &NotificationEdit::RemoveFromList("channel".to_string(), "#rust".to_string())
    ));
    assert_eq!(
        prefs["channel_messages_only"],
        serde_json::json!(["#slint"])
    );
    assert!(apply_notification_edit(
        &mut prefs,
        &NotificationEdit::Mute(muted_key("libera", "#Rust"), Some(100))
    ));
    assert_eq!(prefs["muted_targets"]["libera #rust"]["until"], 100);
    assert!(apply_notification_edit(
        &mut prefs,
        &NotificationEdit::Unmute("libera #old".to_string())
    ));
    assert!(prefs["muted_targets"].get("libera #old").is_none());
    assert!(!apply_notification_edit(
        &mut prefs,
        &NotificationEdit::Sound("klaxon".to_string())
    ));
    assert!(apply_notification_edit(
        &mut prefs,
        &NotificationEdit::Sound("chime".to_string())
    ));
    assert_eq!(prefs["notification_sound"], "chime");
    assert_eq!(prefs["channel_mentions"], true);
    assert_eq!(muted_rows(&prefs)[0].1, "libera #rust");
}

/// Serves one request on a local port with `status` and returns the base URL.
fn one_shot_server(status: u16) -> String {
    one_shot_server_with_body(status, "")
}

fn one_shot_server_with_body(status: u16, body: &'static str) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut data = Vec::new();
        let mut chunk = [0u8; 1024];
        while let Ok(read) = stream.read(&mut chunk) {
            if read == 0 {
                break;
            }
            data.extend_from_slice(&chunk[..read]);
            let text = String::from_utf8_lossy(&data).to_string();
            let Some(split) = text.find("\r\n\r\n") else {
                continue;
            };
            let length = text[..split]
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            if data.len() >= split + 4 + length {
                break;
            }
        }
        let reply = format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(reply.as_bytes());
    });
    url
}

fn network_test_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime")
}

fn sound_edit_state(base_url: &str) -> WorkerState {
    let mut state = WorkerState::new();
    state.conn.client = Some(GrappaClient::new(base_url));
    state.conn.token = Some("test-token".to_string());
    state.prefs.notification_prefs = serde_json::json!({"notification_sound": "none"})
        .as_object()
        .cloned();
    state
}

#[test]
fn sound_edit_reports_success_only_after_the_save() {
    let ui = slint::Weak::<AppWindow>::default();
    let mut state = sound_edit_state(&one_shot_server(204));
    let saved = network_test_runtime().block_on(handle_notification_edit(
        &mut state,
        &ui,
        NotificationEdit::Sound("chime".to_string()),
    ));
    assert!(saved);
    assert_eq!(
        state.prefs.notification_prefs.as_ref().unwrap()["notification_sound"],
        "chime"
    );
}

#[test]
fn sound_edit_fails_and_keeps_the_stored_value_when_the_save_fails() {
    let ui = slint::Weak::<AppWindow>::default();
    let mut state = sound_edit_state(&one_shot_server(500));
    let saved = network_test_runtime().block_on(handle_notification_edit(
        &mut state,
        &ui,
        NotificationEdit::Sound("chime".to_string()),
    ));
    assert!(!saved);
    assert_eq!(
        state.prefs.notification_prefs.as_ref().unwrap()["notification_sound"],
        "none"
    );
}

/// The stored map of an account with private data in each list.
fn private_notification_prefs() -> serde_json::Map<String, Value> {
    serde_json::json!({
        "channel_mentions": false,
        "channel_messages_all": true,
        "private_messages_all": false,
        "presence_online": true,
        "presence_offline": true,
        "channel_messages_only": ["#secret"],
        "private_messages_only": ["alice"],
        "muted_targets": {"libera bob": {"until": null}},
        "notification_sound": "chime"
    })
    .as_object()
    .cloned()
    .expect("object")
}

/// Puts a loaded reply of `session` on the window, as the worker does.
fn deliver_notification_prefs(
    ui: &AppWindow,
    session: u64,
    prefs: &serde_json::Map<String, Value>,
) {
    apply_notification_reply(ui, session, |ui| {
        apply_notification_lists(ui, prefs);
        apply_notification_toggles(ui, NotificationToggles::from_prefs(prefs));
    });
}

fn assert_notification_view_is_empty(ui: &AppWindow) {
    use slint::Model as _;
    assert!(!ui.get_notify_prefs_loaded());
    assert!(!ui.get_notify_prefs_failed());
    assert!(ui.get_notify_channel_mentions());
    assert!(!ui.get_notify_channel_all());
    assert!(ui.get_notify_private_all());
    assert!(!ui.get_notify_presence_online());
    assert!(!ui.get_notify_presence_offline());
    assert_eq!(ui.get_notify_only_channels().row_count(), 0);
    assert_eq!(ui.get_notify_only_privates().row_count(), 0);
    assert_eq!(ui.get_notify_muted().row_count(), 0);
    assert_eq!(ui.get_notify_sound_index(), 0);
    assert_eq!(ui.get_notify_new_channel(), "");
    assert_eq!(ui.get_notify_new_private(), "");
    assert!(!ui.get_current_mute_active());
    assert_eq!(ui.get_current_mute_key(), "");
}

#[test]
fn notification_prefs_of_one_account_never_reach_the_next() {
    use slint::Model as _;

    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, _worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_navigation_callbacks(&ui, &worker_tx, &history, &usage);
    let prefs = private_notification_prefs();
    let account_a = begin_prefs_session();
    deliver_notification_prefs(&ui, account_a, &prefs);
    ui.set_notify_new_channel("#draft".into());
    ui.set_notify_new_private("draft".into());
    ui.set_current_mute_key("libera bob".into());
    ui.set_current_mute_active(true);
    assert!(ui.get_notify_prefs_loaded());
    assert_eq!(ui.get_notify_only_channels().row_count(), 1);
    assert_eq!(ui.get_notify_only_privates().row_count(), 1);
    assert_eq!(ui.get_notify_muted().row_count(), 1);

    ui.invoke_disconnect_requested();
    assert_notification_view_is_empty(&ui);
    // A late reply of A, before B signs in.
    deliver_notification_prefs(&ui, account_a, &prefs);
    assert_notification_view_is_empty(&ui);

    let account_b = begin_prefs_session();
    // A late reply of A, after B signs in.
    deliver_notification_prefs(&ui, account_a, &prefs);
    assert_notification_view_is_empty(&ui);

    // The load of B fails: an error, and no data.
    apply_notification_reply(&ui, account_b, |ui| ui.set_notify_prefs_failed(true));
    assert!(ui.get_notify_prefs_failed());
    assert!(!ui.get_notify_prefs_loaded());
    assert_eq!(ui.get_notify_only_privates().row_count(), 0);

    // The retry returns a map with empty lists.
    deliver_notification_prefs(&ui, account_b, &serde_json::Map::new());
    assert!(ui.get_notify_prefs_loaded());
    assert!(!ui.get_notify_prefs_failed());
    assert_eq!(ui.get_notify_only_channels().row_count(), 0);
    assert_eq!(ui.get_notify_only_privates().row_count(), 0);
    assert_eq!(ui.get_notify_muted().row_count(), 0);
}

#[test]
fn a_failed_notification_load_keeps_the_values_of_its_session() {
    let ui = slint::Weak::<AppWindow>::default();
    let runtime = network_test_runtime();

    // A refresh of the same account fails: the last good map stays.
    let mut state = sound_edit_state(&one_shot_server(500));
    // No "muted at" record of this device: the test writes no settings.
    state.prefs.mute_since.clear();
    runtime.block_on(handle_load_notification_prefs(&mut state, &ui));
    assert_eq!(
        state.prefs.notification_prefs.as_ref().unwrap()["notification_sound"],
        "none"
    );

    // A first load fails: there is no map. A retry then gets one.
    state.prefs.notification_prefs = None;
    state.conn.client = Some(GrappaClient::new(one_shot_server(500)));
    runtime.block_on(handle_load_notification_prefs(&mut state, &ui));
    assert!(state.prefs.notification_prefs.is_none());
    state.conn.client = Some(GrappaClient::new(one_shot_server_with_body(
        200,
        r#"{"notification_prefs":{"private_messages_only":["carol"]}}"#,
    )));
    runtime.block_on(handle_load_notification_prefs(&mut state, &ui));
    assert_eq!(
        state.prefs.notification_prefs.as_ref().unwrap()["private_messages_only"],
        serde_json::json!(["carol"])
    );
}

#[test]
fn sound_edit_fails_when_the_prefs_cannot_be_loaded() {
    let ui = slint::Weak::<AppWindow>::default();
    let mut state = sound_edit_state(&one_shot_server(500));
    state.prefs.notification_prefs = None;
    let saved = network_test_runtime().block_on(handle_notification_edit(
        &mut state,
        &ui,
        NotificationEdit::Sound("chime".to_string()),
    ));
    assert!(!saved);
    assert!(state.prefs.notification_prefs.is_none());
}

#[test]
fn watchlist_reply_and_network_nick() {
    assert_eq!(
        watch_patterns_from_reply(&serde_json::json!({
            "status": "ok", "response": {"patterns": ["rust*", "cordiale"]}
        })),
        Some(vec!["rust*".to_string(), "cordiale".to_string()])
    );
    assert_eq!(
        watch_patterns_from_reply(&serde_json::json!({"status": "error"})),
        None
    );
    let networks = vec![
        serde_json::json!({"slug": "libera", "nick": "ada"}),
        serde_json::json!({"slug": "oftc", "nick": ""}),
    ];
    assert_eq!(network_nick(&networks, "libera"), Some("ada".to_string()));
    assert_eq!(network_nick(&networks, "oftc"), None);
    assert_eq!(network_nick(&networks, "efnet"), None);
}

#[test]
fn identity_view_loads_the_only_network_of_a_shared_link_account() {
    let networks = vec![serde_json::json!({
        "slug": "libera", "nick": "ada", "location": "Turin"
    })];
    let (nick, fields, _avatar) = identity_view(&networks, "libera");
    assert_eq!(nick, "ada");
    assert_eq!(fields.location, "Turin");
}

#[test]
fn identity_view_is_empty_when_the_account_does_not_have_the_network() {
    let first = vec![serde_json::json!({
        "slug": "libera", "nick": "ada", "location": "Turin"
    })];
    let second = vec![serde_json::json!({"slug": "oftc", "nick": "bob"})];
    assert_eq!(identity_view(&first, "libera").0, "ada");
    let (nick, fields, avatar) = identity_view(&second, "libera");
    assert!(nick.is_empty());
    assert_eq!(fields, ProfileFields::default());
    assert!(!avatar);
}

#[test]
fn now_playing_text_follows_cicchetto_states() {
    use cordiale_core::radio::Track;
    let at = std::time::Instant::now();
    assert_eq!(
        now_playing_text(&RadioNowPlaying::default(), at),
        Err(("np-idle", String::new()))
    );
    let mut now = RadioNowPlaying {
        station: Some("Kohina".to_string()),
        has_feed: true,
        ..RadioNowPlaying::default()
    };
    assert_eq!(
        now_playing_text(&now, at),
        Err(("np-unanswered", "Kohina".to_string()))
    );
    now.track = Some((
        Track {
            artist: Some("Hubbard".to_string()),
            title: "Commando".to_string(),
        },
        at,
    ));
    assert_eq!(
        now_playing_text(&now, at).as_deref(),
        Ok("is now playing: Hubbard — Commando [Kohina]")
    );
    let later = at + std::time::Duration::from_secs(181);
    assert_eq!(
        now_playing_text(&now, later),
        Err(("np-stale", "Kohina".to_string()))
    );
    let icy = RadioNowPlaying {
        station: Some("KNAC".to_string()),
        stream_title: Some("Band - Song".to_string()),
        ..RadioNowPlaying::default()
    };
    assert_eq!(
        now_playing_text(&icy, at).as_deref(),
        Ok("is now playing: Band - Song [KNAC]")
    );
    let silent = RadioNowPlaying {
        station: Some("KNAC".to_string()),
        ..RadioNowPlaying::default()
    };
    assert_eq!(
        now_playing_text(&silent, at),
        Err(("np-unsupported", "KNAC".to_string()))
    );
}

#[test]
fn custom_stations_need_a_name_and_an_http_url() {
    let station = custom_radio_station(" Local ", "https://radio.example/live.ogg", 1)
        .expect("valid station");
    assert_eq!(station.name, "Local");
    assert_eq!(station.codec, "vorbis");
    assert_eq!(
        custom_radio_station("x", "https://radio.example/s.flac", 2).map(|station| station.codec),
        Some("flac".to_string())
    );
    assert!(custom_radio_station("", "https://radio.example/", 0).is_none());
    assert!(custom_radio_station("x", "ftp://radio.example/", 0).is_none());
    assert!(custom_radio_station("x", "https://", 0).is_none());
    assert!(custom_radio_station("x", "https://a b/", 0).is_none());
    assert_eq!(
        custom_radio_station("x", "http://radio.example/s", 0).map(|station| station.codec),
        Some("mp3".to_string())
    );
}

#[test]
fn admin_subject_rows_keep_accounts_and_visitors() {
    assert_eq!(
        admin_subject_row(&serde_json::json!({
            "type": "visitor", "id": "v-1", "network": "libera", "nick": "guest7"
        })),
        Some((
            "visitor".to_string(),
            "v-1".to_string(),
            "libera".to_string(),
            "guest7".to_string()
        ))
    );
    assert_eq!(
        admin_subject_row(&serde_json::json!({
            "type": "user", "id": "u-1", "network": null, "nick": "ada"
        }))
        .map(|row| row.2),
        Some(String::new())
    );
    assert_eq!(
        admin_subject_row(&serde_json::json!({"type": "bot", "id": "x", "nick": "y"})),
        None
    );
}

#[test]
fn realtime_identifier_follows_grappas_subject_label() {
    let me = |value: serde_json::Value| -> MeResponse {
        serde_json::from_value(value).expect("a /me body")
    };
    let visitor = me(serde_json::json!({
        "kind": "visitor", "id": "0b9c2f3e-1d2a-4c5b-9e8f-7a6b5c4d3e2f"
    }));
    assert_eq!(
        realtime_identifier(&visitor, true, "guest"),
        "visitor:0b9c2f3e-1d2a-4c5b-9e8f-7a6b5c4d3e2f"
    );
    let user = me(serde_json::json!({"kind": "user", "id": 3, "name": "Sythos"}));
    assert_eq!(realtime_identifier(&user, false, "sythos"), "Sythos");
    let silent = me(serde_json::json!({}));
    assert_eq!(realtime_identifier(&silent, true, "whatever"), "guest");
    assert_eq!(realtime_identifier(&silent, false, "ada"), "ada");
}

#[test]
fn attachment_caps_and_errors_follow_the_category() {
    let limits = UploadLimits {
        host: "embedded".to_string(),
        image_bytes: 10,
        video_bytes: 50,
        video_seconds: None,
        document_bytes: 20,
        audio_bytes: 25,
    };
    assert_eq!(upload_cap(&limits, UploadCategory::Image), 10);
    assert_eq!(upload_cap(&limits, UploadCategory::Video), 50);
    assert_eq!(upload_cap(&limits, UploadCategory::Document), 20);
    assert_eq!(upload_cap(&limits, UploadCategory::Audio), 25);
    assert_eq!(attachment_error_status(Some(413)), "attach-rejected-size");
    assert_eq!(
        attachment_error_status(Some(415)),
        "attach-unsupported-type"
    );
    assert_eq!(attachment_error_status(Some(507)), "attach-no-space");
    assert_eq!(attachment_error_status(None), "attach-failed");
}

#[test]
fn video_shrink_notices_track_concurrent_jobs_and_dismiss_each_job_separately() {
    let mut notices = ShrinkNoticeTracker::default();
    let first = notices.start("first.mp4 (10%)".into());
    let second = notices.start("second.mp4 (5%)".into());

    assert_eq!(
        notices.current(),
        Some(ShrinkNotice {
            operation_id: second,
            message: "second.mp4 (5%)".into(),
        })
    );
    assert_eq!(
        notices.dismiss(second),
        Some(ShrinkNotice {
            operation_id: first,
            message: "first.mp4 (10%)".into(),
        })
    );

    let _ = notices.update(first, "first.mp4 (30%)".into());
    let _ = notices.update(second, "second.mp4 (25%)".into());
    assert_eq!(
        notices.current(),
        Some(ShrinkNotice {
            operation_id: first,
            message: "first.mp4 (30%)".into(),
        })
    );

    let _ = notices.finish(second);
    assert_eq!(
        notices.current().map(|notice| notice.operation_id),
        Some(first)
    );
    let _ = notices.finish(first);
    assert_eq!(notices.current(), None);

    let next = notices.start("next.mp4".into());
    assert_eq!(
        notices.current().map(|notice| notice.operation_id),
        Some(next)
    );
}

#[test]
fn a_video_that_was_not_shrunk_is_reported_and_never_uploaded_as_is() {
    assert_eq!(
        shrink_error_status(&ShrinkError::Unavailable),
        Some("attach-shrink-unavailable")
    );
    assert_eq!(
        shrink_error_status(&ShrinkError::Failed("bad".to_string())),
        Some("attach-shrink-failed")
    );
    assert_eq!(
        shrink_error_status(&ShrinkError::NotSmaller),
        Some("attach-shrink-not-smaller")
    );
    assert_eq!(
        shrink_error_status(&ShrinkError::OverCap),
        Some("attach-shrink-too-large")
    );
    // Stopped on purpose: nothing to report.
    assert_eq!(shrink_error_status(&ShrinkError::Cancelled), None);
}

/// The seek bar track and fill must start at the left edge (x = 0) and
/// the fill width must use the same fraction as the marker position.
#[test]
fn seek_bar_fill_starts_at_left_edge_with_marker_fraction() {
    let slint = include_str!("../ui/appwindow.slint");
    let bar = slint
        .split("property <float> fraction: scrub >= 0")
        .nth(1)
        .and_then(|rest| rest.split("TouchArea {").next())
        .expect("seek bar block");
    let rects: Vec<&str> = bar.split("Rectangle {").skip(1).collect();
    assert_eq!(rects.len(), 3, "track, fill and marker");
    for track in &rects[..2] {
        assert!(track.contains("x: 0px;"), "track and fill start at x = 0");
    }
    assert!(rects[0].contains("width: parent.width;"));
    assert!(rects[1].contains("width: parent.width * parent.fraction;"));
    assert!(rects[2].contains("x: parent.width * parent.fraction - 6px;"));
}

/// A 507 can't say whether the instance or the subject's own cap is out
/// of space (protocol v26), so its copy must not blame the server, in
/// the UI or in any catalog.
#[test]
fn upload_507_copy_does_not_attribute_the_cause() {
    const MSGID: &str = "The upload of {} was refused for lack of space.";
    let slint = include_str!("../ui/appwindow.slint");
    let branch = slint
        .split("status-kind == \"attach-no-space\"")
        .nth(1)
        .and_then(|rest| rest.lines().nth(1))
        .expect("attach-no-space branch");
    assert!(branch.contains(&format!("@tr(\"{MSGID}\"")), "{branch}");

    for (lang, catalog) in [
        ("it", include_str!("../lang/it/LC_MESSAGES/cordiale-ui.po")),
        ("fr", include_str!("../lang/fr/LC_MESSAGES/cordiale-ui.po")),
        ("de", include_str!("../lang/de/LC_MESSAGES/cordiale-ui.po")),
        ("es", include_str!("../lang/es/LC_MESSAGES/cordiale-ui.po")),
    ] {
        // Line by line: a Windows checkout may turn the catalogs' line
        // endings into CRLF, which `lines()` strips like LF.
        let msgid = format!("msgid \"{MSGID}\"");
        let msgstr = catalog
            .lines()
            .skip_while(|line| *line != msgid)
            .nth(1)
            .unwrap_or_else(|| panic!("{lang}: missing msgid"));
        assert!(
            msgstr.starts_with("msgstr \"") && msgstr.len() > "msgstr \"\"".len(),
            "{lang}: {msgstr}"
        );
        assert!(msgstr.contains("{}"), "{lang}: {msgstr}");
        assert!(!catalog.contains("has no room left for {}"), "{lang}");
    }
}

/// The join steps give both protocol paths: `/e2e accept` from protocol 55,
/// `/e2e join` and the pairing code before it, then the comparison code.
#[test]
fn pairing_join_steps_cover_both_protocol_paths_in_every_catalog() {
    const STEPS: &str = "With server protocol 55 or later, review the Pairing offer window on this device and select Accept, or type /e2e accept. With an older server, type on this device /e2e join and the pairing code that the other device shows. Later, both devices show a comparison code: check that it is the same, then type /e2e code and the comparison code.";
    const PATHS: [&str; 4] = [
        "The pairing is offered to your other devices. On the new device, select Accept in the Pairing offer window, or type /e2e accept. Then compare the comparison code on both devices.",
        "The pairing is offered to your other devices. On the new device, select Accept or type /e2e accept. Then compare the comparison code.",
        "With a server protocol older than 55, the server cannot offer the pairing. The Notice window shows the pairing code. On the new device, type /e2e join and this pairing code. Then compare the comparison code on both devices.",
        "With a server protocol older than 55, the server cannot offer the pairing. On the new device, type /e2e join and this pairing code: {}. Then compare the comparison code on both devices.",
    ];
    let slint = include_str!("../ui/appwindow.slint");
    for msgid in PATHS.into_iter().chain([STEPS]) {
        assert!(slint.contains(&format!("@tr(\"{msgid}\"")), "{msgid}");
    }
    for gone in [
        "and the link",
        "for its invite",
        "status bar shows the code",
    ] {
        assert!(!slint.contains(gone), "{gone}");
    }
    for (lang, catalog) in [
        ("it", include_str!("../lang/it/LC_MESSAGES/cordiale-ui.po")),
        ("fr", include_str!("../lang/fr/LC_MESSAGES/cordiale-ui.po")),
        ("de", include_str!("../lang/de/LC_MESSAGES/cordiale-ui.po")),
        ("es", include_str!("../lang/es/LC_MESSAGES/cordiale-ui.po")),
    ] {
        for msgid in PATHS.into_iter().chain([STEPS]) {
            let line = format!("msgid \"{msgid}\"");
            let msgstr = catalog
                .lines()
                .skip_while(|l| *l != line)
                .nth(1)
                .unwrap_or_else(|| panic!("{lang}: missing msgid"));
            assert!(msgstr.len() > "msgstr \"\"".len(), "{lang}: {msgstr}");
            for command in ["/e2e accept", "/e2e join", "/e2e code"] {
                assert_eq!(
                    msgstr.contains(command),
                    msgid.contains(command),
                    "{lang}: {command}"
                );
            }
            assert_eq!(msgstr.matches("{}").count(), msgid.matches("{}").count());
        }
    }
}

/// The recovery advice names `/e2e pair` on the device that holds the
/// identity and takes the join steps as its third placeholder.
#[test]
fn recovery_advice_names_the_pairing_roles_in_every_catalog() {
    const MSGIDS: [&str; 2] = [
        "{} Devices: {}. Type /e2e pair on a listed device that holds the identity. {} Replace the identity only as the last step: /e2e reset asks for a confirmation. A new identity can change the public key that your peers checked.",
        "{} Devices: {}. If another device of this account is online, type /e2e pair on that device. {} Replacing the identity needs /e2e reset and a confirmation. A new identity can change the public key that your peers checked.",
    ];
    let slint = include_str!("../ui/appwindow.slint");
    for msgid in MSGIDS {
        assert!(slint.contains(&format!("@tr(\"{msgid}\"")), "{msgid}");
    }
    for (lang, catalog) in [
        ("it", include_str!("../lang/it/LC_MESSAGES/cordiale-ui.po")),
        ("fr", include_str!("../lang/fr/LC_MESSAGES/cordiale-ui.po")),
        ("de", include_str!("../lang/de/LC_MESSAGES/cordiale-ui.po")),
        ("es", include_str!("../lang/es/LC_MESSAGES/cordiale-ui.po")),
    ] {
        for msgid in MSGIDS {
            let line = format!("msgid \"{msgid}\"");
            let msgstr = catalog
                .lines()
                .skip_while(|l| *l != line)
                .nth(1)
                .unwrap_or_else(|| panic!("{lang}: missing msgid"));
            assert!(msgstr.len() > "msgstr \"\"".len(), "{lang}: {msgstr}");
            assert_eq!(msgstr.matches("{}").count(), 3, "{lang}: {msgstr}");
            assert!(msgstr.contains("/e2e pair"), "{lang}: {msgstr}");
        }
        assert!(
            !catalog.contains("Pair this device with a listed device first"),
            "{lang}"
        );
    }
}

/// The replaced-identity advice starts with `/e2e forget`, and the forget
/// texts exist in every catalog with the command they name.
#[test]
fn forget_recovery_texts_exist_in_every_catalog() {
    const MSGIDS: [(&str, &str); 5] = [
        (
            "{} Devices: {}. This device holds the old keys, so a pairing cannot work yet. Type /e2e forget on this device: it asks for a confirmation and removes only the keys of this device. Then type /e2e pair on a listed device that holds the identity of the server. {}",
            "/e2e forget",
        ),
        (
            "This removes the old E2E keys of this device. The identity on the server stays. To confirm, type /e2e forget yes.",
            "/e2e forget yes",
        ),
        (
            "The old E2E keys were removed. Type /e2e pair on a listed device. {}",
            "/e2e pair",
        ),
        ("The old E2E keys were not removed.", ""),
        (
            "This device has no replaced E2E identity. Nothing was removed.",
            "",
        ),
    ];
    let slint = include_str!("../ui/appwindow.slint");
    for (msgid, _) in MSGIDS {
        assert!(slint.contains(&format!("@tr(\"{msgid}\"")), "{msgid}");
    }
    for (lang, catalog) in [
        ("it", include_str!("../lang/it/LC_MESSAGES/cordiale-ui.po")),
        ("fr", include_str!("../lang/fr/LC_MESSAGES/cordiale-ui.po")),
        ("de", include_str!("../lang/de/LC_MESSAGES/cordiale-ui.po")),
        ("es", include_str!("../lang/es/LC_MESSAGES/cordiale-ui.po")),
    ] {
        for (msgid, command) in MSGIDS {
            let line = format!("msgid \"{msgid}\"");
            let msgstr = catalog
                .lines()
                .skip_while(|l| *l != line)
                .nth(1)
                .unwrap_or_else(|| panic!("{lang}: missing msgid"));
            assert!(msgstr.len() > "msgstr \"\"".len(), "{lang}: {msgstr}");
            assert!(msgstr.contains(command), "{lang}: {command}");
            assert_eq!(msgstr.matches("{}").count(), msgid.matches("{}").count());
        }
    }
}

/// The example masks in the ban-type picker and the ignore-mask hint are
/// IRC syntax, not prose: every catalog must keep them as in the source.
#[test]
fn translated_labels_keep_the_irc_mask_examples() {
    const LABELS: [(&str, &str); 4] = [
        ("Nick (nick!*@*)", "nick!*@*"),
        ("Host (*!*@host)", "*!*@host"),
        ("User and host (*!user@host)", "*!user@host"),
        ("Mask (nick!user@host)", "nick!user@host"),
    ];
    let slint = include_str!("../ui/appwindow.slint");
    for (msgid, _) in LABELS {
        assert!(slint.contains(&format!("@tr(\"{msgid}\"")), "{msgid}");
    }

    for (lang, catalog) in [
        ("it", include_str!("../lang/it/LC_MESSAGES/cordiale-ui.po")),
        ("fr", include_str!("../lang/fr/LC_MESSAGES/cordiale-ui.po")),
        ("de", include_str!("../lang/de/LC_MESSAGES/cordiale-ui.po")),
        ("es", include_str!("../lang/es/LC_MESSAGES/cordiale-ui.po")),
    ] {
        for (label, mask) in LABELS {
            let msgid = format!("msgid \"{label}\"");
            let msgstr = catalog
                .lines()
                .skip_while(|line| *line != msgid)
                .nth(1)
                .unwrap_or_else(|| panic!("{lang}: missing msgid {label}"));
            assert!(
                msgstr.starts_with("msgstr \"") && msgstr.contains(&format!("({mask})")),
                "{lang}: {msgstr}"
            );
        }
    }
}

#[test]
fn a_rejected_date_format_has_its_own_message() {
    assert_eq!(display_prefs_error_key(Some(422)), "display-prefs-rejected");
    assert_eq!(
        display_prefs_error_key(Some(500)),
        "display-prefs-save-failed"
    );
    assert_eq!(display_prefs_error_key(None), "display-prefs-save-failed");
}

fn ignore_entry(mask: &str, text_pattern: Option<&str>) -> IgnoreEntry {
    IgnoreEntry {
        mask: mask.to_string(),
        text_pattern: text_pattern.map(str::to_string),
    }
}

#[test]
fn nick_menu_offers_ignore_or_unignore_from_the_plain_rules() {
    let masks = vec!["Spammer!*@*".to_string(), "other!*@*".to_string()];
    // No rule: the menu offers Ignore.
    assert!(!nick_is_ignored("alice", &masks));
    // A plain rule, whatever the case: the menu offers Unignore.
    assert!(nick_is_ignored("spammer", &masks));
    assert!(nick_is_ignored("OTHER", &masks));
    // A wider mask is not the nick rule.
    assert!(!nick_is_ignored("alice", &["*!*@host.example".to_string()]));
    assert!(!nick_is_ignored("alice", &[]));
}

#[test]
fn nick_menu_finds_only_the_plain_nick_rule() {
    let entries = vec![
        ignore_entry("relay!*@*", Some("<spammer>*")),
        ignore_entry("spammer!*@host.example", None),
        ignore_entry("Spammer!*@*", None),
        ignore_entry("spammer!*@*", Some("buy*")),
    ];
    let rule = plain_nick_rule(&entries, "spammer").expect("plain rule");
    assert_eq!(rule, &entries[2]);
    assert_eq!(nick_ignore_mask("spammer"), "spammer!*@*");
    // A nick that has only a pattern rule or a wider mask has no plain rule.
    assert!(plain_nick_rule(&entries[..2], "spammer").is_none());
    assert!(plain_nick_rule(&entries[3..], "spammer").is_none());
    assert!(plain_nick_rule(&entries, "relay").is_none());
}

#[test]
fn nick_menu_reports_both_request_outcomes() {
    assert_eq!(
        member_ignore_status(true, "alice", None),
        ("ignore-added", "alice".to_string())
    );
    assert_eq!(
        member_ignore_status(false, "alice", None),
        ("ignore-removed", "alice".to_string())
    );
    let rejected = |code: Option<&str>| GrappaClientError::Rejected {
        status: cordiale_core::client::StatusCode::UNPROCESSABLE_ENTITY,
        code: code.map(str::to_string),
        retry_after: None,
    };
    assert_eq!(
        member_ignore_status(true, "alice", Some(&rejected(Some("invalid_mask")))),
        ("ignore-invalid-mask", "Ignore alice".to_string())
    );
    assert_eq!(
        member_ignore_status(false, "alice", Some(&rejected(None))),
        ("command-failed", "Unignore alice".to_string())
    );
}

#[test]
fn nick_menu_state_follows_the_list_a_change_returns() {
    let ui = slint::Weak::<AppWindow>::default();
    let mut state = WorkerState::new();
    let response = |entries: serde_json::Value| -> cordiale_core::profile::IgnoreMutationResponse {
        serde_json::from_value(serde_json::json!({
            "entries": entries,
            "mask": "alice!*@*",
            "text_pattern": null,
            "outcome": "added",
        }))
        .expect("response")
    };
    let added = Ok(response(serde_json::json!([
        { "mask": "alice!*@*", "text_pattern": null },
        { "mask": "bob!*@*", "text_pattern": "hi*" },
    ])));
    remember_window_ignores(&mut state, &ui, "libera", &added);
    let stored = &state.prefs.window_ignores["libera"];
    assert!(plain_nick_rule(stored, "alice").is_some());
    assert!(plain_nick_rule(stored, "bob").is_none());
    // A refused change keeps the list that was there.
    let refused = Err(GrappaClientError::InvalidUrl("x".into()));
    remember_window_ignores(&mut state, &ui, "libera", &refused);
    assert_eq!(state.prefs.window_ignores["libera"].len(), 2);
    // A removal returns the list without the rule.
    let removed = Ok(response(serde_json::json!([])));
    remember_window_ignores(&mut state, &ui, "libera", &removed);
    assert!(state.prefs.window_ignores["libera"].is_empty());
    assert!(!state.prefs.window_ignores.contains_key("oftc"));
}

#[test]
fn nick_menu_texts_are_translated() {
    let slint = include_str!("../ui/appwindow.slint");
    for msgid in [
        "Ignore",
        "Unignore",
        "Ignoring {}.",
        "No longer ignoring {}.",
    ] {
        assert!(slint.contains(&format!("@tr(\"{msgid}\"")), "{msgid}");
    }
    for (lang, catalog) in [
        ("it", include_str!("../lang/it/LC_MESSAGES/cordiale-ui.po")),
        ("fr", include_str!("../lang/fr/LC_MESSAGES/cordiale-ui.po")),
        ("de", include_str!("../lang/de/LC_MESSAGES/cordiale-ui.po")),
        ("es", include_str!("../lang/es/LC_MESSAGES/cordiale-ui.po")),
    ] {
        for msgid in [
            "Ignore",
            "Unignore",
            "Ignoring {}.",
            "No longer ignoring {}.",
        ] {
            let line = format!("msgid \"{msgid}\"");
            let msgstr = catalog
                .lines()
                .skip_while(|found| *found != line)
                .nth(1)
                .unwrap_or_else(|| panic!("{lang}: missing msgid {msgid}"));
            assert!(
                msgstr.starts_with("msgstr \"") && msgstr.len() > "msgstr \"\"".len(),
                "{lang}: {msgstr}"
            );
            assert_eq!(
                msgstr.contains("{}"),
                msgid.contains("{}"),
                "{lang}: {msgstr}"
            );
        }
    }
}

#[test]
fn ignore_refusals_name_the_field_the_user_got_wrong() {
    let rejected = |code: Option<&str>| GrappaClientError::Rejected {
        status: cordiale_core::client::StatusCode::UNPROCESSABLE_ENTITY,
        code: code.map(str::to_string),
        retry_after: None,
    };
    assert_eq!(
        ignore_error_key(&rejected(Some("invalid_text_pattern"))),
        "invalid-text-pattern"
    );
    assert_eq!(
        ignore_error_key(&rejected(Some("invalid_mask"))),
        "invalid-mask"
    );
    assert_eq!(ignore_error_key(&rejected(None)), "failed");
    assert_eq!(
        ignore_error_key(&GrappaClientError::InvalidUrl("x".into())),
        "failed"
    );
}

#[test]
fn a_blank_settings_pattern_is_the_plain_mask_rule() {
    assert_eq!(ignore_pattern_from_ui(""), None);
    assert_eq!(ignore_pattern_from_ui("   "), None);
    assert_eq!(
        ignore_pattern_from_ui("  <Some Nick>  says * "),
        Some("<Some Nick>  says *".to_string())
    );
}

#[test]
fn chat_header_prefixes_the_destination_and_preserves_window_details() {
    let user = vec!["S".into(), "i".into(), "r".into()];
    let channel = vec!["r".into(), "n".into(), "t".into()];
    let details = window_status_line("azzurra", Some(&user), "#grappa", Some(&channel));
    assert_eq!(
        format_chat_header("Connected to: https://server.grappa.tls", &details),
        "Connected to: https://server.grappa.tls - azzurra +Sir - #grappa +rnt"
    );
    assert_eq!(format_chat_header("", &details), details);
    assert_eq!(
        format_chat_header("Connected to: https://server.grappa.tls", ""),
        "Connected to: https://server.grappa.tls"
    );
}

#[test]
fn window_status_line_joins_network_and_window_with_their_flags() {
    let modes = |letters: &[&str]| letters.iter().map(|m| m.to_string()).collect::<Vec<_>>();
    let user = modes(&["S", "i", "r"]);
    let channel = modes(&["r", "n", "t"]);
    assert_eq!(
        window_status_line("Azzurra", Some(&user), "#grappa", Some(&channel)),
        "Azzurra +Sir - #grappa +rnt"
    );
    // No snapshot yet, or an empty one: no invented `+`.
    assert_eq!(
        window_status_line("Azzurra", None, "#grappa", None),
        "Azzurra - #grappa"
    );
    assert_eq!(
        window_status_line("Azzurra", Some(&[]), "#grappa", Some(&[])),
        "Azzurra - #grappa"
    );
    // A DM or `$server` window carries the user modes only.
    assert_eq!(
        window_status_line("Azzurra", Some(&user), "vjt", None),
        "Azzurra +Sir - vjt"
    );
}

#[test]
fn window_status_follows_the_active_window_and_never_leaks_flags() {
    let mut state = WorkerState::new();
    state
        .networks
        .user_modes_by_network
        .insert("azzurra".into(), vec!["i".into(), "r".into()]);
    state.transcript.channel_modes.insert(
        ("azzurra".into(), "#grappa".into()),
        ChannelModes {
            modes: vec!["n".into(), "t".into()],
            params: HashMap::new(),
        },
    );
    assert_eq!(window_status_for(&state), "");

    state.windows.current_channel = Some(("azzurra".into(), "#grappa".into()));
    assert_eq!(window_status_for(&state), "azzurra +ir - #grappa +nt");

    // A live channel-mode snapshot replaces the old flags.
    state.transcript.channel_modes.insert(
        ("azzurra".into(), "#grappa".into()),
        ChannelModes {
            modes: vec!["m".into()],
            params: HashMap::new(),
        },
    );
    assert_eq!(window_status_for(&state), "azzurra +ir - #grappa +m");

    // Another network's window: its own (missing) snapshots, nothing
    // carried over from the last one.
    state.windows.current_channel = Some(("libera".into(), "#rust".into()));
    assert_eq!(window_status_for(&state), "libera - #rust");

    // The server window and a DM show no channel modes, even when a
    // channel of that name happens to hold a snapshot.
    state.windows.current_channel = Some(("azzurra".into(), SERVER_WINDOW_NAME.into()));
    assert_eq!(window_status_for(&state), "azzurra +ir - $server");
    state.transcript.channel_modes.insert(
        ("azzurra".into(), "vjt".into()),
        ChannelModes {
            modes: vec!["s".into()],
            params: HashMap::new(),
        },
    );
    state.windows.current_channel = Some(("azzurra".into(), "vjt".into()));
    state.windows.current_query = true;
    assert_eq!(window_status_for(&state), "azzurra +ir - vjt");
}

#[test]
fn render_message_formats_a_ctcp_action_as_a_sentence() {
    let inner = serde_json::json!({
        "kind": "action",
        "sender": "vjt",
        "body": "waves hello",
    });
    let rendered = render_message(&inner, None);
    assert_eq!(rendered.nick, None);
    assert_eq!(rendered.text, "* vjt waves hello");
    assert!(rendered.italic);
}

#[test]
fn render_message_unwraps_ctcp_actions_in_live_and_history_rows() {
    for (body, text) in [
        (Some("\u{1}ACTION glompa\u{1}"), "glompa"),
        (Some("\u{1}ACTION glompa"), "glompa"),
        (Some("glompa"), "glompa"),
        (Some("ACTION glompa"), "ACTION glompa"),
        (Some("\u{1}ACTION  caffè 🙂 \u{1}"), " caffè 🙂 "),
        (
            Some("\u{1}ACTION \u{03}4ciao\u{03}\u{1}"),
            "\u{03}4ciao\u{03}",
        ),
        (Some("\u{1}ACTION \u{1}"), ""),
        (Some("\u{1}ACTION "), ""),
        (Some(""), ""),
        (None, ""),
    ] {
        let payload = serde_json::json!({
            "kind": "action", "sender": "vash909", "body": body,
            "id": 42, "server_time": 1790000000000_i64,
        });
        for rendered in [
            render_message(&payload, None),
            render_history_entry(&payload),
        ] {
            assert_eq!(rendered.text, format!("* vash909 {text}"), "{body:?}");
            assert_eq!(rendered.nick, None);
            assert!(rendered.italic);
            assert_eq!(rendered.message_id, Some(42));
            assert_eq!(rendered.server_time, Some(1790000000000));
        }
    }
}

#[test]
fn only_message_envelopes_render_as_chat_lines() {
    assert!(renders_as_chat_line("message"));
    // Every other kind has its own handler or explicit no-op; none may
    // reach the chat-line path and leak as raw JSON.
    for kind in [
        "channel_created",
        "bundle_hash",
        "mentions_bundle",
        "members_seeded",
        "topic_changed",
        "joined",
        "server_settings_changed",
    ] {
        assert!(!renders_as_chat_line(kind), "{kind}");
    }
    // "parted" is confirmed never to be sent by the server, so it is
    // not a protocol kind at all.
    assert!(ClientEventKind::from_wire_name("parted").is_none());
    assert!(ClientEventKind::from_wire_name("channel_created").is_some());
}

#[test]
fn parse_connection_progress_accepts_only_the_user_topic_and_known_network() {
    let known: HashMap<String, i64> = HashMap::from([("libera".to_string(), 1)]);
    let topic = "grappa:user:vjt";
    let payload = serde_json::json!({
        "kind": "connection_progress",
        "network": "libera",
        "state": "connecting",
        "future_field": true
    });
    assert_eq!(
        parse_connection_progress(&payload, topic, "vjt", &known),
        Some(("libera".to_string(), ConnectionProgressState::Connecting))
    );
    let connected = serde_json::json!({
        "kind": "connection_progress",
        "network": "libera",
        "state": "connected"
    });
    assert_eq!(
        parse_connection_progress(&connected, topic, "vjt", &known),
        Some(("libera".to_string(), ConnectionProgressState::Connected))
    );

    // Wrong carrier: another user's topic, or a channel-shaped topic.
    assert_eq!(
        parse_connection_progress(&payload, "grappa:user:other", "vjt", &known),
        None
    );
    assert_eq!(
        parse_connection_progress(
            &payload,
            "grappa:user:vjt/network:libera/channel:#rust",
            "vjt",
            &known
        ),
        None
    );

    for invalid in [
        serde_json::json!({"kind": "connection_state_changed", "network": "libera", "state": "connecting"}),
        serde_json::json!({"kind": "connection_progress", "network": "oftc", "state": "connecting"}),
        serde_json::json!({"kind": "connection_progress", "network": "", "state": "connecting"}),
        serde_json::json!({"kind": "connection_progress", "network": "libera", "state": "failed"}),
        serde_json::json!({"kind": "connection_progress", "network": "libera"}),
        serde_json::json!({"kind": "connection_progress", "state": "connecting"}),
        serde_json::json!({"kind": "connection_progress", "network": 1, "state": "connecting"}),
    ] {
        assert_eq!(
            parse_connection_progress(&invalid, topic, "vjt", &known),
            None,
            "{invalid} must be rejected"
        );
    }
}

#[test]
fn connection_progress_toggles_the_badge_idempotently() {
    let mut connecting = std::collections::HashSet::new();
    assert!(apply_connection_progress(
        &mut connecting,
        "libera",
        ConnectionProgressState::Connecting
    ));
    assert!(!apply_connection_progress(
        &mut connecting,
        "libera",
        ConnectionProgressState::Connecting
    ));
    assert!(connecting.contains("libera"));
    assert!(apply_connection_progress(
        &mut connecting,
        "libera",
        ConnectionProgressState::Connected
    ));
    assert!(!apply_connection_progress(
        &mut connecting,
        "libera",
        ConnectionProgressState::Connected
    ));
    assert!(connecting.is_empty());
}

#[test]
fn parse_recover_progress_validates_carrier_enums_and_open_reason() {
    let topic = "grappa:user:vjt";
    let payload = serde_json::json!({
        "kind": "recover_progress",
        "network": "azzurra",
        "step": "identify",
        "status": "failed",
        "reason": "wrong_password",
        "future_field": 1
    });
    assert_eq!(
        parse_recover_progress(&payload, topic, "vjt"),
        Some((
            "azzurra".to_string(),
            RecoverStepEntry {
                step: RecoverStep::Identify,
                status: RecoverStepStatus::Failed,
                reason: Some("wrong_password".to_string()),
            }
        ))
    );
    // A reason token the client doesn't know yet is kept, not rejected.
    let future_reason = serde_json::json!({
        "kind": "recover_progress",
        "network": "azzurra",
        "step": "release",
        "status": "ok",
        "reason": "some_future_reason"
    });
    assert_eq!(
        parse_recover_progress(&future_reason, topic, "vjt").map(|(_, entry)| entry.reason),
        Some(Some("some_future_reason".to_string()))
    );
    let running = serde_json::json!({
        "kind": "recover_progress",
        "network": "azzurra",
        "step": "nick",
        "status": "running",
        "reason": null
    });
    assert_eq!(
        parse_recover_progress(&running, topic, "vjt").map(|(_, entry)| entry.status),
        Some(RecoverStepStatus::Running)
    );

    assert_eq!(
        parse_recover_progress(&payload, "grappa:user:other", "vjt"),
        None
    );
    for invalid in [
        serde_json::json!({"kind": "recover_result", "network": "azzurra", "step": "nick", "status": "ok", "reason": null}),
        serde_json::json!({"kind": "recover_progress", "network": "", "step": "nick", "status": "ok", "reason": null}),
        serde_json::json!({"kind": "recover_progress", "network": "azzurra", "step": "ghost", "status": "ok", "reason": null}),
        serde_json::json!({"kind": "recover_progress", "network": "azzurra", "step": "nick", "status": "done", "reason": null}),
        serde_json::json!({"kind": "recover_progress", "network": "azzurra", "step": "nick", "status": "ok"}),
        serde_json::json!({"kind": "recover_progress", "network": "azzurra", "step": "nick", "status": "ok", "reason": 3}),
    ] {
        assert_eq!(
            parse_recover_progress(&invalid, topic, "vjt"),
            None,
            "{invalid} must be rejected"
        );
    }
}

#[test]
fn recover_progress_opens_isolates_and_upserts_like_cicchetto() {
    let entry = |step, status| RecoverStepEntry {
        step,
        status,
        reason: None,
    };
    let mut panel = None;
    assert!(apply_recover_progress(
        &mut panel,
        "azzurra",
        entry(RecoverStep::Identify, RecoverStepStatus::Running)
    ));
    assert!(apply_recover_progress(
        &mut panel,
        "azzurra",
        entry(RecoverStep::Nick, RecoverStepStatus::Running)
    ));
    // A known step is replaced in place, keeping the original order.
    assert!(apply_recover_progress(
        &mut panel,
        "azzurra",
        entry(RecoverStep::Identify, RecoverStepStatus::Done)
    ));
    // Duplicates are no-ops.
    assert!(!apply_recover_progress(
        &mut panel,
        "azzurra",
        entry(RecoverStep::Identify, RecoverStepStatus::Done)
    ));
    // Another network never mixes into the open panel.
    assert!(!apply_recover_progress(
        &mut panel,
        "libera",
        entry(RecoverStep::Release, RecoverStepStatus::Failed)
    ));
    let open = panel.clone().unwrap();
    assert_eq!(open.network, "azzurra");
    assert_eq!(
        open.steps,
        vec![
            entry(RecoverStep::Identify, RecoverStepStatus::Done),
            entry(RecoverStep::Nick, RecoverStepStatus::Running),
        ]
    );

    // After a dismiss, the next progress event reopens a fresh panel.
    panel = None;
    assert!(apply_recover_progress(
        &mut panel,
        "libera",
        entry(RecoverStep::Register, RecoverStepStatus::Running)
    ));
    assert_eq!(panel.unwrap().network, "libera");
}

#[test]
fn parse_recover_result_keeps_the_terminal_event_with_any_reason() {
    let topic = "grappa:user:vjt";
    let failed = serde_json::json!({
        "kind": "recover_result",
        "network": "azzurra",
        "outcome": "failed",
        "reason": "a_reason_added_later",
        "future_field": []
    });
    assert_eq!(
        parse_recover_result(&failed, topic, "vjt"),
        Some((
            "azzurra".to_string(),
            RecoverOutcome::Failed,
            Some("a_reason_added_later".to_string())
        ))
    );
    let succeeded = serde_json::json!({
        "kind": "recover_result",
        "network": "azzurra",
        "outcome": "succeeded",
        "reason": null
    });
    assert_eq!(
        parse_recover_result(&succeeded, topic, "vjt"),
        Some(("azzurra".to_string(), RecoverOutcome::Succeeded, None))
    );
    assert_eq!(
        parse_recover_result(&succeeded, "grappa:user:other", "vjt"),
        None
    );
    for invalid in [
        serde_json::json!({"kind": "recover_progress", "network": "azzurra", "outcome": "failed", "reason": null}),
        serde_json::json!({"kind": "recover_result", "network": "", "outcome": "failed", "reason": null}),
        serde_json::json!({"kind": "recover_result", "network": "azzurra", "outcome": "partial", "reason": null}),
        serde_json::json!({"kind": "recover_result", "network": "azzurra", "outcome": "failed"}),
        serde_json::json!({"kind": "recover_result", "network": "azzurra", "outcome": "failed", "reason": false}),
    ] {
        assert_eq!(
            parse_recover_result(&invalid, topic, "vjt"),
            None,
            "{invalid} must be rejected"
        );
    }
}

#[test]
fn recover_result_only_concludes_the_open_panel_of_its_network() {
    // No panel open (dismissed, or progress never arrived): no-op.
    let mut panel = None;
    assert!(!apply_recover_result(
        &mut panel,
        "azzurra",
        RecoverOutcome::Succeeded,
        None
    ));
    assert!(panel.is_none());

    assert!(apply_recover_progress(
        &mut panel,
        "azzurra",
        RecoverStepEntry {
            step: RecoverStep::Identify,
            status: RecoverStepStatus::Failed,
            reason: Some("wrong_password".to_string()),
        }
    ));
    // Another network cannot conclude it.
    assert!(!apply_recover_result(
        &mut panel,
        "libera",
        RecoverOutcome::Succeeded,
        None
    ));
    assert_eq!(panel.as_ref().unwrap().outcome, None);

    assert!(apply_recover_result(
        &mut panel,
        "azzurra",
        RecoverOutcome::Failed,
        Some("wrong_password".to_string())
    ));
    // Replaying the same result is a no-op.
    assert!(!apply_recover_result(
        &mut panel,
        "azzurra",
        RecoverOutcome::Failed,
        Some("wrong_password".to_string())
    ));
    let open = panel.unwrap();
    assert_eq!(open.outcome, Some(RecoverOutcome::Failed));
    assert_eq!(open.outcome_reason.as_deref(), Some("wrong_password"));
    assert_eq!(open.steps.len(), 1);
}

#[test]
fn parse_web_session_severed_accepts_any_string_code_on_the_user_topic() {
    let topic = "grappa:user:vjt";
    let flood = serde_json::json!({
        "kind": "web_session_severed",
        "code": "rate_limit_flood",
        "future_field": true
    });
    assert_eq!(
        parse_web_session_severed(&flood, topic, "vjt").as_deref(),
        Some("rate_limit_flood")
    );
    // A code added by a later server still signs the client out.
    let future_code = serde_json::json!({"kind": "web_session_severed", "code": "admin_revoked"});
    assert_eq!(
        parse_web_session_severed(&future_code, topic, "vjt").as_deref(),
        Some("admin_revoked")
    );

    assert_eq!(
        parse_web_session_severed(&flood, "grappa:user:other", "vjt"),
        None
    );
    assert_eq!(
        parse_web_session_severed(
            &flood,
            "grappa:user:vjt/network:libera/channel:#rust",
            "vjt"
        ),
        None
    );
    for invalid in [
        serde_json::json!({"kind": "web_session_severed"}),
        serde_json::json!({"kind": "web_session_severed", "code": null}),
        serde_json::json!({"kind": "web_session_severed", "code": 429}),
        serde_json::json!({"kind": "connection_progress", "code": "rate_limit_flood"}),
    ] {
        assert_eq!(
            parse_web_session_severed(&invalid, topic, "vjt"),
            None,
            "{invalid} must be rejected"
        );
    }
}

fn who_user_json(nick: &str) -> Value {
    serde_json::json!({
        "nick": nick,
        "user": "~u",
        "host": "example.org",
        "server": "irc.example.org",
        "modes": "H@",
        "channel": "#rust",
        "hops": 0,
        "realname": "Real Name"
    })
}

#[test]
fn parse_who_reply_is_strict_per_row() {
    let topic = "grappa:user:vjt";
    let mut nulls = who_user_json("bob");
    nulls["hops"] = Value::Null;
    nulls["realname"] = Value::Null;
    let payload = serde_json::json!({
        "kind": "who_reply",
        "network": "libera",
        "target": "#rust",
        "users": [who_user_json("alice"), nulls],
        "future_field": 1
    });
    let reply = parse_who_reply(&payload, topic, "vjt").expect("valid who_reply");
    assert_eq!(reply.network, "libera");
    assert_eq!(reply.target, "#rust");
    assert_eq!(reply.users.len(), 2);
    assert_eq!(reply.users[0].hops, Some(0));
    assert_eq!(reply.users[1].hops, None);
    assert_eq!(reply.users[1].realname, None);

    let empty = serde_json::json!({
        "kind": "who_reply", "network": "libera", "target": "#rust", "users": []
    });
    let view = who_reply_view(&parse_who_reply(&empty, topic, "vjt").unwrap());
    assert_eq!(view.rows, vec![("who-empty".to_string(), String::new())]);

    assert!(parse_who_reply(&payload, "grappa:user:other", "vjt").is_none());
    // One malformed row drops the whole bundle.
    let mut bad_row = who_user_json("carol");
    bad_row["modes"] = Value::Null;
    let mut missing_realname = who_user_json("dave");
    missing_realname.as_object_mut().unwrap().remove("realname");
    let mut string_hops = who_user_json("erin");
    string_hops["hops"] = serde_json::json!("2");
    for bad in [bad_row, missing_realname, string_hops] {
        let payload = serde_json::json!({
            "kind": "who_reply",
            "network": "libera",
            "target": "#rust",
            "users": [who_user_json("alice"), bad]
        });
        assert!(parse_who_reply(&payload, topic, "vjt").is_none());
    }
    let no_users = serde_json::json!({"kind": "who_reply", "network": "libera", "target": "#rust"});
    assert!(parse_who_reply(&no_users, topic, "vjt").is_none());
}

#[test]
fn parse_server_reply_accepts_only_the_four_sources_and_string_lines() {
    let topic = "grappa:user:vjt";
    for source in ["info", "version", "motd", "admin"] {
        let payload = serde_json::json!({
            "kind": "server_reply",
            "network": "libera",
            "source": source,
            "lines": ["first line", "", "  indented"],
            "future_field": null
        });
        let (network, parsed, lines) =
            parse_server_reply(&payload, topic, "vjt").expect("valid server_reply");
        assert_eq!(network, "libera");
        assert_eq!(parsed, source);
        assert_eq!(lines, vec!["first line", "", "  indented"]);
    }
    let empty = serde_json::json!({
        "kind": "server_reply", "network": "libera", "source": "motd", "lines": []
    });
    let (network, source, lines) = parse_server_reply(&empty, topic, "vjt").unwrap();
    assert_eq!(
        server_reply_view(&network, source, &lines).rows,
        vec![("reply-empty".to_string(), String::new())]
    );
    for invalid in [
        serde_json::json!({"kind": "server_reply", "network": "libera", "source": "stats", "lines": []}),
        serde_json::json!({"kind": "server_reply", "network": "libera", "source": "motd", "lines": ["ok", 7]}),
        serde_json::json!({"kind": "server_reply", "network": "libera", "source": "motd"}),
        serde_json::json!({"kind": "server_reply", "network": "", "source": "motd", "lines": []}),
    ] {
        assert!(
            parse_server_reply(&invalid, topic, "vjt").is_none(),
            "{invalid}"
        );
    }
    assert!(parse_server_reply(&empty, "grappa:user:other", "vjt").is_none());
}

#[test]
fn server_reply_commands_map_to_their_verbs() {
    let request = |verb: &'static str, payload: Value| ReplyCommand::Request { verb, payload };
    assert_eq!(
        parse_reply_command("/info", "#rust"),
        Some(request("info", serde_json::json!({})))
    );
    assert_eq!(
        parse_reply_command("/version", "#rust"),
        Some(request("version", serde_json::json!({})))
    );
    assert_eq!(
        parse_reply_command("/motd", "#rust"),
        Some(request("motd", serde_json::json!({})))
    );
    assert_eq!(
        parse_reply_command("/motd irc.example.org", "#rust"),
        Some(request(
            "motd",
            serde_json::json!({"target": "irc.example.org"})
        ))
    );
    assert_eq!(
        parse_reply_command("/admin hub.example.org", "#rust"),
        Some(request(
            "admin",
            serde_json::json!({"target": "hub.example.org"})
        ))
    );
}

fn whois_bundle_json() -> Value {
    serde_json::json!({
        "kind": "whois_bundle",
        "network": "libera",
        "target": "alice",
        "source": "user",
        "user": "~alice",
        "host": "example.org",
        "realname": "Alice",
        "server": "irc.example.org",
        "server_info": "Example IRC",
        "is_operator": false,
        "oper_text": null,
        "idle_seconds": 3725,
        "signon": null,
        "channels": ["#rust", "@#cordiale"],
        "using_ssl": true,
        "is_registered": true,
        "is_admin": false,
        "is_services_admin": false,
        "is_helper": false,
        "is_chanop": false,
        "is_agent": false,
        "is_java": false,
        "umodes": null,
        "away_message": null,
        "actually_host": null,
        "actually_ip": null,
        "account": "alice",
        "secure": true,
        "secure_cipher": "TLS_AES_256_GCM_SHA384",
        "certfp": null,
        "extra_lines": [{"numeric": 320, "text": "is a bot"}],
        "avatar_url": null,
        "future_field": {}
    })
}

#[test]
fn a_rail_whois_reply_fills_the_side_column_without_a_popup() {
    let topic = "grappa:user:vjt";
    let ui = slint::Weak::default();
    let mut state = WorkerState::new();
    state.conn.identifier = Some("vjt".to_string());
    state.windows.current_query = true;
    state.windows.current_channel = Some(("libera".to_string(), "alice".to_string()));
    sync_side_whois(&mut state, &ui);

    let mut rail = whois_bundle_json();
    rail["source"] = serde_json::json!("rail");
    handle_whois_bundle(&mut state, &ui, topic, &rail);
    assert!(state.panels.reply_view.is_none());
    assert!(state.panels.whois_card.is_none());
    let view = state.panels.side_whois.view();
    assert_eq!(view.state, "ready");
    assert_eq!(view.rows, whois_view_rows(&rail));

    // A manual reply opens the popup as before.
    handle_whois_bundle(&mut state, &ui, topic, &whois_bundle_json());
    assert_eq!(
        state.panels.reply_view.as_ref().map(|view| view.kind),
        Some("whois_bundle")
    );
    assert!(state.panels.whois_card.is_some());
}

fn whois_view_rows(payload: &Value) -> Vec<(String, String)> {
    let bundle = parse_whois_bundle(payload, "grappa:user:vjt", "vjt").expect("valid bundle");
    whois_bundle_view(&bundle).rows
}

#[test]
fn parse_whois_bundle_is_strict_per_field() {
    let topic = "grappa:user:vjt";
    let bundle = parse_whois_bundle(&whois_bundle_json(), topic, "vjt").expect("valid bundle");
    assert_eq!(bundle.target, "alice");
    assert_eq!(bundle.idle_seconds, Some(3725));
    assert_eq!(
        bundle.channels,
        Some(vec!["#rust".to_string(), "@#cordiale".to_string()])
    );
    assert_eq!(
        bundle.extra_lines,
        Some(vec![(320, "is a bot".to_string())])
    );
    assert_eq!(bundle.avatar_url, None);

    let view = whois_bundle_view(&bundle);
    assert_eq!(view.kind, "whois_bundle");
    assert_eq!(view.subject, "alice");
    assert!(view.rows.contains(&(
        "whois-userhost".to_string(),
        "~alice@example.org".to_string()
    )));
    assert!(view
        .rows
        .contains(&("whois-idle".to_string(), "1:02:05".to_string())));
    assert!(view
        .rows
        .contains(&("whois-registered".to_string(), String::new())));
    assert!(view
        .rows
        .contains(&(String::new(), "320 is a bot".to_string())));

    // Tolerated: absent `source` (means user), `rail`, absent avatar.
    let mut tolerated = whois_bundle_json();
    let fields = tolerated.as_object_mut().unwrap();
    fields.remove("source");
    fields.remove("avatar_url");
    assert!(parse_whois_bundle(&tolerated, topic, "vjt").is_some());
    assert!(!bundle.rail);
    let mut rail = whois_bundle_json();
    rail["source"] = serde_json::json!("rail");
    assert!(parse_whois_bundle(&rail, topic, "vjt").expect("rail").rail);

    assert!(parse_whois_bundle(&whois_bundle_json(), "grappa:user:other", "vjt").is_none());
    let breakers: [(&str, Option<Value>); 6] = [
        ("source", Some(serde_json::json!("sidebar"))),
        ("is_admin", None),
        ("realname", None),
        ("extra_lines", None),
        ("channels", Some(serde_json::json!(["#ok", 3]))),
        ("idle_seconds", Some(serde_json::json!("12"))),
    ];
    for (key, replacement) in breakers {
        let mut broken = whois_bundle_json();
        match replacement {
            Some(value) => broken[key] = value,
            None => {
                broken.as_object_mut().unwrap().remove(key);
            }
        }
        assert!(
            parse_whois_bundle(&broken, topic, "vjt").is_none(),
            "{key} must invalidate the bundle"
        );
    }
}

#[test]
fn whois_bundle_shows_client_ips_only_when_the_server_sends_them() {
    let topic = "grappa:user:vjt";
    let rows_of = |payload: &Value| {
        let bundle = parse_whois_bundle(payload, topic, "vjt").expect("valid bundle");
        whois_bundle_view(&bundle).rows
    };
    let has = |rows: &[(String, String)], key: &str| rows.iter().any(|(label, _)| label == key);

    // Older server: both keys absent, no address rows.
    let rows = rows_of(&whois_bundle_json());
    assert!(!has(&rows, "whois-client-ipv4"));
    assert!(!has(&rows, "whois-client-ipv6"));
    assert!(!has(&rows, "whois-client-last-ip"));

    // Not entitled: both keys null.
    let mut payload = whois_bundle_json();
    payload["grappa_client_ips"] = Value::Null;
    payload["grappa_client_last_known_ip"] = Value::Null;
    let rows = rows_of(&payload);
    assert!(!has(&rows, "whois-client-ipv4"));
    assert!(!has(&rows, "whois-client-last-ip"));

    // IPv4 and IPv6 each get their own row.
    payload["grappa_client_ips"] = serde_json::json!(["2001:db8::7", "203.0.113.9"]);
    let rows = rows_of(&payload);
    assert!(rows.contains(&("whois-client-ipv4".to_string(), "203.0.113.9".to_string())));
    assert!(rows.contains(&("whois-client-ipv6".to_string(), "2001:db8::7".to_string())));
    assert!(!has(&rows, "whois-client-last-ip"));

    // Only IPv4: no IPv6 row.
    payload["grappa_client_ips"] = serde_json::json!(["203.0.113.9"]);
    assert!(!has(&rows_of(&payload), "whois-client-ipv6"));

    // No open socket: the last known login address shows.
    payload["grappa_client_ips"] = serde_json::json!([]);
    payload["grappa_client_last_known_ip"] = serde_json::json!("198.51.100.4");
    let rows = rows_of(&payload);
    assert!(rows.contains(&(
        "whois-client-last-ip".to_string(),
        "198.51.100.4".to_string()
    )));
    assert!(!has(&rows, "whois-client-ipv4"));

    // Malformed optional values never reject the bundle and never show.
    payload["grappa_client_ips"] = serde_json::json!(["not-an-ip", 7, "203.0.113.9"]);
    payload["grappa_client_last_known_ip"] = serde_json::json!("not-an-ip");
    let rows = rows_of(&payload);
    assert!(rows.contains(&("whois-client-ipv4".to_string(), "203.0.113.9".to_string())));
    assert!(!has(&rows, "whois-client-last-ip"));
    payload["grappa_client_ips"] = serde_json::json!("203.0.113.9");
    payload["grappa_client_last_known_ip"] = serde_json::json!(5);
    let rows = rows_of(&payload);
    assert!(!has(&rows, "whois-client-ipv4"));
    assert!(!has(&rows, "whois-client-last-ip"));
}

#[test]
fn whois_client_ips_leave_the_other_rows_and_fields_unchanged() {
    let topic = "grappa:user:vjt";
    let plain = parse_whois_bundle(&whois_bundle_json(), topic, "vjt").expect("valid bundle");
    let plain_rows = whois_bundle_view(&plain).rows;

    let mut payload = whois_bundle_json();
    payload["grappa_client_ips"] = serde_json::json!(["2001:db8::7", "203.0.113.9"]);
    let with_ips = parse_whois_bundle(&payload, topic, "vjt").expect("valid bundle");
    let view = whois_bundle_view(&with_ips);

    // The model keeps the target, the account and the avatar as before.
    assert_eq!(with_ips.target, plain.target);
    assert_eq!(with_ips.account, plain.account);
    assert_eq!(with_ips.avatar_url, plain.avatar_url);
    assert_eq!(view.subject, "alice");

    // Every earlier row stays in place; only the address rows are new.
    let kept: Vec<_> = view
        .rows
        .iter()
        .filter(|(label, _)| !label.starts_with("whois-client-"))
        .cloned()
        .collect();
    assert_eq!(kept, plain_rows);
    assert_eq!(view.rows.len(), plain_rows.len() + 2);

    // The address rows only repeat the server values: the legacy actual
    // address row is separate and no row holds an address from elsewhere.
    payload["actually_ip"] = serde_json::json!("198.51.100.77");
    let bundle = parse_whois_bundle(&payload, topic, "vjt").expect("valid bundle");
    let rows = whois_bundle_view(&bundle).rows;
    let value_of = |key: &str| {
        rows.iter()
            .find(|(label, _)| label == key)
            .map(|(_, value)| value.clone())
    };
    assert_eq!(value_of("whois-actually").as_deref(), Some("198.51.100.77"));
    assert_eq!(
        value_of("whois-client-ipv4").as_deref(),
        Some("203.0.113.9")
    );
    assert_eq!(
        value_of("whois-client-ipv6").as_deref(),
        Some("2001:db8::7")
    );
}

#[test]
fn whois_avatar_ready_patches_only_the_matching_open_card() {
    use cordiale_core::isupport::CaseMapping;
    let topic = "grappa:user:vjt";
    let payload = serde_json::json!({
        "kind": "whois_avatar_ready",
        "network": "libera",
        "nick": "ALICE",
        "avatar_url": "/networks/1/peer_avatar/alice"
    });
    let (network, nick, avatar_url) =
        parse_whois_avatar_ready(&payload, topic, "vjt").expect("valid avatar event");
    assert!(parse_whois_avatar_ready(&payload, "grappa:user:other", "vjt").is_none());
    for missing in ["network", "nick", "avatar_url"] {
        let mut broken = payload.clone();
        broken.as_object_mut().unwrap().remove(missing);
        assert!(parse_whois_avatar_ready(&broken, topic, "vjt").is_none());
    }

    // No open card: a late completion is a no-op.
    let mut card = None;
    assert!(!apply_whois_avatar_ready(
        &mut card,
        &network,
        &nick,
        avatar_url.clone(),
        CaseMapping::Rfc1459
    ));

    let mut bundle = parse_whois_bundle(&whois_bundle_json(), topic, "vjt").unwrap();
    bundle.target = "Alice[x]".to_string();
    card = Some(bundle);
    // A different network or nick never gets patched.
    assert!(!apply_whois_avatar_ready(
        &mut card,
        "oftc",
        "alice{x}",
        avatar_url.clone(),
        CaseMapping::Rfc1459
    ));
    assert!(!apply_whois_avatar_ready(
        &mut card,
        "libera",
        "bob",
        avatar_url.clone(),
        CaseMapping::Rfc1459
    ));
    // Same nick under the network's casemapping: patched once.
    assert!(apply_whois_avatar_ready(
        &mut card,
        "libera",
        "alice{x}",
        avatar_url.clone(),
        CaseMapping::Rfc1459
    ));
    assert!(!apply_whois_avatar_ready(
        &mut card,
        "libera",
        "alice{x}",
        avatar_url.clone(),
        CaseMapping::Rfc1459
    ));
    assert_eq!(
        card.unwrap().avatar_url.as_deref(),
        Some("/networks/1/peer_avatar/alice")
    );
}

#[test]
fn parse_whowas_bundle_separates_not_found_from_invalid() {
    let topic = "grappa:user:vjt";
    let found = serde_json::json!({
        "kind": "whowas_bundle",
        "network": "libera",
        "target": "oldnick",
        "user": "~old",
        "host": "example.org",
        "realname": "Old Nick",
        "server": "irc.example.org",
        "logoff_time": "Tue Sep 22 10:00:00 2026",
        "not_found": false
    });
    let view = parse_whowas_bundle(&found, topic, "vjt").expect("valid whowas");
    assert_eq!(view.kind, "whowas_bundle");
    assert_eq!(view.subject, "oldnick");
    assert_eq!(
        view.rows[0],
        ("whois-userhost".to_string(), "~old@example.org".to_string())
    );
    assert!(view.rows.contains(&(
        "whowas-logoff".to_string(),
        "Tue Sep 22 10:00:00 2026".to_string()
    )));

    let not_found = serde_json::json!({
        "kind": "whowas_bundle",
        "network": "libera",
        "target": "ghost",
        "user": null,
        "host": null,
        "realname": null,
        "server": null,
        "logoff_time": null,
        "not_found": true
    });
    assert_eq!(
        parse_whowas_bundle(&not_found, topic, "vjt").unwrap().rows,
        vec![("whowas-not-found".to_string(), String::new())]
    );

    assert!(parse_whowas_bundle(&found, "grappa:user:other", "vjt").is_none());
    for key in ["user", "logoff_time", "not_found", "target"] {
        let mut broken = found.clone();
        broken.as_object_mut().unwrap().remove(key);
        assert!(
            parse_whowas_bundle(&broken, topic, "vjt").is_none(),
            "{key}"
        );
    }
    let mut wrong_type = found.clone();
    wrong_type["not_found"] = serde_json::json!("no");
    assert!(parse_whowas_bundle(&wrong_type, topic, "vjt").is_none());

    assert_eq!(
        parse_reply_command("/whowas oldnick", "#rust"),
        Some(ReplyCommand::Request {
            verb: "whowas",
            payload: serde_json::json!({"nick": "oldnick"})
        })
    );
    assert_eq!(
        parse_reply_command("/whowas", "#rust"),
        Some(ReplyCommand::Usage)
    );
}

#[test]
fn parse_banlist_bundle_keeps_mode_and_entry_order() {
    let topic = "grappa:user:vjt";
    let payload = serde_json::json!({
        "kind": "banlist_bundle",
        "network": "libera",
        "channel": "#rust",
        "mode": "e",
        "entries": [
            {"mask": "*!*@a.example", "setter": "op", "set_ts": "1789900000"},
            {"mask": "*!*@b.example", "setter": null, "set_ts": null}
        ]
    });
    let view = parse_banlist_bundle(&payload, topic, "vjt").expect("valid banlist");
    assert_eq!(view.subject, "#rust +e");
    assert_eq!(
        view.rows,
        vec![
            (String::new(), "*!*@a.example — op 1789900000".to_string()),
            (String::new(), "*!*@b.example".to_string()),
        ]
    );
    let empty = serde_json::json!({
        "kind": "banlist_bundle", "network": "libera", "channel": "#rust",
        "mode": "b", "entries": []
    });
    assert_eq!(
        parse_banlist_bundle(&empty, topic, "vjt").unwrap().rows,
        vec![("banlist-empty".to_string(), String::new())]
    );
    assert!(parse_banlist_bundle(&payload, "grappa:user:other", "vjt").is_none());
    let mut no_mode = payload.clone();
    no_mode.as_object_mut().unwrap().remove("mode");
    assert!(parse_banlist_bundle(&no_mode, topic, "vjt").is_none());
    let mut bad_entry = payload.clone();
    bad_entry["entries"][1]["setter"] = serde_json::json!(5);
    assert!(parse_banlist_bundle(&bad_entry, topic, "vjt").is_none());
    let mut missing_ts = payload.clone();
    missing_ts["entries"][0]
        .as_object_mut()
        .unwrap()
        .remove("set_ts");
    assert!(parse_banlist_bundle(&missing_ts, topic, "vjt").is_none());
}

#[test]
fn banlist_command_defaults_to_the_open_channel() {
    let request = |payload: Value| ReplyCommand::Request {
        verb: "banlist",
        payload,
    };
    assert_eq!(
        parse_reply_command("/banlist", "#rust"),
        Some(request(serde_json::json!({"channel": "#rust"})))
    );
    assert_eq!(
        parse_reply_command("/banlist +e", "#rust"),
        Some(request(
            serde_json::json!({"channel": "#rust", "mode": "e"})
        ))
    );
    assert_eq!(
        parse_reply_command("/banlist #other I", "#rust"),
        Some(request(
            serde_json::json!({"channel": "#other", "mode": "I"})
        ))
    );
    // In a query window there is no channel to default to.
    assert_eq!(
        parse_reply_command("/banlist", "alice"),
        Some(ReplyCommand::Usage)
    );
}

#[test]
fn parse_auto_away_debounce_keeps_null_and_zero_distinct() {
    let topic = "grappa:user:vjt";
    let payload = |value: Value| serde_json::json!({"kind": "auto_away_debounce_changed", "auto_away_debounce_seconds": value});
    assert_eq!(
        parse_auto_away_debounce_changed(&payload(Value::Null), topic, "vjt"),
        Some(AutoAwayDebounce::ServerDefault)
    );
    assert_eq!(
        parse_auto_away_debounce_changed(&payload(serde_json::json!(0)), topic, "vjt"),
        Some(AutoAwayDebounce::Disabled)
    );
    assert_eq!(
        parse_auto_away_debounce_changed(&payload(serde_json::json!(300)), topic, "vjt"),
        Some(AutoAwayDebounce::Seconds(300))
    );
    assert_eq!(AutoAwayDebounce::Seconds(300).edit_text(), "300");

    for invalid in [
        payload(serde_json::json!(-1)),
        payload(serde_json::json!(1.5)),
        payload(serde_json::json!("300")),
        serde_json::json!({"kind": "auto_away_debounce_changed"}),
    ] {
        assert_eq!(
            parse_auto_away_debounce_changed(&invalid, topic, "vjt"),
            None,
            "{invalid}"
        );
    }
    assert_eq!(
        parse_auto_away_debounce_changed(&payload(Value::Null), "grappa:user:other", "vjt"),
        None
    );
}

#[test]
fn list_command_takes_an_optional_search() {
    assert_eq!(parse_list_command("/list"), Some(String::new()));
    assert_eq!(
        parse_list_command("  /LIST  rust lang "),
        Some("rust lang".to_string())
    );
    assert_eq!(parse_list_command("/listen"), None);
    assert_eq!(parse_list_command("hello /list"), None);
}

#[test]
fn directory_age_counts_seconds_since_the_capture() {
    assert_eq!(directory_age_seconds("", 1_000), -1);
    assert_eq!(directory_age_seconds("not a number", 1_000), -1);
    assert_eq!(directory_age_seconds("400", 1_000), 600);
    // A local clock behind the server never reads as a negative age.
    assert_eq!(directory_age_seconds("2000", 1_000), 0);
}

#[test]
fn directory_rows_mark_joined_channels_and_strip_topic_formatting() {
    let page = DirectoryPage {
        entries: vec![
            cordiale_core::rest::DirectoryEntry {
                name: "#Rust".to_string(),
                topic: Some("\x02Welcome\x02 to \x0304rust".to_string()),
                user_count: 42,
                featured: true,
            },
            cordiale_core::rest::DirectoryEntry {
                name: "#other".to_string(),
                topic: None,
                user_count: 3,
                featured: false,
            },
        ],
        next_cursor: None,
        total: 2,
        captured_at: None,
        status: "fresh".to_string(),
    };
    let mut window_states = HashMap::new();
    // Window states are ASCII-folded; the directory keeps `LIST` casing.
    window_states.insert(
        window_state_key("libera", "#rust"),
        ChannelWindowState::Joined,
    );
    window_states.insert(
        window_state_key("libera", "#other"),
        ChannelWindowState::Pending,
    );

    let rows = directory_rows(&page, "libera", &window_states);

    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].name.as_str(), "#Rust");
    assert_eq!(rows[0].users.as_str(), "42");
    assert_eq!(rows[0].topic.as_str(), "Welcome to rust");
    assert!(rows[0].featured);
    assert!(rows[0].joined);
    assert_eq!(rows[1].topic.as_str(), "");
    assert!(!rows[1].joined);
    // Another network's window never marks this one's row.
    assert!(!directory_rows(&page, "oftc", &window_states)[0].joined);
}

#[test]
fn parse_directory_count_signal_checks_counter_and_network() {
    let topic = "grappa:user:vjt";
    let progress = |payload: &Value| {
        parse_directory_count_signal(payload, topic, "vjt", "directory_progress", "count")
    };
    let complete = |payload: &Value| {
        parse_directory_count_signal(payload, topic, "vjt", "directory_complete", "total")
    };
    assert_eq!(
        progress(
            &serde_json::json!({"kind": "directory_progress", "network": "libera", "count": 250})
        ),
        Some("libera".to_string())
    );
    assert_eq!(
        complete(
            &serde_json::json!({"kind": "directory_complete", "network": "libera", "total": 0})
        ),
        Some("libera".to_string())
    );
    for invalid in [
        serde_json::json!({"kind": "directory_progress", "network": "libera", "count": -1}),
        serde_json::json!({"kind": "directory_progress", "network": "libera"}),
        serde_json::json!({"kind": "directory_progress", "network": "", "count": 1}),
        serde_json::json!({"kind": "directory_complete", "network": "libera", "count": 1}),
    ] {
        assert_eq!(progress(&invalid), None, "{invalid}");
    }
    // `directory_complete` carries `total`, not `count`.
    assert_eq!(
        complete(
            &serde_json::json!({"kind": "directory_complete", "network": "libera", "count": 1})
        ),
        None
    );
    assert_eq!(
        parse_directory_count_signal(
            &serde_json::json!({"kind": "directory_progress", "network": "libera", "count": 1}),
            "grappa:user:other",
            "vjt",
            "directory_progress",
            "count"
        ),
        None
    );
}

#[test]
fn parse_directory_failed_keeps_any_reason() {
    let topic = "grappa:user:vjt";
    assert_eq!(
        parse_directory_failed(
            &serde_json::json!({"kind": "directory_failed", "network": "libera", "reason": "timeout"}),
            topic,
            "vjt"
        ),
        Some(("libera".to_string(), "timeout".to_string()))
    );
    // `reason` is an open set: a future token is kept, not rejected.
    assert_eq!(
        parse_directory_failed(
            &serde_json::json!({"kind": "directory_failed", "network": "libera", "reason": "flood"}),
            topic,
            "vjt"
        ),
        Some(("libera".to_string(), "flood".to_string()))
    );
    for invalid in [
        serde_json::json!({"kind": "directory_failed", "network": "libera"}),
        serde_json::json!({"kind": "directory_failed", "network": "libera", "reason": null}),
        serde_json::json!({"kind": "directory_failed", "network": "", "reason": "timeout"}),
    ] {
        assert_eq!(
            parse_directory_failed(&invalid, topic, "vjt"),
            None,
            "{invalid}"
        );
    }
    assert_eq!(
        parse_directory_failed(
            &serde_json::json!({"kind": "directory_failed", "network": "libera", "reason": "timeout"}),
            "grappa:user:other",
            "vjt"
        ),
        None
    );
}

fn dcc_offer_payload() -> Value {
    serde_json::json!({
        "kind": "dcc_offer",
        "network": "libera",
        "channel": "$server",
        "offer_id": "off-1",
        "from": "alice",
        "filename": "notes.txt",
        "size": 1536,
        "future_field": true
    })
}

#[test]
fn parse_dcc_offer_requires_every_field() {
    let topic = "grappa:user:vjt";
    let offer = parse_dcc_offer(&dcc_offer_payload(), topic, "vjt").expect("valid offer");
    assert_eq!(offer.offer_id, "off-1");
    assert_eq!(offer.channel, "$server");
    assert_eq!(offer.size, 1536);
    for key in ["network", "channel", "offer_id", "from", "filename", "size"] {
        let mut missing = dcc_offer_payload();
        missing.as_object_mut().expect("object").remove(key);
        assert_eq!(parse_dcc_offer(&missing, topic, "vjt"), None, "{key}");
    }
    for (key, invalid) in [
        ("size", serde_json::json!(-1)),
        ("size", serde_json::json!("1536")),
        ("offer_id", serde_json::json!("")),
        ("offer_id", serde_json::json!(7)),
        ("network", serde_json::json!(" ")),
    ] {
        let mut payload = dcc_offer_payload();
        payload[key] = invalid;
        assert_eq!(parse_dcc_offer(&payload, topic, "vjt"), None, "{key}");
    }
    assert_eq!(
        parse_dcc_offer(&dcc_offer_payload(), "grappa:user:other", "vjt"),
        None
    );
}

#[test]
fn apply_dcc_offer_replaces_by_offer_id() {
    let topic = "grappa:user:vjt";
    let offer = parse_dcc_offer(&dcc_offer_payload(), topic, "vjt").expect("valid offer");
    let mut offers = Vec::new();
    assert!(apply_dcc_offer(&mut offers, offer.clone()));
    // The subscribe backfill re-sends held offers: same offer, no change.
    assert!(!apply_dcc_offer(&mut offers, offer.clone()));
    let mut renamed = offer.clone();
    renamed.filename = "notes-v2.txt".to_string();
    assert!(apply_dcc_offer(&mut offers, renamed));
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].filename, "notes-v2.txt");
    let mut other = offer;
    other.offer_id = "off-2".to_string();
    assert!(apply_dcc_offer(&mut offers, other));
    assert_eq!(offers.len(), 2);
}

#[test]
fn dcc_offer_resolved_drops_only_a_held_offer() {
    let topic = "grappa:user:vjt";
    let resolved = |resolution: &str| {
        serde_json::json!({
            "kind": "dcc_offer_resolved",
            "network": "libera",
            "channel": "$server",
            "offer_id": "off-1",
            "resolution": resolution
        })
    };
    for (wire, expected) in [
        ("accepted", DccResolution::Accepted),
        ("refused", DccResolution::Refused),
        ("expired", DccResolution::Expired),
    ] {
        assert_eq!(
            parse_dcc_offer_resolved(&resolved(wire), topic, "vjt"),
            Some(("off-1".to_string(), expected))
        );
    }
    // A resolution this client doesn't know drops the event.
    assert_eq!(
        parse_dcc_offer_resolved(&resolved("cancelled"), topic, "vjt"),
        None
    );
    let mut missing_channel = resolved("accepted");
    missing_channel
        .as_object_mut()
        .expect("object")
        .remove("channel");
    assert_eq!(
        parse_dcc_offer_resolved(&missing_channel, topic, "vjt"),
        None
    );
    assert_eq!(
        parse_dcc_offer_resolved(&resolved("accepted"), "grappa:user:other", "vjt"),
        None
    );

    let offer = parse_dcc_offer(&dcc_offer_payload(), topic, "vjt").expect("valid offer");
    let mut offers = vec![offer];
    assert_eq!(apply_dcc_offer_resolved(&mut offers, "unknown"), None);
    assert_eq!(offers.len(), 1);
    let removed = apply_dcc_offer_resolved(&mut offers, "off-1").expect("held");
    assert_eq!(removed.filename, "notes.txt");
    assert!(offers.is_empty());
}

#[test]
fn format_file_size_uses_binary_units() {
    assert_eq!(format_file_size(0), "0 B");
    assert_eq!(format_file_size(1023), "1023 B");
    assert_eq!(format_file_size(1536), "1.5 KiB");
    assert_eq!(format_file_size(5 * 1024 * 1024), "5.0 MiB");
}

fn expiry_at(text: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339(text)
        .expect("test time")
        .with_timezone(&chrono::Utc)
}

#[test]
fn attach_expiry_counts_from_the_returned_expiry() {
    let now = expiry_at("2026-10-07T10:00:00Z");
    let live = |text: &str| AttachExpiry::Live(text.to_string());
    assert_eq!(attach_expiry("2026-10-07T11:30:00Z", now), live("2h"));
    // Offsets are honoured, not read as UTC.
    assert_eq!(attach_expiry("2026-10-07T13:00:00+02:00", now), live("1h"));
}

#[test]
fn attach_expiry_shrinks_with_the_time_spent_before_posting() {
    let expires = "2026-10-08T10:00:00Z";
    let live = |text: &str| AttachExpiry::Live(text.to_string());
    let at_start = expiry_at("2026-10-07T10:00:00Z");
    assert_eq!(attach_expiry(expires, at_start), live("24h"));
    // A minute lost to processing is rounded up to the next whole hour.
    let later = expiry_at("2026-10-07T10:01:00Z");
    assert_eq!(attach_expiry(expires, later), live("24h"));
    let one_hour_later = expiry_at("2026-10-07T11:00:00Z");
    assert_eq!(attach_expiry(expires, one_hour_later), live("23h"));
}

#[test]
fn attach_expiry_refuses_expired_and_unreadable_values() {
    let now = expiry_at("2026-10-07T10:00:00Z");
    assert_eq!(
        attach_expiry("2026-10-07T09:59:00Z", now),
        AttachExpiry::Expired
    );
    assert_eq!(
        attach_expiry("2026-10-07T10:00:10Z", now),
        AttachExpiry::Expired
    );
    assert_eq!(attach_expiry("", now), AttachExpiry::Unknown);
    assert_eq!(attach_expiry("tomorrow", now), AttachExpiry::Unknown);
}

#[test]
fn decline_invite_errors_map_to_status_keys() {
    assert_eq!(decline_invite_error_status(Some(404)), None);
    assert_eq!(
        decline_invite_error_status(Some(500)),
        Some("invite-decline-failed")
    );
    assert_eq!(
        decline_invite_error_status(None),
        Some("invite-decline-failed")
    );
}

#[test]
fn dcc_answer_errors_map_to_status_keys() {
    assert_eq!(dcc_answer_error_status(Some(404)), "dcc-offer-gone");
    assert_eq!(dcc_answer_error_status(Some(429)), "dcc-rate-limited");
    assert_eq!(dcc_answer_error_status(Some(503)), "dcc-not-connected");
    assert_eq!(dcc_answer_error_status(Some(507)), "dcc-no-space");
    assert_eq!(dcc_answer_error_status(Some(500)), "dcc-action-failed");
    assert_eq!(dcc_answer_error_status(None), "dcc-action-failed");
}

#[test]
fn parse_archive_changed_reads_network_slug() {
    let topic = "grappa:user:vjt";
    assert_eq!(
        parse_archive_changed(
            &serde_json::json!({"kind": "archive_changed", "network_slug": "libera"}),
            topic,
            "vjt"
        ),
        Some("libera".to_string())
    );
    for invalid in [
        serde_json::json!({"kind": "archive_changed", "network": "libera"}),
        serde_json::json!({"kind": "archive_changed", "network_slug": ""}),
        serde_json::json!({"kind": "archive_purged", "network_slug": "libera"}),
    ] {
        assert_eq!(
            parse_archive_changed(&invalid, topic, "vjt"),
            None,
            "{invalid}"
        );
    }
    assert_eq!(
        parse_archive_changed(
            &serde_json::json!({"kind": "archive_changed", "network_slug": "libera"}),
            "grappa:user:other",
            "vjt"
        ),
        None
    );
}

#[test]
fn archive_purged_matches_the_target_case_insensitively() {
    let topic = "grappa:user:vjt";
    let payload =
        serde_json::json!({"kind": "archive_purged", "network_slug": "libera", "target": "#Old"});
    assert_eq!(
        parse_archive_purged(&payload, topic, "vjt"),
        Some(("libera".to_string(), "#Old".to_string()))
    );
    for invalid in [
        serde_json::json!({"kind": "archive_purged", "network_slug": "libera"}),
        serde_json::json!({"kind": "archive_purged", "network_slug": "libera", "target": ""}),
        serde_json::json!({"kind": "archive_purged", "network": "libera", "target": "#old"}),
    ] {
        assert_eq!(
            parse_archive_purged(&invalid, topic, "vjt"),
            None,
            "{invalid}"
        );
    }
    assert_eq!(
        parse_archive_purged(&payload, "grappa:user:other", "vjt"),
        None
    );

    let mapping = cordiale_core::isupport::CaseMapping::Rfc1459;
    let key = |network: &str, window: &str| (network.to_string(), window.to_string());
    assert!(is_purged_window(
        &key("libera", "#old"),
        "libera",
        "#Old",
        mapping
    ));
    assert!(is_purged_window(
        &key("libera", "Nick[a]"),
        "libera",
        "nick{a}",
        mapping
    ));
    assert!(!is_purged_window(
        &key("oftc", "#old"),
        "libera",
        "#Old",
        mapping
    ));
    assert!(!is_purged_window(
        &key("libera", "#older"),
        "libera",
        "#Old",
        mapping
    ));
}

#[test]
fn parse_notify_list_groups_nicks_by_network_id() {
    let topic = "grappa:user:vjt";
    let entry = |network_id: i64, nick: &str| serde_json::json!({"network_id": network_id, "nick": nick, "added_at": "2026-09-23T10:00:00Z"});
    let payload = serde_json::json!({
        "kind": "notify_list",
        "networks": {"7": [entry(7, "alice"), entry(7, "bob")], "9": []}
    });
    let lists = parse_notify_list(&payload, topic, "vjt").expect("valid snapshot");
    assert_eq!(
        lists.get(&7),
        Some(&vec!["alice".to_string(), "bob".to_string()])
    );
    assert_eq!(lists.get(&9), Some(&Vec::new()));
    // An empty snapshot is valid and clears every list.
    assert_eq!(
        parse_notify_list(
            &serde_json::json!({"kind": "notify_list", "networks": {}}),
            topic,
            "vjt"
        ),
        Some(HashMap::new())
    );
    for invalid in [
        serde_json::json!({"kind": "notify_list"}),
        serde_json::json!({"kind": "notify_list", "networks": {"libera": []}}),
        serde_json::json!({"kind": "notify_list", "networks": {"7": [{"network_id": 7, "nick": "alice"}]}}),
        serde_json::json!({"kind": "notify_list", "networks": {"7": [{"network_id": "7", "nick": "alice", "added_at": "x"}]}}),
    ] {
        assert_eq!(parse_notify_list(&invalid, topic, "vjt"), None, "{invalid}");
    }
    assert_eq!(
        parse_notify_list(&payload, "grappa:user:other", "vjt"),
        None
    );
}

#[test]
fn parse_presence_snapshot_keeps_unknown_distinct() {
    let topic = "grappa:user:vjt";
    let payload = serde_json::json!({
        "kind": "presence_snapshot",
        "network_id": 7,
        "nicks": {"alice": "online", "Bob": "offline", "carol": "unknown"}
    });
    let (network_id, nicks) =
        parse_presence_snapshot(&payload, topic, "vjt").expect("valid snapshot");
    assert_eq!(network_id, 7);
    assert_eq!(nicks.get("alice"), Some(&Presence::Online));
    assert_eq!(nicks.get("bob"), Some(&Presence::Offline));
    assert_eq!(nicks.get("carol"), Some(&Presence::Unknown));
    for invalid in [
        serde_json::json!({"kind": "presence_snapshot", "network_id": 7, "nicks": {"alice": "away"}}),
        serde_json::json!({"kind": "presence_snapshot", "network_id": "7", "nicks": {}}),
        serde_json::json!({"kind": "presence_snapshot", "network_id": 7}),
    ] {
        assert_eq!(
            parse_presence_snapshot(&invalid, topic, "vjt"),
            None,
            "{invalid}"
        );
    }
    assert_eq!(
        parse_presence_snapshot(&payload, "grappa:user:other", "vjt"),
        None
    );
    // ASCII folding only: IRC brackets are not folded for presence keys.
    assert_eq!(presence_key("Nick[A]"), "nick[a]");
}

#[test]
fn parse_presence_changed_validates_closed_sets() {
    let topic = "grappa:user:vjt";
    let payload = serde_json::json!({
        "kind": "presence_changed",
        "network_id": 7,
        "nick": "Alice",
        "presence": "online",
        "initial": false,
        "source": "monitor",
        "ts": "2026-09-23T10:00:00Z"
    });
    assert_eq!(
        parse_presence_changed(&payload, topic, "vjt"),
        Some(PresenceChange {
            network_id: 7,
            nick: "Alice".to_string(),
            presence: Presence::Online,
            initial: false,
        })
    );
    for (key, invalid) in [
        ("presence", serde_json::json!("unknown")),
        ("source", serde_json::json!("guess")),
        ("initial", serde_json::json!("false")),
        ("ts", serde_json::json!(1)),
        ("nick", serde_json::json!("")),
        ("network_id", serde_json::json!("7")),
    ] {
        let mut changed = payload.clone();
        changed[key] = invalid;
        assert_eq!(
            parse_presence_changed(&changed, topic, "vjt"),
            None,
            "{key}"
        );
    }
    assert_eq!(
        parse_presence_changed(&payload, "grappa:user:other", "vjt"),
        None
    );
}

#[test]
fn parse_presence_error_keeps_reason_open() {
    let topic = "grappa:user:vjt";
    let payload = |reason: &str| serde_json::json!({"kind": "presence_error", "network_id": 7, "reason": reason, "detail": "alice,bob"});
    assert_eq!(
        parse_presence_error(&payload("list_full"), topic, "vjt"),
        Some((7, "list_full".to_string(), "alice,bob".to_string()))
    );
    assert_eq!(
        parse_presence_error(&payload("target_rejected"), topic, "vjt"),
        Some((7, "target_rejected".to_string(), "alice,bob".to_string()))
    );
    let mut missing_detail = payload("list_full");
    missing_detail
        .as_object_mut()
        .expect("object")
        .remove("detail");
    assert_eq!(parse_presence_error(&missing_detail, topic, "vjt"), None);
    assert_eq!(
        parse_presence_error(&payload("list_full"), "grappa:user:other", "vjt"),
        None
    );
}

#[test]
fn parse_peer_away_allows_an_empty_message() {
    let topic = "grappa:user:vjt";
    let payload = |message: Value| serde_json::json!({"kind": "peer_away", "network": "libera", "peer": "Alice", "message": message});
    assert_eq!(
        parse_peer_away(&payload(serde_json::json!("lunch")), topic, "vjt"),
        Some((
            "libera".to_string(),
            "Alice".to_string(),
            "lunch".to_string()
        ))
    );
    assert_eq!(
        parse_peer_away(&payload(serde_json::json!("")), topic, "vjt"),
        Some(("libera".to_string(), "Alice".to_string(), String::new()))
    );
    assert_eq!(parse_peer_away(&payload(Value::Null), topic, "vjt"), None);
    assert_eq!(
        parse_peer_away(
            &serde_json::json!({"kind": "peer_away", "network": "libera", "peer": "", "message": "x"}),
            topic,
            "vjt"
        ),
        None
    );
    assert_eq!(
        parse_peer_away(
            &payload(serde_json::json!("lunch")),
            "grappa:user:other",
            "vjt"
        ),
        None
    );
}

#[test]
fn parse_mentions_bundle_labels_a_dm_mention_with_the_peer() {
    let row = |channel: &str, sender: &str, extra: Value| {
        let mut row = serde_json::json!({
            "server_time": 1790000000000_i64,
            "channel": channel,
            "sender": sender,
            "body": "hi",
            "kind": "privmsg"
        });
        if let (Some(row), Some(extra)) = (row.as_object_mut(), extra.as_object()) {
            row.extend(extra.clone());
        }
        row
    };
    let payload = serde_json::json!({
        "kind": "mentions_bundle",
        "network": "libera",
        "away_started_at": "2026-09-23T08:00:00Z",
        "away_ended_at": "2026-09-23T09:00:00Z",
        "away_reason": null,
        "messages": [
            // Inbound DM: `channel` is our own nick, `dm_with` the peer.
            row("vjt", "Alice", serde_json::json!({"id": 7, "dm_with": "Alice"})),
            // Channel row on a v35 server: `dm_with` is null.
            row("#rust", "bob", serde_json::json!({"id": 8, "dm_with": null})),
            // A server older than v35 sends neither key.
            row("#rust", "carol", serde_json::json!({})),
            // An empty or non-string `dm_with` falls back to `channel`.
            row("#rust", "dave", serde_json::json!({"dm_with": ""})),
            row("#rust", "erin", serde_json::json!({"dm_with": 5}))
        ]
    });
    let view = parse_mentions_bundle(&payload, "grappa:user:vjt", "vjt").expect("valid bundle");
    // Away period row first, then one row per message in order.
    assert_eq!(view.rows.len(), 6);
    assert!(view.rows[1].1.ends_with(" Alice <Alice> hi"));
    assert!(!view.rows[1].1.contains(" vjt <"));
    assert!(view.rows[2].1.ends_with(" #rust <bob> hi"));
    assert!(view.rows[3].1.ends_with(" #rust <carol> hi"));
    assert!(view.rows[4].1.ends_with(" #rust <dave> hi"));
    assert!(view.rows[5].1.ends_with(" #rust <erin> hi"));
}

#[test]
fn mention_jumps_resolve_the_window_and_keep_the_id_optional() {
    let row = |channel: &str, extra: Value| {
        let mut row = serde_json::json!({
            "server_time": 1790000000000_i64,
            "channel": channel,
            "sender": "Alice",
            "body": "hi",
            "kind": "privmsg"
        });
        if let (Some(row), Some(extra)) = (row.as_object_mut(), extra.as_object()) {
            row.extend(extra.clone());
        }
        row
    };
    let payload = serde_json::json!({
        "messages": [
            // A DM received under a previous own nick: `channel` is that old
            // nick, `dm_with` still names the peer.
            row("oldnick", serde_json::json!({"id": 7, "dm_with": "Alice"})),
            row("#Rust", serde_json::json!({"id": 8, "dm_with": null})),
            // A server older than v35: no `id`, no `dm_with`.
            row("#rust", serde_json::json!({})),
            row("#rust", serde_json::json!({"id": "9", "dm_with": ""}))
        ]
    });
    let channel = |name: &str| MentionWindow::Channel(name.to_string());
    let jump = |window: MentionWindow, id: Option<i64>| MentionJump { window, id };
    assert_eq!(
        parse_mention_jumps(&payload),
        vec![
            jump(MentionWindow::Query("Alice".to_string()), Some(7)),
            jump(channel("#Rust"), Some(8)),
            jump(channel("#rust"), None),
            jump(channel("#rust"), None),
        ]
    );
    assert!(parse_mention_jumps(&serde_json::json!({})).is_empty());
    // Folded like any window name, the channel finds its open window.
    assert_eq!(
        window_state_key("libera", "#Rust"),
        window_state_key("libera", "#rust")
    );
}

#[test]
fn offline_mention_queues_order_and_count_each_message_once() {
    let channel = |name: &str, id: Option<i64>| MentionJump {
        window: MentionWindow::Channel(name.to_string()),
        id,
    };
    let jumps = vec![
        channel("#Rust", Some(30)),
        MentionJump {
            window: MentionWindow::Query("Alice".to_string()),
            id: Some(5),
        },
        channel("#rust", Some(10)),
        channel("#rust", Some(30)),
        channel("#rust", None),
        channel("#other", Some(20)),
    ];
    let queues = offline_mention_queues("libera", &jumps);
    assert_eq!(queues.len(), 2);
    assert_eq!(
        queues.get(&window_state_key("libera", "#rust")),
        Some(&VecDeque::from(vec![10, 30]))
    );
    assert_eq!(
        queues.get(&window_state_key("libera", "#other")),
        Some(&VecDeque::from(vec![20]))
    );
    assert!(offline_mention_queues("libera", &[]).is_empty());
}

#[test]
fn mention_row_counts_the_date_separators_above_the_message() {
    use cordiale_core::isupport::CaseMapping;

    let mut hidden = dated_row(2, (2026, 11, 14), (8, 0), true);
    hidden.message_id = Some(2);
    let rows = vec![
        dated_row(1, (2026, 11, 13), (22, 0), false),
        hidden,
        dated_row(3, (2026, 11, 14), (9, 0), false),
        dated_row(4, (2026, 11, 15), (9, 0), false),
    ];
    for denoise in [false, true] {
        let lines = chat_lines_model_with_roster(&rows, false, &[], CaseMapping::Rfc1459, denoise);
        for id in [1, 3, 4] {
            let row = mention_row(&rows, id, denoise).expect("row");
            assert_eq!(lines[row].reply_id.to_string(), id.to_string());
            assert!(lines[row].separator.is_empty());
        }
    }
    // The first row of a new day is the one after its separator.
    assert_eq!(mention_row(&rows, 3, true), Some(2));
    assert_eq!(mention_row(&rows, 3, false), Some(3));
}

#[test]
fn mention_row_finds_the_message_among_the_shown_rows() {
    let row = |kind: &str, id: i64| {
        render_message(
            &serde_json::json!({"kind": kind, "sender": "alice", "body": "x", "id": id}),
            None,
        )
    };
    let messages = vec![row("privmsg", 1), row("join", 2), row("privmsg", 3)];
    assert_eq!(mention_row(&messages, 3, false), Some(2));
    // Denoise leaves the join out of the pane, so the row moves up.
    assert_eq!(mention_row(&messages, 3, true), Some(1));
    // The message is no longer in the scrollback.
    assert_eq!(mention_row(&messages, 99, false), None);
    assert_eq!(mention_row(&[], 1, false), None);
}

#[test]
fn parse_mentions_bundle_keeps_order_and_null_bodies() {
    let topic = "grappa:user:vjt";
    let message = |kind: &str, body: Value| serde_json::json!({"server_time": 1790000000000_i64, "channel": "#rust", "sender": "alice", "body": body, "kind": kind});
    let payload = serde_json::json!({
        "kind": "mentions_bundle",
        "network": "libera",
        "away_started_at": "2026-09-23T08:00:00Z",
        "away_ended_at": "2026-09-23T09:00:00Z",
        "away_reason": null,
        "messages": [
            message("privmsg", serde_json::json!("vjt: ping")),
            message("action", Value::Null),
            message("action", serde_json::json!("\u{1}ACTION saluta vjt\u{1}"))
        ]
    });
    let view = parse_mentions_bundle(&payload, topic, "vjt").expect("valid bundle");
    assert_eq!(view.kind, "mentions_bundle");
    assert_eq!(view.network, "libera");
    // Away period, then the messages in order; no reason row for null.
    assert_eq!(view.rows.len(), 4);
    assert_eq!(view.rows[0].0, "mentions-away-period");
    assert!(view.rows[1].1.ends_with("#rust <alice> vjt: ping"));
    assert!(view.rows[2].1.ends_with("#rust * alice "));
    assert!(view.rows[3].1.ends_with("#rust * alice saluta vjt"));

    let mut with_reason = payload.clone();
    with_reason["away_reason"] = serde_json::json!("lunch");
    let view = parse_mentions_bundle(&with_reason, topic, "vjt").expect("valid bundle");
    assert_eq!(
        view.rows[1],
        ("mentions-away-reason".to_string(), "lunch".to_string())
    );

    for (key, invalid) in [
        (
            "messages",
            serde_json::json!([message("wallops", serde_json::json!("x"))]),
        ),
        (
            "messages",
            serde_json::json!([{"server_time": "1", "channel": "#rust", "sender": "a", "body": null, "kind": "privmsg"}]),
        ),
        ("away_reason", serde_json::json!(5)),
        ("away_ended_at", Value::Null),
    ] {
        let mut bad = payload.clone();
        bad[key] = invalid;
        assert!(parse_mentions_bundle(&bad, topic, "vjt").is_none(), "{key}");
    }
    assert!(parse_mentions_bundle(&payload, "grappa:user:other", "vjt").is_none());
}

#[test]
fn parse_mentions_bundle_warns_only_when_the_list_is_truncated() {
    let topic = "grappa:user:vjt";
    let mut payload = serde_json::json!({
        "kind": "mentions_bundle",
        "network": "libera",
        "away_started_at": "2026-09-23T08:00:00Z",
        "away_ended_at": "2026-09-23T09:00:00Z",
        "away_reason": null,
        "messages": [{"server_time": 1790000000000_i64, "channel": "#rust", "sender": "alice", "body": "x", "kind": "privmsg"}]
    });
    let has_warning = |payload: &Value| {
        parse_mentions_bundle(payload, topic, "vjt")
            .expect("valid bundle")
            .rows
            .iter()
            .any(|row| row.0 == "mentions-truncated")
    };
    assert!(!has_warning(&payload));
    payload["truncated"] = serde_json::json!(false);
    assert!(!has_warning(&payload));
    payload["truncated"] = serde_json::json!(true);
    assert!(has_warning(&payload));
    // The warning row comes before the messages.
    let view = parse_mentions_bundle(&payload, topic, "vjt").expect("valid bundle");
    assert_eq!(view.rows.len(), 3);
    assert_eq!(view.rows[1].0, "mentions-truncated");
}

#[test]
fn parse_server_settings_changed_requires_the_core_caps() {
    let topic = "grappa:user:vjt";
    let payload = serde_json::json!({
        "kind": "server_settings_changed",
        "upload": {
            "active_host": "embedded",
            "image_per_file_cap_bytes": 10485760,
            "video_per_file_cap_bytes": 52428800,
            "document_per_file_cap_bytes": 20971520,
            "audio_per_file_cap_bytes": 20971520,
            "global_cap_bytes": 1073741824,
            "per_user_cap_bytes": 104857600,
            "per_visitor_cap_bytes": 10485760,
            "video_max_duration_seconds": 120
        },
        "http_host_aliases": ["irc.example.org"]
    });
    let limits = parse_server_settings_changed(&payload, topic, "vjt").expect("valid snapshot");
    assert_eq!(limits.host, "embedded");
    assert_eq!(limits.image_bytes, 10485760);
    assert_eq!(limits.video_seconds, Some(120));

    // Optional fields may be missing without dropping the snapshot.
    let mut optional_missing = payload.clone();
    optional_missing["upload"]
        .as_object_mut()
        .expect("object")
        .remove("video_max_duration_seconds");
    optional_missing
        .as_object_mut()
        .expect("object")
        .remove("http_host_aliases");
    let limits =
        parse_server_settings_changed(&optional_missing, topic, "vjt").expect("still valid");
    assert_eq!(limits.video_seconds, None);

    for (key, invalid) in [
        ("active_host", serde_json::json!("s3")),
        ("image_per_file_cap_bytes", serde_json::json!(0)),
        ("global_cap_bytes", Value::Null),
        ("audio_per_file_cap_bytes", serde_json::json!("20971520")),
    ] {
        let mut bad = payload.clone();
        bad["upload"][key] = invalid;
        assert_eq!(
            parse_server_settings_changed(&bad, topic, "vjt"),
            None,
            "{key}"
        );
    }
    assert_eq!(
        parse_server_settings_changed(&payload, "grappa:user:other", "vjt"),
        None
    );
}

#[test]
fn parse_server_auto_away_default_reads_the_resolved_seconds() {
    // The after-join snapshot and a later push use the same shape.
    let snapshot = serde_json::json!({
        "kind": "server_settings_changed",
        "auto_away": { "default_debounce_seconds": 600 }
    });
    assert_eq!(parse_server_auto_away_default(&snapshot), Some(600));

    // A runtime change replaces the value; nothing is cached.
    let pushed = serde_json::json!({
        "kind": "server_settings_changed",
        "auto_away": { "default_debounce_seconds": 1800 }
    });
    assert_eq!(parse_server_auto_away_default(&pushed), Some(1800));

    // Zero means auto-away is off and is not the same as missing.
    let off = serde_json::json!({
        "kind": "server_settings_changed",
        "auto_away": { "default_debounce_seconds": 0 }
    });
    assert_eq!(parse_server_auto_away_default(&off), Some(0));

    // A server older than 39 has no subtree: no number is invented.
    let older = serde_json::json!({ "kind": "server_settings_changed" });
    assert_eq!(parse_server_auto_away_default(&older), None);

    // Malformed values are dropped, not guessed.
    for bad in [
        serde_json::json!(null),
        serde_json::json!(-1),
        serde_json::json!("600"),
        serde_json::json!(1.5),
    ] {
        let payload = serde_json::json!({ "auto_away": { "default_debounce_seconds": bad } });
        assert_eq!(parse_server_auto_away_default(&payload), None);
    }
}

#[test]
fn server_auto_away_default_stays_apart_from_the_user_override() {
    // The user override has its own type and parser; the server default
    // never changes it, and an override of `null` still defers to the server.
    let topic = "grappa:user:vjt";
    let override_payload = serde_json::json!({
        "kind": "auto_away_debounce_changed",
        "auto_away_debounce_seconds": 120
    });
    assert_eq!(
        parse_auto_away_debounce_changed(&override_payload, topic, "vjt"),
        Some(AutoAwayDebounce::Seconds(120))
    );
    let deferred = serde_json::json!({
        "kind": "auto_away_debounce_changed",
        "auto_away_debounce_seconds": null,
        "auto_away": { "default_debounce_seconds": 600 }
    });
    assert_eq!(
        parse_auto_away_debounce_changed(&deferred, topic, "vjt"),
        Some(AutoAwayDebounce::ServerDefault)
    );
}

#[test]
fn parse_bundle_hash_treats_version_as_optional() {
    let topic = "grappa:user:vjt";
    assert_eq!(
        parse_bundle_hash(
            &serde_json::json!({"kind": "bundle_hash", "hash": "abc123", "version": "1.4.2"}),
            topic,
            "vjt"
        ),
        Some(("abc123".to_string(), Some("1.4.2".to_string())))
    );
    for version in [None, Some(Value::Null), Some(serde_json::json!(""))] {
        let mut payload = serde_json::json!({"kind": "bundle_hash", "hash": "abc123"});
        if let Some(version) = version {
            payload["version"] = version;
        }
        assert_eq!(
            parse_bundle_hash(&payload, topic, "vjt"),
            Some(("abc123".to_string(), None))
        );
    }
    for invalid in [
        serde_json::json!({"kind": "bundle_hash", "hash": ""}),
        serde_json::json!({"kind": "bundle_hash"}),
    ] {
        assert_eq!(parse_bundle_hash(&invalid, topic, "vjt"), None, "{invalid}");
    }
    assert_eq!(
        parse_bundle_hash(
            &serde_json::json!({"kind": "bundle_hash", "hash": "abc123"}),
            "grappa:user:other",
            "vjt"
        ),
        None
    );
}

#[test]
fn archive_errors_single_out_rate_limiting() {
    assert_eq!(
        archive_error_key(Some(429), "archive-fetch-failed"),
        "archive-rate-limited"
    );
    assert_eq!(
        archive_error_key(Some(500), "archive-fetch-failed"),
        "archive-fetch-failed"
    );
    assert_eq!(
        archive_error_key(None, "archive-delete-failed"),
        "archive-delete-failed"
    );
}

#[test]
fn invite_command_defaults_to_the_open_channel() {
    assert_eq!(
        parse_reply_command("/invite alice", "#rust"),
        Some(ReplyCommand::Request {
            verb: "invite",
            payload: serde_json::json!({"channel": "#rust", "nick": "alice"})
        })
    );
    assert_eq!(
        parse_reply_command("/invite alice #other", "bob"),
        Some(ReplyCommand::Request {
            verb: "invite",
            payload: serde_json::json!({"channel": "#other", "nick": "alice"})
        })
    );
    assert_eq!(
        parse_reply_command("/invite", "#rust"),
        Some(ReplyCommand::Usage)
    );
    // A query window has no channel to invite into.
    assert_eq!(
        parse_reply_command("/invite alice", "bob"),
        Some(ReplyCommand::Usage)
    );
}

#[test]
fn parse_invite_ack_requires_every_field() {
    let topic = "grappa:user:vjt";
    let payload = serde_json::json!({
        "kind": "invite_ack",
        "network": "azzurra",
        "channel": "#rust",
        "peer": "alice",
        "future_field": 1
    });
    assert_eq!(
        parse_invite_ack(&payload, topic, "vjt"),
        Some((
            "azzurra".to_string(),
            "#rust".to_string(),
            "alice".to_string()
        ))
    );
    for key in ["network", "channel", "peer"] {
        let mut missing = payload.clone();
        missing.as_object_mut().expect("object").remove(key);
        assert_eq!(parse_invite_ack(&missing, topic, "vjt"), None, "{key}");
        let mut empty = payload.clone();
        empty[key] = serde_json::json!("");
        assert_eq!(parse_invite_ack(&empty, topic, "vjt"), None, "{key}");
    }
    assert_eq!(parse_invite_ack(&payload, "grappa:user:other", "vjt"), None);
}

#[test]
fn lusers_command_sends_mask_and_server_only_when_given() {
    let request = |payload: Value| {
        Some(ReplyCommand::Request {
            verb: "lusers",
            payload,
        })
    };
    assert_eq!(
        parse_reply_command("/lusers", "#rust"),
        request(serde_json::json!({}))
    );
    assert_eq!(
        parse_reply_command("/lusers *", "#rust"),
        request(serde_json::json!({"mask": "*"}))
    );
    assert_eq!(
        parse_reply_command("/LUSERS * irc.example.org extra", "#rust"),
        request(serde_json::json!({"mask": "*", "server": "irc.example.org"}))
    );
}

#[test]
fn parse_lusers_bundle_shows_unknown_counters_without_dropping_the_rest() {
    let topic = "grappa:user:vjt";
    let payload = serde_json::json!({
        "kind": "lusers_bundle",
        "network": "azzurra",
        "total_users": 120,
        "invisible": 30,
        "servers": 4,
        "operators": 2,
        "unknown_connections": null,
        "channels_formed": 55,
        "local_clients": 40,
        "local_servers": 1,
        "current_local": 40,
        "max_local": 90,
        "current_global": "garbled",
        "future_field": true
    });
    let view = parse_lusers_bundle(&payload, topic, "vjt").expect("valid bundle");
    assert_eq!(view.kind, "lusers_bundle");
    assert_eq!(view.network, "azzurra");
    assert_eq!(view.rows.len(), 12);
    assert_eq!(
        view.rows[0],
        ("lusers-total-users".to_string(), "120".to_string())
    );
    assert_eq!(
        view.rows[4],
        ("lusers-unknown-connections".to_string(), "—".to_string())
    );
    // A non-integer counter and a missing one both read as unknown.
    assert_eq!(view.rows[10].1, "—");
    assert_eq!(view.rows[11].1, "—");

    for invalid in [
        serde_json::json!({"kind": "lusers_bundle", "total_users": 1}),
        serde_json::json!({"kind": "lusers_bundle", "network": ""}),
        serde_json::json!({"kind": "lusers_bundle", "network": 7}),
        serde_json::json!({"kind": "whowas_bundle", "network": "azzurra"}),
    ] {
        assert!(
            parse_lusers_bundle(&invalid, topic, "vjt").is_none(),
            "{invalid}"
        );
    }
    assert!(parse_lusers_bundle(&payload, "grappa:user:other", "vjt").is_none());
}

#[test]
fn away_nick_suffix_push_updates_the_setting_and_never_the_nick() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("vjt".to_string());
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "vjt".to_string());
    let topic = "grappa:user:vjt";
    let push = |value: Value| serde_json::json!({"kind": "away_nick_suffix_changed", "away_nick_suffix": value});

    // Another device sets a suffix: the setting follows...
    assert_eq!(
        apply_away_nick_suffix_changed(&mut state, topic, &push(serde_json::json!("|away"))),
        Some(Some("|away".to_string()))
    );
    // ...and the nick stays the one the nick events reported.
    assert_eq!(
        state.networks.own_nicks.get("libera").map(String::as_str),
        Some("vjt")
    );
    // The same value again is no change.
    assert_eq!(
        apply_away_nick_suffix_changed(&mut state, topic, &push(serde_json::json!("|away"))),
        None
    );
    // `null` is the rename switched off, not a missing value.
    assert_eq!(
        apply_away_nick_suffix_changed(&mut state, topic, &push(Value::Null)),
        Some(None)
    );
    // The key is always present; without it, or on another subject's
    // topic, the push is rejected.
    assert_eq!(
        apply_away_nick_suffix_changed(
            &mut state,
            topic,
            &serde_json::json!({"kind": "away_nick_suffix_changed"})
        ),
        None
    );
    assert_eq!(
        apply_away_nick_suffix_changed(
            &mut state,
            "grappa:user:other",
            &push(serde_json::json!("|x"))
        ),
        None
    );
    assert_eq!(state.prefs.away_nick_suffix, Some(None));
}

#[test]
fn a_refused_nick_suffix_has_its_own_message() {
    assert_eq!(
        away_nick_suffix_error_key(Some(422)),
        "away-nick-suffix-invalid"
    );
    assert_eq!(
        away_nick_suffix_error_key(Some(500)),
        "personal-prefs-failed"
    );
    assert_eq!(away_nick_suffix_error_key(None), "personal-prefs-failed");
}

#[test]
fn a_refused_profile_is_told_apart_from_a_failed_one() {
    assert_eq!(profile_error_status(Some(422)), "profile-invalid");
    assert_eq!(profile_error_status(Some(404)), "profile-failed");
    assert_eq!(profile_error_status(None), "profile-failed");
}

#[test]
fn identity_save_status_tells_success_refusal_and_connection_failure_apart() {
    assert_eq!(identity_save_status(None), "identity-saved");
    assert_eq!(identity_save_status(Some(Some(422))), "identity-refused");
    assert_eq!(identity_save_status(Some(None)), "identity-failed");
}

#[test]
fn identity_save_result_keeps_the_edits_after_a_refusal() {
    let (kind, saved) = identity_save_result(Err(Some(422)));
    assert_eq!(kind, "identity-refused");
    assert_eq!(saved, None);
}

#[test]
fn identity_save_result_keeps_the_edits_after_a_connection_failure() {
    let (kind, saved) = identity_save_result(Err(None));
    assert_eq!(kind, "identity-failed");
    assert_eq!(saved, None);
}

#[test]
fn identity_save_result_returns_the_saved_nick_after_a_retry_succeeds() {
    let failed = identity_save_result(Err(None));
    assert_eq!(failed, ("identity-failed", None));
    let row = serde_json::json!({"slug": "libera", "nick": "ada"});
    let retried = identity_save_result(Ok(row));
    assert_eq!(retried, ("identity-saved", Some("ada".to_string())));
    // A reply without a nick reports success and leaves the field alone.
    let bare = identity_save_result(Ok(serde_json::json!({})));
    assert_eq!(bare, ("identity-saved", None));
}

#[test]
fn identity_save_keeps_a_nick_edited_while_the_request_is_pending() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();

    ui.set_identity_nick("ada".into());
    apply_identity_save(&ui, "identity-saved", "ada", Some("Ada".to_string()));
    assert_eq!(ui.get_identity_nick().as_str(), "Ada");
    assert_eq!(ui.get_status_kind().as_str(), "identity-saved");

    ui.set_identity_nick("grace".into());
    apply_identity_save(&ui, "identity-saved", "ada", Some("ada".to_string()));
    assert_eq!(ui.get_identity_nick().as_str(), "grace");
    assert_eq!(ui.get_status_kind().as_str(), "identity-saved");

    apply_identity_save(&ui, "identity-failed", "ada", None);
    assert_eq!(ui.get_identity_nick().as_str(), "grace");
    assert_eq!(ui.get_status_kind().as_str(), "identity-failed");
}

#[test]
fn parse_nullable_setting_echo_keeps_null_distinct_from_missing() {
    let topic = "grappa:user:vjt";
    let kind = "quit_part_reason_changed";
    let key = "quit_part_reason";
    let payload = |value: Value| serde_json::json!({"kind": kind, key: value});
    assert_eq!(
        parse_nullable_setting_echo(&payload(Value::Null), topic, "vjt", kind, key),
        Some(None)
    );
    assert_eq!(
        parse_nullable_setting_echo(&payload(serde_json::json!("bye")), topic, "vjt", kind, key),
        Some(Some("bye".to_string()))
    );
    assert_eq!(
        parse_nullable_setting_echo(&payload(serde_json::json!("")), topic, "vjt", kind, key),
        Some(Some(String::new()))
    );

    for invalid in [
        payload(serde_json::json!(1)),
        payload(serde_json::json!(["bye"])),
        serde_json::json!({"kind": kind}),
        serde_json::json!({"kind": "auto_away_reason_changed", key: "bye"}),
    ] {
        assert_eq!(
            parse_nullable_setting_echo(&invalid, topic, "vjt", kind, key),
            None,
            "{invalid}"
        );
    }
    assert_eq!(
        parse_nullable_setting_echo(&payload(Value::Null), "grappa:user:other", "vjt", kind, key),
        None
    );
    // The auto-away echo shares the shape under its own kind and key.
    assert_eq!(
        parse_nullable_setting_echo(
            &serde_json::json!({"kind": "auto_away_reason_changed", "auto_away_reason": null}),
            topic,
            "vjt",
            "auto_away_reason_changed",
            "auto_away_reason"
        ),
        Some(None)
    );
}

#[test]
fn whois_command_requires_a_nick() {
    assert_eq!(
        parse_reply_command("/whois alice", "#rust"),
        Some(ReplyCommand::Request {
            verb: "whois",
            payload: serde_json::json!({"nick": "alice", "server": null, "source": "user"})
        })
    );
    assert_eq!(
        parse_reply_command("/whois alice irc.example.org", "#rust"),
        Some(ReplyCommand::Request {
            verb: "whois",
            payload: serde_json::json!({
                "nick": "alice",
                "server": "irc.example.org",
                "source": "user"
            })
        })
    );
    assert_eq!(
        parse_reply_command("/whois", "#rust"),
        Some(ReplyCommand::Usage)
    );
    assert_eq!(format_idle(59), "0:00:59");
    assert_eq!(format_idle(-5), "0:00:00");
}

#[test]
fn who_command_defaults_to_the_open_window() {
    assert_eq!(
        parse_reply_command("/who", "#rust"),
        Some(ReplyCommand::Request {
            verb: "who",
            payload: serde_json::json!({"channel": "#rust"})
        })
    );
    assert_eq!(
        parse_reply_command("/WHO #other extra", "#rust"),
        Some(ReplyCommand::Request {
            verb: "who",
            payload: serde_json::json!({"channel": "#other"})
        })
    );
    assert_eq!(parse_reply_command("/who", ""), Some(ReplyCommand::Usage));
    assert_eq!(parse_reply_command("hello /who", "#rust"), None);
    assert_eq!(parse_reply_command("/whoever", "#rust"), None);
}

#[test]
fn connecting_label_outranks_the_durable_connection_label() {
    let entries = vec![
        (
            "libera".to_string(),
            "#rust".to_string(),
            "#rust".to_string(),
        ),
        (
            "oftc".to_string(),
            "#debian".to_string(),
            "#debian".to_string(),
        ),
    ];
    let connection_states = HashMap::from([(
        "libera".to_string(),
        NetworkConnectionSnapshot {
            status: NetworkConnectionStatus::Failing,
            reason: None,
            code: None,
            detail: None,
            changed_at: None,
        },
    )]);
    let mut groups = network_groups_data(
        &entries,
        &[],
        &HashMap::new(),
        &connection_states,
        &HashMap::new(),
    );
    let connecting = std::collections::HashSet::from(["libera".to_string()]);
    apply_connecting_labels(&mut groups, &connecting);
    assert_eq!(groups[0].0, "libera");
    assert_eq!(groups[0].4, "connecting");
    assert_eq!(groups[1].0, "oftc");
    assert_eq!(groups[1].4, "");
}

#[test]
fn parse_network_detached_accepts_only_the_authenticated_user_topic() {
    let payload = serde_json::json!({
        "kind": "network_detached",
        "network_id": 7,
        "network_slug": "libera",
        "future_field": true
    });
    assert_eq!(
        parse_network_detached_event(&payload, "grappa:user:sythos", "sythos"),
        Some((7, "libera".to_string()))
    );
    assert_eq!(
        parse_network_detached_event(&payload, "grappa:user:other", "sythos"),
        None
    );
    assert_eq!(
        parse_network_detached_event(
            &payload,
            "grappa:user:sythos/network:libera/channel:#rust",
            "sythos"
        ),
        None
    );
}

#[test]
fn parse_network_detached_rejects_invalid_identity_fields() {
    for payload in [
        serde_json::json!({"kind": "network_detached", "network_id": 0, "network_slug": "libera"}),
        serde_json::json!({"kind": "network_detached", "network_id": -1, "network_slug": "libera"}),
        serde_json::json!({"kind": "network_detached", "network_id": 7, "network_slug": "  "}),
        serde_json::json!({"kind": "network_attached", "network_id": 7, "network_slug": "libera"}),
        serde_json::json!({"kind": "network_detached", "network_id": "7", "network_slug": "libera"}),
    ] {
        assert_eq!(
            parse_network_detached_event(&payload, "grappa:user:sythos", "sythos"),
            None
        );
    }
}

#[test]
fn parse_network_attached_accepts_only_the_authenticated_user_topic() {
    let payload = serde_json::json!({
        "kind": "network_attached",
        "network_id": 7,
        "network_slug": "libera",
        "future_field": true
    });
    assert_eq!(
        parse_network_attached_event(&payload, "grappa:user:sythos", "sythos"),
        Some((7, "libera".to_string()))
    );
    assert_eq!(
        parse_network_attached_event(&payload, "grappa:user:other", "sythos"),
        None
    );
    assert_eq!(
        parse_network_attached_event(
            &payload,
            "grappa:user:sythos/network:libera/channel:#rust",
            "sythos"
        ),
        None
    );
}

#[test]
fn parse_network_attached_rejects_invalid_identity_fields() {
    for payload in [
        serde_json::json!({"kind": "network_attached", "network_id": 0, "network_slug": "libera"}),
        serde_json::json!({"kind": "network_attached", "network_id": -1, "network_slug": "libera"}),
        serde_json::json!({"kind": "network_attached", "network_id": 7, "network_slug": "  "}),
        serde_json::json!({"kind": "network_detached", "network_id": 7, "network_slug": "libera"}),
        serde_json::json!({"kind": "network_attached", "network_id": "7", "network_slug": "libera"}),
    ] {
        assert_eq!(
            parse_network_attached_event(&payload, "grappa:user:sythos", "sythos"),
            None
        );
    }
}

#[test]
fn parse_connection_state_changed_accepts_guest_user_topic_and_additive_fields() {
    let payload = serde_json::json!({
        "kind": "connection_state_changed",
        "user_id": null,
        "network_id": 7,
        "network_slug": "libera",
        "from": "connected",
        "to": "failing",
        "reason": "connection lost",
        "at": "2026-09-22T10:20:30Z",
        "network": {
            "slug": "libera",
            "nick": "sythos",
            "connection_state": "failing",
            "connection_state_reason": "connection lost",
            "connection_state_changed_at": "2026-09-22T10:20:30Z",
            "connection_state_code": "link_reset",
            "connection_state_detail": null,
            "future_field": true
        },
        "future_field": true
    });

    let transition = parse_connection_state_changed_event(&payload, "grappa:user:guest", "guest")
        .expect("valid visitor transition");
    assert_eq!(transition.network_id, 7);
    assert_eq!(transition.network_slug, "libera");
    assert_eq!(transition.from, NetworkConnectionStatus::Connected);
    assert_eq!(transition.snapshot.status, NetworkConnectionStatus::Failing);
    assert_eq!(
        transition.snapshot.reason.as_deref(),
        Some("connection lost")
    );
    assert_eq!(
        transition.snapshot.changed_at.as_deref(),
        Some("2026-09-22T10:20:30Z")
    );
    assert_eq!(transition.snapshot.code.as_deref(), Some("link_reset"));
    assert_eq!(transition.snapshot.detail, None);
}

#[test]
fn parse_connection_state_changed_rejects_invalid_or_mismatched_rows() {
    let valid = serde_json::json!({
        "kind": "connection_state_changed",
        "user_id": "user-1",
        "network_id": 7,
        "network_slug": "libera",
        "from": "failing",
        "to": "failed",
        "reason": null,
        "at": null,
        "network": {
            "id": 7,
            "slug": "libera",
            "connection_state": "failed",
            "connection_state_reason": null,
            "connection_state_changed_at": null
        }
    });
    assert!(parse_connection_state_changed_event(&valid, "grappa:user:sythos", "sythos").is_some());

    for (path, value) in [
        ("user_id", serde_json::json!(7)),
        ("network_id", serde_json::json!(0)),
        ("from", serde_json::json!("unknown")),
        ("to", serde_json::json!("unknown")),
        ("network_slug", serde_json::json!("other")),
    ] {
        let mut invalid = valid.clone();
        invalid[path] = value;
        assert!(
            parse_connection_state_changed_event(&invalid, "grappa:user:sythos", "sythos")
                .is_none()
        );
    }

    let mut mismatched_slug = valid.clone();
    mismatched_slug["network"]["slug"] = serde_json::json!("other");
    assert!(
        parse_connection_state_changed_event(&mismatched_slug, "grappa:user:sythos", "sythos")
            .is_none()
    );

    let mut mismatched_status = valid.clone();
    mismatched_status["network"]["connection_state"] = serde_json::json!("failing");
    assert!(parse_connection_state_changed_event(
        &mismatched_status,
        "grappa:user:sythos",
        "sythos"
    )
    .is_none());

    let mut mismatched_id = valid.clone();
    mismatched_id["network"]["id"] = serde_json::json!(9);
    assert!(
        parse_connection_state_changed_event(&mismatched_id, "grappa:user:sythos", "sythos")
            .is_none()
    );

    assert!(parse_connection_state_changed_event(&valid, "grappa:user:other", "sythos").is_none());
}

#[test]
fn network_connection_states_keep_failing_distinct_from_terminal_failure() {
    let states = network_connection_states_from_entries(&[
        serde_json::json!({"slug":"libera", "connection_state":"failing"}),
        serde_json::json!({"slug":"oftc", "connection_state":"failed"}),
        serde_json::json!({"slug":"bad", "connection_state":"future_state"}),
    ]);

    assert_eq!(states.len(), 2);
    assert_eq!(states["libera"].status.sidebar_label(), "reconnecting");
    assert_eq!(states["oftc"].status.sidebar_label(), "connection failed");
}

#[test]
fn connection_state_code_and_detail_are_read_from_events_and_rows() {
    let row = serde_json::json!({
        "slug": "libera",
        "connection_state": "failed",
        "connection_state_reason": "k-line: You are banned",
        "connection_state_code": "k_line",
        "connection_state_detail": "You are banned"
    });
    let states = network_connection_states_from_entries(std::slice::from_ref(&row));
    assert_eq!(states["libera"].code.as_deref(), Some("k_line"));
    assert_eq!(states["libera"].detail.as_deref(), Some("You are banned"));

    let payload = serde_json::json!({
        "kind": "connection_state_changed",
        "user_id": null,
        "network_id": 7,
        "network_slug": "libera",
        "from": "connected",
        "to": "failed",
        "reason": "k-line: You are banned",
        "at": null,
        "network": row
    });
    let transition = parse_connection_state_changed_event(&payload, "grappa:user:guest", "guest")
        .expect("valid transition");
    assert_eq!(transition.snapshot, states["libera"]);

    // A server below protocol 70 sends neither field.
    let old = network_connection_states_from_entries(&[serde_json::json!({
        "slug": "libera",
        "connection_state": "failed",
        "connection_state_reason": "connection lost"
    })]);
    assert_eq!(old["libera"].code, None);
    assert_eq!(old["libera"].detail, None);
    assert_eq!(old["libera"].reason.as_deref(), Some("connection lost"));
}

#[test]
fn network_connection_transition_returns_home_only_on_a_new_terminal_state() {
    let mut states = network_connection_states_from_entries(&[
        serde_json::json!({"slug":"libera", "connection_state":"connected"}),
        serde_json::json!({"slug":"oftc", "connection_state":"failing"}),
        serde_json::json!({"slug":"already-parked", "connection_state":"parked"}),
    ]);
    let parked = NetworkConnectionSnapshot {
        status: NetworkConnectionStatus::Parked,
        reason: None,
        code: None,
        detail: None,
        changed_at: Some("2026-09-22T10:20:30Z".to_string()),
    };

    assert_eq!(
        record_network_connection_state(&mut states, "libera", parked.clone()),
        (true, true)
    );
    assert_eq!(
        record_network_connection_state(&mut states, "libera", parked.clone()),
        (false, false)
    );
    assert_eq!(
        record_network_connection_state(&mut states, "already-parked", parked.clone()),
        (false, false)
    );

    let failed = NetworkConnectionSnapshot {
        status: NetworkConnectionStatus::Failed,
        reason: None,
        code: None,
        detail: None,
        changed_at: None,
    };
    assert_eq!(
        record_network_connection_state(&mut states, "oftc", failed),
        (true, true)
    );
}

#[test]
fn network_groups_show_per_network_connection_state() {
    let entries = vec![(
        "libera".to_string(),
        "#rust".to_string(),
        "#rust".to_string(),
    )];
    let connection_states = HashMap::from([(
        "libera".to_string(),
        NetworkConnectionSnapshot {
            status: NetworkConnectionStatus::Parked,
            reason: None,
            code: None,
            detail: None,
            changed_at: None,
        },
    )]);
    let groups = network_groups_data(
        &entries,
        &[],
        &HashMap::new(),
        &connection_states,
        &HashMap::new(),
    );
    assert_eq!(groups[0].4, "paused");
    assert!(groups[0].5);
    assert!(!groups[0].1);
    let reopened = network_groups_data(
        &entries,
        &[],
        &HashMap::from([("libera".to_string(), true)]),
        &connection_states,
        &HashMap::new(),
    );
    assert!(reopened[0].1);
}

#[test]
fn a_network_remains_in_the_sidebar_after_its_last_channel_is_removed() {
    let networks = HashMap::from([("libera".to_string(), 7)]);
    let groups = network_groups_data(&[], &[], &HashMap::new(), &HashMap::new(), &networks);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].0, "libera");
    assert!(groups[0].2.is_empty());
}

#[test]
fn server_window_history_is_available_without_joined_channels() {
    let boot = BootResponse {
        networks: vec![serde_json::json!({"id": 7, "slug": "libera"})],
        channels: HashMap::new(),
        heads: HashMap::from([(
            "libera".to_string(),
            HashMap::from([(
                SERVER_WINDOW_NAME.to_string(),
                vec![serde_json::json!({
                    "id": 11,
                    "server_time": 100,
                    "kind": "notice",
                    "sender": "NickServ",
                    "body": "Welcome"
                })],
            )]),
        )]),
    };

    assert!(channel_entries_from_channels(&boot.channels, &HashMap::new()).is_empty());
    let messages = messages_from_boot_response(&boot);
    assert_eq!(
        messages
            .get(&("libera".to_string(), SERVER_WINDOW_NAME.to_string()))
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(
        channel_topic("visitor:one", "libera", SERVER_WINDOW_NAME),
        "grappa:user:visitor:one/network:libera/channel:$server"
    );
    assert_eq!(
        channel_from_topic(&channel_topic("visitor:one", "libera", SERVER_WINDOW_NAME)),
        Some(("libera".to_string(), SERVER_WINDOW_NAME.to_string()))
    );
}

#[test]
fn server_window_history_merges_with_live_messages_without_duplicates() {
    let key = ("libera".to_string(), SERVER_WINDOW_NAME.to_string());
    let rows = [
        serde_json::json!({
            "id": 11, "server_time": 100, "kind": "notice",
            "sender": "NickServ", "body": "Welcome"
        }),
        serde_json::json!({
            "id": 12, "server_time": 200, "kind": "notice",
            "sender": "NickServ", "body": "Identified"
        }),
    ];
    let mut state = WorkerState::new();
    merge_query_history(&mut state, &key, &rows[1..]);
    assert_eq!(query_high_water_id(&state, &key), Some(12));
    merge_query_history(&mut state, &key, &rows);
    let ids: Vec<_> = state.transcript.messages[&key]
        .iter()
        .filter_map(|message| message.message_id)
        .collect();
    assert_eq!(ids, vec![11, 12]);
}

#[test]
fn network_attached_rest_refresh_is_idempotent() {
    let boot = BootResponse {
        networks: vec![serde_json::json!({
            "id": 7,
            "slug": "libera",
            "nick": "sythos"
        })],
        channels: HashMap::from([(
            "libera".to_string(),
            vec![serde_json::json!({
                "name": "#rust",
                "joined": true
            })],
        )]),
        heads: HashMap::from([(
            "libera".to_string(),
            HashMap::from([(
                "#rust".to_string(),
                vec![serde_json::json!({
                    "id": 11,
                    "server_time": 100,
                    "kind": "privmsg",
                    "sender": "alice",
                    "body": "hello"
                })],
            )]),
        )]),
    };
    let me = MeResponse {
        read_cursors: serde_json::json!({"libera": {"#rust": 10}}),
        unread_counts: serde_json::json!({
            "libera": {"#rust": {"messages": 2, "mentions": 1}}
        }),
        badge_count: serde_json::json!(2),
        is_admin: false,
        kind: None,
        id: None,
        name: None,
        registered: None,
        home_data: None,
    };

    let mut state = WorkerState::new();
    state.conn.identifier = Some("sythos".to_string());
    let first_actions = apply_network_rest_refresh(&mut state, "sythos", &boot, &me);
    let first_channel_entries = state.windows.channel_entries.clone();
    let first_joined_topics = state.conn.joined_topics.clone();
    let message_snapshot = |messages: &HashMap<(String, String), Vec<RenderedMessage>>| {
        let mut snapshot = messages
            .iter()
            .map(|(key, messages)| {
                (
                    key.clone(),
                    messages
                        .iter()
                        .map(|message| {
                            (
                                message.timestamp.clone(),
                                message.nick.clone(),
                                message.text.clone(),
                                message.italic,
                                message.message_id,
                                message.server_time,
                            )
                        })
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<Vec<_>>();
        snapshot.sort_by(|left, right| left.0.cmp(&right.0));
        snapshot
    };
    let first_messages = message_snapshot(&state.transcript.messages);
    let first_members = state.transcript.members.clone();
    let first_cursors = state.windows.read_cursors.clone();
    let first_counts = (
        state.windows.window_messages.clone(),
        state.windows.window_mentions.clone(),
    );

    let second_actions = apply_network_rest_refresh(&mut state, "sythos", &boot, &me);

    assert_eq!(first_actions.len(), 3);
    assert!(
        first_actions.contains(&ChannelTopicAction::Join(channel_topic(
            "sythos",
            "libera",
            SERVER_WINDOW_NAME
        )))
    );
    assert!(second_actions.is_empty());
    assert_eq!(state.windows.channel_entries, first_channel_entries);
    assert_eq!(state.conn.joined_topics, first_joined_topics);
    assert_eq!(message_snapshot(&state.transcript.messages), first_messages);
    assert_eq!(state.transcript.members, first_members);
    assert_eq!(state.windows.read_cursors, first_cursors);
    assert_eq!(
        (
            &state.windows.window_messages,
            &state.windows.window_mentions
        ),
        (&first_counts.0, &first_counts.1)
    );
    assert_eq!(state.networks.network_ids.get("libera"), Some(&7));
    assert_eq!(
        state.networks.own_nicks.get("libera"),
        Some(&"sythos".to_string())
    );
}

#[test]
fn authoritative_refresh_removes_deleted_network_windows_and_listeners() {
    let mut state = WorkerState::new();
    state.conn.identifier = Some("sythos".to_string());
    state.networks.network_ids.insert("deleted".to_string(), 9);
    state.transcript.query_windows.push(QueryWindow {
        network: "deleted".to_string(),
        target_nick: "alice".to_string(),
        opened_at: "now".to_string(),
        dm_conversation_id: None,
    });
    let obsolete_topic = channel_topic("sythos", "deleted", "alice");
    state.conn.joined_topics.insert(obsolete_topic.clone());
    let obsolete_server_topic = channel_topic("sythos", "deleted", SERVER_WINDOW_NAME);
    state
        .conn
        .joined_topics
        .insert(obsolete_server_topic.clone());
    let server_row = serde_json::json!({
        "id": 21, "server_time": 100, "kind": "notice",
        "sender": "NickServ", "body": "Welcome"
    });
    merge_query_history(
        &mut state,
        &("deleted".to_string(), SERVER_WINDOW_NAME.to_string()),
        std::slice::from_ref(&server_row),
    );
    merge_query_history(
        &mut state,
        &("libera".to_string(), SERVER_WINDOW_NAME.to_string()),
        std::slice::from_ref(&server_row),
    );
    state
        .transcript
        .query_ready
        .insert(("deleted".to_string(), "alice".to_string()));
    let boot = BootResponse {
        networks: vec![serde_json::json!({"id": 7, "slug": "libera", "nick": "sythos"})],
        channels: HashMap::from([(
            "deleted".to_string(),
            vec![serde_json::json!({"name": "#stale", "joined": true})],
        )]),
        heads: HashMap::new(),
    };
    let me = MeResponse {
        read_cursors: serde_json::json!({}),
        unread_counts: serde_json::json!({}),
        badge_count: serde_json::json!(0),
        is_admin: false,
        kind: None,
        id: None,
        name: None,
        registered: None,
        home_data: None,
    };
    let actions = apply_network_rest_refresh(&mut state, "sythos", &boot, &me);
    assert_eq!(actions.len(), 4);
    assert!(actions.contains(&ChannelTopicAction::Leave(obsolete_topic)));
    assert!(actions.contains(&ChannelTopicAction::Leave(obsolete_server_topic)));
    assert!(actions.contains(&ChannelTopicAction::Join(channel_topic(
        "sythos", "libera", "sythos"
    ))));
    assert!(actions.contains(&ChannelTopicAction::Join(channel_topic(
        "sythos",
        "libera",
        SERVER_WINDOW_NAME
    ))));
    assert!(!state.networks.network_ids.contains_key("deleted"));
    assert!(!state
        .transcript
        .messages
        .contains_key(&("deleted".to_string(), SERVER_WINDOW_NAME.to_string())));
    assert_eq!(
        state
            .transcript
            .messages
            .get(&("libera".to_string(), SERVER_WINDOW_NAME.to_string()))
            .map(Vec::len),
        Some(1)
    );
    assert!(state.windows.channel_entries.is_empty());
    assert!(state.transcript.query_windows.is_empty());
    assert!(state.transcript.query_ready.is_empty());
    assert_eq!(
        state.conn.joined_topics,
        std::collections::HashSet::from([
            channel_topic("sythos", "libera", "sythos"),
            channel_topic("sythos", "libera", SERVER_WINDOW_NAME),
        ])
    );
    let groups = network_groups_data(
        &state.windows.channel_entries,
        &state.transcript.query_windows,
        &state.windows.expanded_networks,
        &state.networks.network_connection_states,
        &state.networks.network_ids,
    );
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].0, "libera");
}

#[test]
fn read_cursor_write_back_is_forward_only() {
    let mut state = WorkerState::new();
    let key = ("libera".to_string(), "#Rust".to_string());
    let line = |id| RenderedMessage {
        timestamp: "10:00".to_string(),
        nick: Some("foo".to_string()),
        text: "hi".to_string(),
        italic: false,
        message_id: Some(id),
        server_time: Some(id),
        presence_noise: false,
        rename_to: None,
        event_nick: None,
        nick_spans: Vec::new(),
        encrypted: false,
        dcc_result: None,
    };
    assert_eq!(read_cursor_to_write(&mut state), None);
    state.windows.chat_visible = true;
    state.windows.chat_follow_bottom = true;
    state.windows.current_channel = Some(key.clone());
    state
        .transcript
        .messages
        .insert(key.clone(), vec![line(7), line(9)]);
    assert_eq!(
        read_cursor_to_write(&mut state),
        Some(("libera".to_string(), "#Rust".to_string(), 9))
    );
    assert_eq!(
        state
            .windows
            .read_cursors
            .get(&window_state_key("libera", "#Rust")),
        Some(&9)
    );
    assert_eq!(read_cursor_to_write(&mut state), None);
    state
        .transcript
        .messages
        .get_mut(&key)
        .unwrap()
        .push(line(12));
    assert_eq!(
        read_cursor_to_write(&mut state),
        Some(("libera".to_string(), "#Rust".to_string(), 12))
    );
}

#[test]
fn read_cursor_waits_until_the_newest_row_is_visible() {
    let mut state = WorkerState::new();
    let key = ("libera".to_string(), "#Rust".to_string());
    let line = RenderedMessage {
        timestamp: "10:00".to_string(),
        nick: Some("foo".to_string()),
        text: "hi".to_string(),
        italic: false,
        message_id: Some(9),
        server_time: Some(9),
        presence_noise: false,
        rename_to: None,
        event_nick: None,
        nick_spans: Vec::new(),
        encrypted: false,
        dcc_result: None,
    };
    state.windows.current_channel = Some(key.clone());
    state
        .transcript
        .messages
        .insert(key.clone(), vec![line.clone()]);
    state.windows.chat_visible = false;
    state.windows.chat_follow_bottom = true;
    assert_eq!(read_cursor_to_write(&mut state), None);
    assert!(state.windows.read_cursors.is_empty());

    state.windows.chat_visible = true;
    state.windows.chat_follow_bottom = false;
    assert_eq!(read_cursor_to_write(&mut state), None);
    assert!(state.windows.read_cursors.is_empty());

    state.windows.chat_follow_bottom = true;
    assert_eq!(
        read_cursor_to_write(&mut state),
        Some(("libera".to_string(), "#Rust".to_string(), 9))
    );
}

#[test]
fn visible_bottom_read_clears_only_the_active_window() {
    let mut state = WorkerState::new();
    let active = ("libera".to_string(), "#Rust".to_string());
    let other = ("oftc".to_string(), "#rust".to_string());
    let line = RenderedMessage {
        timestamp: "10:00".to_string(),
        nick: Some("foo".to_string()),
        text: "hi".to_string(),
        italic: false,
        message_id: Some(9),
        server_time: Some(9),
        presence_noise: false,
        rename_to: None,
        event_nick: None,
        nick_spans: Vec::new(),
        encrypted: false,
        dcc_result: None,
    };
    state.windows.current_channel = Some(active.clone());
    state.windows.chat_visible = true;
    state.windows.chat_follow_bottom = false;
    state.transcript.messages.insert(active.clone(), vec![line]);
    let active_count = window_counts_key(&active.0, &active.1);
    let other_count = window_counts_key(&other.0, &other.1);
    state
        .windows
        .window_messages
        .insert(active_count.clone(), 4);
    state.windows.window_messages.insert(other_count.clone(), 6);
    let ui = slint::Weak::<AppWindow>::default();

    assert!(!mark_active_window_read(&mut state, &ui));
    assert_eq!(state.windows.window_messages.get(&active_count), Some(&4));

    set_chat_follow_bottom(&mut state, &ui);
    assert!(mark_active_window_read(&mut state, &ui));
    assert_eq!(state.windows.window_messages.get(&active_count), Some(&0));
    assert_eq!(state.windows.window_messages.get(&other_count), Some(&6));
}

#[test]
fn window_selection_preserves_scroll_only_for_the_same_lane() {
    let mut state = WorkerState::new();
    let plain = ("libera".to_string(), "Peer".to_string());
    state.windows.current_channel = Some(plain.clone());
    state.windows.current_query = true;
    state.windows.chat_visible = true;
    state.windows.chat_follow_bottom = false;

    prepare_window_selection(&mut state, &plain, true);
    assert!(!state.windows.chat_follow_bottom);

    let locked =
        crate::e2e_view::LocalQuery::new("libera", crate::e2e_view::QueryLane::Locked, "Peer")
            .key();
    prepare_window_selection(&mut state, &locked, true);
    assert!(state.windows.chat_follow_bottom);
    assert!(state.windows.chat_visible);
}

#[test]
fn locked_query_read_state_does_not_write_the_plain_query_cursor() {
    let mut state = WorkerState::new();
    let locked =
        crate::e2e_view::LocalQuery::new("libera", crate::e2e_view::QueryLane::Locked, "Peer")
            .key();
    let plain =
        crate::e2e_view::LocalQuery::new("libera", crate::e2e_view::QueryLane::Plain, "Peer").key();
    let line = |id| RenderedMessage {
        timestamp: "10:00".to_string(),
        nick: Some("Peer".to_string()),
        text: "hello".to_string(),
        italic: false,
        message_id: Some(id),
        server_time: Some(id),
        presence_noise: false,
        rename_to: None,
        event_nick: None,
        nick_spans: Vec::new(),
        encrypted: true,
        dcc_result: None,
    };
    state.windows.current_query = true;
    state.windows.chat_visible = true;
    state.windows.chat_follow_bottom = true;
    state.windows.current_channel = Some(locked.clone());
    state
        .transcript
        .messages
        .insert(locked.clone(), vec![line(30)]);
    assert_eq!(read_cursor_to_write(&mut state), None);
    assert!(state.windows.read_cursors.is_empty());

    state.windows.current_channel = Some(plain.clone());
    state.transcript.messages.insert(plain, vec![line(27)]);
    assert_eq!(
        read_cursor_to_write(&mut state),
        Some(("libera".to_string(), "Peer".to_string(), 27))
    );
}

#[test]
fn catch_up_plan_pages_up_to_one_page_and_reloads_beyond_it() {
    assert_eq!(catch_up_plan(0), CatchUpPlan::Nothing);
    assert_eq!(catch_up_plan(1), CatchUpPlan::PageForward);
    assert_eq!(catch_up_plan(200), CatchUpPlan::PageForward);
    assert_eq!(catch_up_plan(201), CatchUpPlan::ReloadTail);
    assert_eq!(catch_up_plan(CATCH_UP_PROBE_CAP), CatchUpPlan::ReloadTail);
}

#[test]
fn catch_up_retry_delay_doubles_up_to_the_cap() {
    use std::time::Duration;
    assert_eq!(catch_up_retry_delay(1), Duration::from_secs(1));
    assert_eq!(catch_up_retry_delay(2), Duration::from_secs(2));
    assert_eq!(catch_up_retry_delay(3), Duration::from_secs(4));
    assert_eq!(catch_up_retry_delay(10), CATCH_UP_RETRY_CAP);
    assert_eq!(catch_up_retry_delay(u32::MAX), CATCH_UP_RETRY_CAP);
}

#[test]
fn catch_up_retries_only_temporary_errors() {
    use cordiale_core::client::{GrappaClientError, StatusCode};
    let rejected = |status| GrappaClientError::Rejected {
        status,
        code: None,
        retry_after: None,
    };
    assert!(catch_up_error_is_temporary(&rejected(
        StatusCode::SERVICE_UNAVAILABLE
    )));
    assert!(catch_up_error_is_temporary(&rejected(
        StatusCode::TOO_MANY_REQUESTS
    )));
    assert!(!catch_up_error_is_temporary(&rejected(
        StatusCode::FORBIDDEN
    )));
    assert!(!catch_up_error_is_temporary(
        &GrappaClientError::InvalidUrl("x".to_string())
    ));
}

const CATCH_UP_TEST_ROWS: &str = r#"[{"kind":"privmsg","sender":"bob","body":"one","id":11,"server_time":11},{"kind":"privmsg","sender":"bob","body":"two","id":12,"server_time":12}]"#;

/// A REST server for the catch-up of `#rust` after message 10. The probe
/// answers 503 `probe_fails` times (or 404 when `probe_missing`), then a gap
/// of two; the page answers 503 `fetch_fails` times, then the two rows.
fn catch_up_server(
    probe_fails: usize,
    fetch_fails: usize,
    probe_missing: bool,
) -> (String, Arc<RequestLog>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let probes = Arc::new(AtomicUsize::new(0));
    let fetches = Arc::new(AtomicUsize::new(0));
    recording_server_with(move |line| {
        if line.contains("/messages/count") {
            if probe_missing {
                (404, "{}")
            } else if probes.fetch_add(1, Ordering::SeqCst) < probe_fails {
                (503, "{}")
            } else {
                (200, r#"{"count":2}"#)
            }
        } else if line.contains("/messages?") {
            if fetches.fetch_add(1, Ordering::SeqCst) < fetch_fails {
                (503, "{}")
            } else {
                (200, CATCH_UP_TEST_ROWS)
            }
        } else {
            (404, "{}")
        }
    })
}

fn catch_up_row(id: i64) -> RenderedMessage {
    RenderedMessage {
        timestamp: "10:00".to_string(),
        nick: Some("bob".to_string()),
        text: format!("row {id}"),
        italic: false,
        message_id: Some(id),
        server_time: Some(id),
        presence_noise: false,
        rename_to: None,
        event_nick: None,
        nick_spans: Vec::new(),
        encrypted: false,
        dcc_result: None,
    }
}

/// A state that holds row 10 of `#rust`, anchored there, with a session.
/// The runtime runs the session task and stays alive for the whole test.
fn catch_up_state(base_url: &str) -> (tokio::runtime::Runtime, WorkerState, (String, String)) {
    let key = ("libera".to_string(), "#rust".to_string());
    let runtime = network_test_runtime();
    let (handle, _events) = {
        let _guard = runtime.enter();
        cordiale_core::session::spawn_session(
            "ws://127.0.0.1:1/socket".to_string(),
            "test-token".to_string(),
            "alice".to_string(),
        )
    };
    let mut state = WorkerState::new();
    state.conn.client = Some(GrappaClient::new(base_url));
    state.conn.token = Some("test-token".to_string());
    state.conn.session = Some(handle);
    state
        .windows
        .window_states
        .insert(window_state_key(&key.0, &key.1), ChannelWindowState::Joined);
    state
        .transcript
        .messages
        .insert(key.clone(), vec![catch_up_row(10)]);
    state.transcript.catch_up_anchors.insert(key.clone(), 10);
    (runtime, state, key)
}

fn catch_up_ids(state: &WorkerState, key: &(String, String)) -> Vec<Option<i64>> {
    state.transcript.messages[key]
        .iter()
        .map(|message| message.message_id)
        .collect()
}

/// Runs `steps` catch-up steps; returns the anchors left after each one.
fn run_catch_up_steps(
    runtime: &tokio::runtime::Runtime,
    state: &mut WorkerState,
    steps: usize,
) -> Vec<usize> {
    let ui = slint::Weak::<AppWindow>::default();
    let (worker_tx, _worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut left = Vec::new();
    for _ in 0..steps {
        runtime.block_on(handle_catch_up_next(state, &ui, &worker_tx));
        left.push(state.transcript.catch_up_anchors.len());
    }
    left
}

#[test]
fn catch_up_keeps_the_anchor_after_a_temporary_probe_error_and_fills_the_gap() {
    let (url, _log) = catch_up_server(1, 0, false);
    let (runtime, mut state, key) = catch_up_state(&url);
    let left = run_catch_up_steps(&runtime, &mut state, 1);
    assert_eq!(left, vec![1]);
    assert_eq!(state.transcript.catch_up_attempts.get(&key), Some(&1));
    assert_eq!(catch_up_ids(&state, &key), vec![Some(10)]);

    let left = run_catch_up_steps(&runtime, &mut state, 1);
    assert_eq!(left, vec![0]);
    assert!(state.transcript.catch_up_attempts.is_empty());
    assert_eq!(
        catch_up_ids(&state, &key),
        vec![Some(10), Some(11), Some(12)]
    );
}

#[test]
fn catch_up_keeps_the_anchor_after_a_temporary_fetch_error_and_adds_each_row_once() {
    let (url, _log) = catch_up_server(0, 1, false);
    let (runtime, mut state, key) = catch_up_state(&url);
    assert_eq!(run_catch_up_steps(&runtime, &mut state, 1), vec![1]);
    assert_eq!(state.transcript.catch_up_anchors.get(&key), Some(&10));
    // A live row arrives between the two tries; the anchor stays at 10.
    state
        .transcript
        .messages
        .get_mut(&key)
        .unwrap()
        .push(catch_up_row(13));

    assert_eq!(run_catch_up_steps(&runtime, &mut state, 1), vec![0]);
    assert_eq!(
        catch_up_ids(&state, &key),
        vec![Some(10), Some(11), Some(12), Some(13)]
    );
}

#[test]
fn catch_up_stops_after_the_retry_limit() {
    let (url, log) = catch_up_server(usize::MAX, 0, false);
    let (runtime, mut state, key) = catch_up_state(&url);
    let steps = CATCH_UP_MAX_ATTEMPTS as usize;
    let left = run_catch_up_steps(&runtime, &mut state, steps);
    assert_eq!(left.last(), Some(&0));
    assert!(left[..steps - 1].iter().all(|count| *count == 1));
    assert!(state.transcript.catch_up_attempts.is_empty());
    assert_eq!(log.lock().expect("log").len(), steps);
    assert_eq!(catch_up_ids(&state, &key), vec![Some(10)]);
}

#[test]
fn catch_up_does_not_retry_a_channel_that_is_no_longer_joined() {
    let (url, _log) = catch_up_server(usize::MAX, 0, false);
    let (runtime, mut state, key) = catch_up_state(&url);
    state
        .windows
        .window_states
        .insert(window_state_key(&key.0, &key.1), ChannelWindowState::Kicked);
    assert_eq!(run_catch_up_steps(&runtime, &mut state, 1), vec![0]);
    assert!(state.transcript.catch_up_attempts.is_empty());
}

#[test]
fn catch_up_without_a_probe_still_pages_forward_without_a_retry() {
    let (url, _log) = catch_up_server(0, 0, true);
    let (runtime, mut state, key) = catch_up_state(&url);
    assert_eq!(run_catch_up_steps(&runtime, &mut state, 1), vec![0]);
    assert!(state.transcript.catch_up_attempts.is_empty());
    assert_eq!(
        catch_up_ids(&state, &key),
        vec![Some(10), Some(11), Some(12)]
    );
}

fn sent_requests(log: &RequestLog) -> usize {
    log.lock().expect("log").len()
}

#[test]
fn a_refused_recent_page_is_not_requested_again() {
    let (url, log) = recording_server_with(|_| (400, "{}"));
    let (runtime, mut state, key) = catch_up_state(&url);
    let ui = slint::Weak::<AppWindow>::default();
    // The first selection, a reselection and a reload ask for the same page.
    for _ in 0..2 {
        let loaded = runtime.block_on(load_recent_history(&mut state, &key));
        assert!(matches!(loaded, Some(Err(HistoryError::Refused))));
    }
    runtime.block_on(reload_history_tail(&mut state, &ui, &key));
    assert_eq!(sent_requests(&log), 1);
    assert_eq!(catch_up_ids(&state, &key), vec![Some(10)]);
}

#[test]
fn a_temporary_history_error_keeps_the_request_open() {
    for status in [401, 404, 429, 500, 503] {
        let (url, log) = recording_server_with(move |_| (status, "{}"));
        let (runtime, mut state, key) = catch_up_state(&url);
        for _ in 0..2 {
            let loaded = runtime.block_on(load_recent_history(&mut state, &key));
            match loaded {
                Some(Err(error @ HistoryError::Failed(_))) => {
                    assert_eq!(error.status().map(|status| status.as_u16()), Some(status));
                }
                other => panic!("{status}: {other:?}"),
            }
        }
        assert_eq!(sent_requests(&log), 2, "{status}");
    }
}

#[test]
fn a_refused_older_page_is_not_requested_again() {
    let (url, log) = recording_server_with(|_| (400, "{}"));
    let (runtime, mut state, key) = catch_up_state(&url);
    state.windows.current_channel = Some(key.clone());
    let ui = slint::Weak::<AppWindow>::default();
    for _ in 0..2 {
        runtime.block_on(handle_load_older_history(&mut state, &ui));
    }
    assert_eq!(sent_requests(&log), 1);
    assert!(!state.transcript.history_start_reached.contains(&key));
}

#[test]
fn a_refused_gap_probe_is_not_sent_after_the_next_reconnect() {
    let (url, log) = recording_server_with(|_| (400, "{}"));
    let (runtime, mut state, key) = catch_up_state(&url);
    assert_eq!(run_catch_up_steps(&runtime, &mut state, 1), vec![0]);
    // The next reconnect notes the same anchor.
    state.transcript.catch_up_anchors.insert(key.clone(), 10);
    assert_eq!(run_catch_up_steps(&runtime, &mut state, 1), vec![0]);
    assert!(state.transcript.catch_up_attempts.is_empty());
    assert_eq!(sent_requests(&log), 1);
    assert_eq!(catch_up_ids(&state, &key), vec![Some(10)]);
}

#[test]
fn a_refused_gap_page_is_not_sent_again() {
    let (url, log) = recording_server_with(|line| {
        if line.contains("/messages/count") {
            (200, r#"{"count":2}"#)
        } else {
            (400, "{}")
        }
    });
    let (runtime, mut state, key) = catch_up_state(&url);
    assert_eq!(run_catch_up_steps(&runtime, &mut state, 1), vec![0]);
    state.transcript.catch_up_anchors.insert(key, 10);
    assert_eq!(run_catch_up_steps(&runtime, &mut state, 1), vec![0]);
    // Two probes, which the server answers, and one page.
    assert_eq!(sent_requests(&log), 3);
}

#[test]
fn a_refused_query_refresh_is_not_sent_again() {
    let (url, log) = recording_server_with(|_| (400, "{}"));
    let (runtime, mut state, _key) = catch_up_state(&url);
    let query = peer_link_window("libera", "bob");
    state.transcript.query_windows = vec![query.clone()];
    let ui = slint::Weak::<AppWindow>::default();
    for _ in 0..2 {
        let complete = runtime.block_on(fetch_query_history(&mut state, &ui, &query, None, None));
        assert!(!complete);
    }
    assert_eq!(sent_requests(&log), 1);
    assert!(query_history_refused(&state, &query));
}

#[test]
fn a_refusal_covers_only_its_own_request_and_identity() {
    let (url, log) = recording_server_with(|_| (400, "{}"));
    let (runtime, mut state, _key) = catch_up_state(&url);
    state.conn.identifier = Some("alice".to_string());
    // Asks for the page around `id` and returns the requests sent so far.
    let ask = |state: &WorkerState, channel: &str, id: i64| {
        let history = HistoryClient::of(state).expect("signed in");
        let answer = runtime.block_on(history.around("libera", channel, id, 50));
        assert!(matches!(answer, Err(HistoryError::Refused)));
        sent_requests(&log)
    };
    assert_eq!(ask(&state, "#rust", 5), 1);
    assert_eq!(ask(&state, "#Rust", 5), 1);
    // Another cursor, and a channel with a name of one character.
    assert_eq!(ask(&state, "#rust", 6), 2);
    assert_eq!(ask(&state, "&", 5), 3);
    state.conn.identifier = Some("carol".to_string());
    assert_eq!(ask(&state, "#rust", 5), 4);
    // The window is left, then the session changes.
    state
        .transcript
        .history_rejections
        .forget_window("libera", "#rust");
    assert_eq!(ask(&state, "#rust", 5), 5);
    assert_eq!(ask(&state, "&", 5), 6);
    assert_eq!(ask(&state, "&", 5), 6);
    state.transcript.history_rejections.clear();
    assert_eq!(ask(&state, "&", 5), 7);
}

#[test]
fn catch_up_anchors_cover_joined_channels_and_keep_the_first_one() {
    let line = |id| RenderedMessage {
        timestamp: "10:00".to_string(),
        nick: Some("foo".to_string()),
        text: "hi".to_string(),
        italic: false,
        message_id: Some(id),
        server_time: Some(id),
        presence_noise: false,
        rename_to: None,
        event_nick: None,
        nick_spans: Vec::new(),
        encrypted: false,
        dcc_result: None,
    };
    let mut state = WorkerState::new();
    let joined = ("libera".to_string(), "#rust".to_string());
    let kicked = ("libera".to_string(), "#old".to_string());
    let empty = ("libera".to_string(), "#new".to_string());
    for key in [&joined, &kicked, &empty] {
        state
            .windows
            .channel_entries
            .push((key.0.clone(), key.1.clone(), key.1.clone()));
        state
            .windows
            .window_states
            .insert(window_state_key(&key.0, &key.1), ChannelWindowState::Joined);
    }
    state.windows.window_states.insert(
        window_state_key(&kicked.0, &kicked.1),
        ChannelWindowState::Kicked,
    );
    state
        .transcript
        .messages
        .insert(joined.clone(), vec![line(5), line(9), line(7)]);
    state
        .transcript
        .messages
        .insert(kicked.clone(), vec![line(3)]);

    note_catch_up_anchors(&mut state);
    assert_eq!(
        state.transcript.catch_up_anchors.iter().collect::<Vec<_>>(),
        vec![(&joined, &9)]
    );

    // A second drop before the catch-up ran keeps the older anchor.
    state
        .transcript
        .messages
        .get_mut(&joined)
        .unwrap()
        .push(line(12));
    note_catch_up_anchors(&mut state);
    assert_eq!(state.transcript.catch_up_anchors.get(&joined), Some(&9));
}

#[test]
fn history_tail_replaces_old_rows_keeps_live_ones_and_marks_the_hole() {
    let line = |id| RenderedMessage {
        timestamp: "10:00".to_string(),
        nick: Some("foo".to_string()),
        text: format!("row {id}"),
        italic: false,
        message_id: Some(id),
        server_time: Some(id),
        presence_noise: false,
        rename_to: None,
        event_nick: None,
        nick_spans: Vec::new(),
        encrypted: false,
        dcc_result: None,
    };
    let mut messages = vec![line(1), line(2), line(900)];
    // The tail arrives newest first, like the default page.
    replace_with_history_tail(&mut messages, vec![line(800), line(799), line(798)]);

    let ids: Vec<Option<i64>> = messages.iter().map(|m| m.message_id).collect();
    assert_eq!(ids, vec![None, Some(798), Some(799), Some(800), Some(900)]);
    assert!(messages[0].italic && messages[0].nick.is_none());
    assert_eq!(messages[0].server_time, Some(798));
}

#[test]
fn history_tail_without_rows_leaves_the_window_alone() {
    let mut messages = vec![RenderedMessage {
        timestamp: "10:00".to_string(),
        nick: Some("foo".to_string()),
        text: "hi".to_string(),
        italic: false,
        message_id: Some(4),
        server_time: Some(4),
        presence_noise: false,
        rename_to: None,
        event_nick: None,
        nick_spans: Vec::new(),
        encrypted: false,
        dcc_result: None,
    }];
    replace_with_history_tail(&mut messages, Vec::new());
    assert_eq!(messages.len(), 1);
}

#[test]
fn read_cursor_set_is_scoped_to_its_channel_shaped_topic_and_clamps_badge() {
    let channel = channel_topic("sythos", "libera", "#Cordiale");
    let payload = serde_json::json!({
        "kind": "read_cursor_set",
        "last_read_message_id": 202,
        "badge_count": 120,
        "future_field": "ignored"
    });

    assert_eq!(
        parse_read_cursor_set_event("sythos", &channel, &payload),
        Some((window_state_key("libera", "#cordiale"), 202, 99))
    );

    // Cicchetto uses the same channel-shaped topic for a DM or own-nick
    // listener, so those windows use the same per-network keying rule.
    let query = query_topic("sythos", "libera", "FrIeNd");
    let query_payload = serde_json::json!({
        "kind": "read_cursor_set",
        "last_read_message_id": 303,
        "badge_count": 7
    });
    assert_eq!(
        parse_read_cursor_set_event("sythos", &query, &query_payload),
        Some((window_state_key("libera", "friend"), 303, 7))
    );
}

#[test]
fn read_cursor_set_is_last_write_wins_even_when_cursor_moves_backward() {
    let topic = channel_topic("sythos", "libera", "#rust");
    let mut state = WorkerState::new();
    state.conn.identifier = Some("sythos".to_string());

    let newer = serde_json::json!({
        "kind": "read_cursor_set",
        "last_read_message_id": 202,
        "badge_count": 4
    });
    let older = serde_json::json!({
        "kind": "read_cursor_set",
        "last_read_message_id": 101,
        "badge_count": 5
    });

    assert!(apply_read_cursor_set(&mut state, "sythos", &topic, &newer));
    assert!(!apply_read_cursor_set(&mut state, "sythos", &topic, &newer));
    assert!(apply_read_cursor_set(&mut state, "sythos", &topic, &older));
    assert_eq!(
        state
            .windows
            .read_cursors
            .get(&window_state_key("libera", "#rust")),
        Some(&101)
    );
    assert_eq!(state.windows.badge_count, 5);
}

#[test]
fn read_cursor_push_confirms_only_the_matching_window_and_never_moves_back() {
    let channel_a = channel_topic("sythos", "libera", "#rust");
    let channel_b = channel_topic("sythos", "libera", "#other");
    let mut state = WorkerState::new();
    state.conn.identifier = Some("sythos".to_string());
    let key_a = window_state_key("libera", "#rust");
    let key_b = window_state_key("libera", "#other");
    state.windows.read_cursors.insert(key_a.clone(), 50);
    state.windows.read_cursors.insert(key_b.clone(), 50);
    {
        let mut sync = state.windows.read_cursor_sync.lock().unwrap();
        sync.queue(key_a.clone(), "#rust", 50);
        sync.queue(key_b.clone(), "#other", 50);
    }
    let push = |id: i64| {
        serde_json::json!({
            "kind": "read_cursor_set",
            "last_read_message_id": id,
            "badge_count": 0
        })
    };

    // An older push leaves the pending update and the local cursor alone.
    apply_read_cursor_set(&mut state, "sythos", &channel_a, &push(40));
    assert_eq!(state.windows.read_cursors.get(&key_a), Some(&50));
    assert_eq!(
        state
            .windows
            .read_cursor_sync
            .lock()
            .unwrap()
            .pending_id(&key_a),
        Some(50)
    );

    // A matching push confirms its own window only.
    apply_read_cursor_set(&mut state, "sythos", &channel_a, &push(50));
    let sync = state.windows.read_cursor_sync.lock().unwrap();
    assert_eq!(sync.pending_id(&key_a), None);
    assert_eq!(sync.pending_id(&key_b), Some(50));
    drop(sync);
    apply_read_cursor_set(&mut state, "sythos", &channel_b, &push(50));
    assert_eq!(
        state
            .windows
            .read_cursor_sync
            .lock()
            .unwrap()
            .pending_id(&key_b),
        None
    );
}

#[test]
fn read_cursors_are_seeded_from_me_without_fabricating_invalid_entries() {
    let payload = serde_json::json!({
        "libera": {
            "#Rust": 101,
            "Alice": 202,
            "#null": null,
            "#text": "203",
            "#fraction": 1.5
        },
        "invalid-network": 3,
        "empty-network": {}
    });
    let cursors = read_cursors_from_me(&payload);

    assert_eq!(cursors.len(), 2);
    assert_eq!(
        cursors.get(&window_state_key("libera", "#rust")),
        Some(&101)
    );
    assert_eq!(
        cursors.get(&window_state_key("libera", "alice")),
        Some(&202)
    );
    assert!(read_cursors_from_me(&Value::Null).is_empty());
}

#[test]
fn malformed_or_foreign_read_cursor_events_leave_state_unchanged() {
    let topic = channel_topic("sythos", "libera", "#rust");
    let mut state = WorkerState::new();
    state.conn.identifier = Some("sythos".to_string());
    state
        .windows
        .read_cursors
        .insert(window_state_key("libera", "#rust"), 101);
    state.windows.badge_count = 6;
    let before_cursors = state.windows.read_cursors.clone();
    let before_badge = state.windows.badge_count;

    for (identifier, event) in [
        (
            "someone-else",
            serde_json::json!({
                "kind": "read_cursor_set",
                "last_read_message_id": 202,
                "badge_count": 1
            }),
        ),
        (
            "sythos",
            serde_json::json!({
                "kind": "read_cursor_set",
                "last_read_message_id": "202",
                "badge_count": 1
            }),
        ),
        (
            "sythos",
            serde_json::json!({
                "kind": "window_counts",
                "last_read_message_id": 202,
                "badge_count": 1
            }),
        ),
    ] {
        assert!(!apply_read_cursor_set(
            &mut state, identifier, &topic, &event
        ));
    }
    assert!(!apply_read_cursor_set(
        &mut state,
        "sythos",
        "grappa:user:sythos",
        &serde_json::json!({
            "kind": "read_cursor_set",
            "last_read_message_id": 202,
            "badge_count": 1
        })
    ));

    assert_eq!(state.windows.read_cursors, before_cursors);
    assert_eq!(state.windows.badge_count, before_badge);
}

#[test]
fn read_cursor_event_reports_change_only_for_new_cursor_or_badge() {
    let topic = channel_topic("sythos", "libera", "#rust");
    let mut state = WorkerState::new();
    let event = |cursor: u64, badge: u64| {
        serde_json::json!({
            "kind": "read_cursor_set",
            "last_read_message_id": cursor,
            "badge_count": badge
        })
    };

    assert!(apply_read_cursor_set(
        &mut state,
        "sythos",
        &topic,
        &event(10, 3)
    ));
    assert_eq!(state.windows.badge_count, 3);
    // A duplicate event changes nothing and needs no refresh.
    assert!(!apply_read_cursor_set(
        &mut state,
        "sythos",
        &topic,
        &event(10, 3)
    ));
    // A confirmed own send keeps the cursor and lowers the badge.
    assert!(apply_read_cursor_set(
        &mut state,
        "sythos",
        &topic,
        &event(10, 0)
    ));
    assert_eq!(state.windows.badge_count, 0);
}

#[test]
fn read_cursor_badge_normalizes_values_like_cicchetto() {
    let cases = [
        (serde_json::json!(0), 0),
        (serde_json::json!(99), 99),
        (serde_json::json!(100), 99),
        (serde_json::json!(u64::MAX), 99),
        (serde_json::json!(-1), 0),
        (serde_json::json!(4.9), 4),
        (serde_json::json!(null), 0),
        (serde_json::json!("bad"), 0),
    ];

    for (value, expected) in cases {
        assert_eq!(normalize_badge_count(Some(&value)), expected);
    }
    assert_eq!(normalize_badge_count(None), 0);
}

#[test]
fn normalize_server_url_leaves_a_clean_url_untouched() {
    assert_eq!(
        normalize_server_url("https://irc.sindro.me"),
        "https://irc.sindro.me"
    );
}

#[test]
fn normalize_server_url_adds_a_missing_https_scheme() {
    assert_eq!(
        normalize_server_url("irc.sythos.dev"),
        "https://irc.sythos.dev"
    );
}

#[test]
fn normalize_server_url_leaves_an_explicit_http_scheme_alone() {
    assert_eq!(
        normalize_server_url("http://irc.sythos.dev"),
        "http://irc.sythos.dev"
    );
}

#[test]
fn normalize_server_url_drops_user_information_query_and_fragment() {
    let secret = format!("pw{}", 6 * 7);
    // The messages name the case only: the URLs hold a password.
    for (case, typed) in [
        "https://alice@irc.sythos.dev".to_string(),
        format!("https://:{secret}@irc.sythos.dev"),
        format!("https://alice:{secret}@irc.sythos.dev/"),
        "https://irc.sythos.dev?token=abc".to_string(),
        "irc.sythos.dev/#frag".to_string(),
        format!("http://alice:{secret}@irc.sythos.dev?x=1#frag"),
    ]
    .into_iter()
    .enumerate()
    {
        let normalized = normalize_server_url(&typed);
        assert!(server_url_is_safe(&normalized), "case {case}");
        assert!(!normalized.contains(&secret), "case {case}");
        assert!(!normalized.contains("alice"), "case {case}");
    }
    assert_eq!(
        normalize_server_url("https://alice@irc.sythos.dev/?a=b#c"),
        "https://irc.sythos.dev"
    );
}

#[test]
fn only_a_clean_typed_address_passes_the_server_url_check() {
    let secret = format!("pw{}", 6 * 7);
    assert!(server_url_is_safe(&typed_server_url(" irc.sythos.dev/ ")));
    assert!(server_url_is_safe(&typed_server_url(
        "http://irc.sythos.dev:6680"
    )));
    assert!(!server_url_is_safe(&typed_server_url(
        "https://alice@irc.sythos.dev"
    )));
    assert!(!server_url_is_safe(&typed_server_url(&format!(
        "https://:{secret}@irc.sythos.dev"
    ))));
    assert!(!server_url_is_safe(&typed_server_url(
        "https://irc.sythos.dev?x=1"
    )));
    assert!(!server_url_is_safe(&typed_server_url(
        "https://irc.sythos.dev#frag"
    )));
}

#[test]
fn server_url_schemes_ignore_case() {
    for (typed, expected) in [
        ("HTTPS://irc.sythos.dev", "https://irc.sythos.dev"),
        ("HtTpS://irc.sythos.dev/", "https://irc.sythos.dev"),
        ("HTTP://irc.sythos.dev:6680", "http://irc.sythos.dev:6680"),
        (
            " Http://irc.sythos.dev:6680/grappa// ",
            "http://irc.sythos.dev:6680/grappa",
        ),
    ] {
        assert_eq!(server_url_problem(&typed_server_url(typed)), None);
        assert_eq!(normalize_server_url(typed), expected, "{typed}");
    }
}

#[test]
fn server_url_without_a_scheme_gets_https_and_keeps_port_and_path() {
    for (typed, expected) in [
        ("localhost:4000", "https://localhost:4000"),
        ("[::1]:4000", "https://[::1]:4000"),
        (
            "irc.sythos.dev:8443/grappa/",
            "https://irc.sythos.dev:8443/grappa",
        ),
    ] {
        assert_eq!(server_url_problem(&typed_server_url(typed)), None);
        assert_eq!(normalize_server_url(typed), expected, "{typed}");
    }
}

#[test]
fn unsupported_server_url_schemes_are_refused() {
    for typed in [
        "ftp://irc.sythos.dev",
        "WSS://irc.sythos.dev",
        "file:///etc/hosts",
        "http:/irc.sythos.dev",
        "HTTPS:/irc.sythos.dev",
        "https://HTTP://irc.sythos.dev",
    ] {
        assert_eq!(
            server_url_problem(&typed_server_url(typed)),
            Some("server-url-scheme"),
            "{typed}"
        );
    }
}

#[test]
fn rest_and_websocket_use_the_same_host_and_port() {
    for (typed, rest, socket) in [
        (
            "HTTPS://irc.sythos.dev:8443/grappa",
            "https://irc.sythos.dev:8443/grappa",
            "wss://irc.sythos.dev:8443/grappa",
        ),
        (
            "Http://localhost:4000/",
            "http://localhost:4000",
            "ws://localhost:4000",
        ),
    ] {
        let base = normalize_server_url(typed);
        assert_eq!(base, rest);
        assert_eq!(
            to_ws_url(&base),
            format!("{socket}/socket/websocket?vsn=2.0.0&client_proto={CLIENT_PROTOCOL_VERSION}")
        );
    }
}

#[test]
fn to_ws_url_upgrades_https_to_wss() {
    assert_eq!(
        to_ws_url("https://irc.sindro.me"),
        format!(
            "wss://irc.sindro.me/socket/websocket?vsn=2.0.0&client_proto={CLIENT_PROTOCOL_VERSION}"
        )
    );
}

#[test]
fn recovery_input_trims_the_name_and_strips_whitespace_from_the_code() {
    assert_eq!(
        recovery_input("  vjt ", " abcd efgh\tijkl\n"),
        Some(("vjt".to_string(), "abcdefghijkl".to_string()))
    );
    assert_eq!(recovery_input("vjt", "  "), None);
    assert_eq!(recovery_input("  ", "abcd"), None);
    assert_eq!(recovery_input("", ""), None);
}

#[test]
fn recovery_refusals_tell_a_bad_code_from_a_throttle_and_a_busy_server() {
    let rejected = |status: u16, code: Option<&str>| GrappaClientError::Rejected {
        status: cordiale_core::client::StatusCode::from_u16(status).expect("status"),
        code: code.map(str::to_string),
        retry_after: None,
    };
    assert_eq!(
        recovery_error_key(&rejected(401, Some("invalid_two_factor"))),
        "recovery-invalid"
    );
    assert_eq!(
        recovery_error_key(&rejected(429, Some("too_many_attempts"))),
        "totp-throttled"
    );
    assert_eq!(
        recovery_error_key(&rejected(503, Some("db_unavailable"))),
        "recovery-busy"
    );
    assert_eq!(
        recovery_error_key(&rejected(400, Some("bad_request"))),
        "recovery-failed"
    );
    assert_eq!(recovery_error_key(&rejected(500, None)), "recovery-failed");
}

#[test]
fn share_token_refusals_name_what_the_user_can_do() {
    let rejected = |status: u16, code: Option<&str>| GrappaClientError::Rejected {
        status: cordiale_core::client::StatusCode::from_u16(status).expect("status"),
        code: code.map(str::to_string),
        retry_after: None,
    };
    assert_eq!(
        share_consume_error_key(&rejected(410, Some("share_token_expired"))),
        "share-expired"
    );
    assert_eq!(
        share_consume_error_key(&rejected(410, Some("share_token_consumed"))),
        "share-consumed"
    );
    assert_eq!(
        share_consume_error_key(&rejected(404, Some("not_found"))),
        "share-gone"
    );
    assert_eq!(
        share_consume_error_key(&rejected(429, Some("too_many_attempts"))),
        "too-many-attempts"
    );
    assert_eq!(
        share_consume_error_key(&rejected(401, Some("unauthorized"))),
        "share-invalid"
    );
    assert_eq!(
        share_consume_error_key(&rejected(400, Some("bad_request"))),
        "share-invalid"
    );
    assert_eq!(
        share_consume_error_key(&rejected(503, None)),
        "share-failed"
    );

    assert_eq!(
        share_mint_error_key(&rejected(403, Some("client_token_scope"))),
        "client-token"
    );
    assert_eq!(
        share_mint_error_key(&rejected(403, Some("forbidden"))),
        "incognito"
    );
    assert_eq!(share_mint_error_key(&rejected(429, None)), "throttled");
    assert_eq!(share_mint_error_key(&rejected(500, None)), "failed");
}

#[test]
fn a_shared_account_is_remembered_and_a_shared_guest_is_not() {
    let me = |value: serde_json::Value| -> MeResponse {
        serde_json::from_value(value).expect("a /me body")
    };
    let user = serde_json::json!({"kind": "user", "id": "u-1", "name": "vjt"});
    assert_eq!(
        shared_identity(Some(&user), &me(serde_json::json!({}))),
        ("vjt".to_string(), false)
    );
    let visitor = serde_json::json!({"kind": "visitor", "id": "v-1", "registered": false});
    assert_eq!(
        shared_identity(Some(&visitor), &me(serde_json::json!({"kind": "visitor"}))),
        (String::new(), true)
    );
    // Without a usable subject, `/me` says who signed in.
    assert_eq!(
        shared_identity(
            None,
            &me(serde_json::json!({"kind": "user", "name": "ada"}))
        ),
        ("ada".to_string(), false)
    );
    assert_eq!(
        shared_identity(None, &me(serde_json::json!({}))),
        (String::new(), true)
    );
}

#[test]
fn totp_sign_in_refusals_keep_the_step_or_restart_it() {
    let rejected = |status: u16, code: Option<&str>| GrappaClientError::Rejected {
        status: cordiale_core::client::StatusCode::from_u16(status).expect("status"),
        code: code.map(str::to_string),
        retry_after: None,
    };
    assert_eq!(
        totp_error_key(&rejected(401, Some("invalid_two_factor"))),
        "totp-invalid"
    );
    assert_eq!(
        totp_error_key(&rejected(401, Some("two_factor_challenge_expired"))),
        "totp-expired"
    );
    assert_eq!(
        totp_error_key(&rejected(429, Some("too_many_attempts"))),
        "totp-throttled"
    );
    assert_eq!(totp_error_key(&rejected(401, None)), "totp-invalid");
    assert_eq!(totp_error_key(&rejected(503, None)), "totp-failed");
}

#[test]
fn to_ws_url_upgrades_http_to_ws() {
    assert_eq!(
        to_ws_url("http://localhost:4000"),
        format!(
            "ws://localhost:4000/socket/websocket?vsn=2.0.0&client_proto={CLIENT_PROTOCOL_VERSION}"
        )
    );
}

fn nick_list(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| name.to_string()).collect()
}

#[test]
fn complete_nick_matches_prefix_case_insensitively_with_real_capitalisation() {
    let candidates = nick_list(&["Sythos", "sythe", "Somebody"]);
    let (text, _) = complete_nick("syt", &candidates, true, None).unwrap();
    assert_eq!(text, "Sythos: ");
}

#[test]
fn complete_nick_breaks_ties_by_member_list_order_not_alphabetical() {
    // "sythe" sorts after "Sythos" alphabetically but comes first in
    // the member list here — the list order must win.
    let candidates = nick_list(&["sythe", "Sythos"]);
    let (text, _) = complete_nick("syt", &candidates, true, None).unwrap();
    assert_eq!(text, "sythe: ");
}

#[test]
fn complete_nick_appends_colon_space_only_at_the_start_of_the_line() {
    let candidates = nick_list(&["Sythos"]);
    let (start_of_line, _) = complete_nick("syt", &candidates, true, None).unwrap();
    assert_eq!(start_of_line, "Sythos: ");

    let (mid_sentence, _) = complete_nick("hello syt", &candidates, true, None).unwrap();
    assert_eq!(mid_sentence, "hello Sythos ");
}

#[test]
fn complete_nick_cycles_forward_then_restores_the_original_then_wraps() {
    let candidates = nick_list(&["Sythos", "sythe"]);

    let (first, cycle1) = complete_nick("syt", &candidates, true, None).unwrap();
    assert_eq!(first, "Sythos: ");

    let (second, cycle2) = complete_nick(&first, &candidates, true, Some(&cycle1)).unwrap();
    assert_eq!(second, "sythe: ");

    let (third, cycle3) = complete_nick(&second, &candidates, true, Some(&cycle2)).unwrap();
    assert_eq!(
        third, "syt",
        "the last step in the cycle restores the typed text"
    );

    let (fourth, _) = complete_nick(&third, &candidates, true, Some(&cycle3)).unwrap();
    assert_eq!(
        fourth, "Sythos: ",
        "one more Tab wraps back to the first match"
    );
}

#[test]
fn complete_nick_shift_tab_cycles_backward() {
    let candidates = nick_list(&["Sythos", "sythe"]);
    let (first, cycle1) = complete_nick("syt", &candidates, true, None).unwrap();
    assert_eq!(first, "Sythos: ");

    // Backward from the first match skips straight to the original
    // text, the step immediately behind it in the cycle.
    let (back, _) = complete_nick(&first, &candidates, false, Some(&cycle1)).unwrap();
    assert_eq!(back, "syt");
}

#[test]
fn complete_nick_returns_none_when_nothing_matches() {
    let candidates = nick_list(&["Alice", "Bob"]);
    assert_eq!(complete_nick("zzz", &candidates, true, None), None);
}

#[test]
fn complete_nick_returns_none_for_an_empty_trailing_word() {
    let candidates = nick_list(&["Alice"]);
    assert_eq!(complete_nick("hello ", &candidates, true, None), None);
    assert_eq!(complete_nick("", &candidates, true, None), None);
}

#[test]
fn complete_nick_ignores_a_stale_cycle_after_a_manual_edit() {
    let candidates = nick_list(&["Sythos", "sythe"]);
    let (first, cycle1) = complete_nick("syt", &candidates, true, None).unwrap();
    assert_eq!(first, "Sythos: ");

    // The user kept typing instead of pressing Tab again: the compose
    // text no longer matches what the cycle last produced, so this is
    // treated as a brand-new completion request (starting over at the
    // first match) rather than a cycle step.
    let edited = "hi syt";
    let (restarted, _) = complete_nick(edited, &candidates, true, Some(&cycle1)).unwrap();
    assert_eq!(restarted, "hi Sythos ");
}

#[test]
fn complete_nick_keeps_a_multi_byte_prefix_intact_and_does_not_panic() {
    let candidates = nick_list(&["Test"]);
    let (text, _) = complete_nick("café tes", &candidates, true, None).unwrap();
    assert_eq!(text, "café Test ");
}

#[test]
fn prepend_anchor_keeps_the_top_line_and_its_offset() {
    // 200 rows averaging 20px, scrolled 105px down: row 5, 5px into it.
    let anchor = prepend_scroll_anchor(-105.0, 4000.0, 200, 100).unwrap();
    assert_eq!(anchor.row, 105);
    assert!((anchor.offset - 5.0).abs() < 1e-3);
    assert!((anchor.row_height - 20.0).abs() < 1e-3);

    // Flush with the top of row 0.
    let anchor = prepend_scroll_anchor(0.0, 4000.0, 200, 30).unwrap();
    assert_eq!((anchor.row, anchor.offset), (30, 0.0));

    // Exactly on a row boundary despite float rounding.
    let anchor = prepend_scroll_anchor(-60.0 + 1e-4, 4000.0, 200, 10).unwrap();
    assert_eq!(anchor.row, 13);
}

#[test]
fn resume_anchor_keeps_the_line_a_scrolled_up_reader_was_on() {
    // 200 rows averaging 20px, scrolled 105px down: row 5, 5px into it.
    let anchor = resume_scroll_anchor(false, -105.0, 4000.0, 200, 200).unwrap();
    assert_eq!(anchor.row, 5);
    assert!((anchor.offset - 5.0).abs() < 1e-3);
    assert!((anchor.row_height - 20.0).abs() < 1e-3);

    // Flush with the top of the first line.
    let anchor = resume_scroll_anchor(false, 0.0, 4000.0, 200, 200).unwrap();
    assert_eq!((anchor.row, anchor.offset), (0, 0.0));
}

#[test]
fn resume_anchor_ignores_lines_that_arrived_meanwhile() {
    // 30 lines came in at the tail while the reader was away.
    let anchor = resume_scroll_anchor(false, -105.0, 4000.0, 200, 230).unwrap();
    assert_eq!(anchor.row, 5);
    assert!((anchor.offset - 5.0).abs() < 1e-3);
    assert!((anchor.row_height - 20.0).abs() < 1e-3);
}

#[test]
fn resume_anchor_leaves_a_pane_at_the_tail_alone() {
    assert_eq!(resume_scroll_anchor(true, -3900.0, 4000.0, 200, 200), None);
    assert_eq!(resume_scroll_anchor(true, 0.0, 0.0, 0, 0), None);
}

#[test]
fn resume_anchor_needs_something_saved() {
    assert_eq!(resume_scroll_anchor(false, -50.0, 0.0, 200, 200), None);
    assert_eq!(resume_scroll_anchor(false, -50.0, 4000.0, 0, 200), None);
    assert_eq!(resume_scroll_anchor(false, -50.0, 4000.0, 200, 0), None);
}

#[test]
fn resume_anchor_clamps_to_the_lines_there_are() {
    // The saved position is past the end of a shorter window.
    let anchor = resume_scroll_anchor(false, -3000.0, 4000.0, 200, 10).unwrap();
    assert_eq!((anchor.row, anchor.offset), (9, 0.0));
}

#[test]
fn prepend_anchor_needs_something_to_anchor() {
    assert_eq!(prepend_scroll_anchor(-50.0, 4000.0, 200, 0), None);
    assert_eq!(prepend_scroll_anchor(0.0, 0.0, 0, 100), None);
    // Past the end (a stale position) clamps to the last row.
    let anchor = prepend_scroll_anchor(-9000.0, 4000.0, 200, 100).unwrap();
    assert_eq!(anchor.row, 299);
}

fn history_row(id: Option<i64>, server_time: Option<i64>) -> RenderedMessage {
    RenderedMessage {
        timestamp: String::new(),
        nick: None,
        text: format!("row {id:?}"),
        italic: false,
        message_id: id,
        server_time,
        presence_noise: false,
        rename_to: None,
        event_nick: None,
        nick_spans: Vec::new(),
        encrypted: false,
        dcc_result: None,
    }
}

fn row_ids(messages: &[RenderedMessage]) -> Vec<Option<i64>> {
    messages.iter().map(|message| message.message_id).collect()
}

#[test]
fn recent_page_after_the_loaded_rows_resets_the_window() {
    assert!(recent_page_is_disjoint(Some(150), Some(900), CATCH_UP_PAGE));
    assert!(!recent_page_is_disjoint(
        Some(150),
        Some(100),
        CATCH_UP_PAGE
    ));
    assert!(!recent_page_is_disjoint(
        Some(150),
        Some(900),
        CATCH_UP_PAGE - 1
    ));
    assert!(!recent_page_is_disjoint(None, Some(900), CATCH_UP_PAGE));
}

#[test]
fn recent_history_is_read_for_empty_and_partial_windows_only() {
    assert!(needs_recent_history(0, false, false));
    assert!(needs_recent_history(OLDER_HISTORY_PAGE - 1, false, false));
    assert!(!needs_recent_history(OLDER_HISTORY_PAGE, false, false));
    assert!(!needs_recent_history(0, true, false));
    assert!(!needs_recent_history(0, false, true));
}

#[test]
fn recent_page_merges_with_live_rows_without_duplicates() {
    let mut messages = vec![history_row(Some(5), Some(5)), history_row(Some(6), Some(6))];
    merge_rendered_messages(
        &mut messages,
        (3..=6).map(|id| history_row(Some(id), Some(id))),
    );
    assert_eq!(row_ids(&messages), vec![Some(3), Some(4), Some(5), Some(6)]);
    let mut empty = Vec::new();
    merge_rendered_messages(
        &mut empty,
        (1..=3).map(|id| history_row(Some(id), Some(id))),
    );
    assert_eq!(row_ids(&empty), vec![Some(1), Some(2), Some(3)]);
}

#[test]
fn nothing_is_trimmed_until_the_window_is_past_the_slack() {
    assert_eq!(history_excess(0, 10, 3), 0);
    assert_eq!(history_excess(10, 10, 3), 0);
    assert_eq!(history_excess(13, 10, 3), 0);
    assert_eq!(history_excess(14, 10, 3), 4);
    assert_eq!(history_excess(100, 10, 3), 90);
    assert_eq!(history_excess(usize::MAX, usize::MAX, 3), 0);
}

#[test]
fn trimming_drops_the_oldest_rows_and_keeps_the_newest() {
    let mut messages: Vec<_> = (1..=14).map(|id| history_row(Some(id), Some(id))).collect();
    assert_eq!(trim_oldest_rows(&mut messages, 10, 3), 4);
    assert_eq!(messages.len(), 10);
    assert_eq!(messages.first().and_then(|m| m.message_id), Some(5));
    assert_eq!(messages.last().and_then(|m| m.message_id), Some(14));
}

#[test]
fn a_window_within_the_cap_is_left_alone() {
    let mut messages: Vec<_> = (1..=13).map(|id| history_row(Some(id), Some(id))).collect();
    assert_eq!(trim_oldest_rows(&mut messages, 10, 3), 0);
    assert_eq!(messages.len(), 13);
    let mut empty: Vec<RenderedMessage> = Vec::new();
    assert_eq!(trim_oldest_rows(&mut empty, 10, 3), 0);
}

#[test]
fn rows_are_kept_when_none_left_could_page_the_dropped_ones_back() {
    // Without a Grappa id left there is no `?before=` cursor.
    let mut messages: Vec<_> = (1..=14)
        .map(|id| history_row((id <= 4).then_some(id), Some(id)))
        .collect();
    assert_eq!(trim_oldest_rows(&mut messages, 10, 3), 0);
    assert_eq!(messages.len(), 14);
}

#[test]
fn trimming_a_window_resets_its_paging_state_only() {
    let key = ("libera".to_string(), "#busy".to_string());
    let other = ("libera".to_string(), "#quiet".to_string());
    let mut state = WorkerState::new();
    let total = (CHAT_HISTORY_CAP + CHAT_HISTORY_TRIM_SLACK + 1) as i64;
    state.transcript.messages.insert(
        key.clone(),
        (1..=total)
            .map(|id| history_row(Some(id), Some(id)))
            .collect(),
    );
    state
        .transcript
        .messages
        .insert(other.clone(), vec![history_row(Some(1), Some(1))]);
    state.transcript.history_start_reached.insert(key.clone());
    state.transcript.history_start_reached.insert(other.clone());
    state
        .transcript
        .history_cursors_fetched
        .insert((key.clone(), 1));
    state
        .transcript
        .history_cursors_fetched
        .insert((other.clone(), 1));

    assert!(trim_window_history(&mut state, &key));
    assert_eq!(state.transcript.messages[&key].len(), CHAT_HISTORY_CAP);
    assert_eq!(
        state.transcript.messages[&key]
            .last()
            .and_then(|m| m.message_id),
        Some(total)
    );
    assert!(!state.transcript.history_start_reached.contains(&key));
    assert!(!state
        .transcript
        .history_cursors_fetched
        .contains(&(key.clone(), 1)));
    // The oldest id left is the cursor older rows are paged from.
    assert_eq!(
        state.transcript.messages[&key]
            .iter()
            .filter_map(|m| m.message_id)
            .min(),
        Some(total - CHAT_HISTORY_CAP as i64 + 1)
    );
    assert!(state.transcript.history_start_reached.contains(&other));
    assert!(state
        .transcript
        .history_cursors_fetched
        .contains(&(other.clone(), 1)));

    // Already within the cap: nothing more to drop, nothing reset.
    state.transcript.history_start_reached.insert(key.clone());
    assert!(!trim_window_history(&mut state, &key));
    assert!(state.transcript.history_start_reached.contains(&key));
    let unknown = ("libera".to_string(), "#none".to_string());
    assert!(!trim_window_history(&mut state, &unknown));
}

#[test]
fn an_older_page_lands_in_a_full_window_and_a_trim_lets_paging_resume() {
    let key = ("libera".to_string(), "#busy".to_string());
    let mut state = WorkerState::new();
    let first = 10_000_i64;
    let last = first + CHAT_HISTORY_CAP as i64 - 1;
    state.transcript.messages.insert(
        key.clone(),
        (first..=last)
            .map(|id| history_row(Some(id), Some(id)))
            .collect(),
    );
    // A page of older rows goes in above a window that is already full:
    // nothing is dropped by the merge itself.
    let page = OLDER_HISTORY_PAGE as i64;
    let older = ((first - page)..first).map(|id| history_row(Some(id), Some(id)));
    merge_rendered_messages(state.transcript.messages.get_mut(&key).unwrap(), older);
    let rows = &state.transcript.messages[&key];
    assert_eq!(rows.len(), CHAT_HISTORY_CAP + OLDER_HISTORY_PAGE);
    assert_eq!(rows.first().and_then(|m| m.message_id), Some(first - page));
    assert_eq!(rows.last().and_then(|m| m.message_id), Some(last));
    // Still inside the slack: no trim yet, and the cursor of that page is
    // known as fetched.
    state
        .transcript
        .history_cursors_fetched
        .insert((key.clone(), first));
    assert!(!trim_window_history(&mut state, &key));

    // Keep paging back until the window is past the slack, then trim: the
    // window is bounded again and its oldest id is a fresh cursor.
    let oldest = first - page;
    let slack = CHAT_HISTORY_TRIM_SLACK as i64;
    let more = ((oldest - slack)..oldest).map(|id| history_row(Some(id), Some(id)));
    merge_rendered_messages(state.transcript.messages.get_mut(&key).unwrap(), more);
    state.transcript.history_start_reached.insert(key.clone());
    assert!(trim_window_history(&mut state, &key));
    assert_eq!(state.transcript.messages[&key].len(), CHAT_HISTORY_CAP);
    assert!(!state.transcript.history_start_reached.contains(&key));
    let cursor = state.transcript.messages[&key]
        .iter()
        .filter_map(|m| m.message_id)
        .min()
        .unwrap();
    assert!(!state
        .transcript
        .history_cursors_fetched
        .contains(&(key.clone(), cursor)));
}

#[test]
fn a_page_of_known_ids_adds_nothing_so_paging_cannot_loop() {
    let mut messages: Vec<_> = (10..=20)
        .map(|id| history_row(Some(id), Some(id)))
        .collect();
    let before = messages.len();
    merge_rendered_messages(
        &mut messages,
        (10..=20).map(|id| history_row(Some(id), Some(id))),
    );
    assert_eq!(messages.len(), before);
    assert_eq!(messages.first().and_then(|m| m.message_id), Some(10));
}

#[test]
fn held_rows_count_every_window_and_the_largest() {
    let mut messages: MessagesByChannel = HashMap::new();
    assert_eq!(held_rows(&messages), (0, 0));
    messages.insert(
        ("n".to_string(), "#a".to_string()),
        vec![history_row(Some(1), None); 3],
    );
    messages.insert(
        ("n".to_string(), "#b".to_string()),
        vec![history_row(Some(2), None); 5],
    );
    assert_eq!(held_rows(&messages), (8, 5));
}

#[test]
fn a_live_line_that_sorts_last_is_appended() {
    let mut messages = vec![
        history_row(Some(1), Some(100)),
        history_row(Some(2), Some(200)),
    ];
    assert_eq!(
        insert_live_message(&mut messages, history_row(Some(3), Some(300))),
        LiveInsert::Appended
    );
    assert_eq!(row_ids(&messages), vec![Some(1), Some(2), Some(3)]);

    let mut empty = Vec::new();
    assert_eq!(
        insert_live_message(&mut empty, history_row(Some(1), Some(1))),
        LiveInsert::Appended
    );
    assert_eq!(empty.len(), 1);
}

#[test]
fn a_live_line_with_the_same_time_follows_by_id() {
    let mut messages = vec![history_row(Some(5), Some(200))];
    assert_eq!(
        insert_live_message(&mut messages, history_row(Some(6), Some(200))),
        LiveInsert::Appended
    );
    // A lower id at the same time sorts before the last row.
    assert_eq!(
        insert_live_message(&mut messages, history_row(Some(4), Some(200))),
        LiveInsert::Reordered
    );
    assert_eq!(row_ids(&messages), vec![Some(4), Some(5), Some(6)]);
}

#[test]
fn equal_keys_stay_in_arrival_order() {
    let mut messages = vec![history_row(None, Some(200))];
    let mut second = history_row(None, Some(200));
    second.text = "second".to_string();
    assert_eq!(
        insert_live_message(&mut messages, second),
        LiveInsert::Appended
    );
    assert_eq!(messages[1].text, "second");
}

#[test]
fn an_out_of_order_live_line_is_put_back_in_place() {
    let mut messages = vec![
        history_row(Some(1), Some(100)),
        history_row(Some(3), Some(300)),
    ];
    assert_eq!(
        insert_live_message(&mut messages, history_row(Some(2), Some(200))),
        LiveInsert::Reordered
    );
    assert_eq!(row_ids(&messages), vec![Some(1), Some(2), Some(3)]);
}

#[test]
fn rows_that_were_not_in_order_are_sorted_by_the_next_live_line() {
    // Newest first, as a history page arrives: appending would leave
    // the pane's rows out of order.
    let mut messages = vec![
        history_row(Some(3), Some(300)),
        history_row(Some(1), Some(100)),
    ];
    assert_eq!(
        insert_live_message(&mut messages, history_row(Some(4), Some(400))),
        LiveInsert::Reordered
    );
    assert_eq!(row_ids(&messages), vec![Some(1), Some(3), Some(4)]);
}

#[test]
fn a_duplicate_dm_line_is_not_stored_twice() {
    let key = ("libera".to_string(), "peer".to_string());
    let mut state = WorkerState::new();
    let payload = serde_json::json!({
        "id": 7,
        "server_time": 100,
        "kind": "privmsg",
        "sender": "peer",
        "body": "hello"
    });
    assert_eq!(
        append_query_live_message(&mut state, &key, &payload, None),
        Some(LiveInsert::Appended)
    );
    assert_eq!(
        append_query_live_message(&mut state, &key, &payload, None),
        None
    );
    let earlier = serde_json::json!({
        "id": 6,
        "server_time": 50,
        "kind": "privmsg",
        "sender": "peer",
        "body": "earlier"
    });
    assert_eq!(
        append_query_live_message(&mut state, &key, &earlier, None),
        Some(LiveInsert::Reordered)
    );
    assert_eq!(state.transcript.messages[&key].len(), 2);
}

fn peer_link_window(network: &str, nick: &str) -> QueryWindow {
    QueryWindow {
        network: network.to_string(),
        target_nick: nick.to_string(),
        opened_at: "2026-10-10T10:00:00Z".to_string(),
        dm_conversation_id: None,
    }
}

fn peer_link_state(nicks: &[(&str, &str)]) -> WorkerState {
    let mut state = WorkerState::new();
    state.transcript.query_windows = nicks
        .iter()
        .map(|(network, nick)| peer_link_window(network, nick))
        .collect();
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "me".to_string());
    state
}

#[test]
fn peer_nick_change_retargets_the_open_dm_before_any_message() {
    let mut state = peer_link_state(&[("libera", "Alice")]);
    assert!(note_peer_nick_change(
        &mut state, "libera", "alice", "Alicia"
    ));
    assert_eq!(query_send_target(&state, "libera", "Alice"), "Alicia");
    let query = peer_link_window("libera", "Alice");
    let (label, peer) = query_label(&state, &query);
    assert_eq!(peer, "Alicia");
    assert!(label.contains("Alicia") && label.contains("Alice"));
    // The window, its rows and its draft stay under the original key.
    assert_eq!(
        query_view_key(&state, &query),
        ("libera".to_string(), "Alice".to_string())
    );
}

#[test]
fn peer_nick_changes_in_series_and_case_only_keep_the_latest_nick() {
    let mut state = peer_link_state(&[("libera", "alice")]);
    assert!(note_peer_nick_change(&mut state, "libera", "alice", "bob"));
    assert!(note_peer_nick_change(&mut state, "libera", "BOB", "Carol"));
    assert!(note_peer_nick_change(
        &mut state, "libera", "carol", "CAROL"
    ));
    assert_eq!(query_send_target(&state, "libera", "alice"), "CAROL");
    assert_eq!(state.transcript.query_peer_links.len(), 1);
    // Back to the first nick: still the same DM, sent to that spelling.
    assert!(note_peer_nick_change(
        &mut state, "libera", "CAROL", "Alice"
    ));
    assert_eq!(state.transcript.query_peer_links.len(), 1);
    assert_eq!(query_send_target(&state, "libera", "alice"), "Alice");
}

#[test]
fn peer_nick_change_never_joins_unrelated_conversations() {
    let mut state = peer_link_state(&[("libera", "alice"), ("libera", "bob"), ("oftc", "alice")]);
    // The new nick already has a DM of its own: a pre-existing or reused nick.
    assert!(!note_peer_nick_change(&mut state, "libera", "alice", "bob"));
    // Our own nick change is not a peer change, in either direction.
    assert!(!note_peer_nick_change(&mut state, "libera", "me", "me2"));
    assert!(!note_peer_nick_change(&mut state, "libera", "alice", "ME"));
    // A nick without a DM is nobody's conversation.
    assert!(!note_peer_nick_change(&mut state, "libera", "dave", "dan"));
    assert!(state.transcript.query_peer_links.is_empty());
    // Networks stay apart.
    assert!(note_peer_nick_change(&mut state, "oftc", "alice", "ally"));
    assert_eq!(query_send_target(&state, "oftc", "alice"), "ally");
    assert_eq!(query_send_target(&state, "libera", "alice"), "alice");
    assert_eq!(query_send_target(&state, "libera", "bob"), "bob");
    // A second peer cannot take a nick the first one holds.
    assert!(!note_peer_nick_change(&mut state, "oftc", "alice", "ally"));
}

#[test]
fn followed_window_is_folded_into_the_open_dm() {
    let mut state = peer_link_state(&[("libera", "alice")]);
    assert!(note_peer_nick_change(&mut state, "libera", "alice", "ally"));
    // The peer writes from the new nick: the server opens a second window.
    state
        .transcript
        .query_windows
        .push(peer_link_window("libera", "ally"));
    let followed = peer_link_window("libera", "ally");
    let anchor_key = ("libera".to_string(), "alice".to_string());
    assert_eq!(query_view_key(&state, &followed), anchor_key);
    assert_eq!(
        query_anchor_window(&state, &followed).target_nick,
        "alice".to_string()
    );
    assert_eq!(sidebar_query_windows(&state).len(), 1);
    assert_eq!(sidebar_query_windows(&state)[0].target_nick, "alice");
    assert_eq!(
        followed_query_windows(&state, &peer_link_window("libera", "alice")).len(),
        1
    );

    // Rows of both windows land in one conversation, without duplicates.
    let row = serde_json::json!({"id": 5, "sender": "ally", "body": "hi", "kind": "privmsg"});
    let (key, split) = live_query_key(&mut state, &followed, &row);
    assert_eq!(key, anchor_key);
    assert!(split.is_empty());
    assert!(append_query_live_message(&mut state, &key, &row, None).is_some());
    assert!(append_query_live_message(&mut state, &key, &row, None).is_none());

    // Unread counts of the folded window are added to the open DM's row.
    let mut counts = HashMap::new();
    counts.insert(window_counts_key("libera", "alice"), 2);
    counts.insert(window_counts_key("libera", "ally"), 3);
    let merged = merge_followed_query_counts(&state, &counts);
    assert_eq!(merged.get(&window_counts_key("libera", "alice")), Some(&5));
    assert!(!merged.contains_key(&window_counts_key("libera", "ally")));
}

#[test]
fn a_former_nick_writing_again_ends_the_link() {
    let mut state = peer_link_state(&[("libera", "alice")]);
    assert!(note_peer_nick_change(&mut state, "libera", "alice", "ally"));
    let anchor = peer_link_window("libera", "alice");
    // Somebody else now holds the nick the window was opened with.
    let row = serde_json::json!({"id": 9, "sender": "Alice", "body": "who?"});
    // Rows merged under the anchor key while the link held.
    let anchor_key = ("libera".to_string(), "alice".to_string());
    state
        .transcript
        .query_windows
        .push(peer_link_window("libera", "ally"));
    state
        .transcript
        .messages
        .insert(anchor_key.clone(), Vec::new());
    state
        .transcript
        .history_start_reached
        .insert(anchor_key.clone());
    let (key, split) = live_query_key(&mut state, &anchor, &row);
    assert_eq!(key, anchor_key);
    assert!(state.transcript.query_peer_links.is_empty());
    // Both windows are reloaded on their own: caches and paging marks reset.
    assert_eq!(split.len(), 2);
    assert!(!state.transcript.messages.contains_key(&anchor_key));
    assert!(!state.transcript.history_start_reached.contains(&anchor_key));
    assert!(state
        .transcript
        .query_full_history_required
        .contains(&query_window_key("libera", "ally")));
    assert_eq!(query_send_target(&state, "libera", "alice"), "alice");
}

#[test]
fn older_history_pages_every_folded_window_from_its_own_oldest_row() {
    let mut state = peer_link_state(&[("libera", "alice")]);
    let key = ("libera".to_string(), "alice".to_string());
    state.windows.current_query = true;
    state.windows.current_channel = Some(key.clone());
    // Without a link the open DM pages as before.
    assert!(older_history_sources(&state, &key).is_empty());
    assert!(note_peer_nick_change(&mut state, "libera", "alice", "ally"));
    state
        .transcript
        .query_windows
        .push(peer_link_window("libera", "ally"));
    let sources = older_history_sources(&state, &key);
    assert_eq!(
        sources
            .iter()
            .map(|query| query.target_nick.as_str())
            .collect::<Vec<_>>(),
        vec!["alice", "ally"]
    );
    // Each window keeps its own lowest row, whichever page set it.
    let rows = |ids: &[i64]| -> Vec<Value> {
        ids.iter()
            .map(|id| serde_json::json!({"id": id, "sender": "x", "body": "b"}))
            .collect()
    };
    note_history_source(&mut state, &sources[0], &rows(&[10, 12]));
    note_history_source(&mut state, &sources[1], &rows(&[40, 41]));
    note_history_source(&mut state, &sources[1], &rows(&[30]));
    let oldest = |query: &QueryWindow| {
        state.transcript.query_history_sources[&history_source_key(query)].oldest
    };
    assert_eq!(oldest(&sources[0]), Some(10));
    assert_eq!(oldest(&sources[1]), Some(30));
}

#[test]
fn peer_links_are_dropped_with_their_window() {
    let mut state = peer_link_state(&[("libera", "alice")]);
    assert!(note_peer_nick_change(&mut state, "libera", "alice", "ally"));
    state.transcript.query_windows.clear();
    prune_query_peer_links(&mut state);
    assert!(state.transcript.query_peer_links.is_empty());
}

#[test]
fn nick_change_rows_are_parsed_for_the_peer_link() {
    let row = serde_json::json!({"kind": "nick_change", "sender": "a", "meta": {"new_nick": "b"}});
    assert_eq!(
        parse_nick_change(&row),
        Some(("a".to_string(), "b".to_string()))
    );
    assert_eq!(
        parse_nick_change(&serde_json::json!({"kind": "join", "sender": "a"})),
        None
    );
    assert_eq!(
        parse_nick_change(&serde_json::json!({"kind": "nick_change", "sender": "a"})),
        None
    );
}

fn upload_test_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("test runtime")
}

#[test]
fn upload_work_that_ends_gives_its_output() {
    let cancel = CancelFlag::default();
    let output = upload_test_runtime().block_on(run_unless_cancelled(&cancel, async { 7 }));
    assert_eq!(output, Some(7));
}

#[test]
fn slow_upload_stops_when_the_flag_is_set() {
    let cancel = std::sync::Arc::new(CancelFlag::default());
    let setter = cancel.clone();
    let output = upload_test_runtime().block_on(async {
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            setter.cancel();
        });
        run_unless_cancelled(&cancel, std::future::pending::<()>()).await
    });
    assert_eq!(output, None);
}

#[test]
fn upload_does_not_start_when_the_flag_is_already_set() {
    let cancel = CancelFlag::default();
    cancel.cancel();
    let output = upload_test_runtime().block_on(run_unless_cancelled(&cancel, async { 7 }));
    assert_eq!(output, None);
}

#[test]
fn staged_upload_keeps_the_content_the_user_confirmed() {
    let dir = tempfile::tempdir().expect("test folder");
    let original = dir.path().join("picture.png");
    std::fs::write(&original, b"confirmed").expect("write original");
    let unreviewed = reviewed_file::ReviewedFile::unreviewed(original.clone());
    let staged = stage_upload_file(&unreviewed, None).expect("staged copy");
    std::fs::write(&original, b"replaced").expect("replace original");
    assert_eq!(
        std::fs::read(&staged.path).expect("read copy"),
        b"confirmed"
    );
    let copy = staged.path.clone();
    drop(staged);
    assert!(!copy.exists());
    assert_eq!(
        stage_upload_file(&unreviewed, Some(3)).err(),
        Some("attach-too-large")
    );
}

#[test]
fn slow_upload_leaves_the_runtime_free_for_other_work() {
    let cancel = std::sync::Arc::new(CancelFlag::default());
    let finished = upload_test_runtime().block_on(async {
        let slow = tokio::spawn(async move {
            run_unless_cancelled(&cancel, std::future::pending::<()>()).await
        });
        // Other work still runs while the upload is waiting.
        tokio::task::yield_now().await;
        let other = tokio::spawn(async { 1 }).await.expect("other task");
        slow.abort();
        other
    });
    assert_eq!(finished, 1);
}

/// Runs a plain upload against a server that holds the answer of the upload.
/// `while_paused` runs before the server answers. Gives the first line of
/// each request that the server got.
fn requests_of_a_paused_upload(while_paused: impl FnOnce()) -> Vec<String> {
    use std::io::{BufRead, BufReader, Read, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let (arrived, upload_arrived) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (seen, requests) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut arrived = Some(arrived);
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                return;
            };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            let mut length = 0;
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
                    break;
                }
                if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0; length];
            let _ = reader.read_exact(&mut body);
            let _ = seen.send(first);
            let answer = match arrived.take() {
                Some(arrived) => {
                    let _ = arrived.send(());
                    let _ = released.recv();
                    r#"{"slug":"a","url":"https://irc.example/uploads/a","expires_at":"2099-01-01T00:00:00Z"}"#
                }
                None => "{}",
            };
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            );
        }
    });
    let cancel = WorkerState::new().conn.shrink_cancel.clone();
    let job = UploadJob {
        client: GrappaClient::new(url),
        token: placeholder_password(),
        network: "libera".to_string(),
        channel: "#chan".to_string(),
        ui: slint::Weak::default(),
        filename: "notes.txt".to_string(),
        expire: None,
        shrink_notice: None,
    };
    let dir = tempfile::tempdir().expect("test folder");
    let path = dir.path().join("notes.txt");
    std::fs::write(&path, b"notes").expect("write");
    let file = UploadFile {
        path,
        cap: None,
        _copy: None,
    };
    network_test_runtime().block_on(async {
        let upload = upload_and_post(job, "text/plain", UploadCategory::Document, file, cancel);
        let control = async {
            upload_arrived.await.expect("the upload arrives");
            while_paused();
            release.send(()).expect("release the answer");
        };
        tokio::join!(upload, control);
    });
    requests.try_iter().collect()
}

#[test]
fn a_plain_upload_posts_its_link_in_its_own_session() {
    let requests = requests_of_a_paused_upload(|| {});
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(requests[1].contains("/messages"), "{requests:?}");
}

#[test]
fn a_logout_stops_a_plain_upload_before_its_link() {
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, _worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_navigation_callbacks(&ui, &worker_tx, &history, &usage);
    // The worker never handles `Disconnect` here: the callback alone must
    // stop the upload.
    let requests = requests_of_a_paused_upload(|| ui.invoke_disconnect_requested());
    assert_eq!(requests.len(), 1, "{requests:?}");
}

fn rename_payload(new_nick: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "nick_change",
        "sender": "old",
        "channel": "old",
        "dm_with": null,
        "meta": {"new_nick": new_nick},
        "id": 5
    })
}

#[test]
fn rename_row_keeps_the_new_nick_as_structured_target() {
    let row = render_message(&rename_payload(serde_json::json!("new")), None);
    assert_eq!(row.text, "* old is now known as new");
    assert_eq!(row.rename_to.as_deref(), Some("new"));
    assert_eq!(rename_row_parts(&row), ("* old is now known as", "new"));
}

#[test]
fn rename_row_without_a_valid_new_nick_has_no_action() {
    for new_nick in [
        serde_json::json!(null),
        serde_json::json!(""),
        serde_json::json!(42),
        serde_json::json!("two words"),
        serde_json::json!("#channel"),
        serde_json::json!("a,b"),
    ] {
        let row = render_message(&rename_payload(new_nick), None);
        assert_eq!(row.rename_to, None);
        assert_eq!(rename_row_parts(&row), (row.text.as_str(), ""));
    }
    let missing = render_message(
        &serde_json::json!({"kind": "nick_change", "sender": "old", "id": 6}),
        None,
    );
    assert_eq!(missing.rename_to, None);
    assert!(missing.text.contains("old is now known as"));
}

#[test]
fn rename_target_with_markdown_characters_stays_plain_data() {
    let nick = "[a]_`b`|{x}^-";
    let row = render_message(&rename_payload(serde_json::json!(nick)), None);
    assert_eq!(row.rename_to.as_deref(), Some(nick));
    let (head, target) = rename_row_parts(&row);
    assert_eq!(target, nick);
    assert_eq!(head, "* old is now known as");
    assert!(!head.contains(nick));
}

#[test]
fn other_rows_have_no_rename_target() {
    for kind in ["join", "part", "quit", "mode", "privmsg"] {
        assert_eq!(presence_row(kind).rename_to, None, "{kind}");
    }
}

#[test]
fn rename_action_waits_for_the_server_snapshot() {
    let mut state = WorkerState::new();
    let ui = slint::Weak::<AppWindow>::default();
    state.windows.current_channel = Some(("libera".to_string(), "Old".to_string()));
    upload_test_runtime().block_on(async {
        handle_open_rename_target(&mut state, &ui, "New".to_string()).await;
    });
    assert!(state.transcript.query_windows.is_empty());
    assert!(matches!(
        &state.transcript.pending_query_focus,
        Some((network, nick, _, origin))
            if network == "libera" && nick == "New" && origin.1 == "Old"
    ));
    // A snapshot that does not list the nick keeps the request.
    upload_test_runtime().block_on(async {
        focus_pending_query(&mut state, &ui).await;
    });
    assert!(state.transcript.pending_query_focus.is_some());
    assert!(state.transcript.query_windows.is_empty());
    // An old request expires.
    if let Some(pending) = state.transcript.pending_query_focus.as_mut() {
        if let Some(old) = std::time::Instant::now()
            .checked_sub(PENDING_QUERY_FOCUS_TTL + std::time::Duration::from_secs(1))
        {
            pending.2 = old;
            upload_test_runtime().block_on(async {
                focus_pending_query(&mut state, &ui).await;
            });
            assert!(state.transcript.pending_query_focus.is_none());
        }
    }
}

#[test]
fn query_open_waits_for_the_snapshot_then_focuses_once() {
    let mut state = WorkerState::new();
    let ui = slint::Weak::<AppWindow>::default();
    let origin = ("libera".to_string(), "#chan".to_string());
    state.windows.current_channel = Some(origin.clone());
    upload_test_runtime().block_on(async {
        open_query_and_focus(
            &mut state,
            &ui,
            "libera".to_string(),
            "Peer".to_string(),
            origin.clone(),
        )
        .await;
    });
    assert!(matches!(
        &state.transcript.pending_query_focus,
        Some((network, nick, _, window))
            if network == "libera" && nick == "Peer" && *window == origin
    ));
    // A snapshot without the peer keeps the request.
    upload_test_runtime().block_on(async {
        focus_pending_query(&mut state, &ui).await;
    });
    assert!(state.transcript.pending_query_focus.is_some());
    // The snapshot with the peer ends the request: a second snapshot finds
    // nothing to select, so no second key request can start from it.
    state.transcript.query_windows = vec![QueryWindow {
        network: "libera".to_string(),
        target_nick: "Peer".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    }];
    upload_test_runtime().block_on(async {
        focus_pending_query(&mut state, &ui).await;
    });
    assert!(state.transcript.pending_query_focus.is_none());
    upload_test_runtime().block_on(async {
        focus_pending_query(&mut state, &ui).await;
    });
    assert!(state.transcript.pending_query_focus.is_none());
}

#[test]
fn query_open_of_a_listed_dm_selects_it_without_waiting() {
    let mut state = WorkerState::new();
    let ui = slint::Weak::<AppWindow>::default();
    let origin = ("libera".to_string(), "#chan".to_string());
    state.windows.current_channel = Some(origin.clone());
    state.transcript.query_windows = vec![QueryWindow {
        network: "libera".to_string(),
        target_nick: "Peer".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    }];
    upload_test_runtime().block_on(async {
        open_query_and_focus(
            &mut state,
            &ui,
            "libera".to_string(),
            "Peer".to_string(),
            origin,
        )
        .await;
    });
    assert!(state.transcript.pending_query_focus.is_none());
}

#[test]
fn query_open_ignores_targets_that_are_not_peer_nicks() {
    let mut state = WorkerState::new();
    let ui = slint::Weak::<AppWindow>::default();
    let origin = ("libera".to_string(), "#chan".to_string());
    state.windows.current_channel = Some(origin.clone());
    for target in ["#other", "two words", "\u{1F512}Peer"] {
        upload_test_runtime().block_on(async {
            open_query_and_focus(
                &mut state,
                &ui,
                "libera".to_string(),
                target.to_string(),
                origin.clone(),
            )
            .await;
        });
        assert!(state.transcript.pending_query_focus.is_none(), "{target}");
    }
}

#[test]
fn member_query_action_uses_the_network_and_window_of_the_menu() {
    let mut state = WorkerState::new();
    let ui = slint::Weak::<AppWindow>::default();
    state.windows.current_channel = Some(("other".to_string(), "#selected".to_string()));
    for network in ["libera", "oftc"] {
        let origin = (network.to_string(), "#chan".to_string());
        upload_test_runtime().block_on(send_member_query(
            &mut state,
            &ui,
            PUNCTUATED_NICK.to_string(),
            origin.clone(),
        ));
        assert!(matches!(
            &state.transcript.pending_query_focus,
            Some((asked, nick, _, window))
                if asked == network && nick == PUNCTUATED_NICK && *window == origin
        ));
    }
    // A menu without a window sends nothing.
    state.transcript.pending_query_focus = None;
    upload_test_runtime().block_on(send_member_query(
        &mut state,
        &ui,
        "Peer".to_string(),
        (String::new(), String::new()),
    ));
    assert!(state.transcript.pending_query_focus.is_none());
}

/// A nick with the punctuation IRC allows.
const PUNCTUATED_NICK: &str = "[m]|`^{}_-\\";

#[test]
fn membership_events_keep_the_exact_nick_in_live_and_history_rows() {
    for kind in ["join", "part", "quit"] {
        let payload = serde_json::json!({
            "kind": kind, "sender": PUNCTUATED_NICK, "channel": "#example",
            "server_time": 1_000, "meta": {"userhost": "~user@192.0.2.15"}
        });
        let live = render_message(&payload, Some("message"));
        let history = render_history_entry(&payload);
        for row in [&live, &history] {
            assert_eq!(row.event_nick.as_deref(), Some(PUNCTUATED_NICK), "{kind}");
            assert_eq!(row.nick, None, "{kind}");
            assert!(row.italic, "{kind}");
            assert!(row.text.contains(PUNCTUATED_NICK), "{kind}");
        }
        assert_eq!(live.text, history.text, "{kind}");
        let lines = chat_lines_model(std::slice::from_ref(&history), true);
        let line = lines
            .iter()
            .find(|line| line.separator.is_empty())
            .expect("event line");
        assert_eq!(line.event_nick.as_str(), PUNCTUATED_NICK, "{kind}");
        assert!(line.nick.is_empty(), "{kind}");
    }
    // An event without a nick has no target, and neither has another kind.
    for payload in [
        serde_json::json!({"kind": "join", "channel": "#example"}),
        serde_json::json!({"kind": "quit", "sender": ""}),
        serde_json::json!({"kind": "topic", "sender": "vjt", "body": "news"}),
        serde_json::json!({"kind": "privmsg", "sender": "vjt", "body": "hi"}),
    ] {
        assert_eq!(render_message(&payload, None).event_nick, None, "{payload}");
    }
}

#[test]
fn event_row_with_a_link_in_the_reason_gets_the_text_overlay() {
    let quit = serde_json::json!({
        "kind": "quit", "sender": "vjt", "body": "see https://example.org/x"
    });
    let row = render_history_entry(&quit);
    let lines = chat_lines_model(std::slice::from_ref(&row), true);
    let line = lines
        .iter()
        .find(|line| line.separator.is_empty())
        .expect("event line");
    // The styled text takes a right press; the overlay sends it to the menu.
    assert!(!line.selectable);
    assert!(line.overlay_body.contains("https://example.org/x"));
}

/// The text of the nicks that an event row marks, in order.
fn event_nick_texts(row: &RenderedMessage) -> Vec<&str> {
    row.nick_spans
        .iter()
        .map(|span| &row.text[span.clone()])
        .collect()
}

/// The runs of a rendered row as the chat line shows them.
fn rendered_row_runs(row: &RenderedMessage, dark_theme: bool) -> Vec<(String, (u8, u8, u8), bool)> {
    let default_color = if dark_theme {
        (255, 255, 255)
    } else {
        (0, 0, 0)
    };
    event_row_runs(&row.text, &row.nick_spans, dark_theme, default_color)
}

/// The color of the chat nick of `nick` in a normal message row.
fn chat_nick_color(nick: &str, dark_theme: bool) -> slint::Color {
    chat_line_from_message(
        &render_message(
            &serde_json::json!({"kind": "privmsg", "sender": nick, "body": "hi", "id": 1}),
            None,
        ),
        dark_theme,
        "",
    )
    .nick_color
}

#[test]
fn event_rows_show_each_user_nick_in_its_chat_color() {
    let rows = [
        (
            serde_json::json!({"kind": "join", "sender": "alice", "channel": "#c"}),
            vec!["alice"],
        ),
        (
            serde_json::json!({"kind": "part", "sender": "alice", "channel": "#c", "body": "bye"}),
            vec!["alice"],
        ),
        (
            serde_json::json!({"kind": "quit", "sender": "alice", "body": "bye bob"}),
            vec!["alice"],
        ),
        (
            serde_json::json!({"kind": "kick", "sender": "bob", "meta": {"target": "alice"}, "body": "out"}),
            vec!["alice", "bob"],
        ),
        (
            serde_json::json!({"kind": "nick_change", "sender": "alice", "meta": {"new_nick": "al_ice"}}),
            vec!["alice", "al_ice"],
        ),
        (
            serde_json::json!({"kind": "mode", "sender": "bob", "meta": {"modes": "+ob", "args": ["alice", "*!*@bad.host"]}}),
            vec!["bob", "alice"],
        ),
        (
            serde_json::json!({"kind": "topic", "sender": "bob", "body": "news"}),
            vec!["bob"],
        ),
        (
            serde_json::json!({"kind": "action", "sender": "bob", "body": "\u{1}ACTION waves\u{1}"}),
            vec!["bob"],
        ),
    ];
    for (payload, nicks) in rows {
        let row = render_message(&payload, None);
        assert!(row.italic, "{payload}");
        assert_eq!(event_nick_texts(&row), nicks, "{payload}");
        for dark_theme in [true, false] {
            let default_color = if dark_theme {
                (255, 255, 255)
            } else {
                (0, 0, 0)
            };
            let runs = rendered_row_runs(&row, dark_theme);
            // The runs show the same text as before, only with colors.
            assert_eq!(visible_body_text(&runs), row.text, "{payload}");
            for (text, color, bold) in &runs {
                assert!(!bold, "{payload}");
                if nicks.contains(&text.as_str()) {
                    let chat = chat_nick_color(text, dark_theme);
                    assert_eq!(
                        *color,
                        (chat.red(), chat.green(), chat.blue()),
                        "{payload}: {text}"
                    );
                } else {
                    // The arrow, the event text, the channel and the reason
                    // keep the plain style.
                    assert_eq!(*color, default_color, "{payload}: {text}");
                }
            }
        }
    }
}

#[test]
fn event_rows_leave_fallbacks_servers_and_masks_plain() {
    // No nick: the fallback word is not a user nick.
    let join = render_message(&serde_json::json!({"kind": "join", "channel": "#c"}), None);
    assert_eq!(join.text, "→ someone has joined #c");
    assert!(join.nick_spans.is_empty());
    // A server sets a mode: the server name and the ban mask stay plain.
    let mode = render_message(
        &serde_json::json!({"kind": "mode", "sender": "irc.example.net", "meta": {"modes": "+b", "args": ["*!*@x"]}}),
        None,
    );
    assert_eq!(mode.text, "* irc.example.net sets +b *!*@x");
    assert!(mode.nick_spans.is_empty());
    // A key and a limit are not nicks.
    let mode = render_message(
        &serde_json::json!({"kind": "mode", "sender": "bob", "meta": {"modes": "+klv", "args": ["secret", "10", "carol"]}}),
        None,
    );
    assert_eq!(mode.text, "* bob sets +klv secret 10 carol");
    assert_eq!(event_nick_texts(&mode), ["bob", "carol"]);
    // A chat message has no event nick ranges.
    let chat = render_message(
        &serde_json::json!({"kind": "privmsg", "sender": "bob", "body": "alice"}),
        None,
    );
    assert!(chat.nick_spans.is_empty());
}

#[test]
fn event_row_runs_ignore_ranges_outside_the_text() {
    let white = (255, 255, 255);
    // A rename row shows the text before the new nick: that range is out.
    let runs = event_row_runs("* alice is now known as", &[2..7, 24..30], true, white);
    assert_eq!(visible_body_text(&runs), "* alice is now known as");
    assert_eq!(runs.iter().filter(|run| run.1 != white).count(), 1);
    // No range: the text is one plain run, as before.
    assert_eq!(
        event_row_runs("plain", &[], true, white),
        vec![("plain".to_string(), white, false)]
    );
}

#[test]
fn different_event_nicks_get_different_colors_in_both_themes() {
    for dark_theme in [true, false] {
        let color = |nick: &str| {
            let row = render_message(
                &serde_json::json!({"kind": "join", "sender": nick, "channel": "#c"}),
                None,
            );
            rendered_row_runs(&row, dark_theme)
                .into_iter()
                .find(|run| run.0 == nick)
                .map(|run| run.1)
                .expect("nick run")
        };
        assert_ne!(color("alice"), color("bob"));
        // The same nick has the same color in every event.
        assert_eq!(color("alice"), color("alice"));
    }
}

#[test]
fn event_nick_colors_stay_readable_in_light_and_dark_themes() {
    fn luminance((r, g, b): (u8, u8, u8)) -> f64 {
        let channel = |value: u8| {
            let value = f64::from(value) / 255.0;
            if value <= 0.039_28 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
    }
    let contrast = |a: f64, b: f64| (a.max(b) + 0.05) / (a.min(b) + 0.05);
    for index in 0..200 {
        let nick = format!("user{index}");
        let row = render_message(&serde_json::json!({"kind": "quit", "sender": nick}), None);
        for (dark_theme, background) in [(true, (0, 0, 0)), (false, (255, 255, 255))] {
            let run = rendered_row_runs(&row, dark_theme)
                .into_iter()
                .find(|run| run.0 == nick)
                .expect("nick run");
            let ratio = contrast(luminance(run.1), luminance(background));
            assert!(ratio >= 3.0, "{nick} dark={dark_theme}: {ratio}");
        }
    }
}

#[test]
fn event_row_right_click_opens_the_user_menu_without_a_member_list() {
    use slint::platform::{PointerEventButton, WindowEvent};
    set_headless_software_platform();
    let nick = chat_row_nick_point(&[e2e_row(1, Some("Alice"), false, false)]);
    for text in [
        "\u{2192} vjt has joined #example",
        "\u{21d0} vjt has quit (see https://example.org/x)",
    ] {
        // The window has no member list, as after the user left.
        let row = RenderedMessage {
            text: text.to_string(),
            event_nick: Some("vjt".to_string()),
            ..e2e_row(1, None, true, false)
        };
        // The time, the event text and the unused space of the row.
        for x in [nick.x - 40., nick.x + 70., nick.x + 600.] {
            let ui = chat_row_window(std::slice::from_ref(&row));
            let queries = Rc::new(std::cell::Cell::new(0));
            let record = queries.clone();
            ui.on_member_nickname_clicked(move |_, _, _| record.set(record.get() + 1));
            let position = slint::LogicalPosition::new(x, nick.y);
            ui.window()
                .dispatch_event(WindowEvent::PointerMoved { position });
            let before = ui.window().take_snapshot().unwrap();
            chat_row_click(&ui, position, PointerEventButton::Right);
            let after = ui.window().take_snapshot().unwrap();
            assert_eq!(queries.get(), 0, "right click opened a query: {text}");
            assert!(
                before.as_bytes() != after.as_bytes(),
                "no menu at {x}: {text}"
            );
        }
    }
}

#[test]
fn member_menu_callbacks_forward_the_network_and_window_of_the_row() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    ui_callbacks::register_member_callbacks(&ui, &worker_tx);
    for network in ["libera", "oftc"] {
        ui.invoke_member_whois_requested(PUNCTUATED_NICK.into(), network.into());
        assert!(matches!(
            worker_rx.try_recv(),
            Ok(WorkerCommand::MemberWhois { nick, network: asked })
                if nick == PUNCTUATED_NICK && asked == network
        ));
        ui.invoke_member_ctcp_requested(
            PUNCTUATED_NICK.into(),
            "PING".into(),
            network.into(),
            "#chan".into(),
        );
        assert!(matches!(
            worker_rx.try_recv(),
            Ok(WorkerCommand::MemberCtcp { nick, verb, network: asked, source_window })
                if nick == PUNCTUATED_NICK && verb == "PING"
                    && asked == network && source_window == "#chan"
        ));
        ui.invoke_member_query_requested(PUNCTUATED_NICK.into(), network.into(), "#chan".into());
        assert!(matches!(
            worker_rx.try_recv(),
            Ok(WorkerCommand::MemberQuery { nick, network: asked, source_window })
                if nick == PUNCTUATED_NICK && asked == network && source_window == "#chan"
        ));
    }
}

#[test]
fn member_ctcp_goes_to_the_network_of_the_menu() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server();
    let (mut state, _dir) = key_request_state(&url);
    state.windows.current_channel = Some(("other".to_string(), "#selected".to_string()));
    let runtime = network_test_runtime();
    for network in ["libera", "oftc"] {
        runtime.block_on(handle_member_ctcp(
            &state,
            &ui,
            PUNCTUATED_NICK.to_string(),
            "VERSION".to_string(),
            (network.to_string(), "#chan".to_string()),
        ));
    }
    let seen = seen.lock().expect("log");
    assert_eq!(seen.len(), 2);
    for ((line, body), network) in seen.iter().zip(["libera", "oftc"]) {
        let path = format!("POST /networks/{network}/channels/%23chan/messages ");
        assert!(line.starts_with(&path), "{line}");
        let body: Value = serde_json::from_str(body).expect("json body");
        assert_eq!(body["ctcp_target"], PUNCTUATED_NICK);
    }
}

#[test]
fn clicked_nickname_uses_the_visible_rows_network_and_source_window() {
    let mut state = WorkerState::new();
    let ui = slint::Weak::<AppWindow>::default();
    let selected_elsewhere = ("other".to_string(), "#selected".to_string());
    state.windows.current_channel = Some(selected_elsewhere.clone());

    upload_test_runtime().block_on(async {
        handle_open_nickname_query(
            &mut state,
            &ui,
            "Peer".to_string(),
            "libera".to_string(),
            "#source".to_string(),
        )
        .await;
    });

    assert!(matches!(
        &state.transcript.pending_query_focus,
        Some((network, nick, _, origin))
            if network == "libera"
                && nick == "Peer"
                && origin == &("libera".to_string(), "#source".to_string())
    ));
    // A delayed click keeps the query request on its source network and does
    // not take focus away from a window the user selected after the click.
    assert_eq!(state.windows.current_channel, Some(selected_elsewhere));
}

#[test]
fn clicked_nickname_reuses_the_plain_query_and_keeps_the_locked_lane_separate() {
    let mut state = WorkerState::new();
    let ui = slint::Weak::<AppWindow>::default();
    state.conn.identifier = Some("alice".to_string());
    state.windows.current_channel = Some(("other".to_string(), "#selected".to_string()));
    state.transcript.query_windows = vec![listed_query("Peer")];
    assert!(state.e2e.add_locked("libera", "Peer"));
    let plain_key =
        crate::e2e_view::LocalQuery::new("libera", crate::e2e_view::QueryLane::Plain, "Peer").key();
    let locked_key =
        crate::e2e_view::LocalQuery::new("libera", crate::e2e_view::QueryLane::Locked, "Peer")
            .key();
    state
        .transcript
        .drafts
        .insert(plain_key.clone(), "plain draft".to_string());
    state
        .transcript
        .drafts
        .insert(locked_key.clone(), "locked draft".to_string());

    upload_test_runtime().block_on(async {
        handle_open_nickname_query(
            &mut state,
            &ui,
            "Peer".to_string(),
            "libera".to_string(),
            "#source".to_string(),
        )
        .await;
    });

    assert_eq!(state.windows.current_channel, Some(plain_key.clone()));
    assert!(state.windows.current_query);
    assert!(state.transcript.pending_query_focus.is_none());
    assert_eq!(state.transcript.query_windows.len(), 1);
    assert_eq!(
        state.transcript.drafts.get(&plain_key).map(String::as_str),
        Some("plain draft")
    );
    assert_eq!(
        state.transcript.drafts.get(&locked_key).map(String::as_str),
        Some("locked draft")
    );
    let rows = sidebar_query_windows(&state);
    assert!(rows.iter().any(|row| row.target_nick == "Peer"));
    assert!(rows.iter().any(|row| row.target_nick == "🔒Peer"));
}

#[test]
fn clicked_nickname_does_not_open_a_query_for_self_or_an_invalid_row() {
    let mut state = WorkerState::new();
    let ui = slint::Weak::<AppWindow>::default();
    let origin = ("libera".to_string(), "#chan".to_string());
    state.windows.current_channel = Some(origin.clone());
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "Me".to_string());

    let runtime = upload_test_runtime();
    for nick in ["Me", "#system", "bad nick", ""] {
        runtime.block_on(handle_open_nickname_query(
            &mut state,
            &ui,
            nick.to_string(),
            "libera".to_string(),
            origin.1.clone(),
        ));
        assert!(state.transcript.pending_query_focus.is_none(), "{nick:?}");
    }
}

/// The request line and the body of each request the test server saw.
type RequestLog = Mutex<Vec<(String, String)>>;

/// Serves every request on a local port, in its own thread, and records the
/// request line and the body of each one. The E2E send door answers 202; any
/// other path answers 404.
fn recording_server() -> (String, Arc<RequestLog>) {
    recording_server_with(|line| {
        if line.starts_with("POST ") && line.contains("/e2e/messages") {
            (202, r#"{"msgid":"m1"}"#)
        } else {
            (404, "{}")
        }
    })
}

/// Like `recording_server`, with `route` choosing the status and the body
/// from the request line.
fn recording_server_with(
    route: impl Fn(&str) -> (u16, &'static str) + Clone + Send + 'static,
) -> (String, Arc<RequestLog>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                return;
            };
            let recorded = Arc::clone(&recorded);
            let route = route.clone();
            std::thread::spawn(move || {
                let mut data = Vec::new();
                let mut chunk = [0u8; 1024];
                let (head, body) = loop {
                    let Ok(read) = stream.read(&mut chunk) else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    data.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&data).to_string();
                    let Some(split) = text.find("\r\n\r\n") else {
                        continue;
                    };
                    let length = text[..split]
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|value| value.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if data.len() >= split + 4 + length {
                        break (text[..split].to_string(), text[split + 4..].to_string());
                    }
                };
                let line = head.lines().next().unwrap_or_default().to_string();
                let (status, reply) = route(&line);
                recorded.lock().expect("log").push((line, body));
                let answer = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = stream.write_all(answer.as_bytes());
            });
        }
    });
    (url, seen)
}

/// A state with a signed-in client against `base_url` and an E2E engine for
/// `libera`, as the provisioning leaves it. The folder holds the engine files.
fn key_request_state(base_url: &str) -> (WorkerState, tempfile::TempDir) {
    use chacha20poly1305::aead::{Generate, Key};
    use cordiale_core::e2e_engine::E2eEngine;
    use cordiale_core::e2e_state::E2eStateStore;
    use cordiale_core::e2e_store::{E2eHistoryStore, E2eKeyProvider, E2eStoreError};

    struct FixedKey([u8; 32]);

    impl E2eKeyProvider for FixedKey {
        fn load_or_create_key(&self) -> Result<[u8; 32], E2eStoreError> {
            Ok(self.0)
        }
    }

    // A random key for each call; no key is written in the source.
    fn fresh_key() -> FixedKey {
        let key = Key::<chacha20poly1305::XChaCha20Poly1305>::generate();
        FixedKey(<[u8; 32]>::try_from(key.as_slice()).expect("key length"))
    }

    let dir = tempfile::tempdir().expect("scratch dir");
    let mut store = E2eStateStore::open(dir.path().join("state.bin"), &fresh_key()).expect("state");
    store
        .set_account(&vodozemac::olm::Account::new())
        .expect("account");
    let history =
        E2eHistoryStore::open(dir.path().join("history.bin"), &fresh_key()).expect("history");
    let engine = E2eEngine::new("libera", store, history).expect("engine");

    let mut state = WorkerState::new();
    state.conn.client = Some(GrappaClient::new(base_url));
    state.conn.token = Some("test-token".to_string());
    state.conn.identifier = Some("alice".to_string());
    state.e2e.engines.insert("libera".to_string(), engine);
    state.windows.current_channel = Some(("libera".to_string(), "#chan".to_string()));
    (state, dir)
}

fn listed_query(nick: &str) -> QueryWindow {
    QueryWindow {
        network: "libera".to_string(),
        target_nick: nick.to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    }
}

/// The bodies of the requests that went to the E2E send door.
fn e2e_send_bodies(seen: &RequestLog) -> Vec<Value> {
    seen.lock()
        .expect("log")
        .iter()
        .filter(|(line, _)| line.starts_with("POST ") && line.contains("/e2e/messages"))
        .map(|(_, body)| serde_json::from_str(body).expect("json body"))
        .collect()
}

/// No request went out as a clear message: the only POST is the E2E door.
fn assert_no_clear_text(seen: &RequestLog) {
    for (line, body) in seen.lock().expect("log").iter() {
        if line.starts_with("POST ") {
            assert!(line.contains("/e2e/messages"), "{line}");
            assert!(!body.contains('\u{1F512}'), "{body}");
        }
    }
}

#[test]
fn slash_query_of_a_new_dm_does_not_start_encryption_after_the_snapshot() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server();
    let (mut state, _dir) = key_request_state(&url);
    let runtime = network_test_runtime();
    runtime.block_on(run_slash_command(
        &mut state,
        &ui,
        "libera".to_string(),
        "#chan".to_string(),
        SlashCommand::Query(Some("Peer".to_string())),
        "/query".to_string(),
    ));
    // The query is not open yet: no request before the server lists it.
    assert!(state.transcript.pending_query_focus.is_some());
    assert!(e2e_send_bodies(&seen).is_empty());
    // The snapshot lists the query. Encryption starts only after consent.
    state.transcript.query_windows = vec![listed_query("Peer")];
    runtime.block_on(focus_pending_query(&mut state, &ui));
    assert!(state.windows.current_query);
    assert!(e2e_send_bodies(&seen).is_empty());
    // Repeated snapshots and selections also send no key request.
    runtime.block_on(focus_pending_query(&mut state, &ui));
    runtime.block_on(handle_select_query(
        &mut state,
        &ui,
        "libera".to_string(),
        "Peer".to_string(),
    ));
    runtime.block_on(handle_select_query(
        &mut state,
        &ui,
        "libera".to_string(),
        "Peer".to_string(),
    ));
    assert!(e2e_send_bodies(&seen).is_empty());
    assert_no_clear_text(&seen);
}

#[test]
fn slash_query_of_a_listed_dm_does_not_start_encryption() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server();
    let (mut state, _dir) = key_request_state(&url);
    state.transcript.query_windows = vec![listed_query("Peer")];
    let runtime = network_test_runtime();
    for _ in 0..2 {
        runtime.block_on(run_slash_command(
            &mut state,
            &ui,
            "libera".to_string(),
            "#chan".to_string(),
            SlashCommand::Query(Some("Peer".to_string())),
            "/query".to_string(),
        ));
    }
    assert!(state.transcript.pending_query_focus.is_none());
    assert!(e2e_send_bodies(&seen).is_empty());
    assert_no_clear_text(&seen);
}

#[test]
fn slash_query_of_a_locked_name_sends_no_key_request() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server();
    let (mut state, _dir) = key_request_state(&url);
    state.transcript.query_windows = vec![listed_query("Peer")];
    network_test_runtime().block_on(run_slash_command(
        &mut state,
        &ui,
        "libera".to_string(),
        "#chan".to_string(),
        SlashCommand::Query(Some("\u{1F512}Peer".to_string())),
        "/query".to_string(),
    ));
    assert!(state.transcript.pending_query_focus.is_none());
    assert!(seen.lock().expect("log").is_empty());
}

#[test]
fn member_query_action_does_not_start_encryption_after_the_snapshot() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server();
    let (mut state, _dir) = key_request_state(&url);
    let runtime = network_test_runtime();
    let origin = ("libera".to_string(), "#chan".to_string());
    runtime.block_on(send_member_query(
        &mut state,
        &ui,
        "Peer".to_string(),
        origin,
    ));
    assert!(e2e_send_bodies(&seen).is_empty());
    state.transcript.query_windows = vec![listed_query("Peer")];
    runtime.block_on(focus_pending_query(&mut state, &ui));
    runtime.block_on(focus_pending_query(&mut state, &ui));
    assert!(e2e_send_bodies(&seen).is_empty());
    assert_no_clear_text(&seen);
}

#[test]
fn nickname_click_opens_plain_query_without_starting_encryption() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server();
    let (mut state, _dir) = key_request_state(&url);
    let runtime = network_test_runtime();

    runtime.block_on(handle_open_nickname_query(
        &mut state,
        &ui,
        "Peer".to_string(),
        "libera".to_string(),
        "#chan".to_string(),
    ));
    assert!(state.transcript.pending_query_focus.is_some());
    assert!(e2e_send_bodies(&seen).is_empty());

    state.transcript.query_windows = vec![listed_query("Peer")];
    runtime.block_on(focus_pending_query(&mut state, &ui));

    assert!(e2e_send_bodies(&seen).is_empty());
    assert!(!sidebar_query_windows(&state)
        .iter()
        .any(|row| row.target_nick == "🔒Peer"));
    assert_no_clear_text(&seen);
}

#[test]
fn selecting_a_listed_dm_does_not_send_key_requests() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server();
    let (mut state, _dir) = key_request_state(&url);
    state.transcript.query_windows = vec![listed_query("Peer"), listed_query("Other")];
    let runtime = network_test_runtime();
    for nick in ["Peer", "Other", "Peer", "Other"] {
        runtime.block_on(handle_select_query(
            &mut state,
            &ui,
            "libera".to_string(),
            nick.to_string(),
        ));
    }
    assert!(e2e_send_bodies(&seen).is_empty());
    assert_no_clear_text(&seen);
}

#[test]
fn rename_focus_ends_after_later_navigation() {
    let mut state = WorkerState::new();
    let ui = slint::Weak::<AppWindow>::default();
    state.windows.current_channel = Some(("libera".to_string(), "Old".to_string()));
    upload_test_runtime().block_on(async {
        handle_open_rename_target(&mut state, &ui, "New".to_string()).await;
    });
    assert!(state.transcript.pending_query_focus.is_some());
    // The user moves to another window before the snapshot arrives.
    let other = ("libera".to_string(), "#other".to_string());
    state.windows.current_channel = Some(other.clone());
    state.transcript.query_windows = vec![QueryWindow {
        network: "libera".to_string(),
        target_nick: "New".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    }];
    upload_test_runtime().block_on(async {
        focus_pending_query(&mut state, &ui).await;
    });
    assert!(state.transcript.pending_query_focus.is_none());
    assert_eq!(state.windows.current_channel, Some(other));
}

#[test]
fn rename_focus_ends_after_leaving_and_returning() {
    let mut state = WorkerState::new();
    let ui = slint::Weak::<AppWindow>::default();
    let origin = ("libera".to_string(), "Old".to_string());
    state.windows.current_channel = Some(origin.clone());
    upload_test_runtime().block_on(async {
        handle_open_rename_target(&mut state, &ui, "New".to_string()).await;
        // The user selects another window, then returns to the origin one.
        handle_select_channel(&mut state, &ui, "libera".to_string(), "#other".to_string()).await;
    });
    state.windows.current_channel = Some(origin.clone());
    state.transcript.query_windows = vec![QueryWindow {
        network: "libera".to_string(),
        target_nick: "New".to_string(),
        opened_at: "2026-09-21T10:00:00Z".to_string(),
        dm_conversation_id: None,
    }];
    upload_test_runtime().block_on(async {
        focus_pending_query(&mut state, &ui).await;
    });
    assert!(state.transcript.pending_query_focus.is_none());
    assert_eq!(state.windows.current_channel, Some(origin));
}

#[test]
fn rename_action_ignores_the_own_nick() {
    let mut state = WorkerState::new();
    let ui = slint::Weak::<AppWindow>::default();
    state.windows.current_channel = Some(("libera".to_string(), "#chan".to_string()));
    state
        .networks
        .own_nicks
        .insert("libera".to_string(), "Me".to_string());
    upload_test_runtime().block_on(async {
        handle_open_rename_target(&mut state, &ui, "me".to_string()).await;
    });
    assert!(state.transcript.pending_query_focus.is_none());
}

fn e2e_row(id: i64, nick: Option<&str>, italic: bool, encrypted: bool) -> RenderedMessage {
    RenderedMessage {
        timestamp: "12:00".to_string(),
        nick: nick.map(str::to_string),
        text: format!("row {id}"),
        italic,
        message_id: Some(id),
        server_time: Some(id),
        presence_noise: false,
        rename_to: None,
        event_nick: None,
        nick_spans: Vec::new(),
        encrypted,
        dcc_result: None,
    }
}

#[test]
fn message_lock_shows_only_for_encrypted_chat_rows() {
    assert!(message_lock_visible(&e2e_row(1, Some("anna"), false, true)));
    // Clear text, legacy and unknown rows carry `encrypted: false`.
    assert!(!message_lock_visible(&e2e_row(
        2,
        Some("anna"),
        false,
        false
    )));
    // System and service rows never show the lock.
    assert!(!message_lock_visible(&e2e_row(3, None, true, true)));
    assert!(!message_lock_visible(&e2e_row(
        4,
        Some("NickServ"),
        true,
        true
    )));
    assert!(!message_lock_visible(&e2e_row(5, None, false, true)));
}

#[test]
fn mixed_rows_keep_their_own_lock_marker() {
    let rows = vec![
        e2e_row(1, Some("anna"), false, true),
        e2e_row(2, Some("anna"), false, false),
        e2e_row(3, None, true, false),
        e2e_row(4, Some("bob"), false, true),
    ];
    let lines = chat_lines_model(&rows, true);
    let marks: Vec<bool> = lines.iter().map(|line| line.encrypted).collect();
    assert_eq!(marks, vec![true, false, false, true]);
}

#[test]
fn history_reload_keeps_the_marker_of_a_known_row() {
    let mut rows = vec![e2e_row(1, Some("anna"), false, true)];
    // The reload brings the same id back from the server without the mark.
    merge_rendered_messages(
        &mut rows,
        vec![
            e2e_row(1, Some("anna"), false, false),
            e2e_row(2, Some("anna"), false, false),
        ],
    );
    assert_eq!(rows.len(), 2);
    assert!(rows[0].encrypted);
    assert!(!rows[1].encrypted);
}

#[test]
fn wire_rows_start_without_the_lock() {
    let payload = serde_json::json!({
        "id": 7,
        "sender": "anna",
        "body": "hi",
        "kind": "privmsg",
    });
    assert!(!render_message(&payload, None).encrypted);
    assert!(!render_history_entry(&payload).encrypted);
}

#[test]
fn send_lock_follows_the_confirmed_state_of_the_query() {
    let mut state = WorkerState::new();
    let anna = ("net".to_string(), "anna".to_string());
    let bob = ("net".to_string(), "bob".to_string());

    // Unknown state: no lock.
    state.windows.current_query_ready = true;
    assert!(!e2e_send_lock_visible(&state, &anna));

    // Confirmed for anna only: bob stays without lock.
    state.windows.e2e_send_confirmed.insert(anna.clone());
    assert!(e2e_send_lock_visible(&state, &anna));
    assert!(!e2e_send_lock_visible(&state, &bob));

    // A query that is not ready cannot send, so it shows no lock.
    state.windows.current_query_ready = false;
    assert!(!e2e_send_lock_visible(&state, &anna));

    // Losing the session removes the lock again.
    state.windows.current_query_ready = true;
    state.windows.e2e_send_confirmed.remove(&anna);
    assert!(!e2e_send_lock_visible(&state, &anna));
}

#[test]
fn rename_action_ignores_an_invalid_nick() {
    let mut state = WorkerState::new();
    let ui = slint::Weak::<AppWindow>::default();
    state.windows.current_channel = Some(("libera".to_string(), "Old".to_string()));
    upload_test_runtime().block_on(async {
        handle_open_rename_target(&mut state, &ui, "bad nick".to_string()).await;
    });
    assert_eq!(state.transcript.pending_query_focus, None);
}

#[test]
fn locked_entries_are_listed_apart_from_the_plain_query_of_the_peer() {
    let mut state = peer_link_state(&[("libera", "bob")]);
    assert!(state.e2e.add_locked("libera", "bob"));
    assert!(!state.e2e.add_locked("libera", "bob"));
    let windows = sidebar_query_windows(&state);
    assert_eq!(windows.len(), 2);
    assert_eq!(windows[0].target_nick, "bob");
    assert_eq!(windows[1].target_nick, "\u{1F512}bob");
    assert!(is_locked_name(&windows[1].target_nick));
    assert!(!is_locked_name(&windows[0].target_nick));
    // The server snapshot has the plain query only.
    assert_eq!(state.transcript.query_windows.len(), 1);
    assert_eq!(state.transcript.query_windows[0].target_nick, "bob");
}

#[test]
fn the_open_window_is_locked_only_when_it_carries_the_label() {
    let mut state = peer_link_state(&[("libera", "bob")]);
    state.windows.current_query = true;
    state.windows.current_channel = Some(("libera".to_string(), "bob".to_string()));
    assert_eq!(open_locked_window(&state), None);
    state.windows.current_channel = Some(("libera".to_string(), "\u{1F512}bob".to_string()));
    // The nick the engine gets has no label.
    assert_eq!(
        open_locked_window(&state),
        Some(("libera".to_string(), "bob".to_string()))
    );
    // A channel window is never a locked one.
    state.windows.current_query = false;
    assert_eq!(open_locked_window(&state), None);
}

#[test]
fn a_partial_send_status_comes_last_after_the_queue_ran() {
    assert_eq!(settle_status(false, false), None);
    assert_eq!(settle_status(true, false), Some("e2e-send-failed"));
    assert_eq!(settle_status(false, true), Some("e2e-send-partial"));
    assert_eq!(settle_status(true, true), Some("e2e-send-partial"));
}

#[test]
fn a_failed_e2e_send_gets_an_error_key() {
    use cordiale_core::e2e_engine::EngineError;
    assert_eq!(e2e_send_error_kind(&EngineError::NotReady), "e2e-not-ready");
    assert_eq!(
        e2e_send_error_kind(&EngineError::EncryptionFailed),
        "e2e-send-failed"
    );
}

#[test]
fn a_locked_row_keeps_the_encrypted_mark_and_the_real_nick() {
    use cordiale_core::e2e_store::E2eMessage;
    let mut message = E2eMessage {
        id: "libera:in:1".to_string(),
        conversation_id: "libera\u{0}bob".to_string(),
        sender_device: "AAAAAAAAAAA".to_string(),
        sent_at: 1_700_000_000,
        text: "hello".to_string(),
        encrypted: true,
        captures: Vec::new(),
    };
    let incoming = locked_row_with_drop(&message, "me", "bob", None);
    assert!(incoming.encrypted);
    assert_eq!(incoming.nick.as_deref(), Some("bob"));
    assert_eq!(incoming.text, "hello");
    assert!(message_lock_visible(&incoming));
    message.sender_device = cordiale_core::e2e_engine::OWN_DEVICE.to_string();
    let outgoing = locked_row_with_drop(&message, "me", "bob", None);
    assert!(outgoing.encrypted);
    assert_eq!(outgoing.nick.as_deref(), Some("me"));
}

/// Counts the text lines `rows` add to the chat pane. A line is a run of
/// pixel rows that differ from the same pane with no rows. Only the columns
/// before `limit` are read. Returns the lines and the last column that
/// differs, so a test can keep a link icon out of the count.
fn chat_row_text_lines(rows: &[RenderedMessage], limit: usize) -> (usize, usize) {
    let empty = chat_row_window(&[]).window().take_snapshot().unwrap();
    let shown = chat_row_window(rows).window().take_snapshot().unwrap();
    let width = shown.width() as usize;
    let height = shown.height() as usize;
    let (empty, shown) = (empty.as_slice(), shown.as_slice());
    let mut lines = 0;
    let mut inside = false;
    let mut last_column = 0;
    for y in 0..height {
        let mut differs = false;
        for x in 0..width.min(limit) {
            let (a, b) = (&empty[y * width + x], &shown[y * width + x]);
            if (a.r, a.g, a.b) != (b.r, b.g, b.b) {
                differs = true;
                last_column = last_column.max(x);
            }
        }
        if differs && !inside {
            lines += 1;
        }
        inside = differs;
    }
    (lines, last_column)
}

#[test]
fn a_received_multi_line_row_is_drawn_on_as_many_lines_as_it_has() {
    set_headless_software_platform();
    let row = |text: &str, encrypted: bool| RenderedMessage {
        text: text.to_string(),
        ..e2e_row(1, Some("Alice"), false, encrypted)
    };
    // Every line is short and has letters that reach the full height of the
    // line, so a gap between two drawn lines is a gap between two text lines.
    // All lines have the same text, so they have the same width.
    let plain = "line one\nline one\nline one";
    // The link is at the end of the last line. A system emoji font draws the
    // link icon taller than the letters, so the count reads only the columns
    // of the plain text and never the icon or the link.
    let linked = "line one\nline one\nline one https://x.org/a";

    assert_eq!(chat_row_text_lines(&[row("line one", true)], 800).0, 1);
    // A decrypted row without a link: the text input draws every line.
    let lines = chat_lines_model(&[row(plain, true)], true);
    assert_eq!(lines[0].selectable_body.as_str(), plain);
    let (drawn, last_column) = chat_row_text_lines(&[row(plain, true)], 800);
    assert_eq!(drawn, 3);
    // A decrypted row with a link: the styled text draws every line.
    let lines = chat_lines_model(&[row(linked, true)], true);
    assert!(lines[0].selectable_body.is_empty());
    let (drawn, _) = chat_row_text_lines(&[row(linked, true)], last_column + 2);
    assert_eq!(drawn, 3);
    // A row that is not encrypted is one IRC line: the breaks are spaces.
    assert_eq!(chat_row_text_lines(&[row(plain, false)], 800).0, 1);
}

#[test]
fn an_encrypted_row_keeps_its_line_breaks_and_a_clear_row_does_not() {
    use cordiale_core::e2e_store::E2eMessage;
    let row = |text: &str| {
        let message = E2eMessage {
            id: "libera:in:1".to_string(),
            conversation_id: "libera\u{0}bob".to_string(),
            sender_device: "AAAAAAAAAAA".to_string(),
            sent_at: 1_700_000_000,
            text: text.to_string(),
            encrypted: true,
            captures: Vec::new(),
        };
        chat_line_from_message(&locked_row_with_drop(&message, "me", "bob", None), true, "")
    };
    let plain = row("first\r\nsecond\nthird");
    assert!(plain.selectable);
    assert_eq!(plain.selectable_body.as_str(), "first\nsecond\nthird");
    // A row with a link has no input over it, and its markdown has a break.
    let linked = row("see https://example.org/a\nnext");
    assert_eq!(linked.overlay_body.as_str(), "");
    assert!(linked.selectable_body.is_empty());
    let runs = vec![("a\nb".to_string(), (1, 2, 3), false)];
    let markdown = message_markdown_keeping_breaks(&runs, false, None);
    assert_eq!(markdown.matches("\\\n").count(), 1);
    assert_eq!(markdown.matches("<font").count(), 2);
    // A clear row still shows a break as a space.
    let clear = chat_line_from_message(
        &render_message(
            &serde_json::json!({"kind": "privmsg", "sender": "alice", "body": "a\nb", "id": 1}),
            None,
        ),
        true,
        "",
    );
    assert_eq!(clear.selectable_body.as_str(), "a b");
}

#[test]
fn a_dropped_send_is_marked_in_the_locked_row_only() {
    use cordiale_core::e2e_pacing::DropReason;
    use cordiale_core::e2e_store::E2eMessage;
    let message = E2eMessage {
        id: "libera:out:m1".to_string(),
        conversation_id: "libera\u{0}bob".to_string(),
        sender_device: cordiale_core::e2e_engine::OWN_DEVICE.to_string(),
        sent_at: 1_700_000_000,
        text: "hello".to_string(),
        encrypted: true,
        captures: Vec::new(),
    };
    let sent = locked_row_with_drop(&message, "me", "bob", None);
    assert_eq!(sent.text, "hello");
    assert!(!sent.italic);
    for reason in [
        DropReason::Late,
        DropReason::SendFailed,
        DropReason::SessionEnded,
    ] {
        let dropped = locked_row_with_drop(&message, "me", "bob", Some(reason));
        assert_eq!(dropped.text, "\u{26A0} hello");
        assert!(dropped.italic);
        assert!(dropped.encrypted);
    }
    // Without a drop reason, the row has no mark.
    assert_eq!(
        locked_row_with_drop(&message, "me", "bob", None).text,
        "hello"
    );
}

#[test]
fn a_peer_without_e2e_capability_gets_the_not_ready_text() {
    use cordiale_core::e2e_engine::EngineError;
    assert_eq!(
        e2e_send_error_kind(&EngineError::PeerNotCapable),
        "e2e-not-ready"
    );
    assert_eq!(
        e2e_send_error_kind(&EngineError::QueueFull),
        "e2e-send-failed"
    );
}

#[test]
fn a_locked_window_without_an_engine_sends_nothing() {
    let mut state = peer_link_state(&[("libera", "bob")]);
    state.windows.current_query = true;
    state.windows.current_channel = Some(("libera".to_string(), "\u{1F512}bob".to_string()));
    let ui = slint::Weak::<AppWindow>::default();
    upload_test_runtime().block_on(async {
        handle_send_message(&mut state, &ui, "secret".to_string(), None).await;
    });
    // No client and no engine: the text went nowhere, and no plain row
    // appeared for it.
    assert!(state.transcript.messages.is_empty());
}

#[test]
fn a_multi_line_text_in_a_locked_window_keeps_every_line_break() {
    let text = "first\n\nthird line\n  indented";
    match classify_locked_input(text) {
        LockedInput::Text(sent) => assert_eq!(sent, text),
        _ => panic!("a plain text must stay a text"),
    }
}

#[test]
fn compose_lines_flatten_for_windows_that_are_not_encrypted() {
    assert_eq!(flatten_compose_lines("one line"), "one line");
    assert_eq!(flatten_compose_lines("a\nb\r\n\nc  \n"), "a b c");
}

/// The compose field takes a mouse click, typed text, pasted plain text and
/// Enter in a channel, a plain query, an encrypted query and the server window.
/// Chat rows with link overlays lie above the bar and must not take the click.
/// A channel change leaves the field usable.
#[test]
fn compose_field_takes_mouse_focus_text_paste_and_send_in_every_window() {
    std::thread::spawn(|| {
        use slint::platform::{
            software_renderer::*, Clipboard, Key, Platform, PointerEventButton, WindowAdapter,
            WindowEvent,
        };
        struct Headless;
        impl Platform for Headless {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
                Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
            }
            fn clipboard_text(&self, _: Clipboard) -> Option<String> {
                Some("pasted words".to_owned())
            }
        }
        slint::platform::set_platform(Box::new(Headless)).unwrap();
        let rows = |prefix: &str| -> slint::ModelRc<ChatLine> {
            Rc::new(slint::VecModel::from(
                (0..40)
                    .map(|i| {
                        // Like a production row, the text is in the fields
                        // that draw the row. A row input has the width of
                        // its text, so a short row leaves empty space that
                        // does not take the focus. This text is longer than
                        // the chat column on every platform: it wraps, the
                        // row input fills the row width, and a click at
                        // x=500 lands on it and moves the focus.
                        let filler = "word ".repeat(40);
                        let text = format!("{prefix} {i} {filler}https://example.org/a");
                        // Every other row has a link, so it has the overlay.
                        let link = i % 2 == 0;
                        ChatLine {
                            timestamp: "12:00".into(),
                            nick: "Alice".into(),
                            body: slint::StyledText::from_plain_text(&text),
                            overlay_body: if link {
                                text.as_str().into()
                            } else {
                                "".into()
                            },
                            selectable: !link,
                            selectable_body: if link {
                                "".into()
                            } else {
                                text.as_str().into()
                            },
                            reply_body: text.as_str().into(),
                            ..Default::default()
                        }
                    })
                    .collect::<Vec<_>>(),
            ))
            .into()
        };
        let ui = AppWindow::new().unwrap();
        ui.set_screen("connected".into());
        ui.set_has_selected_channel(true);
        ui.set_current_channel_label("#rust".into());
        ui.set_chat_lines(rows("first"));
        let sent = Rc::new(RefCell::new(Vec::<String>::new()));
        let record = sent.clone();
        ui.on_send_chat_message(move |body| record.borrow_mut().push(body.to_string()));
        ui.show().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1200., 800.));
        ui.window().take_snapshot().unwrap();

        let key = |text: slint::SharedString| {
            ui.window()
                .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
            ui.window()
                .dispatch_event(WindowEvent::KeyReleased { text });
        };
        let click = |x: f32, y: f32| {
            let position = slint::LogicalPosition::new(x, y);
            let button = PointerEventButton::Left;
            ui.window()
                .dispatch_event(WindowEvent::PointerPressed { position, button });
            ui.window()
                .dispatch_event(WindowEvent::PointerReleased { position, button });
        };
        // A click on a chat row takes the focus away from the field. The
        // check types a letter: it must not reach the field.
        let leave_field = || {
            click(500., 100.);
            key("z".into());
            assert_eq!(
                ui.get_compose_text(),
                "",
                "a click on a chat row left the focus in the field"
            );
        };
        let click_reaches_field = |x: f32, y: f32| {
            leave_field();
            ui.set_compose_text("".into());
            click(x, y);
            key("z".into());
            let reached = ui.get_compose_text() == "z";
            ui.set_compose_text("".into());
            reached
        };
        // The height of the middle of the field, found in the first window.
        let field_middle = std::cell::Cell::new(0.0_f32);
        let check_window = |name: &str, has_rows: bool| {
            ui.window().take_snapshot().unwrap();
            if has_rows {
                // A click on a chat row never types into the field.
                assert!(!click_reaches_field(500., 100.), "{name}: row click");
                // The rows of the chat stay above the bar: the field answers
                // over its whole height, and only there.
                let hits: Vec<u32> = (640..800)
                    .step_by(2)
                    .filter(|y| click_reaches_field(500., *y as f32))
                    .collect();
                assert!(!hits.is_empty(), "{name}: the field takes no click");
                let (top, bottom) = (hits[0], hits[hits.len() - 1]);
                assert!(bottom - top >= 20, "{name}: field too thin {top}..{bottom}");
                assert!(top >= 700, "{name}: field too high {top}");
                field_middle.set(((top + bottom) / 2) as f32);
                let across: Vec<u32> = (250..1000)
                    .step_by(10)
                    .filter(|x| click_reaches_field(*x as f32, field_middle.get()))
                    .collect();
                assert!(!across.is_empty(), "{name}: no click across the field");
                assert!(
                    across[across.len() - 1] - across[0] >= 300,
                    "{name}: field too narrow {across:?}"
                );
                leave_field();
            }
            let middle = field_middle.get();
            assert!(middle > 0., "{name}: the field was not found");
            // Typing, pasting and Enter, after a click in the field.
            let before = sent.borrow().len();
            click(500., middle);
            for letter in ["h", "i"] {
                key(letter.into());
            }
            assert_eq!(ui.get_compose_text(), "hi", "{name}: typing");
            let control = Key::Control;
            ui.window().dispatch_event(WindowEvent::KeyPressed {
                text: control.into(),
            });
            key("v".into());
            ui.window().dispatch_event(WindowEvent::KeyReleased {
                text: control.into(),
            });
            assert_eq!(ui.get_compose_text(), "hipasted words", "{name}: paste");
            key(Key::Return.into());
            assert_eq!(
                sent.borrow()[before..],
                ["hipasted words".to_string()],
                "{name}: send"
            );
            ui.set_compose_text("".into());
        };

        check_window("channel", true);

        // Another channel with new rows: no stale overlay and no blocked field.
        ui.set_current_channel_label("#other".into());
        ui.set_chat_lines(rows("second"));
        slint::platform::update_timers_and_animations();
        check_window("second channel", true);
        ui.set_chat_lines(Default::default());
        check_window("empty channel", false);
        ui.set_chat_lines(rows("third"));

        // A plain query that is ready, and an encrypted one.
        ui.set_current_query(true);
        ui.set_current_query_ready(true);
        check_window("query", true);
        ui.set_current_query_e2e(true);
        check_window("encrypted query", true);
        ui.set_current_query(false);
        ui.set_current_query_e2e(false);

        // The server window.
        ui.set_current_server_window(true);
        check_window("server window", true);
    })
    .join()
    .unwrap();
}

#[test]
fn query_without_a_nick_closes_the_locked_window() {
    for command in ["/query", "/q"] {
        let mut state = peer_link_state(&[("libera", "bob")]);
        state.conn.client = Some(GrappaClient::new(one_shot_server_with_body(200, "{}")));
        state.conn.token = Some("test-token".to_string());
        state.windows.current_query = true;
        state.windows.current_channel = Some(("libera".to_string(), "\u{1F512}bob".to_string()));
        state.e2e.add_locked("libera", "bob");
        let ui = slint::Weak::<AppWindow>::default();
        network_test_runtime().block_on(handle_send_message(
            &mut state,
            &ui,
            command.to_string(),
            None,
        ));
        assert!(state.e2e.locked_windows().is_empty(), "command {command}");
        assert!(state.windows.current_channel.is_none(), "command {command}");
    }
}

#[test]
fn successful_channel_and_plain_query_sends_follow_the_newest_row() {
    for (target, is_query) in [("#rust", false), ("Peer", true)] {
        let mut state = WorkerState::new();
        state.conn.client = Some(GrappaClient::new(one_shot_server_with_body(
            200,
            r#"{"kind":"privmsg"}"#,
        )));
        state.conn.token = Some("test-token".to_string());
        state.windows.current_channel = Some(("libera".to_string(), target.to_string()));
        state.windows.current_query = is_query;
        state.windows.current_query_ready = true;
        state.windows.chat_visible = true;
        state.windows.chat_follow_bottom = false;

        let ui = slint::Weak::<AppWindow>::default();
        network_test_runtime().block_on(handle_send_message(
            &mut state,
            &ui,
            "hello".to_string(),
            None,
        ));
        assert!(state.windows.chat_follow_bottom, "target {target}");
    }
}

#[test]
fn an_undeliverable_row_is_a_notice_for_the_device_it_names() {
    crate::e2e_view::register_own_device("ThisDeviceDid");
    let here = serde_json::json!({
        "kind": "server_event",
        "sender": "ada",
        "meta": {"e2e_undeliverable": 2, "e2e_device": "ThisDeviceDid"}
    });
    let rendered = render_message(&here, None);
    assert_eq!(
        rendered.text,
        "*** ada sent you 2 encrypted messages that cannot be read here"
    );
    assert!(rendered.italic && rendered.nick.is_none() && !rendered.encrypted);

    let other = serde_json::json!({
        "kind": "server_event",
        "sender": "ada",
        "meta": {"e2e_undeliverable": 2, "e2e_device": "SomeOtherDid"}
    });
    let rendered = render_message(&other, None);
    assert!(rendered.text.contains("SomeOtherDid"));
    assert!(!rendered.text.contains("cannot be read here"));

    // A server event without the E2E meta stays an ordinary line.
    let plain = serde_json::json!({
        "kind": "server_event", "sender": "irc.example.org", "body": "Going down"
    });
    assert_eq!(render_message(&plain, None).text, "Going down");
}

#[test]
fn a_plain_history_row_never_carries_the_encrypted_mark() {
    let plain = serde_json::json!({"id": 1, "sender": "ada", "body": "hi", "kind": "privmsg"});
    assert!(!render_history_entry(&plain).encrypted);
    assert!(!render_history_entry(&plain).encrypted);
    use cordiale_core::e2e_store::E2eMessage;
    let message = E2eMessage {
        id: "net:in:1".to_string(),
        conversation_id: "net\u{0}ada".to_string(),
        sender_device: "AAAAAAAAAAA".to_string(),
        sent_at: 1_700_000_000,
        text: "secret".to_string(),
        encrypted: true,
        captures: Vec::new(),
    };
    // Each reload builds the locked row again with its own mark.
    for _ in 0..2 {
        assert!(locked_row_with_drop(&message, "me", "ada", None).encrypted);
    }
}

fn captured_row(
    sender: &str,
    captures: Vec<(&str, &str, &str)>,
) -> cordiale_core::e2e_store::E2eMessage {
    use cordiale_core::e2e_store::{CaptureDirection, E2eCapture, E2eMessage};
    E2eMessage {
        id: "net:out:m1".to_string(),
        conversation_id: "net\u{0}bob".to_string(),
        sender_device: sender.to_string(),
        sent_at: 1_700_000_000,
        text: "private words".to_string(),
        encrypted: true,
        captures: captures
            .into_iter()
            .map(|(verb, msgid, payload)| E2eCapture {
                verb: verb.to_string(),
                msgid: Some(msgid.to_string()),
                payload: payload.to_string(),
                direction: CaptureDirection::Out,
            })
            .collect(),
    }
}

#[test]
fn the_plaintext_view_gives_one_row_with_the_text() {
    let message = captured_row("AAAAAAAAAAA", vec![("msg", "m1", "PAY1")]);
    let rows = e2e_runtime::locked_rows_for_view(&message, "me", "bob", None, false);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].text, "private words");
}

#[test]
fn the_ciphertext_view_shows_each_captured_payload_and_no_text() {
    let message = captured_row(
        cordiale_core::e2e_engine::OWN_DEVICE,
        vec![("pkmsg", "m1", "PAY1"), ("msg", "m2", "PAY2")],
    );
    let rows = e2e_runtime::locked_rows_for_view(&message, "me", "bob", None, true);
    let texts: Vec<&str> = rows.iter().map(|row| row.text.as_str()).collect();
    assert_eq!(texts, ["E2E PKMSG m1 PAY1", "E2E MSG m2 PAY2"]);
    for row in &rows {
        assert!(!row.text.contains("private words"));
        // Time, sender and the encrypted mark stay as in the plaintext view.
        assert_eq!(row.nick.as_deref(), Some("me"));
        assert_eq!(row.server_time, Some(1_700_000_000_000));
        assert!(row.encrypted);
        assert!(!row.italic);
    }
}

#[test]
fn a_dropped_send_shows_no_payload_in_the_ciphertext_view() {
    use cordiale_core::e2e_pacing::DropReason;
    let message = captured_row("own", vec![("msg", "m1", "PAY1")]);
    let rows =
        e2e_runtime::locked_rows_for_view(&message, "me", "bob", Some(DropReason::Late), true);
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].text.contains("PAY1"));
    assert!(!rows[0].text.contains("private words"));
    assert!(rows[0].text.contains("dropped: late"));
    assert!(rows[0].text.contains("not sent"));
    assert!(rows[0].italic);
}

#[test]
fn a_row_with_no_payload_gets_a_placeholder_in_the_ciphertext_view() {
    // An old row, a device copy and an unsent text have no payload here.
    let message = captured_row(cordiale_core::e2e_engine::OWN_DEVICE, Vec::new());
    let rows = e2e_runtime::locked_rows_for_view(&message, "me", "bob", None, true);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].text, e2e_runtime::NO_CIPHERTEXT_TEXT);
    assert!(!rows[0].text.contains("private words"));
    assert_eq!(rows[0].nick.as_deref(), Some("me"));
}

#[test]
fn the_ciphertext_view_choice_is_per_entry_and_resets() {
    let mut runtime = e2e_runtime::E2eRuntime::default();
    assert!(!runtime.shows_ciphertext("net", "bob"));
    assert!(runtime.toggle_ciphertext("net", "bob"));
    assert!(runtime.shows_ciphertext("net", "bob"));
    assert!(!runtime.shows_ciphertext("net", "carol"));
    assert!(!runtime.shows_ciphertext("other", "bob"));
    // A change of the identity of the network resets the view.
    runtime.clear_ciphertext_views("net");
    assert!(!runtime.shows_ciphertext("net", "bob"));
    assert!(runtime.toggle_ciphertext("net", "bob"));
    assert!(!runtime.toggle_ciphertext("net", "bob"));
}

fn shared_state(joined: &[&str]) -> WorkerState {
    let mut state = WorkerState::new();
    for channel in joined {
        state
            .windows
            .window_states
            .insert(window_state_key("net", channel), ChannelWindowState::Joined);
    }
    state
}

fn shared_for(state: &WorkerState, peer: &str) -> Vec<String> {
    shared_channels(
        &state.transcript.members,
        &state.windows.window_states,
        "net",
        peer,
        cordiale_core::isupport::CaseMapping::Rfc1459,
    )
}

fn shared_key(channel: &str) -> (String, String) {
    ("net".to_string(), channel.to_string())
}

#[test]
fn shared_channels_lists_only_joined_channels_with_the_peer() {
    let mut state = shared_state(&["#b", "#a", "#left"]);
    let members = &mut state.transcript.members;
    members.insert(shared_key("#b"), roster(&[("ada", ""), ("me", "")]));
    members.insert(shared_key("#a"), roster(&[("ada", "@")]));
    members.insert(shared_key("#left"), roster(&[("bob", "")]));
    // A stale roster of a channel that is not joined is not shared.
    members.insert(shared_key("#old"), roster(&[("ada", "")]));
    // Another network never counts.
    members.insert(
        ("elsewhere".to_string(), "#b".to_string()),
        roster(&[("ada", "")]),
    );
    assert_eq!(shared_for(&state, "ada"), vec!["#a", "#b"]);
}

#[test]
fn shared_channels_is_empty_without_a_shared_channel() {
    let mut state = shared_state(&["#a"]);
    assert!(shared_for(&state, "ada").is_empty());
    state
        .transcript
        .members
        .insert(shared_key("#a"), roster(&[("bob", "")]));
    assert!(shared_for(&state, "ada").is_empty());
}

#[test]
fn shared_channels_follow_membership_and_nick_changes() {
    let mut state = shared_state(&["#a", "#b"]);
    let a = shared_key("#a");
    let b = shared_key("#b");
    state
        .transcript
        .members
        .insert(a.clone(), roster(&[("ada", "")]));
    state
        .transcript
        .members
        .insert(b.clone(), roster(&[("ada", "")]));
    assert_eq!(shared_for(&state, "ada"), vec!["#a", "#b"]);

    let part = serde_json::json!({"kind": "part", "from": "ada"});
    assert!(update_members_from_frame(&mut state, &a, &part));
    assert_eq!(shared_for(&state, "ada"), vec!["#b"]);

    let join = serde_json::json!({"kind": "join", "from": "ada"});
    assert!(update_members_from_frame(&mut state, &a, &join));
    assert_eq!(shared_for(&state, "ada"), vec!["#a", "#b"]);

    let kick = serde_json::json!({"kind": "kick", "meta": {"target": "ada"}});
    assert!(update_members_from_frame(&mut state, &b, &kick));
    assert_eq!(shared_for(&state, "ada"), vec!["#a"]);

    let quit = serde_json::json!({"kind": "quit", "from": "ada"});
    assert!(update_members_from_frame(&mut state, &a, &quit));
    assert!(shared_for(&state, "ada").is_empty());

    state
        .transcript
        .members
        .insert(a.clone(), roster(&[("ada", "")]));
    let rename = serde_json::json!({
        "kind": "nick_change",
        "from": "ada",
        "meta": {"new_nick": "Ada[]"}
    });
    assert!(update_members_from_frame(&mut state, &a, &rename));
    assert!(shared_for(&state, "ada").is_empty());
    // The network case mapping decides when two nicks are the same.
    assert_eq!(shared_for(&state, "ada{}"), vec!["#a"]);
}

#[test]
fn shared_channels_use_the_real_peer_nick_of_a_locked_query() {
    let window = crate::e2e_view::LocalQuery::new("net", crate::e2e_view::QueryLane::Locked, "ada")
        .window_name();
    assert_ne!(window, "ada");
    let local = crate::e2e_view::LocalQuery::from_window("net", &window);
    assert_eq!(local.nick, "ada");

    let mut state = shared_state(&["#a"]);
    state
        .transcript
        .members
        .insert(shared_key("#a"), roster(&[("ada", "")]));
    assert_eq!(shared_for(&state, &local.nick), vec!["#a"]);
    assert!(shared_for(&state, &window).is_empty());
}

#[test]
fn link_extension_ignores_query_and_fragment() {
    assert_eq!(
        link_extension("https://x.io/a/Clip.MOV?dl=1#t=5").as_deref(),
        Some("mov")
    );
    assert_eq!(link_extension("https://x.io/a/clip"), None);
    assert_eq!(link_extension("https://x.io/a/clip.waytoolong"), None);
    assert_eq!(link_extension("https://x.io/a.b/clip"), None);
}

#[test]
fn media_content_follows_the_content_type_before_the_link() {
    use cordiale_core::media::LinkTarget;
    let player = |content: MediaContent, extension: &str| match content {
        MediaContent::Player(_, found) => found == extension,
        _ => false,
    };
    // A link with no file name: the Content-Type decides.
    assert!(player(
        media_content(
            LinkTarget::Video,
            "https://x.io/watch?id=1",
            vec![1],
            Some("video/quicktime"),
            false
        ),
        "mov"
    ));
    // A server file name that is wrong: the Content-Type still wins.
    assert!(player(
        media_content(
            LinkTarget::Audio("ogg"),
            "https://x.io/a.bin",
            vec![1],
            Some("audio/opus"),
            false
        ),
        "opus"
    ));
    // Nothing in the Content-Type: the link decides.
    assert!(player(
        media_content(
            LinkTarget::Video,
            "https://x.io/a.m4v",
            vec![1],
            Some("application/octet-stream"),
            false
        ),
        "m4v"
    ));
}

#[test]
fn media_content_keeps_the_safe_fallback_for_bad_files() {
    use cordiale_core::media::LinkTarget;
    let failed = |content: MediaContent| matches!(content, MediaContent::Failed(_));
    // Corrupt SVG and ICO files, an AVIF file (no decoder) and a file whose
    // type is not media.
    assert!(failed(media_content(
        LinkTarget::Image,
        "https://x.io/a.svg",
        b"not svg".to_vec(),
        None,
        false
    )));
    assert!(failed(media_content(
        LinkTarget::Image,
        "https://x.io/a.ico",
        b"not ico".to_vec(),
        None,
        false
    )));
    assert!(failed(media_content(
        LinkTarget::Image,
        "https://x.io/a.avif",
        vec![0; 8],
        None,
        false
    )));
    // A link to a picture whose response is a sound plays the sound.
    assert!(matches!(
        media_content(
            LinkTarget::Image,
            "https://x.io/a.png",
            vec![0; 8],
            Some("application/ogg"),
            false
        ),
        MediaContent::Player(_, extension) if extension == "ogg"
    ));
    // Text stays text.
    assert!(matches!(
        media_content(LinkTarget::Text, "https://x.io/a.txt", b"hi".to_vec(), None, true),
        MediaContent::Text(body, true) if body == "hi"
    ));
}

#[test]
fn media_content_draws_a_safe_svg() {
    use cordiale_core::media::LinkTarget;
    let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><rect width="8" height="8" fill="blue"/></svg>"#;
    match media_content(
        LinkTarget::Image,
        "https://x.io/a",
        svg.to_vec(),
        Some("image/svg+xml; charset=utf-8"),
        false,
    ) {
        MediaContent::Pixels {
            width,
            height,
            rgba,
            extension,
            ..
        } => {
            assert_eq!(extension, "svg");
            assert_eq!(rgba.len(), width as usize * height as usize * 4);
        }
        _ => panic!("an SVG gives pixels"),
    }
}

#[test]
fn media_save_names_the_file_after_the_link() {
    assert_eq!(media_save::file_name("photo.png", "png"), "photo.png");
    assert_eq!(media_save::file_name("PHOTO.PNG", "png"), "PHOTO.PNG");
    assert_eq!(media_save::file_name("photo", "jpg"), "photo.jpg");
    assert_eq!(media_save::file_name("photo.php", "png"), "photo.png");
    assert_eq!(media_save::file_name("a/b:c.png", "png"), "abc.png");
    assert_eq!(media_save::file_name("", "gif"), "image.gif");
    assert_eq!(media_save::file_name("..", "webp"), "image.webp");
}

/// The saved media file is one global slot, so these tests run one at a time.
static MEDIA_SAVE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn media_save_writes_the_open_image_and_reports_outcomes() {
    let _guard = MEDIA_SAVE_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let folder = tempfile::tempdir().expect("test folder");
    let dir = folder.path();
    media_save::forget();
    assert_eq!(
        media_save::save_to_dir(dir, "media.png"),
        media_save::Outcome::Failed
    );
    assert!(media_save::saved_dir().is_none());

    media_save::remember("PNG/", vec![1, 2, 3]);
    assert_eq!(
        media_save::save_to_dir(dir, "photo.png"),
        media_save::Outcome::Done
    );
    assert_eq!(
        std::fs::read(dir.join("photo.png")).expect("saved file"),
        vec![1, 2, 3]
    );
    assert_eq!(media_save::saved_dir().as_deref(), Some(dir));

    // A second save with the same name keeps the first file.
    assert_eq!(
        media_save::save_to_dir(dir, "photo.png"),
        media_save::Outcome::Done
    );
    assert_eq!(
        std::fs::read(dir.join("photo (1).png")).expect("second file"),
        vec![1, 2, 3]
    );

    // An unsafe title is cleaned and an empty title gets a media name.
    media_save::remember("mp4", vec![9]);
    assert_eq!(
        media_save::save_to_dir(dir, "a/b:c"),
        media_save::Outcome::Done
    );
    assert!(dir.join("abc.mp4").is_file());
    assert_eq!(media_save::save_to_dir(dir, ""), media_save::Outcome::Done);
    assert!(dir.join("video.mp4").is_file());
    media_save::remember("mp3", vec![9]);
    assert_eq!(media_save::save_to_dir(dir, ""), media_save::Outcome::Done);
    assert!(dir.join("audio.mp3").is_file());

    // A failed write reports a failure and the saved folder resets on a new item.
    let not_a_folder = dir.join("photo.png");
    media_save::remember("png", vec![1]);
    assert_eq!(
        media_save::save_to_dir(&not_a_folder, "media.png"),
        media_save::Outcome::Failed
    );
    assert!(media_save::saved_dir().is_none());
    assert_eq!(
        media_save::save_to_dir(dir, "again.png"),
        media_save::Outcome::Done
    );
    media_save::remember("png", vec![2]);
    assert!(media_save::saved_dir().is_none());
    media_save::forget();
}

/// Writes two bytes, then fails like a full disk.
fn write_two_bytes_then_fail(file: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    file.write_all(&bytes[..2])?;
    Err(std::io::Error::other("disk full"))
}

/// The names of all entries in `dir`, sorted.
fn entry_names(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("folder")
        .map(|entry| {
            let name = entry.expect("entry").file_name();
            name.to_string_lossy().into_owned()
        })
        .collect();
    names.sort();
    names
}

#[test]
fn media_save_leaves_no_partial_file_after_a_failed_write() {
    let _guard = MEDIA_SAVE_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let folder = tempfile::tempdir().expect("test folder");
    let dir = folder.path();
    media_save::remember("png", vec![1, 2, 3, 4]);

    assert_eq!(
        media_save::save_to_dir_with(dir, "photo.png", write_two_bytes_then_fail),
        media_save::Outcome::Failed
    );
    assert!(entry_names(dir).is_empty());
    assert!(media_save::saved_dir().is_none());

    // The retry gets the original name.
    assert_eq!(
        media_save::save_to_dir(dir, "photo.png"),
        media_save::Outcome::Done
    );
    assert_eq!(entry_names(dir), ["photo.png"]);

    // A failed second save keeps the complete file.
    media_save::remember("png", vec![5, 6, 7]);
    assert_eq!(
        media_save::save_to_dir_with(dir, "photo.png", write_two_bytes_then_fail),
        media_save::Outcome::Failed
    );
    assert_eq!(entry_names(dir), ["photo.png"]);
    assert_eq!(
        std::fs::read(dir.join("photo.png")).expect("first file"),
        vec![1, 2, 3, 4]
    );
    media_save::forget();
}

#[test]
fn media_direct_write_removes_only_the_file_that_it_created() {
    let folder = tempfile::tempdir().expect("test folder");
    let dir = folder.path();
    let target = dir.join("photo.png");

    let failed = media_save::create_and_write(&target, &[1, 2, 3], write_two_bytes_then_fail);
    assert_eq!(
        failed.map_err(|err| err.kind()),
        Err(std::io::ErrorKind::Other)
    );
    assert!(entry_names(dir).is_empty());

    std::fs::write(&target, [9]).expect("earlier file");
    let taken = media_save::create_and_write(&target, &[1, 2, 3], write_two_bytes_then_fail);
    assert_eq!(
        taken.map_err(|err| err.kind()),
        Err(std::io::ErrorKind::AlreadyExists)
    );
    assert_eq!(std::fs::read(&target).expect("earlier file"), vec![9]);
}

#[test]
fn closing_the_media_viewer_releases_the_media_data() {
    let _guard = MEDIA_SAVE_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, _worker_rx) = mpsc::unbounded_channel();
    register_link_callbacks(&ui, &worker_tx);
    let folder = tempfile::tempdir().expect("test folder");

    let bytes: Arc<[u8]> = Arc::from(vec![1u8, 2, 3]);
    let held = Arc::downgrade(&bytes);
    media_save::remember("png", bytes);
    let pixels = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(2, 2);
    ui.set_media_image(slint::Image::from_rgba8(pixels));
    ui.set_media_text("text of the earlier item".into());
    ui.set_media_url("https://example.org/a.png".into());
    ui.set_media_title("a.png".into());
    ui.set_media_saveable(true);
    assert_eq!(
        media_save::save_to_dir(folder.path(), "a.png"),
        media_save::Outcome::Done
    );
    assert!(held.upgrade().is_some());

    ui.invoke_media_closed();

    assert!(held.upgrade().is_none());
    assert_eq!(ui.get_media_image().size().width, 0);
    assert_eq!(ui.get_media_text().as_str(), "");
    assert_eq!(ui.get_media_url().as_str(), "");
    assert_eq!(ui.get_media_title().as_str(), "");
    assert!(!ui.get_media_saveable());
    assert!(media_save::saved_dir().is_none());
    // The finished save stays complete.
    assert_eq!(
        std::fs::read(folder.path().join("a.png")).expect("saved file"),
        vec![1, 2, 3]
    );
}

#[test]
fn media_open_download_folder_uses_the_saved_folder_only() {
    let _guard = MEDIA_SAVE_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let folder = tempfile::tempdir().expect("test folder");
    let dir = folder.path();
    media_save::remember("png", vec![1]);
    // Nothing saved yet: the opener is not called.
    let mut called = false;
    assert_eq!(
        media_save::open_download_folder(|_| {
            called = true;
            true
        }),
        media_save::Outcome::Failed
    );
    assert!(!called);

    assert_eq!(
        media_save::save_to_dir(dir, "a.png"),
        media_save::Outcome::Done
    );
    let mut opened = None;
    assert_eq!(
        media_save::open_download_folder(|path| {
            opened = Some(path.to_path_buf());
            true
        }),
        media_save::Outcome::Done
    );
    assert_eq!(opened.as_deref(), Some(dir));
    assert_eq!(
        media_save::open_download_folder(|_| false),
        media_save::Outcome::Failed
    );
    media_save::forget();
    assert_eq!(
        media_save::open_download_folder(|_| true),
        media_save::Outcome::Failed
    );
}

#[test]
fn media_download_drops_a_late_result_and_does_not_block() {
    use std::sync::mpsc;
    use std::time::Duration;

    let _guard = MEDIA_SAVE_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let folder = tempfile::tempdir().expect("test folder");
    let dir = folder.path().join("Downloads");

    // First the viewer gets another item, then the viewer closes.
    for viewer_open in [true, false] {
        media_save::remember("png", vec![1, 2, 3]);
        let (release, gate) = mpsc::channel::<()>();
        let (done, result) = mpsc::channel();
        let target = dir.clone();
        let caller = std::thread::current().id();
        let started = media_save::start_download(
            "photo.png",
            move || Some(target),
            move |dir, name, bytes| {
                assert_ne!(std::thread::current().id(), caller);
                gate.recv_timeout(Duration::from_secs(10))
                    .map_err(std::io::Error::other)?;
                media_save::save_file(dir, name, bytes)
            },
            move |saved| done.send(saved).expect("test waits for the result"),
        );
        assert!(started);

        // The writer still waits, and the media lock is free.
        assert!(result.try_recv().is_err());
        if viewer_open {
            media_save::remember("png", vec![4]);
        }
        release.send(()).expect("writer waits");
        let saved = result
            .recv_timeout(Duration::from_secs(10))
            .expect("save result");
        assert_eq!(media_save::finish(saved, viewer_open), None);
        assert!(media_save::saved_dir().is_none());
    }
    assert_eq!(
        std::fs::read(dir.join("photo.png")).expect("saved file"),
        vec![1, 2, 3]
    );

    // A host without a Downloads folder, then no open item.
    let job = media_save::prepare("photo.png").expect("open item");
    let saved = job.save(|| None, media_save::save_file);
    assert_eq!(
        media_save::finish(saved, true),
        Some(media_save::Outcome::NoFolder)
    );
    media_save::forget();
    assert!(!media_save::start_download(
        "photo.png",
        || None,
        media_save::save_file,
        |_| {},
    ));
}

#[test]
fn media_save_status_keys_report_every_outcome() {
    use media_save::Outcome::{Done, Failed, NoFolder};
    assert_eq!(
        media_save::status_key(&NoFolder, true),
        Some("media-no-downloads")
    );
    assert_eq!(media_save::status_key(&Done, true), Some("media-saved"));
    assert_eq!(
        media_save::status_key(&Failed, true),
        Some("media-save-failed")
    );
    assert_eq!(
        media_save::status_key(&Done, false),
        Some("media-link-copied")
    );
    assert_eq!(
        media_save::status_key(&Failed, false),
        Some("media-link-failed")
    );
}

#[test]
fn media_share_falls_back_to_the_link_without_file_share() {
    assert_eq!(media_save::share_mode(true), media_save::ShareMode::File);
    assert_eq!(media_save::share_mode(false), media_save::ShareMode::Link);
    assert!(!media_save::file_share_available());
    assert_eq!(media_save::share(""), media_save::Outcome::Failed);
}

#[test]
fn media_share_without_a_link_fails() {
    assert_eq!(media_save::share_link(""), media_save::Outcome::Failed);
}

/// Runs `apply_alias_change` with a fake read and write; returns the result
/// and the map that reached the write, if any.
fn run_alias_change_fake(
    saved: Option<HashMap<String, String>>,
    write_ok: bool,
    change: AliasChange,
) -> (
    Result<(), AliasUpdateError>,
    Option<HashMap<String, String>>,
) {
    let written = std::cell::RefCell::new(None);
    let result = upload_test_runtime().block_on(apply_alias_change(
        || async { saved },
        |aliases| {
            *written.borrow_mut() = Some(aliases);
            async move { write_ok }
        },
        change,
    ));
    (result, written.into_inner())
}

fn saved_aliases() -> HashMap<String, String> {
    HashMap::from([("hi".to_string(), "PRIVMSG $1 :hello".to_string())])
}

#[test]
fn alias_upsert_with_a_failed_read_sends_nothing() {
    let change = AliasChange::Set("bye".into(), "QUIT".into());
    let (result, written) = run_alias_change_fake(None, true, change);
    assert_eq!(result, Err(AliasUpdateError::Read));
    assert_eq!(written, None);
}

#[test]
fn alias_remove_with_a_failed_read_sends_nothing() {
    let (result, written) = run_alias_change_fake(None, true, AliasChange::Remove("hi".into()));
    assert_eq!(result, Err(AliasUpdateError::Read));
    assert_eq!(written, None);
}

#[test]
fn alias_upsert_writes_the_saved_aliases_plus_the_new_one() {
    let change = AliasChange::Set("bye".into(), "QUIT".into());
    let (result, written) = run_alias_change_fake(Some(saved_aliases()), true, change);
    assert_eq!(result, Ok(()));
    let mut expected = saved_aliases();
    expected.insert("bye".into(), "QUIT".into());
    assert_eq!(written, Some(expected));
}

#[test]
fn alias_remove_writes_the_saved_aliases_minus_one() {
    let (result, written) = run_alias_change_fake(
        Some(saved_aliases()),
        true,
        AliasChange::Remove("hi".into()),
    );
    assert_eq!(result, Ok(()));
    assert_eq!(written, Some(HashMap::new()));
}

#[test]
fn alias_write_failure_is_reported() {
    let (result, _) = run_alias_change_fake(
        Some(saved_aliases()),
        false,
        AliasChange::Remove("hi".into()),
    );
    assert_eq!(result, Err(AliasUpdateError::Write));
}

#[test]
fn alias_errors_map_to_distinct_status_kinds() {
    assert_eq!(AliasUpdateError::Read.status_kind(), "alias-read-failed");
    assert_eq!(AliasUpdateError::Write.status_kind(), "alias-save-failed");
}

fn query_history_row(id: i64) -> Value {
    serde_json::json!({
        "id": id,
        "server_time": id * 10,
        "kind": "privmsg",
        "sender": "bob",
        "body": format!("m{id}"),
    })
}

/// Rows with an ID above `after`, ascending, at most `limit` of them.
/// `overlap` moves the start back, so a page repeats rows of the page before.
fn history_page(total: i64, after: Option<i64>, limit: usize, overlap: i64) -> Vec<Value> {
    let start = (after.unwrap_or(0) - overlap).max(0) + 1;
    (start..=total).take(limit).map(query_history_row).collect()
}

fn catch_up_test(
    total: i64,
    local: i64,
    overlap: i64,
    fail_on_call: Option<usize>,
) -> (bool, Vec<Option<i64>>, Vec<i64>) {
    let key = ("net".to_string(), "bob".to_string());
    let mut state = WorkerState::new();
    let local_rows: Vec<Value> = (1..=local).map(query_history_row).collect();
    merge_query_history(&mut state, &key, &local_rows);
    let calls = std::cell::RefCell::new(Vec::new());
    let complete = upload_test_runtime().block_on(fetch_history_pages(
        Some(local),
        Some(200),
        |after| {
            let call = {
                let mut calls = calls.borrow_mut();
                calls.push(after);
                calls.len()
            };
            let page = history_page(total, after, 200, overlap);
            async move {
                if fail_on_call == Some(call) {
                    Err(())
                } else {
                    Ok(page)
                }
            }
        },
        |rows| {
            merge_query_history(&mut state, &key, rows);
            true
        },
    ));
    let ids = state.transcript.messages[&key]
        .iter()
        .filter_map(|message| message.message_id)
        .collect();
    (complete, calls.into_inner(), ids)
}

#[test]
fn query_catch_up_loads_more_than_one_page_in_order() {
    let (complete, calls, ids) = catch_up_test(650, 10, 0, None);
    assert!(complete);
    assert_eq!(calls, vec![Some(10), Some(210), Some(410), Some(610)]);
    assert_eq!(ids, (1..=650).collect::<Vec<_>>());
}

#[test]
fn query_catch_up_stops_after_a_page_that_ends_the_history() {
    let (complete, calls, _) = catch_up_test(410, 10, 0, None);
    assert!(complete);
    assert_eq!(calls, vec![Some(10), Some(210), Some(410)]);
}

#[test]
fn query_catch_up_drops_rows_repeated_across_pages() {
    let (complete, _, ids) = catch_up_test(650, 10, 5, None);
    assert!(complete);
    assert_eq!(ids, (1..=650).collect::<Vec<_>>());
}

#[test]
fn query_catch_up_failure_is_incomplete_and_keeps_the_rows_read() {
    let (complete, calls, ids) = catch_up_test(650, 10, 0, Some(2));
    assert!(!complete);
    assert_eq!(calls.len(), 2);
    // The first page arrived: a retry resumes after its last row.
    assert_eq!(ids, (1..=210).collect::<Vec<_>>());
}

fn dated_row(
    id: i64,
    (year, month, day): (i32, u32, u32),
    (hour, minute): (u32, u32),
    presence_noise: bool,
) -> RenderedMessage {
    use chrono::TimeZone as _;
    let moment = chrono::Local
        .with_ymd_and_hms(year, month, day, hour, minute, 0)
        .single()
        .expect("local time");
    RenderedMessage {
        nick: Some("alice".to_string()),
        text: format!("row {id}"),
        presence_noise,
        ..history_row(Some(id), Some(moment.timestamp_millis()))
    }
}

fn separator_positions(lines: &[ChatLine]) -> Vec<usize> {
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| !line.separator.is_empty())
        .map(|(index, _)| index)
        .collect()
}

#[test]
fn rows_of_one_local_date_have_no_separator() {
    let rows = vec![
        dated_row(1, (2026, 11, 13), (0, 0), false),
        dated_row(2, (2026, 11, 13), (12, 30), false),
        dated_row(3, (2026, 11, 13), (23, 59), false),
    ];
    let lines = chat_lines_model(&rows, false);
    assert_eq!(lines.len(), 3);
    assert!(separator_positions(&lines).is_empty());
}

#[test]
fn a_new_local_date_adds_exactly_one_separator_before_its_first_row() {
    let rows = vec![
        dated_row(1, (2026, 11, 13), (22, 0), false),
        dated_row(2, (2026, 11, 13), (23, 59), false),
        dated_row(3, (2026, 11, 14), (0, 1), false),
        dated_row(4, (2026, 11, 14), (9, 0), false),
        dated_row(5, (2026, 11, 16), (9, 0), false),
    ];
    let lines = chat_lines_model(&rows, false);
    assert_eq!(lines.len(), 7);
    assert_eq!(separator_positions(&lines), vec![2, 5]);
    assert_eq!(lines[3].reply_body.to_string(), "row 3");
    assert_eq!(lines[6].reply_body.to_string(), "row 5");
    assert_eq!(chat_display_row_count(&rows, false), lines.len());
}

#[test]
fn a_separator_is_not_a_message_row() {
    let rows = vec![
        dated_row(1, (2026, 11, 13), (22, 0), false),
        dated_row(2, (2026, 11, 14), (0, 1), false),
    ];
    let lines = chat_lines_model(&rows, true);
    let separator = &lines[1];
    assert!(!separator.separator.is_empty());
    assert!(separator.nick.is_empty());
    assert!(separator.reply_id.is_empty());
    assert!(separator.reply_body.is_empty());
    assert!(separator.timestamp.is_empty());
    assert!(separator.rename_target.is_empty());
    assert!(!separator.mention && !separator.selectable && !separator.encrypted);
    assert_eq!(
        chat_row_text(separator),
        format!("--- {} ---", separator.separator)
    );
}

#[test]
fn hidden_rows_do_not_make_an_empty_date_section() {
    use cordiale_core::isupport::CaseMapping;

    let rows = vec![
        dated_row(1, (2026, 11, 13), (22, 0), false),
        dated_row(2, (2026, 11, 14), (8, 0), true),
        dated_row(3, (2026, 11, 14), (9, 0), true),
        dated_row(4, (2026, 11, 15), (9, 0), false),
    ];
    let hidden = chat_lines_model_with_roster(&rows, false, &[], CaseMapping::Rfc1459, true);
    assert_eq!(hidden.len(), 3);
    assert_eq!(separator_positions(&hidden), vec![1]);
    assert_eq!(chat_display_row_count(&rows, true), hidden.len());
    let shown = chat_lines_model_with_roster(&rows, false, &[], CaseMapping::Rfc1459, false);
    assert_eq!(separator_positions(&shown), vec![1, 4]);
}

#[test]
fn rows_without_an_event_time_do_not_split_a_date() {
    let rows = vec![
        dated_row(1, (2026, 11, 13), (22, 0), false),
        history_row(Some(2), None),
        dated_row(3, (2026, 11, 13), (23, 0), false),
        history_row(Some(4), None),
        dated_row(5, (2026, 11, 14), (1, 0), false),
    ];
    let lines = chat_lines_model(&rows, false);
    assert_eq!(separator_positions(&lines), vec![4]);
}

#[test]
fn a_live_row_after_midnight_gets_one_separator_at_the_end() {
    let mut rows = vec![
        dated_row(1, (2026, 11, 13), (23, 58), false),
        dated_row(2, (2026, 11, 13), (23, 59), false),
    ];
    let same_day = dated_row(3, (2026, 11, 13), (23, 59), false);
    assert!(separator_label_before(&rows, &same_day, false).is_none());
    let next_day = dated_row(4, (2026, 11, 14), (0, 0), false);
    assert!(separator_label_before(&rows, &next_day, false).is_some());
    // The same rows built whole give the same single separator.
    rows.push(next_day);
    let lines = chat_lines_model(&rows, false);
    assert_eq!(separator_positions(&lines), vec![2]);
    assert_eq!(chat_display_row_count(&rows, false), lines.len());
}

#[test]
fn a_live_row_looks_past_hidden_rows_for_the_date_above() {
    let rows = vec![
        dated_row(1, (2026, 11, 13), (23, 58), false),
        dated_row(2, (2026, 11, 14), (0, 5), true),
    ];
    let next = dated_row(3, (2026, 11, 14), (0, 6), false);
    // The hidden row does not count: the date above is the 13th.
    assert!(separator_label_before(&rows, &next, true).is_some());
    // Shown, the row above is on the 14th already.
    assert!(separator_label_before(&rows, &next, false).is_none());
}

#[test]
fn an_older_page_keeps_one_separator_at_the_page_boundary() {
    let newer = vec![
        dated_row(10, (2026, 11, 14), (8, 0), false),
        dated_row(11, (2026, 11, 14), (9, 0), false),
    ];
    let before = chat_lines_model(&newer, false);
    assert!(separator_positions(&before).is_empty());

    let mut combined = vec![
        dated_row(8, (2026, 11, 13), (21, 0), false),
        dated_row(9, (2026, 11, 13), (22, 0), false),
    ];
    combined.extend(newer.clone());
    let after = chat_lines_model(&combined, false);
    assert_eq!(after.len(), 5);
    assert_eq!(separator_positions(&after), vec![2]);

    // The pane gained the page and the separator: the reader's top row moves
    // down by all of them.
    let added = after.len() - before.len();
    assert_eq!(added, 3);
    let anchor = prepend_scroll_anchor(-100.0, 1000.0, before.len(), added).unwrap();
    assert_eq!(anchor.row, added);
}

#[test]
fn admin_fetch_keeps_a_failed_request_apart_from_an_empty_answer() {
    let mut failed = Vec::new();
    let empty: Result<Vec<u8>, &str> = Ok(Vec::new());
    assert_eq!(
        crate::admin_handlers::settle_admin_fetch("users", empty, &mut failed),
        Some(Vec::new())
    );
    assert!(failed.is_empty());
    let broken: Result<Vec<u8>, &str> = Err("network down");
    assert_eq!(
        crate::admin_handlers::settle_admin_fetch("sessions", broken, &mut failed),
        None
    );
    assert_eq!(failed, vec!["sessions"]);
}

#[test]
fn admin_refresh_error_text_names_each_failed_section() {
    assert_eq!(crate::admin_handlers::admin_refresh_error_text(&[]), "");
    assert_eq!(
        crate::admin_handlers::admin_refresh_error_text(&["users", "networks"]),
        "users, networks"
    );
}

#[test]
fn a_failed_playlist_keeps_its_reason_for_the_player_bar() {
    let mut tuned = TunedRadio {
        key: String::new(),
        title: "link".to_string(),
        source: None,
        track: None,
        stream_title: None,
        status: "connecting",
        error: String::new(),
        upload: true,
    };
    mark_radio_failed(&mut tuned, "the playlist is too large".to_string());
    assert_eq!(tuned.status, "failed");
    assert_eq!(tuned.error, "the playlist is too large");
}

/// A station that plays a track, with a feed poll that never ends.
fn radio_on_air() -> (RadioState, tokio::task::AbortHandle) {
    let poll = tokio::spawn(std::future::pending::<()>());
    let abort = poll.abort_handle();
    let mut radio = RadioState {
        tuned: Some(TunedRadio {
            key: "kohina".to_string(),
            title: "Kohina".to_string(),
            source: None,
            track: None,
            stream_title: None,
            status: "connecting",
            error: String::new(),
            upload: false,
        }),
        poll: Some(poll),
        ..RadioState::default()
    };
    assert!(radio.apply_event(0, player::PlayerEvent::Playing));
    assert!(radio.apply_event(0, player::PlayerEvent::Title("Band - Song".to_string())));
    assert!(radio.apply_track(0, Some(radio_track())));
    (radio, abort)
}

fn radio_track() -> cordiale_core::radio::Track {
    cordiale_core::radio::Track {
        artist: None,
        title: "Commando".to_string(),
    }
}

/// The playback is over: no poll, no track, and late replies change nothing.
async fn assert_radio_over(radio: &mut RadioState, poll: &tokio::task::AbortHandle) {
    tokio::task::yield_now().await;
    assert!(poll.is_finished());
    assert!(radio.poll.is_none());

    assert!(!radio.apply_track(0, Some(radio_track())));
    assert!(!radio.apply_event(0, player::PlayerEvent::Playing));
    assert!(!radio.apply_event(0, player::PlayerEvent::Title("late".to_string())));
    let tuned = radio
        .tuned
        .as_ref()
        .expect("the player bar keeps the station");
    assert!(tuned.track.is_none());
    assert!(tuned.stream_title.is_none());
    assert_eq!(
        now_playing_text(
            &radio.now_playing().unwrap_or_default(),
            std::time::Instant::now()
        ),
        Err(("np-idle", String::new()))
    );
}

#[tokio::test]
async fn a_playing_station_keeps_its_feed_and_track() {
    let (radio, poll) = radio_on_air();
    tokio::task::yield_now().await;
    assert!(!poll.is_finished());
    assert_eq!(
        now_playing_text(
            &radio.now_playing().expect("on air"),
            std::time::Instant::now()
        )
        .as_deref(),
        Ok("is now playing: Commando [Kohina]")
    );
}

#[tokio::test]
async fn an_ended_station_stops_the_feed_and_forgets_the_track() {
    let (mut radio, poll) = radio_on_air();
    assert!(radio.apply_event(0, player::PlayerEvent::Ended));
    assert_radio_over(&mut radio, &poll).await;
    assert_eq!(
        radio.tuned.as_ref().map(|tuned| tuned.status),
        Some("ended")
    );
}

#[tokio::test]
async fn a_failed_station_stops_the_feed_and_keeps_the_first_reason() {
    let (mut radio, poll) = radio_on_air();
    assert!(radio.apply_event(0, player::PlayerEvent::Failed("HTTP 404".to_string())));
    assert_radio_over(&mut radio, &poll).await;
    assert!(!radio.apply_event(0, player::PlayerEvent::Failed("no format".to_string())));
    assert!(!radio.apply_event(0, player::PlayerEvent::Ended));
    let tuned = radio.tuned.as_ref().expect("station");
    assert_eq!(tuned.status, "failed");
    assert_eq!(tuned.error, "HTTP 404");
}

#[test]
fn the_identity_panel_shows_the_key_with_its_network_and_account() {
    let panel = identity_panel("libera", "alice", Some("PublicKeyOne".to_string()));
    assert_eq!(panel.state, "key");
    assert_eq!(panel.network, "libera");
    assert_eq!(panel.account, "alice");
    // The copy action sends this text, so the copy is the key on screen.
    assert_eq!(panel.key, "PublicKeyOne");
}

#[test]
fn the_identity_panel_without_a_key_is_empty() {
    let panel = identity_panel("libera", "alice", None);
    assert_eq!(panel.state, "none");
    assert!(panel.key.is_empty());
    assert_eq!(panel.network, "libera");
}

#[test]
fn each_network_has_its_own_identity_panel() {
    let first = identity_panel("libera", "alice", Some("KeyOne".to_string()));
    let second = identity_panel("oftc", "alice", Some("KeyTwo".to_string()));
    let third = identity_panel("rizon", "alice", None);
    assert_eq!(first.network, "libera");
    assert_eq!(first.key, "KeyOne");
    assert_eq!(second.network, "oftc");
    assert_eq!(second.key, "KeyTwo");
    assert_eq!(third.state, "none");
}

#[test]
fn opening_the_identity_page_without_an_engine_makes_nothing() {
    let mut state = peer_link_state(&[]);
    let ui = slint::Weak::<AppWindow>::default();
    show_e2e_identity(&mut state, &ui, "libera".to_string(), String::new());
    // No client and no account: the page has no engine to read and the call
    // opens no engine, so no key or file is made.
    assert!(state.e2e.engine_mut("libera").is_none());
}

#[test]
fn the_session_id_changes_with_the_account_and_the_server() {
    let first = identity_session_id(Some("https://one.example"), Some("alice"));
    let other_account = identity_session_id(Some("https://one.example"), Some("bob"));
    let other_server = identity_session_id(Some("https://two.example"), Some("alice"));
    assert_ne!(first, other_account);
    assert_ne!(first, other_server);
    assert_eq!(
        first,
        identity_session_id(Some("https://one.example"), Some("alice"))
    );
}

#[test]
fn no_session_gives_an_empty_id_that_matches_nothing() {
    // After a disconnect there is no client or account.
    assert!(identity_session_id(None, Some("alice")).is_empty());
    assert!(identity_session_id(Some("https://one.example"), None).is_empty());
    assert!(!identity_reply_applies("", ""));
    let old = identity_session_id(Some("https://one.example"), Some("alice"));
    assert!(!identity_reply_applies(&old, ""));
}

#[test]
fn a_late_identity_reply_from_an_old_session_is_refused() {
    let old = identity_session_id(Some("https://one.example"), Some("alice"));
    let new_account = identity_session_id(Some("https://one.example"), Some("bob"));
    let new_server = identity_session_id(Some("https://two.example"), Some("alice"));
    assert!(identity_reply_applies(&old, &old));
    assert!(!identity_reply_applies(&old, &new_account));
    assert!(!identity_reply_applies(&old, &new_server));
}

#[test]
fn the_worker_session_id_follows_the_connection_state() {
    let mut state = peer_link_state(&[]);
    assert!(current_identity_session(&state).is_empty());
    state.conn.client = Some(GrappaClient::new("https://one.example".to_string()));
    state.conn.identifier = Some("alice".to_string());
    let first = current_identity_session(&state);
    assert!(!first.is_empty());
    // A request made in the first session does not apply to another account.
    state.conn.identifier = Some("bob".to_string());
    assert!(!identity_reply_applies(
        &first,
        &current_identity_session(&state)
    ));
    // A disconnect clears the connection: nothing applies.
    state.conn.client = None;
    state.conn.identifier = None;
    assert!(!identity_reply_applies(
        &first,
        &current_identity_session(&state)
    ));
}

fn history_key(network: &str, channel: &str) -> (String, String) {
    (network.to_string(), channel.to_string())
}

#[test]
fn input_history_recalls_older_entries_and_stops_at_the_oldest() {
    let mut history = input_history::InputHistory::default();
    let key = history_key("libera", "#rust");
    history.record(&key, "one");
    history.record(&key, "two");
    assert_eq!(history.navigate(&key, true, "").as_deref(), Some("two"));
    assert_eq!(history.navigate(&key, true, "two").as_deref(), Some("one"));
    assert_eq!(history.navigate(&key, true, "one"), None);
    assert_eq!(history.navigate(&key, true, "one"), None);
}

#[test]
fn input_history_down_restores_the_unsent_draft() {
    let mut history = input_history::InputHistory::default();
    let key = history_key("libera", "#rust");
    history.record(&key, "one");
    history.record(&key, "two");
    assert_eq!(
        history.navigate(&key, true, "half typed").as_deref(),
        Some("two")
    );
    assert_eq!(history.navigate(&key, true, "two").as_deref(), Some("one"));
    assert_eq!(history.navigate(&key, false, "one").as_deref(), Some("two"));
    assert_eq!(
        history.navigate(&key, false, "two").as_deref(),
        Some("half typed")
    );
    assert_eq!(history.navigate(&key, false, "half typed"), None);
}

#[test]
fn input_history_keeps_sixteen_entries_and_ignores_empty_input() {
    let mut history = input_history::InputHistory::default();
    let key = history_key("libera", "#rust");
    history.record(&key, "");
    history.record(&key, "   ");
    assert_eq!(history.navigate(&key, true, ""), None);
    for index in 0..17 {
        history.record(&key, &format!("entry {index}"));
    }
    let mut seen = Vec::new();
    let mut current = String::new();
    while let Some(text) = history.navigate(&key, true, &current) {
        seen.push(text.clone());
        current = text;
    }
    assert_eq!(input_history::INPUT_HISTORY_LIMIT, 16);
    assert_eq!(seen.len(), 16);
    assert_eq!(seen.first().map(String::as_str), Some("entry 16"));
    // The seventeenth entry removed the oldest one.
    assert_eq!(seen.last().map(String::as_str), Some("entry 1"));
}

/// A history file path in a new folder. The folder is removed when the first
/// value is dropped.
fn history_store_path(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::Builder::new()
        .prefix(&format!("cordiale-ui-input-history-{name}-"))
        .tempdir()
        .expect("test folder");
    let path = dir.path().join("input_history.json");
    (dir, path)
}

fn history_writer(
    path: &std::path::Path,
) -> cordiale_core::input_history_store::InputHistoryWriter {
    cordiale_core::input_history_store::InputHistoryWriter::new(
        cordiale_core::input_history_store::InputHistoryStore::at(path.to_path_buf()),
    )
}

fn persistent_history(path: &std::path::Path, account: &str) -> input_history::InputHistory {
    let mut history = input_history::InputHistory::with_writer(history_writer(path));
    history.bind_account(account);
    history
}

#[test]
fn input_history_is_recalled_after_a_restart_with_the_draft() {
    let (_dir, path) = history_store_path("restart");
    let key = history_key("libera", "#rust");
    let mut history = persistent_history(&path, "server\u{0}alice");
    history.record(&key, "one");
    history.record(&key, "two");
    history.flush();
    drop(history);

    let mut history = persistent_history(&path, "server\u{0}alice");
    assert_eq!(
        history.navigate(&key, true, "half typed").as_deref(),
        Some("two")
    );
    assert_eq!(history.navigate(&key, true, "two").as_deref(), Some("one"));
    assert_eq!(history.navigate(&key, false, "one").as_deref(), Some("two"));
    assert_eq!(
        history.navigate(&key, false, "two").as_deref(),
        Some("half typed")
    );
}

#[test]
fn saved_input_history_keeps_sixteen_entries() {
    let (_dir, path) = history_store_path("limit");
    let key = history_key("libera", "#rust");
    let mut history = persistent_history(&path, "account");
    for index in 0..17 {
        history.record(&key, &format!("entry {index}"));
    }
    history.flush();
    drop(history);
    let store = cordiale_core::input_history_store::InputHistoryStore::at(path);
    let saved = store.entries("account", "libera", "#rust").unwrap();
    assert_eq!(saved.len(), 16);
    assert_eq!(saved.first().map(String::as_str), Some("entry 1"));
    assert_eq!(saved.last().map(String::as_str), Some("entry 16"));
}

#[test]
fn saved_input_history_is_separate_for_account_network_and_channel() {
    let (_dir, path) = history_store_path("separate");
    let key = history_key("libera", "#rust");
    let mut history = persistent_history(&path, "account-a");
    history.record(&key, "mine");
    history.flush();
    drop(history);

    let mut other_account = persistent_history(&path, "account-b");
    assert_eq!(other_account.navigate(&key, true, ""), None);
    assert_eq!(
        other_account.navigate(&history_key("oftc", "#rust"), true, ""),
        None
    );
    let mut same_account = persistent_history(&path, "account-a");
    assert_eq!(
        same_account.navigate(&history_key("libera", "#go"), true, ""),
        None
    );
    assert_eq!(
        same_account.navigate(&key, true, "").as_deref(),
        Some("mine")
    );
}

#[test]
fn input_history_does_not_save_secret_commands() {
    let (_dir, path) = history_store_path("secret");
    let key = history_key("libera", "#rust");
    let mut history = persistent_history(&path, "account");
    history.record(&key, "/msg NickServ identify swordfish");
    history.record(&key, "/ns register swordfish mail@example.org");
    history.record(&key, "/oper admin swordfish");
    history.record(&key, "/e2e join swordfish");
    history.record(&key, "/e2e code swordfish");
    history.record(&key, "/join #rust swordfish");
    history.record(&key, "hello");
    history.flush();
    assert!(!std::fs::read_to_string(&path)
        .unwrap()
        .contains("swordfish"));
    drop(history);
    let mut history = persistent_history(&path, "account");
    assert_eq!(history.navigate(&key, true, "").as_deref(), Some("hello"));
    assert_eq!(history.navigate(&key, true, "hello"), None);
}

#[test]
fn input_history_keeps_raw_commands_in_memory_only() {
    let (_dir, path) = history_store_path("raw");
    let key = history_key("libera", "#rust");
    let raw = [
        "/raw JOIN #room fake-key",
        "  /QUOTE   MODE #room +k fake-key",
        "/quote PRIVMSG NickServ :IDENTIFY fake-password",
    ];
    let mut history = persistent_history(&path, "account");
    history.record(&key, "//raw is text");
    for line in raw {
        history.record(&key, line);
    }
    history.flush();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("fake-key"));
    assert!(!text.contains("fake-password"));
    // The session still recalls the raw commands.
    let mut current = String::new();
    for line in raw.iter().rev() {
        current = history.navigate(&key, true, &current).unwrap();
        assert_eq!(current, *line);
    }

    // The end of the session drops them.
    history.clear();
    history.bind_account("account");
    assert_eq!(
        history.navigate(&key, true, "").as_deref(),
        Some("//raw is text")
    );
    assert_eq!(history.navigate(&key, true, "//raw is text"), None);
    drop(history);

    let mut history = persistent_history(&path, "account");
    assert_eq!(
        history.navigate(&key, true, "").as_deref(),
        Some("//raw is text")
    );
    assert_eq!(history.navigate(&key, true, "//raw is text"), None);
}

#[test]
fn input_history_removes_old_raw_commands_from_the_file_at_start() {
    let (_dir, path) = history_store_path("old-raw");
    let store = cordiale_core::input_history_store::InputHistoryStore::at(path.clone());
    let list = |account: &str, entries: &[&str]| cordiale_core::input_history_store::StoredList {
        account: account.to_string(),
        network: "libera".to_string(),
        channel: "#rust".to_string(),
        entries: entries.iter().map(|entry| entry.to_string()).collect(),
    };
    store
        .save(&[
            list("account-a", &["one", "/raw JOIN #room fake-key"]),
            list("account-b", &["theirs"]),
        ])
        .unwrap();
    let writer = input_history::open_writer(store);
    assert!(!std::fs::read_to_string(&path).unwrap().contains("fake-key"));
    assert_eq!(
        writer.load().unwrap(),
        [list("account-a", &["one"]), list("account-b", &["theirs"])]
    );
}

#[test]
fn sign_out_removes_the_saved_history_of_the_account_only() {
    let (_dir, path) = history_store_path("sign-out");
    let key = history_key("libera", "#rust");
    let mut first = persistent_history(&path, "account-a");
    first.record(&key, "mine");
    first.bind_account("account-b");
    first.record(&key, "theirs");
    first.sign_out("account-a");
    first.flush();
    assert!(!std::fs::read_to_string(&path).unwrap().contains("mine"));
    drop(first);

    let mut again = persistent_history(&path, "account-a");
    assert_eq!(again.navigate(&key, true, ""), None);
    let mut other = persistent_history(&path, "account-b");
    assert_eq!(other.navigate(&key, true, "").as_deref(), Some("theirs"));
    other.sign_out("account-b");
    other.flush();
    assert!(!path.exists());
}

#[test]
fn sign_out_keeps_the_history_of_the_next_account_in_the_same_run() {
    let (_dir, path) = history_store_path("next-account");
    let key = history_key("libera", "#rust");
    let mut setup = persistent_history(&path, "account-a");
    setup.record(&key, "mine");
    setup.bind_account("account-b");
    setup.record(&key, "one");
    setup.record(&key, "two");
    setup.flush();
    drop(setup);

    // The same steps as the sign-out handler, then the next sign-in.
    let mut history = persistent_history(&path, "account-a");
    history.sign_out("account-a");
    history.clear();
    history.bind_account("account-b");
    assert_eq!(history.navigate(&key, true, "").as_deref(), Some("two"));
    history.record(&key, "three");
    history.flush();

    let store = cordiale_core::input_history_store::InputHistoryStore::at(path);
    assert_eq!(
        store.entries("account-b", "libera", "#rust").unwrap(),
        ["one", "two", "three"]
    );
    assert!(store
        .entries("account-a", "libera", "#rust")
        .unwrap()
        .is_empty());
}

#[test]
fn a_failed_history_read_does_not_replace_the_saved_lists() {
    let (_dir, path) = history_store_path("read-error");
    let aside = path.with_file_name("saved.json");
    let key = history_key("libera", "#rust");
    let mut setup = persistent_history(&path, "account-a");
    setup.record(&key, "one");
    setup.bind_account("account-b");
    setup.record(&key, "theirs");
    setup.flush();
    drop(setup);
    let bytes = std::fs::read(&path).unwrap();

    // A folder at the path of the file makes every read fail.
    std::fs::rename(&path, &aside).unwrap();
    std::fs::create_dir(&path).unwrap();
    let mut history = persistent_history(&path, "account-a");
    let mut console = ServiceCommandHistory::default();
    console.open_with(history_writer(&path), "account-a", "libera", "NickServ");
    history.record(&key, "two");
    history.sign_out("account-c");
    // The writer tries the removal while the read still fails.
    history.flush();
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&aside, &path).unwrap();
    console.record("info alice");
    assert_eq!(std::fs::read(&path).unwrap(), bytes);

    // The next read succeeds: the saved entries stay before the new ones.
    history.record(&key, "three");
    history.flush();
    let store = cordiale_core::input_history_store::InputHistoryStore::at(path);
    assert_eq!(
        store.entries("account-a", "libera", "#rust").unwrap(),
        ["one", "two", "three"]
    );
    assert_eq!(
        store.entries("account-b", "libera", "#rust").unwrap(),
        ["theirs"]
    );
}

#[test]
fn input_history_is_separate_for_each_network_and_channel() {
    let mut history = input_history::InputHistory::default();
    let first = history_key("libera", "#rust");
    history.record(&first, "hello");
    assert_eq!(
        history.navigate(&history_key("libera", "#go"), true, ""),
        None
    );
    assert_eq!(
        history.navigate(&history_key("oftc", "#rust"), true, ""),
        None
    );
    assert_eq!(history.navigate(&first, true, "").as_deref(), Some("hello"));
}

#[test]
fn input_history_editing_a_recalled_entry_leaves_navigation() {
    let mut history = input_history::InputHistory::default();
    let key = history_key("libera", "#rust");
    history.record(&key, "one");
    history.record(&key, "two");
    assert_eq!(history.navigate(&key, true, "").as_deref(), Some("two"));
    // The user edits "two": the edit becomes the draft and the next Up
    // starts again from the newest entry.
    assert_eq!(
        history.navigate(&key, true, "two edited").as_deref(),
        Some("two")
    );
    assert_eq!(
        history.navigate(&key, false, "two").as_deref(),
        Some("two edited")
    );
    // The stored entries are unchanged.
    assert_eq!(history.navigate(&key, true, "").as_deref(), Some("two"));
    assert_eq!(history.navigate(&key, true, "two").as_deref(), Some("one"));
}

#[test]
fn recalled_draft_keeps_the_pending_reply_and_stays_in_its_window() {
    let mut state = WorkerState::new();
    let first = history_key("libera", "#rust");
    let second = history_key("libera", "#go");
    let log = reply_presence::PresenceLog::default();
    let casemapping = cordiale_core::isupport::CaseMapping::Rfc1459;
    let (quote, context) =
        reply_presence::new_reply(&log, &[], casemapping, "alice", "hello", None).unwrap();
    state.transcript.reply_contexts.insert(
        first.clone(),
        context.expect("a channel reply has a context"),
    );
    state
        .transcript
        .drafts
        .insert(second.clone(), "other".into());
    state.windows.current_channel = Some(second.clone());

    reply_presence::store_recalled_draft(&mut state, first.clone(), "older entry".into());
    assert!(state.transcript.reply_contexts.contains_key(&first));
    assert_eq!(
        state.transcript.drafts.get(&first).map(String::as_str),
        Some("older entry")
    );
    // The other window keeps its own draft.
    assert_eq!(
        state.transcript.drafts.get(&second).map(String::as_str),
        Some("other")
    );

    reply_presence::store_recalled_draft(&mut state, first.clone(), quote.clone());
    assert!(state.transcript.reply_contexts.contains_key(&first));
    assert_eq!(
        state.transcript.drafts.get(&first).map(String::as_str),
        Some(quote.as_str())
    );
    reply_presence::store_recalled_draft(&mut state, first.clone(), String::new());
    assert!(!state.transcript.drafts.contains_key(&first));
}

#[test]
fn input_history_clear_drops_every_channel() {
    let mut history = input_history::InputHistory::default();
    let first = history_key("libera", "#rust");
    let second = history_key("oftc", "#go");
    history.record(&first, "secret");
    history.record(&second, "other");
    history.clear();
    assert_eq!(history.navigate(&first, true, ""), None);
    assert_eq!(history.navigate(&second, true, ""), None);
}

#[test]
fn input_history_key_is_only_for_joined_channels() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.set_window_source_network("libera".into());
    ui.set_window_source_target("#Rust".into());
    assert_eq!(input_history_key(&ui), None);
    ui.set_current_window_is_joined(true);
    assert!(input_history_key(&ui).is_some());
    ui.set_current_query(true);
    assert_eq!(input_history_key(&ui), None);
    ui.set_current_query(false);
    ui.set_current_server_window(true);
    assert_eq!(input_history_key(&ui), None);
}

#[test]
fn radio_and_admin_settings_keep_controls_at_the_top_in_tall_windows() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.set_theme("dark".into());
    ui.set_screen("settings".into());
    ui.show().unwrap();
    ui.set_is_admin(true);
    for (section, admin_section) in [("radio", "sessions"), ("admin", "e2e-identity")] {
        ui.set_settings_section(section.into());
        ui.set_admin_section(admin_section.into());
        let top_rows = |height: f32| {
            ui.window().set_size(slint::LogicalSize::new(900., height));
            let snapshot = ui.window().take_snapshot().unwrap();
            let row_bytes = snapshot.width() as usize * 4;
            snapshot.as_bytes()[..row_bytes * 150].to_vec()
        };
        let normal = top_rows(600.);
        let tall = top_rows(1400.);
        assert!(
            normal == tall,
            "{section}: the top of the panel changes with the window height"
        );
    }
}

#[test]
fn trim_outer_line_breaks_removes_only_the_end_breaks() {
    let white = (255, 255, 255);
    let mut runs = vec![
        ("\n".to_string(), white, false),
        ("one\n\ntwo".to_string(), white, false),
        ("\n\n".to_string(), white, false),
    ];
    trim_outer_line_breaks(&mut runs);
    assert_eq!(visible_body_text(&runs), "one\n\ntwo");

    let mut only_breaks = vec![("\n\n".to_string(), white, false)];
    trim_outer_line_breaks(&mut only_breaks);
    assert!(only_breaks.is_empty());
}

#[test]
fn trim_outer_line_breaks_removes_blank_lines_with_spaces() {
    let white = (255, 255, 255);
    let mut runs = vec![
        (" \n\t\n".to_string(), white, false),
        ("  one\n \n two".to_string(), white, false),
        (" \n  \n".to_string(), white, false),
        ("  ".to_string(), white, false),
    ];
    trim_outer_line_breaks(&mut runs);
    assert_eq!(visible_body_text(&runs), "  one\n \n two");

    // Spaces with no line break stay: they are not a blank line.
    let mut spaced = vec![("one two  ".to_string(), white, false)];
    trim_outer_line_breaks(&mut spaced);
    assert_eq!(visible_body_text(&spaced), "one two  ");
}

#[test]
fn layout_break_characters_never_add_a_line_to_a_row() {
    assert_eq!(
        flatten_layout_breaks("a\u{b}b\u{c}c\u{85}d\u{2028}e\u{2029}f"),
        "a b c d e f"
    );
    assert_eq!(flatten_layout_breaks("one\ntwo"), "one\ntwo");
    let chat_row = |text: &str| {
        chat_line_from_message(
            &render_message(
                &serde_json::json!({"kind": "privmsg", "sender": "alice", "body": text, "id": 1}),
                None,
            ),
            true,
            "",
        )
    };
    let plain = chat_row("one\u{2028}\u{2029}two");
    assert!(plain.selectable);
    assert_eq!(plain.selectable_body.as_str(), "one  two");
    let linked = chat_row("one\u{2029}https://example.org/a");
    assert_eq!(linked.overlay_body.as_str(), "one 🌐 https://example.org/a");
}

#[test]
fn rows_of_one_date_are_one_row_each_with_no_empty_row() {
    let rows = vec![
        dated_row(1, (2026, 11, 16), (9, 0), false),
        dated_row(2, (2026, 11, 16), (9, 1), false),
        dated_row(3, (2026, 11, 16), (9, 2), false),
    ];
    let lines = chat_lines_model(&rows, true);
    assert_eq!(lines.len(), rows.len());
    for (line, row) in lines.iter().zip(&rows) {
        assert!(line.separator.is_empty());
        assert_eq!(line.reply_body.as_str(), row.text);
        assert!(!line.selectable_body.is_empty() || !line.overlay_body.is_empty());
    }
}

#[test]
fn selectable_body_text_keeps_only_plain_single_style_rows() {
    let white = (255, 255, 255);
    let red = (255, 0, 0);
    let plain = vec![("Caff\u{e8} \u{1f642}".to_string(), white, false)];
    assert_eq!(
        selectable_body_text(&plain).as_deref(),
        Some("Caff\u{e8} \u{1f642}")
    );
    let two_colors = vec![
        ("a".to_string(), white, false),
        ("b".to_string(), red, false),
    ];
    assert_eq!(selectable_body_text(&two_colors), None);
    let mixed_bold = vec![
        ("a".to_string(), white, true),
        ("b".to_string(), white, false),
    ];
    assert_eq!(selectable_body_text(&mixed_bold), None);
    let link = vec![("see https://example.org/a".to_string(), white, false)];
    assert_eq!(selectable_body_text(&link), None);
    // A link split by a format code is still a link in the visible text.
    let split = vec![
        ("https://exa".to_string(), white, false),
        ("mple.org/a".to_string(), white, false),
    ];
    assert_eq!(selectable_body_text(&split), None);
    assert_eq!(selectable_body_text(&[]), None);
}

#[test]
fn selectable_body_shows_a_line_break_as_a_space_so_the_row_stays_one_height() {
    let white = (255, 255, 255);
    let wrapped = vec![("one\r\ntwo\nthree".to_string(), white, false)];
    assert_eq!(
        selectable_body_text(&wrapped).as_deref(),
        Some("one  two three")
    );
    let line = chat_line_from_message(
        &render_message(
            &serde_json::json!({"kind": "privmsg", "sender": "alice", "body": "one\ntwo", "id": 1}),
            None,
        ),
        true,
        "",
    );
    assert!(line.selectable);
    assert_eq!(line.selectable_body.as_str(), "one two");
}

#[test]
fn rows_with_links_or_styles_get_a_selection_overlay() {
    let chat_row = |text: &str| {
        chat_line_from_message(
            &render_message(
                &serde_json::json!({"kind": "privmsg", "sender": "alice", "body": text, "id": 1}),
                None,
            ),
            true,
            "",
        )
    };
    // A plain row uses the text input itself, so it has no overlay.
    let plain = chat_row("Caff\u{e8} \u{1f642}");
    assert!(plain.selectable);
    assert_eq!(plain.overlay_body.as_str(), "");
    // A link keeps its styled text and gets the visible text as overlay.
    let link = chat_row("see https://example.org/a now");
    assert!(!link.selectable);
    assert_eq!(
        link.overlay_body.as_str(),
        "see 🌐 https://example.org/a now"
    );
    // Colors never enter the overlay text.
    let colored = chat_row("\x034red\x03 caff\u{e8}");
    assert!(!colored.selectable);
    assert_eq!(colored.overlay_body.as_str(), "red caff\u{e8}");
    // Mixed weights have different glyph widths in one text input: the row
    // shows plain weight and is selectable in place, without bold markup.
    let mixed = chat_row("\x02bold\x02 normal");
    assert!(mixed.selectable);
    assert_eq!(mixed.selectable_body.as_str(), "bold normal");
    assert!(!mixed.body_bold);
    let mixed_link = chat_row("\x02bold\x02 see https://example.org/a");
    assert_eq!(
        mixed_link.overlay_body.as_str(),
        "bold see 🌐 https://example.org/a"
    );
    assert!(!mixed_link.body_bold);
    // A link row without a sender has no row menu: it keeps its bold runs.
    let mixed_notice = chat_line_from_message(
        &render_message(
            &serde_json::json!({"kind": "server_event", "body": "\x02bold\x02 https://example.org/a", "id": 3}),
            None,
        ),
        true,
        "",
    );
    assert_eq!(mixed_notice.overlay_body.as_str(), "");
    // One weight for the whole row keeps the overlay, with that weight.
    let bold_link = chat_row("\x02see https://example.org/a\x02");
    assert_eq!(
        bold_link.overlay_body.as_str(),
        "see 🌐 https://example.org/a"
    );
    assert!(bold_link.body_bold);
    // The styled text shows a line break as a space: the overlay does the same.
    let broken = chat_row("see https://example.org/a\nnext");
    assert_eq!(
        broken.overlay_body.as_str(),
        "see 🌐 https://example.org/a next"
    );
    // A link row without a sender has no menu to open the link: no overlay.
    let notice = chat_line_from_message(
        &render_message(
            &serde_json::json!({"kind": "server_event", "body": "see https://example.org/a", "id": 2}),
            None,
        ),
        true,
        "",
    );
    assert_eq!(notice.nick.as_str(), "");
    assert_eq!(notice.overlay_body.as_str(), "");
}

#[test]
fn chat_row_icons_stay_outside_links_and_match_the_overlay() {
    let chat_row = |text: &str| {
        chat_line_from_message(
            &render_message(
                &serde_json::json!({"kind": "privmsg", "sender": "alice", "body": text, "id": 1}),
                None,
            ),
            true,
            "",
        )
    };
    let line =
        chat_row("a https://e.org/p.PNG?x=1#f, (https://e.org/v.mp4) 📸 https://e.org/u.png");
    let overlay = line.overlay_body.to_string();
    assert_eq!(
        overlay,
        "a 📸 https://e.org/p.PNG?x=1#f, 🎬 (https://e.org/v.mp4) 📸 https://e.org/u.png"
    );
    // The reply text keeps the original message.
    assert!(line
        .reply_body
        .as_str()
        .starts_with("a https://e.org/p.PNG"));
    // The same links in the same order, and the cursor finds each of them
    // only inside the URL, not on the icon.
    assert_eq!(
        all_links(&overlay),
        [
            "https://e.org/p.PNG?x=1#f",
            "https://e.org/v.mp4",
            "https://e.org/u.png"
        ]
    );
    let icon = overlay.find('📸').unwrap();
    assert_eq!(
        link_at_offset(&overlay, i32::try_from(icon + 1).unwrap()),
        ""
    );
    let url = overlay.find("https://e.org/p.PNG").unwrap();
    assert_eq!(
        link_at_offset(&overlay, i32::try_from(url + 5).unwrap()),
        "https://e.org/p.PNG?x=1#f"
    );
    // The markup shows the same icons as plain text, outside the link.
    let mut runs = vec![("see https://e.org/a.mp3".to_string(), (0, 0, 0), false)];
    add_link_icons(&mut runs);
    assert_eq!(visible_body_text(&runs), "see 🎵 https://e.org/a.mp3");
    let markdown = message_markdown(&runs, false);
    let icon_at = markdown.find('🎵').unwrap();
    assert!(icon_at < markdown.find("[https").unwrap(), "{markdown}");
}

#[test]
fn chat_row_icons_ignore_format_codes_inside_links() {
    let overlay = |text: &str| {
        chat_line_from_message(
            &render_message(
                &serde_json::json!({"kind": "privmsg", "sender": "alice", "body": text, "id": 1}),
                None,
            ),
            true,
            "",
        )
        .overlay_body
        .to_string()
    };
    // A format code inside the URL does not split it.
    let split = overlay("\x02https://exa\x02mple.org/a\x02");
    assert_eq!(split, "🌐 https://example.org/a");
    assert_eq!(nth_link(&split, 0), "https://example.org/a");
    let split = overlay("https://exa\x0304mple.org/a\x03 x");
    assert_eq!(split, "🌐 https://example.org/a x");
    assert_eq!(all_links(&split), ["https://example.org/a"]);
    // A marker in another color run still counts.
    assert_eq!(
        overlay("\x0304📸\x03 https://e.org/a.png"),
        "📸 https://e.org/a.png"
    );
    // Wrapping punctuation in its own run stays before the URL.
    assert_eq!(
        overlay("see \x0304(\x03https://e.org/a.mp3)"),
        "see 🎵 (https://e.org/a.mp3)"
    );
    // The icon takes the run of the word: a colored URL after plain text.
    assert_eq!(
        overlay("see \x0304https://e.org/a.png\x03"),
        "see 📸 https://e.org/a.png"
    );
}

#[test]
fn all_links_returns_every_link_in_order() {
    let text = "a https://example.org/a b https://example.org/b c https://example.org/c \
                d https://example.org/d e https://example.org/e";
    let links = all_links(text);
    assert_eq!(links.len(), 5);
    assert_eq!(links[0], "https://example.org/a");
    assert_eq!(links[4], "https://example.org/e");
    assert!(all_links("no link here").is_empty());
}

#[test]
fn nth_link_returns_the_links_in_order() {
    let text = "see https://example.org/a and www.example.org/x now";
    assert_eq!(nth_link(text, 0), "https://example.org/a");
    assert_eq!(nth_link(text, 1), "https://www.example.org/x");
    assert_eq!(nth_link(text, 2), "");
    assert_eq!(nth_link(text, -1), "");
    assert_eq!(nth_link("no link here", 0), "");
}

#[test]
fn media_content_uses_the_file_name_hint_last() {
    use cordiale_core::media::LinkTarget;
    // No type in the link or the Content-Type: the file name hint decides.
    assert!(matches!(
        media_content_with(
            LinkTarget::Audio("mp3"),
            "https://x.io/download",
            Some("mp3"),
            vec![1],
            Some("application/octet-stream"),
            false
        ),
        MediaContent::Player(_, extension) if extension == "mp3"
    ));
}

#[test]
fn language_choice_opens_connect_only_from_the_language_screen() {
    // First run and the Connect screen button use the language screen.
    assert!(ui_callbacks::language_choice_opens_connect("language"));
    // Settings, the connected view and other screens keep their place.
    for screen in ["settings", "connected", "connect", "splash", "admin"] {
        assert!(!ui_callbacks::language_choice_opens_connect(screen));
    }
}

/// The compose row and the Actions row share one height, so their top and
/// bottom edges line up. There is no Slint layout probe here, so the test
/// reads the definitions: both rows take the shared height and nothing else
/// uses it.
#[test]
fn compose_row_and_actions_row_share_one_height() {
    let slint = include_str!("../ui/appwindow.slint");
    assert!(slint.contains("property <length> bottom-row-height: 36px;"));
    let compose = slint
        .split("if has-selected-channel : HorizontalLayout {")
        .nth(1)
        .and_then(|rest| rest.lines().nth(1))
        .expect("compose row");
    assert_eq!(compose.trim(), "height: bottom-row-height;");
    let actions = slint.split("alignment: start;").skip(1).any(|rest| {
        rest.lines()
            .nth(1)
            .is_some_and(|line| line.trim() == "height: bottom-row-height;")
    });
    assert!(actions, "the Actions row must take the shared height");
    assert_eq!(slint.matches("height: bottom-row-height;").count(), 2);
}

/// Both rows stay at the bottom of their columns. The compose row is the
/// last child of the chat column. A stretching spacer keeps the Actions row
/// at the bottom of the member column when the roster is hidden.
#[test]
fn compose_row_and_actions_row_stay_anchored_to_the_bottom() {
    let slint = include_str!("../ui/appwindow.slint");
    let after_compose = slint
        .split("if has-selected-channel : HorizontalLayout {")
        .nth(1)
        .expect("compose row");
    let before_members = after_compose
        .split("// Always present on the \"connected\" screen")
        .next()
        .expect("end of the chat column");
    // After the send button lock mark only closing braces remain up to the
    // column end.
    let tail = before_members
        .rsplit("y: parent.height - self.height - 3px;")
        .next()
        .expect("send button");
    assert!(tail.chars().all(|c| c == '}' || c.is_whitespace()));
    let spacer = slint
        .split("if (!current-window-is-joined || current-query) && !side-whois-ready : Rectangle {")
        .nth(1)
        .and_then(|rest| rest.lines().nth(1))
        .expect("spacer");
    assert_eq!(spacer.trim(), "vertical-stretch: 1;");
}

#[test]
fn emoji_search_finds_common_aliases_first() {
    let found = emoji_picker::search("smile", 8, false);
    assert_eq!(found.first().map(|e| e.as_str()), Some("😄"));
    let thumbs = emoji_picker::search("thumbsup", 8, false);
    assert_eq!(thumbs.first().map(|e| e.as_str()), Some("👍"));
    // A name word finds an emoji whose shortcode differs.
    let by_name = emoji_picker::search("grinning face with smiling eyes", 8, false);
    assert!(by_name.iter().any(|e| e.as_str() == "😄"));
    assert!(emoji_picker::search("", 8, false).is_empty());
    assert!(emoji_picker::search("qqqqzzzz", 8, false).is_empty());
}

#[test]
fn emoji_search_adds_skin_tones_only_when_asked() {
    let tones = emoji_picker::search("waving hand medium", 20, true);
    assert!(tones.iter().any(|e| e.as_str() == "👋🏽"));
    let plain = emoji_picker::search("waving hand medium", 20, false);
    assert!(plain.is_empty());
}

#[test]
fn emoji_picker_categories_are_filled() {
    for category in 0..emoji_picker::CATEGORY_COUNT {
        assert!(
            !emoji_picker::category_emojis(category).is_empty(),
            "category {category} is empty"
        );
    }
    assert!(emoji_picker::category_emojis(emoji_picker::CATEGORY_COUNT).is_empty());
    let flags = emoji_picker::category_emojis(7);
    assert!(flags.iter().any(|e| e.as_str() == "🇮🇹"));
    let faces = emoji_picker::category_emojis(0);
    assert!(faces.iter().any(|e| e.as_str() == "😄"));
    assert!(faces.iter().any(|e| e.as_str() == "👋"));
}

#[test]
fn emoji_shortcode_opens_only_for_a_typed_shortcode() {
    assert_eq!(
        emoji_picker::active_shortcode(":smile", 6),
        Some((0, "smile"))
    );
    assert_eq!(
        emoji_picker::active_shortcode("hello :sm", 9),
        Some((6, "sm"))
    );
    // The caret decides the term, not the rest of the draft.
    assert_eq!(
        emoji_picker::active_shortcode("hi :smi there", 7),
        Some((3, "smi"))
    );
    for text in [
        "12:30",
        "meet at 12:30pm",
        "http://example.org",
        "see http:foo",
        ":)",
        ":-)",
        ":D",
        ":3",
        ":",
        "a :",
        "/me :smile",
        "word:smile",
        ":smile:",
        "::smile",
    ] {
        assert_eq!(
            emoji_picker::active_shortcode(text, text.len()),
            None,
            "{text}"
        );
        assert!(emoji_picker::suggestions(text, text.len()).is_empty());
    }
}

#[test]
fn emoji_suggestions_filter_as_the_term_grows() {
    let short = emoji_picker::suggestions(":sm", 3);
    let long = emoji_picker::suggestions(":smile", 6);
    assert!(!short.is_empty());
    assert!(long.len() <= emoji_picker::SUGGESTION_LIMIT);
    assert_eq!(long.first().map(|e| e.as_str()), Some("😄"));
    assert!(emoji_picker::suggestions(":qqqqzzzz", 9).is_empty());
}

#[test]
fn emoji_replace_keeps_the_text_around_the_shortcode() {
    assert_eq!(
        emoji_picker::replace_active_shortcode("say :smile", 10, "😄"),
        Some(("say 😄".to_string(), "say 😄".len()))
    );
    let (text, caret) =
        emoji_picker::replace_active_shortcode("say :smi now", 8, "😄").expect("active");
    assert_eq!(text, "say 😄 now");
    assert_eq!(&text[caret..], " now");
    // No active shortcode: nothing is replaced.
    assert_eq!(
        emoji_picker::replace_active_shortcode("12:30", 5, "😄"),
        None
    );
    // Only the shortcode at the caret changes, not an earlier match.
    let (text, _) =
        emoji_picker::replace_active_shortcode(":smile and :smile", 17, "😄").expect("active");
    assert_eq!(text, ":smile and 😄");
}

#[test]
fn emoji_insert_keeps_sequences_whole_and_the_caret_on_a_boundary() {
    let family = "👨\u{200d}👩\u{200d}👧";
    let (text, caret) = emoji_picker::insert_at("ab", 1, family);
    assert_eq!(text, format!("a{family}b"));
    assert_eq!(caret, 1 + family.len());
    // A caret inside a multi-byte character moves back to its start.
    let (text, _) = emoji_picker::insert_at("é!", 1, "😄");
    assert_eq!(text, "😄é!");
    // A caret past the end appends.
    let (text, caret) = emoji_picker::insert_at("hi", 99, "👋🏽");
    assert_eq!(text, "hi👋🏽");
    assert_eq!(caret, text.len());
}

fn links_payload(network: &str) -> serde_json::Value {
    serde_json::json!({
        "network": network,
        "entries": [
            {"server": "hub.example.net", "linked_to": null, "hopcount": 0, "description": "Hub"},
            {"server": "leaf.example.net", "linked_to": "hub.example.net", "hopcount": 1, "description": "Leaf"},
        ],
    })
}

#[test]
fn links_panel_takes_the_clicks_made_inside_it() {
    let slint = include_str!("../ui/appwindow.slint");
    let panel = slint
        .split(r#"if links-popup-open && screen == "connected" : Rectangle {"#)
        .nth(1)
        .and_then(|rest| rest.split("// WHOIS card").next())
        .expect("links panel");
    let touch = panel.find("TouchArea").expect("panel touch area");
    let layout = panel.find("VerticalLayout").expect("panel layout");
    assert!(touch < layout, "the touch area must sit below the controls");
    assert!(panel.contains("scroll-event"));
}

#[test]
fn links_panel_splits_graph_and_names_by_75_and_25_percent() {
    let slint = include_str!("../ui/appwindow.slint");
    let panel = slint
        .split(r#"if links-popup-open && screen == "connected" : Rectangle {"#)
        .nth(1)
        .and_then(|rest| rest.split("// WHOIS card").next())
        .expect("links panel");
    // The graph pans in a Flickable on the left; the names scroll in a
    // ListView on the right. No backdrop covers the chat.
    assert!(panel.contains("width: parent.width * 0.75"));
    assert!(panel.contains("x: parent.width * 0.75"));
    assert!(panel.contains("width: parent.width * 0.25"));
    assert!(panel.contains("Flickable {"));
    assert!(panel.contains("ListView {"));
    assert!(!panel.contains("Show graph"));
    assert!(!slint.contains("LinksGraphWindow"));
}

#[test]
fn links_view_keeps_names_and_graph_on_one_network() {
    let view = build_links_view(&links_payload("alpha"));
    assert_eq!(view.network_label, "alpha");
    assert_eq!(view.rows.len(), 2);
    assert_eq!(view.graph_nodes.len(), 2);
    assert!(view.rows[0].display.contains("hub.example.net"));
    assert!(!view.edges_commands.is_empty());
    assert!(view.canvas_size > 0);
}

#[test]
fn links_result_opens_the_panel_without_changing_the_screen() {
    use slint::Model as _;
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.set_screen("connected".into());
    ui.set_has_selected_channel(true);
    assert!(!ui.get_links_popup_open());

    apply_links_view(&ui, build_links_view(&links_payload("alpha")));
    assert!(ui.get_links_popup_open());
    assert_eq!(ui.get_screen(), "connected");
    assert!(ui.get_has_selected_channel());
    assert_eq!(ui.get_links_network_label(), "alpha");
    assert_eq!(ui.get_links_rows().row_count(), 2);
    assert_eq!(ui.get_links_graph_nodes().row_count(), 2);

    // A newer result replaces the data of the panel and resets the zoom.
    ui.set_links_zoom(2.0);
    apply_links_view(&ui, build_links_view(&links_payload("beta")));
    assert_eq!(ui.get_links_network_label(), "beta");
    assert_eq!(ui.get_links_zoom(), 1.0);

    // Closing the panel leaves the screen and the channel as they are.
    ui.set_links_popup_open(false);
    assert_eq!(ui.get_screen(), "connected");
    assert!(ui.get_has_selected_channel());
}

fn assert_links_view_is_empty(ui: &AppWindow) {
    use slint::Model as _;
    assert!(!ui.get_links_popup_open());
    assert_eq!(ui.get_links_network_label(), "");
    assert_eq!(ui.get_links_rows().row_count(), 0);
    assert_eq!(ui.get_links_graph_nodes().row_count(), 0);
    assert_eq!(ui.get_links_graph_edges_commands(), "");
    assert_eq!(ui.get_links_zoom(), 1.0);
}

#[test]
fn signing_out_closes_and_empties_the_links_panel() {
    end_admin_session(|ui| {
        apply_links_view(ui, build_links_view(&links_payload("alpha")));
        ui.set_links_zoom(2.0);
        ui.invoke_disconnect_requested();
        assert_links_view_is_empty(ui);
    });
}

#[test]
fn a_revoked_session_closes_and_empties_the_links_panel() {
    end_admin_session(|ui| {
        apply_links_view(ui, build_links_view(&links_payload("alpha")));
        show_revoked_session(ui, "reauthentication-required");
        assert_links_view_is_empty(ui);
    });
}

#[test]
fn a_delayed_links_reply_of_an_earlier_sign_in_is_dropped() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let first = next_security_session();
    let second = next_security_session();

    // Signed out: the queued reply does not open the panel.
    ui.set_admin_session(first);
    reset_admin_view(&ui);
    apply_links_reply(&ui, first, build_links_view(&links_payload("alpha")));
    assert_links_view_is_empty(&ui);

    // Signed in again: still dropped.
    ui.set_admin_session(second);
    apply_links_reply(&ui, first, build_links_view(&links_payload("alpha")));
    assert_links_view_is_empty(&ui);

    apply_links_reply(&ui, second, build_links_view(&links_payload("beta")));
    assert!(ui.get_links_popup_open());
    assert_eq!(ui.get_links_network_label(), "beta");
}

#[test]
fn a_links_reply_needs_a_request_of_the_current_session() {
    let mut state = WorkerState::new();
    state.panels.links_requested.insert("alpha".to_string());
    assert!(requested_links_view(&mut state, &links_payload("beta")).is_none());
    assert!(requested_links_view(&mut state, &links_payload("alpha")).is_some());
    // One request, one reply.
    assert!(requested_links_view(&mut state, &links_payload("alpha")).is_none());

    // The account changes while a request is pending.
    state.panels.links_requested.insert("alpha".to_string());
    state = WorkerState::new();
    assert!(requested_links_view(&mut state, &links_payload("alpha")).is_none());
}

/// Lays `lines` out in the chat pane of a headless window and returns the
/// content height of the pane after the layout settles.
fn rendered_chat_height(lines: Vec<ChatLine>, theme: &str, select_rows: bool) -> f32 {
    rendered_chat_layout(lines, theme, select_rows).0
}

/// Like `rendered_chat_height`, with the box (top and height) that each row
/// reports, by row index.
fn rendered_chat_layout(
    lines: Vec<ChatLine>,
    theme: &str,
    select_rows: bool,
) -> (f32, std::collections::BTreeMap<i32, (f32, f32)>) {
    let ui = AppWindow::new().unwrap();
    let boxes = layout_trace::register_chat_layout_trace(&ui, false);
    ui.set_screen("connected".into());
    ui.set_has_selected_channel(true);
    ui.set_theme(theme.into());
    let last_row = lines.len() as i32 - 1;
    ui.set_chat_lines(Rc::new(slint::VecModel::from(lines)).into());
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(1000., 700.));
    let settle = || {
        for _ in 0..3 {
            slint::platform::update_timers_and_animations();
            ui.window().take_snapshot().unwrap();
        }
    };
    settle();
    if select_rows {
        // The first layout clears any selection (the pane asks for older
        // history when its rows fit), so select after it has settled. With
        // no drag, the pointer must sit outside every row: at the default
        // height 0 the first row would take the focus.
        ui.set_chat_sel_pointer_y(-1.);
        ui.set_chat_sel_anchor(0);
        ui.set_chat_sel_focus(last_row);
        settle();
        assert_eq!(
            (ui.get_chat_sel_anchor(), ui.get_chat_sel_focus()),
            (0, last_row),
            "the row selection must stay active while the height is measured"
        );
    }
    let rows = boxes.borrow().clone();
    (ui.get_chat_content_height(), rows)
}

/// `count` rows of one date with the same text, as chat lines.
fn same_date_lines(count: usize, text: &str, nick: Option<&str>, italic: bool) -> Vec<ChatLine> {
    let rows: Vec<RenderedMessage> = (0..count)
        .map(|index| RenderedMessage {
            nick: nick.map(str::to_string),
            text: text.to_string(),
            italic,
            ..dated_row(index as i64 + 1, (2026, 11, 16), (9, index as u32), false)
        })
        .collect();
    let lines = chat_lines_model(&rows, true);
    assert_eq!(lines.len(), count, "one chat row for each message");
    lines
}

/// The height one more row adds to the pane, measured from a rendered window.
/// It also checks that the rows add the same height each: a blank band in
/// some rows only would break the straight line of the heights.
fn rendered_row_height(text: &str, nick: Option<&str>, italic: bool) -> f32 {
    let height_of =
        |count| rendered_chat_height(same_date_lines(count, text, nick, italic), "dark", false);
    let (one, two, four, eight) = (height_of(1), height_of(2), height_of(4), height_of(8));
    assert!(one > 0., "the chat pane has no height for {text:?}");
    let step = (eight - one) / 7.;
    assert!(step > 0., "rows add no height for {text:?}");
    for (count, height) in [(2., two), (4., four)] {
        let expected = one + step * (count - 1.);
        assert!(
            (height - expected).abs() <= 1.5,
            "{count} rows of {text:?} are {height} high, expected {expected}"
        );
    }
    step
}

#[test]
fn rendered_one_line_rows_have_the_same_normal_spacing() {
    set_headless_software_platform();
    let plain = rendered_row_height("hello world", Some("alice"), false);
    let kinds: [(&str, &str, Option<&str>, bool); 4] = [
        (
            "link",
            "see https://example.org/a now",
            Some("alice"),
            false,
        ),
        (
            "formatted",
            "\x02bold\x02 and \x0304red\x03 text",
            Some("alice"),
            false,
        ),
        ("system event", "alice joined the channel", None, true),
        ("action", "waves", Some("alice"), true),
    ];
    for (name, text, nick, italic) in kinds {
        let step = rendered_row_height(text, nick, italic);
        // A blank band is a whole line or more: it never fits in this range.
        assert!(
            (step - plain).abs() <= plain * 0.35 + 2.,
            "{name} row is {step} high, a plain row is {plain}"
        );
    }
}

#[test]
fn rendered_wrapped_row_has_only_the_lines_of_its_text() {
    set_headless_software_platform();
    let plain = rendered_row_height("hello world", Some("alice"), false);
    let long = "word ".repeat(200);
    let wrapped = rendered_row_height(&long, Some("alice"), false);
    assert!(wrapped > plain, "a wrapped row is taller than a plain row");
    // 1000 characters at the narrowest plausible width of the pane (a
    // quarter of the window, 250 logical pixels, 4 pixels each) is 16 lines.
    assert!(
        wrapped <= plain * 16.,
        "wrapped row is {wrapped} high, a plain row is {plain}"
    );
    let long_link = format!(
        "{} https://example.org/a {}",
        "word ".repeat(100),
        "end ".repeat(50)
    );
    let linked = rendered_row_height(&long_link, Some("alice"), false);
    assert!(linked > plain);
    assert!(
        linked <= plain * 16.,
        "wrapped link row is {linked} high, a plain row is {plain}"
    );
}

#[test]
fn rendered_date_separator_adds_one_row_with_no_blank_band() {
    set_headless_software_platform();
    let plain = rendered_row_height("hello world", Some("alice"), false);
    let row = |id, day, minute| RenderedMessage {
        nick: Some("alice".to_string()),
        text: "hello world".to_string(),
        ..dated_row(id, (2026, 11, day), (9, minute), false)
    };
    let same_day = chat_lines_model(&[row(1, 16, 0), row(2, 16, 1), row(3, 16, 2)], true);
    let two_days = chat_lines_model(&[row(1, 15, 0), row(2, 16, 1), row(3, 16, 2)], true);
    assert_eq!(separator_positions(&same_day), Vec::<usize>::new());
    assert_eq!(separator_positions(&two_days), vec![1]);
    let flat = rendered_chat_height(same_day, "dark", false);
    let separated = rendered_chat_height(two_days, "dark", false);
    let extra = separated - flat;
    // The separator is one text line with its padding: more than nothing and
    // less than two plain rows.
    assert!(extra > 0., "the separator row has no height");
    assert!(
        extra <= plain * 2. + 2.,
        "the separator adds {extra}, a plain row is {plain}"
    );
}

/// The first and last run of `color` in the pixel row of the snapshot where
/// that color spans the most columns, as `(start, end)` with the end
/// excluded. In a divider row these are the lines on each side of the label:
/// the label itself never reaches as far as the lines.
fn divider_lines(
    snapshot: &slint::SharedPixelBuffer<slint::Rgba8Pixel>,
    color: (u8, u8, u8),
) -> ((usize, usize), (usize, usize)) {
    let matches = |pixel: &slint::Rgba8Pixel| (pixel.r, pixel.g, pixel.b) == color;
    let row = snapshot
        .as_slice()
        .chunks(snapshot.width() as usize)
        .max_by_key(|row| {
            let first = row.iter().position(matches)?;
            Some(row.iter().rposition(matches)? - first)
        })
        .expect("a rendered window");
    let first = row.iter().position(matches).expect("a divider line");
    let last = row.iter().rposition(matches).expect("a divider line") + 1;
    let first_end = first + row[first..].iter().take_while(|p| matches(p)).count();
    let last_start = last - row[..last].iter().rev().take_while(|p| matches(p)).count();
    ((first, first_end), (last_start, last))
}

#[test]
fn rendered_date_separator_spans_the_pane_with_a_centered_label() {
    set_headless_software_platform();
    let row = |id, day, minute| RenderedMessage {
        nick: Some("alice".to_string()),
        text: "hello world".to_string(),
        ..dated_row(id, (2026, 11, day), (9, minute), false)
    };
    let date_color = (255, 0, 255);
    let unread_color = (0, 255, 0);
    let long_label = "Wednesday, 2026-11-18 ".repeat(20);
    for label in [None, Some(long_label.as_str())] {
        let mut lines = chat_lines_model(&[row(1, 15, 0), row(2, 16, 1)], true);
        assert_eq!(separator_positions(&lines), vec![1]);
        lines[1].timestamp_color = slint::Color::from_rgb_u8(255, 0, 255);
        if let Some(label) = label {
            lines[1].separator = label.into();
        }
        // The unread divider spans the pane: it is the reference width.
        lines[2].timestamp_color = slint::Color::from_rgb_u8(0, 255, 0);
        lines[2].reply_id = "first-unread".into();

        let ui = AppWindow::new().unwrap();
        ui.set_screen("connected".into());
        ui.set_has_selected_channel(true);
        ui.set_theme("dark".into());
        ui.set_chat_lines(Rc::new(slint::VecModel::from(lines)).into());
        ui.show().unwrap();
        let mut widths = Vec::new();
        // A wide pane, a resize and a narrow pane.
        for window_width in [1200., 900., 660.] {
            ui.window()
                .set_size(slint::LogicalSize::new(window_width, 700.));
            let settle = || {
                for _ in 0..3 {
                    slint::platform::update_timers_and_animations();
                    ui.window().take_snapshot().unwrap();
                }
            };
            settle();
            ui.set_unread_divider_label(ui.get_current_channel_label());
            ui.set_unread_divider_count(1);
            ui.set_unread_divider_id("first-unread".into());
            settle();
            let snapshot = ui.window().take_snapshot().unwrap();
            let (left, right) = divider_lines(&snapshot, date_color);
            let (unread_left, unread_right) = divider_lines(&snapshot, unread_color);
            assert_eq!(
                (left.0, right.1),
                (unread_left.0, unread_right.1),
                "the date separator does not span the pane at {window_width}"
            );
            let (left_width, right_width) = (left.1 - left.0, right.1 - right.0);
            assert!(
                // 8 pixels is the minimum, less one for rounding.
                left.1 < right.0 && left_width >= 7 && right_width >= 7,
                "no line on each side of the label: {left:?} {right:?}"
            );
            assert!(
                left_width.abs_diff(right_width) <= 2,
                "the label is not centered: {left:?} {right:?}"
            );
            widths.push(right.1 - left.0);
        }
        assert!(
            widths[0] > widths[1] && widths[1] > widths[2],
            "the separator does not follow the pane: {widths:?}"
        );
    }
}

#[test]
fn rendered_rows_keep_their_height_after_selection_and_theme_change() {
    set_headless_software_platform();
    let rows: Vec<RenderedMessage> = [
        ("hello world", Some("alice"), false),
        ("see https://example.org/a now", Some("bob"), false),
        ("\x02bold\x02 and \x0304red\x03", Some("carol"), false),
        ("alice joined the channel", None, true),
    ]
    .iter()
    .enumerate()
    .map(|(index, (text, nick, italic))| RenderedMessage {
        nick: nick.map(str::to_string),
        text: text.to_string(),
        italic: *italic,
        ..dated_row(index as i64 + 1, (2026, 11, 16), (9, index as u32), false)
    })
    .collect();
    let height = |dark: bool, theme: &str, select_rows: bool| {
        rendered_chat_height(chat_lines_model(&rows, dark), theme, select_rows)
    };
    let base = height(true, "dark", false);
    assert!(base > 0.);
    for (dark, theme, select_rows) in [
        (true, "dark", true),
        (false, "light", false),
        (false, "light", true),
    ] {
        let other = height(dark, theme, select_rows);
        assert!(
            (other - base).abs() <= 0.5,
            "{theme} theme, rows selected {select_rows}: {other} high, expected {base}"
        );
    }
}

/// Messages of two dates in every row kind: plain, link, formatted, system
/// event, action and a wrapped one. The second date starts at index 3, so
/// the model has a date separator there.
fn mixed_kind_rows() -> Vec<RenderedMessage> {
    let long = "word ".repeat(120);
    let kinds: [(&str, Option<&str>, bool, u32); 8] = [
        ("hello world", Some("alice"), false, 15),
        ("see https://example.org/a now", Some("bob"), false, 15),
        (
            "\x02bold\x02 and \x0304red\x03 text",
            Some("carol"),
            false,
            15,
        ),
        ("alice joined the channel", None, true, 16),
        ("waves", Some("alice"), true, 16),
        (long.trim_end(), Some("bob"), false, 16),
        ("hello again", Some("alice"), false, 16),
        ("last one", Some("carol"), false, 16),
    ];
    kinds
        .iter()
        .enumerate()
        .map(|(index, (text, nick, italic, day))| RenderedMessage {
            nick: nick.map(str::to_string),
            text: text.to_string(),
            italic: *italic,
            ..dated_row(index as i64 + 1, (2026, 11, *day), (9, index as u32), false)
        })
        .collect()
}

#[test]
fn chat_row_gaps_reports_only_a_distance_over_the_tolerance() {
    use std::collections::BTreeMap;
    let rows = BTreeMap::from([
        (0, (0., 20.)),
        (1, (20., 20.)),
        (2, (50., 20.)),
        (4, (90., 20.)),
    ]);
    // Row 1 ends at 40 and row 2 starts at 50. Row 3 is not built, so row 2
    // has no neighbour to compare with.
    assert_eq!(
        layout_trace::chat_row_gaps(&rows, 0.5),
        vec![layout_trace::RowGap { index: 1, gap: 10. }]
    );
    let overlap = BTreeMap::from([(0, (0., 20.)), (1, (15., 20.))]);
    assert_eq!(layout_trace::chat_row_gaps(&overlap, 0.5)[0].gap, -5.);
    assert!(layout_trace::chat_row_gaps(&overlap, 5.).is_empty());
}

#[test]
fn layout_trace_keeps_only_the_rows_the_model_has() {
    let mut rows = std::collections::BTreeMap::new();
    for index in 0..4 {
        layout_trace::record_row_box(&mut rows, index, (index as f32 * 10., 10.), 4);
    }
    layout_trace::record_row_box(&mut rows, 0, (0., 12.), 2);
    assert_eq!(rows.keys().copied().collect::<Vec<_>>(), vec![0, 1]);
    assert_eq!(rows[&0], (0., 12.));
    assert!(layout_trace::trace_enabled(Some("1")));
    assert!(layout_trace::trace_enabled(Some(" true ")));
    assert!(!layout_trace::trace_enabled(Some("0")));
    assert!(!layout_trace::trace_enabled(None));
}

#[test]
fn layout_trace_drops_the_boxes_of_an_earlier_layout() {
    let mut rows = std::collections::BTreeMap::new();
    let seen = std::cell::Cell::new(0);
    for index in 0..4 {
        layout_trace::record_row_box_in_generation(
            &mut rows,
            &seen,
            0,
            index,
            (index as f32 * 10., 10.),
            4,
        );
    }
    // The rows are reset: only row 2 reports again, one pixel lower. The
    // old boxes of rows 1 and 3 must not give a gap next to it.
    let generation = layout_trace::chat_rows_generation() + 1;
    layout_trace::record_row_box_in_generation(&mut rows, &seen, generation, 2, (21., 10.), 4);
    assert_eq!(rows.keys().copied().collect::<Vec<_>>(), vec![2]);
    assert!(layout_trace::chat_row_gaps(&rows, 0.5).is_empty());
}

#[test]
fn showing_chat_lines_starts_a_new_layout_generation() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let before = layout_trace::chat_rows_generation();
    show_chat_lines(&ui, Vec::new());
    assert_eq!(layout_trace::chat_rows_generation(), before + 1);
}

#[test]
fn rendered_rows_follow_each_other_with_no_blank_band() {
    set_headless_software_platform();
    let lines = chat_lines_model(&mixed_kind_rows(), true);
    assert_eq!(separator_positions(&lines), vec![3]);
    let (content, boxes) = rendered_chat_layout(lines.clone(), "dark", false);
    assert_eq!(
        boxes.keys().copied().collect::<Vec<_>>(),
        (0..lines.len() as i32).collect::<Vec<_>>(),
        "every row reports its box"
    );
    // Each row starts where the row above it ends: no blank band between rows.
    assert!(
        layout_trace::chat_row_gaps(&boxes, 1.).is_empty(),
        "{boxes:?}"
    );
    let (first_top, _) = boxes[&0];
    assert!(first_top.abs() <= 1., "the first row starts at {first_top}");
    let (last_top, last_height) = boxes[&(lines.len() as i32 - 1)];
    assert!(
        (content - (last_top + last_height)).abs() <= 1.5,
        "the pane is {content} high, the last row ends at {}",
        last_top + last_height
    );
    // A row of one line has the height of a plain row, whatever its kind.
    let plain = boxes[&0].1;
    assert!(plain > 0.);
    for index in [1, 2, 4, 5, 6, 7, 8] {
        let height = boxes[&index].1;
        if index == 6 {
            // The wrapped row is taller, with only the lines of its text.
            assert!(height > plain && height <= plain * 16., "wrapped: {height}");
        } else {
            assert!(
                (height - plain).abs() <= plain * 0.35 + 2.,
                "row {index} is {height} high, a plain row is {plain}"
            );
        }
    }
    // The date separator is one line with its padding.
    let separator = boxes[&3].1;
    assert!(
        separator > 0. && separator <= plain * 2. + 2.,
        "{separator}"
    );
}

#[test]
fn rendered_row_boxes_do_not_change_with_selection_or_theme() {
    set_headless_software_platform();
    let rows = mixed_kind_rows();
    let (_, base) = rendered_chat_layout(chat_lines_model(&rows, true), "dark", false);
    assert!(!base.is_empty());
    for (dark, theme, select_rows) in [
        (true, "dark", true),
        (false, "light", false),
        (false, "light", true),
    ] {
        let (_, other) = rendered_chat_layout(chat_lines_model(&rows, dark), theme, select_rows);
        assert_eq!(other.len(), base.len(), "{theme}, selected {select_rows}");
        for (index, (top, height)) in &other {
            let (base_top, base_height) = base[index];
            assert!(
                (top - base_top).abs() <= 0.5 && (height - base_height).abs() <= 0.5,
                "row {index}, {theme} theme, selected {select_rows}: \
                 ({top}, {height}) expected ({base_top}, {base_height})"
            );
        }
    }
}

fn unread_rows(ids: &[i64]) -> Vec<RenderedMessage> {
    ids.iter().map(|id| history_row(Some(*id), None)).collect()
}

#[test]
fn unread_divider_goes_before_the_first_message_after_the_cursor() {
    let rows = unread_rows(&[10, 11, 12]);
    assert_eq!(
        unread_divider::first_unread(&rows, 10, false),
        Some((11, 2))
    );
    assert_eq!(unread_divider::first_unread(&rows, 9, false), Some((10, 3)));
}

#[test]
fn unread_divider_follows_the_display_order_not_the_lowest_id() {
    let rows = vec![
        history_row(Some(12), Some(100)),
        history_row(Some(11), Some(200)),
    ];
    assert_eq!(
        unread_divider::first_unread(&rows, 10, false),
        Some((12, 2))
    );
}

#[test]
fn unread_divider_is_absent_when_every_message_is_read() {
    let rows = unread_rows(&[10, 11, 12]);
    assert_eq!(unread_divider::first_unread(&rows, 12, false), None);
    assert_eq!(unread_divider::first_unread(&rows, 40, false), None);
    assert_eq!(unread_divider::first_unread(&[], 0, false), None);
}

#[test]
fn unread_divider_skips_rows_without_an_id_and_hidden_presence_rows() {
    let mut rows = unread_rows(&[10, 11, 12]);
    rows.push(history_row(None, None));
    rows[1].presence_noise = true;
    assert_eq!(unread_divider::first_unread(&rows, 10, true), Some((12, 1)));
    assert_eq!(
        unread_divider::first_unread(&rows, 10, false),
        Some((11, 2))
    );
}

#[test]
fn late_history_moves_the_unread_divider_to_the_real_first_message() {
    // The page that opened the channel has only the newest message.
    let mut rows = unread_rows(&[12]);
    assert_eq!(
        unread_divider::first_unread(&rows, 10, false),
        Some((12, 1))
    );
    // The catch-up merges two older messages and one unread message.
    merge_rendered_messages(&mut rows, unread_rows(&[9, 10, 11]));
    assert_eq!(
        unread_divider::first_unread(&rows, 10, false),
        Some((11, 2))
    );
    assert_eq!(
        rows.iter().filter(|row| row.message_id == Some(11)).count(),
        1
    );
}

#[test]
fn the_pane_starts_three_read_messages_above_the_first_unread_one() {
    // A, B, C and an earlier one are read; D and E are unread.
    let rows = unread_rows(&[6, 7, 8, 9, 10, 11]);
    assert_eq!(
        unread_divider::placement(&rows, 9, false),
        Some(unread_divider::Placement {
            start_id: 7,
            context: 3
        })
    );
}

#[test]
fn the_pane_shows_all_earlier_messages_when_fewer_than_three_exist() {
    let rows = unread_rows(&[9, 10, 11]);
    assert_eq!(
        unread_divider::placement(&rows, 9, false),
        Some(unread_divider::Placement {
            start_id: 9,
            context: 1
        })
    );
    let rows = unread_rows(&[10, 11]);
    assert_eq!(
        unread_divider::placement(&rows, 9, false),
        Some(unread_divider::Placement {
            start_id: 10,
            context: 0
        })
    );
}

#[test]
fn presence_rows_do_not_count_as_read_messages() {
    let mut rows = unread_rows(&[5, 6, 7, 8, 9, 10]);
    rows[3].presence_noise = true;
    rows[4].presence_noise = true;
    // Rows 5, 6 and 7 are the three read chat messages above 10.
    assert_eq!(
        unread_divider::placement(&rows, 9, false),
        Some(unread_divider::Placement {
            start_id: 5,
            context: 3
        })
    );
    // The first unread message is a presence line that Denoise hides.
    rows[5].presence_noise = true;
    assert_eq!(unread_divider::placement(&rows, 9, true), None);
}

#[test]
fn a_channel_without_unread_messages_has_no_placement() {
    let rows = unread_rows(&[10, 11, 12]);
    assert_eq!(unread_divider::placement(&rows, 12, false), None);
    assert_eq!(unread_divider::placement(&[], 0, false), None);
}

#[test]
fn channel_entry_starts_at_the_oldest_unread_with_three_read_rows_above() {
    let rows = unread_rows(&[5, 6, 7, 8, 9, 10, 11]);
    // Two unread messages: 10 and 11. Three read rows sit above 10.
    assert_eq!(
        unread_divider::placement(&rows, 9, false),
        Some(unread_divider::Placement {
            start_id: 7,
            context: 3
        })
    );
}

#[test]
fn the_cursor_stays_while_no_unread_row_is_visible() {
    let rows = unread_rows(&[8, 9, 10, 11]);
    // Only read rows are visible: the cursor and the count do not move.
    assert_eq!(unread_divider::read_through(&rows, 9, 8, 2), None);
    assert_eq!(unread_divider::read_through(&rows, 9, 9, 2), None);
    // A row that the channel does not hold changes nothing.
    assert_eq!(unread_divider::read_through(&rows, 9, 40, 2), None);
}

#[test]
fn a_partly_visible_unread_range_reads_only_through_the_visible_row() {
    let rows = unread_rows(&[9, 10, 11, 12]);
    // The first of three unread rows is visible: two stay unread.
    assert_eq!(unread_divider::read_through(&rows, 9, 10, 3), Some((10, 2)));
}

#[test]
fn the_last_unread_row_clears_the_count_even_with_later_rows() {
    let rows = unread_rows(&[9, 10, 11]);
    assert_eq!(unread_divider::read_through(&rows, 9, 11, 2), Some((11, 0)));
    // A later row that is not unread-range keeps its own unread state.
    let rows = unread_rows(&[9, 10, 11, 12]);
    assert_eq!(unread_divider::read_through(&rows, 9, 11, 3), Some((11, 1)));
}

#[test]
fn new_messages_after_the_range_keep_the_count_until_visible() {
    let mut rows = unread_rows(&[9, 10, 11]);
    assert_eq!(unread_divider::read_through(&rows, 9, 11, 2), Some((11, 0)));
    // Two live messages arrive after the read cursor moved to 11.
    rows.extend(unread_rows(&[12, 13]));
    assert_eq!(
        unread_divider::read_through(&rows, 11, 12, 2),
        Some((12, 1))
    );
    assert_eq!(
        unread_divider::read_through(&rows, 12, 13, 1),
        Some((13, 0))
    );
}

#[test]
fn the_count_never_grows_when_a_row_becomes_visible() {
    let rows = unread_rows(&[9, 10, 11, 12]);
    assert_eq!(unread_divider::read_through(&rows, 9, 10, 1), Some((10, 1)));
    assert_eq!(unread_divider::read_through(&rows, 9, 10, 0), Some((10, 0)));
}

#[test]
fn a_visible_row_changes_nothing_while_the_pane_is_hidden_or_the_id_is_bad() {
    let mut state = WorkerState::new();
    let key = ("net".to_string(), "#room".to_string());
    let other = ("net".to_string(), "#other".to_string());
    state.windows.current_channel = Some(key.clone());
    state
        .transcript
        .messages
        .insert(key.clone(), unread_rows(&[9, 10, 11]));
    state
        .windows
        .read_cursors
        .insert(window_state_key(&key.0, &key.1), 9);
    state
        .windows
        .read_cursors
        .insert(window_state_key(&other.0, &other.1), 3);
    state
        .windows
        .window_messages
        .insert(window_counts_key(&key.0, &key.1), 2);
    state
        .windows
        .window_messages
        .insert(window_counts_key(&other.0, &other.1), 7);
    let ui = slint::Weak::default();
    // The pane is hidden.
    state.windows.chat_visible = false;
    unread_divider::mark_row_visible(&mut state, &ui, "11");
    // The id is not a message id.
    state.windows.chat_visible = true;
    unread_divider::mark_row_visible(&mut state, &ui, "");
    assert_eq!(
        state
            .windows
            .read_cursors
            .get(&window_state_key(&key.0, &key.1)),
        Some(&9)
    );
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key(&key.0, &key.1)),
        Some(&2)
    );
    assert_eq!(
        state
            .windows
            .read_cursors
            .get(&window_state_key(&other.0, &other.1)),
        Some(&3)
    );
    assert_eq!(
        state
            .windows
            .window_messages
            .get(&window_counts_key(&other.0, &other.1)),
        Some(&7)
    );
}

#[test]
fn late_history_moves_the_start_of_the_pane() {
    let mut rows = unread_rows(&[12]);
    assert_eq!(
        unread_divider::placement(&rows, 10, false),
        Some(unread_divider::Placement {
            start_id: 12,
            context: 0
        })
    );
    merge_rendered_messages(&mut rows, unread_rows(&[7, 8, 9, 10, 11]));
    assert_eq!(
        unread_divider::placement(&rows, 10, false),
        Some(unread_divider::Placement {
            start_id: 8,
            context: 3
        })
    );
}

#[test]
fn older_rows_are_requested_only_while_context_is_missing() {
    let mut state = WorkerState::new();
    let key = ("net".to_string(), "#room".to_string());
    let cursor_key = window_state_key(&key.0, &key.1);
    state.windows.current_channel = Some(key.clone());
    state.windows.unread_baseline = Some((cursor_key, 10));
    state
        .transcript
        .messages
        .insert(key.clone(), unread_rows(&[10, 11]));
    assert!(unread_divider::needs_older_context(&state));
    // The server has no older page: nothing more to ask for.
    state.transcript.history_start_reached.insert(key.clone());
    assert!(!unread_divider::needs_older_context(&state));
    // Three read messages are known: nothing more to ask for.
    state.transcript.history_start_reached.remove(&key);
    state
        .transcript
        .messages
        .insert(key, unread_rows(&[7, 8, 9, 10, 11]));
    assert!(!unread_divider::needs_older_context(&state));
}

#[test]
fn the_placement_of_another_channel_is_not_reused() {
    let mut state = WorkerState::new();
    let other = ("net".to_string(), "#other".to_string());
    let key = ("net".to_string(), "#room".to_string());
    state.windows.current_channel = Some(key.clone());
    state.windows.unread_baseline = Some((window_state_key(&other.0, &other.1), 10));
    state
        .transcript
        .messages
        .insert(key, unread_rows(&[10, 11]));
    assert_eq!(unread_divider::current_placement(&state), None);
}

#[test]
fn a_queued_switch_does_not_read_the_window_that_was_not_placed() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, _seen) = recording_server();
    let (mut state, _dir) = key_request_state(&url);
    let first = ("libera".to_string(), "#a".to_string());
    let second = ("libera".to_string(), "#b".to_string());
    let first_cursor = window_state_key(&first.0, &first.1);
    let second_cursor = window_state_key(&second.0, &second.1);
    for (key, ids) in [(&first, [10, 11, 12]), (&second, [20, 21, 22])] {
        state
            .windows
            .read_cursors
            .insert(window_state_key(&key.0, &key.1), ids[0]);
        state
            .windows
            .window_messages
            .insert(window_counts_key(&key.0, &key.1), 2);
        state
            .transcript
            .messages
            .insert(key.clone(), unread_rows(&ids));
        state.transcript.history_start_reached.insert(key.clone());
    }

    network_test_runtime().block_on(async {
        handle_select_channel(&mut state, &ui, first.0.clone(), first.1.clone()).await;
        let first_token = unread_divider::hold_token(&state).expect("first hold");
        // The next selection is queued before the pane reports anything.
        write_back_read_cursor(&mut state);
        handle_select_channel(&mut state, &ui, second.0.clone(), second.1.clone()).await;
        assert_eq!(state.windows.read_cursors.get(&first_cursor), Some(&10));

        // Late reports of the first window change nothing.
        unread_divider::window_placed(&mut state, &ui, first_token, true);
        unread_divider::mark_row_visible(&mut state, &ui, "12");
        // A held window ignores its own rows and the cursor write.
        unread_divider::mark_row_visible(&mut state, &ui, "22");
        write_back_read_cursor(&mut state);
        assert_eq!(state.windows.read_cursors.get(&second_cursor), Some(&20));
        assert_eq!(
            state
                .windows
                .window_messages
                .get(&window_counts_key(&second.0, &second.1)),
            Some(&2)
        );

        // The pane stops at the first unread message, then shows one row.
        let second_token = unread_divider::hold_token(&state).expect("second hold");
        unread_divider::window_placed(&mut state, &ui, second_token, false);
        assert_eq!(state.windows.read_cursors.get(&second_cursor), Some(&20));
        unread_divider::mark_row_visible(&mut state, &ui, "21");
        assert_eq!(state.windows.read_cursors.get(&second_cursor), Some(&21));
        assert_eq!(state.windows.read_cursors.get(&first_cursor), Some(&10));
    });
}

#[test]
fn the_pane_reports_its_placement_before_its_visible_rows() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let reports = Rc::new(std::cell::RefCell::new(Vec::new()));
    let placed = Rc::clone(&reports);
    ui.on_chat_window_placed(move |token, follow_bottom| {
        placed
            .borrow_mut()
            .push(format!("placed {token} {follow_bottom}"));
    });
    let rows = Rc::clone(&reports);
    ui.on_chat_row_visible(move |id| rows.borrow_mut().push(format!("row {id}")));
    ui.set_screen("connected".into());
    ui.set_has_selected_channel(true);
    ui.set_current_channel_label("net — #room".into());
    ui.set_unread_start_hold(true);
    ui.set_unread_start_label("net — #room".into());
    ui.set_unread_start_row(100);
    let lines = chat_lines_model(&unread_rows(&(1..=200).collect::<Vec<i64>>()), true);
    ui.set_chat_lines(Rc::new(slint::VecModel::from(lines)).into());
    ui.set_window_placement(7);
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(1000., 700.));
    for _ in 0..8 {
        std::thread::sleep(std::time::Duration::from_millis(60));
        slint::platform::update_timers_and_animations();
        ui.window().take_snapshot().unwrap();
    }

    let reports = reports.borrow();
    assert_eq!(
        reports.first().map(String::as_str),
        Some("placed 7 false"),
        "{reports:?}"
    );
    assert!(!ui.get_unread_start_hold());
    assert_eq!(ui.get_window_placement(), 0);
}

#[test]
fn the_unread_baseline_is_kept_while_the_same_window_stays_open() {
    let mut state = WorkerState::new();
    let key = ("net".to_string(), "#room".to_string());
    let cursor_key = window_state_key(&key.0, &key.1);
    state.windows.read_cursors.insert(cursor_key.clone(), 10);
    assert!(unread_divider::remember_baseline(&mut state, &key, false));
    // The window reads the channel: the cursor moves, the baseline does not.
    state.windows.read_cursors.insert(cursor_key, 12);
    assert!(!unread_divider::remember_baseline(&mut state, &key, true));
    assert_eq!(
        state
            .windows
            .unread_baseline
            .as_ref()
            .map(|(_, cursor)| *cursor),
        Some(10)
    );
    // Opening the channel again from another window starts again.
    assert!(unread_divider::remember_baseline(&mut state, &key, false));
    assert_eq!(
        state
            .windows
            .unread_baseline
            .as_ref()
            .map(|(_, cursor)| *cursor),
        Some(12)
    );
}

#[test]
fn a_channel_without_a_read_cursor_has_no_baseline() {
    let mut state = WorkerState::new();
    let key = ("net".to_string(), "#room".to_string());
    assert!(unread_divider::remember_baseline(&mut state, &key, false));
    assert!(state.windows.unread_baseline.is_none());
}

/// The content height of a pane with three rows, with the divider set on the
/// row with id 2 for `divider_label` while the pane shows `pane_label`.
fn unread_divider_pane_height(divider_label: &str, pane_label: &str, dismissed: bool) -> f32 {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.set_screen("connected".into());
    ui.set_has_selected_channel(true);
    ui.set_current_channel_label(pane_label.into());
    let lines = chat_lines_model(&unread_rows(&[1, 2, 3]), true);
    ui.set_chat_lines(Rc::new(slint::VecModel::from(lines)).into());
    ui.set_unread_divider_label(divider_label.into());
    ui.set_unread_divider_count(2);
    ui.set_unread_divider_id(if dismissed { "" } else { "2" }.into());
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(1000., 700.));
    for _ in 0..3 {
        slint::platform::update_timers_and_animations();
        ui.window().take_snapshot().unwrap();
    }
    ui.get_chat_content_height()
}

#[test]
fn the_unread_divider_adds_one_band_only_for_its_own_window() {
    let stale = unread_divider_pane_height("other", "net — #room", false);
    let marked = unread_divider_pane_height("net — #room", "net — #room", false);
    let dismissed = unread_divider_pane_height("net — #room", "net — #room", true);
    assert!(
        marked > stale + 10.,
        "the divider adds no band: {marked} against {stale}"
    );
    assert!((dismissed - stale).abs() < 1., "a dismissed divider stays");
}

#[test]
fn only_a_manual_scroll_hides_the_unread_divider() {
    use slint::platform::WindowEvent;
    set_headless_software_platform();
    let ids: Vec<i64> = (1..=200).collect();
    let ui = AppWindow::new().unwrap();
    ui.set_screen("connected".into());
    ui.set_has_selected_channel(true);
    ui.set_current_channel_label("net — #room".into());
    let lines = chat_lines_model(&unread_rows(&ids), true);
    ui.set_chat_lines(Rc::new(slint::VecModel::from(lines)).into());
    ui.set_unread_divider_label("net — #room".into());
    ui.set_unread_divider_count(2);
    ui.set_unread_divider_id("199".into());
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(1000., 700.));
    let settle = || {
        for _ in 0..3 {
            slint::platform::update_timers_and_animations();
            ui.window().take_snapshot().unwrap();
        }
    };
    settle();
    // Layout changes, a larger model and a programmatic scroll do not hide it.
    ui.window().set_size(slint::LogicalSize::new(900., 600.));
    ui.set_chat_scroll_y(-50.);
    let more = chat_lines_model(&unread_rows(&(1..=220).collect::<Vec<i64>>()), true);
    show_chat_lines(&ui, more);
    settle();
    assert_eq!(ui.get_unread_divider_id(), "199");
    assert!(!ui.get_unread_divider_dismissed());
    // The wheel is a manual scroll.
    ui.window().dispatch_event(WindowEvent::PointerScrolled {
        position: slint::LogicalPosition::new(600., 300.),
        delta_x: 0.,
        delta_y: 200.,
    });
    settle();
    assert_eq!(ui.get_unread_divider_id(), "");
    assert!(ui.get_unread_divider_dismissed());
}

#[test]
fn a_keyboard_page_hides_the_unread_divider() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.set_screen("connected".into());
    ui.set_has_selected_channel(true);
    ui.set_current_channel_label("net — #room".into());
    let lines = chat_lines_model(&unread_rows(&(1..=200).collect::<Vec<i64>>()), true);
    ui.set_chat_lines(Rc::new(slint::VecModel::from(lines)).into());
    ui.set_unread_divider_label("net — #room".into());
    ui.set_unread_divider_count(2);
    ui.set_unread_divider_id("199".into());
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(1000., 700.));
    let settle = || {
        for _ in 0..3 {
            slint::platform::update_timers_and_animations();
            ui.window().take_snapshot().unwrap();
        }
    };
    settle();
    assert_eq!(ui.get_unread_divider_id(), "199");
    ui.set_chat_page_direction(-1);
    ui.set_chat_page_seq(ui.get_chat_page_seq() + 1);
    settle();
    assert_eq!(ui.get_unread_divider_id(), "");
    assert!(ui.get_unread_divider_dismissed());
}

#[test]
fn sending_a_message_asks_for_the_focus_in_the_compose_field() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_composer_callbacks(
        &ui,
        &worker_tx,
        &history,
        &usage,
        &AliasBook::default(),
    );
    // Enter and the Send button both call this callback.
    for body in ["first]", "second"] {
        let before = ui.get_compose_focus_request();
        ui.set_compose_text(body.into());
        ui.invoke_send_chat_message(body.into());
        assert_eq!(ui.get_compose_focus_request(), before + 1);
        assert_eq!(ui.get_compose_text(), "");
        assert!(matches!(
            worker_rx.try_recv(),
            Ok(WorkerCommand::SendMessage { body: sent, .. }) if sent == body
        ));
    }
}

/// A storage whose save waits until the test releases it.
struct DelayedHistoryStorage(std::sync::Mutex<std::sync::mpsc::Receiver<()>>);

impl cordiale_core::input_history_store::HistoryStorage for DelayedHistoryStorage {
    fn load(&self) -> std::io::Result<Vec<cordiale_core::input_history_store::StoredList>> {
        Ok(Vec::new())
    }

    fn save(
        &self,
        _lists: &[cordiale_core::input_history_store::StoredList],
    ) -> std::io::Result<()> {
        let _ = self.0.lock().unwrap().recv();
        Ok(())
    }
}

#[test]
fn a_message_is_queued_while_the_history_write_is_delayed() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.set_current_window_is_joined(true);
    ui.set_window_source_network("libera".into());
    ui.set_window_source_target("#rust".into());
    ui.set_admin_e2e_session("account".into());
    assert!(input_history_key(&ui).is_some());
    let (release, gate) = std::sync::mpsc::channel();
    let writer = cordiale_core::input_history_store::InputHistoryWriter::new(
        DelayedHistoryStorage(std::sync::Mutex::new(gate)),
    );
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::with_writer(
        writer.clone(),
    )));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_composer_callbacks(
        &ui,
        &worker_tx,
        &history,
        &usage,
        &AliasBook::default(),
    );

    for body in ["first", "second"] {
        ui.invoke_send_chat_message(body.into());
        assert!(matches!(
            worker_rx.try_recv(),
            Ok(WorkerCommand::SendMessage { body: sent, .. }) if sent == body
        ));
    }
    // No save can finish, and the writer still holds the entries.
    assert!(!writer.flush(std::time::Duration::from_millis(20)));
    drop(release);
    assert!(writer.flush(std::time::Duration::from_secs(30)));
}

/// Sends `line` through the compose box and tells whether a history on disk
/// keeps it after a restart.
fn line_survives_a_restart(book: &AliasBook, line: &str) -> bool {
    let dir = tempfile::tempdir().expect("test folder");
    let path = dir.path().join("input_history.json");
    let ui = AppWindow::new().unwrap();
    ui.set_current_window_is_joined(true);
    ui.set_window_source_network("libera".into());
    ui.set_window_source_target("#rust".into());
    ui.set_admin_e2e_session("account".into());
    let key = input_history_key(&ui).expect("joined channel");
    let (worker_tx, _worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(persistent_history(&path, "account")));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_composer_callbacks(&ui, &worker_tx, &history, &usage, book);
    ui.invoke_send_chat_message(line.into());
    history.borrow().flush();
    let mut restarted = persistent_history(&path, "account");
    restarted.navigate(&key, true, "").as_deref() == Some(line)
}

fn alias_list(name: &str) -> Aliases {
    Arc::new(HashMap::from([(
        name.to_string(),
        "msg nickserv identify $1".to_string(),
    )]))
}

#[test]
fn an_alias_command_waits_for_the_current_alias_list() {
    set_headless_software_platform();
    let secret = format!("fake-{}", std::process::id());
    let line = format!("/accesso {secret}");

    // Delayed load: the request did not end yet.
    let book = AliasBook::default();
    book.start_session();
    let load = book.begin_load();
    assert!(!line_survives_a_restart(&book, &line));
    assert!(line_survives_a_restart(&book, "plain text"));

    // Failed load: nothing is published.
    assert!(!line_survives_a_restart(&book, &line));

    // The list arrives. The alias name ignores the letter case.
    book.publish(load, alias_list("Accesso"));
    assert!(!line_survives_a_restart(&book, &line));
    assert!(line_survives_a_restart(&book, "/join #rust"));
}

#[test]
fn an_alias_edit_and_an_account_switch_close_the_history_again() {
    set_headless_software_platform();
    let line = format!("/accesso fake-{}", std::process::id());
    let book = AliasBook::default();
    let account_a = book.begin_load();
    book.publish(account_a, alias_list("other"));
    assert!(line_survives_a_restart(&book, &line));

    // An edit is on its way to the worker.
    book.begin_change();
    assert!(!line_survives_a_restart(&book, &line));
    book.publish(book.begin_load(), alias_list("accesso"));
    book.end_change();
    assert!(!line_survives_a_restart(&book, &line));

    // Account B signs in. The late list of account A does not apply.
    book.start_session();
    book.publish(account_a, alias_list("other"));
    assert!(!line_survives_a_restart(&book, &line));
}

#[test]
fn the_compose_box_sends_the_snapshot_that_it_used() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    let book = AliasBook::default();
    book.publish(book.begin_load(), alias_list("accesso"));
    ui_callbacks::register_composer_callbacks(&ui, &worker_tx, &history, &usage, &book);

    ui.invoke_send_chat_message("/alias x whois".into());
    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::SendMessage { aliases: Some(list), changes_aliases: true, .. })
            if list == alias_list("accesso")
    ));
    // The change is pending: the next line has no snapshot.
    ui.invoke_send_chat_message("/x bob".into());
    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::SendMessage {
            aliases: None,
            changes_aliases: false,
            ..
        })
    ));
}

#[test]
fn every_command_of_the_picker_has_a_description() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    for info in cordiale_core::slash::COMMANDS {
        assert_ne!(
            ui.invoke_command_help(info.name.into()),
            "",
            "{}",
            info.name
        );
    }
}

#[test]
fn the_picker_describes_commands_and_aliases() {
    use slint::Model as _;
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, _worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_composer_callbacks(
        &ui,
        &worker_tx,
        &history,
        &usage,
        &AliasBook::default(),
    );
    let aliases = HashMap::from([
        ("hop".to_string(), "cycle $*".to_string()),
        ("caf\u{e9}".to_string(), "join #cafe".to_string()),
    ]);
    ui.set_settings_aliases(Rc::new(slint::VecModel::from(alias_rows(aliases))).into());

    ui.invoke_compose_text_changed("/join".into());
    let command = ui.get_command_suggestions().row_data(0).unwrap();
    assert_eq!(command.syntax, "/join <#channel>[,<#channel>] [key]");
    assert_eq!(
        ui.invoke_command_description(command),
        ui.invoke_command_help("join".into())
    );

    ui.invoke_compose_text_changed("/hop".into());
    let alias = ui.get_command_suggestions().row_data(0).unwrap();
    assert_eq!(alias.name, "hop");
    assert_eq!(alias.expansion, "/cycle $*");
    assert!(ui.invoke_command_description(alias).contains("/cycle $*"));

    // A name with a character outside ASCII keeps its row while typed.
    ui.invoke_compose_text_changed("/caf\u{e9}".into());
    let alias = ui.get_command_suggestions().row_data(0).unwrap();
    assert_eq!(alias.name, "caf\u{e9}");
    assert!(ui.invoke_command_description(alias).contains("/join #cafe"));
}

#[test]
fn typing_continues_after_a_bracket_and_after_enter() {
    use slint::platform::WindowEvent;
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.set_screen("connected".into());
    ui.set_has_selected_channel(true);
    ui.set_current_channel_label("#rust".into());
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_composer_callbacks(
        &ui,
        &worker_tx,
        &history,
        &usage,
        &AliasBook::default(),
    );
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(1200., 800.));
    let settle = || {
        for _ in 0..3 {
            slint::platform::update_timers_and_animations();
            ui.window().take_snapshot().unwrap();
        }
    };
    settle();
    let key = |text: &str| {
        ui.window()
            .dispatch_event(WindowEvent::KeyPressed { text: text.into() });
        ui.window()
            .dispatch_event(WindowEvent::KeyReleased { text: text.into() });
    };
    ui.set_compose_focus_request(ui.get_compose_focus_request() + 1);
    settle();
    for text in ["a", "]", "b", "[", "}", "c"] {
        key(text);
    }
    assert_eq!(ui.get_compose_text(), "a]b[}c");
    // Enter sends and the next message is typed at once, without a click.
    key("\n");
    settle();
    assert_eq!(ui.get_compose_text(), "");
    // Each typed key also queues a draft update: keep only the sent bodies.
    let sent: Vec<String> = std::iter::from_fn(|| worker_rx.try_recv().ok())
        .filter_map(|command| match command {
            WorkerCommand::SendMessage { body, .. } => Some(body),
            _ => None,
        })
        .collect();
    assert_eq!(sent, vec!["a]b[}c".to_string()]);
    key("x");
    key("]");
    assert_eq!(ui.get_compose_text(), "x]");
}

#[test]
fn typing_continues_after_each_send_path_in_every_compose_context() {
    use slint::platform::{Key, PointerEventButton, WindowEvent};
    set_headless_software_platform();
    // (name, query, encrypted query, server command field)
    let contexts = [
        ("channel", false, false, false),
        ("plain query", true, false, false),
        ("encrypted query", true, true, false),
        ("server command field", false, false, true),
    ];
    for (name, query, encrypted, server) in contexts {
        let ui = AppWindow::new().unwrap();
        ui.set_screen("connected".into());
        ui.set_has_selected_channel(true);
        ui.set_current_channel_label("#rust".into());
        ui.set_current_query(query);
        ui.set_current_query_ready(query);
        ui.set_current_query_e2e(encrypted);
        ui.set_current_server_window(server);
        let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
        let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
        let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
        ui_callbacks::register_composer_callbacks(
            &ui,
            &worker_tx,
            &history,
            &usage,
            &AliasBook::default(),
        );
        ui.show().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1200., 800.));
        let settle = || {
            for _ in 0..3 {
                slint::platform::update_timers_and_animations();
                ui.window().take_snapshot().unwrap();
            }
        };
        settle();
        let key = |text: slint::SharedString| {
            ui.window()
                .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
            ui.window()
                .dispatch_event(WindowEvent::KeyReleased { text });
        };
        ui.set_compose_focus_request(ui.get_compose_focus_request() + 1);
        settle();

        // Punctuation, also typed with AltGr held (a layout where `]`
        // needs it), keeps the focus in the field.
        for text in ["a", "]", "b", "[", "}", ";", "'", "\\", "c"] {
            key(text.into());
        }
        ui.window().dispatch_event(WindowEvent::KeyPressed {
            text: Key::AltGr.into(),
        });
        key("]".into());
        ui.window().dispatch_event(WindowEvent::KeyReleased {
            text: Key::AltGr.into(),
        });
        key("d".into());
        assert_eq!(ui.get_compose_text(), "a]b[};'\\c]d", "{name}: typing");

        // Path 1: Enter sends, and the next text is typed at once.
        key("\n".into());
        settle();
        assert_eq!(ui.get_compose_text(), "", "{name}: after Enter");
        key("x".into());
        key("]".into());
        assert_eq!(ui.get_compose_text(), "x]", "{name}: typing after Enter");

        // Keep the sent bodies. Each typed key also queues a draft update.
        let mut sent: Vec<String> = Vec::new();
        let mut drain = |sent: &mut Vec<String>| {
            while let Ok(command) = worker_rx.try_recv() {
                if let WorkerCommand::SendMessage { body, .. } = command {
                    sent.push(body);
                }
            }
        };
        drain(&mut sent);
        assert_eq!(sent, vec!["a]b[};'\\c]d".to_string()], "{name}: Enter body");

        // Path 2: a click on the Send button. The button sits at the right
        // end of the compose bar, left of the members column. The width of
        // the side columns comes from measured text, so it changes with the
        // fonts and the widget style of the host: no fixed x is safe. Scan
        // each row from the window center (in the field) to the right edge,
        // and stop at the first send: in the compose row the scan then never
        // reaches the members column. Try the middle of that row first (window
        // height, 16px padding, half of the 36px row). Only a queued message
        // proves a send: a click on the field can change the text without
        // sending it.
        let mut clicked = false;
        let rows = std::iter::once(766.).chain((0..20).map(|row| 796. - row as f32 * 4.));
        'scan: for y in rows {
            for x in (600..1200).step_by(2) {
                ui.set_compose_text("z".into());
                let position = slint::LogicalPosition::new(x as f32, y);
                ui.window().dispatch_event(WindowEvent::PointerPressed {
                    position,
                    button: PointerEventButton::Left,
                });
                ui.window().dispatch_event(WindowEvent::PointerReleased {
                    position,
                    button: PointerEventButton::Left,
                });
                drain(&mut sent);
                if sent.last().map(String::as_str) == Some("z") {
                    clicked = true;
                    break 'scan;
                }
            }
        }
        assert!(
            clicked,
            "{name}: the Send button was not found (screen {})",
            ui.get_screen()
        );
        assert_eq!(ui.get_compose_text(), "", "{name}: after Send");
        settle();
        key("y".into());
        key("]".into());
        assert_eq!(ui.get_compose_text(), "y]", "{name}: typing after Send");
        drain(&mut sent);
        assert_eq!(
            sent,
            vec!["a]b[};'\\c]d".to_string(), "z".to_string()],
            "{name}: sent bodies"
        );
    }
}

#[test]
fn boot_failure_status_maps_the_failure_kind_to_a_status_kind() {
    assert_eq!(
        boot_failure_status(Some(FailureKind::Status(500))),
        ("boot-me-server-error", "500".to_string())
    );
    assert_eq!(
        boot_failure_status(Some(FailureKind::Status(503))),
        ("boot-me-server-error", "503".to_string())
    );
    assert_eq!(
        boot_failure_status(Some(FailureKind::Timeout)),
        ("boot-me-timeout", String::new())
    );
    assert_eq!(
        boot_failure_status(Some(FailureKind::Connect)),
        ("boot-me-failed", String::new())
    );
    assert_eq!(
        boot_failure_status(Some(FailureKind::Other)),
        ("boot-me-failed", String::new())
    );
    assert_eq!(boot_failure_status(None), ("boot-me-failed", String::new()));
}

#[test]
fn invite_joined_channel_keeps_the_sidebar_spelling() {
    let target = |channel: &str| invite_link::InviteTarget {
        network: "libera".to_string(),
        channel: channel.to_string(),
    };
    let mut state = WorkerState::new();
    // Not known yet: nothing is joined.
    assert_eq!(invite_joined_channel(&state, &target("#cordiale")), None);

    // A pending window is not a joined one.
    state.windows.window_states.insert(
        window_state_key("libera", "#Cordiale"),
        ChannelWindowState::Pending,
    );
    assert_eq!(invite_joined_channel(&state, &target("#cordiale")), None);

    // Joined, but the sidebar has no row: the link spelling is used.
    state.windows.window_states.insert(
        window_state_key("libera", "#Cordiale"),
        ChannelWindowState::Joined,
    );
    assert_eq!(
        invite_joined_channel(&state, &target("#CORDIALE")),
        Some("#CORDIALE".to_string())
    );

    // Joined with a sidebar row: its spelling wins, whatever the link says.
    state.windows.channel_entries = vec![channel_row("libera", "#Cordiale")];
    for link in ["#cordiale", "#CORDIALE", "#Cordiale"] {
        assert_eq!(
            invite_joined_channel(&state, &target(link)),
            Some("#Cordiale".to_string())
        );
    }

    // Another network is not the same window.
    let other = invite_link::InviteTarget {
        network: "oftc".to_string(),
        channel: "#cordiale".to_string(),
    };
    assert_eq!(invite_joined_channel(&state, &other), None);
}

fn identity_draft(nick: &str, ident: &str, realname: &str) -> IdentityDraft {
    IdentityDraft {
        nick: nick.to_string(),
        ident: ident.to_string(),
        realname: realname.to_string(),
        ..IdentityDraft::default()
    }
}

#[test]
fn each_network_keeps_its_own_identity_draft() {
    let mut drafts = IdentityDrafts::default();
    drafts.store("s1", "alpha", identity_draft("", "ida", "Real A"), None);
    drafts.store("s1", "beta", identity_draft("", "idb", ""), None);
    assert_eq!(
        drafts.get("s1", "alpha"),
        identity_draft("", "ida", "Real A")
    );
    assert_eq!(drafts.get("s1", "beta"), identity_draft("", "idb", ""));
    // A network without a draft and another account get an empty form.
    assert_eq!(drafts.get("s1", "gamma"), IdentityDraft::default());
    assert_eq!(drafts.get("s2", "alpha"), IdentityDraft::default());
}

#[test]
fn an_identity_draft_keeps_only_an_edited_nick() {
    let mut drafts = IdentityDrafts::default();
    drafts.store(
        "s1",
        "alpha",
        identity_draft("same", "i", "r"),
        Some("same"),
    );
    assert_eq!(drafts.get("s1", "alpha").nick, "");
    let mut edited = identity_draft("new", "i", "r");
    edited.nick_edited = true;
    drafts.store("s1", "alpha", edited, Some("same"));
    assert_eq!(drafts.get("s1", "alpha").nick, "new");
    // The server changed the nick while the form was open and the user
    // did not edit it: the old form value is not kept.
    drafts.store("s1", "beta", identity_draft("old", "i", "r"), Some("newer"));
    assert_eq!(drafts.get("s1", "beta").nick, "");
    // A form without a network is not kept.
    drafts.store("s1", "", identity_draft("x", "y", "z"), None);
    assert_eq!(drafts.get("s1", ""), IdentityDraft::default());
}

#[test]
fn a_failed_identity_load_shows_the_draft_of_its_network_only() {
    let mut drafts = IdentityDrafts::default();
    drafts.store("s1", "alpha", identity_draft("", "ida", "Real A"), None);
    // The user leaves alpha for beta and the load of beta fails: the form
    // shows the draft of beta, which is empty, and never the values of alpha.
    let shown = drafts.get("s1", "beta");
    assert_eq!(shown, IdentityDraft::default());
    // The server nick still fills an empty form.
    assert!(identity_server_nick_applies(&shown, ""));
}

#[test]
fn a_delayed_identity_response_does_not_change_another_network() {
    // The form shows beta now: a response for alpha is dropped.
    assert!(!identity_load_applies("beta", "alpha"));
    assert!(identity_load_applies("beta", "beta"));
    assert!(!identity_load_applies("", ""));
    // A nick from the draft or typed by the user stays.
    assert!(!identity_server_nick_applies(
        &identity_draft("mine", "", ""),
        ""
    ));
    assert!(!identity_server_nick_applies(
        &IdentityDraft::default(),
        "typed"
    ));
}

#[test]
fn a_queued_identity_draft_of_an_old_selection_is_not_shown() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.set_identity_network("alpha".into());
    ui.set_identity_ident("ida".into());
    // The user selected beta and then gamma while the worker was busy.
    ui.set_settings_network("gamma".into());
    show_identity_draft(&ui, "beta", identity_draft("nb", "idb", "rb"));
    assert_eq!(ui.get_identity_network(), "alpha");
    assert_eq!(ui.get_identity_ident(), "ida");
    show_identity_draft(&ui, "gamma", identity_draft("ng", "idg", "rg"));
    assert_eq!(ui.get_identity_network(), "gamma");
    assert_eq!(ui.get_identity_nick(), "ng");
    assert_eq!(ui.get_identity_ident(), "idg");
    assert_eq!(ui.get_identity_realname(), "rg");
}

#[test]
fn an_identity_draft_does_not_erase_edits_in_the_shown_form() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.set_settings_network("beta".into());
    ui.set_identity_network("beta".into());
    ui.set_identity_ident("typed".into());
    show_identity_draft(&ui, "beta", identity_draft("old", "old", "old"));
    assert_eq!(ui.get_identity_ident(), "typed");
}

#[test]
fn a_failed_load_shows_an_empty_form_for_the_selected_network() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.set_identity_network("alpha".into());
    ui.set_identity_ident("ida".into());
    ui.set_settings_network("beta".into());
    show_identity_draft(&ui, "beta", IdentityDraft::default());
    assert_eq!(ui.get_identity_network(), "beta");
    assert_eq!(ui.get_identity_ident(), "");
}

#[test]
fn a_display_pref_change_keeps_only_the_changed_field() {
    let all = DisplayPrefs {
        colored_nicklist: Some(true),
        show_bottom_bar: Some(false),
        strip_formatting: Some(true),
        show_event_badge: Some(false),
        bold_mentions: Some(true),
        date_format: Some(DateFormat::ALL[1]),
    };
    let bold = display_prefs_for_field(1, &all);
    assert_eq!(
        bold,
        DisplayPrefs {
            bold_mentions: Some(true),
            ..DisplayPrefs::default()
        }
    );
    let date = display_prefs_for_field(5, &all);
    assert_eq!(
        date,
        DisplayPrefs {
            date_format: Some(DateFormat::ALL[1]),
            ..DisplayPrefs::default()
        }
    );
    assert_eq!(display_prefs_for_field(99, &all), DisplayPrefs::default());
}

fn identity_edits(
    network: &str,
    nick: Option<&str>,
    ident: Option<&str>,
    realname: Option<&str>,
) -> IdentityEdits {
    IdentityEdits {
        network: network.to_string(),
        nick: nick.map(str::to_string),
        ident: ident.map(str::to_string),
        realname: realname.map(str::to_string),
    }
}

#[test]
fn identity_field_edit_is_none_until_the_user_edits() {
    assert_eq!(identity_field_edit(false, String::new()), None);
    assert_eq!(identity_field_edit(false, "kept".into()), None);
    assert_eq!(identity_field_edit(true, "new".into()), Some("new".into()));
    assert_eq!(
        identity_field_edit(true, String::new()),
        Some(String::new())
    );
}

#[test]
fn identity_clear_sends_an_empty_value_for_each_field() {
    for (nick, ident, realname) in [
        (Some(""), None, None),
        (None, Some(""), None),
        (None, None, Some("")),
    ] {
        let (network, request) = identity_edits("libera", nick, ident, realname)
            .into_request()
            .expect("a cleared field is a request");
        assert_eq!(network, "libera");
        assert_eq!(request.nick.as_deref(), nick);
        assert_eq!(request.ident.as_deref(), ident);
        assert_eq!(request.realname.as_deref(), realname);
    }
}

#[test]
fn identity_untouched_fields_are_not_sent() {
    assert!(identity_edits("libera", None, None, None)
        .into_request()
        .is_none());
    let (_, request) = identity_edits("libera", None, Some(""), None)
        .into_request()
        .expect("one field is edited");
    let body = serde_json::to_value(&request).expect("serialize");
    assert_eq!(body, serde_json::json!({ "ident": "" }));
}

#[test]
fn identity_edit_sends_the_new_value() {
    let (_, request) = identity_edits("libera", Some("alice"), None, Some("Alice A"))
        .into_request()
        .expect("edited fields are a request");
    let body = serde_json::to_value(&request).expect("serialize");
    assert_eq!(
        body,
        serde_json::json!({ "nick": "alice", "realname": "Alice A" })
    );
}

fn identity_window_with_edits() -> (
    AppWindow,
    tokio::sync::mpsc::UnboundedReceiver<WorkerCommand>,
    tokio::sync::mpsc::UnboundedSender<WorkerCommand>,
) {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, worker_rx) = tokio::sync::mpsc::unbounded_channel();
    ui_callbacks::register_settings_callbacks(&ui, &worker_tx, &AliasBook::default());
    ui.set_settings_network("libera".into());
    ui.set_identity_network("libera".into());
    ui.set_identity_nick("alice".into());
    ui.set_identity_ident("".into());
    ui.set_identity_realname("Alice A".into());
    ui.set_identity_nick_edited(true);
    ui.set_identity_ident_edited(true);
    ui.set_identity_realname_edited(true);
    (ui, worker_rx, worker_tx)
}

#[test]
fn selecting_the_same_network_keeps_the_identity_edits() {
    let (ui, mut worker_rx, _tx) = identity_window_with_edits();
    ui.invoke_settings_network_selected("libera".into());
    match worker_rx.try_recv() {
        Ok(WorkerCommand::SettingsNetworkSelected {
            network, leaving, ..
        }) => {
            assert_eq!(network, "libera");
            let (from, draft) = leaving.expect("the shown form is kept");
            assert_eq!(from, "libera");
            assert_eq!(draft.ident, "");
            assert!(draft.ident_edited);
            assert!(draft.nick_edited);
        }
        _ => panic!("expected SettingsNetworkSelected"),
    }
    assert_eq!(ui.get_identity_realname().as_str(), "Alice A");
    assert!(ui.get_identity_ident_edited());
    ui.invoke_identity_save_requested();
    match worker_rx.try_recv() {
        Ok(WorkerCommand::IdentitySave(edits)) => {
            assert_eq!(edits.network, "libera");
            assert_eq!(edits.nick.as_deref(), Some("alice"));
            assert_eq!(edits.ident.as_deref(), Some(""));
            assert_eq!(edits.realname.as_deref(), Some("Alice A"));
        }
        _ => panic!("expected IdentitySave"),
    }
}

#[test]
fn selecting_another_network_resets_the_identity_edits() {
    let (ui, mut worker_rx, _tx) = identity_window_with_edits();
    ui.invoke_settings_network_selected("oftc".into());
    match worker_rx.try_recv() {
        Ok(WorkerCommand::SettingsNetworkSelected {
            network, leaving, ..
        }) => {
            assert_eq!(network, "oftc");
            let (from, draft) = leaving.expect("the shown form is kept");
            assert_eq!(from, "libera");
            assert_eq!(draft.realname, "Alice A");
            assert!(draft.realname_edited);
        }
        _ => panic!("expected SettingsNetworkSelected"),
    }
    assert_eq!(ui.get_settings_network().as_str(), "oftc");
    // The form of the new network shows when its draft arrives.
    show_identity_draft(&ui, "oftc", IdentityDraft::default());
    assert_eq!(ui.get_identity_network().as_str(), "oftc");
    assert!(ui.get_identity_realname().is_empty());
    assert!(!ui.get_identity_realname_edited());
    ui.invoke_identity_save_requested();
    match worker_rx.try_recv() {
        Ok(WorkerCommand::IdentitySave(edits)) => {
            assert_eq!(edits.network, "oftc");
            assert_eq!(edits.nick, None);
            assert_eq!(edits.ident, None);
            assert_eq!(edits.realname, None);
        }
        _ => panic!("expected IdentitySave"),
    }
}

#[test]
fn a_loaded_nick_does_not_replace_an_edited_nick() {
    let (ui, _rx, _tx) = identity_window_with_edits();
    apply_loaded_nick(&ui, "server".to_string());
    assert_eq!(ui.get_identity_nick().as_str(), "alice");
    reset_identity_edits(&ui);
    apply_loaded_nick(&ui, "server".to_string());
    assert_eq!(ui.get_identity_nick().as_str(), "server");
}

#[test]
fn identity_clear_keeps_the_network_it_was_made_on() {
    let first = identity_edits("libera", None, Some(""), None);
    let second = identity_edits("oftc", Some("bob"), None, None);
    assert_eq!(first.into_request().expect("request").0, "libera");
    assert_eq!(second.into_request().expect("request").0, "oftc");
    assert!(identity_edits("", None, Some(""), None)
        .into_request()
        .is_none());
}

fn reviewed_temp_file(bytes: &[u8]) -> tempfile::TempPath {
    use std::io::Write;
    let mut file = tempfile::Builder::new()
        .prefix("cordiale-reviewed-")
        .tempfile()
        .unwrap();
    file.write_all(bytes).unwrap();
    file.into_temp_path()
}

#[test]
fn a_source_that_changed_after_the_preview_uploads_the_reviewed_bytes() {
    let path = reviewed_temp_file(b"the file in the preview");
    let reviewed = reviewed_file::ReviewedFile::capture(path.to_path_buf()).unwrap();
    assert!(reviewed.is_unchanged());
    // Another file with the same size takes the place of the reviewed one.
    std::fs::write(&path, b"the file in the PREVIEW").unwrap();
    assert!(reviewed.is_unchanged());
    let staged = stage_upload_file(&reviewed, None).unwrap();
    assert_eq!(
        std::fs::read(&staged.path).unwrap(),
        b"the file in the preview"
    );
}

#[test]
fn a_snapshot_that_changed_is_not_uploaded() {
    let path = reviewed_temp_file(b"the file in the preview");
    let reviewed = reviewed_file::ReviewedFile::capture(path.to_path_buf()).unwrap();
    assert_ne!(reviewed.source(), reviewed.path());
    std::fs::write(reviewed.source(), b"another file with other bytes").unwrap();
    assert!(!reviewed.is_unchanged());
    assert!(matches!(
        stage_upload_file(&reviewed, None),
        Err("attach-source-changed")
    ));
}

#[test]
fn the_snapshot_goes_when_the_last_owner_drops_it() {
    let path = reviewed_temp_file(b"reviewed bytes");
    let reviewed = reviewed_file::ReviewedFile::capture(path.to_path_buf()).unwrap();
    let snapshot = reviewed.source().to_path_buf();
    let other = reviewed.clone();
    drop(reviewed);
    assert!(snapshot.exists());
    drop(other);
    assert!(!snapshot.exists());
    assert!(path.exists());
}

#[test]
fn a_cancelled_review_does_not_touch_another_upload_of_the_same_path() {
    let path = reviewed_temp_file(b"first");
    let first = reviewed_file::ReviewedFile::capture(path.to_path_buf()).unwrap();
    let second = reviewed_file::ReviewedFile::capture(path.to_path_buf()).unwrap();
    // The second preview is cancelled: its capture is dropped.
    drop(second);
    std::fs::write(&path, b"second and longer").unwrap();
    let staged = stage_upload_file(&first, None).unwrap();
    assert_eq!(std::fs::read(&staged.path).unwrap(), b"first");
}

#[test]
fn two_uploads_of_one_path_keep_their_own_check() {
    let path = reviewed_temp_file(b"reviewed bytes");
    let first = reviewed_file::ReviewedFile::capture(path.to_path_buf()).unwrap();
    let second = reviewed_file::ReviewedFile::capture(path.to_path_buf()).unwrap();
    // The first upload reads the unchanged file and ends.
    let staged = stage_upload_file(&first, None).unwrap();
    assert_eq!(std::fs::read(&staged.path).unwrap(), b"reviewed bytes");
    let copy = staged.path.clone();
    drop(staged);
    assert!(!copy.exists());
    // The file changes while the second upload waits.
    std::fs::write(&path, b"changed while waiting").unwrap();
    let staged = stage_upload_file(&second, None).unwrap();
    assert_eq!(std::fs::read(&staged.path).unwrap(), b"reviewed bytes");
}

#[test]
fn the_preview_reads_the_snapshot_not_the_original() {
    let path = reviewed_temp_file(b"first image bytes");
    let reviewed = reviewed_file::ReviewedFile::capture(path.to_path_buf()).unwrap();
    let _ = image_preview_pixels(reviewed.source());
    std::fs::write(&path, b"another image with other bytes").unwrap();
    assert_eq!(
        std::fs::read(reviewed.source()).unwrap(),
        b"first image bytes"
    );
}

#[test]
fn a_source_that_vanished_still_uploads_the_snapshot() {
    let path = reviewed_temp_file(b"reviewed bytes");
    let reviewed = reviewed_file::ReviewedFile::capture(path.to_path_buf()).unwrap();
    std::fs::remove_file(&path).ok();
    assert!(reviewed.is_unchanged());
    assert!(reviewed_file::ReviewedFile::capture(path.to_path_buf()).is_err());
}

#[test]
fn a_file_without_a_preview_is_never_refused_for_a_change() {
    let path = reviewed_temp_file(b"first");
    let file = reviewed_file::ReviewedFile::unreviewed(path.to_path_buf());
    std::fs::write(&path, b"second and longer").unwrap();
    assert!(file.is_unchanged());
    assert!(stage_upload_file(&file, None).is_ok());
}

/// A window with an open confirmation that waits for its private copy.
fn window_waiting_for_a_copy() -> (
    AppWindow,
    tokio::sync::mpsc::UnboundedSender<WorkerCommand>,
    tokio::sync::mpsc::UnboundedReceiver<WorkerCommand>,
    u64,
) {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let generation = next_preview_generation();
    let target = test_target("#chan", false);
    set_attach_target(&ui, Some(target.clone()));
    set_confirm_target(target);
    ui.set_upload_confirm_open(true);
    ui.set_upload_confirm_loading(true);
    ui.set_upload_confirm_ready(false);
    (ui, tx, rx, generation)
}

#[test]
fn a_finished_copy_of_the_open_confirmation_can_be_sent() {
    let (ui, tx, mut rx, generation) = window_waiting_for_a_copy();
    let path = reviewed_temp_file(b"notes");
    let captured = reviewed_file::ReviewedFile::capture(path.to_path_buf());
    finish_capture(&ui, path.to_path_buf(), generation, captured);
    assert!(ui.get_upload_confirm_ready());
    assert!(!ui.get_upload_confirm_loading());
    assert_eq!(
        ui.get_upload_confirm_size().to_string(),
        format_file_size(5).to_string()
    );
    finish_upload_confirm(&ui, &tx, true);
    assert!(!ui.get_upload_confirm_open());
    assert!(matches!(rx.try_recv(), Ok(WorkerCommand::AttachFile(..))));
}

#[test]
fn send_before_the_copy_ends_does_nothing() {
    let (ui, tx, mut rx, _generation) = window_waiting_for_a_copy();
    finish_upload_confirm(&ui, &tx, true);
    assert!(ui.get_upload_confirm_open());
    assert!(rx.try_recv().is_err());
}

#[test]
fn a_copy_that_ends_after_cancel_is_dropped() {
    let (ui, tx, mut rx, generation) = window_waiting_for_a_copy();
    finish_upload_confirm(&ui, &tx, false);
    let path = reviewed_temp_file(b"notes");
    let captured = reviewed_file::ReviewedFile::capture(path.to_path_buf());
    finish_capture(&ui, path.to_path_buf(), generation, captured);
    assert!(!ui.get_upload_confirm_open());
    assert!(!ui.get_upload_confirm_ready());
    assert!(PENDING_UPLOAD.with(|pending| pending.borrow().is_none()));
    assert!(rx.try_recv().is_err());
}

#[test]
fn a_copy_that_ends_after_a_discard_is_dropped() {
    let (ui, _tx, _rx, generation) = window_waiting_for_a_copy();
    discard_pending_upload();
    let path = reviewed_temp_file(b"notes");
    let captured = reviewed_file::ReviewedFile::capture(path.to_path_buf());
    finish_capture(&ui, path.to_path_buf(), generation, captured);
    assert!(!ui.get_upload_confirm_ready());
    assert!(PENDING_UPLOAD.with(|pending| pending.borrow().is_none()));
}

#[test]
fn a_failed_copy_closes_the_popup_and_reports_the_failure() {
    let (ui, _tx, _rx, generation) = window_waiting_for_a_copy();
    let missing = std::path::PathBuf::from("cordiale-test-missing-file.txt");
    let captured = reviewed_file::ReviewedFile::capture(missing.clone());
    assert!(captured.is_err());
    finish_capture(&ui, missing, generation, captured);
    assert!(!ui.get_upload_confirm_open());
    assert_eq!(ui.get_status_kind(), "attach-read-failed");
}

#[test]
fn the_lifetime_picked_during_the_copy_stays() {
    let (ui, _tx, _rx, generation) = window_waiting_for_a_copy();
    ui.set_upload_confirm_ttl_index(2);
    let path = reviewed_temp_file(b"notes");
    let captured = reviewed_file::ReviewedFile::capture(path.to_path_buf());
    finish_capture(&ui, path.to_path_buf(), generation, captured);
    assert_eq!(ui.get_upload_confirm_ttl_index(), 2);
}

/// A file of `len` bytes, without the cost of writing them.
fn sized_file(dir: &std::path::Path, name: &str, len: u64) -> std::path::PathBuf {
    let path = dir.join(name);
    let file = std::fs::File::create(&path).expect("create");
    file.set_len(len).expect("size");
    path
}

fn attach_cancel_flag() -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    ATTACH_REQUEST.with(|request| std::sync::Arc::clone(&request.borrow().cancel))
}

#[test]
fn replace_and_cancel_stop_the_copy_that_nobody_waits_for() {
    use std::sync::atomic::Ordering;
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    ui.set_pref_upload_confirm(true);
    let dir = tempfile::tempdir().expect("test folder");
    let mut flags = Vec::new();
    for name in ["a.txt", "b.txt", "c.txt"] {
        let path = sized_file(dir.path(), name, 8 * 1024 * 1024);
        attach_to(&ui, &tx, path, test_target("#chan", false));
        flags.push(attach_cancel_flag());
    }
    assert!(flags[0].load(Ordering::Relaxed));
    assert!(flags[1].load(Ordering::Relaxed));
    assert!(!flags[2].load(Ordering::Relaxed));
    finish_upload_confirm(&ui, &tx, false);
    assert!(flags[2].load(Ordering::Relaxed));
    assert!(rx.try_recv().is_err());
}

#[test]
fn a_refused_file_gets_no_copy() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    ui.set_pref_upload_confirm(true);
    UI_UPLOAD_LIMITS.with(|limits| {
        *limits.borrow_mut() = Some(UploadLimits {
            host: "embedded".into(),
            image_bytes: 10,
            video_bytes: 10,
            video_seconds: None,
            document_bytes: 10,
            audio_bytes: 10,
        });
    });
    ui.set_server_upload_limits_known(true);
    let dir = tempfile::tempdir().expect("test folder");
    // The type needs no read of the file: no popup opens.
    let path = sized_file(dir.path(), "large.exe", 8 * 1024 * 1024);
    attach_to(&ui, &tx, path, test_target("#chan", false));
    assert_eq!(ui.get_status_kind(), "attach-unsupported-type");
    assert!(!ui.get_upload_confirm_open());
    assert!(ATTACH_REQUEST.with(|request| request.borrow().copying.is_none()));
    let large = sized_file(dir.path(), "large.txt", 8 * 1024 * 1024);
    let missing = dir.path().join("missing.txt");
    for (path, kind) in [(large, "attach-too-large"), (missing, "attach-read-failed")] {
        attach_to(&ui, &tx, path.clone(), test_target("#chan", false));
        // The popup opens before anything reads the file.
        assert!(ui.get_upload_confirm_open());
        // No event loop runs here: hand over the size directly.
        let generation = PREVIEW_GENERATION.with(std::cell::Cell::get);
        let len = attach_file_len(&path);
        finish_preflight(&ui, path, generation, len);
        assert_eq!(ui.get_status_kind(), kind);
        assert!(!ui.get_upload_confirm_open());
        assert!(ATTACH_REQUEST.with(|request| request.borrow().copying.is_none()));
    }
    assert!(rx.try_recv().is_err());
}

#[test]
fn a_size_that_arrives_after_cancel_starts_no_copy() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    ui.set_pref_upload_confirm(true);
    let dir = tempfile::tempdir().expect("test folder");
    let path = sized_file(dir.path(), "a.txt", 8 * 1024 * 1024);
    attach_to(&ui, &tx, path.clone(), test_target("#chan", false));
    let generation = PREVIEW_GENERATION.with(std::cell::Cell::get);
    finish_upload_confirm(&ui, &tx, false);
    let len = attach_file_len(&path);
    finish_preflight(&ui, path, generation, len);
    assert!(!ui.get_upload_confirm_open());
    assert!(ATTACH_REQUEST.with(|request| request.borrow().copying.is_none()));
    assert!(rx.try_recv().is_err());
}

#[test]
fn the_check_before_a_copy_keeps_the_shrink_path() {
    let video = Some(UploadCategory::Video);
    assert_eq!(attach_refusal(video, 11, Some(10), true, false), None);
    assert_eq!(
        attach_refusal(video, 11, Some(10), false, false),
        Some("attach-too-large")
    );
    assert_eq!(attach_refusal(video, 10, Some(10), false, false), None);
    assert_eq!(attach_refusal(video, 11, None, false, false), None);
    assert_eq!(
        attach_refusal(video, 1, None, true, true),
        Some("attach-failed")
    );
    assert_eq!(
        attach_refusal(None, 1, None, true, false),
        Some("attach-unsupported-type")
    );
}

/// A history row of a failed DCC transfer with `event` as `meta.event`.
fn dcc_result_row(event: Value) -> Value {
    serde_json::json!({
        "id": 7,
        "kind": "server_event",
        "sender": "grappa",
        "body": "Server body",
        "meta": {"event": event}
    })
}

/// The row the chat pane shows for a history row.
fn shown_dcc_row(ui: &AppWindow, payload: &Value) -> ChatLine {
    use slint::Model as _;
    let message = history::render_history_entry(payload);
    show_chat_lines(ui, chat_lines_model(&[message], true));
    ui.get_chat_lines().row_data(0).expect("one row")
}

#[test]
fn every_dcc_result_shape_shows_its_sentence_with_the_event_values() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let file = "my *a* [b].zip";
    let with_file = |code: &str| serde_json::json!({"code": code, "nick": "bob", "file": file});
    let plain = |code: &str| serde_json::json!({"code": code, "nick": "bob"});
    let cases = [
        (with_file("dcc_expired"), "the offer expired."),
        (
            with_file("dcc_connect_refused"),
            "the connection was refused.",
        ),
        (
            with_file("dcc_connect_timeout"),
            "the connection timed out.",
        ),
        (
            with_file("dcc_idle_timeout"),
            "the transfer stopped receiving data.",
        ),
        (
            serde_json::json!({"code": "dcc_short_transfer", "nick": "bob", "file": file,
                "received": 10, "declared": 99}),
            "the transfer ended early, 10 of 99 bytes received.",
        ),
        (
            serde_json::json!({"code": "dcc_too_slow", "nick": "bob", "file": file,
                "received": 10, "declared": 99, "seconds": 30}),
            "the transfer was too slow, 10 of 99 bytes received in 30 s.",
        ),
        (
            serde_json::json!({"code": "dcc_tcp", "nick": "bob", "file": file,
                "reason": "econnreset"}),
            "network error (econnreset).",
        ),
        (
            serde_json::json!({"code": "dcc_fs", "nick": "bob", "file": file,
                "reason": "enospc"}),
            "file system error (enospc).",
        ),
    ];
    for (event, tail) in cases {
        let line = shown_dcc_row(&ui, &dcc_result_row(event));
        let expected = format!("DCC from bob, {file}: {tail}");
        assert_eq!(line.selectable_body, expected.as_str());
        assert!(line.selectable);
        assert!(chat_row_text(&line).ends_with(&expected));
        assert_eq!(line.reply_body, "Server body");
    }
    let cases = [
        (plain("dcc_passive"), "passive transfers are not supported."),
        (plain("dcc_malformed"), "the request is not valid."),
        (plain("dcc_address"), "the sender address is not allowed."),
        (plain("dcc_spool"), "the server cannot store the file."),
        (plain("dcc_too_many"), "there are too many transfers."),
        (
            serde_json::json!({"code": "dcc_subcommand", "nick": "bob", "verb": "CHAT"}),
            "the command CHAT is not supported.",
        ),
        (
            serde_json::json!({"code": "dcc_too_large", "nick": "bob", "mb": 1.5}),
            "the file is larger than the limit of 1.5 MB.",
        ),
        (
            serde_json::json!({"code": "dcc_daily", "nick": "bob", "n": 5}),
            "you reached the daily limit of transfers (5).",
        ),
    ];
    for (event, tail) in cases {
        let line = shown_dcc_row(&ui, &dcc_result_row(event));
        assert_eq!(
            line.selectable_body,
            format!("DCC from bob: {tail}").as_str()
        );
    }
    let nameless = serde_json::json!({"code": "dcc_expired", "nick": "bob", "file": null});
    assert_eq!(
        shown_dcc_row(&ui, &dcc_result_row(nameless)).selectable_body,
        "DCC from bob, unnamed file: the offer expired."
    );
}

/// A `$server` row of a failed connection with `failure` as
/// `meta.link_failure`.
fn link_failure_row(failure: Value) -> Value {
    serde_json::json!({
        "id": 8,
        "kind": "server_event",
        "sender": "grappa",
        "body": "Server body",
        "meta": {"link_failure": failure}
    })
}

#[test]
fn every_link_failure_code_shows_its_message_with_the_server_reason() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let cases = [
        ("link_refused", "The IRC server refused the connection"),
        ("link_timeout", "The connection timed out"),
        ("link_host_unreachable", "The IRC server is unreachable"),
        ("link_network_unreachable", "The network is unreachable"),
        ("link_reset", "The connection was reset"),
        ("link_dns", "The IRC server name was not found"),
        ("link_closed", "The connection was closed"),
    ];
    assert_eq!(cases.map(|(code, _)| code), link_failure::CODES);
    for (code, message) in cases {
        let row = link_failure_row(serde_json::json!({"code": code, "reason": "a *b* [c]"}));
        let expected = format!("{message}: a *b* [c]");
        let line = shown_dcc_row(&ui, &row);
        assert_eq!(line.selectable_body, expected.as_str());
        assert!(chat_row_text(&line).ends_with(&expected));
        assert_eq!(line.reply_body, "Server body");
        // The live path reads the same row with an event name.
        let live = render_message(&row, Some("message"));
        let history = history::render_history_entry(&row);
        assert_eq!(live.dcc_result, history.dcc_result);
    }
    let empty = link_failure_row(serde_json::json!({"code": "link_dns", "reason": ""}));
    assert_eq!(
        shown_dcc_row(&ui, &empty).selectable_body,
        "The IRC server name was not found"
    );
}

#[test]
fn a_row_without_a_known_link_failure_keeps_the_server_body() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let old_row = serde_json::json!({
        "id": 8, "kind": "server_event", "sender": "grappa", "body": "Server body"
    });
    let shapes = [
        serde_json::json!(null),
        serde_json::json!("link_refused"),
        serde_json::json!({}),
        serde_json::json!({"reason": "connection refused"}),
        serde_json::json!({"code": 7, "reason": "connection refused"}),
        serde_json::json!({"code": "link_future", "reason": "connection refused"}),
        // A code of the connection status that is not a link code.
        serde_json::json!({"code": "k_line", "reason": "You are banned"}),
        serde_json::json!({"code": "link_refused"}),
        serde_json::json!({"code": "link_refused", "reason": null}),
    ];
    for row in std::iter::once(old_row).chain(shapes.into_iter().map(link_failure_row)) {
        let line = shown_dcc_row(&ui, &row);
        assert!(line.dcc_result.code.is_empty(), "{row}");
        assert_eq!(line.selectable_body, "Server body", "{row}");
        assert!(chat_row_text(&line).ends_with("Server body"), "{row}");
    }
}

/// Saves the fake accounts A and B on one server, B last, then reads the
/// file again as a restart does.
fn servers_file_after_restart(server_url: &str) -> persistence::ServersFile {
    let mut file = persistence::ServersFile::default();
    file.remember_profile(server_url, "account-a");
    file.remember_profile(server_url, "account-b");
    let saved = serde_json::to_string(&file).unwrap();
    serde_json::from_str(&saved).unwrap()
}

#[test]
fn the_selected_profile_is_the_saved_profile_after_a_restart() {
    let server_url = "https://irc.example.test";
    let file = servers_file_after_restart(server_url);

    let profile = select_saved_profile(&file, server_url).unwrap();

    assert_eq!(profile.identifier, "account-b");
    assert_eq!(profile.server_base_url, server_url);
}

#[test]
fn an_unavailable_selection_falls_back_to_the_first_remembered_profile() {
    let server_url = "https://irc.example.test";
    let mut file = servers_file_after_restart(server_url);
    let identifier = |file: &persistence::ServersFile| {
        select_saved_profile(file, server_url).map(|profile| profile.identifier.clone())
    };

    // The selected profile is not remembered.
    file.profiles[1].remembered = false;
    assert_eq!(identifier(&file).as_deref(), Some("account-a"));

    // The selection names a profile of another server only.
    file.remember_profile("https://other.example.test", "account-c");
    assert_eq!(identifier(&file).as_deref(), Some("account-a"));

    file.profiles[0].remembered = false;
    assert_eq!(identifier(&file), None);
}

#[test]
fn a_row_without_a_known_dcc_event_keeps_the_server_body() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let old_row = serde_json::json!({
        "id": 7, "kind": "server_event", "sender": "grappa", "body": "Server body"
    });
    let rows = [
        old_row,
        dcc_result_row(serde_json::json!({"code": "dcc_future", "nick": "bob"})),
        // A known code with a missing value.
        dcc_result_row(serde_json::json!({"code": "dcc_daily", "nick": "bob"})),
        dcc_result_row(serde_json::json!({"code": "dcc_expired"})),
    ];
    for row in rows {
        let line = shown_dcc_row(&ui, &row);
        assert!(line.dcc_result.code.is_empty(), "{row}");
        assert_eq!(line.selectable_body, "Server body", "{row}");
        assert!(chat_row_text(&line).ends_with("Server body"), "{row}");
    }
}

/// Fills every value of the Security page with fake data.
fn fill_security_page(ui: &AppWindow, label: &str) {
    let text = || slint::SharedString::from(label);
    let list = || slint::ModelRc::new(slint::VecModel::from(vec![text()]));
    let image = || slint::Image::from_rgb8(slint::SharedPixelBuffer::new(1, 1));
    ui.set_settings_section("security".into());
    ui.set_security_totp_state(text());
    ui.set_security_totp_step(text());
    ui.set_security_totp_secret(text());
    ui.set_security_totp_uri(text());
    ui.set_security_totp_qr(image());
    ui.set_security_recovery_codes(list());
    ui.set_security_totp_error(text());
    ui.set_security_totp_busy(true);
    ui.set_security_password(text());
    ui.set_security_totp_code(text());
    ui.set_security_share_link(text());
    ui.set_security_share_qr(image());
    ui.set_security_share_expires(text());
    ui.set_security_share_error(text());
    ui.set_security_share_busy(true);
    ui.set_security_passkey_state(text());
    ui.set_security_passkey_mode(text());
    ui.set_security_passkeys(slint::ModelRc::new(slint::VecModel::from(vec![
        PasskeyRow {
            id: text(),
            name: text(),
            added: text(),
            last_used: text(),
        },
    ])));
    ui.set_security_passkey_error(text());
    ui.set_security_passkey_busy(true);
    ui.set_security_passkey_password(text());
    ui.set_security_passkey_name(text());
    ui.set_security_passwordless_codes(list());
    ui.set_passkey_origin_saved(true);
}

fn assert_security_page_is_empty(ui: &AppWindow) {
    use slint::Model as _;
    for value in [
        ui.get_security_totp_state(),
        ui.get_security_totp_step(),
        ui.get_security_totp_secret(),
        ui.get_security_totp_uri(),
        ui.get_security_totp_error(),
        ui.get_security_password(),
        ui.get_security_totp_code(),
        ui.get_security_share_link(),
        ui.get_security_share_expires(),
        ui.get_security_share_error(),
        ui.get_security_passkey_state(),
        ui.get_security_passkey_mode(),
        ui.get_security_passkey_error(),
        ui.get_security_passkey_password(),
        ui.get_security_passkey_name(),
    ] {
        assert_eq!(value, "");
    }
    assert_eq!(ui.get_security_totp_qr().size().width, 0);
    assert_eq!(ui.get_security_share_qr().size().width, 0);
    assert_eq!(ui.get_security_recovery_codes().row_count(), 0);
    assert_eq!(ui.get_security_passwordless_codes().row_count(), 0);
    assert_eq!(ui.get_security_passkeys().row_count(), 0);
    assert!(!ui.get_security_totp_busy());
    assert!(!ui.get_security_share_busy());
    assert!(!ui.get_security_passkey_busy());
    assert!(!ui.get_passkey_origin_saved());
}

#[test]
fn the_security_page_of_one_session_never_reaches_the_next() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let first = next_security_session();
    let second = next_security_session();
    assert_ne!(first, second);

    ui.set_security_session(first);
    fill_security_page(&ui, "first-account");
    // Sign-out or account change: nothing stays.
    reset_security_page(&ui);
    assert_security_page_is_empty(&ui);
    assert_eq!(ui.get_settings_section(), "general");

    // A late reply of the first session, before and after the next sign-in.
    let late = |ui: &AppWindow| fill_security_page(ui, "first-account");
    apply_security_reply(&ui, first, late);
    assert_security_page_is_empty(&ui);
    ui.set_security_session(second);
    apply_security_reply(&ui, first, late);
    assert_security_page_is_empty(&ui);

    // The new session loads its own data.
    apply_security_reply(&ui, second, |ui| {
        ui.set_security_totp_state("second-account".into());
    });
    assert_eq!(ui.get_security_totp_state(), "second-account");
    assert_eq!(ui.get_security_totp_secret(), "");
}

#[test]
fn a_late_account_language_reply_translates_the_shown_dcc_row() {
    use cordiale_core::persistence::Language;
    use cordiale_core::rest::AccountLanguage;
    use slint::Model as _;

    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    // The translation is local to this thread. The reply is English, so the
    // date language of the parallel tests does not change.
    slint::select_bundled_translation("it").unwrap();
    let old_session = begin_prefs_session();
    let session = begin_prefs_session();

    // The history row is on screen before the account reply arrives.
    let row =
        dcc_result_row(serde_json::json!({"code": "dcc_expired", "nick": "bob", "file": "a.zip"}));
    let italian = "DCC da bob, a.zip: l’offerta è scaduta.";
    assert_eq!(shown_dcc_row(&ui, &row).selectable_body, italian);
    let shown = || ui.get_chat_lines().row_data(0).expect("one row");
    let reply = |session| {
        apply_account_language(
            &ui,
            AccountLanguage::Known(Language::En),
            None,
            session,
            local_choices(),
        )
    };

    assert_eq!(reply(old_session), None);
    assert_eq!(shown().selectable_body, italian);

    assert_eq!(reply(session), Some(Language::En));
    let english = "DCC from bob, a.zip: the offer expired.";
    let line = shown();
    assert_eq!(line.selectable_body, english);
    assert_eq!(line.dcc_result.text, english);
    assert!(chat_row_text(&line).ends_with(english));
    assert_eq!(line.dcc_result.file, "a.zip");
    assert_eq!(line.reply_body, "Server body");
}

#[test]
fn ending_the_session_stops_the_read_cursor_retry() {
    let (url, log) = recording_server_with(|_| (503, "{}"));
    let runtime = network_test_runtime();
    let _guard = runtime.enter();
    let mut state = WorkerState::new();
    state.conn.client = Some(GrappaClient::new(url));
    state.conn.token = Some("test-token".to_string());
    assert!(write_back_read_cursor_through(&mut state, "net", "#a", 10));
    runtime.block_on(async {
        for _ in 0..500 {
            if !log.lock().expect("log").is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    assert_eq!(log.lock().expect("log").len(), 1);

    stop_read_cursor_sync(&state);
    state = WorkerState::new();
    // Longer than the delay before the first retry.
    let wait = read_cursor_sync::retry_delay(1) + std::time::Duration::from_millis(500);
    runtime.block_on(async { tokio::time::sleep(wait).await });

    assert_eq!(log.lock().expect("log").len(), 1);
    assert!(state.windows.read_cursors.is_empty());
}

const FIRST_SERVER: &str = "https://one.example.invalid";
const SECOND_SERVER: &str = "https://two.example.invalid";

/// Built at run time: no password literal in the sources.
fn placeholder_password() -> String {
    format!("placeholder-{}", std::process::id())
}

/// Shows the saved values of the first of two fake profiles.
fn show_first_profile(ui: &AppWindow) {
    ui.set_server_url(FIRST_SERVER.into());
    ui.set_identifier("first".into());
    fill_saved_password(ui, FIRST_SERVER, "first", &placeholder_password());
}

/// Clicks down the middle of `screen` and types one character, until the
/// text that `read` returns changes, as a manual edit of that field does.
fn type_in_field(ui: &AppWindow, screen: &str, read: impl Fn(&AppWindow) -> slint::SharedString) {
    use slint::platform::{PointerEventButton, WindowEvent};
    let settle = || {
        for _ in 0..3 {
            slint::platform::update_timers_and_animations();
            ui.window().take_snapshot().unwrap();
        }
    };
    for y in (8..800).step_by(8) {
        ui.set_screen(screen.into());
        show_first_profile(ui);
        settle();
        let before = read(ui);
        let position = slint::LogicalPosition::new(600., y as f32);
        let button = PointerEventButton::Left;
        ui.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        ui.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
        ui.window()
            .dispatch_event(WindowEvent::KeyPressed { text: "x".into() });
        ui.window()
            .dispatch_event(WindowEvent::KeyReleased { text: "x".into() });
        settle();
        if read(ui) != before {
            return;
        }
    }
    panic!("no field found on the {screen} screen");
}

#[test]
fn a_manual_server_or_account_edit_clears_the_saved_password() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(1200., 800.));
    for screen in ["connect", "share", "recover"] {
        type_in_field(&ui, screen, |ui| ui.get_server_url());
        assert_eq!(ui.get_password(), "", "{screen}: server edit");
        assert_eq!(ui.get_saved_password_server_url(), "");
    }
    for screen in ["connect", "recover"] {
        type_in_field(&ui, screen, |ui| ui.get_identifier());
        assert_eq!(ui.get_password(), "", "{screen}: account edit");
        assert_eq!(ui.get_saved_password_identifier(), "");
    }
    // A value that the user edits is a typed value.
    // An edit of another field empties the password, so ignore that.
    type_in_field(&ui, "connect", |ui| {
        let value = ui.get_password();
        if value.is_empty() {
            placeholder_password().into()
        } else {
            value
        }
    });
    assert!(ui.get_password().contains('x'));
    assert_eq!(ui.get_saved_password_server_url(), "");
    assert_eq!(ui.get_saved_password_identifier(), "");
}

#[test]
fn selecting_the_second_server_shows_no_password_of_the_first() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, _worker_rx) = tokio::sync::mpsc::unbounded_channel();
    ui_callbacks::register_connect_callbacks(&ui, &worker_tx);
    show_first_profile(&ui);
    ui.invoke_server_selected(SECOND_SERVER.into());
    assert_eq!(ui.get_password(), "");
    assert_eq!(ui.get_saved_password_server_url(), "");
}

#[test]
fn connect_does_not_send_the_saved_password_of_another_profile() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    // No worker reads the channel, so nothing goes to the network.
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    ui_callbacks::register_connect_callbacks(&ui, &worker_tx);
    for (server_url, identifier) in [(SECOND_SERVER, "first"), (FIRST_SERVER, "second")] {
        show_first_profile(&ui);
        ui.invoke_connect_requested(server_url.into(), identifier.into(), ui.get_password());
        assert!(worker_rx.try_recv().is_err(), "{server_url} {identifier}");
        assert_eq!(ui.get_password(), "");
    }
    // The owner of the value can use it, also with a trailing slash.
    show_first_profile(&ui);
    let typed_url = format!("{FIRST_SERVER}/");
    ui.invoke_connect_requested(typed_url.into(), "first".into(), ui.get_password());
    let Ok(WorkerCommand::Connect {
        credential: ConnectCredential::FormValue(sent),
        ..
    }) = worker_rx.try_recv()
    else {
        panic!("the owner of the saved password can sign in");
    };
    assert_eq!(sent, placeholder_password());
}

/// The Settings window, a signed-in worker state and a mock API.
struct PerformHarness {
    ui: AppWindow,
    commands: tokio::sync::mpsc::UnboundedReceiver<WorkerCommand>,
    state: WorkerState,
    server: wiremock::MockServer,
    runtime: tokio::runtime::Runtime,
}

impl PerformHarness {
    fn new() -> Self {
        set_headless_software_platform();
        let ui = AppWindow::new().unwrap();
        let (worker_tx, commands) = tokio::sync::mpsc::unbounded_channel();
        ui_callbacks::register_settings_callbacks(&ui, &worker_tx, &AliasBook::default());
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let server = runtime.block_on(wiremock::MockServer::start());
        let mut state = channel_link_state(&server.uri());
        state.conn.identifier = Some("alice".to_string());
        Self {
            ui,
            commands,
            state,
            server,
            runtime,
        }
    }

    /// Answers `method` on the list of `network`, in place of older answers
    /// of the same request.
    fn answer(&self, method: &str, network: &str, status: u16, list: &str) {
        let response = wiremock::ResponseTemplate::new(status)
            .set_body_json(serde_json::json!({ "perform_list": list }));
        self.runtime.block_on(
            wiremock::Mock::given(wiremock::matchers::method(method))
                .and(wiremock::matchers::path(format!(
                    "/networks/{network}/perform"
                )))
                .respond_with(response)
                .mount(&self.server),
        );
    }

    fn click(&self, network: &str) {
        self.ui.invoke_settings_network_selected(network.into());
    }

    /// The worker takes the next queued selection and reads the list.
    fn read(&mut self) -> PerformLoad {
        let Ok(WorkerCommand::SettingsNetworkSelected {
            network, perform, ..
        }) = self.commands.try_recv()
        else {
            panic!("expected SettingsNetworkSelected");
        };
        note_perform_selection(&mut self.state, perform);
        self.state.prefs.settings_network = Some(network);
        self.runtime
            .block_on(load_perform(&mut self.state))
            .expect("a signed-in load")
    }

    fn show(&mut self) {
        let load = self.read();
        apply_perform_load(&self.ui, load);
    }

    fn type_text(&self, text: &str) {
        self.ui.set_perform_text(text.into());
        self.ui.set_perform_edited(true);
    }

    fn click_save(&self) {
        self.ui
            .invoke_perform_save_requested(self.ui.get_perform_text());
    }

    /// The worker takes the next queued save and sends it.
    fn send_save(&mut self) -> PerformSaveReply {
        let Ok(WorkerCommand::PerformSave(request)) = self.commands.try_recv() else {
            panic!("expected PerformSave");
        };
        self.runtime
            .block_on(save_perform(&mut self.state, request))
    }

    /// The path and body of each PUT that the mock API received.
    fn puts(&self) -> Vec<(String, Value)> {
        self.runtime
            .block_on(self.server.received_requests())
            .expect("requests are recorded")
            .iter()
            .filter(|request| request.method.as_str() == "PUT")
            .map(|request| {
                (
                    request.url.path().to_string(),
                    serde_json::from_slice(&request.body).expect("JSON body"),
                )
            })
            .collect()
    }
}

#[test]
fn perform_text_of_one_network_is_never_saved_to_another() {
    let mut harness = PerformHarness::new();
    harness.answer("GET", "libera", 200, "list A");
    harness.answer("GET", "oftc", 200, "list B");
    harness.answer("PUT", "libera", 200, "");
    harness.answer("PUT", "oftc", 200, "");
    harness.click("libera");
    harness.show();
    assert_eq!(harness.ui.get_perform_text(), "list A");
    assert!(harness.ui.get_perform_can_save());

    // The read of B is slow: A leaves the form and Save is off.
    harness.click("oftc");
    assert_eq!(harness.ui.get_perform_text(), "");
    assert!(!harness.ui.get_perform_can_save());
    harness.click_save();
    harness.show();
    assert_eq!(harness.ui.get_perform_text(), "list B");
    assert!(harness.commands.try_recv().is_err(), "no save was queued");

    // A save that waits in the queue keeps its network.
    harness.type_text("new B");
    harness.click_save();
    harness.click("libera");
    let reply = harness.send_save();
    apply_perform_save(&harness.ui, &reply);
    harness.show();
    assert_eq!(harness.ui.get_perform_text(), "list A");
    assert_eq!(
        harness.puts(),
        [(
            "/networks/oftc/perform".to_string(),
            serde_json::json!({ "perform_list": "new B" })
        )]
    );
}

/// Answers the network list with `get_status` and each write with a
/// credential.
fn profile_server(get_status: u16) -> (String, Arc<RequestLog>) {
    recording_server_with(move |line| {
        if line.starts_with("GET /networks ") {
            (
                get_status,
                r#"[{"slug":"alpha","location":"Turin"},{"slug":"beta"}]"#,
            )
        } else {
            (200, r#"{"location":"Rome"}"#)
        }
    })
}

fn profile_state(base_url: &str, selected: &str) -> WorkerState {
    let mut state = WorkerState::new();
    state.conn.client = Some(GrappaClient::new(base_url));
    state.conn.token = Some("test-token".to_string());
    state.conn.identifier = Some("alice".to_string());
    state.prefs.settings_network = Some(selected.to_string());
    state
}

fn source_of(session: &str, network: &str) -> ProfileSource {
    ProfileSource {
        session: session.to_string(),
        network: network.to_string(),
    }
}

fn located(location: &str) -> ProfileFields {
    ProfileFields {
        location: location.to_string(),
        ..ProfileFields::default()
    }
}

/// A window that shows the loaded profile of `alpha`.
fn alpha_profile_window() -> (
    AppWindow,
    tokio::sync::mpsc::UnboundedReceiver<WorkerCommand>,
) {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, worker_rx) = tokio::sync::mpsc::unbounded_channel();
    ui_callbacks::register_settings_callbacks(&ui, &worker_tx, &AliasBook::default());
    ui.set_admin_e2e_session("account".into());
    ui.set_settings_network("alpha".into());
    apply_profile(&ui, &source_of("account", "alpha"), located("Turin"), true);
    (ui, worker_rx)
}

#[test]
fn selecting_another_network_clears_the_profile_and_blocks_requests() {
    let (ui, mut worker_rx) = alpha_profile_window();
    let alpha = source_of("account", "alpha");
    ui.invoke_profile_save_requested();
    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::ProfileSave(source, fields))
            if source == alpha && fields == located("Turin")
    ));
    ui.invoke_avatar_remove_requested();
    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::AvatarRemove(source)) if source == alpha
    ));

    // The load of `beta` is slow: nothing of `alpha` stays.
    ui.invoke_settings_network_selected("beta".into());
    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::SettingsNetworkSelected { .. })
    ));
    assert!(ui.get_profile_location().is_empty());
    assert!(!ui.get_profile_has_avatar());
    ui.invoke_profile_save_requested();
    ui.invoke_avatar_pick_requested();
    ui.invoke_avatar_remove_requested();
    assert!(worker_rx.try_recv().is_err());
}

#[test]
fn a_late_profile_answer_does_not_replace_the_selected_network() {
    let (ui, _worker_rx) = alpha_profile_window();
    let alpha = source_of("account", "alpha");
    let beta = source_of("account", "beta");
    ui.invoke_settings_network_selected("beta".into());
    apply_profile(&ui, &alpha, located("Turin"), true);
    assert!(ui.get_profile_network().is_empty());
    assert!(ui.get_profile_location().is_empty());

    // A rapid switch back to `alpha`: the answer of `beta` is late.
    ui.invoke_settings_network_selected("alpha".into());
    apply_profile(&ui, &beta, located("Rome"), true);
    assert!(ui.get_profile_location().is_empty());
    apply_profile(&ui, &alpha, located("Turin"), false);
    apply_profile_avatar(&ui, &beta, true);
    assert_eq!(ui.get_profile_location().as_str(), "Turin");
    assert!(!ui.get_profile_has_avatar());

    // An answer of an earlier session changes nothing.
    ui.set_admin_e2e_session("other".into());
    apply_profile(&ui, &alpha, located("Milan"), false);
    assert_eq!(ui.get_profile_location().as_str(), "Turin");
}

#[test]
fn a_late_profile_save_answer_keeps_the_avatar_of_a_newer_upload() {
    let (ui, _worker_rx) = alpha_profile_window();
    let alpha = source_of("account", "alpha");
    apply_profile_avatar(&ui, &alpha, false);
    // The upload ends before the older answer of the save arrives.
    apply_profile_avatar(&ui, &alpha, true);
    apply_saved_profile(&ui, &alpha, located("Rome"), false);
    assert!(ui.get_profile_has_avatar());
    assert_eq!(ui.get_profile_location().as_str(), "Rome");

    // An empty form takes the flag of the answer.
    ui.invoke_settings_network_selected("beta".into());
    ui.invoke_settings_network_selected("alpha".into());
    apply_saved_profile(&ui, &alpha, located("Rome"), true);
    assert!(ui.get_profile_has_avatar());
}

#[test]
fn a_late_profile_load_answer_keeps_the_avatar_of_a_newer_upload() {
    let (ui, _worker_rx) = alpha_profile_window();
    let alpha = source_of("account", "alpha");
    let revision = std::sync::atomic::AtomicU64::new(1);
    // The upload ends after the request of the load.
    apply_loaded_profile(&ui, &alpha, located("Rome"), false, &revision, 0);
    assert!(ui.get_profile_has_avatar());
    assert_eq!(ui.get_profile_location().as_str(), "Rome");

    // With no upload during the load, the answer sets the flag.
    apply_loaded_profile(&ui, &alpha, located("Rome"), false, &revision, 1);
    assert!(!ui.get_profile_has_avatar());
}

#[test]
fn a_failed_profile_load_shows_an_error_until_the_next_selection() {
    let (ui, _worker_rx) = alpha_profile_window();
    let alpha = source_of("account", "alpha");
    // A failed reload keeps the loaded form.
    apply_profile_load_failure(&ui, &alpha);
    assert!(!ui.get_profile_load_failed());
    ui.invoke_settings_network_selected("beta".into());
    apply_profile_load_failure(&ui, &alpha);
    assert!(!ui.get_profile_load_failed());
    apply_profile_load_failure(&ui, &source_of("account", "beta"));
    assert!(ui.get_profile_load_failed());
    ui.invoke_settings_network_selected("beta".into());
    assert!(!ui.get_profile_load_failed());
}

#[test]
fn a_failed_get_gives_no_profile_baseline() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = profile_server(500);
    let mut state = profile_state(&url, "beta");
    let beta = source_of(&current_identity_session(&state), "beta");
    network_test_runtime().block_on(async {
        load_identity_settings(&mut state, &ui, "beta").await;
        handle_profile_save(&mut state, &ui, beta, located("Turin")).await;
    });
    assert!(state.prefs.profile_baselines.is_empty());
    let seen = seen.lock().expect("log");
    assert!(seen.iter().all(|(line, _)| line.starts_with("GET ")));
}

#[test]
fn a_profile_save_goes_only_to_its_source_network() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = profile_server(200);
    let mut state = profile_state(&url, "alpha");
    let alpha = source_of(&current_identity_session(&state), "alpha");
    network_test_runtime().block_on(async {
        load_identity_settings(&mut state, &ui, "alpha").await;
        // The worker moved to `beta`: the values of `alpha` go nowhere.
        state.prefs.settings_network = Some("beta".to_string());
        load_identity_settings(&mut state, &ui, "beta").await;
        handle_profile_save(&mut state, &ui, alpha.clone(), located("Milan")).await;
        // An empty field on the loaded network clears it.
        state.prefs.settings_network = Some("alpha".to_string());
        handle_profile_save(&mut state, &ui, alpha, located("")).await;
    });
    let seen = seen.lock().expect("log");
    let writes: Vec<_> = seen
        .iter()
        .filter(|(line, _)| !line.starts_with("GET "))
        .collect();
    assert_eq!(writes.len(), 1);
    assert!(writes[0].0.starts_with("PATCH /networks/alpha/profile "));
    assert_eq!(
        serde_json::from_str::<Value>(&writes[0].1).expect("json"),
        serde_json::json!({"location": ""})
    );
}

#[test]
fn a_failed_perform_read_cannot_save_an_empty_list() {
    let mut harness = PerformHarness::new();
    harness.answer("GET", "oftc", 500, "");
    harness.click("oftc");
    harness.show();
    assert_eq!(harness.ui.get_perform_state(), PERFORM_READ_FAILED);
    assert!(!harness.ui.get_perform_can_save());
    harness.click_save();
    assert!(harness.commands.try_recv().is_err(), "no save was queued");
    assert!(harness.puts().is_empty());
}

#[test]
fn a_failed_perform_save_keeps_the_draft_for_a_retry() {
    let mut harness = PerformHarness::new();
    harness.answer("GET", "libera", 200, "list A");
    harness.answer("GET", "oftc", 200, "list B");
    harness.click("libera");
    harness.show();
    harness.type_text("draft A");
    harness.answer("PUT", "libera", 500, "");
    harness.click_save();
    assert_eq!(harness.ui.get_perform_save_state(), PERFORM_SAVING);
    let reply = harness.send_save();
    assert!(!reply.saved);
    apply_perform_save(&harness.ui, &reply);
    assert_eq!(harness.ui.get_perform_save_state(), PERFORM_SAVE_FAILED);
    assert_eq!(harness.ui.get_perform_text(), "draft A");

    // The draft stays with its network only.
    harness.click("oftc");
    harness.show();
    assert_eq!(harness.ui.get_perform_text(), "list B");
    harness.click("libera");
    harness.show();
    assert_eq!(harness.ui.get_perform_text(), "draft A");
    assert_eq!(harness.ui.get_perform_save_state(), PERFORM_SAVE_FAILED);

    harness.runtime.block_on(harness.server.reset());
    harness.answer("PUT", "libera", 200, "");
    harness.click_save();
    let reply = harness.send_save();
    apply_perform_save(&harness.ui, &reply);
    assert_eq!(harness.ui.get_perform_save_state(), PERFORM_SAVED);
    assert!(!harness.ui.get_perform_edited());
    assert!(harness.state.prefs.perform_drafts.is_empty());
}

#[test]
fn a_perform_save_of_another_account_is_not_sent() {
    let mut harness = PerformHarness::new();
    harness.answer("GET", "libera", 200, "list A");
    harness.click("libera");
    harness.show();
    harness.click_save();
    harness.state.conn.identifier = Some("bob".to_string());
    assert!(!harness.send_save().saved);
    assert!(harness.puts().is_empty());
}

#[test]
fn a_delayed_perform_reply_cannot_replace_the_selected_form() {
    let mut harness = PerformHarness::new();
    harness.answer("GET", "libera", 200, "list A");
    harness.answer("GET", "oftc", 200, "list B");
    harness.click("libera");
    let late_a = harness.read();
    harness.click("oftc");
    apply_perform_load(&harness.ui, late_a);
    assert_eq!(harness.ui.get_perform_text(), "");
    assert!(!harness.ui.get_perform_can_save());

    // A quick switch from B back to A, before the worker reads B.
    harness.click("libera");
    harness.show();
    assert_eq!(harness.ui.get_perform_text(), "");
    assert!(!harness.ui.get_perform_can_save());
    harness.show();
    assert_eq!(harness.ui.get_perform_text(), "list A");
    assert!(harness.ui.get_perform_can_save());
}

#[test]
fn an_avatar_request_goes_only_to_its_source_network() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = profile_server(200);
    let mut state = profile_state(&url, "beta");
    let session = current_identity_session(&state);
    let dir = tempfile::tempdir().expect("test folder");
    let path = dir.path().join("avatar.png");
    std::fs::write(&path, [0u8; 8]).expect("write");
    network_test_runtime().block_on(async {
        // Another network and an earlier session send nothing.
        for source in [source_of(&session, "alpha"), source_of("earlier", "beta")] {
            let upload = start_avatar_upload(&mut state, &ui, source.clone(), path.clone());
            assert!(upload.is_none());
            handle_avatar_remove(&state, &ui, source).await;
        }
        let beta = source_of(&session, "beta");
        start_avatar_upload(&mut state, &ui, beta.clone(), path.clone())
            .expect("upload")
            .await
            .expect("task");
        handle_avatar_remove(&state, &ui, beta).await;
    });
    let seen = seen.lock().expect("log");
    let lines: Vec<&str> = seen.iter().map(|(line, _)| line.as_str()).collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("PUT /networks/beta/avatar "));
    assert!(lines[1].starts_with("DELETE /networks/beta/avatar "));
}

/// A destination on `libera` for the window `target`.
fn test_target(target: &str, encrypted: bool) -> AttachTarget {
    AttachTarget {
        session: 1,
        link: 0,
        online: true,
        server: "http://localhost".into(),
        network: "libera".into(),
        target: target.into(),
        window: target.into(),
        query: !target.starts_with('#'),
        encrypted,
    }
}

/// Attaches `path` while `target` is the current destination.
fn attach_to(
    ui: &AppWindow,
    tx: &tokio::sync::mpsc::UnboundedSender<WorkerCommand>,
    path: std::path::PathBuf,
    target: AttachTarget,
) {
    set_attach_target(ui, Some(target.clone()));
    confirm_and_attach(ui, tx, path, Some(target));
}

#[test]
fn a_stale_destination_closes_the_confirmation_and_removes_the_file() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    ui.set_pref_upload_confirm(true);
    let captured = test_target("bob", true);
    let reconnect = AttachTarget {
        link: 1,
        ..captured.clone()
    };
    let other_network = AttachTarget {
        network: "oftc".into(),
        ..captured.clone()
    };
    // Reconnect, channel, query, network, E2E to plain and logout.
    for changed in [
        Some(reconnect),
        Some(test_target("#chan", false)),
        Some(test_target("eve", true)),
        Some(other_network),
        Some(test_target("bob", false)),
        None,
    ] {
        let path = temp_files::private_subdir()
            .expect("folder")
            .join("paste.txt");
        std::fs::write(&path, b"notes").expect("write");
        attach_to(&ui, &tx, path.clone(), captured.clone());
        assert_eq!(ui.get_upload_confirm_destination(), "bob (libera)");
        assert!(ui.get_upload_confirm_e2e());
        let generation = PREVIEW_GENERATION.with(std::cell::Cell::get);
        let reviewed = reviewed_file::ReviewedFile::capture(path.clone());
        finish_capture(&ui, path.clone(), generation, reviewed);
        // The same destination keeps the confirmation open.
        set_attach_target(&ui, Some(captured.clone()));
        assert!(ui.get_upload_confirm_open());

        set_attach_target(&ui, changed);
        assert!(!ui.get_upload_confirm_open());
        assert_eq!(ui.get_status_kind(), "attach-destination-changed");
        assert!(PENDING_UPLOAD.with(|pending| pending.borrow().is_none()));
        assert!(!path.exists());
        finish_upload_confirm(&ui, &tx, true);
        assert!(rx.try_recv().is_err());
    }
}

/// Puts the data of an administrator on every part of Settings > Admin.
fn fill_admin_view(ui: &AppWindow, session: i32) {
    let text: slint::SharedString = "first-account".into();
    let lines = || slint::ModelRc::from(Rc::new(slint::VecModel::from(vec![text.clone()])));
    ui.set_is_admin(true);
    ui.set_admin_session(session);
    ui.set_settings_section("admin".into());
    ui.set_admin_section("users".into());
    ui.set_admin_loading(true);
    ui.set_admin_refresh_error(text.clone());
    ui.set_admin_overview_text(text.clone());
    ui.set_admin_events(lines());
    ui.set_admin_session_log(lines());
    ui.set_admin_users(
        Rc::new(slint::VecModel::from(vec![AdminUserRow {
            label: text.clone(),
            is_admin: true,
            user_id: "1".into(),
        }]))
        .into(),
    );
    ui.set_admin_user_names(lines());
    ui.set_admin_network_names(lines());
    ui.set_admin_vhost_names(lines());
    ui.set_admin_setting_sizes(lines());
    ui.set_admin_settings_loaded(true);
    ui.set_admin_setting_prefix(text.clone());
    ui.set_admin_uploads_loaded(true);
    ui.set_admin_session_confirm_id(text.clone());
    ui.set_admin_network_confirm_id(text.clone());
    ui.set_admin_upload_confirm_id(text.clone());
    ui.set_admin_new_user_name(text.clone());
    ui.set_admin_new_user_password(placeholder_password().into());
    ui.set_admin_cred_password(placeholder_password().into());
    ui.set_admin_edit_cred_user_id(text.clone());
    ui.set_admin_edit_cred_password(placeholder_password().into());
    ui.set_admin_edit_network(text.clone());
    ui.set_admin_edit_server_id(text.clone());
    ui.set_admin_subject_query(text);
    ui.set_admin_cred_user_index(1);
}

fn assert_admin_view_is_empty(ui: &AppWindow) {
    use slint::Model as _;
    assert!(!ui.get_is_admin());
    assert_eq!(ui.get_settings_section(), "general");
    assert_eq!(ui.get_admin_section(), "sessions");
    assert!(!ui.get_admin_loading());
    assert!(!ui.get_admin_settings_loaded());
    assert!(!ui.get_admin_uploads_loaded());
    assert_eq!(ui.get_admin_events().row_count(), 0);
    assert_eq!(ui.get_admin_session_log().row_count(), 0);
    assert_eq!(ui.get_admin_users().row_count(), 0);
    assert_eq!(ui.get_admin_user_names().row_count(), 0);
    assert_eq!(ui.get_admin_network_names().row_count(), 0);
    assert_eq!(ui.get_admin_vhost_names().row_count(), 0);
    assert_eq!(ui.get_admin_setting_sizes().row_count(), 0);
    assert_eq!(ui.get_admin_cred_user_index(), 0);
    for value in [
        ui.get_admin_refresh_error(),
        ui.get_admin_overview_text(),
        ui.get_admin_setting_prefix(),
        ui.get_admin_session_confirm_id(),
        ui.get_admin_network_confirm_id(),
        ui.get_admin_upload_confirm_id(),
        ui.get_admin_new_user_name(),
        ui.get_admin_new_user_password(),
        ui.get_admin_cred_password(),
        ui.get_admin_edit_cred_user_id(),
        ui.get_admin_edit_cred_password(),
        ui.get_admin_edit_network(),
        ui.get_admin_edit_server_id(),
        ui.get_admin_subject_query(),
    ] {
        assert_eq!(value, "");
    }
}

/// Runs `end` on a window that shows Admin data, after the callbacks of the
/// sign-out are in place.
fn end_admin_session(end: impl FnOnce(&AppWindow)) {
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_navigation_callbacks(&ui, &worker_tx, &history, &usage);
    let session = next_security_session();
    fill_admin_view(&ui, session);

    end(&ui);

    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::Disconnect)
    ));
    assert_admin_view_is_empty(&ui);
    // A reply that was still queued does not fill the view again.
    apply_admin_reply(&ui, session, |ui| fill_admin_view(ui, session));
    assert_admin_view_is_empty(&ui);
}

#[test]
fn signing_out_empties_the_admin_view() {
    end_admin_session(|ui| ui.invoke_disconnect_requested());
}

#[test]
fn a_revoked_session_empties_the_admin_view() {
    end_admin_session(|ui| show_revoked_session(ui, "reauthentication-required"));
}

/// Runs `end` on a window that shows a pairing offer.
fn end_session_with_pairing_offer(end: impl FnOnce(&AppWindow)) {
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_navigation_callbacks(&ui, &worker_tx, &history, &usage);
    ui.set_screen("connected".into());
    apply_offer_dialog(&ui, true);
    assert!(ui.get_e2e_pair_offer_visible());

    end(&ui);

    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::Disconnect)
    ));
    assert_eq!(ui.get_screen(), "connect");
    assert!(!ui.get_e2e_pair_offer_visible());
    // A request that was still queued does not show the offer again.
    apply_offer_dialog(&ui, true);
    assert!(!ui.get_e2e_pair_offer_visible());
    // The next sign-in does not show the old offer.
    ui.set_screen("connected".into());
    assert!(!ui.get_e2e_pair_offer_visible());
}

#[test]
fn signing_out_closes_the_pairing_offer() {
    end_session_with_pairing_offer(|ui| ui.invoke_disconnect_requested());
}

#[test]
fn a_revoked_session_closes_the_pairing_offer() {
    end_session_with_pairing_offer(|ui| show_revoked_session(ui, "reauthentication-required"));
}

#[test]
fn a_pairing_offer_closes_without_the_worker_and_can_be_answered() {
    use slint::platform::WindowEvent;

    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    // No worker reads the commands, as for a session without a token.
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    ui_callbacks::register_passkey_callbacks(&ui, &worker_tx);
    ui.set_screen("connected".into());
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(900., 600.));
    let settle = || {
        for _ in 0..3 {
            slint::platform::update_timers_and_animations();
            ui.window().take_snapshot().unwrap();
        }
    };

    apply_offer_dialog(&ui, true);
    ui.invoke_dismiss_pair_offer();
    assert!(!ui.get_e2e_pair_offer_visible());
    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::E2ePairOffer(false))
    ));

    apply_offer_dialog(&ui, true);
    settle();
    let escape: slint::SharedString = slint::platform::Key::Escape.into();
    ui.window().dispatch_event(WindowEvent::KeyPressed {
        text: escape.clone(),
    });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text: escape });
    assert!(!ui.get_e2e_pair_offer_visible());
    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::E2ePairOffer(false))
    ));

    apply_offer_dialog(&ui, true);
    ui.invoke_accept_pair_offer();
    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::E2ePairOffer(true))
    ));
}

/// Opens the Services console of `session` with a reply and an unsent command.
fn fill_service_console(ui: &AppWindow, session: &str) {
    reset_identity_view(ui, session);
    ui.set_screen("connected".into());
    ui.set_service_console_service("NickServ".into());
    ui.set_service_console_output("private reply".into());
    ui.set_service_console_command("unsent command".into());
    ui.set_service_console_send_failed(true);
    ui.set_service_console_open(true);
}

fn assert_service_console_is_reset(ui: &AppWindow) {
    assert!(!ui.get_service_console_open());
    assert_eq!(ui.get_service_console_service(), "");
    assert_eq!(ui.get_service_console_output(), "");
    assert_eq!(ui.get_service_console_command(), "");
    assert!(!ui.get_service_console_send_failed());
}

/// A reply that was queued in `session` and arrives now.
fn deliver_late_service_reply(ui: &AppWindow, session: &str) {
    apply_service_console_reply(ui, session, |ui| {
        ui.set_service_console_output("late reply".into());
        ui.set_service_console_send_failed(true);
    });
}

/// Runs `end` on a window with an open Services console, after the callbacks
/// of the sign-out are in place.
fn end_service_console_session(end: impl FnOnce(&AppWindow)) {
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_navigation_callbacks(&ui, &worker_tx, &history, &usage);
    fill_service_console(&ui, "first");

    end(&ui);

    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::Disconnect)
    ));
    assert_eq!(ui.get_screen(), "connect");
    assert_service_console_is_reset(&ui);
    deliver_late_service_reply(&ui, "first");
    assert_service_console_is_reset(&ui);
}

#[test]
fn signing_out_closes_the_services_console() {
    end_service_console_session(|ui| ui.invoke_disconnect_requested());
}

#[test]
fn a_revoked_session_closes_the_services_console() {
    end_service_console_session(|ui| show_revoked_session(ui, "reauthentication-required"));
}

#[test]
fn a_revoked_session_drops_the_worker_services_console() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let mut state = WorkerState::new();
    state.service_console = Some(ServiceConsoleState::new(
        "libera".into(),
        "NickServ".into(),
        None,
    ));

    end_revoked_session(&mut state, &ui.as_weak(), false);

    assert!(state.service_console.is_none());
}

#[test]
fn a_late_services_reply_never_reaches_a_second_sign_in() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    fill_service_console(&ui, "first");
    deliver_late_service_reply(&ui, "first");
    assert_eq!(ui.get_service_console_output(), "late reply");

    reset_service_console(&ui);
    reset_identity_view(&ui, "second");
    ui.set_service_console_open(true);
    deliver_late_service_reply(&ui, "first");
    assert_eq!(ui.get_service_console_output(), "");
    assert!(!ui.get_service_console_send_failed());

    // The console of the new session still receives its own replies.
    deliver_late_service_reply(&ui, "second");
    assert_eq!(ui.get_service_console_output(), "late reply");
}

#[test]
fn the_services_console_shows_only_on_the_connected_screen() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    ui.show().unwrap();
    ui.window().set_size(slint::LogicalSize::new(900., 600.));
    for (screen, shown) in [("connect", false), ("connected", true)] {
        ui.set_screen(screen.into());
        ui.set_service_console_open(false);
        let closed = ui.window().take_snapshot().unwrap();
        ui.set_service_console_open(true);
        let open = ui.window().take_snapshot().unwrap();
        assert_eq!(closed.as_bytes() != open.as_bytes(), shown, "{screen}");
    }
}

/// Answers the users request and refuses all the other Admin requests.
fn admin_users_route(request: &str) -> (u16, &'static str) {
    if request.contains("/admin/users") {
        (200, r#"{"users":[{"id":"1","name":"first-account"}]}"#)
    } else {
        (503, "{}")
    }
}

#[test]
fn a_confirmed_upload_keeps_its_destination_and_lifetime() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    ui.set_pref_upload_confirm(true);
    // The type comes from the name.
    let dir = tempfile::tempdir().expect("test folder");
    let path = dir.path().join("notes.txt");
    std::fs::write(&path, b"notes").expect("write");
    let captured = test_target("#chan", false);
    attach_to(&ui, &tx, path.clone(), captured.clone());
    let generation = PREVIEW_GENERATION.with(std::cell::Cell::get);
    let reviewed = reviewed_file::ReviewedFile::capture(path.clone());
    finish_capture(&ui, path, generation, reviewed);
    ui.set_upload_confirm_ttl_index(2);
    finish_upload_confirm(&ui, &tx, true);
    let Ok(WorkerCommand::AttachFile(_, options, target)) = rx.try_recv() else {
        panic!("send must start the upload");
    };
    assert_eq!(options.expire, Some(43_200));
    assert_eq!(*target, captured);
}

#[test]
fn the_worker_refuses_a_file_for_a_stale_destination() {
    use cordiale_core::e2e_engine::locked_label;
    let (url, seen) = recording_server_with(|_| (500, ""));
    let (mut state, dir) = key_request_state(&url);
    state.conn.server_protocol_version = Some(e2e_files::ENCRYPTED_UPLOAD_PROTOCOL);
    let path = dir.path().join("notes.txt");
    std::fs::write(&path, b"notes").expect("write");
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let window = |network: &str, name: &str| Some((network.to_string(), name.to_string()));
    // One runtime for all calls: the upload runs in its own task.
    let runtime = network_test_runtime();
    let upload = |state: &mut WorkerState, captured: AttachTarget| {
        let file = reviewed_file::ReviewedFile::unreviewed(path.clone());
        runtime.block_on(async {
            handle_attach_file(
                state,
                &slint::Weak::<AppWindow>::default(),
                file,
                (upload_options(0, false), captured),
                (&tx, Arc::default()),
            )
            .await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        });
    };

    // A reconnect.
    let captured = attach_target(&state).expect("destination");
    reset_query_session_readiness(&mut state);
    upload(&mut state, captured);
    // Another channel, another network and a query.
    for (network, name, query) in [
        ("libera", "#other", false),
        ("oftc", "#chan", false),
        ("libera", "bob", true),
    ] {
        state.windows.current_channel = window("libera", "#chan");
        state.windows.current_query = false;
        let captured = attach_target(&state).expect("destination");
        state.windows.current_channel = window(network, name);
        state.windows.current_query = query;
        upload(&mut state, captured);
    }
    // From the encrypted query to the plain one.
    state.windows.current_query = true;
    state.windows.current_query_ready = true;
    state.windows.current_channel = window("libera", &locked_label("bob"));
    let captured = attach_target(&state).expect("destination");
    assert!(captured.encrypted);
    state.windows.current_channel = window("libera", "bob");
    upload(&mut state, captured);
    // A logout.
    let captured = attach_target(&state).expect("destination");
    let token = state.conn.token.take();
    upload(&mut state, captured);
    assert!(seen.lock().expect("log").is_empty());

    // With no change, the file goes up.
    state.conn.token = token;
    state.windows.current_query = false;
    state.windows.current_channel = window("libera", "#chan");
    let captured = attach_target(&state).expect("destination");
    upload(&mut state, captured);
    runtime.block_on(async {
        for _ in 0..500 {
            if !seen.lock().expect("log").is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    let log = seen.lock().expect("log");
    assert_eq!(log.len(), 1);
    assert!(log[0].0.starts_with("POST /api/uploads "));
}

#[test]
fn a_delayed_admin_reply_never_reaches_a_new_session() {
    use slint::Model as _;
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (url, _log) = recording_server_with(admin_users_route);
    let client = GrappaClient::new(url);
    let runtime = network_test_runtime();
    let first = next_security_session();
    let second = next_security_session();
    let late = runtime.block_on(admin_refresh_reply(&client, "test-token"));

    // Another account signs in before the answer of the first one arrives.
    reset_admin_view(&ui);
    ui.set_is_admin(true);
    ui.set_admin_session(second);
    apply_admin_reply(&ui, first, late);

    assert_eq!(ui.get_admin_users().row_count(), 0);
    assert_eq!(ui.get_admin_refresh_error(), "");
}

#[test]
fn a_failed_admin_refresh_keeps_data_only_in_the_same_session() {
    use slint::Model as _;
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let runtime = network_test_runtime();
    let (good_url, _good_log) = recording_server_with(admin_users_route);
    let (bad_url, _bad_log) = recording_server_with(|_| (503, "{}"));
    let refresh = |url: &str, session: i32| {
        let client = GrappaClient::new(url.to_string());
        let reply = runtime.block_on(admin_refresh_reply(&client, "test-token"));
        apply_admin_reply(&ui, session, reply);
    };

    let first = next_security_session();
    ui.set_admin_session(first);
    refresh(&good_url, first);
    assert_eq!(ui.get_admin_users().row_count(), 1);
    refresh(&bad_url, first);
    assert_eq!(ui.get_admin_users().row_count(), 1);
    assert!(ui.get_admin_refresh_error().contains("users"));

    let second = next_security_session();
    reset_admin_view(&ui);
    ui.set_admin_session(second);
    refresh(&bad_url, second);
    assert_eq!(ui.get_admin_users().row_count(), 0);
    assert!(ui.get_admin_refresh_error().contains("users"));
}

/// Every field away from its default. The date format is `auto`, so the date
/// format of the parallel tests does not change.
fn changed_display_prefs() -> DisplayPrefs {
    DisplayPrefs {
        colored_nicklist: Some(false),
        show_bottom_bar: Some(false),
        strip_formatting: Some(true),
        show_event_badge: Some(false),
        bold_mentions: Some(false),
        date_format: Some(DateFormat::Auto),
    }
}

fn default_shown_display_prefs() -> DisplayPrefs {
    DisplayPrefs {
        colored_nicklist: Some(true),
        show_bottom_bar: Some(true),
        strip_formatting: Some(false),
        show_event_badge: Some(true),
        bold_mentions: Some(true),
        date_format: None,
    }
}

/// The values on screen and in the renderer, as one preference object.
fn shown_display_prefs(ui: &AppWindow) -> DisplayPrefs {
    assert_eq!(
        BOLD_MENTIONS.load(std::sync::atomic::Ordering::Relaxed),
        ui.get_pref_bold_mentions()
    );
    assert_eq!(ui.get_pref_date_format_index(), 0);
    DisplayPrefs {
        colored_nicklist: Some(ui.get_pref_colored_nicklist()),
        show_bottom_bar: Some(ui.get_pref_show_bottom_bar()),
        strip_formatting: Some(ui.get_pref_strip_formatting()),
        show_event_badge: Some(ui.get_pref_show_event_badge()),
        bold_mentions: Some(ui.get_pref_bold_mentions()),
        date_format: ui.get_pref_date_format_set().then_some(DateFormat::Auto),
    }
}

#[test]
fn display_preferences_never_cross_accounts() {
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    ui_callbacks::register_notification_callbacks(&ui, &tx);

    // Account A: a complete response.
    let a = begin_prefs_session();
    reset_display_prefs(&ui);
    assert!(!ui.get_display_prefs_loaded());
    apply_session_display_prefs(&ui, a, Some(&changed_display_prefs()));
    assert!(ui.get_display_prefs_loaded());
    assert_eq!(shown_display_prefs(&ui), changed_display_prefs());

    // Account B signs in. Its response is delayed or fails.
    let b = begin_prefs_session();
    reset_display_prefs(&ui);
    assert!(!ui.get_display_prefs_loaded());
    assert_eq!(shown_display_prefs(&ui), default_shown_display_prefs());

    // A late response or failure of A changes nothing.
    apply_session_display_prefs(&ui, a, Some(&changed_display_prefs()));
    apply_session_display_prefs(&ui, a, None);
    assert!(!ui.get_display_prefs_loaded());
    assert!(!ui.get_display_prefs_failed());
    assert_eq!(shown_display_prefs(&ui), default_shown_display_prefs());

    // A partial response of B: the absent fields have their defaults.
    let partial = DisplayPrefs {
        colored_nicklist: Some(false),
        ..DisplayPrefs::default()
    };
    apply_session_display_prefs(&ui, b, Some(&partial));
    let expected = DisplayPrefs {
        colored_nicklist: Some(false),
        ..default_shown_display_prefs()
    };
    assert!(ui.get_display_prefs_loaded());
    assert_eq!(shown_display_prefs(&ui), expected);

    // The response of A arrives after the response of B.
    apply_session_display_prefs(&ui, a, Some(&changed_display_prefs()));
    assert_eq!(shown_display_prefs(&ui), expected);

    // No reset and no response saves a value.
    assert!(rx.try_recv().is_err());
}

#[test]
fn a_failed_display_preference_read_can_be_retried() {
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    ui_callbacks::register_notification_callbacks(&ui, &tx);
    let session = begin_prefs_session();
    reset_display_prefs(&ui);

    apply_session_display_prefs(&ui, session, None);
    assert!(ui.get_display_prefs_failed());
    assert!(!ui.get_display_prefs_loaded());
    assert_eq!(shown_display_prefs(&ui), default_shown_display_prefs());

    // One failure starts one retry, and the card loads again.
    ui.invoke_display_prefs_retry_requested();
    ui.invoke_display_prefs_retry_requested();
    assert!(!ui.get_display_prefs_failed());
    assert!(matches!(
        rx.try_recv(),
        Ok(WorkerCommand::ReloadDisplayPrefs { session: sent }) if sent == session
    ));
    assert!(rx.try_recv().is_err());

    apply_session_display_prefs(&ui, session, Some(&changed_display_prefs()));
    assert!(ui.get_display_prefs_loaded());
    assert_eq!(shown_display_prefs(&ui), changed_display_prefs());
}

#[test]
fn sign_out_resets_the_display_preferences() {
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_navigation_callbacks(&ui, &tx, &history, &usage);
    apply_session_display_prefs(&ui, begin_prefs_session(), Some(&changed_display_prefs()));

    ui.invoke_disconnect_requested();

    assert!(!ui.get_display_prefs_loaded());
    assert_eq!(shown_display_prefs(&ui), default_shown_display_prefs());
    // The sign-out saves no preference.
    assert!(matches!(rx.try_recv(), Ok(WorkerCommand::Disconnect)));
    assert!(rx.try_recv().is_err());
}

/// An open window with a draft that holds a reply, and the line it sends.
fn unsent_state(url: String, target: &str, query: bool) -> (WorkerState, (String, String), String) {
    let mut state = WorkerState::new();
    state.conn.client = Some(GrappaClient::new(url));
    state.conn.token = Some("test-token".to_string());
    // Loaded already: a slash line asks the server for nothing else.
    let load = state.prefs.aliases.begin_load();
    state.prefs.aliases.publish(load, Aliases::default());
    let key = history_key("libera", target);
    state.windows.current_channel = Some(key.clone());
    state.windows.current_query = query;
    state.windows.current_query_ready = query;
    let log = reply_presence::PresenceLog::default();
    let casemapping = cordiale_core::isupport::CaseMapping::Rfc1459;
    let (quote, context) =
        reply_presence::new_reply(&log, &[], casemapping, "alice", "hello", None).unwrap();
    let body = format!("{quote}my answer");
    state.transcript.drafts.insert(key.clone(), body.clone());
    state
        .transcript
        .reply_contexts
        .insert(key.clone(), context.expect("a channel reply has a context"));
    (state, key, body)
}

fn draft_of<'a>(state: &'a WorkerState, key: &(String, String)) -> Option<&'a str> {
    state.transcript.drafts.get(key).map(String::as_str)
}

/// Sends `body` and returns the commands the worker queued for itself.
fn send_and_collect(state: &mut WorkerState, body: &str) -> Vec<WorkerCommand> {
    let ui = slint::Weak::<AppWindow>::default();
    let (worker, mut queued) = tokio::sync::mpsc::unbounded_channel();
    network_test_runtime().block_on(unsent::send_composed(
        state,
        &ui,
        &worker,
        body.to_string(),
        None,
    ));
    std::iter::from_fn(|| queued.try_recv().ok()).collect()
}

/// Runs a restore. In the open window, an empty compose field takes the line.
fn restore_into_empty_field(state: &mut WorkerState, key: Option<(String, String)>) {
    let ui = slint::Weak::<AppWindow>::default();
    if let Some((key, text)) = unsent::offer(state, &ui, key) {
        unsent::accept(state, &ui, &key, &text);
    }
}

fn restore_queued(state: &mut WorkerState, queued: Vec<WorkerCommand>) {
    for command in queued {
        let WorkerCommand::RestoreUnsent(key) = command else {
            panic!("only a restore is queued");
        };
        restore_into_empty_field(state, key);
    }
}

#[test]
fn a_late_dcc_auto_accept_result_changes_nothing() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let mut values = DccAutoAccept::default();
    reset_dcc_auto_accept_view(&ui, "first");
    ui.set_settings_network("oftc".into());
    let on = values.read("first", "libera", Some(true));

    // Network A answers while the page shows network B.
    apply_dcc_reply(&ui, "first", "libera", on);
    assert_eq!(ui.get_dcc_auto_accept_state(), 0);
    assert!(!ui.get_pref_dcc_auto_accept());

    // An earlier account answers for a network with the same name.
    ui.set_settings_network("libera".into());
    reset_dcc_auto_accept_view(&ui, "second");
    apply_dcc_reply(&ui, "first", "libera", on);
    assert_eq!(ui.get_dcc_auto_accept_state(), 0);

    apply_dcc_reply(&ui, "second", "libera", on);
    assert_eq!(ui.get_dcc_auto_accept_state(), 2);
    assert!(ui.get_pref_dcc_auto_accept());
}

#[test]
fn a_dcc_auto_accept_request_carries_its_session_and_network() {
    let (ui, mut worker_rx, _tx) = identity_window_with_edits();
    reset_dcc_auto_accept_view(&ui, "account");
    let mut values = DccAutoAccept::default();
    apply_dcc_view(&ui, values.read("account", "libera", Some(true)));

    ui.invoke_dcc_auto_accept_toggled(false);
    // No unconfirmed value stays on screen.
    assert_eq!(ui.get_dcc_auto_accept_state(), 0);
    match worker_rx.try_recv() {
        Ok(WorkerCommand::DccAutoAcceptToggle {
            session,
            network,
            enabled,
        }) => {
            assert_eq!(session, "account");
            assert_eq!(network, "libera");
            assert!(!enabled);
        }
        _ => panic!("expected DccAutoAcceptToggle"),
    }

    // Another network drops the value of the earlier one at once.
    apply_dcc_view(&ui, values.read("account", "libera", Some(true)));
    ui.invoke_settings_network_selected("oftc".into());
    assert_eq!(ui.get_dcc_auto_accept_state(), 0);
    assert!(!ui.get_pref_dcc_auto_accept());
}

/// A signed-in worker state, with the channel on which the Admin reads
/// answer.
fn admin_load_state(
    base_url: String,
) -> (
    WorkerState,
    tokio::sync::mpsc::UnboundedReceiver<WorkerCommand>,
) {
    let (worker_tx, worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut state = WorkerState::new();
    state.conn.client = Some(GrappaClient::new(base_url));
    state.conn.token = Some("test-token".to_string());
    state.conn.security_session = next_security_session();
    state.conn.chat_rebuild_tx = Some(worker_tx);
    (state, worker_rx)
}

async fn next_admin_load(
    worker_rx: &mut tokio::sync::mpsc::UnboundedReceiver<WorkerCommand>,
) -> AdminLoadResult {
    match worker_rx.recv().await {
        Some(WorkerCommand::AdminLoaded(result)) => *result,
        _ => panic!("expected the answer of an Admin read"),
    }
}

/// Answers the uploads request with an empty list and refuses all the other
/// requests.
fn admin_uploads_route(request: &str) -> (u16, &'static str) {
    if request.contains("/admin/uploads") {
        (
            200,
            r#"{"uploads":[],"live_bytes_sum":0,"global_cap_bytes":1024}"#,
        )
    } else {
        (503, "{}")
    }
}

#[test]
fn a_refused_send_gets_its_draft_and_reply_back() {
    for (status, answer) in [
        (429, r#"{"error":"rate_limited","retry_after_ms":2000}"#),
        (503, r#"{"error":"not_registered"}"#),
        (500, "{}"),
    ] {
        for (target, query) in [("#rust", false), ("Peer", true)] {
            let url = one_shot_server_with_body(status, answer);
            let (mut state, key, body) = unsent_state(url, target, query);
            let queued = send_and_collect(&mut state, &body);
            assert_eq!(queued.len(), 1, "{status} {target}");
            restore_queued(&mut state, queued);
            assert_eq!(draft_of(&state, &key), Some(body.as_str()));
            assert!(state.transcript.reply_contexts.contains_key(&key));
            assert!(!unsent::held_in_open_window(&state));
        }
    }
}

#[test]
fn a_refused_slash_message_gets_its_draft_back() {
    let url = one_shot_server_with_body(429, r#"{"error":"rate_limited"}"#);
    let (mut state, key, _) = unsent_state(url, "#rust", false);
    let queued = send_and_collect(&mut state, "/me waves");
    restore_queued(&mut state, queued);
    assert_eq!(draft_of(&state, &key), Some("/me waves"));
}

#[test]
fn a_successful_send_keeps_no_copy() {
    let url = one_shot_server_with_body(200, r#"{"kind":"privmsg"}"#);
    let (mut state, key, body) = unsent_state(url, "#rust", false);
    assert!(send_and_collect(&mut state, &body).is_empty());
    assert_eq!(draft_of(&state, &key), None);
    assert!(!state.transcript.reply_contexts.contains_key(&key));
    assert!(state.transcript.unsent.is_empty());
}

#[test]
fn a_newer_draft_stays_and_the_failed_line_waits() {
    let url = one_shot_server(500);
    let (mut state, key, body) = unsent_state(url, "Peer", true);
    let queued = send_and_collect(&mut state, &body);
    // The edit made while the send was pending comes before the restore.
    let ui = slint::Weak::<AppWindow>::default();
    reply_presence::store_draft(&mut state, &ui, key.clone(), "newer".into());
    restore_queued(&mut state, queued);
    assert_eq!(draft_of(&state, &key), Some("newer"));
    assert!(unsent::held_in_open_window(&state));
    // The user empties the field and asks for the line.
    reply_presence::store_draft(&mut state, &ui, key.clone(), String::new());
    restore_into_empty_field(&mut state, None);
    assert_eq!(draft_of(&state, &key), Some(body.as_str()));
    assert!(state.transcript.reply_contexts.contains_key(&key));
    assert!(!unsent::held_in_open_window(&state));
}

#[test]
fn a_draft_typed_before_the_field_takes_the_line_keeps_its_reply() {
    let url = one_shot_server(500);
    let (mut state, key, body) = unsent_state(url, "#rust", false);
    send_and_collect(&mut state, &body);
    let ui = slint::Weak::<AppWindow>::default();
    // The line is offered, but the user types before the field takes it.
    let offered = unsent::offer(&mut state, &ui, None);
    assert_eq!(offered, Some((key.clone(), body.clone())));
    reply_presence::store_draft(&mut state, &ui, key.clone(), "newer".into());
    assert!(unsent::held_in_open_window(&state));
    reply_presence::store_draft(&mut state, &ui, key.clone(), String::new());
    restore_into_empty_field(&mut state, None);
    assert_eq!(draft_of(&state, &key), Some(body.as_str()));
    assert!(state.transcript.reply_contexts.contains_key(&key));
}

#[test]
fn a_failed_line_goes_back_to_its_window_after_a_window_change() {
    let url = one_shot_server(500);
    let (mut state, key, body) = unsent_state(url, "#rust", false);
    let queued = send_and_collect(&mut state, &body);
    let other = history_key("libera", "#go");
    state.windows.current_channel = Some(other.clone());
    restore_queued(&mut state, queued);
    assert_eq!(draft_of(&state, &key), Some(body.as_str()));
    assert_eq!(draft_of(&state, &other), None);
}

/// A channel window that holds a failed reply to `alice` under a newer draft.
fn held_reply_state() -> (WorkerState, (String, String), String) {
    let url = one_shot_server(500);
    let (mut state, key, body) = unsent_state(url, "#rust", false);
    send_and_collect(&mut state, &body);
    state.transcript.drafts.insert(key.clone(), "newer".into());
    (state, key, body)
}

/// Feeds a presence frame, then empties the field and restores the held line.
fn restore_after_frames(state: &mut WorkerState, key: &(String, String), frames: &[Value]) {
    for frame in frames {
        assert_eq!(reply_presence::track_frame(state, key, frame), None);
    }
    assert_eq!(draft_of(state, key), Some("newer"));
    state.transcript.drafts.remove(key);
    restore_into_empty_field(state, None);
}

#[test]
fn a_held_reply_follows_nick_changes() {
    let (mut state, key, body) = held_reply_state();
    let rename = |from: &str, to: &str| serde_json::json!({"kind": "nick_change", "sender": from, "meta": {"new_nick": to}});
    state
        .transcript
        .members
        .insert(key.clone(), vec![("carol".to_string(), String::new())]);
    restore_after_frames(
        &mut state,
        &key,
        &[rename("alice", "bob"), rename("bob", "carol")],
    );
    let renamed = body.replacen("<alice>", "<carol>", 1);
    assert_eq!(draft_of(&state, &key), Some(renamed.as_str()));
    assert!(!reply_presence::target_left(&state));
    let context = &state.transcript.reply_contexts[&key];
    assert!(renamed.starts_with(context.quote()));
}

#[test]
fn a_held_reply_keeps_a_departure_after_a_return() {
    for departure in [
        serde_json::json!({"kind": "part", "sender": "alice"}),
        serde_json::json!({"kind": "quit", "sender": "alice"}),
        serde_json::json!({"kind": "kick", "sender": "op", "meta": {"target": "alice"}}),
    ] {
        let (mut state, key, body) = held_reply_state();
        state
            .transcript
            .members
            .insert(key.clone(), vec![("alice".to_string(), String::new())]);
        let join = serde_json::json!({"kind": "join", "sender": "alice"});
        restore_after_frames(&mut state, &key, &[departure, join]);
        assert_eq!(draft_of(&state, &key), Some(body.as_str()));
        assert!(reply_presence::target_left(&state));
    }
}

#[test]
fn a_held_reply_follows_the_roster() {
    let (mut state, key, _) = held_reply_state();
    for nick in ["alice", "carol"] {
        state
            .transcript
            .members
            .insert(key.clone(), vec![(nick.to_string(), String::new())]);
        reply_presence::refresh_roster(&mut state, &key);
    }
    state.transcript.drafts.remove(&key);
    restore_into_empty_field(&mut state, None);
    assert!(reply_presence::target_left(&state));
}

#[test]
fn a_dismissed_channel_keeps_the_held_text_without_its_reply() {
    let (mut state, key, body) = held_reply_state();
    unsent::drop_held_replies(&mut state.transcript.unsent, &key.0, &key.1);
    state.transcript.drafts.remove(&key);
    restore_into_empty_field(&mut state, None);
    assert_eq!(draft_of(&state, &key), Some(body.as_str()));
    assert!(!state.transcript.reply_contexts.contains_key(&key));
}

#[test]
fn the_user_can_discard_a_held_line() {
    let url = one_shot_server(500);
    let (mut state, key, body) = unsent_state(url, "#rust", false);
    let queued = send_and_collect(&mut state, &body);
    state.transcript.drafts.insert(key.clone(), "newer".into());
    restore_queued(&mut state, queued);
    unsent::discard(&mut state);
    assert!(state.transcript.unsent.is_empty());
    assert_eq!(draft_of(&state, &key), Some("newer"));
}

#[test]
fn a_send_without_a_connection_keeps_the_line() {
    let (mut state, key, body) = unsent_state(String::new(), "#rust", false);
    state.conn.client = None;
    let queued = send_and_collect(&mut state, &body);
    restore_queued(&mut state, queued);
    assert_eq!(draft_of(&state, &key), Some(body.as_str()));
}

#[test]
fn a_timeout_keeps_the_line_and_does_not_send_it_again() {
    use std::io::Read;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
    let (received, arrived) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut received = Some(received);
        // The streams stay open and get no answer.
        let mut open = Vec::new();
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                return;
            };
            let _ = stream.read(&mut [0u8; 1024]);
            counter.fetch_add(1, Ordering::SeqCst);
            if let Some(received) = received.take() {
                let _ = received.send(());
            }
            open.push(stream);
        }
    });
    let (mut state, key, body) = unsent_state(url, "Peer", true);
    let ui = slint::Weak::<AppWindow>::default();
    let (worker, mut queued) = tokio::sync::mpsc::unbounded_channel();
    network_test_runtime().block_on(async {
        let send = unsent::send_composed(&mut state, &ui, &worker, body.clone(), None);
        let expire = async {
            arrived.await.expect("the request arrives");
            tokio::time::pause();
            tokio::time::advance(std::time::Duration::from_secs(31)).await;
        };
        tokio::join!(send, expire);
    });
    restore_queued(
        &mut state,
        std::iter::from_fn(|| queued.try_recv().ok()).collect(),
    );
    assert_eq!(draft_of(&state, &key), Some(body.as_str()));
    assert_eq!(requests.load(Ordering::SeqCst), 1);
}

#[test]
fn only_a_missing_answer_is_uncertain() {
    let refused = |status: u16| GrappaClientError::Rejected {
        status: status.try_into().expect("status"),
        code: None,
        retry_after: None,
    };
    for status in [408, 502, 504] {
        assert!(unsent::is_uncertain(&refused(status)), "{status}");
    }
    for status in [400, 429, 500, 503] {
        assert!(!unsent::is_uncertain(&refused(status)), "{status}");
    }
    let unreadable = GrappaClientError::InvalidResponse("no message");
    assert!(unsent::is_uncertain(&unreadable));
}

#[test]
fn a_line_that_cannot_be_queued_stays_in_the_field() {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_composer_callbacks(
        &ui,
        &worker_tx,
        &history,
        &usage,
        &AliasBook::default(),
    );
    drop(worker_rx);
    ui.set_compose_text("keep me".into());
    ui.invoke_send_chat_message("keep me".into());
    assert_eq!(ui.get_compose_text(), "keep me");
}

#[test]
fn a_slow_admin_read_does_not_hold_the_worker() {
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let gate = Arc::new(Mutex::new(gate));
    // The users request gets no reply until the test releases it.
    let (url, _log) = recording_server_with(move |request| {
        if request.contains("/admin/users") {
            let gate = gate.lock().expect("gate");
            let _ = gate.recv_timeout(std::time::Duration::from_secs(20));
        }
        admin_users_route(request)
    });
    let ui = slint::Weak::<AppWindow>::default();

    network_test_runtime().block_on(async {
        let (mut state, mut worker_rx) = admin_load_state(url);
        handle_admin_refresh(&mut state, &ui, false);

        // A frame of the session is handled while the read waits.
        handle_frame(
            &mut state,
            &ui,
            cordiale_core::phoenix::PhoenixMessage {
                join_ref: None,
                message_ref: None,
                topic: cordiale_core::admin::ADMIN_EVENTS_TOPIC.to_string(),
                event: "session_log_event".to_string(),
                payload: serde_json::json!({}),
            },
        )
        .await;
        assert_eq!(state.panels.admin_events.len(), 1);
        assert!(worker_rx.try_recv().is_err(), "the reply is still pending");

        release.send(()).expect("release the reply");
        let result = next_admin_load(&mut worker_rx).await;
        finish_admin_load(&mut state, &ui, result);
    });
}

#[test]
fn repeated_admin_refreshes_share_one_task() {
    let (url, _log) = recording_server_with(admin_uploads_route);
    network_test_runtime().block_on(async {
        let (mut state, mut worker_rx) = admin_load_state(url);
        let start = |state: &mut WorkerState, restart: bool| {
            start_admin_load(state, AdminLoadKind::Settings, "", restart, |_, _| async {
                AdminLoadOutput::Settings(Some(serde_json::json!({})))
            })
        };
        assert!(start(&mut state, false));
        assert!(!start(&mut state, false));
        // A refresh after a write replaces the running read.
        assert!(start(&mut state, true));

        let result = next_admin_load(&mut worker_rx).await;
        finish_admin_load(&mut state, &slint::Weak::default(), result);
        assert!(state.panels.admin_settings.is_some());
        assert!(worker_rx.try_recv().is_err(), "only one task answers");
    });
}

#[test]
fn signing_out_cancels_a_running_admin_read() {
    network_test_runtime().block_on(async {
        let (mut state, _worker_rx) = admin_load_state("http://127.0.0.1:9".to_string());
        // The read holds `alive` and never ends.
        let (alive, cancelled) = tokio::sync::oneshot::channel::<()>();
        start_admin_load(
            &mut state,
            AdminLoadKind::Panel,
            "",
            false,
            |_, _| async move {
                let _alive = alive;
                std::future::pending::<AdminLoadOutput>().await
            },
        );

        // Sign-out replaces the worker state.
        drop(state);

        assert!(cancelled.await.is_err());
    });
}

#[test]
fn an_admin_answer_of_an_earlier_sign_in_is_dropped() {
    let (url, _log) = recording_server_with(admin_uploads_route);
    let ui = slint::Weak::<AppWindow>::default();
    network_test_runtime().block_on(async {
        let (mut state, mut worker_rx) = admin_load_state(url);
        handle_admin_uploads_refresh(&mut state, false, None);
        let result = next_admin_load(&mut worker_rx).await;

        state.conn.security_session = next_security_session();
        finish_admin_load(&mut state, &ui, result);

        assert!(state.panels.admin_uploads.is_none());
    });
}

#[test]
fn a_failed_uploads_read_keeps_the_last_list() {
    let (good_url, _good_log) = recording_server_with(admin_uploads_route);
    let (bad_url, _bad_log) = recording_server_with(|_| (503, "{}"));
    let ui = slint::Weak::<AppWindow>::default();
    network_test_runtime().block_on(async {
        let (mut state, mut worker_rx) = admin_load_state(good_url);
        handle_admin_uploads_refresh(&mut state, false, None);
        let result = next_admin_load(&mut worker_rx).await;
        finish_admin_load(&mut state, &ui, result);
        // An empty list is an answer, not a failure.
        assert!(state
            .panels
            .admin_uploads
            .as_ref()
            .is_some_and(|view| view.uploads.is_empty()));

        state.conn.client = Some(GrappaClient::new(bad_url));
        handle_admin_uploads_refresh(&mut state, false, None);
        let result = next_admin_load(&mut worker_rx).await;
        finish_admin_load(&mut state, &ui, result);
        assert!(state.panels.admin_uploads.is_some());
    });
}

/// Networks `a` and `b` watch the same nick. The worker shows `b`.
fn notify_state(base_url: &str) -> WorkerState {
    let mut state = WorkerState::new();
    state.conn.client = Some(GrappaClient::new(base_url));
    state.conn.token = Some("test-token".to_string());
    state.conn.security_session = 7;
    state.networks.network_ids = [("a".to_string(), 1), ("b".to_string(), 2)].into();
    state.networks.notify_lists =
        [(1, vec!["bob".to_string()]), (2, vec!["bob".to_string()])].into();
    state.prefs.settings_network = Some("b".to_string());
    state
}

fn notify_target_of_a() -> NotifyTarget {
    NotifyTarget {
        session: 7,
        network: "a".to_string(),
        generation: 1,
    }
}

fn bob_rows() -> Vec<(String, &'static str)> {
    vec![("bob".to_string(), "online")]
}

/// A window with the list of network `a` on screen.
fn notify_window() -> (
    AppWindow,
    tokio::sync::mpsc::UnboundedReceiver<WorkerCommand>,
) {
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, worker_rx) = tokio::sync::mpsc::unbounded_channel();
    ui_callbacks::register_settings_callbacks(&ui, &worker_tx, &AliasBook::default());
    ui.set_settings_network("a".into());
    show_notify_rows(&ui, 7, "a", true, bob_rows());
    (ui, worker_rx)
}

fn notify_command_target(command: WorkerCommand) -> NotifyTarget {
    match command {
        WorkerCommand::NotifyAdd { target, .. } | WorkerCommand::NotifyRemove { target, .. } => {
            target
        }
        _ => panic!("expected a watchlist command"),
    }
}

#[test]
fn a_network_change_drops_the_watched_rows_and_ignores_a_late_list() {
    use slint::Model;
    let (ui, mut worker_rx) = notify_window();
    let first = ui.get_settings_notify_generation();
    ui.invoke_settings_network_selected("b".into());
    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::SettingsNetworkSelected { .. })
    ));
    assert_eq!(ui.get_settings_notify_nicks().row_count(), 0);
    assert!(!ui.get_settings_notify_loaded());
    // While the list of `b` loads, no action leaves the window.
    ui.invoke_notify_remove_requested("bob".into());
    ui.invoke_notify_add_requested("bob".into());
    assert!(worker_rx.try_recv().is_err());
    // A late list of `a` does not fill the page of `b`.
    show_notify_rows(&ui, 7, "a", true, bob_rows());
    assert_eq!(ui.get_settings_notify_nicks().row_count(), 0);
    // `a` to `b` to `a`: the new rows of `a` have a new generation.
    ui.invoke_settings_network_selected("a".into());
    let _ = worker_rx.try_recv();
    show_notify_rows(&ui, 7, "b", true, bob_rows());
    assert_eq!(ui.get_settings_notify_nicks().row_count(), 0);
    show_notify_rows(&ui, 7, "a", true, bob_rows());
    ui.invoke_notify_remove_requested("bob".into());
    let target = notify_command_target(worker_rx.try_recv().expect("command"));
    assert_eq!(target.network, "a");
    assert_eq!(target.session, 7);
    assert_ne!(target.generation, first);
}

#[test]
fn a_failed_watchlist_change_is_shown_and_keeps_the_draft() {
    let (ui, mut worker_rx) = notify_window();
    ui.set_new_notify_nick("carol".into());
    ui.invoke_notify_add_requested(ui.get_new_notify_nick());
    let target = notify_command_target(worker_rx.try_recv().expect("command"));
    assert_eq!(ui.get_new_notify_nick(), "carol");
    show_notify_result(&ui, &target, true, "carol", false);
    assert_eq!(ui.get_settings_notify_error(), "add");
    assert_eq!(ui.get_settings_notify_error_network(), "a");
    assert_eq!(ui.get_new_notify_nick(), "carol");
    // A late success of an earlier list keeps the draft of the new one.
    ui.invoke_settings_network_selected("b".into());
    show_notify_result(&ui, &target, true, "carol", true);
    assert_eq!(ui.get_new_notify_nick(), "carol");
    assert_eq!(ui.get_settings_notify_error(), "");
}

#[test]
fn an_empty_watchlist_differs_from_one_that_did_not_arrive() {
    use slint::Model;
    let (ui, _worker_rx) = notify_window();
    show_notify_rows(&ui, 7, "a", false, Vec::new());
    assert_eq!(ui.get_settings_notify_nicks().row_count(), 0);
    assert!(!ui.get_settings_notify_loaded());
    show_notify_rows(&ui, 7, "a", true, Vec::new());
    assert_eq!(ui.get_settings_notify_nicks().row_count(), 0);
    assert!(ui.get_settings_notify_loaded());
}

#[test]
fn a_logout_drops_the_watched_rows_and_the_draft() {
    use slint::Model;
    let (ui, mut worker_rx) = notify_window();
    ui.set_new_notify_nick("carol".into());
    reset_notify_session(&ui);
    assert_eq!(ui.get_settings_notify_nicks().row_count(), 0);
    assert_eq!(ui.get_new_notify_nick(), "");
    ui.invoke_notify_remove_requested("bob".into());
    assert!(worker_rx.try_recv().is_err());
}

#[test]
fn a_watchlist_change_goes_to_the_network_of_its_row() {
    let ui = slint::Weak::<AppWindow>::default();
    let (url, seen) = recording_server_with(|_| (200, "{}"));
    let mut state = notify_state(&url);
    let accepted = network_test_runtime().block_on(run_notify_remove(
        &mut state,
        &ui,
        notify_target_of_a(),
        "bob".to_string(),
    ));
    assert_eq!(accepted, Some(true));
    assert!(state.networks.notify_lists[&1].is_empty());
    assert_eq!(state.networks.notify_lists[&2], ["bob"]);
    assert!(seen.lock().expect("log")[0]
        .0
        .starts_with("DELETE /networks/a/notify/bob "));
    // After a new sign-in, an action of the old session is not sent.
    state.conn.security_session = 8;
    let dropped = network_test_runtime().block_on(run_notify_add(
        &mut state,
        &ui,
        notify_target_of_a(),
        "bob".to_string(),
    ));
    assert_eq!(dropped, None);
    assert_eq!(seen.lock().expect("log").len(), 1);
}

/// Runs `end` on a window that shows the keyword highlights of an account,
/// then delivers the list of the next account.
fn end_keyword_session(end: impl FnOnce(&AppWindow)) {
    use slint::Model as _;

    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_navigation_callbacks(&ui, &worker_tx, &history, &usage);
    ui_callbacks::register_settings_callbacks(&ui, &worker_tx, &AliasBook::default());
    show_watch_patterns(&ui, vec!["alpha".to_string()]);
    ui.set_new_watch_pattern("draft".into());

    end(&ui);

    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::Disconnect)
    ));
    assert_eq!(ui.get_settings_watch_patterns().row_count(), 0);
    assert_eq!(ui.get_new_watch_pattern(), "");
    assert!(!ui.get_settings_watch_loaded());
    // While the list of the next account is not here, no change leaves.
    ui.invoke_watch_pattern_add_requested("beta".into());
    ui.invoke_watch_pattern_remove_requested("alpha".into());
    assert!(worker_rx.try_recv().is_err());

    show_watch_patterns(&ui, vec!["beta".to_string()]);
    let rows = ui.get_settings_watch_patterns();
    assert_eq!(rows.row_count(), 1);
    assert_eq!(rows.row_data(0).expect("row"), "beta");
    ui.invoke_watch_pattern_remove_requested("beta".into());
    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::WatchPatternRemove(pattern)) if pattern == "beta"
    ));
}

#[test]
fn signing_out_drops_the_keyword_highlights() {
    end_keyword_session(|ui| ui.invoke_disconnect_requested());
}

#[test]
fn a_revoked_session_drops_the_keyword_highlights() {
    end_keyword_session(|ui| show_revoked_session(ui, "reauthentication-required"));
}

#[test]
fn a_refused_watchlist_change_keeps_the_cached_list() {
    let ui = slint::Weak::<AppWindow>::default();
    let mut state = notify_state(&one_shot_server(500));
    let added = network_test_runtime().block_on(run_notify_add(
        &mut state,
        &ui,
        notify_target_of_a(),
        "carol".to_string(),
    ));
    assert_eq!(added, Some(false));
    let mut state = notify_state(&one_shot_server(500));
    let removed = network_test_runtime().block_on(run_notify_remove(
        &mut state,
        &ui,
        notify_target_of_a(),
        "bob".to_string(),
    ));
    assert_eq!(removed, Some(false));
    assert_eq!(state.networks.notify_lists[&1], ["bob"]);
}

/// A signed-in worker state with an open directory that holds one row.
fn directory_session_state(network: &str, channel: &str) -> WorkerState {
    let mut state = WorkerState::new();
    state.prefs.prefs_session = begin_prefs_session();
    let mut view = DirectoryView::new(network.to_string(), format!("{network} search"));
    view.page = Some(DirectoryPage {
        entries: vec![cordiale_core::rest::DirectoryEntry {
            name: channel.to_string(),
            topic: None,
            user_count: 2,
            featured: false,
        }],
        next_cursor: Some("next".to_string()),
        total: 2,
        captured_at: Some("2026-01-01T00:00:00Z".to_string()),
        status: "stale".to_string(),
    });
    view.error = Some("directory-fetch-failed");
    view.failed_reason = Some("timeout".to_string());
    state.panels.directory = Some(view);
    state
}

fn assert_directory_shows(ui: &AppWindow, network: &str, channel: &str) {
    use slint::Model as _;
    assert!(ui.get_directory_open());
    assert_eq!(ui.get_directory_network(), network);
    assert_eq!(ui.get_directory_query(), format!("{network} search"));
    let rows = ui.get_directory_rows();
    assert_eq!(rows.row_count(), 1);
    assert_eq!(rows.row_data(0).expect("row").name, channel);
}

fn assert_directory_is_reset(ui: &AppWindow) {
    use slint::Model as _;
    assert!(!ui.get_directory_open());
    assert_eq!(ui.get_directory_rows().row_count(), 0);
    for value in [
        ui.get_directory_network(),
        ui.get_directory_query(),
        ui.get_directory_status(),
        ui.get_directory_total(),
        ui.get_directory_captured_at(),
        ui.get_directory_captured_epoch(),
        ui.get_directory_error(),
        ui.get_directory_failed_reason(),
    ] {
        assert_eq!(value, "");
    }
    assert_eq!(ui.get_directory_age_seconds(), -1);
    assert!(!ui.get_directory_has_more());
    assert!(!ui.get_directory_refresh_pending());
}

/// Runs `end` on a window with an open directory, then delivers the replies
/// of that session that arrive late.
fn end_directory_session(end: impl FnOnce(&AppWindow)) {
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, mut worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_navigation_callbacks(&ui, &worker_tx, &history, &usage);
    let state = directory_session_state("libera", "#first");
    directory_update(&state, true).expect("open directory")(&ui);
    assert_directory_shows(&ui, "libera", "#first");
    let late_search = directory_update(&state, false).expect("open directory");
    let late_open = directory_update(&state, true).expect("open directory");

    end(&ui);

    assert!(matches!(
        worker_rx.try_recv(),
        Ok(WorkerCommand::Disconnect)
    ));
    assert_directory_is_reset(&ui);
    late_search(&ui);
    late_open(&ui);
    assert_directory_is_reset(&ui);
    assert_eq!(ui.get_screen(), "connect");
}

#[test]
fn signing_out_clears_the_open_directory() {
    end_directory_session(|ui| ui.invoke_disconnect_requested());
}

#[test]
fn a_revoked_session_clears_the_open_directory() {
    end_directory_session(|ui| show_revoked_session(ui, "reauthentication-required"));
}

#[test]
fn a_pending_search_of_the_old_account_never_reaches_the_new_one() {
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let old = directory_session_state("libera", "#first");
    directory_update(&old, true).expect("open directory")(&ui);
    let pending = directory_update(&old, false).expect("open directory");

    // The second account signs in. Its worker state has no directory yet.
    let new = directory_session_state("oftc", "#second");
    take_directory(&mut WorkerState::new())(&ui);
    assert_directory_is_reset(&ui);
    pending(&ui);
    assert_directory_is_reset(&ui);

    // The new session opens and searches its own directory.
    directory_update(&new, true).expect("open directory")(&ui);
    assert_directory_shows(&ui, "oftc", "#second");
    directory_update(&new, false).expect("open directory")(&ui);
    assert_directory_shows(&ui, "oftc", "#second");
    directory_update(&old, false).expect("open directory")(&ui);
    assert_directory_shows(&ui, "oftc", "#second");
}

#[test]
fn closing_without_a_worker_directory_still_clears_the_window() {
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let old = directory_session_state("libera", "#first");
    directory_update(&old, true).expect("open directory")(&ui);

    take_directory(&mut WorkerState::new())(&ui);

    assert_directory_is_reset(&ui);
}

/// The WHOIS card of `nick`, with values that only this nick has.
fn whois_view_of(nick: &str) -> ReplyView {
    let mut payload = whois_bundle_json();
    payload["target"] = serde_json::json!(nick);
    payload["user"] = serde_json::json!(format!("~{nick}"));
    payload["account"] = serde_json::json!(nick);
    payload["realname"] = serde_json::json!(format!("Realname of {nick}"));
    let bundle = parse_whois_bundle(&payload, "grappa:user:vjt", "vjt").expect("valid bundle");
    whois_bundle_view(&bundle)
}

fn one_pixel_avatar() -> slint::Image {
    slint::Image::from_rgba8(slint::SharedPixelBuffer::new(1, 1))
}

fn assert_whois_popup_is_empty(ui: &AppWindow) {
    use slint::Model as _;

    assert!(!ui.get_whois_popup_open());
    assert_eq!(ui.get_reply_rows().row_count(), 0);
    assert_eq!(ui.get_reply_kind(), "");
    assert_eq!(ui.get_reply_subject(), "");
    assert_eq!(ui.get_reply_network(), "");
    assert!(!ui.get_reply_avatar_visible());
    assert_eq!(ui.get_reply_avatar().size().width, 0);
}

/// Opens a WHOIS popup, runs `end` and then delivers the late replies of the
/// ended sign-in, before and after the next one starts.
fn end_whois_session(avatar_shown: bool, end: impl FnOnce(&AppWindow)) {
    use slint::Model as _;

    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, _worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_navigation_callbacks(&ui, &worker_tx, &history, &usage);
    // A local epoch: only the sign-in check can drop the late avatar.
    let epoch = WhoisAvatarEpoch::new();
    let current = epoch.begin_view();
    let first = next_security_session();
    ui.set_security_session(first);
    apply_reply_view(&ui, first, &whois_view_of("alice"), true);
    assert!(ui.get_whois_popup_open());
    if avatar_shown {
        apply_whois_avatar(&ui, first, &epoch, current, one_pixel_avatar());
        assert!(ui.get_reply_avatar_visible());
    }

    end(&ui);

    assert_whois_popup_is_empty(&ui);
    apply_reply_view(&ui, first, &whois_view_of("alice"), true);
    apply_whois_avatar(&ui, first, &epoch, current, one_pixel_avatar());
    assert_whois_popup_is_empty(&ui);

    let second = next_security_session();
    ui.set_security_session(second);
    apply_reply_view(&ui, first, &whois_view_of("alice"), true);
    assert_whois_popup_is_empty(&ui);

    apply_reply_view(&ui, second, &whois_view_of("bob"), true);
    apply_whois_avatar(&ui, first, &epoch, current, one_pixel_avatar());
    assert!(ui.get_whois_popup_open());
    assert_eq!(ui.get_reply_subject(), "bob");
    assert!(!ui.get_reply_avatar_visible());
    assert!(ui
        .get_reply_rows()
        .iter()
        .all(|row| !row.value.contains("alice")));
}

#[test]
fn signing_out_closes_the_open_whois_popup() {
    end_whois_session(true, |ui| ui.invoke_disconnect_requested());
}

#[test]
fn a_revoked_session_drops_a_pending_whois_avatar() {
    end_whois_session(false, |ui| {
        show_revoked_session(ui, "reauthentication-required")
    });
}

#[test]
fn a_whois_reply_of_the_earlier_account_never_shows_after_a_switch() {
    let _guard = PREFS_SESSION_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set_headless_software_platform();
    let ui = AppWindow::new().unwrap();
    let (worker_tx, _worker_rx) = tokio::sync::mpsc::unbounded_channel();
    let history = Rc::new(RefCell::new(input_history::InputHistory::default()));
    let usage = Rc::new(RefCell::new(command_usage::CommandUsage::default()));
    ui_callbacks::register_navigation_callbacks(&ui, &worker_tx, &history, &usage);
    let first = next_security_session();
    ui.set_security_session(first);

    // The account changes while the reply is still in the queue.
    ui.invoke_disconnect_requested();
    let second = next_security_session();
    ui.set_security_session(second);
    apply_reply_view(&ui, first, &whois_view_of("alice"), true);
    assert_whois_popup_is_empty(&ui);

    apply_reply_view(&ui, second, &whois_view_of("bob"), true);
    assert!(ui.get_whois_popup_open());
    assert_eq!(ui.get_reply_subject(), "bob");
}

/// A signed-in window and worker state for the Ignore List.
struct IgnoreHarness {
    ui: AppWindow,
    commands: tokio::sync::mpsc::UnboundedReceiver<WorkerCommand>,
    state: WorkerState,
    server: wiremock::MockServer,
    runtime: tokio::runtime::Runtime,
}

impl IgnoreHarness {
    fn new() -> Self {
        set_headless_software_platform();
        let ui = AppWindow::new().unwrap();
        let (worker_tx, commands) = tokio::sync::mpsc::unbounded_channel();
        ui_callbacks::register_settings_callbacks(&ui, &worker_tx, &AliasBook::default());
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let server = runtime.block_on(wiremock::MockServer::start());
        let mut state = channel_link_state(&server.uri());
        state.conn.security_session = 7;
        ui.set_security_session(7);
        Self {
            ui,
            commands,
            state,
            server,
            runtime,
        }
    }

    /// Answers the list of `network` with the plain rules `masks`.
    fn answer_list(&self, network: &str, status: u16, masks: &[&str]) {
        let response = wiremock::ResponseTemplate::new(status)
            .set_body_json(serde_json::json!({ "masks": masks }));
        self.runtime.block_on(
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path(format!(
                    "/networks/{network}/ignores"
                )))
                .respond_with(response)
                .mount(&self.server),
        );
    }

    /// Accepts each removal and answers with an empty list.
    fn accept_removals(&self) {
        let response = wiremock::ResponseTemplate::new(200).set_body_json(
            serde_json::json!({ "masks": [], "mask": "bob!*@*", "outcome": "removed" }),
        );
        self.runtime.block_on(
            wiremock::Mock::given(wiremock::matchers::method("DELETE"))
                .respond_with(response)
                .mount(&self.server),
        );
    }

    fn click(&self, network: &str) {
        self.ui.invoke_settings_network_selected(network.into());
    }

    fn click_delete(&self) {
        self.ui
            .invoke_ignore_remove_requested("bob!*@*".into(), "".into());
    }

    /// The worker takes the next queued selection and reads the list.
    fn read(&mut self) -> IgnoreLoad {
        let Ok(WorkerCommand::SettingsNetworkSelected {
            network,
            ignore_generation,
            ..
        }) = self.commands.try_recv()
        else {
            panic!("expected SettingsNetworkSelected");
        };
        self.state.prefs.settings_network = Some(network);
        self.state.prefs.ignore_generation = ignore_generation;
        let ui = slint::Weak::<AppWindow>::default();
        self.runtime
            .block_on(load_ignores(&mut self.state, &ui))
            .expect("a signed-in load")
    }

    fn show(&mut self) {
        let load = self.read();
        apply_ignore_load(&self.ui, load);
    }

    /// The worker takes the next queued removal and handles it.
    fn send_delete(&mut self) {
        let Ok(WorkerCommand::IgnoreRemove {
            target,
            mask,
            text_pattern,
        }) = self.commands.try_recv()
        else {
            panic!("expected IgnoreRemove");
        };
        let ui = slint::Weak::<AppWindow>::default();
        self.runtime.block_on(run_ignore_remove(
            &mut self.state,
            &ui,
            target,
            mask,
            text_pattern,
        ));
    }

    fn rows(&self) -> Vec<String> {
        use slint::Model as _;
        self.ui
            .get_settings_ignores()
            .iter()
            .map(|row| row.mask.to_string())
            .collect()
    }

    /// The path of each DELETE that the mock API received.
    fn deletes(&self) -> Vec<String> {
        self.runtime
            .block_on(self.server.received_requests())
            .expect("requests are recorded")
            .iter()
            .filter(|request| request.method.as_str() == "DELETE")
            .map(|request| request.url.path().to_string())
            .collect()
    }
}

#[test]
fn an_ignore_removal_keeps_the_network_of_its_row() {
    let mut harness = IgnoreHarness::new();
    harness.answer_list("libera", 200, &["bob!*@*"]);
    harness.answer_list("oftc", 200, &["bob!*@*"]);
    harness.accept_removals();
    harness.click("libera");
    harness.show();
    assert_eq!(harness.rows(), ["bob!*@*"]);

    // The removal waits in the queue while the user selects `oftc`.
    harness.click_delete();
    harness.click("oftc");
    assert!(harness.rows().is_empty());
    assert!(!harness.ui.get_ignore_ready());
    harness.click_delete();
    harness.send_delete();
    harness.show();
    assert!(harness.commands.try_recv().is_err(), "no second removal");
    assert_eq!(harness.rows(), ["bob!*@*"]);
    let deletes = harness.deletes();
    assert_eq!(deletes.len(), 1);
    assert!(deletes[0].starts_with("/networks/libera/ignores/"));

    // A change on the active network still works.
    harness.click_delete();
    harness.send_delete();
    let deletes = harness.deletes();
    assert_eq!(deletes.len(), 2);
    assert!(deletes[1].starts_with("/networks/oftc/ignores/"));
}

#[test]
fn a_removal_of_an_old_selection_or_session_is_not_sent() {
    let mut harness = IgnoreHarness::new();
    harness.answer_list("libera", 200, &["bob!*@*"]);
    harness.accept_removals();
    harness.click("libera");
    harness.show();

    harness.click_delete();
    harness.state.prefs.ignore_generation += 1;
    harness.send_delete();
    harness.state.prefs.ignore_generation -= 1;
    harness.click_delete();
    harness.state.conn.security_session = 8;
    harness.send_delete();
    assert!(harness.deletes().is_empty());
}

#[test]
fn a_failed_ignore_read_is_not_an_empty_list() {
    let mut harness = IgnoreHarness::new();
    harness.answer_list("oftc", 500, &[]);
    harness.click("oftc");
    harness.show();
    assert_eq!(harness.ui.get_settings_ignore_state(), IGNORES_READ_FAILED);
    assert!(!harness.ui.get_ignore_ready());
    harness.click_delete();
    harness
        .ui
        .invoke_ignore_add_requested("carol!*@*".into(), "".into());
    assert!(harness.commands.try_recv().is_err(), "no change was queued");
}

#[test]
fn a_late_ignore_list_does_not_replace_the_selected_network() {
    let mut harness = IgnoreHarness::new();
    harness.answer_list("libera", 200, &["alice!*@*"]);
    harness.answer_list("oftc", 200, &["bob!*@*"]);
    harness.click("libera");
    let late = harness.read();
    harness.click("oftc");
    apply_ignore_load(&harness.ui, late);
    assert!(harness.rows().is_empty());
    assert_eq!(harness.ui.get_settings_ignore_state(), IGNORES_LOADING);
    harness.show();
    assert_eq!(harness.rows(), ["bob!*@*"]);

    // A late change result of `libera` changes nothing.
    let old = IgnoreTarget {
        session: 7,
        network: "libera".to_string(),
        generation: 1,
    };
    apply_ignore_list(&harness.ui, &old, Vec::new());
    apply_ignore_refusal(&harness.ui, &old, "failed");
    assert_eq!(harness.rows(), ["bob!*@*"]);
    assert_eq!(harness.ui.get_settings_ignore_error(), "");
}
