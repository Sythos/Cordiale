//! The destination of an attachment.
//!
//! The file picker, a drop or a paste takes the destination that is current at
//! that time. The confirmation shows it, and the worker command carries it.
//! The worker publishes the current destination to the UI thread. A change
//! closes the open confirmation. The worker also compares the two before an
//! upload, so a file never goes to another place or with another encryption.

use super::*;

/// Where one file goes and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AttachTarget {
    /// The number of the signed-in session.
    pub(crate) session: i32,
    /// Counts the losses of the socket.
    pub(crate) link: u64,
    /// False after the realtime session stopped for good.
    pub(crate) online: bool,
    /// The base URL of the server.
    pub(crate) server: String,
    pub(crate) network: String,
    /// The channel or nick that gets the file.
    pub(crate) target: String,
    /// The name of the open window.
    pub(crate) window: String,
    pub(crate) query: bool,
    /// True for a locked window: the file is encrypted.
    pub(crate) encrypted: bool,
}

impl AttachTarget {
    /// The text of the destination in the confirmation.
    pub(crate) fn label(&self) -> String {
        format!("{} ({})", self.target, self.network)
    }
}

/// The destination of a file that is attached now, `None` without a signed-in
/// account or an open window.
pub(crate) fn attach_target(state: &WorkerState) -> Option<AttachTarget> {
    let client = state.conn.client.as_ref()?;
    state.conn.token.as_ref()?;
    let (network, window) = state.windows.current_channel.clone()?;
    let locked = open_locked_window(state);
    let encrypted = locked.is_some();
    let target = match locked {
        Some((_, nick)) => nick,
        None if state.windows.current_query => query_send_target(state, &network, &window),
        None => window.clone(),
    };
    Some(AttachTarget {
        session: state.conn.security_session,
        link: state.conn.link_epoch,
        online: state.conn.session.is_some(),
        server: client.base_url().to_string(),
        network,
        target,
        window,
        query: state.windows.current_query,
        encrypted,
    })
}

/// Tells the UI thread when the destination changes.
pub(crate) fn publish_attach_target(state: &mut WorkerState, ui: &slint::Weak<AppWindow>) {
    let target = attach_target(state);
    if target == state.conn.published_attach_target {
        return;
    }
    state.conn.published_attach_target = target.clone();
    let _ = ui.upgrade_in_event_loop(move |ui| set_attach_target(&ui, target));
}

thread_local! {
    /// The last destination from the worker (UI thread only).
    static CURRENT_TARGET: RefCell<Option<AttachTarget>> = const { RefCell::new(None) };
    /// The destination of the open confirmation (UI thread only).
    static CONFIRM_TARGET: RefCell<Option<AttachTarget>> = const { RefCell::new(None) };
}

/// The destination to capture for a file that is attached now.
pub(crate) fn current_attach_target() -> Option<AttachTarget> {
    CURRENT_TARGET.with(|current| current.borrow().clone())
}

/// Keeps the destination of the confirmation that opens.
pub(crate) fn set_confirm_target(target: AttachTarget) {
    CONFIRM_TARGET.with(|confirm| *confirm.borrow_mut() = Some(target));
}

pub(crate) fn take_confirm_target() -> Option<AttachTarget> {
    CONFIRM_TARGET.with(|confirm| confirm.borrow_mut().take())
}

/// Takes a new destination. An open confirmation for another one closes, and
/// nothing is uploaded. Run it on the UI thread.
pub(crate) fn set_attach_target(ui: &AppWindow, target: Option<AttachTarget>) {
    CURRENT_TARGET.with(|current| current.borrow_mut().clone_from(&target));
    let stale = ui.get_upload_confirm_open()
        && CONFIRM_TARGET.with(|confirm| {
            confirm
                .borrow()
                .as_ref()
                .is_some_and(|captured| Some(captured) != target.as_ref())
        });
    if !stale {
        return;
    }
    take_confirm_target();
    discard_pending_upload();
    ui.set_upload_confirm_open(false);
    ui.set_upload_confirm_loading(false);
    ui.set_upload_confirm_ready(false);
    ui.set_upload_confirm_preview(slint::Image::default());
    ui.set_status_attach_name(ui.get_upload_confirm_name());
    ui.set_status_kind("attach-destination-changed".into());
}
