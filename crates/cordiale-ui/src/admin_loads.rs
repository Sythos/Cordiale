//! Admin reads run in their own tasks, so a slow server never stops the
//! worker. Each kind of read has one task at most. The task sends its answer
//! back to the worker. The answer counts only when it is from the newest task
//! of the kind and from the sign-in that is still current.

use super::*;
use std::future::Future;

/// The reads that can run at the same time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum AdminLoadKind {
    /// All the sections of the panel, except Uploads.
    Panel,
    Uploads,
    Settings,
    /// The servers and the featured channels of one network.
    Network,
    /// The scrollback count of one network.
    NetworkCount,
}

/// Writes an answer on the window.
pub(crate) type AdminReply = Box<dyn FnOnce(&AppWindow) + Send>;

/// The answer of one read, as plain data for the worker.
pub(crate) enum AdminLoadOutput {
    Panel(AdminReply),
    Uploads {
        view: Result<cordiale_core::admin::AdminUploadsResponse, &'static str>,
        /// The error of a delete, which the new list must still show.
        delete_error: Option<&'static str>,
    },
    /// `None` when the read failed.
    Settings(Option<Value>),
    Network(AdminReply),
    NetworkCount {
        network_id: String,
        count: Option<u64>,
    },
}

pub(crate) struct AdminLoadResult {
    kind: AdminLoadKind,
    generation: u64,
    output: AdminLoadOutput,
}

struct AdminLoadTask {
    generation: u64,
    /// The sign-in that started the read.
    session: i32,
    /// The network id of the read; empty when the kind has none.
    target: String,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for AdminLoadTask {
    /// Sign-out drops the worker state, which cancels each read.
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[derive(Default)]
pub(crate) struct AdminLoads {
    last_generation: u64,
    tasks: HashMap<AdminLoadKind, AdminLoadTask>,
    /// The newest summary line of the live feed since the panel read began.
    pub(crate) live_overview: Option<String>,
}

/// Starts the read of `kind` in its own task. A repeated request joins the
/// read that already runs. `restart` cancels that read instead: use it after
/// a write, because the running read can hold the old data. Returns whether a
/// new task started.
pub(crate) fn start_admin_load<F, Fut>(
    state: &mut WorkerState,
    kind: AdminLoadKind,
    target: &str,
    restart: bool,
    read: F,
) -> bool
where
    F: FnOnce(GrappaClient, String) -> Fut,
    Fut: Future<Output = AdminLoadOutput> + Send + 'static,
{
    let (Some(client), Some(token), Some(worker)) = (
        state.conn.client.clone(),
        state.conn.token.clone(),
        state.conn.chat_rebuild_tx.clone(),
    ) else {
        return false;
    };
    let session = state.conn.security_session;
    let loads = &mut state.panels.admin_loads;
    let running = loads.tasks.get(&kind).is_some_and(|task| {
        task.session == session && task.target == target && !task.handle.is_finished()
    });
    if running && !restart {
        return false;
    }
    loads.last_generation += 1;
    let generation = loads.last_generation;
    let output = read(client, token);
    let handle = tokio::spawn(async move {
        let result = AdminLoadResult {
            kind,
            generation,
            output: output.await,
        };
        let _ = worker.send(WorkerCommand::AdminLoaded(Box::new(result)));
    });
    // The replaced task stops when it is dropped here.
    loads.tasks.insert(
        kind,
        AdminLoadTask {
            generation,
            session,
            target: target.to_string(),
            handle,
        },
    );
    true
}

/// Takes the answer of a read. An answer of an older task, or of a sign-in
/// that ended, changes nothing.
pub(crate) fn finish_admin_load(
    state: &mut WorkerState,
    ui: &slint::Weak<AppWindow>,
    result: AdminLoadResult,
) {
    let session = state.conn.security_session;
    let current = state.conn.token.is_some()
        && state
            .panels
            .admin_loads
            .tasks
            .get(&result.kind)
            .is_some_and(|task| task.generation == result.generation && task.session == session);
    if !current {
        return;
    }
    state.panels.admin_loads.tasks.remove(&result.kind);
    match result.output {
        AdminLoadOutput::Panel(reply) => {
            post_admin_reply(ui, session, reply);
            // The live feed is newer than the answer of the read.
            if let Some(text) = state.panels.admin_loads.live_overview.take() {
                post_admin_reply(ui, session, move |ui| {
                    ui.set_admin_overview_text(text.into());
                });
            }
        }
        AdminLoadOutput::Uploads { view, delete_error } => {
            apply_admin_uploads(state, ui, view, delete_error);
        }
        AdminLoadOutput::Settings(settings) => {
            if let Some(settings) = settings {
                apply_admin_settings(state, ui, settings);
            }
        }
        AdminLoadOutput::Network(reply) => post_admin_reply(ui, session, reply),
        AdminLoadOutput::NetworkCount { network_id, count } => {
            apply_admin_network_count(state, ui, network_id, count);
        }
    }
}
