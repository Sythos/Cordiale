//! Sends the history requests and remembers the ones the server refused with
//! HTTP 400: the same request gets the same answer, so it is not sent again.

use super::*;
use cordiale_core::client::StatusCode;
use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The operation of a history request and its parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum HistoryRequest {
    Page {
        after: Option<i64>,
        limit: Option<usize>,
    },
    Before {
        before: i64,
        limit: usize,
    },
    Around {
        around: i64,
        limit: usize,
    },
    Count {
        after: i64,
        cap: Option<u64>,
    },
}

/// One refused request: who sent it, for which window, and what it asked.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RefusedRequest {
    server: String,
    identifier: String,
    window: (String, String),
    request: HistoryRequest,
}

/// Why a history request brought no answer.
#[derive(Debug)]
pub(crate) enum HistoryError {
    /// HTTP 400, now or for the same request earlier. It is not sent again.
    Refused,
    /// Any other failure, with its status and error type.
    Failed(GrappaClientError),
}

impl HistoryError {
    pub(crate) fn status(&self) -> Option<StatusCode> {
        match self {
            HistoryError::Refused => Some(StatusCode::BAD_REQUEST),
            HistoryError::Failed(error) => error.status(),
        }
    }

    /// Whether the same request may succeed later.
    pub(crate) fn is_temporary(&self) -> bool {
        match self {
            HistoryError::Refused => false,
            HistoryError::Failed(error) => catch_up_error_is_temporary(error),
        }
    }
}

/// The refused requests of the signed-in identity. The clones share one set.
#[derive(Clone, Default)]
pub(crate) struct HistoryRejections(Arc<Mutex<HashSet<RefusedRequest>>>);

impl HistoryRejections {
    fn requests(&self) -> MutexGuard<'_, HashSet<RefusedRequest>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The identity changes: every request may go out again.
    pub(crate) fn clear(&self) {
        self.requests().clear();
    }

    /// The window was left or rebuilt: its requests may go out again.
    pub(crate) fn forget_window(&self, network: &str, channel: &str) {
        let window = window_state_key(network, channel);
        self.requests().retain(|refused| refused.window != window);
    }

    /// Forgets the requests of the networks that are gone.
    pub(crate) fn retain_networks(&self, keep: impl Fn(&str) -> bool) {
        self.requests().retain(|refused| keep(&refused.window.0));
    }
}

/// The history requests of the signed-in identity. A request that the server
/// refused before returns `HistoryError::Refused` without a new request.
#[derive(Clone)]
pub(crate) struct HistoryClient {
    client: GrappaClient,
    token: String,
    identifier: String,
    rejections: HistoryRejections,
}

impl HistoryClient {
    pub(crate) fn of(state: &WorkerState) -> Option<Self> {
        Some(HistoryClient {
            client: state.conn.client.clone()?,
            token: state.conn.token.clone()?,
            identifier: state.conn.identifier.clone().unwrap_or_default(),
            rejections: state.transcript.history_rejections.clone(),
        })
    }

    /// See `GrappaClient::fetch_messages`.
    pub(crate) async fn page(
        &self,
        network: &str,
        channel: &str,
        after: Option<i64>,
        limit: Option<usize>,
    ) -> Result<Vec<Value>, HistoryError> {
        let answer = self
            .client
            .fetch_messages(&self.token, network, channel, after, limit);
        self.send(
            network,
            channel,
            HistoryRequest::Page { after, limit },
            answer,
        )
        .await
    }

    /// See `GrappaClient::fetch_messages_before`.
    pub(crate) async fn before(
        &self,
        network: &str,
        channel: &str,
        before: i64,
        limit: usize,
    ) -> Result<Vec<Value>, HistoryError> {
        let answer =
            self.client
                .fetch_messages_before(&self.token, network, channel, before, limit);
        self.send(
            network,
            channel,
            HistoryRequest::Before { before, limit },
            answer,
        )
        .await
    }

    /// See `GrappaClient::fetch_messages_around`.
    pub(crate) async fn around(
        &self,
        network: &str,
        channel: &str,
        around: i64,
        limit: usize,
    ) -> Result<Vec<Value>, HistoryError> {
        let answer =
            self.client
                .fetch_messages_around(&self.token, network, channel, around, limit);
        self.send(
            network,
            channel,
            HistoryRequest::Around { around, limit },
            answer,
        )
        .await
    }

    /// See `GrappaClient::fetch_messages_count`.
    pub(crate) async fn count(
        &self,
        network: &str,
        channel: &str,
        after: i64,
        cap: Option<u64>,
    ) -> Result<u64, HistoryError> {
        let answer = self
            .client
            .fetch_messages_count(&self.token, network, channel, after, cap);
        self.send(
            network,
            channel,
            HistoryRequest::Count { after, cap },
            answer,
        )
        .await
    }

    /// Whether the server refused any request for this window.
    pub(crate) fn has_refusal(&self, network: &str, channel: &str) -> bool {
        let window = window_state_key(network, channel);
        self.rejections.requests().iter().any(|refused| {
            refused.window == window
                && refused.identifier == self.identifier
                && refused.server == self.client.base_url()
        })
    }

    /// Awaits `answer`, which sends nothing before that, unless the server
    /// refused this request earlier.
    async fn send<T>(
        &self,
        network: &str,
        channel: &str,
        request: HistoryRequest,
        answer: impl Future<Output = Result<T, GrappaClientError>>,
    ) -> Result<T, HistoryError> {
        let key = RefusedRequest {
            server: self.client.base_url().to_string(),
            identifier: self.identifier.clone(),
            window: window_state_key(network, channel),
            request,
        };
        if self.rejections.requests().contains(&key) {
            return Err(HistoryError::Refused);
        }
        match answer.await {
            Ok(value) => Ok(value),
            Err(error) if error.status() == Some(StatusCode::BAD_REQUEST) => {
                persistence::log_line(&format!(
                    "history request refused for {network}/{channel}: {error:?}"
                ));
                self.rejections.requests().insert(key);
                Err(HistoryError::Refused)
            }
            Err(error) => Err(HistoryError::Failed(error)),
        }
    }
}
