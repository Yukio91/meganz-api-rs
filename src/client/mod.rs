//! High-level MEGA client facade.
//!
//! [`MegaClient`] owns the HTTP transport, the mutable session state, the
//! cached `^!keys` user attribute state and cached node state. Session
//! lifecycle operations live in the private `session` module, account
//! information and session history in `account`, `^!keys` operations in
//! `keys`, node queries in `nodes`, node mutations in `mutations`, public
//! link operations in `links`, downloads in `download`, chunked uploads in
//! `upload` and file attribute downloads in `attributes`.

mod account;
mod attributes;
mod download;
mod keys;
mod links;
mod mutations;
mod nodes;
mod session;
mod upload;

pub use download::DownloadTarget;
pub use links::PublicNode;

use std::fmt;
use std::sync::{Mutex, MutexGuard};

use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::error::Error;
use crate::options::{ClientOptions, DEFAULT_WEB_BASE_URL};
use crate::protocol::ApiRequest;
use crate::transport::HttpTransport;

/// High-level asynchronous MEGA API client.
///
/// The client owns the HTTP transport, session state, cached `^!keys` state
/// and cached node state. Construct it from [`ClientOptions`] with
/// [`MegaClient::new`], or from options and a caller-supplied
/// [`reqwest::Client`] with [`MegaClient::with_http_client`].
///
/// Every asynchronous I/O method takes a
/// [`tokio_util::sync::CancellationToken`] and propagates it to the transport
/// and streaming loops.
pub struct MegaClient {
    transport: HttpTransport,
    web_base_url: String,
    session: Mutex<session::SessionState>,
    keys: Mutex<keys::KeysCache>,
    nodes: Mutex<nodes::NodeCache>,
    // Serializes ^!keys updates; consumed by T-113.
    #[allow(dead_code)]
    keys_update: AsyncMutex<()>,
    lifecycle: AsyncMutex<()>,
}

impl MegaClient {
    /// Builds a client and its HTTP transport from `options`.
    pub fn new(options: ClientOptions) -> Result<Self, Error> {
        let web_base_url = options.web_base_url.clone();
        let mut client = Self::with_transport(HttpTransport::new(options)?);
        client.web_base_url = web_base_url;
        Ok(client)
    }

    /// Builds a client from `options` around a caller-supplied HTTP client.
    ///
    /// The injected [`reqwest::Client`] is used unchanged for every API
    /// request, download, upload and file attribute request; base URL,
    /// application key, retry policy, hashcash limit and request timeout come
    /// from `options`. This is intended for tests (for example with a loopback
    /// server and `no_proxy`) and callers that need custom TLS or proxy
    /// configuration.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when `options.api_base_url` cannot be
    /// parsed as a URL.
    ///
    /// ```no_run
    /// use meganz_api_rs::{ClientOptions, Error, MegaClient};
    ///
    /// # fn example() -> Result<(), Error> {
    /// let http = reqwest::Client::builder()
    ///     .no_proxy()
    ///     .build()
    ///     .map_err(|_| Error::InvalidInput("failed to build HTTP client".to_owned()))?;
    /// let client = MegaClient::with_http_client(ClientOptions::default(), http)?;
    /// let _ = client.is_logged_in();
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_http_client(options: ClientOptions, http: reqwest::Client) -> Result<Self, Error> {
        let web_base_url = options.web_base_url.clone();
        let mut client = Self::with_transport(HttpTransport::with_client(options, http)?);
        client.web_base_url = web_base_url;
        Ok(client)
    }

    /// Builds a client around an existing transport.
    ///
    /// Public link export uses [`DEFAULT_WEB_BASE_URL`] unless the client was
    /// built with [`MegaClient::new`] or [`MegaClient::with_http_client`] and
    /// custom options.
    fn with_transport(transport: HttpTransport) -> Self {
        Self {
            transport,
            web_base_url: DEFAULT_WEB_BASE_URL.to_owned(),
            session: Mutex::new(session::SessionState::new()),
            keys: Mutex::new(keys::KeysCache::new()),
            nodes: Mutex::new(nodes::NodeCache::new()),
            keys_update: AsyncMutex::new(()),
            lifecycle: AsyncMutex::new(()),
        }
    }

    fn session_lock(&self) -> MutexGuard<'_, session::SessionState> {
        self.session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn keys_lock(&self) -> MutexGuard<'_, keys::KeysCache> {
        self.keys
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn nodes_lock(&self) -> MutexGuard<'_, nodes::NodeCache> {
        self.nodes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Acquires the lifecycle lock, honoring cancellation while waiting.
    async fn acquire_lifecycle(
        &self,
        cancel: &CancellationToken,
    ) -> Result<tokio::sync::MutexGuard<'_, ()>, Error> {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        tokio::select! {
            guard = self.lifecycle.lock() => Ok(guard),
            _ = cancel.cancelled() => Err(Error::Cancelled),
        }
    }

    /// Executes `request` with the active session id, used by higher-level
    /// account and node operations.
    pub(crate) async fn execute_with_session(
        &self,
        request: &ApiRequest,
        query_args: &[(&str, &str)],
        cancel: &CancellationToken,
    ) -> Result<serde_json::Value, Error> {
        let session_id = {
            let state = self.session_lock();
            match state.session_id() {
                Some(id) => Zeroizing::new(id.to_owned()),
                None => return Err(Error::NotLoggedIn),
            }
        };
        self.transport
            .execute(request, Some(session_id.as_str()), query_args, cancel)
            .await
    }

    /// Returns a copy of the active master key, used by higher-level
    /// cryptographic operations. The caller must zeroize the copy.
    // Reserved for account, node and cryptographic operations in later tasks.
    #[allow(dead_code)]
    pub(crate) fn master_key(&self) -> Result<[u8; 16], Error> {
        let state = self.session_lock();
        state.master_key_copy().ok_or(Error::NotLoggedIn)
    }
}

impl fmt::Debug for MegaClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let session = self.session_lock();
        let keys = self.keys_lock();
        let nodes = self.nodes_lock();
        f.debug_struct("MegaClient")
            .field("transport", &self.transport)
            .field("session", &*session)
            .field("keys", &*keys)
            .field("nodes", &*nodes)
            .finish()
    }
}
