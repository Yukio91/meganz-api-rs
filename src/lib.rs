//! `meganz-api-rs` — an asynchronous Rust client for the MEGA cloud storage API.
//!
//! The crate is a from-scratch Rust implementation of the protocol used by
//! MEGA's web client and SDK, following the feature set of the
//! `MegaApiClient` C# library.
//!
//! [`MegaClient`] is the public facade. Construct it from [`ClientOptions`]
//! with [`MegaClient::new`], or inject a configured [`reqwest::Client`] with
//! [`MegaClient::with_http_client`] for tests and custom transport
//! configuration. Every asynchronous I/O method takes a
//! [`tokio_util::sync::CancellationToken`] and propagates it to the HTTP
//! transport and streaming loops.
//!
//! Public domain types such as [`Node`], [`AccountInfo`], [`PublicLink`],
//! [`DownloadTarget`], [`TransferProgress`] and [`FileAttributeType`] are
//! re-exported at the crate root. The [`client`], [`model`], [`error`],
//! [`options`] and [`util`] modules are public; the crypto, protocol and
//! transport layers are private implementation details.
//!
//! The crate covers prelogin v1/v2 authentication with optional MFA one-time
//! codes, anonymous sessions, account and session queries, node management,
//! public link export and resolution, bounded-memory file uploads and
//! non-seekable `AsyncRead` streaming uploads, streaming and atomic downloads,
//! inline plaintext [`TransferProgress`] reporting on additive `_with_progress`
//! transfer methods, and file attribute downloads (D-016). See the repository
//! README and `docs/USAGE.md` for the feature overview, usage guide and
//! security notes.
//!
//! The crate requires Rust 1.88 or newer (D-017).
//!
//! # Example
//!
//! ```no_run
//! use meganz_api_rs::{ClientOptions, Error, MegaClient};
//! use tokio_util::sync::CancellationToken;
//!
//! # async fn example() -> Result<(), Error> {
//! let client = MegaClient::new(ClientOptions::default())?;
//! let cancel = CancellationToken::new();
//! client
//!     .login("user@example.invalid", "synthetic-passphrase", &cancel)
//!     .await?;
//! for node in client.nodes(&cancel).await? {
//!     let _ = node.name();
//! }
//! client.logout(&cancel).await?;
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod client;
// Internal layers keep public-style item visibility for tests and sibling
// modules; they are not part of the crate's public API.
#[allow(dead_code)]
mod crypto;
pub mod error;
pub mod model;
pub mod options;
#[allow(dead_code, unused_imports)]
mod protocol;
#[allow(dead_code, unused_imports)]
mod transport;
pub mod util;

pub use client::{DownloadTarget, MegaClient, PublicNode};
pub use error::{api_code, api_code_name, Error, TransportErrorKind};
pub use model::{
    AccountInfo, AuthInfos, FileAttribute, FileAttributeType, LogonSessionToken, Node, NodeType,
    PublicLink, PublicLinkKind, SessionInfo, SessionStatus, StorageMetrics, TransferProgress,
};
pub use options::ClientOptions;

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

#[cfg(doctest)]
#[doc = include_str!("../docs/USAGE.md")]
struct UsageGuideDoctests;
