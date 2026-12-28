//! `meganz-api-rs` — an asynchronous Rust client for the MEGA cloud storage API.
//!
//! The crate is a from-scratch Rust implementation of the protocol used by
//! MEGA's web client and SDK, following the feature set of the
//! `MegaApiClient` C# library.
//!
//! The crate provides the cryptography layer, protocol DTOs, HTTP transport
//! and the session lifecycle client.

pub mod client;
pub mod crypto;
pub mod error;
pub mod model;
pub mod options;
pub mod protocol;
pub mod transport;
pub mod util;

pub use client::MegaClient;
pub use error::{api_code, api_code_name, Error, TransportErrorKind};
pub use model::{AuthInfos, LogonSessionToken};
pub use options::ClientOptions;
