//! `meganz-api-rs` — an asynchronous Rust client for the MEGA cloud storage API.
//!
//! The crate is a from-scratch Rust implementation of the protocol used by
//! MEGA's web client and SDK, following the feature set of the
//! `MegaApiClient` C# library.
//!
//! The current milestone provides the cryptography layer; the protocol,
//! transport and high-level client are tracked on the project task board.

pub mod crypto;
pub mod error;
pub mod options;
pub mod protocol;
pub mod transport;
pub mod util;

pub use error::{api_code, api_code_name, Error, TransportErrorKind};
pub use options::ClientOptions;
