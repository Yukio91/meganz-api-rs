//! `megaz` — an asynchronous Rust client for the MEGA cloud storage API.
//!
//! The crate is a from-scratch Rust implementation of the protocol used by
//! MEGA's web client and SDK, loosely following the feature set of the
//! `MegaApiClient` C# library.

pub mod crypto;
pub mod error;
pub mod options;
pub mod util;

pub use error::{api_code, api_code_name, Error};
pub use options::ClientOptions;
