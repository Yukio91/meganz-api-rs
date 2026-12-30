//! Transport helper modules.
//!
//! Pure helpers live alongside the HTTP transport, which also exposes
//! crate-private streaming GET support for downloads and a raw POST helper
//! for uploads and file attributes.

pub mod hashcash;
pub mod http;
pub mod retry;

pub use hashcash::{threshold, HashcashChallenge};
pub(crate) use http::DownloadStream;
pub use http::HttpTransport;
pub use retry::{
    classify_api_code, classify_http, classify_upload_api_code, HttpOutcome, RetryDecision,
};
