//! Transport helper modules.
//!
//! Pure helpers live alongside the HTTP transport, which also exposes a
//! crate-private streaming GET response for downloads.

pub mod hashcash;
pub mod http;
pub mod retry;

pub use hashcash::{threshold, HashcashChallenge};
pub(crate) use http::DownloadStream;
pub use http::HttpTransport;
pub use retry::{
    classify_api_code, classify_http, classify_upload_api_code, HttpOutcome, RetryDecision,
};
