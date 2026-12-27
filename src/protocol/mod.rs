//! Transport-independent MEGA API JSON request and response codecs.
//!
//! The module owns the single-element request array and the shared
//! response/error envelope. It performs no network I/O and keeps response
//! bodies out of error messages.

pub mod envelope;

pub use envelope::{decode_response, encode_request, ApiRequest};
