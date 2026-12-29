//! Error types and MEGA API result codes.

use std::fmt;

use thiserror::Error;

/// MEGA API result codes used by `meganz-api-rs`.
pub mod api_code {
    /// Success.
    pub const OK: i32 = 0;
    /// Internal API error.
    pub const INTERNAL_ERROR: i32 = -1;
    /// Bad arguments or malformed request.
    pub const BAD_ARGUMENTS: i32 = -2;
    /// Transient API failure; the request may be retried.
    pub const REQUEST_FAILED_RETRY: i32 = -3;
    /// Too many requests (rate limit).
    pub const TOO_MANY_REQUESTS: i32 = -4;
    /// Permanent API failure.
    pub const REQUEST_FAILED_PERMANENTLY: i32 = -5;
    /// Too many requests for a specific resource.
    pub const TOO_MANY_REQUESTS_FOR_RESOURCE: i32 = -6;
    /// Resource access out of range.
    pub const RESOURCE_ACCESS_OUT_OF_RANGE: i32 = -7;
    /// Resource expired.
    pub const RESOURCE_EXPIRED: i32 = -8;
    /// Resource does not exist.
    pub const RESOURCE_NOT_EXISTS: i32 = -9;
    /// Circular linkage detected.
    pub const CIRCULAR_LINKAGE: i32 = -10;
    /// Access denied.
    pub const ACCESS_DENIED: i32 = -11;
    /// Resource already exists.
    pub const RESOURCE_ALREADY_EXISTS: i32 = -12;
    /// Request incomplete.
    pub const REQUEST_INCOMPLETE: i32 = -13;
    /// Cryptographic error.
    pub const CRYPTOGRAPHIC_ERROR: i32 = -14;
    /// Invalid or expired session id.
    pub const BAD_SESSION_ID: i32 = -15;
    /// Resource blocked by an administrator.
    pub const RESOURCE_ADMINISTRATIVELY_BLOCKED: i32 = -16;
    /// Storage quota exceeded.
    pub const QUOTA_EXCEEDED: i32 = -17;
    /// Resource temporarily unavailable.
    pub const RESOURCE_TEMPORARILY_NOT_AVAILABLE: i32 = -18;
    /// Too many connections on this resource.
    pub const TOO_MANY_CONNECTIONS_ON_THIS_RESOURCE: i32 = -19;
    /// File could not be written.
    pub const FILE_COULD_NOT_BE_WRITTEN: i32 = -20;
    /// File could not be read.
    pub const FILE_COULD_NOT_BE_READ: i32 = -21;
    /// Invalid or missing application key.
    pub const INVALID_OR_MISSING_APPLICATION_KEY: i32 = -22;
    /// Login requires two-factor authentication.
    pub const TWO_FACTOR_AUTHENTICATION_REQUIRED: i32 = -26;
    /// The API asks the client to solve a hashcash challenge (`X-Hashcash`).
    pub const HASHCASH_REQUIRED: i32 = -27;
}

/// Human readable name of a MEGA API result code.
pub fn api_code_name(code: i32) -> &'static str {
    match code {
        api_code::OK => "Ok",
        api_code::INTERNAL_ERROR => "InternalError",
        api_code::BAD_ARGUMENTS => "BadArguments",
        api_code::REQUEST_FAILED_RETRY => "RequestFailedRetry",
        api_code::TOO_MANY_REQUESTS => "TooManyRequests",
        api_code::REQUEST_FAILED_PERMANENTLY => "RequestFailedPermanently",
        api_code::TOO_MANY_REQUESTS_FOR_RESOURCE => "TooManyRequestsForResource",
        api_code::RESOURCE_ACCESS_OUT_OF_RANGE => "ResourceAccessOutOfRange",
        api_code::RESOURCE_EXPIRED => "ResourceExpired",
        api_code::RESOURCE_NOT_EXISTS => "ResourceNotExists",
        api_code::CIRCULAR_LINKAGE => "CircularLinkage",
        api_code::ACCESS_DENIED => "AccessDenied",
        api_code::RESOURCE_ALREADY_EXISTS => "ResourceAlreadyExists",
        api_code::REQUEST_INCOMPLETE => "RequestIncomplete",
        api_code::CRYPTOGRAPHIC_ERROR => "CryptographicError",
        api_code::BAD_SESSION_ID => "BadSessionId",
        api_code::RESOURCE_ADMINISTRATIVELY_BLOCKED => "ResourceAdministrativelyBlocked",
        api_code::QUOTA_EXCEEDED => "QuotaExceeded",
        api_code::RESOURCE_TEMPORARILY_NOT_AVAILABLE => "ResourceTemporarilyNotAvailable",
        api_code::TOO_MANY_CONNECTIONS_ON_THIS_RESOURCE => "TooManyConnectionsOnThisResource",
        api_code::FILE_COULD_NOT_BE_WRITTEN => "FileCouldNotBeWrittenTo",
        api_code::FILE_COULD_NOT_BE_READ => "FileCouldNotBeReadFrom",
        api_code::INVALID_OR_MISSING_APPLICATION_KEY => "InvalidOrMissingApplicationKey",
        api_code::TWO_FACTOR_AUTHENTICATION_REQUIRED => "TwoFactorAuthenticationError",
        api_code::HASHCASH_REQUIRED => "HashcashRequired",
        _ => "UnknownError",
    }
}

/// Category of a sanitized HTTP transport failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportErrorKind {
    /// A request or connection timeout elapsed.
    Timeout,
    /// A connection could not be established.
    Connect,
    /// The request or response body could not be read.
    Request,
    /// The server returned an unexpected non-2xx HTTP status.
    HttpStatus(u16),
}

impl fmt::Display for TransportErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("timeout"),
            Self::Connect => f.write_str("connect"),
            Self::Request => f.write_str("request"),
            Self::HttpStatus(status) => write!(f, "HTTP {status}"),
        }
    }
}

/// Errors returned by `meganz-api-rs`.
#[derive(Debug, Error)]
pub enum Error {
    /// The MEGA API returned an error code.
    #[error("MEGA API error {code} ({name})")]
    Api {
        /// Numeric MEGA API result code.
        code: i32,
        /// Static human-readable name of the result code.
        name: &'static str,
    },

    /// The HTTP transport failed; the detail is static and redacted.
    #[error("transport error ({kind}): {detail}")]
    Transport {
        /// Failure category.
        kind: TransportErrorKind,
        /// Static, redacted description of the failure.
        detail: &'static str,
    },

    /// An argument or credential is invalid.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// The operation requires a logged in session.
    #[error("not logged in")]
    NotLoggedIn,

    /// The client is already logged in.
    #[error("already logged in")]
    AlreadyLoggedIn,

    /// Cryptographic operation failed (bad key, corrupted container, ...).
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// A downloaded file did not match its MetaMac.
    #[error("invalid file checksum")]
    ChecksumMismatch,

    /// The operation was cancelled through the caller's cancellation token.
    #[error("operation cancelled")]
    Cancelled,

    /// An upload failed and could not be recovered.
    #[error("upload failed: {0}")]
    Upload(String),

    /// A public link could not be parsed.
    #[error("invalid MEGA link: {0}")]
    InvalidUri(String),

    /// The operation or account version is not supported.
    #[error("unsupported: {0}")]
    Unsupported(String),

    /// An unexpected API response was received.
    #[error("unexpected API response: {0}")]
    UnexpectedResponse(String),

    /// Local I/O failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON encoding or decoding failed.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl Error {
    /// Build an [`Error::Api`] from a MEGA result code.
    pub fn api(code: i32) -> Self {
        Error::Api {
            code,
            name: api_code_name(code),
        }
    }

    /// Returns the MEGA API result code when this is an API error.
    pub fn api_code(&self) -> Option<i32> {
        match self {
            Error::Api { code, .. } => Some(*code),
            _ => None,
        }
    }

    pub(crate) fn transport(kind: TransportErrorKind, detail: &'static str) -> Self {
        Error::Transport { kind, detail }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_error_display_is_clear_and_payload_free() {
        assert_eq!(Error::Cancelled.to_string(), "operation cancelled");
    }

    #[test]
    fn transport_error_display_includes_kind_and_static_detail() {
        let error = Error::transport(TransportErrorKind::Timeout, "request timed out");
        assert_eq!(
            error.to_string(),
            "transport error (timeout): request timed out"
        );
        assert_eq!(TransportErrorKind::HttpStatus(404).to_string(), "HTTP 404");
    }
}
