//! Error types and MEGA API result codes.

use thiserror::Error;

/// MEGA API result codes used by `meganz-api-rs`.
pub mod api_code {
    pub const OK: i32 = 0;
    pub const INTERNAL_ERROR: i32 = -1;
    pub const BAD_ARGUMENTS: i32 = -2;
    pub const REQUEST_FAILED_RETRY: i32 = -3;
    pub const TOO_MANY_REQUESTS: i32 = -4;
    pub const REQUEST_FAILED_PERMANENTLY: i32 = -5;
    pub const TOO_MANY_REQUESTS_FOR_RESOURCE: i32 = -6;
    pub const RESOURCE_ACCESS_OUT_OF_RANGE: i32 = -7;
    pub const RESOURCE_EXPIRED: i32 = -8;
    pub const RESOURCE_NOT_EXISTS: i32 = -9;
    pub const CIRCULAR_LINKAGE: i32 = -10;
    pub const ACCESS_DENIED: i32 = -11;
    pub const RESOURCE_ALREADY_EXISTS: i32 = -12;
    pub const REQUEST_INCOMPLETE: i32 = -13;
    pub const CRYPTOGRAPHIC_ERROR: i32 = -14;
    pub const BAD_SESSION_ID: i32 = -15;
    pub const RESOURCE_ADMINISTRATIVELY_BLOCKED: i32 = -16;
    pub const QUOTA_EXCEEDED: i32 = -17;
    pub const RESOURCE_TEMPORARILY_NOT_AVAILABLE: i32 = -18;
    pub const TOO_MANY_CONNECTIONS_ON_THIS_RESOURCE: i32 = -19;
    pub const FILE_COULD_NOT_BE_WRITTEN: i32 = -20;
    pub const FILE_COULD_NOT_BE_READ: i32 = -21;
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

/// Errors returned by `meganz-api-rs`.
#[derive(Debug, Error)]
pub enum Error {
    /// The MEGA API returned an error code.
    #[error("MEGA API error {code} ({name})")]
    Api { code: i32, name: &'static str },

    /// The HTTP transport failed.
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_error_display_is_clear_and_payload_free() {
        assert_eq!(Error::Cancelled.to_string(), "operation cancelled");
    }
}
