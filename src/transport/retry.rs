//! Retry classification for MEGA API result codes and HTTP statuses.

use crate::error::api_code;

/// Retry decision derived from a MEGA API result code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
    /// API result code 0: the request succeeded and is not retried.
    Success,
    /// Retry after the configured backoff: `-3`, plus `-4` and `-5` for uploads.
    Retry,
    /// API result code `-27`: solve the hashcash challenge and retry.
    Hashcash,
    /// Any other nonzero API result code; not retried and preserved as-is.
    Fatal(i32),
}

/// Classifies a standard MEGA API result code for retry handling.
///
/// Code `0` is [`RetryDecision::Success`], `-3` is
/// [`RetryDecision::Retry`], `-27` is [`RetryDecision::Hashcash`] and every
/// other nonzero code (including `-4` and `-5`) is
/// [`RetryDecision::Fatal`].
#[cfg(test)]
pub fn classify_api_code(code: i32) -> RetryDecision {
    match code {
        api_code::OK => RetryDecision::Success,
        api_code::REQUEST_FAILED_RETRY => RetryDecision::Retry,
        api_code::HASHCASH_REQUIRED => RetryDecision::Hashcash,
        _ => RetryDecision::Fatal(code),
    }
}

/// Classifies a MEGA API result code for an upload request.
///
/// Upload retries additionally treat `-4` (rate limit) and `-5` (permanent
/// request failure) as retryable, matching the reference client. Standard API
/// callers must use `classify_api_code`, where those codes are fatal.
pub fn classify_upload_api_code(code: i32) -> RetryDecision {
    match code {
        api_code::OK => RetryDecision::Success,
        api_code::REQUEST_FAILED_RETRY
        | api_code::TOO_MANY_REQUESTS
        | api_code::REQUEST_FAILED_PERMANENTLY => RetryDecision::Retry,
        api_code::HASHCASH_REQUIRED => RetryDecision::Hashcash,
        _ => RetryDecision::Fatal(code),
    }
}

/// Retry outcome derived from an HTTP response status and headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpOutcome {
    /// A 2xx status: read and decode the response body normally.
    Success,
    /// HTTP 500 with reason `Server Too Busy`: synthetic API code `-3`, retry.
    Retry,
    /// HTTP 402 with a non-empty `X-Hashcash` header: synthetic API code `-27`
    /// plus the challenge string to solve.
    Hashcash(String),
    /// Any other non-2xx status: do not retry; the numeric status is preserved.
    FatalStatus(u16),
}

/// Classifies an HTTP response status, reason phrase and `X-Hashcash` header.
///
/// Any 2xx status is [`HttpOutcome::Success`]. HTTP 500 with a reason phrase
/// equal to `Server Too Busy` after trimming and ASCII case-insensitive
/// comparison maps to synthetic `-3` ([`HttpOutcome::Retry`]). HTTP 402 with
/// a non-empty `X-Hashcash` header maps to synthetic `-27`
/// ([`HttpOutcome::Hashcash`]) carrying the original challenge string.
/// Every other non-2xx status is [`HttpOutcome::FatalStatus`].
pub fn classify_http(status: u16, reason: &str, hashcash: Option<&str>) -> HttpOutcome {
    if (200..=299).contains(&status) {
        HttpOutcome::Success
    } else if status == 500 && reason.trim().eq_ignore_ascii_case("Server Too Busy") {
        HttpOutcome::Retry
    } else if status == 402 {
        match hashcash {
            Some(challenge) if !challenge.trim().is_empty() => {
                HttpOutcome::Hashcash(challenge.to_owned())
            }
            _ => HttpOutcome::FatalStatus(402),
        }
    } else {
        HttpOutcome::FatalStatus(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::ClientOptions;
    use std::time::Duration;

    #[test]
    fn api_code_classification_table() {
        let table = [
            (0, RetryDecision::Success),
            (-3, RetryDecision::Retry),
            (-27, RetryDecision::Hashcash),
            (-4, RetryDecision::Fatal(-4)),
            (-5, RetryDecision::Fatal(-5)),
            (-1, RetryDecision::Fatal(-1)),
            (-2, RetryDecision::Fatal(-2)),
            (-8, RetryDecision::Fatal(-8)),
            (-9, RetryDecision::Fatal(-9)),
            (-15, RetryDecision::Fatal(-15)),
            (-26, RetryDecision::Fatal(-26)),
            (1, RetryDecision::Fatal(1)),
            (i32::MIN, RetryDecision::Fatal(i32::MIN)),
            (i32::MAX, RetryDecision::Fatal(i32::MAX)),
        ];

        for (code, expected) in table {
            assert_eq!(classify_api_code(code), expected);
        }
    }

    #[test]
    fn upload_api_code_classification_table() {
        let table = [
            (0, RetryDecision::Success),
            (-3, RetryDecision::Retry),
            (-4, RetryDecision::Retry),
            (-5, RetryDecision::Retry),
            (-27, RetryDecision::Hashcash),
            (-1, RetryDecision::Fatal(-1)),
            (-2, RetryDecision::Fatal(-2)),
            (-8, RetryDecision::Fatal(-8)),
            (-9, RetryDecision::Fatal(-9)),
            (-15, RetryDecision::Fatal(-15)),
            (-26, RetryDecision::Fatal(-26)),
            (1, RetryDecision::Fatal(1)),
            (i32::MIN, RetryDecision::Fatal(i32::MIN)),
            (i32::MAX, RetryDecision::Fatal(i32::MAX)),
        ];

        for (code, expected) in table {
            assert_eq!(classify_upload_api_code(code), expected);
        }
    }

    #[test]
    fn http_classification_table() {
        let table = [
            (200, "OK", None, HttpOutcome::Success),
            (204, "", Some("1:0:x:token"), HttpOutcome::Success),
            (299, "Some reason", None, HttpOutcome::Success),
            (500, "Server Too Busy", None, HttpOutcome::Retry),
            (500, " server too busy ", None, HttpOutcome::Retry),
            (500, "SERVER TOO BUSY", None, HttpOutcome::Retry),
            (
                500,
                "Internal Server Error",
                None,
                HttpOutcome::FatalStatus(500),
            ),
            (500, "", None, HttpOutcome::FatalStatus(500)),
            (500, "Server Too Busy!", None, HttpOutcome::FatalStatus(500)),
            (
                402,
                "Payment Required",
                Some("1:0:x:token"),
                HttpOutcome::Hashcash("1:0:x:token".to_owned()),
            ),
            (
                402,
                "Payment Required",
                Some("  1:1:p:tok  "),
                HttpOutcome::Hashcash("  1:1:p:tok  ".to_owned()),
            ),
            (402, "Payment Required", None, HttpOutcome::FatalStatus(402)),
            (
                402,
                "Payment Required",
                Some(""),
                HttpOutcome::FatalStatus(402),
            ),
            (
                402,
                "Payment Required",
                Some("   "),
                HttpOutcome::FatalStatus(402),
            ),
            (301, "", None, HttpOutcome::FatalStatus(301)),
            (300, "", None, HttpOutcome::FatalStatus(300)),
            (404, "", None, HttpOutcome::FatalStatus(404)),
            (199, "", None, HttpOutcome::FatalStatus(199)),
            (429, "", None, HttpOutcome::FatalStatus(429)),
        ];

        for (status, reason, hashcash, expected) in table {
            assert_eq!(classify_http(status, reason, hashcash), expected);
        }
    }

    #[test]
    fn default_retry_delay_boundaries() {
        let options = ClientOptions::default();

        assert_eq!(options.retry_delay(0), None);
        assert_eq!(options.retry_delay(1), Some(Duration::from_millis(100)));
        assert_eq!(options.retry_delay(2), Some(Duration::from_millis(150)));
        assert_eq!(options.retry_delay(3), Some(Duration::from_millis(225)));
        assert_eq!(options.retry_delay(18), None);
    }

    #[test]
    fn retry_delay_custom_factor_and_cap() {
        let factor_options = ClientOptions {
            retry_factor: 2.0,
            ..ClientOptions::default()
        };
        assert_eq!(
            factor_options.retry_delay(1),
            Some(Duration::from_millis(100))
        );
        assert_eq!(
            factor_options.retry_delay(2),
            Some(Duration::from_millis(200))
        );
        assert_eq!(
            factor_options.retry_delay(3),
            Some(Duration::from_millis(400))
        );

        let capped_options = ClientOptions {
            max_retry_delay_ms: Some(200),
            ..ClientOptions::default()
        };
        assert_eq!(
            capped_options.retry_delay(1),
            Some(Duration::from_millis(100))
        );
        assert_eq!(
            capped_options.retry_delay(2),
            Some(Duration::from_millis(150))
        );
        assert_eq!(
            capped_options.retry_delay(3),
            Some(Duration::from_millis(200))
        );
        assert_eq!(
            capped_options.retry_delay(4),
            Some(Duration::from_millis(200))
        );
    }

    #[test]
    fn retry_delay_respects_custom_max_attempts() {
        let options = ClientOptions {
            max_attempts: 2,
            ..ClientOptions::default()
        };
        assert_eq!(options.retry_delay(2), Some(Duration::from_millis(150)));
        assert_eq!(options.retry_delay(3), None);
    }
}
