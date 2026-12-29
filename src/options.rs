//! Client configuration.

use std::time::Duration;

/// Default MEGA application key (matches MegaApiClient).
pub const DEFAULT_APPLICATION_KEY: &str = "axhQiYyQ";
/// Default base URL of the MEGA API.
pub const DEFAULT_API_BASE_URL: &str = "https://g.api.mega.co.nz/cs";
/// Default base URL of the MEGA web frontend (used to build public links).
pub const DEFAULT_WEB_BASE_URL: &str = "https://mega.nz";
/// Default number of attempts for a single API request.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 17;
/// Default delay before the first retry.
pub const DEFAULT_RETRY_DELAY_MS: u64 = 100;
/// Default exponential backoff factor.
pub const DEFAULT_RETRY_FACTOR: f64 = 1.5;
/// Default size of an upload chunk pack.
pub const DEFAULT_CHUNKS_PACK_SIZE: i64 = 1024 * 1024;
/// Maximum number of hashcash tokens submitted for a single API request.
pub const DEFAULT_MAX_HASHCASH_ATTEMPTS: u32 = 3;
/// Default total request timeout in milliseconds.
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 30_000;
/// Default connection timeout in milliseconds.
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 10_000;

/// Configuration of the MEGA client.
///
/// Pass to [`crate::MegaClient::new`] or
/// [`crate::MegaClient::with_http_client`].
#[derive(Debug, Clone)]
pub struct ClientOptions {
    /// Application key sent as the `ak` query parameter.
    pub application_key: String,
    /// Maximum number of HTTP attempts per API request.
    pub max_attempts: u32,
    /// Delay before the first retry, in milliseconds.
    pub retry_delay_ms: u64,
    /// Multiplier applied to the delay after each retry.
    pub retry_factor: f64,
    /// Upper bound for the retry delay, in milliseconds. `None` disables the cap.
    pub max_retry_delay_ms: Option<u64>,
    /// Upload chunks are packed until this size is reached. `-1` packs all chunks.
    pub chunks_pack_size: i64,
    /// Base URL of the MEGA API.
    pub api_base_url: String,
    /// Base URL of the MEGA web frontend.
    pub web_base_url: String,
    /// Maximum number of hashcash challenges solved per API request.
    pub max_hashcash_attempts: u32,
    /// Total request timeout in milliseconds. Values below 1 ms are clamped
    /// to 1 ms by the HTTP transport.
    pub request_timeout_ms: u64,
    /// Connection timeout in milliseconds. Values below 1 ms are clamped to
    /// 1 ms by the HTTP transport.
    pub connect_timeout_ms: u64,
    /// Optional User-Agent header value.
    pub user_agent: Option<String>,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            application_key: DEFAULT_APPLICATION_KEY.to_owned(),
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_delay_ms: DEFAULT_RETRY_DELAY_MS,
            retry_factor: DEFAULT_RETRY_FACTOR,
            max_retry_delay_ms: None,
            chunks_pack_size: DEFAULT_CHUNKS_PACK_SIZE,
            api_base_url: DEFAULT_API_BASE_URL.to_owned(),
            web_base_url: DEFAULT_WEB_BASE_URL.to_owned(),
            max_hashcash_attempts: DEFAULT_MAX_HASHCASH_ATTEMPTS,
            request_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            user_agent: None,
        }
    }
}

impl ClientOptions {
    /// Creates default options with a custom application key.
    pub fn with_application_key(application_key: impl Into<String>) -> Self {
        Self {
            application_key: application_key.into(),
            ..Self::default()
        }
    }

    /// Delay to wait after failed attempt number `attempt` (1-based).
    ///
    /// Returns `None` when no further attempts are allowed.
    pub fn retry_delay(&self, attempt: u32) -> Option<Duration> {
        if attempt == 0 || attempt > self.max_attempts {
            return None;
        }
        // Reproduce MegaApiClient's integer-truncating progression:
        // attempt 1 -> 100 ms, attempt 2 -> 150 ms, attempt 3 -> 225 ms, ...
        let mut delay = self.retry_delay_ms as f64;
        for _ in 1..attempt {
            delay *= self.retry_factor;
        }
        let delay = delay as u64;
        Some(Duration::from_millis(match self.max_retry_delay_ms {
            Some(max) => delay.min(max),
            None => delay,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_request_and_connect_timeouts_are_bounded_values() {
        let options = ClientOptions::default();
        assert_eq!(options.request_timeout_ms, 30_000);
        assert_eq!(options.connect_timeout_ms, 10_000);
        assert!(options.request_timeout_ms > 0);
        assert!(options.connect_timeout_ms > 0);
    }
}
