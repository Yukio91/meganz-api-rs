//! HTTP transport for the MEGA API.
//!
//! [`HttpTransport`] sends logical API requests, retrying transient failures
//! and solving hashcash challenges. Transport failures map to sanitized
//! [`Error`] values.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use reqwest::header::CONTENT_TYPE;
use reqwest::{Client, Url};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::error::{api_code, Error, TransportErrorKind};
use crate::options::ClientOptions;
use crate::protocol::{decode_response, encode_request, ApiRequest};
use crate::transport::hashcash::HashcashChallenge;
use crate::transport::retry::{classify_http, HttpOutcome};

/// HTTP transport for logical MEGA API requests.
///
/// Each call to [`HttpTransport::execute`] allocates one sequence id, starting
/// at `0` and wrapping on overflow, and reuses it across all attempts of that
/// logical request. A pre-cancelled call returns before allocating an id. The
/// transport stores no session state: callers pass the optional session id and
/// per-request query arguments to [`HttpTransport::execute`].
#[derive(Debug)]
pub struct HttpTransport {
    client: Client,
    base_url: Url,
    options: ClientOptions,
    request_timeout: Duration,
    next_id: AtomicU32,
}

enum AttemptOutcome {
    Success(Value),
    Retry,
    Hashcash(String),
}

/// A streaming GET response body returned by [`HttpTransport::get_stream`].
///
/// Chunks are read one at a time under the transport request timeout and the
/// caller's cancellation token. Errors never expose the URL, headers or body.
pub(crate) struct DownloadStream {
    response: reqwest::Response,
    timeout: Duration,
}

impl DownloadStream {
    /// Reads the next body chunk, or `None` at end of stream.
    ///
    /// Each read is bounded by the transport request timeout; waiting longer
    /// returns a sanitized timeout error. A cancelled token returns
    /// [`Error::Cancelled`]. Body read failures map to sanitized transport
    /// errors without exposing the response.
    pub(crate) async fn next_chunk(
        &mut self,
        cancel: &CancellationToken,
    ) -> Result<Option<Bytes>, Error> {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let read = self.response.chunk();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(Error::Cancelled),
            result = tokio::time::timeout(self.timeout, read) => match result {
                Ok(Ok(Some(chunk))) => Ok(Some(chunk)),
                Ok(Ok(None)) => Ok(None),
                Ok(Err(error)) => Err(map_reqwest_error(error)),
                Err(_) => Err(Error::transport(
                    TransportErrorKind::Timeout,
                    "response read timed out",
                )),
            },
        }
    }
}

impl HttpTransport {
    /// Builds a transport from [`ClientOptions`].
    ///
    /// The inner `reqwest` client is configured with the connect timeout from
    /// `options`, clamped to at least one millisecond, and without a total
    /// request deadline so streaming downloads are not capped by their overall
    /// duration. Per-request deadlines are enforced by [`HttpTransport::execute`]
    /// and the crate-private streaming GET helpers using `request_timeout_ms`
    /// clamped to at least one millisecond. Redirects are
    /// not followed so that every non-2xx status reaches the status classifier
    /// or streaming download check unchanged. A `max_attempts` value of zero is
    /// treated as one attempt.
    pub fn new(options: ClientOptions) -> Result<Self, Error> {
        let connect_timeout = Duration::from_millis(options.connect_timeout_ms.max(1));
        let client = Client::builder()
            .connect_timeout(connect_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| {
                Error::transport(TransportErrorKind::Request, "failed to build HTTP client")
            })?;
        Self::with_client(options, client)
    }

    /// Builds a transport around an injected `reqwest` client.
    ///
    /// The base URL, application key, retry policy, hashcash limit and request
    /// timeout are taken from `options`; the supplied client is used unchanged.
    /// A `max_attempts` value of zero is treated as one attempt.
    pub fn with_client(mut options: ClientOptions, client: Client) -> Result<Self, Error> {
        let request_timeout = Duration::from_millis(options.request_timeout_ms.max(1));
        let base_url = Url::parse(&options.api_base_url)
            .map_err(|_| Error::InvalidInput("invalid API base URL".to_owned()))?;
        options.max_attempts = options.max_attempts.max(1);
        Ok(Self {
            client,
            base_url,
            options,
            request_timeout,
            next_id: AtomicU32::new(0),
        })
    }

    /// Executes one logical MEGA API request.
    ///
    /// The request body is encoded with [`encode_request`] and responses are
    /// decoded with [`decode_response`]. One sequence id is allocated for the
    /// logical request and reused for every attempt. A pre-cancelled token
    /// returns [`Error::Cancelled`] before an id is allocated.
    ///
    /// API error `-3`, empty or `null` response bodies and HTTP 500 with reason
    /// `Server Too Busy` retry after the delay returned by
    /// [`ClientOptions::retry_delay`], up to `max_attempts` attempts in the
    /// current round. Fatal API codes and transport failures return
    /// immediately. HTTP 402 with a non-empty `X-Hashcash` header and JSON
    /// `[-27, "<challenge>"]` bodies trigger hashcash solving on the blocking
    /// pool and send the solution as `X-Hashcash` on the next attempt. At most
    /// `max_hashcash_attempts` solved tokens are submitted per logical request;
    /// once the limit is reached an [`Error::Api`] with code `-27` is
    /// returned. Solving a challenge resets the normal attempt counter for the
    /// next round.
    ///
    /// Cancellation is observed before each send, while connecting, sending and
    /// reading, during retry backoff and inside the hashcash solver. Each HTTP
    /// attempt is bounded by [`ClientOptions::request_timeout_ms`]. Failures
    /// never expose the URL, query string, headers, challenge or response body.
    pub async fn execute(
        &self,
        request: &ApiRequest,
        session_id: Option<&str>,
        query_args: &[(&str, &str)],
        cancel: &CancellationToken,
    ) -> Result<Value, Error> {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }

        let body = encode_request(request)?;
        let seq_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut url = self.base_url.clone();
        {
            let mut query_pairs = url.query_pairs_mut();
            query_pairs.append_pair("id", &seq_id.to_string());
            query_pairs.append_pair("ak", &self.options.application_key);
            if let Some(session_id) = session_id {
                query_pairs.append_pair("sid", session_id);
            }
            for (name, value) in query_args {
                query_pairs.append_pair(name, value);
            }
        }

        let max_attempts = self.options.max_attempts;
        let mut attempt = 0u32;
        let mut hashcash_attempts = 0u32;
        let mut hashcash: Option<String> = None;

        loop {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }
            attempt = attempt.saturating_add(1);
            match self
                .execute_attempt(&url, &body, hashcash.as_deref(), cancel)
                .await?
            {
                AttemptOutcome::Success(value) => return Ok(value),
                AttemptOutcome::Retry => {
                    if attempt >= max_attempts {
                        return Err(Error::api(api_code::REQUEST_FAILED_RETRY));
                    }
                    let delay = match self.options.retry_delay(attempt) {
                        Some(delay) => delay,
                        None => return Err(Error::api(api_code::REQUEST_FAILED_RETRY)),
                    };
                    wait_retry_delay(delay, cancel).await?;
                }
                AttemptOutcome::Hashcash(challenge) => {
                    if hashcash_attempts >= self.options.max_hashcash_attempts {
                        return Err(Error::api(api_code::HASHCASH_REQUIRED));
                    }
                    hashcash = Some(solve_hashcash(&challenge, cancel).await?);
                    hashcash_attempts = hashcash_attempts.saturating_add(1);
                    attempt = 0;
                }
            }
        }
    }

    /// Opens a streaming GET request for a resolved download URL.
    ///
    /// Only absolute `http` and `https` URLs with a host are accepted; any
    /// other input returns a sanitized request error. The request is sent with
    /// the transport client and redirects are not followed. Sending the
    /// request and waiting for response headers is bounded by
    /// [`ClientOptions::request_timeout_ms`] and cancellation; a 2xx response
    /// is returned as a [`DownloadStream`] whose reads are individually
    /// bounded by the same timeout. Non-2xx statuses return an
    /// [`Error::Transport`] with [`TransportErrorKind::HttpStatus`]. Errors
    /// never include the URL, query string, headers or response body.
    pub(crate) async fn get_stream(
        &self,
        url: &str,
        cancel: &CancellationToken,
    ) -> Result<DownloadStream, Error> {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let parsed = Url::parse(url)
            .map_err(|_| Error::transport(TransportErrorKind::Request, "invalid download URL"))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.host_str().is_some_and(|host| !host.is_empty())
        {
            return Err(Error::transport(
                TransportErrorKind::Request,
                "invalid download URL",
            ));
        }

        let open = async {
            let response = self
                .client
                .get(parsed)
                .send()
                .await
                .map_err(map_reqwest_error)?;
            let status = response.status();
            if !status.is_success() {
                return Err(Error::transport(
                    TransportErrorKind::HttpStatus(status.as_u16()),
                    "unexpected HTTP status",
                ));
            }
            Ok(DownloadStream {
                response,
                timeout: self.request_timeout,
            })
        };

        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(Error::Cancelled),
            result = tokio::time::timeout(self.request_timeout, open) => match result {
                Ok(result) => result,
                Err(_) => Err(Error::transport(
                    TransportErrorKind::Timeout,
                    "request timed out",
                )),
            },
        }
    }

    /// POSTs raw upload bytes to a resolved upload URL.
    ///
    /// The request is sent with `Content-Type: application/octet-stream` and
    /// carries no session query parameters; redirects are not followed. Only
    /// absolute `http` and `https` URLs with a host are accepted; any other
    /// input returns a sanitized request error. Sending the request and
    /// reading the complete response are bounded by
    /// [`ClientOptions::request_timeout_ms`] and cancellation. Non-2xx
    /// statuses return an [`Error::Transport`] with
    /// [`TransportErrorKind::HttpStatus`]. The call is not retried here.
    /// Errors never include the URL, query string, headers, body or
    /// ciphertext.
    pub(crate) async fn post_raw(
        &self,
        url: &str,
        body: Bytes,
        cancel: &CancellationToken,
    ) -> Result<Bytes, Error> {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let parsed = Url::parse(url)
            .map_err(|_| Error::transport(TransportErrorKind::Request, "invalid upload URL"))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.host_str().is_some_and(|host| !host.is_empty())
        {
            return Err(Error::transport(
                TransportErrorKind::Request,
                "invalid upload URL",
            ));
        }

        let send = async {
            let response = self
                .client
                .post(parsed)
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(body)
                .send()
                .await
                .map_err(map_reqwest_error)?;
            let status = response.status();
            if !status.is_success() {
                return Err(Error::transport(
                    TransportErrorKind::HttpStatus(status.as_u16()),
                    "unexpected HTTP status",
                ));
            }
            response.bytes().await.map_err(map_reqwest_error)
        };

        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(Error::Cancelled),
            result = tokio::time::timeout(self.request_timeout, send) => match result {
                Ok(result) => result,
                Err(_) => Err(Error::transport(
                    TransportErrorKind::Timeout,
                    "request timed out",
                )),
            },
        }
    }

    /// Returns the configured upload pack size in bytes (`-1` packs all
    /// chunks into one fragment).
    pub(crate) fn chunks_pack_size(&self) -> i64 {
        self.options.chunks_pack_size
    }

    /// Returns the backoff to wait after failed upload attempt `attempt`
    /// (1-based), or `None` when the upload retry budget is exhausted.
    pub(crate) fn upload_retry_delay(&self, attempt: u32) -> Option<Duration> {
        if attempt >= self.options.max_attempts {
            return None;
        }
        self.options.retry_delay(attempt)
    }

    /// Waits for an upload retry delay while honoring cancellation.
    pub(crate) async fn wait_upload_retry(
        &self,
        delay: Duration,
        cancel: &CancellationToken,
    ) -> Result<(), Error> {
        wait_retry_delay(delay, cancel).await
    }

    async fn execute_attempt(
        &self,
        url: &Url,
        body: &str,
        hashcash: Option<&str>,
        cancel: &CancellationToken,
    ) -> Result<AttemptOutcome, Error> {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }

        let attempt = async {
            let mut builder = self
                .client
                .post(url.clone())
                .header(CONTENT_TYPE, "application/json");
            if let Some(hashcash) = hashcash {
                builder = builder.header("X-Hashcash", hashcash);
            }
            let response = builder
                .body(body.to_owned())
                .send()
                .await
                .map_err(map_reqwest_error)?;

            let status = response.status();
            let reason = response_reason(&response);
            let challenge = response
                .headers()
                .get("x-hashcash")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);

            match classify_http(status.as_u16(), &reason, challenge.as_deref()) {
                HttpOutcome::Success => {
                    let bytes = response.bytes().await.map_err(map_reqwest_error)?;
                    decode_success_body(&bytes)
                }
                HttpOutcome::Retry => Ok(AttemptOutcome::Retry),
                HttpOutcome::Hashcash(challenge) => Ok(AttemptOutcome::Hashcash(challenge)),
                HttpOutcome::FatalStatus(code) => Err(Error::transport(
                    TransportErrorKind::HttpStatus(code),
                    "unexpected HTTP status",
                )),
            }
        };

        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(Error::Cancelled),
            result = tokio::time::timeout(self.request_timeout, attempt) => match result {
                Ok(result) => result,
                Err(_) => Err(Error::transport(
                    TransportErrorKind::Timeout,
                    "request timed out",
                )),
            },
        }
    }
}

// hyper keeps a non-canonical HTTP/1 reason phrase (such as MEGA's
// "Server Too Busy") only in the response extensions; fall back to the
// canonical phrase when the server sent the standard one.
fn response_reason(response: &reqwest::Response) -> String {
    response
        .extensions()
        .get::<hyper::ext::ReasonPhrase>()
        .and_then(|phrase| std::str::from_utf8(phrase.as_bytes()).ok())
        .or_else(|| response.status().canonical_reason())
        .unwrap_or("")
        .to_owned()
}

fn map_reqwest_error(error: reqwest::Error) -> Error {
    if error.is_timeout() {
        Error::transport(TransportErrorKind::Timeout, "request timed out")
    } else if error.is_connect() {
        Error::transport(TransportErrorKind::Connect, "connection failed")
    } else {
        Error::transport(TransportErrorKind::Request, "request failed")
    }
}

enum HashcashBody {
    NotHashcash,
    MissingChallenge,
    Challenge(String),
}

fn decode_success_body(body: &[u8]) -> Result<AttemptOutcome, Error> {
    match decode_response(body) {
        Ok(value) => Ok(AttemptOutcome::Success(value)),
        Err(Error::Api { code, .. }) if code == api_code::REQUEST_FAILED_RETRY => {
            Ok(AttemptOutcome::Retry)
        }
        Err(error) => match hashcash_challenge(body) {
            HashcashBody::Challenge(challenge) => Ok(AttemptOutcome::Hashcash(challenge)),
            HashcashBody::MissingChallenge => Err(Error::api(api_code::HASHCASH_REQUIRED)),
            HashcashBody::NotHashcash => Err(error),
        },
    }
}

fn hashcash_challenge(body: &[u8]) -> HashcashBody {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return HashcashBody::NotHashcash;
    };
    let Some(items) = value.as_array() else {
        return HashcashBody::NotHashcash;
    };
    if items.first().and_then(Value::as_i64) != Some(i64::from(api_code::HASHCASH_REQUIRED)) {
        return HashcashBody::NotHashcash;
    }
    if items.len() == 2 {
        if let Some(challenge) = items[1].as_str() {
            if !challenge.trim().is_empty() {
                return HashcashBody::Challenge(challenge.to_owned());
            }
        }
    }
    HashcashBody::MissingChallenge
}

async fn wait_retry_delay(delay: Duration, cancel: &CancellationToken) -> Result<(), Error> {
    if cancel.is_cancelled() {
        return Err(Error::Cancelled);
    }
    if delay.is_zero() {
        return Ok(());
    }
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(Error::Cancelled),
        _ = tokio::time::sleep(delay) => Ok(()),
    }
}

async fn solve_hashcash(challenge: &str, cancel: &CancellationToken) -> Result<String, Error> {
    if cancel.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let challenge = HashcashChallenge::parse(challenge)?;
    let solver_cancel = cancel.clone();
    let mut task = tokio::task::spawn_blocking(move || challenge.solve(&solver_cancel));
    let result = tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        result = &mut task => Some(result),
    };
    match result {
        Some(Ok(solution)) => solution,
        Some(Err(_)) => Err(Error::Crypto("hashcash solver task failed".to_owned())),
        None => {
            // The solver checks the same cancelled token between iterations;
            // await it so no blocking work outlives the cancelled request.
            let _ = task.await;
            Err(Error::Cancelled)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;

    use crate::util::base64_url_encode;

    #[derive(Debug)]
    struct CapturedRequest {
        method: String,
        target: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl CapturedRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(header_name, _)| header_name.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        }

        fn query_pairs(&self) -> Vec<(String, String)> {
            let parsed =
                url::Url::parse(&format!("http://127.0.0.1{}", self.target)).expect("target URL");
            parsed
                .query_pairs()
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect()
        }
    }

    fn find_header_end(buffer: &[u8]) -> Option<usize> {
        buffer.windows(4).position(|window| window == b"\r\n\r\n")
    }

    async fn read_request(stream: &mut TcpStream) -> CapturedRequest {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            let read = stream.read(&mut chunk).await.expect("read request");
            assert!(read > 0, "connection closed before headers");
            buffer.extend_from_slice(&chunk[..read]);
            if let Some(position) = find_header_end(&buffer) {
                break position;
            }
        };

        let head = String::from_utf8(buffer[..header_end].to_vec()).expect("UTF-8 headers");
        let mut lines = head.split("\r\n");
        let request_line = lines.next().expect("request line");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().expect("request method").to_owned();
        let target = parts.next().expect("request target").to_owned();
        let mut headers = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
            }
        }

        let content_length = headers
            .iter()
            .find(|(name, _)| name == "content-length")
            .and_then(|(_, value)| value.parse::<usize>().ok())
            .unwrap_or(0);
        let body_start = header_end + 4;
        while buffer.len() < body_start + content_length {
            let read = stream.read(&mut chunk).await.expect("read request body");
            assert!(read > 0, "connection closed before body");
            buffer.extend_from_slice(&chunk[..read]);
        }
        let body = buffer[body_start..body_start + content_length].to_vec();

        CapturedRequest {
            method,
            target,
            headers,
            body,
        }
    }

    async fn write_response(stream: &mut TcpStream, response: &[u8]) {
        stream.write_all(response).await.expect("write response");
        stream.flush().await.expect("flush response");
        let _ = stream.shutdown().await;
    }

    fn http_response(status_line: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut head = format!("HTTP/1.1 {status_line}\r\n");
        for (name, value) in headers {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        let mut response = head.into_bytes();
        response.extend_from_slice(body);
        response
    }

    fn test_client() -> Client {
        Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("test client")
    }

    fn options_for(addr: SocketAddr) -> ClientOptions {
        ClientOptions {
            application_key: "test-app-key".to_owned(),
            api_base_url: format!("http://{addr}/cs"),
            ..ClientOptions::default()
        }
    }

    async fn spawn_single_server(
        response: Vec<u8>,
    ) -> (SocketAddr, tokio::task::JoinHandle<CapturedRequest>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let request = read_request(&mut stream).await;
            write_response(&mut stream, &response).await;
            request
        });
        (addr, handle)
    }

    async fn run_single_response(response: Vec<u8>) -> (Result<Value, Error>, CapturedRequest) {
        let (addr, server) = spawn_single_server(response).await;
        let options = ClientOptions {
            max_attempts: 1,
            ..options_for(addr)
        };
        let transport = HttpTransport::with_client(options, test_client()).expect("transport");
        let result = transport
            .execute(&ApiRequest::new("t"), None, &[], &CancellationToken::new())
            .await;
        let request = server.await.expect("server task");
        (result, request)
    }

    async fn spawn_scripted_server(
        responses: Vec<Vec<u8>>,
    ) -> (SocketAddr, tokio::task::JoinHandle<Vec<CapturedRequest>>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let handle = tokio::spawn(async move {
            let mut requests = Vec::with_capacity(responses.len());
            for response in responses {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let request = read_request(&mut stream).await;
                requests.push(request);
                write_response(&mut stream, &response).await;
            }
            requests
        });
        (addr, handle)
    }

    async fn start_scripted(
        responses: Vec<Vec<u8>>,
        configure: impl FnOnce(&mut ClientOptions),
    ) -> (HttpTransport, tokio::task::JoinHandle<Vec<CapturedRequest>>) {
        let (addr, server) = spawn_scripted_server(responses).await;
        let mut options = options_for(addr);
        options.retry_delay_ms = 0;
        configure(&mut options);
        let transport = HttpTransport::with_client(options, test_client()).expect("transport");
        (transport, server)
    }

    async fn finish_scripted(
        server: tokio::task::JoinHandle<Vec<CapturedRequest>>,
    ) -> Vec<CapturedRequest> {
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("scripted server completed")
            .expect("scripted server task")
    }

    fn request_ids(requests: &[CapturedRequest]) -> Vec<String> {
        requests
            .iter()
            .map(|request| {
                let pairs = request.query_pairs();
                assert_eq!(pairs[0].0, "id");
                pairs[0].1.clone()
            })
            .collect()
    }

    // `easiness` 575 saturates the acceptance threshold to `u64::MAX`, so the
    // solver accepts the zero counter on its first digest. Tests never mine a
    // realistic difficulty.
    fn trivial_challenge_named(fill: u8, param: &str) -> (String, String) {
        let token = base64_url_encode(&[fill; 48]);
        let challenge = format!("1:575:{param}:{token}");
        let solution = format!("1:{token}:AAAAAA");
        (challenge, solution)
    }

    fn trivial_challenge(fill: u8) -> (String, String) {
        trivial_challenge_named(fill, "synthetic-param")
    }

    #[test]
    fn new_rejects_invalid_base_url() {
        let options = ClientOptions {
            api_base_url: "not a valid url".to_owned(),
            ..ClientOptions::default()
        };
        let error = HttpTransport::new(options).expect_err("invalid URL must fail");
        assert!(matches!(
            error,
            Error::InvalidInput(detail) if detail == "invalid API base URL"
        ));
    }

    #[tokio::test]
    async fn execute_sends_query_params_content_type_and_encoded_body() {
        let response = http_response(
            "200 OK",
            &[("Content-Type", "application/json")],
            br#"[{"v":2,"s":"synthetic-salt"}]"#,
        );
        let (addr, server) = spawn_single_server(response).await;
        let options = ClientOptions {
            application_key: "app key&value".to_owned(),
            api_base_url: format!("http://{addr}/cs"),
            ..ClientOptions::default()
        };
        let transport = HttpTransport::new(options).expect("transport");
        let request = ApiRequest::new("us0").field("user", "user@example.invalid");
        let payload = transport
            .execute(
                &request,
                Some("session/id+value"),
                &[("n", "folder one/two&x"), ("lang", "en=US")],
                &CancellationToken::new(),
            )
            .await
            .expect("successful response");
        let captured = server.await.expect("server task");

        assert_eq!(captured.method, "POST");
        assert_eq!(captured.header("content-type"), Some("application/json"));
        let parsed_target =
            url::Url::parse(&format!("http://127.0.0.1{}", captured.target)).expect("target URL");
        assert_eq!(parsed_target.path(), "/cs");
        let pairs: Vec<(String, String)> = parsed_target
            .query_pairs()
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("id".to_owned(), "0".to_owned()),
                ("ak".to_owned(), "app key&value".to_owned()),
                ("sid".to_owned(), "session/id+value".to_owned()),
                ("n".to_owned(), "folder one/two&x".to_owned()),
                ("lang".to_owned(), "en=US".to_owned()),
            ]
        );
        assert!(captured.target.contains("ak=app+key%26value"));
        assert!(captured.target.contains("sid=session%2Fid%2Bvalue"));
        assert!(captured.target.contains("n=folder+one%2Ftwo%26x"));
        assert!(captured.target.contains("lang=en%3DUS"));

        let body: Value = serde_json::from_slice(&captured.body).expect("request JSON");
        assert_eq!(body, json!([{"a": "us0", "user": "user@example.invalid"}]));
        assert_eq!(payload, json!({"v": 2, "s": "synthetic-salt"}));
    }

    #[tokio::test]
    async fn sequence_id_starts_at_zero_increments_and_wraps() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let request = read_request(&mut stream).await;
                requests.push(request);
                let response = http_response(
                    "200 OK",
                    &[("Content-Type", "application/json")],
                    br#"[{"ok":true}]"#,
                );
                write_response(&mut stream, &response).await;
            }
            requests
        });

        let transport =
            HttpTransport::with_client(options_for(addr), test_client()).expect("transport");
        let cancel = CancellationToken::new();

        let first = transport
            .execute(&ApiRequest::new("t"), None, &[], &cancel)
            .await
            .expect("first request");
        assert_eq!(first, json!({"ok": true}));
        transport
            .execute(&ApiRequest::new("t"), None, &[], &cancel)
            .await
            .expect("second request");
        transport.next_id.store(u32::MAX, Ordering::Relaxed);
        transport
            .execute(&ApiRequest::new("t"), None, &[], &cancel)
            .await
            .expect("third request");
        transport
            .execute(&ApiRequest::new("t"), None, &[], &cancel)
            .await
            .expect("fourth request");

        let requests = server.await.expect("server task");
        let ids: Vec<String> = requests
            .iter()
            .map(|request| {
                let pairs = request.query_pairs();
                assert_eq!(pairs[0].0, "id");
                assert_eq!(pairs[1], ("ak".to_owned(), "test-app-key".to_owned()));
                assert_eq!(pairs.len(), 2);
                pairs[0].1.clone()
            })
            .collect();
        assert_eq!(
            ids,
            vec![
                "0".to_owned(),
                "1".to_owned(),
                u32::MAX.to_string(),
                "0".to_owned()
            ]
        );
    }

    #[tokio::test]
    async fn response_body_error_forms_decode_to_api_errors() {
        for (response, expected_code) in [
            (http_response("200 OK", &[], b"[-9]"), -9),
            (http_response("200 OK", &[], b"-3"), -3),
            (http_response("200 OK", &[], b""), -3),
            (http_response("200 OK", &[], b"null"), -3),
        ] {
            let (result, _) = run_single_response(response).await;
            let error = result.expect_err("API error response");
            assert_eq!(error.api_code(), Some(expected_code));
            assert!(matches!(error, Error::Api { .. }));
        }

        let (result, _) =
            run_single_response(http_response("200 OK", &[], br#"{"RAW_BODY_MARKER":1}"#)).await;
        let error = result.expect_err("invalid envelope");
        assert!(matches!(error, Error::UnexpectedResponse(_)));
        assert!(!error.to_string().contains("RAW_BODY_MARKER"));
        assert!(!format!("{error:?}").contains("RAW_BODY_MARKER"));
    }

    #[tokio::test]
    async fn http_status_mapping_mirrors_mega_contract() {
        let busy =
            b"HTTP/1.1 500 Server Too Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec();
        let (result, _) = run_single_response(busy).await;
        let error = result.expect_err("Server Too Busy");
        assert_eq!(error.api_code(), Some(api_code::REQUEST_FAILED_RETRY));

        let internal = http_response("500 Internal Server Error", &[], b"BODY_MARKER");
        let (result, _) = run_single_response(internal).await;
        let error = result.expect_err("internal server error");
        assert!(matches!(
            error,
            Error::Transport {
                kind: TransportErrorKind::HttpStatus(500),
                ..
            }
        ));
        assert!(!error.to_string().contains("BODY_MARKER"));

        let missing_header = http_response("402 Payment Required", &[], b"");
        let (result, _) = run_single_response(missing_header).await;
        let error = result.expect_err("402 without hashcash");
        assert!(matches!(
            error,
            Error::Transport {
                kind: TransportErrorKind::HttpStatus(402),
                ..
            }
        ));

        let empty_header = http_response("402 Payment Required", &[("X-Hashcash", "   ")], b"");
        let (result, _) = run_single_response(empty_header).await;
        let error = result.expect_err("402 with empty hashcash");
        assert!(matches!(
            error,
            Error::Transport {
                kind: TransportErrorKind::HttpStatus(402),
                ..
            }
        ));

        let not_found = http_response("404 Not Found", &[], b"BODY_MARKER");
        let (result, _) = run_single_response(not_found).await;
        let error = result.expect_err("not found");
        assert!(matches!(
            error,
            Error::Transport {
                kind: TransportErrorKind::HttpStatus(404),
                ..
            }
        ));
        assert!(!error.to_string().contains("BODY_MARKER"));
        assert!(!format!("{error:?}").contains("BODY_MARKER"));
    }

    #[tokio::test]
    async fn transport_errors_redact_url_sid_headers_and_body() {
        let response = http_response(
            "404 Not Found",
            &[("X-Response-Secret", "HEADER_SECRET_MARKER")],
            b"BODY_SECRET_MARKER",
        );
        let (addr, server) = spawn_single_server(response).await;
        let transport =
            HttpTransport::with_client(options_for(addr), test_client()).expect("transport");
        let request = ApiRequest::new("t").field("user", "user@example.invalid");
        let error = transport
            .execute(
                &request,
                Some("SID_SECRET_MARKER"),
                &[("n", "QUERY_SECRET_MARKER")],
                &CancellationToken::new(),
            )
            .await
            .expect_err("transport error");
        let _request = server.await.expect("server task");

        let display = error.to_string();
        let debug = format!("{error:?}");
        for text in [&display, &debug] {
            for marker in [
                "127.0.0.1",
                "SID_SECRET_MARKER",
                "QUERY_SECRET_MARKER",
                "HEADER_SECRET_MARKER",
                "BODY_SECRET_MARKER",
                "/cs?",
            ] {
                assert!(!text.contains(marker), "error leaked {marker}: {text}");
            }
        }
        assert!(display.contains("HTTP 404"));
    }

    #[tokio::test]
    async fn stalled_response_maps_to_transport_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let (seen_tx, seen_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let _request = read_request(&mut stream).await;
            let _ = seen_tx.send(());
            let _ = release_rx.await;
            drop(stream);
        });

        let options = ClientOptions {
            request_timeout_ms: 500,
            connect_timeout_ms: 1_000,
            ..options_for(addr)
        };
        let transport = HttpTransport::new(options).expect("transport");
        let cancel = CancellationToken::new();
        let task = tokio::spawn(async move {
            transport
                .execute(&ApiRequest::new("t"), None, &[], &cancel)
                .await
        });

        tokio::time::timeout(Duration::from_secs(5), seen_rx)
            .await
            .expect("server saw request")
            .expect("seen signal");
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("execute bounded")
            .expect("join");
        let error = result.expect_err("timeout");
        match error {
            Error::Transport {
                kind: TransportErrorKind::Timeout,
                detail,
            } => assert_eq!(detail, "request timed out"),
            other => panic!("unexpected error: {other:?}"),
        }

        let _ = release_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server bounded")
            .expect("server task");
    }

    #[tokio::test]
    async fn connection_failure_maps_to_connect_kind() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        drop(listener);

        let transport =
            HttpTransport::with_client(options_for(addr), test_client()).expect("transport");
        let error = transport
            .execute(&ApiRequest::new("t"), None, &[], &CancellationToken::new())
            .await
            .expect_err("connection failure");
        match error {
            Error::Transport {
                kind: TransportErrorKind::Connect,
                detail,
            } => assert_eq!(detail, "connection failed"),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn cancelled_before_send_returns_cancelled_without_consuming_id() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let transport =
            HttpTransport::with_client(options_for(addr), test_client()).expect("transport");
        let cancel = CancellationToken::new();
        cancel.cancel();

        let error = transport
            .execute(&ApiRequest::new("t"), None, &[], &cancel)
            .await
            .expect_err("cancelled");
        assert!(matches!(error, Error::Cancelled));
        assert_eq!(error.to_string(), "operation cancelled");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let request = read_request(&mut stream).await;
            write_response(&mut stream, &http_response("200 OK", &[], br#"[{}]"#)).await;
            request
        });
        let active = CancellationToken::new();
        let value = transport
            .execute(&ApiRequest::new("t"), None, &[], &active)
            .await
            .expect("success after cancelled call");
        assert_eq!(value, json!({}));
        let request = server.await.expect("server task");
        let pairs = request.query_pairs();
        assert_eq!(pairs[0], ("id".to_owned(), "0".to_owned()));
    }

    #[tokio::test]
    async fn cancellation_while_reading_body_returns_cancelled() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let (headers_tx, headers_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let _request = read_request(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n[",
                )
                .await
                .expect("write partial response");
            stream.flush().await.expect("flush partial response");
            let _ = headers_tx.send(());
            let _ = release_rx.await;
            drop(stream);
        });

        let transport =
            HttpTransport::with_client(options_for(addr), test_client()).expect("transport");
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            transport
                .execute(&ApiRequest::new("t"), None, &[], &task_cancel)
                .await
        });

        tokio::time::timeout(Duration::from_secs(5), headers_rx)
            .await
            .expect("server sent headers")
            .expect("headers signal");
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("execute bounded")
            .expect("join");
        let error = result.expect_err("cancelled while reading");
        assert!(matches!(error, Error::Cancelled));

        let _ = release_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server bounded")
            .expect("server task");
    }

    #[tokio::test]
    async fn request_failed_retry_retries_then_succeeds_with_same_id_and_body() {
        let responses = vec![
            http_response("200 OK", &[], b"[-3]"),
            http_response("200 OK", &[], br#"[{"ok":true}]"#),
        ];
        let (transport, server) = start_scripted(responses, |options| {
            options.max_attempts = 3;
        })
        .await;
        let request = ApiRequest::new("t").field("k", "synthetic-value");
        let value = transport
            .execute(
                &request,
                Some("synthetic-sid"),
                &[("n", "synthetic-node")],
                &CancellationToken::new(),
            )
            .await
            .expect("retry succeeds");
        assert_eq!(value, json!({"ok": true}));

        let requests = finish_scripted(server).await;
        assert_eq!(requests.len(), 2);
        assert_eq!(request_ids(&requests), vec!["0".to_owned(); 2]);
        assert_eq!(requests[0].target, requests[1].target);
        assert_eq!(requests[0].body, requests[1].body);
        assert!(requests
            .iter()
            .all(|request| request.header("x-hashcash").is_none()));
        assert_eq!(transport.next_id.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn empty_and_null_bodies_retry_then_succeed() {
        let responses = vec![
            http_response("200 OK", &[], b""),
            http_response("200 OK", &[], b" \n\t"),
            http_response("200 OK", &[], b"null"),
            http_response("200 OK", &[], br#"[{"ok":true}]"#),
        ];
        let (transport, server) = start_scripted(responses, |options| {
            options.max_attempts = 4;
        })
        .await;
        let value = transport
            .execute(&ApiRequest::new("t"), None, &[], &CancellationToken::new())
            .await
            .expect("empty and null bodies retry");
        assert_eq!(value, json!({"ok": true}));

        let requests = finish_scripted(server).await;
        assert_eq!(requests.len(), 4);
        assert_eq!(request_ids(&requests), vec!["0".to_owned(); 4]);
    }

    #[tokio::test]
    async fn exhausted_retries_return_request_failed_retry() {
        let responses = vec![
            http_response("200 OK", &[], b"[-3]"),
            http_response("200 OK", &[], b""),
            http_response("200 OK", &[], b"null"),
        ];
        let (transport, server) = start_scripted(responses, |options| {
            options.max_attempts = 3;
        })
        .await;
        let error = transport
            .execute(&ApiRequest::new("t"), None, &[], &CancellationToken::new())
            .await
            .expect_err("attempts exhausted");
        assert_eq!(error.api_code(), Some(api_code::REQUEST_FAILED_RETRY));

        let requests = finish_scripted(server).await;
        assert_eq!(requests.len(), 3);
        assert_eq!(request_ids(&requests), vec!["0".to_owned(); 3]);
    }

    #[tokio::test]
    async fn zero_max_attempts_is_treated_as_one_attempt() {
        let (transport, server) =
            start_scripted(vec![http_response("200 OK", &[], b"[-3]")], |options| {
                options.max_attempts = 0
            })
            .await;
        let error = transport
            .execute(&ApiRequest::new("t"), None, &[], &CancellationToken::new())
            .await
            .expect_err("single attempt exhausted");
        assert_eq!(error.api_code(), Some(api_code::REQUEST_FAILED_RETRY));

        let requests = finish_scripted(server).await;
        assert_eq!(requests.len(), 1);
    }

    #[tokio::test]
    async fn fatal_api_code_is_not_retried() {
        let (transport, server) =
            start_scripted(vec![http_response("200 OK", &[], b"[-9]")], |options| {
                options.max_attempts = 5
            })
            .await;
        let error = transport
            .execute(&ApiRequest::new("t"), None, &[], &CancellationToken::new())
            .await
            .expect_err("fatal API code");
        assert_eq!(error.api_code(), Some(api_code::RESOURCE_NOT_EXISTS));
        assert_eq!(error.to_string(), "MEGA API error -9 (ResourceNotExists)");

        let requests = finish_scripted(server).await;
        assert_eq!(requests.len(), 1);
        assert_eq!(request_ids(&requests), vec!["0".to_owned()]);
        assert!(requests[0].header("x-hashcash").is_none());
    }

    #[tokio::test]
    async fn server_too_busy_retries_then_succeeds() {
        let busy =
            b"HTTP/1.1 500 Server Too Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec();
        let responses = vec![busy, http_response("200 OK", &[], br#"[{"ok":true}]"#)];
        let (transport, server) = start_scripted(responses, |options| {
            options.max_attempts = 3;
        })
        .await;
        let value = transport
            .execute(&ApiRequest::new("t"), None, &[], &CancellationToken::new())
            .await
            .expect("Server Too Busy retries");
        assert_eq!(value, json!({"ok": true}));

        let requests = finish_scripted(server).await;
        assert_eq!(requests.len(), 2);
        assert_eq!(request_ids(&requests), vec!["0".to_owned(); 2]);
        assert_eq!(requests[0].body, requests[1].body);
    }

    #[tokio::test]
    async fn hashcash_code_without_challenge_returns_api_error() {
        for body in [
            b"[-27]".as_slice(),
            b"-27".as_slice(),
            br#"[-27, ""]"#.as_slice(),
            br#"[-27, "   "]"#.as_slice(),
            br#"[-27, 7]"#.as_slice(),
            br#"[-27, "<challenge>", "extra"]"#.as_slice(),
        ] {
            let (result, request) = run_single_response(http_response("200 OK", &[], body)).await;
            let error = result.expect_err("missing challenge");
            assert_eq!(
                error.api_code(),
                Some(api_code::HASHCASH_REQUIRED),
                "body {:?}",
                String::from_utf8_lossy(body)
            );
            assert!(matches!(error, Error::Api { .. }));
            assert!(request.header("x-hashcash").is_none());
        }
    }

    #[tokio::test]
    async fn json_hashcash_challenge_is_solved_and_sent() {
        let (challenge, solution) = trivial_challenge(0x11);
        let challenge_body = serde_json::to_vec(&json!([-27, challenge])).expect("challenge JSON");
        let responses = vec![
            http_response("200 OK", &[], &challenge_body),
            http_response("200 OK", &[], br#"[{"ok":true}]"#),
        ];
        let (transport, server) = start_scripted(responses, |options| {
            options.max_attempts = 1;
        })
        .await;
        let value = transport
            .execute(&ApiRequest::new("t"), None, &[], &CancellationToken::new())
            .await
            .expect("hashcash handshake");
        assert_eq!(value, json!({"ok": true}));

        let requests = finish_scripted(server).await;
        assert_eq!(requests.len(), 2);
        assert_eq!(request_ids(&requests), vec!["0".to_owned(); 2]);
        assert!(requests[0].header("x-hashcash").is_none());
        assert_eq!(requests[1].header("x-hashcash"), Some(solution.as_str()));
        assert_eq!(requests[0].body, requests[1].body);
        assert_eq!(requests[0].target, requests[1].target);
    }

    #[tokio::test]
    async fn http_402_hashcash_header_is_solved_and_sent() {
        let (challenge, solution) = trivial_challenge(0x22);
        let responses = vec![
            http_response(
                "402 Payment Required",
                &[("X-Hashcash", challenge.as_str())],
                b"",
            ),
            http_response("200 OK", &[], br#"[{"ok":true}]"#),
        ];
        let (transport, server) = start_scripted(responses, |options| {
            options.max_attempts = 1;
        })
        .await;
        let value = transport
            .execute(&ApiRequest::new("t"), None, &[], &CancellationToken::new())
            .await
            .expect("402 hashcash handshake");
        assert_eq!(value, json!({"ok": true}));

        let requests = finish_scripted(server).await;
        assert_eq!(requests.len(), 2);
        assert_eq!(request_ids(&requests), vec!["0".to_owned(); 2]);
        assert!(requests[0].header("x-hashcash").is_none());
        assert_eq!(requests[1].header("x-hashcash"), Some(solution.as_str()));
        assert_eq!(requests[0].body, requests[1].body);
        assert_eq!(requests[0].target, requests[1].target);
    }

    #[tokio::test]
    async fn multiple_hashcash_challenges_replace_the_token() {
        let (challenge_a, solution_a) = trivial_challenge(0x33);
        let (challenge_b, solution_b) = trivial_challenge(0x44);
        let challenge_a_body =
            serde_json::to_vec(&json!([-27, challenge_a])).expect("challenge A JSON");
        let responses = vec![
            http_response("200 OK", &[], &challenge_a_body),
            http_response(
                "402 Payment Required",
                &[("X-Hashcash", challenge_b.as_str())],
                b"",
            ),
            http_response("200 OK", &[], br#"[{"ok":true}]"#),
        ];
        let (transport, server) = start_scripted(responses, |_| {}).await;
        let value = transport
            .execute(&ApiRequest::new("t"), None, &[], &CancellationToken::new())
            .await
            .expect("multiple challenges");
        assert_eq!(value, json!({"ok": true}));

        let requests = finish_scripted(server).await;
        assert_eq!(requests.len(), 3);
        assert_eq!(request_ids(&requests), vec!["0".to_owned(); 3]);
        assert!(requests[0].header("x-hashcash").is_none());
        assert_eq!(requests[1].header("x-hashcash"), Some(solution_a.as_str()));
        assert_eq!(requests[2].header("x-hashcash"), Some(solution_b.as_str()));
        assert_eq!(requests[0].body, requests[1].body);
        assert_eq!(requests[1].body, requests[2].body);
    }

    #[tokio::test]
    async fn hashcash_attempt_limit_returns_api_error_without_leaking_challenge() {
        let mut responses = Vec::new();
        let mut solutions = Vec::new();
        for index in 0..4u8 {
            let param = format!("CHALLENGE_SECRET_MARKER_{index}");
            let (challenge, solution) = trivial_challenge_named(0x50 + index, &param);
            let body = serde_json::to_vec(&json!([-27, challenge])).expect("challenge JSON");
            responses.push(http_response("200 OK", &[], &body));
            solutions.push(solution);
        }
        let (transport, server) = start_scripted(responses, |_| {}).await;
        let error = transport
            .execute(
                &ApiRequest::new("t"),
                Some("SID_SECRET_MARKER"),
                &[("n", "QUERY_SECRET_MARKER")],
                &CancellationToken::new(),
            )
            .await
            .expect_err("hashcash attempts exhausted");
        assert_eq!(error.api_code(), Some(api_code::HASHCASH_REQUIRED));

        let requests = finish_scripted(server).await;
        assert_eq!(requests.len(), 4);
        assert_eq!(request_ids(&requests), vec!["0".to_owned(); 4]);
        assert!(requests[0].header("x-hashcash").is_none());
        for (index, request) in requests.iter().enumerate().skip(1) {
            assert_eq!(
                request.header("x-hashcash"),
                Some(solutions[index - 1].as_str())
            );
        }

        let display = error.to_string();
        let debug = format!("{error:?}");
        for text in [&display, &debug] {
            for marker in [
                "CHALLENGE_SECRET_MARKER",
                "SID_SECRET_MARKER",
                "QUERY_SECRET_MARKER",
                "127.0.0.1",
                "/cs?",
            ] {
                assert!(!text.contains(marker), "error leaked {marker}: {text}");
            }
        }
    }

    #[tokio::test]
    async fn zero_hashcash_attempts_denies_first_challenge() {
        let (challenge, _) = trivial_challenge(0x55);
        let challenge_body = serde_json::to_vec(&json!([-27, challenge])).expect("challenge JSON");
        let (transport, server) = start_scripted(
            vec![http_response("200 OK", &[], &challenge_body)],
            |options| options.max_hashcash_attempts = 0,
        )
        .await;
        let error = transport
            .execute(&ApiRequest::new("t"), None, &[], &CancellationToken::new())
            .await
            .expect_err("hashcash disabled");
        assert_eq!(error.api_code(), Some(api_code::HASHCASH_REQUIRED));

        let requests = finish_scripted(server).await;
        assert_eq!(requests.len(), 1);
        assert!(requests[0].header("x-hashcash").is_none());
    }

    #[tokio::test]
    async fn solving_hashcash_resets_attempt_counter() {
        let (challenge, solution) = trivial_challenge(0x66);
        let challenge_body = serde_json::to_vec(&json!([-27, challenge])).expect("challenge JSON");
        let responses = vec![
            http_response("200 OK", &[], b"[-3]"),
            http_response("200 OK", &[], &challenge_body),
            http_response("200 OK", &[], b"[-3]"),
            http_response("200 OK", &[], br#"[{"ok":true}]"#),
        ];
        let (transport, server) = start_scripted(responses, |options| {
            options.max_attempts = 2;
        })
        .await;
        let value = transport
            .execute(&ApiRequest::new("t"), None, &[], &CancellationToken::new())
            .await
            .expect("challenge resets attempts");
        assert_eq!(value, json!({"ok": true}));

        let requests = finish_scripted(server).await;
        assert_eq!(requests.len(), 4);
        assert_eq!(request_ids(&requests), vec!["0".to_owned(); 4]);
        assert!(requests[0].header("x-hashcash").is_none());
        assert!(requests[1].header("x-hashcash").is_none());
        assert_eq!(requests[2].header("x-hashcash"), Some(solution.as_str()));
        assert_eq!(requests[3].header("x-hashcash"), Some(solution.as_str()));
    }

    #[tokio::test]
    async fn malformed_hashcash_challenges_are_redacted() {
        let invalid_header = http_response(
            "402 Payment Required",
            &[(
                "X-Hashcash",
                "1:x:CHALLENGE_SECRET_MARKER:TOKEN_SECRET_MARKER",
            )],
            b"BODY_SECRET_MARKER",
        );
        let invalid_json = http_response(
            "200 OK",
            &[],
            br#"[-27, "1:x:CHALLENGE_SECRET_MARKER:TOKEN_SECRET_MARKER"]"#,
        );
        let short_token = base64_url_encode(&[0x77u8; 47]);
        let short_body = serde_json::to_vec(&json!([
            -27,
            format!("1:0:CHALLENGE_SECRET_MARKER:{short_token}")
        ]))
        .expect("challenge JSON");
        let short_token_response = http_response("200 OK", &[], &short_body);

        for response in [invalid_header, invalid_json, short_token_response] {
            let (result, request) = run_single_response(response).await;
            let error = result.expect_err("malformed hashcash challenge");
            assert!(
                matches!(error, Error::InvalidInput(_) | Error::Crypto(_)),
                "unexpected error: {error}"
            );
            let display = error.to_string();
            let debug = format!("{error:?}");
            for text in [&display, &debug] {
                for marker in [
                    "CHALLENGE_SECRET_MARKER",
                    "TOKEN_SECRET_MARKER",
                    "BODY_SECRET_MARKER",
                    "127.0.0.1",
                    "/cs?",
                ] {
                    assert!(!text.contains(marker), "error leaked {marker}: {text}");
                }
            }
            assert!(request.header("x-hashcash").is_none());
        }
    }

    #[tokio::test]
    async fn cancellation_during_retry_backoff_returns_cancelled() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let (response_tx, response_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let request = read_request(&mut stream).await;
            write_response(&mut stream, &http_response("200 OK", &[], b"[-3]")).await;
            let _ = response_tx.send(());
            request
        });

        let options = ClientOptions {
            retry_delay_ms: 60_000,
            max_attempts: 17,
            ..options_for(addr)
        };
        let transport = HttpTransport::with_client(options, test_client()).expect("transport");
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            transport
                .execute(&ApiRequest::new("t"), None, &[], &task_cancel)
                .await
        });

        tokio::time::timeout(Duration::from_secs(5), response_rx)
            .await
            .expect("server wrote retryable response")
            .expect("response signal");
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("execute bounded after cancellation")
            .expect("join");
        let error = result.expect_err("cancelled during backoff");
        assert!(matches!(error, Error::Cancelled));

        let request = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server bounded")
            .expect("server task");
        assert_eq!(request.query_pairs()[0], ("id".to_owned(), "0".to_owned()));
    }

    #[tokio::test]
    async fn cancellation_during_hashcash_handshake_returns_cancelled() {
        let token = base64_url_encode(&[0x5Au8; 48]);
        // `easiness` 0 accepts only digests <= 8; the solver cannot finish
        // within this test, so cancellation must stop it promptly.
        let challenge = format!("1:0:synthetic-param:{token}");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let (response_tx, response_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let request = read_request(&mut stream).await;
            let response = http_response(
                "402 Payment Required",
                &[("X-Hashcash", challenge.as_str())],
                b"",
            );
            write_response(&mut stream, &response).await;
            let _ = response_tx.send(());
            request
        });

        let transport =
            HttpTransport::with_client(options_for(addr), test_client()).expect("transport");
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            transport
                .execute(&ApiRequest::new("t"), None, &[], &task_cancel)
                .await
        });

        tokio::time::timeout(Duration::from_secs(5), response_rx)
            .await
            .expect("server wrote challenge")
            .expect("challenge signal");
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("execute bounded after cancellation")
            .expect("join");
        let error = result.expect_err("cancelled during hashcash solve");
        assert!(matches!(error, Error::Cancelled));

        let request = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server bounded")
            .expect("server task");
        assert!(request.header("x-hashcash").is_none());
    }

    #[tokio::test]
    async fn hashcash_solver_cancellation_is_prompt() {
        let token = base64_url_encode(&[0x5Bu8; 48]);
        let challenge = format!("1:0:synthetic-param:{token}");
        let cancel = CancellationToken::new();
        let solver_cancel = cancel.clone();
        let task = tokio::spawn(async move { solve_hashcash(&challenge, &solver_cancel).await });

        tokio::task::yield_now().await;
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("solver cancellation bounded")
            .expect("solver join");
        assert!(
            matches!(result, Err(Error::Cancelled)),
            "unexpected solver result: {result:?}"
        );
    }

    #[tokio::test]
    async fn get_stream_collects_body_and_rejects_bad_urls_and_cancellation() {
        let body: Vec<u8> = (0..70_000u32).map(|index| (index % 251) as u8).collect();
        let response = http_response(
            "200 OK",
            &[("Content-Type", "application/octet-stream")],
            &body,
        );
        let (addr, server) = spawn_single_server(response).await;
        let transport =
            HttpTransport::with_client(options_for(addr), test_client()).expect("transport");
        let cancel = CancellationToken::new();
        let url = format!("http://{addr}/dl/body?part=1");
        let mut stream = transport.get_stream(&url, &cancel).await.expect("stream");
        let mut collected = Vec::new();
        while let Some(chunk) = stream.next_chunk(&cancel).await.expect("chunk") {
            assert!(!chunk.is_empty());
            collected.extend_from_slice(&chunk);
        }
        assert_eq!(collected, body);

        let request = server.await.expect("server task");
        assert_eq!(request.method, "GET");
        assert_eq!(request.target, "/dl/body?part=1");
        assert!(request.body.is_empty());
        assert!(request.header("sid").is_none());

        for bad in [
            "not a url",
            "file:///synthetic/path",
            "http://",
            "http://:80/",
        ] {
            let error = transport
                .get_stream(bad, &cancel)
                .await
                .err()
                .expect("invalid URL must fail");
            assert!(
                matches!(
                    error,
                    Error::Transport {
                        kind: TransportErrorKind::Request,
                        detail
                    } if detail == "invalid download URL"
                ),
                "unexpected error for {bad}: {error:?}"
            );
        }

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let never_url = format!("http://{addr}/dl/never");
        let error = transport
            .get_stream(&never_url, &cancelled)
            .await
            .err()
            .expect("pre-cancelled stream must fail");
        assert!(matches!(error, Error::Cancelled));
    }

    #[tokio::test]
    async fn get_stream_status_errors_are_sanitized() {
        let response = http_response(
            "404 Not Found",
            &[("X-Response-Secret", "HEADER_MARKER_GET")],
            b"BODY_MARKER_GET",
        );
        let (addr, server) = spawn_single_server(response).await;
        let transport =
            HttpTransport::with_client(options_for(addr), test_client()).expect("transport");
        let url = format!("http://{addr}/dl/missing?credential=URL_MARKER_GET");
        let error = transport
            .get_stream(&url, &CancellationToken::new())
            .await
            .err()
            .expect("status error");
        let _request = server.await.expect("server task");
        match &error {
            Error::Transport {
                kind: TransportErrorKind::HttpStatus(404),
                detail,
            } => assert_eq!(*detail, "unexpected HTTP status"),
            other => panic!("unexpected error: {other:?}"),
        }
        for text in [error.to_string(), format!("{error:?}")] {
            for marker in [
                "127.0.0.1",
                "URL_MARKER_GET",
                "HEADER_MARKER_GET",
                "BODY_MARKER_GET",
                "/dl/missing",
            ] {
                assert!(!text.contains(marker), "error leaked {marker}: {text}");
            }
        }
    }

    #[tokio::test]
    async fn get_stream_read_timeout_returns_timeout_kind() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let request = read_request(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\npartial",
                )
                .await
                .expect("write partial response");
            stream.flush().await.expect("flush partial response");
            let _ = release_rx.await;
            drop(stream);
            request
        });
        let options = ClientOptions {
            request_timeout_ms: 300,
            ..options_for(addr)
        };
        let transport = HttpTransport::with_client(options, test_client()).expect("transport");
        let cancel = CancellationToken::new();
        let url = format!("http://{addr}/dl/timeout");
        let mut stream = transport.get_stream(&url, &cancel).await.expect("stream");
        let error = loop {
            match stream.next_chunk(&cancel).await {
                Ok(Some(_)) => continue,
                Ok(None) => panic!("unexpected end of stream"),
                Err(error) => break error,
            }
        };
        match error {
            Error::Transport {
                kind: TransportErrorKind::Timeout,
                detail,
            } => assert_eq!(detail, "response read timed out"),
            other => panic!("unexpected error: {other:?}"),
        }

        let _ = release_tx.send(());
        let request = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server bounded")
            .expect("server task");
        assert_eq!(request.method, "GET");
    }

    #[tokio::test]
    async fn post_raw_sends_octet_stream_body_without_query() {
        let response = http_response(
            "200 OK",
            &[("Content-Type", "text/plain")],
            b"completion-handle",
        );
        let (addr, server) = spawn_single_server(response).await;
        let transport =
            HttpTransport::with_client(options_for(addr), test_client()).expect("transport");
        let body = Bytes::from(vec![0u8, 1, 2, 0xff, 0x80, 0x7f]);
        let url = format!("http://{addr}/upload/session/131072");

        let response = transport
            .post_raw(&url, body.clone(), &CancellationToken::new())
            .await
            .expect("raw POST succeeds");
        assert_eq!(response.as_ref(), b"completion-handle");

        let request = server.await.expect("server task");
        assert_eq!(request.method, "POST");
        assert_eq!(request.target, "/upload/session/131072");
        assert_eq!(
            request.header("content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(request.body, body.as_ref());
        assert!(request.query_pairs().is_empty());
    }

    #[tokio::test]
    async fn post_raw_rejects_invalid_urls_before_network() {
        let transport = HttpTransport::with_client(
            options_for("127.0.0.1:9".parse().expect("loopback address")),
            test_client(),
        )
        .expect("transport");
        let cancel = CancellationToken::new();
        for url in [
            "ftp://example.invalid/upload?marker=URL_MARKER_RAW",
            "not a url URL_MARKER_RAW",
            "/relative/upload?URL_MARKER_RAW",
            "mailto:user@example.invalid",
            "//example.invalid/upload",
        ] {
            let error = transport
                .post_raw(url, Bytes::new(), &cancel)
                .await
                .expect_err("invalid URL must fail");
            match &error {
                Error::Transport {
                    kind: TransportErrorKind::Request,
                    detail,
                } => assert_eq!(*detail, "invalid upload URL"),
                other => panic!("unexpected error: {other:?}"),
            }
            for text in [error.to_string(), format!("{error:?}")] {
                assert!(!text.contains("URL_MARKER_RAW"));
                assert!(!text.contains("example.invalid"));
                assert!(!text.contains("relative"));
            }
        }

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let error = transport
            .post_raw("http://127.0.0.1:9/upload", Bytes::new(), &cancelled)
            .await
            .expect_err("pre-cancelled");
        assert!(matches!(error, Error::Cancelled));
    }

    #[tokio::test]
    async fn post_raw_status_errors_are_sanitized() {
        let response = http_response(
            "404 Not Found",
            &[("X-Response-Marker", "HEADER_MARKER_POST")],
            b"BODY_MARKER_POST",
        );
        let (addr, server) = spawn_single_server(response).await;
        let transport =
            HttpTransport::with_client(options_for(addr), test_client()).expect("transport");
        let url = format!("http://{addr}/upload/URL_MARKER_POST?cred=QUERY_MARKER_POST");
        let error = transport
            .post_raw(
                &url,
                Bytes::from_static(b"ciphertext"),
                &CancellationToken::new(),
            )
            .await
            .expect_err("status error");
        let _request = server.await.expect("server task");
        match &error {
            Error::Transport {
                kind: TransportErrorKind::HttpStatus(404),
                detail,
            } => assert_eq!(*detail, "unexpected HTTP status"),
            other => panic!("unexpected error: {other:?}"),
        }
        for text in [error.to_string(), format!("{error:?}")] {
            for marker in [
                "127.0.0.1",
                "URL_MARKER_POST",
                "QUERY_MARKER_POST",
                "HEADER_MARKER_POST",
                "BODY_MARKER_POST",
                "/upload",
            ] {
                assert!(!text.contains(marker), "error leaked {marker}: {text}");
            }
        }
    }

    #[tokio::test]
    async fn post_raw_request_timeout_returns_timeout_kind() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let request = read_request(&mut stream).await;
            let _ = release_rx.await;
            drop(stream);
            request
        });
        let options = ClientOptions {
            request_timeout_ms: 300,
            ..options_for(addr)
        };
        let transport = HttpTransport::with_client(options, test_client()).expect("transport");
        let url = format!("http://{addr}/upload/slow");
        let error = transport
            .post_raw(&url, Bytes::from_static(b"pack"), &CancellationToken::new())
            .await
            .expect_err("timed out");
        match error {
            Error::Transport {
                kind: TransportErrorKind::Timeout,
                detail,
            } => assert_eq!(detail, "request timed out"),
            other => panic!("unexpected error: {other:?}"),
        }

        let _ = release_tx.send(());
        let request = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server bounded")
            .expect("server task");
        assert_eq!(request.method, "POST");
        assert_eq!(request.body, b"pack");
    }

    #[tokio::test]
    async fn post_raw_in_flight_cancellation_returns_cancelled() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let (seen_tx, seen_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let request = read_request(&mut stream).await;
            let _ = seen_tx.send(());
            let _ = release_rx.await;
            drop(stream);
            request
        });
        let transport =
            HttpTransport::with_client(options_for(addr), test_client()).expect("transport");
        let cancel = CancellationToken::new();
        let url = format!("http://{addr}/upload/cancel");
        let post = transport.post_raw(&url, Bytes::from_static(b"pack"), &cancel);
        let canceller = async {
            seen_rx.await.expect("request observed");
            cancel.cancel();
            let _ = release_tx.send(());
        };
        let (result, ()) = tokio::join!(post, canceller);
        assert!(matches!(result, Err(Error::Cancelled)));
        let request = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server bounded")
            .expect("server task");
        assert_eq!(request.method, "POST");
    }
}
