//! Single-attempt HTTP transport for the MEGA API.
//!
//! Retries, backoff and hashcash solving are layered on top of [`HttpTransport`]
//! by later transport tasks. This module only performs one request attempt and
//! maps transport failures to sanitized [`Error`] values.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use reqwest::header::CONTENT_TYPE;
use reqwest::{Client, Url};
use tokio_util::sync::CancellationToken;

use crate::error::{api_code, Error, TransportErrorKind};
use crate::options::ClientOptions;
use crate::protocol::{decode_response, encode_request, ApiRequest};
use crate::transport::retry::{classify_http, HttpOutcome};

/// HTTP transport that performs one MEGA API request attempt.
///
/// Sequence ids start at `0` and increment for every request that begins
/// execution; a pre-cancelled call returns before allocating one. The transport
/// stores no session state: callers pass the optional session id and
/// per-request query arguments to [`HttpTransport::execute`].
#[derive(Debug)]
pub struct HttpTransport {
    client: Client,
    base_url: Url,
    application_key: String,
    request_timeout: Duration,
    next_id: AtomicU32,
}

impl HttpTransport {
    /// Builds a transport from [`ClientOptions`].
    ///
    /// The inner `reqwest` client is configured with the request and connect
    /// timeouts from `options`, with each clamped to at least one millisecond.
    /// Redirects are not followed so that every non-2xx status reaches the
    /// status classifier unchanged.
    pub fn new(options: ClientOptions) -> Result<Self, Error> {
        let request_timeout = Duration::from_millis(options.request_timeout_ms.max(1));
        let connect_timeout = Duration::from_millis(options.connect_timeout_ms.max(1));
        let client = Client::builder()
            .timeout(request_timeout)
            .connect_timeout(connect_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| {
                Error::transport(TransportErrorKind::Request, "failed to build HTTP client")
            })?;
        let base_url = Url::parse(&options.api_base_url)
            .map_err(|_| Error::InvalidInput("invalid API base URL".to_owned()))?;
        Ok(Self {
            client,
            base_url,
            application_key: options.application_key,
            request_timeout,
            next_id: AtomicU32::new(0),
        })
    }

    /// Builds a transport around an injected `reqwest` client.
    ///
    /// The base URL, application key and request timeout are taken from
    /// `options`; the supplied client is used unchanged.
    pub fn with_client(options: ClientOptions, client: Client) -> Result<Self, Error> {
        let request_timeout = Duration::from_millis(options.request_timeout_ms.max(1));
        let base_url = Url::parse(&options.api_base_url)
            .map_err(|_| Error::InvalidInput("invalid API base URL".to_owned()))?;
        Ok(Self {
            client,
            base_url,
            application_key: options.application_key,
            request_timeout,
            next_id: AtomicU32::new(0),
        })
    }

    /// Executes one MEGA API request attempt.
    ///
    /// No retries and no hashcash solving are performed. The request body is
    /// encoded with [`encode_request`] and responses are decoded with
    /// [`decode_response`]. HTTP 500 with reason `Server Too Busy` maps to the
    /// synthetic API error `-3`, HTTP 402 with a non-empty `X-Hashcash` header
    /// maps to `-27`, and every other non-2xx status becomes a sanitized
    /// [`Error::Transport`].
    ///
    /// A pre-cancelled token returns [`Error::Cancelled`] before a sequence id
    /// is allocated. Cancellation is also observed while connecting, sending
    /// and reading the response. The request is bounded by
    /// [`ClientOptions::request_timeout_ms`] and failures never expose the URL,
    /// query string, headers or response body.
    pub async fn execute(
        &self,
        request: &ApiRequest,
        session_id: Option<&str>,
        query_args: &[(&str, &str)],
        cancel: &CancellationToken,
    ) -> Result<serde_json::Value, Error> {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }

        let body = encode_request(request)?;
        let seq_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut url = self.base_url.clone();
        {
            let mut query_pairs = url.query_pairs_mut();
            query_pairs.append_pair("id", &seq_id.to_string());
            query_pairs.append_pair("ak", &self.application_key);
            if let Some(session_id) = session_id {
                query_pairs.append_pair("sid", session_id);
            }
            for (name, value) in query_args {
                query_pairs.append_pair(name, value);
            }
        }

        let attempt = async {
            let response = self
                .client
                .post(url)
                .header(CONTENT_TYPE, "application/json")
                .body(body)
                .send()
                .await
                .map_err(map_reqwest_error)?;

            let status = response.status();
            let reason = response_reason(&response);
            let hashcash = response
                .headers()
                .get("x-hashcash")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);

            match classify_http(status.as_u16(), &reason, hashcash.as_deref()) {
                HttpOutcome::Success => {
                    let bytes = response.bytes().await.map_err(map_reqwest_error)?;
                    decode_response(&bytes)
                }
                HttpOutcome::Retry => Err(Error::api(api_code::REQUEST_FAILED_RETRY)),
                HttpOutcome::Hashcash(_) => Err(Error::api(api_code::HASHCASH_REQUIRED)),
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;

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
        let transport =
            HttpTransport::with_client(options_for(addr), test_client()).expect("transport");
        let result = transport
            .execute(&ApiRequest::new("t"), None, &[], &CancellationToken::new())
            .await;
        let request = server.await.expect("server task");
        (result, request)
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

        let hashcash = http_response(
            "402 Payment Required",
            &[("X-Hashcash", "1:0:x:token")],
            b"",
        );
        let (result, _) = run_single_response(hashcash).await;
        let error = result.expect_err("hashcash response");
        assert_eq!(error.api_code(), Some(api_code::HASHCASH_REQUIRED));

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
}
