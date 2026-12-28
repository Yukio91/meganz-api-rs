//! Loopback mock tests for account information and session history.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use meganz_api_rs::transport::HttpTransport;
use meganz_api_rs::{ClientOptions, Error, LogonSessionToken, MegaClient};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const RESTORED_SID: &str = "synthetic-restored-sid";

fn restored_client(server: &MockServer) -> MegaClient {
    let client = server.client();
    client
        .login_with_token(&LogonSessionToken::new(RESTORED_SID, [0x33; 16]))
        .expect("restore synthetic session");
    client
}

fn http_json(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

#[derive(Debug)]
struct CapturedRequest {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    body: Value,
}

impl CapturedRequest {
    fn action(&self) -> &str {
        self.body[0]["a"].as_str().expect("request action")
    }

    fn query_param(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

struct MockServer {
    addr: SocketAddr,
    handle: JoinHandle<Vec<CapturedRequest>>,
}

impl MockServer {
    async fn start(responses: Vec<Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let handle = tokio::spawn(async move {
            let mut captured = Vec::with_capacity(responses.len());
            for response in responses {
                let (mut stream, _) = listener.accept().await.expect("accept request");
                let request = read_request(&mut stream).await;
                captured.push(request);
                stream.write_all(&response).await.expect("write response");
                let _ = stream.shutdown().await;
            }
            captured
        });
        Self { addr, handle }
    }

    fn client(&self) -> MegaClient {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("test HTTP client");
        let options = ClientOptions {
            application_key: "test-app-key".to_owned(),
            api_base_url: format!("http://{}/cs", self.addr),
            max_attempts: 1,
            retry_delay_ms: 0,
            request_timeout_ms: 5000,
            connect_timeout_ms: 5000,
            ..ClientOptions::default()
        };
        let transport = HttpTransport::with_client(options, http).expect("test transport");
        MegaClient::with_transport(transport)
    }

    async fn requests(self) -> Vec<CapturedRequest> {
        timeout(Duration::from_secs(5), self.handle)
            .await
            .expect("mock server timeout")
            .expect("mock server task")
    }
}

async fn read_request(stream: &mut TcpStream) -> CapturedRequest {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let read = stream.read(&mut chunk).await.expect("read request headers");
        assert!(read > 0, "connection closed before headers");
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position;
        }
    };
    let head = String::from_utf8(buffer[..header_end].to_vec()).expect("UTF-8 request head");
    let mut content_length = 0usize;
    for line in head.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().expect("content length");
            }
        }
    }
    let body_start = header_end + 4;
    while buffer.len() < body_start + content_length {
        let read = stream.read(&mut chunk).await.expect("read request body");
        assert!(read > 0, "connection closed before body");
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body_bytes = &buffer[body_start..body_start + content_length];
    let body: Value = serde_json::from_slice(body_bytes).expect("JSON request body");
    let request_line = head.lines().next().expect("request line");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().expect("method").to_owned();
    let target = parts.next().expect("target");
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_owned(), parse_query(query)),
        None => (target.to_owned(), Vec::new()),
    };
    CapturedRequest {
        method,
        path,
        query,
        body,
    }
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(key), percent_decode(value))
        })
        .collect()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let decoded = std::str::from_utf8(&bytes[index + 1..index + 3])
                    .ok()
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok());
                if let Some(byte) = decoded {
                    out.push(byte);
                    index += 3;
                } else {
                    out.push(bytes[index]);
                    index += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn account_info_fetches_quota_and_metrics() {
    let server = MockServer::start(vec![
        http_json(
            r#"[{"mstrg":1000000,"cstrg":250000,"cstrgn":{"nodeA":[100,2,1],"nodeB":[50,0,1]}}]"#,
        ),
        http_json(r#"[{"mstrg":2000000,"cstrg":0,"cstrgn":{}}]"#),
    ])
    .await;
    let client = restored_client(&server);
    let cancel = CancellationToken::new();

    let info = client.account_info(&cancel).await.expect("account info");
    assert_eq!(info.total_quota(), 1_000_000);
    assert_eq!(info.used_quota(), 250_000);
    assert_eq!(info.metrics().len(), 2);
    let node_a = info.metrics().get("nodeA").expect("nodeA metrics");
    assert_eq!(node_a.bytes(), 100);
    assert_eq!(node_a.files(), 2);
    assert_eq!(node_a.folders(), 1);
    let node_b = info.metrics().get("nodeB").expect("nodeB metrics");
    assert_eq!(node_b.bytes(), 50);
    assert_eq!(node_b.files(), 0);
    assert_eq!(node_b.folders(), 1);

    let empty = client
        .account_info(&cancel)
        .await
        .expect("account info with empty metrics");
    assert_eq!(empty.total_quota(), 2_000_000);
    assert_eq!(empty.used_quota(), 0);
    assert!(empty.metrics().is_empty());

    let requests = server.requests().await;
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/cs");
        assert_eq!(request.action(), "uq");
        assert_eq!(request.body[0]["strg"].as_i64(), Some(1));
        assert_eq!(request.body[0]["xfer"].as_i64(), Some(0));
        assert_eq!(request.body[0]["pro"].as_i64(), Some(0));
        assert_eq!(request.query_param("sid"), Some(RESTORED_SID));
    }
}

#[tokio::test]
async fn account_info_errors_preserve_api_codes_and_hide_payloads() {
    let leak = "synthetic-account-raw-marker";
    let malformed_metrics = format!(
        r#"[{{"mstrg":1,"cstrg":1,"cstrgn":{{"nodeA":["{}",2]}}}}]"#,
        leak
    );
    let server = MockServer::start(vec![
        http_json("[-4]"),
        http_json(r#"[{"cstrg":1,"cstrgn":{}}]"#),
        http_json(&malformed_metrics),
        http_json("[[1,2,3]]"),
        http_json(r#"[{"mstrg":"1000000","cstrg":1,"cstrgn":{}}]"#),
    ])
    .await;
    let client = restored_client(&server);
    let cancel = CancellationToken::new();

    let error = client
        .account_info(&cancel)
        .await
        .expect_err("api error must fail");
    assert!(matches!(error, Error::Api { code: -4, .. }));
    assert_eq!(error.api_code(), Some(-4));

    let missing_field = client
        .account_info(&cancel)
        .await
        .expect_err("missing quota field must fail");
    assert!(matches!(missing_field, Error::UnexpectedResponse(_)));

    let bad_metrics = client
        .account_info(&cancel)
        .await
        .expect_err("bad metrics must fail");
    assert!(matches!(bad_metrics, Error::UnexpectedResponse(_)));
    let rendered = format!("{bad_metrics} {bad_metrics:?}");
    assert!(!rendered.contains(leak));

    let non_object = client
        .account_info(&cancel)
        .await
        .expect_err("non-object payload must fail");
    assert!(matches!(non_object, Error::UnexpectedResponse(_)));

    let wrong_quota_type = client
        .account_info(&cancel)
        .await
        .expect_err("wrong quota type must fail");
    assert!(matches!(wrong_quota_type, Error::UnexpectedResponse(_)));

    let requests = server.requests().await;
    assert_eq!(requests.len(), 5);
    for request in &requests {
        assert_eq!(request.action(), "uq");
        assert_eq!(request.query_param("sid"), Some(RESTORED_SID));
    }
}

#[tokio::test]
async fn session_history_parses_rows_status_flags_and_redacts() {
    let body = concat!(
        "[[[1700000000,1700000100,\"client-a\",\"192.0.2.10\",\"US\",1,\"synthetic-history-secret-one\",1],",
        "[1700000200,1700000300,\"client-b\",\"2001:db8::1\",\"DE\",0,\"synthetic-history-secret-two\",1],",
        "[1700000400,1700000500,\"client-c\",\"198.51.100.7\",\"FR\",1,\"synthetic-history-secret-three\",0],",
        "[1700000600,1700000700,\"client-d\",\"203.0.113.9\",\"JP\",0,\"synthetic-history-secret-four\",0]]]"
    );
    let server = MockServer::start(vec![http_json(body), http_json("[[]]")]).await;
    let client = restored_client(&server);
    let cancel = CancellationToken::new();

    let sessions = client
        .session_history(&cancel)
        .await
        .expect("session history");
    assert_eq!(sessions.len(), 4);

    let first = &sessions[0];
    assert_eq!(first.login_time(), 1_700_000_000);
    assert_eq!(first.last_seen(), 1_700_000_100);
    assert_eq!(first.client(), "client-a");
    assert_eq!(first.ip(), "192.0.2.10".parse::<IpAddr>().expect("IPv4"));
    assert_eq!(first.country(), "US");
    assert_eq!(first.status().bits(), 3);
    assert!(first.status().is_current());
    assert!(first.status().is_active());
    assert!(!first.status().is_expired());
    assert_eq!(first.session_id(), "synthetic-history-secret-one");

    let second = &sessions[1];
    assert_eq!(second.login_time(), 1_700_000_200);
    assert_eq!(second.last_seen(), 1_700_000_300);
    assert_eq!(second.client(), "client-b");
    assert_eq!(second.ip(), "2001:db8::1".parse::<IpAddr>().expect("IPv6"));
    assert_eq!(second.country(), "DE");
    assert_eq!(second.status().bits(), 2);
    assert!(!second.status().is_current());
    assert!(second.status().is_active());
    assert!(!second.status().is_expired());

    let third = &sessions[2];
    assert_eq!(third.status().bits(), 1);
    assert!(third.status().is_current());
    assert!(!third.status().is_active());
    assert!(!third.status().is_expired());

    let fourth = &sessions[3];
    assert_eq!(fourth.status().bits(), 4);
    assert!(!fourth.status().is_current());
    assert!(!fourth.status().is_active());
    assert!(fourth.status().is_expired());

    for session in &sessions {
        let debug = format!("{session:?}");
        assert!(debug.contains("session_id: \"<redacted>\""));
        assert!(!debug.contains("synthetic-history-secret"));
    }
    let first_debug = format!("{:?}", sessions[0]);
    assert!(first_debug.contains("client-a"));
    assert!(first_debug.contains("192.0.2.10"));
    assert!(first_debug.contains("US"));

    let empty = client
        .session_history(&cancel)
        .await
        .expect("empty session history");
    assert!(empty.is_empty());

    let requests = server.requests().await;
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/cs");
        assert_eq!(request.action(), "usl");
        assert_eq!(request.body[0]["x"].as_i64(), Some(1));
        assert_eq!(request.query_param("sid"), Some(RESTORED_SID));
    }
}

#[tokio::test]
async fn session_history_malformed_rows_return_unexpected_response() {
    let malformed: Vec<(&str, &str)> = vec![
        (
            r#"[[[1700000000,1700000100,"client-a","192.0.2.10","US",1,"synthetic-marker-missing"]]]"#,
            "synthetic-marker-missing",
        ),
        (
            r#"[[[1700000000,1700000100,"client-a","192.0.2.10","US",1,"synthetic-marker-extra",1,2]]]"#,
            "synthetic-marker-extra",
        ),
        (
            r#"[[["synthetic-marker-ts",1700000100,"client-a","192.0.2.10","US",1,"sid-ok",1]]]"#,
            "synthetic-marker-ts",
        ),
        (
            r#"[[[1700000000,1700000100,12345,"192.0.2.10","US",1,"synthetic-marker-client",1]]]"#,
            "synthetic-marker-client",
        ),
        (
            r#"[[[1700000000,1700000100,"client-a","not-an-ip","US",1,"synthetic-marker-ip",1]]]"#,
            "synthetic-marker-ip",
        ),
        (
            r#"[[{"session_id":"synthetic-marker-object"}]]"#,
            "synthetic-marker-object",
        ),
        (
            r#"[{"session_id":"synthetic-marker-root"}]"#,
            "synthetic-marker-root",
        ),
    ];
    let mut responses: Vec<Vec<u8>> = malformed.iter().map(|(body, _)| http_json(body)).collect();
    responses.push(http_json("[-15]"));
    let server = MockServer::start(responses).await;
    let client = restored_client(&server);
    let cancel = CancellationToken::new();

    for (body, marker) in &malformed {
        let error = client
            .session_history(&cancel)
            .await
            .expect_err("malformed history must fail");
        assert!(
            matches!(error, Error::UnexpectedResponse(_)),
            "unexpected error for row: {error:?} ({body})"
        );
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains("synthetic-marker"));
        assert!(!rendered.contains(marker));
        assert!(!rendered.contains("not-an-ip"));
    }

    let api_error = client
        .session_history(&cancel)
        .await
        .expect_err("api error must fail");
    assert!(matches!(api_error, Error::Api { code: -15, .. }));
    assert_eq!(api_error.api_code(), Some(-15));
    assert!(!format!("{api_error} {api_error:?}").contains("synthetic-marker"));

    let requests = server.requests().await;
    assert_eq!(requests.len(), 8);
    for request in &requests {
        assert_eq!(request.action(), "usl");
        assert_eq!(request.body[0]["x"].as_i64(), Some(1));
        assert_eq!(request.query_param("sid"), Some(RESTORED_SID));
    }
}

#[tokio::test]
async fn account_queries_require_session_and_honor_cancellation() {
    let server = MockServer::start(vec![]).await;
    let client = server.client();
    let cancel = CancellationToken::new();

    assert!(matches!(
        client.account_info(&cancel).await,
        Err(Error::NotLoggedIn)
    ));
    assert!(matches!(
        client.session_history(&cancel).await,
        Err(Error::NotLoggedIn)
    ));

    client
        .login_with_token(&LogonSessionToken::new(RESTORED_SID, [0x33; 16]))
        .expect("restore synthetic session");
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        client.account_info(&cancelled).await,
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        client.session_history(&cancelled).await,
        Err(Error::Cancelled)
    ));

    assert!(server.requests().await.is_empty());
}
