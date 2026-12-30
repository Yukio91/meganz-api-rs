//! Facade construction, crate-root exports and redaction tests.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use meganz_api_rs::util::base64_url_encode;
use meganz_api_rs::{
    api_code, api_code_name, AccountInfo, AuthInfos, ClientOptions, DownloadTarget, Error,
    FileAttribute, FileAttributeType, LogonSessionToken, MegaClient, Node, NodeType, PublicLink,
    PublicLinkKind, PublicNode, SessionInfo, SessionStatus, StorageMetrics, TransportErrorKind,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const RESTORED_SID: &str = "synthetic-facade-sid";
const MASTER_KEY: [u8; 16] = [0x5a; 16];

fn assert_exported<T>() {}

#[test]
fn crate_root_reexports_documented_public_api() {
    assert_exported::<AccountInfo>();
    assert_exported::<AuthInfos>();
    assert_exported::<DownloadTarget<'static>>();
    assert_exported::<FileAttribute>();
    assert_exported::<LogonSessionToken>();
    assert_exported::<Node>();
    assert_exported::<PublicLink>();
    assert_exported::<PublicNode>();
    assert_exported::<SessionInfo>();
    assert_exported::<StorageMetrics>();
    assert_exported::<TransportErrorKind>();

    assert_eq!(api_code_name(api_code::OK), "Ok");
    assert_eq!(
        api_code_name(api_code::HASHCASH_REQUIRED),
        "HashcashRequired"
    );
    assert_eq!(api_code_name(i32::MIN), "UnknownError");
    let error = Error::api(api_code::QUOTA_EXCEEDED);
    assert_eq!(error.api_code(), Some(api_code::QUOTA_EXCEEDED));
    assert_eq!(error.to_string(), "MEGA API error -17 (QuotaExceeded)");

    let attribute = FileAttribute::new(7, FileAttributeType::Preview, "AAAAAAAAAAA");
    assert_eq!(attribute.id(), 7);
    assert_eq!(attribute.file_type(), FileAttributeType::Preview);
    assert_eq!(attribute.handle(), "AAAAAAAAAAA");

    let _ = NodeType::File;
    let _ = PublicLinkKind::Folder;
    assert_eq!(SessionStatus::CURRENT.bits(), 1);
    assert!(SessionStatus::EXPIRED.contains(SessionStatus::EXPIRED));
    let metrics = StorageMetrics::new(10, 2, 1);
    assert_eq!(metrics.bytes(), 10);
    let info = AccountInfo::new(100, 10, BTreeMap::from([("NODE0001".to_owned(), metrics)]));
    assert_eq!(info.total_quota(), 100);
    assert_eq!(info.metrics().get("NODE0001"), Some(&metrics));
}

#[test]
fn mega_client_constructors_validate_options() {
    let client = MegaClient::new(ClientOptions::default()).expect("default client");
    assert!(!client.is_logged_in());
    assert!(matches!(client.recovery_key(), Err(Error::NotLoggedIn)));
    let debug = format!("{client:?}");
    assert!(debug.starts_with("MegaClient"));
    assert!(!debug.contains(RESTORED_SID));

    let invalid = ClientOptions {
        api_base_url: "not a url".to_owned(),
        ..ClientOptions::default()
    };
    let error = MegaClient::new(invalid.clone()).expect_err("invalid base URL");
    assert!(matches!(&error, Error::InvalidInput(message) if message == "invalid API base URL"));
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains("not a url"));
    }

    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("test HTTP client");
    let error = MegaClient::with_http_client(invalid, http).expect_err("invalid base URL");
    assert!(matches!(&error, Error::InvalidInput(message) if message == "invalid API base URL"));
}

#[derive(Debug)]
struct CapturedRequest {
    path: String,
    query: Vec<(String, String)>,
    body: Value,
}

impl CapturedRequest {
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

    async fn requests(self) -> Vec<CapturedRequest> {
        timeout(Duration::from_secs(5), self.handle)
            .await
            .expect("mock server timeout")
            .expect("mock server task")
    }
}

fn http_json(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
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
    let body: Value = serde_json::from_slice(&buffer[body_start..body_start + content_length])
        .expect("JSON request body");
    let request_line = head.lines().next().expect("request line");
    let target = request_line
        .split_whitespace()
        .nth(1)
        .expect("request target");
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_owned(), parse_query(query)),
        None => (target.to_owned(), Vec::new()),
    };
    CapturedRequest { path, query, body }
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (key.to_owned(), value.to_owned())
        })
        .collect()
}

#[tokio::test]
async fn with_http_client_drives_loopback_session_and_redacts_secrets() {
    let server = MockServer::start(vec![http_json(r#"[{}]"#)]).await;
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("test HTTP client");
    let options = ClientOptions {
        application_key: "test-app-key".to_owned(),
        api_base_url: format!("http://{}/cs", server.addr),
        max_attempts: 1,
        retry_delay_ms: 0,
        request_timeout_ms: 5_000,
        connect_timeout_ms: 5_000,
        ..ClientOptions::default()
    };
    let client = MegaClient::with_http_client(options, http).expect("injected client");
    let token = LogonSessionToken::new(RESTORED_SID, MASTER_KEY);
    client
        .login_with_token(&token)
        .expect("restore synthetic session");
    assert!(client.is_logged_in());

    let encoded_key = base64_url_encode(&MASTER_KEY);
    let recovery = client.recovery_key().expect("recovery key");
    assert_eq!(recovery, encoded_key);
    let token_debug = format!("{token:?}");
    let token_display = format!("{token}");
    assert_eq!(token_display, "LogonSessionToken(<redacted>)");
    for text in [format!("{client:?}"), token_debug, token_display] {
        assert!(!text.contains(RESTORED_SID));
        assert!(!text.contains(&encoded_key));
    }

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let error = client
        .logout(&cancelled)
        .await
        .expect_err("pre-cancelled logout");
    assert!(matches!(error, Error::Cancelled));

    let cancel = CancellationToken::new();
    client.logout(&cancel).await.expect("logout through facade");
    assert!(!client.is_logged_in());

    let requests = server.requests().await;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].path, "/cs");
    assert_eq!(requests[0].body[0]["a"], "sml");
    assert_eq!(requests[0].query_param("sid"), Some(RESTORED_SID));
}
