//! Loopback mock tests for session lifecycle and credential derivation.

use std::net::SocketAddr;
use std::time::Duration;

use meganz_api_rs::util::{base64_decode, base64_url_encode};
use meganz_api_rs::{AuthInfos, ClientOptions, Error, LogonSessionToken, MegaClient};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const EMAIL: &str = "username@example.com";
const PASSWORD: &str = "password";
const MASTER_KEY: [u8; 16] = [0x24; 16];
const SESSION_PAYLOAD: [u8; 43] = [0x5a; 43];
// Fixed synthetic v1 vector matching the crypto unit probe: prepare_key_v1
// and generate_hash_v1 for EMAIL/PASSWORD.
const V1_KEY: &str = "ZAM5cl5uvROiXwBSEp98sQ";
const V1_HASH: &str = "ObELy57HULI";
// Fixed synthetic v2 vector computed independently with PBKDF2-HMAC-SHA512
// (100000 iterations, 32 bytes): the first 16 bytes form the password key and
// the next 16 bytes are base64url-encoded as the login hash.
const V2_KEY: &str = "oq0FiNTAKOI6JjcGB9gzPQ";
const V2_HASH: &str = "XAQiuRVLWx4Ao6pCiNZUOA";
const V2_SALT: &[u8] = b"synthetic-salt";

fn fixed_key(encoded: &str) -> [u8; 16] {
    let bytes = base64_decode(encoded).expect("decode fixed synthetic key");
    let mut key = [0u8; 16];
    key.copy_from_slice(&bytes);
    key
}

fn encrypt_key(data: &[u8], key: &[u8]) -> Result<Vec<u8>, &'static str> {
    use aes::cipher::generic_array::GenericArray;
    use aes::cipher::{BlockEncrypt, KeyInit};

    if data.len() % 16 != 0 || key.len() != 16 {
        return Err("invalid synthetic AES input");
    }
    let cipher = aes::Aes128::new_from_slice(key).map_err(|_| "invalid synthetic AES key")?;
    let mut output = data.to_vec();
    for chunk in output.as_chunks_mut::<16>().0.iter_mut() {
        cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
    }
    Ok(output)
}

fn mpi_bytes(data: &[u8]) -> Vec<u8> {
    let Some(first_nonzero) = data.iter().position(|&byte| byte != 0) else {
        return vec![0, 0];
    };
    let leading = data[first_nonzero];
    let bits = (data.len() - first_nonzero - 1) * 8 + (8 - leading.leading_zeros() as usize);
    let mut out = (bits as u16).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

fn session_id() -> String {
    base64_url_encode(&SESSION_PAYLOAD)
}

fn recovery_key(master_key: &[u8; 16]) -> String {
    base64_url_encode(master_key)
}

fn encrypted_private_key(master_key: &[u8; 16]) -> String {
    // Synthetic RSA components with d = 1: decrypting the ciphertext returns
    // it unchanged when it is smaller than p * q, which is enough to exercise
    // the login decryption pipeline without real primes.
    let mut blob = Vec::new();
    blob.extend_from_slice(&mpi_bytes(&[0x01; 32]));
    blob.extend_from_slice(&mpi_bytes(&[0x01; 32]));
    blob.extend_from_slice(&mpi_bytes(&[0x01]));
    blob.extend_from_slice(&mpi_bytes(&[0x01]));
    let remainder = blob.len() % 16;
    if remainder != 0 {
        blob.resize(blob.len() + (16 - remainder), 0);
    }
    let encrypted = encrypt_key(&blob, master_key).expect("encrypt synthetic private key");
    base64_url_encode(&encrypted)
}

fn encrypted_session_id() -> String {
    base64_url_encode(&mpi_bytes(&SESSION_PAYLOAD))
}

fn login_response_body(password_key: &[u8; 16]) -> String {
    let encrypted_master_key =
        encrypt_key(&MASTER_KEY, password_key).expect("encrypt synthetic master key");
    format!(
        r#"[{{"k":"{}","privk":"{}","csid":"{}"}}]"#,
        base64_url_encode(&encrypted_master_key),
        encrypted_private_key(&MASTER_KEY),
        encrypted_session_id()
    )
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

    fn field(&self, name: &str) -> Option<&str> {
        self.body[0].get(name).and_then(Value::as_str)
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
        MegaClient::with_http_client(options, http).expect("test client")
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
async fn v1_login_flow_and_authenticated_logout() {
    let password_key = fixed_key(V1_KEY);
    let server = MockServer::start(vec![
        http_json(r#"[{"v":1}]"#),
        http_json(&login_response_body(&password_key)),
        http_json(r#"[{}]"#),
    ])
    .await;
    let client = server.client();
    let cancel = CancellationToken::new();

    let token = client.login(EMAIL, PASSWORD, &cancel).await.expect("login");
    let expected_session = session_id();
    let expected_recovery = recovery_key(&MASTER_KEY);
    assert!(client.is_logged_in());
    assert_eq!(
        client.recovery_key().expect("recovery key"),
        expected_recovery
    );

    let client_debug = format!("{client:?}");
    assert!(!client_debug.contains(&expected_session));
    assert!(!client_debug.contains(&expected_recovery));
    let token_debug = format!("{token:?}");
    let token_display = format!("{token}");
    assert!(!token_debug.contains(&expected_session));
    assert!(!token_debug.contains(&expected_recovery));
    assert!(!token_display.contains(&expected_session));
    assert_eq!(token_display, "LogonSessionToken(<redacted>)");
    drop(token);

    assert!(matches!(
        client.login(EMAIL, PASSWORD, &cancel).await,
        Err(Error::AlreadyLoggedIn)
    ));

    client.logout(&cancel).await.expect("logout");
    assert!(!client.is_logged_in());
    assert!(matches!(client.recovery_key(), Err(Error::NotLoggedIn)));
    assert!(matches!(
        client.logout(&cancel).await,
        Err(Error::NotLoggedIn)
    ));

    let requests = server.requests().await;
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].path, "/cs");
    assert_eq!(requests[0].action(), "us0");
    assert_eq!(requests[0].field("user"), Some(EMAIL));
    assert_eq!(requests[0].query_param("sid"), None);
    assert_eq!(requests[1].action(), "us");
    assert_eq!(requests[1].field("user"), Some(EMAIL));
    assert_eq!(requests[1].field("uh"), Some(V1_HASH));
    assert_eq!(requests[1].field("mfa"), None);
    assert_eq!(requests[1].query_param("sid"), None);
    assert_eq!(requests[2].action(), "sml");
    assert_eq!(
        requests[2].query_param("sid"),
        Some(expected_session.as_str())
    );
}

#[tokio::test]
async fn v2_login_flow_sends_pbkdf2_hash() {
    let password_key = fixed_key(V2_KEY);
    let prelogin = format!(r#"[{{"v":2,"s":"{}"}}]"#, base64_url_encode(V2_SALT));
    let server = MockServer::start(vec![
        http_json(&prelogin),
        http_json(&login_response_body(&password_key)),
    ])
    .await;
    let client = server.client();
    let cancel = CancellationToken::new();

    let token = client.login(EMAIL, PASSWORD, &cancel).await.expect("login");
    assert!(client.is_logged_in());
    assert_eq!(
        client.recovery_key().expect("recovery key"),
        recovery_key(&MASTER_KEY)
    );
    drop(token);

    let requests = server.requests().await;
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].action(), "us0");
    assert_eq!(requests[1].action(), "us");
    assert_eq!(requests[1].field("uh"), Some(V2_HASH));
    assert_eq!(requests[1].field("mfa"), None);
}

#[tokio::test]
async fn mfa_login_sends_one_time_code() {
    let password_key = fixed_key(V1_KEY);
    let server = MockServer::start(vec![
        http_json(r#"[{"v":1}]"#),
        http_json(&login_response_body(&password_key)),
    ])
    .await;
    let client = server.client();
    let cancel = CancellationToken::new();

    let token = client
        .login_with_mfa(EMAIL, PASSWORD, "123456", &cancel)
        .await
        .expect("mfa login");
    assert!(client.is_logged_in());
    drop(token);

    let requests = server.requests().await;
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].action(), "us");
    assert_eq!(requests[1].field("mfa"), Some("123456"));
}

#[tokio::test]
async fn login_api_errors_are_preserved_and_do_not_commit_state() {
    let server = MockServer::start(vec![
        http_json(r#"[{"v":1}]"#),
        http_json("[-26]"),
        http_json(r#"[{"v":1}]"#),
        http_json("[-16]"),
    ])
    .await;
    let client = server.client();
    let cancel = CancellationToken::new();

    let error = client
        .login(EMAIL, PASSWORD, &cancel)
        .await
        .expect_err("missing MFA must fail");
    assert!(matches!(error, Error::Api { code: -26, .. }));
    assert!(!client.is_logged_in());
    assert!(matches!(client.recovery_key(), Err(Error::NotLoggedIn)));
    assert!(!format!("{error:?}").contains(PASSWORD));
    assert!(!error.to_string().contains(EMAIL));

    let error = client
        .login_with_mfa(EMAIL, PASSWORD, "123456", &cancel)
        .await
        .expect_err("wrong credentials must fail");
    assert!(matches!(error, Error::Api { code: -16, .. }));
    assert!(!client.is_logged_in());

    let requests = server.requests().await;
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[1].action(), "us");
    assert_eq!(requests[1].field("mfa"), None);
    assert_eq!(requests[3].action(), "us");
    assert_eq!(requests[3].field("mfa"), Some("123456"));
    assert_eq!(requests[3].field("uh"), Some(V1_HASH));
}

#[tokio::test]
async fn auth_infos_derivation_and_unsupported_versions() {
    let password_key = fixed_key(V2_KEY);
    let v2_prelogin = format!(r#"[{{"v":2,"s":"{}"}}]"#, base64_url_encode(V2_SALT));
    let server = MockServer::start(vec![
        http_json(r#"[{"v":1}]"#),
        http_json(&v2_prelogin),
        http_json(r#"[{"v":3}]"#),
        http_json(r#"[{"v":2}]"#),
    ])
    .await;
    let client = server.client();
    let cancel = CancellationToken::new();

    let v1 = client
        .auth_infos(EMAIL, PASSWORD, None, &cancel)
        .await
        .expect("v1 auth infos");
    assert_eq!(v1.email(), EMAIL);
    assert!(!v1.has_mfa());
    assert!(!format!("{v1:?}").contains(V1_HASH));
    assert!(!format!("{v1:?}").contains(V1_KEY));
    assert_eq!(format!("{v1}"), "AuthInfos(<redacted>)");

    let v2 = client
        .auth_infos(EMAIL, PASSWORD, Some("123456"), &cancel)
        .await
        .expect("v2 auth infos");
    assert_eq!(v2.email(), EMAIL);
    assert!(v2.has_mfa());
    let v2_debug = format!("{v2:?}");
    assert!(!v2_debug.contains(V2_HASH));
    assert!(!v2_debug.contains(V2_KEY));
    assert!(!v2_debug.contains("123456"));
    assert_eq!(format!("{v2}"), "AuthInfos(<redacted>)");

    assert!(matches!(
        client.auth_infos(EMAIL, PASSWORD, None, &cancel).await,
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        client.auth_infos(EMAIL, PASSWORD, None, &cancel).await,
        Err(Error::Unsupported(_))
    ));
    assert!(!client.is_logged_in());
    drop(v1);

    let requests = server.requests().await;
    assert_eq!(requests.len(), 4);
    for request in &requests {
        assert_eq!(request.action(), "us0");
        assert_eq!(request.field("user"), Some(EMAIL));
        assert_eq!(request.query_param("sid"), None);
    }

    // The returned v2 AuthInfos must decrypt a login response built from the
    // independently derived v2 password key.
    let login_server =
        MockServer::start(vec![http_json(&login_response_body(&password_key))]).await;
    let login_client = login_server.client();
    let token = login_client
        .login_with_auth(&v2, &cancel)
        .await
        .expect("login with derived auth infos");
    assert!(login_client.is_logged_in());
    assert_eq!(
        login_client.recovery_key().expect("recovery key"),
        recovery_key(&MASTER_KEY)
    );
    drop(token);
    drop(v2);
    let login_requests = login_server.requests().await;
    assert_eq!(login_requests.len(), 1);
    assert_eq!(login_requests[0].action(), "us");
    assert_eq!(login_requests[0].field("uh"), Some(V2_HASH));
    assert_eq!(login_requests[0].field("mfa"), Some("123456"));
}

#[tokio::test]
async fn anonymous_login_uses_up_then_us_and_logout_is_local() {
    let server = MockServer::start(vec![
        http_json(r#"["fake-user-handle"]"#),
        http_json(r#"[{"tsid":"short-tsid"}]"#),
    ])
    .await;
    let client = server.client();
    let cancel = CancellationToken::new();

    client
        .login_anonymous(&cancel)
        .await
        .expect("anonymous login");
    assert!(client.is_logged_in());
    assert!(matches!(client.recovery_key(), Err(Error::Unsupported(_))));

    client.logout(&cancel).await.expect("anonymous logout");
    assert!(!client.is_logged_in());
    assert!(matches!(client.recovery_key(), Err(Error::NotLoggedIn)));

    let requests = server.requests().await;
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].action(), "up");
    assert_eq!(requests[0].query_param("sid"), None);
    let key_blob = base64_decode(requests[0].field("k").expect("k field")).expect("decode k");
    let ts_blob = base64_decode(requests[0].field("ts").expect("ts field")).expect("decode ts");
    assert_eq!(key_blob.len(), 16);
    assert_eq!(ts_blob.len(), 32);
    assert_eq!(requests[1].action(), "us");
    assert_eq!(requests[1].field("user"), Some("fake-user-handle"));
    assert_eq!(requests[1].field("uh"), None);
}

#[tokio::test]
async fn token_restore_offline_and_logout_uses_restored_session() {
    let server = MockServer::start(vec![http_json(r#"[{}]"#)]).await;
    let client = server.client();
    let cancel = CancellationToken::new();
    let restored_key = [0x77u8; 16];
    let token = LogonSessionToken::new("restored-sid", restored_key);

    client.login_with_token(&token).expect("restore token");
    assert!(client.is_logged_in());
    assert_eq!(
        client.recovery_key().expect("recovery key"),
        base64_url_encode(&restored_key)
    );
    assert!(matches!(
        client.login_with_token(&token),
        Err(Error::AlreadyLoggedIn)
    ));

    let token_debug = format!("{token:?}");
    let token_display = format!("{token}");
    assert!(!token_debug.contains("restored-sid"));
    assert!(!token_debug.contains(&base64_url_encode(&restored_key)));
    assert_eq!(token_display, "LogonSessionToken(<redacted>)");

    client.logout(&cancel).await.expect("logout");
    assert!(!client.is_logged_in());

    let requests = server.requests().await;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].action(), "sml");
    assert_eq!(requests[0].query_param("sid"), Some("restored-sid"));
}

#[tokio::test]
async fn guards_and_cancellation_prevent_network_calls() {
    let server = MockServer::start(Vec::new()).await;
    let client = server.client();
    let cancel = CancellationToken::new();

    assert!(matches!(
        client.logout(&cancel).await,
        Err(Error::NotLoggedIn)
    ));
    assert!(matches!(
        client.login_with_token(&LogonSessionToken::new("", [0u8; 16])),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client.auth_infos("", PASSWORD, None, &cancel).await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client.auth_infos(EMAIL, "", None, &cancel).await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client.login("", PASSWORD, &cancel).await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client.login(EMAIL, "", &cancel).await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        client.login_with_mfa(EMAIL, "", "123456", &cancel).await,
        Err(Error::InvalidInput(_))
    ));
    let empty_auth = AuthInfos::new(EMAIL, "", [0u8; 16], None);
    assert!(matches!(
        client.login_with_auth(&empty_auth, &cancel).await,
        Err(Error::InvalidInput(_))
    ));

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        client.login(EMAIL, PASSWORD, &cancelled).await,
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        client.auth_infos(EMAIL, PASSWORD, None, &cancelled).await,
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        client.login_anonymous(&cancelled).await,
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        client.logout(&cancelled).await,
        Err(Error::Cancelled)
    ));

    let token = LogonSessionToken::new("restored-sid", [0x33u8; 16]);
    client.login_with_token(&token).expect("restore token");
    assert!(matches!(
        client.login_anonymous(&cancel).await,
        Err(Error::AlreadyLoggedIn)
    ));
    let auth = AuthInfos::new(EMAIL, "short-hash", [0u8; 16], None);
    assert!(matches!(
        client.login_with_auth(&auth, &cancel).await,
        Err(Error::AlreadyLoggedIn)
    ));
    assert!(matches!(
        client.login(EMAIL, PASSWORD, &cancel).await,
        Err(Error::AlreadyLoggedIn)
    ));
    assert!(matches!(
        client
            .login_with_mfa(EMAIL, PASSWORD, "123456", &cancel)
            .await,
        Err(Error::AlreadyLoggedIn)
    ));

    let requests = server.requests().await;
    assert!(requests.is_empty());
}

#[tokio::test]
async fn malformed_login_response_is_unexpected_and_not_committed() {
    let server = MockServer::start(vec![
        http_json(r#"[{"v":1}]"#),
        http_json(r#"[{"k":"LEAK_MARKER"}]"#),
    ])
    .await;
    let client = server.client();
    let cancel = CancellationToken::new();

    let error = client
        .login(EMAIL, PASSWORD, &cancel)
        .await
        .expect_err("malformed login response must fail");
    assert!(matches!(error, Error::UnexpectedResponse(_)));
    assert!(!error.to_string().contains("LEAK_MARKER"));
    assert!(!format!("{error:?}").contains("LEAK_MARKER"));
    assert!(!client.is_logged_in());
    assert!(matches!(client.recovery_key(), Err(Error::NotLoggedIn)));

    let requests = server.requests().await;
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].action(), "us0");
    assert_eq!(requests[1].action(), "us");
}

#[tokio::test]
async fn crypto_failure_during_login_does_not_commit_state() {
    let password_key = fixed_key(V1_KEY);
    let short_payload = [0x5au8; 42];
    let encrypted_master_key =
        encrypt_key(&MASTER_KEY, &password_key).expect("encrypt synthetic master key");
    let response = format!(
        r#"[{{"k":"{}","privk":"{}","csid":"{}"}}]"#,
        base64_url_encode(&encrypted_master_key),
        encrypted_private_key(&MASTER_KEY),
        base64_url_encode(&mpi_bytes(&short_payload))
    );
    let server = MockServer::start(vec![http_json(r#"[{"v":1}]"#), http_json(&response)]).await;
    let client = server.client();
    let cancel = CancellationToken::new();

    let error = client
        .login(EMAIL, PASSWORD, &cancel)
        .await
        .expect_err("short session payload must fail");
    assert!(matches!(error, Error::Crypto(_)));
    assert!(!error.to_string().contains(V1_HASH));
    assert!(!client.is_logged_in());
    assert!(matches!(client.recovery_key(), Err(Error::NotLoggedIn)));
    assert!(matches!(
        client.logout(&cancel).await,
        Err(Error::NotLoggedIn)
    ));

    let requests = server.requests().await;
    assert_eq!(requests.len(), 2);
}

#[tokio::test]
async fn logout_accepts_api_ok_zero_scalar_and_array() {
    for response in ["0", "[0]"] {
        let server = MockServer::start(vec![http_json(response)]).await;
        let client = server.client();
        let cancel = CancellationToken::new();
        let token = LogonSessionToken::new("restored-sid", [0x66u8; 16]);
        client.login_with_token(&token).expect("restore token");

        client
            .logout(&cancel)
            .await
            .expect("API_OK sml response must succeed");

        assert!(!client.is_logged_in());
        assert!(matches!(client.recovery_key(), Err(Error::NotLoggedIn)));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].action(), "sml");
        assert_eq!(requests[0].query_param("sid"), Some("restored-sid"));
    }
}

#[tokio::test]
async fn logout_failure_or_cancellation_preserves_session_until_success() {
    let key = [0x55u8; 16];
    let server = MockServer::start(vec![http_json("[-15]"), http_json(r#"[{}]"#)]).await;
    let client = server.client();
    let cancel = CancellationToken::new();
    let token = LogonSessionToken::new("restored-sid", key);
    client.login_with_token(&token).expect("restore token");

    let error = client.logout(&cancel).await.expect_err("sml must fail");
    assert!(matches!(error, Error::Api { code: -15, .. }));
    assert!(client.is_logged_in());
    assert_eq!(
        client.recovery_key().expect("recovery key"),
        base64_url_encode(&key)
    );

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        client.logout(&cancelled).await,
        Err(Error::Cancelled)
    ));
    assert!(client.is_logged_in());

    client.logout(&cancel).await.expect("successful logout");
    assert!(!client.is_logged_in());
    assert!(matches!(client.recovery_key(), Err(Error::NotLoggedIn)));

    let requests = server.requests().await;
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(request.action(), "sml");
        assert_eq!(request.query_param("sid"), Some("restored-sid"));
    }
}
