//! Reusable loopback mock MEGA server for offline end-to-end tests.

#![allow(dead_code)]

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use meganz_api_rs::util::base64_url_encode;
use meganz_api_rs::{ClientOptions, MegaClient};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use url::Url;

pub type ResponderFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

pub type TestResponder =
    Box<dyn FnOnce(CapturedRequest, TcpStream) -> ResponderFuture + Send + 'static>;

/// One HTTP/1.1 request captured by [`MockServer`].
#[derive(Clone, Debug)]
pub struct CapturedRequest {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl CapturedRequest {
    /// Parses the body as JSON.
    pub fn json_body(&self) -> Value {
        serde_json::from_slice(&self.body).expect("captured request body is JSON")
    }

    /// Returns the first action of a MEGA API request body.
    pub fn action(&self) -> String {
        self.json_body()[0]["a"]
            .as_str()
            .expect("MEGA API request action")
            .to_owned()
    }

    /// Returns the first object of a MEGA API request body.
    pub fn api_request(&self) -> Value {
        self.json_body()[0].clone()
    }

    /// Returns a decoded query parameter.
    pub fn query_param(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Returns a header value using case-insensitive name matching.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Scripted loopback HTTP server that accepts one connection per responder.
pub struct MockServer {
    addr: SocketAddr,
    handle: JoinHandle<Vec<CapturedRequest>>,
}

impl MockServer {
    /// Binds `127.0.0.1:0` and serves the responders in order.
    pub async fn start(responders: Vec<TestResponder>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock server");
        let addr = listener.local_addr().expect("mock server address");
        let handle = tokio::spawn(async move {
            let mut captured = Vec::with_capacity(responders.len());
            for responder in responders {
                let (mut stream, _) = listener.accept().await.expect("accept request");
                let request = read_request(&mut stream).await;
                captured.push(request.clone());
                responder(request, stream).await;
            }
            captured
        });
        Self { addr, handle }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Builds a facade client with deterministic single-attempt defaults.
    pub fn client(&self) -> MegaClient {
        self.client_with(|_| {})
    }

    /// Builds a facade client after adjusting the base loopback options.
    pub fn client_with(&self, configure: impl FnOnce(&mut ClientOptions)) -> MegaClient {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("test HTTP client");
        let mut options = ClientOptions {
            application_key: "test-app-key".to_owned(),
            api_base_url: format!("http://{}/cs", self.addr),
            max_attempts: 1,
            retry_delay_ms: 0,
            request_timeout_ms: 5_000,
            connect_timeout_ms: 5_000,
            ..ClientOptions::default()
        };
        configure(&mut options);
        MegaClient::with_http_client(options, http).expect("test client")
    }

    /// Waits for all scripted requests and returns them in order.
    pub async fn requests(self) -> Vec<CapturedRequest> {
        timeout(Duration::from_secs(5), self.handle)
            .await
            .expect("mock server timeout")
            .expect("mock server task")
    }
}

/// Builds a raw HTTP/1.1 response with `Content-Length` and `Connection: close`.
pub fn http_response(status: u16, reason: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut response = format!("HTTP/1.1 {status} {reason}\r\n");
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let mut bytes = response.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// Builds a `200 OK` JSON response.
pub fn http_json(body: impl Into<String>) -> Vec<u8> {
    let body = body.into();
    http_response(
        200,
        "OK",
        &[("Content-Type", "application/json")],
        body.as_bytes(),
    )
}

/// Responds with a fixed JSON body.
pub fn json_responder(body: impl Into<String> + Send + 'static) -> TestResponder {
    let response = http_json(body);
    raw_responder(response)
}

/// Responds with fixed raw HTTP response bytes.
pub fn raw_responder(response: Vec<u8>) -> TestResponder {
    Box::new(move |_, mut stream| {
        Box::pin(async move {
            send_raw(&mut stream, &response).await;
        })
    })
}

/// Writes raw response bytes and closes the mock connection.
pub async fn send_raw(stream: &mut TcpStream, response: &[u8]) {
    stream
        .write_all(response)
        .await
        .expect("write mock response");
    let _ = stream.shutdown().await;
}

/// Writes a `200 OK` JSON response and closes the mock connection.
pub async fn send_json(stream: &mut TcpStream, body: impl AsRef<str>) {
    send_raw(stream, &http_json(body.as_ref())).await;
}

/// Wraps an async responder closure.
pub fn responder<F, Fut>(f: F) -> TestResponder
where
    F: FnOnce(CapturedRequest, TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    Box::new(move |request, stream| Box::pin(f(request, stream)))
}

async fn read_request(stream: &mut TcpStream) -> CapturedRequest {
    const MAX_HEADER_BYTES: usize = 64 * 1024;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let read = stream.read(&mut chunk).await.expect("read request headers");
        assert!(read > 0, "connection closed before request headers");
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position;
        }
        assert!(
            buffer.len() <= MAX_HEADER_BYTES,
            "request headers too large"
        );
    };
    let head = String::from_utf8(buffer[..header_end].to_vec()).expect("UTF-8 request head");
    let mut lines = head.split("\r\n");
    let request_line = lines.next().expect("request line");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().expect("request method").to_owned();
    let target = parts.next().expect("request target");
    let _version = parts.next().expect("HTTP version");

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        let (name, value) = line.split_once(':').expect("request header separator");
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse().expect("request content length");
        }
        headers.push((name.to_owned(), value.to_owned()));
    }

    let body_start = header_end + 4;
    while buffer.len() < body_start + content_length {
        let read = stream.read(&mut chunk).await.expect("read request body");
        assert!(read > 0, "connection closed before request body");
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body = buffer[body_start..body_start + content_length].to_vec();
    let (path, query) = parse_target(target);
    CapturedRequest {
        method,
        path,
        query,
        headers,
        body,
    }
}

/// Decodes a fixed synthetic 16-byte key.
pub fn fixed_key(encoded: &str) -> [u8; 16] {
    let bytes = meganz_api_rs::util::base64_decode(encoded).expect("decode fixed key");
    let mut key = [0u8; 16];
    key.copy_from_slice(&bytes);
    key
}

/// Encodes a big-endian MPI blob as used by MEGA login responses.
pub fn mpi_bytes(data: &[u8]) -> Vec<u8> {
    let Some(first_nonzero) = data.iter().position(|&byte| byte != 0) else {
        return vec![0, 0];
    };
    let leading = data[first_nonzero];
    let bits = (data.len() - first_nonzero - 1) * 8 + (8 - leading.leading_zeros() as usize);
    let mut out = (bits as u16).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

/// Builds the synthetic RSA private-key blob encrypted under `master_key`.
pub fn encrypted_private_key(master_key: &[u8; 16]) -> String {
    let mut blob = Vec::new();
    blob.extend_from_slice(&mpi_bytes(&[0x01; 32]));
    blob.extend_from_slice(&mpi_bytes(&[0x01; 32]));
    blob.extend_from_slice(&mpi_bytes(&[0x01]));
    blob.extend_from_slice(&mpi_bytes(&[0x01]));
    let remainder = blob.len() % 16;
    if remainder != 0 {
        blob.resize(blob.len() + (16 - remainder), 0);
    }
    let encrypted = aes_ecb_encrypt(&blob, master_key);
    base64_url_encode(&encrypted)
}

/// Builds a successful `us` JSON response for synthetic login fixtures.
pub fn login_response_body(
    password_key: &[u8; 16],
    master_key: &[u8; 16],
    session_payload: &[u8],
) -> String {
    let encrypted_master_key = aes_ecb_encrypt(master_key, password_key);
    let csid = base64_url_encode(&mpi_bytes(session_payload));
    format!(
        r#"[{{"k":"{}","privk":"{}","csid":"{}"}}]"#,
        base64_url_encode(&encrypted_master_key),
        encrypted_private_key(master_key),
        csid
    )
}

/// Builds a `^!keys` container with generation and `handle/key/flags` entries.
pub fn keys_container(
    master_key: &[u8; 16],
    generation: u32,
    entries: &[(&str, [u8; 16], u8)],
) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes128Gcm, Nonce};
    use hkdf::Hkdf;
    use sha2::Sha256;

    let mut plaintext = Vec::new();
    plaintext.push(4);
    plaintext.extend_from_slice(&[0, 0, 4]);
    plaintext.extend_from_slice(&generation.to_be_bytes());
    let mut encoded_entries = Vec::new();
    for (handle, key, flags) in entries {
        let handle_bytes = meganz_api_rs::util::base64_decode(handle).expect("decode handle");
        assert_eq!(handle_bytes.len(), 6);
        encoded_entries.extend_from_slice(&handle_bytes);
        encoded_entries.extend_from_slice(key);
        encoded_entries.push(*flags);
    }
    plaintext.push(48);
    let len = encoded_entries.len();
    plaintext.push(((len >> 16) & 0xff) as u8);
    plaintext.push(((len >> 8) & 0xff) as u8);
    plaintext.push((len & 0xff) as u8);
    plaintext.extend_from_slice(&encoded_entries);

    let hkdf = Hkdf::<Sha256>::new(None, master_key);
    let mut wrapping_key = [0u8; 16];
    hkdf.expand(&[1u8], &mut wrapping_key)
        .expect("derive container key");
    let cipher = Aes128Gcm::new_from_slice(&wrapping_key).expect("container cipher");
    let nonce = [0x5au8; 12];
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &[],
            },
        )
        .expect("encrypt container");
    let mut container = vec![20u8, 0u8];
    container.extend_from_slice(&nonce);
    container.extend_from_slice(&ciphertext);
    container
}

/// Builds a node `k` entry wrapping a key under another key.
pub fn key_entry(handle: &str, key: &[u8], wrapping_key: &[u8; 16]) -> String {
    format!(
        "{handle}:{}",
        base64_url_encode(&aes_ecb_encrypt(key, wrapping_key))
    )
}

/// Encrypts 16-byte-aligned data with AES-128-ECB (MEGA key wrapping).
pub fn aes_ecb_encrypt(data: &[u8], key: &[u8; 16]) -> Vec<u8> {
    assert_eq!(data.len() % 16, 0, "AES-ECB input alignment");
    let cipher = aes::Aes128::new(GenericArray::from_slice(key));
    let mut output = data.to_vec();
    for block in output.as_chunks_mut::<16>().0.iter_mut() {
        cipher.encrypt_block(GenericArray::from_mut_slice(block));
    }
    output
}

/// Decrypts 16-byte-aligned data with AES-128-ECB.
pub fn aes_ecb_decrypt(data: &[u8], key: &[u8; 16]) -> Vec<u8> {
    assert_eq!(data.len() % 16, 0, "AES-ECB input alignment");
    let cipher = aes::Aes128::new(GenericArray::from_slice(key));
    let mut output = data.to_vec();
    for block in output.as_chunks_mut::<16>().0.iter_mut() {
        cipher.decrypt_block(GenericArray::from_mut_slice(block));
    }
    output
}

/// Encrypts zero-padded 16-byte-aligned data with AES-128-CBC and a zero IV.
pub fn aes_cbc_zero_iv_encrypt(data: &[u8], key: &[u8; 16]) -> Vec<u8> {
    assert_eq!(data.len() % 16, 0, "AES-CBC input alignment");
    let cipher = aes::Aes128::new(GenericArray::from_slice(key));
    let mut previous = [0u8; 16];
    let mut output = Vec::with_capacity(data.len());
    for block in data.as_chunks::<16>().0 {
        let mut xored = [0u8; 16];
        for index in 0..16 {
            xored[index] = block[index] ^ previous[index];
        }
        let mut encrypted = GenericArray::clone_from_slice(&xored);
        cipher.encrypt_block(&mut encrypted);
        previous.copy_from_slice(&encrypted);
        output.extend_from_slice(&encrypted);
    }
    output
}

/// Builds a node attribute payload with an optional sparse fingerprint.
pub fn node_attributes(name: &str, fingerprint: Option<&str>, key: &[u8; 16]) -> String {
    let mut attributes = serde_json::Map::new();
    attributes.insert("n".to_owned(), Value::String(name.to_owned()));
    if let Some(fingerprint) = fingerprint {
        attributes.insert("c".to_owned(), Value::String(fingerprint.to_owned()));
    }
    encrypt_node_attributes(&Value::Object(attributes), key)
}

/// Builds a synthetic sparse fingerprint carrying a modification timestamp.
pub fn fingerprint_with_mtime(seed: u8, mtime: u64) -> String {
    let mut bytes = vec![seed; 16];
    bytes.extend_from_slice(&meganz_api_rs::util::serialize_long(mtime));
    base64_url_encode(&bytes)
}

/// Decrypts AES-128-CBC data with a zero IV without unpadding.
pub fn aes_cbc_zero_iv_decrypt(data: &[u8], key: &[u8; 16]) -> Vec<u8> {
    assert_eq!(data.len() % 16, 0, "AES-CBC input alignment");
    let cipher = aes::Aes128::new(GenericArray::from_slice(key));
    let mut previous = [0u8; 16];
    let mut output = Vec::with_capacity(data.len());
    for block in data.as_chunks::<16>().0 {
        let mut decrypted = GenericArray::clone_from_slice(block);
        cipher.decrypt_block(&mut decrypted);
        for index in 0..16 {
            output.push(decrypted[index] ^ previous[index]);
        }
        previous.copy_from_slice(block);
    }
    output
}

/// Decodes base64url node attributes encrypted under `key`.
pub fn decrypt_node_attributes(encoded: &str, key: &[u8; 16]) -> Value {
    let encrypted = meganz_api_rs::util::base64_decode(encoded).expect("decode attributes");
    let plain = aes_cbc_zero_iv_decrypt(&encrypted, key);
    assert!(plain.starts_with(b"MEGA"), "attributes prefix");
    let end = plain
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(4, |index| index + 1);
    serde_json::from_slice(&plain[4..end]).expect("attributes JSON")
}

/// Encodes node attributes as `MEGA` JSON encrypted with AES-CBC zero IV.
pub fn encrypt_node_attributes(attributes: &Value, key: &[u8; 16]) -> String {
    let mut plain = b"MEGA".to_vec();
    plain.extend_from_slice(attributes.to_string().as_bytes());
    while plain.len() % 16 != 0 {
        plain.push(0);
    }
    base64_url_encode(&aes_cbc_zero_iv_encrypt(&plain, key))
}

fn parse_target(target: &str) -> (String, Vec<(String, String)>) {
    let url = if target.starts_with("http://") || target.starts_with("https://") {
        Url::parse(target).expect("absolute request target")
    } else {
        Url::parse(&format!("http://mock.invalid{target}")).expect("origin-form request target")
    };
    let query = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    (url.path().to_owned(), query)
}
