//! File attribute (thumbnail and preview) downloads.
//!
//! [`MegaClient::download_file_attribute`] resolves an attribute handle with
//! `ufa`, POSTs the raw handle to `<url>/0`, verifies the response header and
//! decrypts the payload with AES-CBC zero IV using the node key.

use bytes::Bytes;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::crypto::decrypt_cbc_zero_iv;
use crate::error::Error;
use crate::model::{FileAttributeType, Node, NodeType};
use crate::protocol::nodes::{DownloadFileAttributeRequest, DownloadFileAttributeResponse};
use crate::protocol::ApiRequest;
use crate::util::base64_decode;

use super::MegaClient;

/// Decoded byte length of a MEGA file attribute handle.
const ATTRIBUTE_HANDLE_LEN: usize = 8;
/// Raw response header length: 8-byte handle plus 4-byte little-endian size.
const ATTRIBUTE_HEADER_LEN: usize = 12;

impl MegaClient {
    /// Downloads the thumbnail or preview image of `node` selected by `kind`.
    ///
    /// Returns `Ok(None)` without any request when `node` has no file
    /// attribute of `kind`. Otherwise the node type and key material are
    /// validated, the active session is checked, and the attribute handle is
    /// resolved with `{"a":"ufa","ssl":2,"r":1,"fah":"<handle>"}`. The raw
    /// 8-byte decoded handle is POSTed to `<url>/0`; the response must contain
    /// an 8-byte handle matching the request, a 4-byte little-endian size
    /// matching the remaining payload length, and a payload encrypted with
    /// AES-CBC zero IV under the node key. The decrypted image bytes are
    /// returned in memory.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] before any request when `node` is not
    /// a file, has no key material or carries a malformed attribute handle,
    /// [`Error::NotLoggedIn`] before any request without an active session,
    /// [`Error::Cancelled`] when `cancel` fires, [`Error::UnexpectedResponse`]
    /// for malformed `ufa` responses, an invalid attribute URL, a too-short
    /// body, or a handle or size mismatch, [`Error::Crypto`] when the payload
    /// cannot be decrypted, and sanitized [`Error::Transport`] or
    /// [`Error::Api`] errors for request failures. Errors never include the
    /// attribute URL, response body or key material.
    ///
    /// ```no_run
    /// use meganz_api_rs::model::FileAttributeType;
    /// use meganz_api_rs::{ClientOptions, MegaClient};
    /// use tokio_util::sync::CancellationToken;
    ///
    /// # async fn example() -> Result<(), meganz_api_rs::Error> {
    /// let client = MegaClient::new(ClientOptions::default())?;
    /// let cancel = CancellationToken::new();
    /// client
    ///     .login("user@example.invalid", "synthetic-passphrase", &cancel)
    ///     .await?;
    /// let nodes = client.nodes(&cancel).await?;
    /// let file = nodes
    ///     .into_iter()
    ///     .find(|node| node.name() == Some("photo.jpg"))
    ///     .ok_or_else(|| meganz_api_rs::Error::UnexpectedResponse("file not found".to_owned()))?;
    /// let thumbnail = client
    ///     .download_file_attribute(&file, FileAttributeType::Thumbnail, &cancel)
    ///     .await?;
    /// let _ = thumbnail.map(|bytes| bytes.len());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn download_file_attribute(
        &self,
        node: &Node,
        kind: FileAttributeType,
        cancel: &CancellationToken,
    ) -> Result<Option<Vec<u8>>, Error> {
        if node.node_type() != NodeType::File {
            return Err(Error::InvalidInput(
                "only file nodes have file attributes".to_owned(),
            ));
        }
        let key = node
            .key()
            .ok_or_else(|| Error::InvalidInput("node has no key material".to_owned()))?;
        let _session_key = Zeroizing::new(self.master_key()?);
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let Some(attribute) = node
            .file_attributes()
            .iter()
            .find(|attribute| attribute.file_type() == kind)
        else {
            return Ok(None);
        };
        let handle = decode_attribute_handle(attribute.handle())?;
        let request: ApiRequest = DownloadFileAttributeRequest::new(attribute.handle()).into();
        let value = self.execute_with_session(&request, &[], cancel).await?;
        let response: DownloadFileAttributeResponse =
            serde_json::from_value(value).map_err(|_| {
                Error::UnexpectedResponse("invalid file attribute url response".to_owned())
            })?;
        if !is_valid_attribute_url(&response.url) {
            return Err(Error::UnexpectedResponse(
                "invalid file attribute url response".to_owned(),
            ));
        }
        let url = format!("{}/0", response.url.trim_end_matches('/'));
        let body = self
            .transport
            .post_raw(&url, Bytes::copy_from_slice(&handle), cancel)
            .await?;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let payload = verify_attribute_response(&body, &handle)?;
        let plaintext = decrypt_cbc_zero_iv(payload, key)?;
        Ok(Some(plaintext))
    }
}

fn decode_attribute_handle(handle: &str) -> Result<[u8; ATTRIBUTE_HANDLE_LEN], Error> {
    let decoded = base64_decode(handle)
        .map_err(|_| Error::InvalidInput("invalid file attribute handle".to_owned()))?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidInput("invalid file attribute handle".to_owned()))
}

fn verify_attribute_response<'a>(
    body: &'a [u8],
    handle: &[u8; ATTRIBUTE_HANDLE_LEN],
) -> Result<&'a [u8], Error> {
    if body.len() < ATTRIBUTE_HEADER_LEN {
        return Err(Error::UnexpectedResponse(
            "invalid file attribute response".to_owned(),
        ));
    }
    let (header, payload) = body.split_at(ATTRIBUTE_HEADER_LEN);
    if header[..ATTRIBUTE_HANDLE_LEN] != handle[..] {
        return Err(Error::UnexpectedResponse(
            "file attribute handle mismatch".to_owned(),
        ));
    }
    let mut size_bytes = [0u8; 4];
    size_bytes.copy_from_slice(&header[ATTRIBUTE_HANDLE_LEN..]);
    let size = u32::from_le_bytes(size_bytes) as usize;
    if size != payload.len() {
        return Err(Error::UnexpectedResponse(
            "file attribute size mismatch".to_owned(),
        ));
    }
    Ok(payload)
}

fn is_valid_attribute_url(url: &str) -> bool {
    match reqwest::Url::parse(url) {
        Ok(parsed) => {
            matches!(parsed.scheme(), "http" | "https")
                && parsed.host_str().is_some_and(|host| !host.is_empty())
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::time::Duration;

    use serde_json::{json, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    use crate::crypto::encrypt_cbc_zero_iv;
    use crate::model::node::{NodeKeys, NodeParts};
    use crate::model::LogonSessionToken;
    use crate::model::{FileAttribute, Node, NodeType};
    use crate::options::ClientOptions;
    use crate::transport::HttpTransport;
    use crate::util::base64_url_encode;

    const RESTORED_SID: &str = "synthetic-attributes-sid";
    const MASTER_KEY: [u8; 16] = [0x44; 16];
    const NODE_KEY: [u8; 16] = [0x21; 16];
    const NODE_ID: &str = "FILE0001";
    const PARENT_ID: &str = "DIR00001";
    const RAW_HANDLE: [u8; ATTRIBUTE_HANDLE_LEN] = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71];
    const RAW_PREVIEW_HANDLE: [u8; ATTRIBUTE_HANDLE_LEN] =
        [0x81, 0x72, 0x63, 0x54, 0x45, 0x36, 0x27, 0x18];

    fn handle_string() -> String {
        base64_url_encode(&RAW_HANDLE)
    }

    fn preview_handle_string() -> String {
        base64_url_encode(&RAW_PREVIEW_HANDLE)
    }

    fn synthetic_image(len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| (index.wrapping_mul(29).wrapping_add(7) & 0xff) as u8)
            .collect()
    }

    fn file_node_with_attributes(attributes: Vec<FileAttribute>) -> Node {
        Node::from_parts(NodeParts {
            id: NODE_ID.to_owned(),
            node_type: NodeType::File,
            parent_id: Some(PARENT_ID.to_owned()),
            owner: None,
            name: Some("synthetic-photo.jpg".to_owned()),
            fingerprint: None,
            size: 123_456,
            creation_time: 0,
            modification_date: None,
            file_attributes: attributes,
            keys: Some(NodeKeys::new(
                NODE_KEY,
                NODE_KEY.to_vec(),
                Some([0u8; 8]),
                Some([0u8; 8]),
                None,
            )),
        })
    }

    fn file_node_without_keys() -> Node {
        Node::from_parts(NodeParts {
            id: NODE_ID.to_owned(),
            node_type: NodeType::File,
            parent_id: Some(PARENT_ID.to_owned()),
            owner: None,
            name: Some("synthetic-photo.jpg".to_owned()),
            fingerprint: None,
            size: 123_456,
            creation_time: 0,
            modification_date: None,
            file_attributes: Vec::new(),
            keys: None,
        })
    }

    fn directory_node() -> Node {
        Node::from_parts(NodeParts {
            id: PARENT_ID.to_owned(),
            node_type: NodeType::Directory,
            parent_id: None,
            owner: None,
            name: Some("synthetic-folder".to_owned()),
            fingerprint: None,
            size: 0,
            creation_time: 0,
            modification_date: None,
            file_attributes: Vec::new(),
            keys: None,
        })
    }

    #[derive(Clone, Copy)]
    struct AttributeTestOptions {
        max_attempts: u32,
        retry_delay_ms: u64,
        request_timeout_ms: u64,
    }

    impl Default for AttributeTestOptions {
        fn default() -> Self {
            Self {
                max_attempts: 1,
                retry_delay_ms: 0,
                request_timeout_ms: 5_000,
            }
        }
    }

    #[derive(Clone, Debug)]
    struct CapturedRequest {
        method: String,
        path: String,
        query: Vec<(String, String)>,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl CapturedRequest {
        fn json_body(&self) -> Value {
            serde_json::from_slice(&self.body).expect("JSON request body")
        }

        fn query_param(&self, name: &str) -> Option<&str> {
            self.query
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        }

        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        }
    }

    type ResponderFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
    type TestResponder = Box<dyn FnOnce(CapturedRequest, TcpStream) -> ResponderFuture + Send>;

    struct MockServer {
        addr: SocketAddr,
        handle: JoinHandle<Vec<CapturedRequest>>,
    }

    impl MockServer {
        async fn start(responders: Vec<TestResponder>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback");
            let addr = listener.local_addr().expect("loopback address");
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

        fn client_with(&self, test_options: AttributeTestOptions) -> MegaClient {
            let http = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("test HTTP client");
            let options = ClientOptions {
                application_key: "test-app-key".to_owned(),
                api_base_url: format!("http://{}/cs", self.addr),
                max_attempts: test_options.max_attempts,
                retry_delay_ms: test_options.retry_delay_ms,
                request_timeout_ms: test_options.request_timeout_ms,
                connect_timeout_ms: 5_000,
                ..ClientOptions::default()
            };
            let transport = HttpTransport::with_client(options, http).expect("test transport");
            MegaClient::with_transport(transport)
        }

        async fn requests(self) -> Vec<CapturedRequest> {
            timeout(Duration::from_secs(10), self.handle)
                .await
                .expect("mock server timeout")
                .expect("mock server task")
        }
    }

    fn restored_client(server: &MockServer) -> MegaClient {
        let client = server.client_with(AttributeTestOptions::default());
        client
            .login_with_token(&LogonSessionToken::new(RESTORED_SID, MASTER_KEY))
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

    fn http_binary(body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }

    fn raw_responder(response: Vec<u8>) -> TestResponder {
        Box::new(move |_request, mut stream| {
            Box::pin(async move {
                stream.write_all(&response).await.expect("write response");
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            })
        })
    }

    fn json_responder(body: impl Into<String>) -> TestResponder {
        raw_responder(http_json(&body.into()))
    }

    fn attribute_url_responder(path: &'static str) -> TestResponder {
        Box::new(move |_request, mut stream| {
            Box::pin(async move {
                let local = stream.local_addr().expect("local address");
                let body = json!([{ "p": format!("http://{local}{path}") }]).to_string();
                stream
                    .write_all(&http_json(&body))
                    .await
                    .expect("write attribute url response");
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            })
        })
    }

    fn attribute_payload_body(handle: [u8; ATTRIBUTE_HANDLE_LEN], payload: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(ATTRIBUTE_HEADER_LEN + payload.len());
        body.extend_from_slice(&handle);
        let size = u32::try_from(payload.len()).expect("payload fits u32");
        body.extend_from_slice(&size.to_le_bytes());
        body.extend_from_slice(payload);
        body
    }

    fn attribute_payload_responder(
        handle: [u8; ATTRIBUTE_HANDLE_LEN],
        payload: Vec<u8>,
    ) -> TestResponder {
        raw_responder(http_binary(&attribute_payload_body(handle, &payload)))
    }

    fn encrypted_image(plain: &[u8]) -> Vec<u8> {
        encrypt_cbc_zero_iv(plain, &NODE_KEY).expect("encrypt synthetic image")
    }

    async fn read_request(stream: &mut TcpStream) -> CapturedRequest {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let read = stream.read(&mut chunk).await.expect("read request headers");
            assert!(read > 0, "connection closed before headers");
            buffer.extend_from_slice(&chunk[..read]);
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                break position;
            }
        };
        let head = String::from_utf8(buffer[..header_end].to_vec()).expect("UTF-8 request head");
        let mut lines = head.split("\r\n");
        let request_line = lines.next().expect("request line");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().expect("method").to_owned();
        let target = parts.next().expect("target");
        let mut headers = Vec::new();
        let mut content_length = 0usize;
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim().to_ascii_lowercase();
                let value = value.trim().to_owned();
                if name == "content-length" {
                    content_length = value.parse().expect("content length");
                }
                headers.push((name, value));
            }
        }
        let body_start = header_end + 4;
        while buffer.len() < body_start + content_length {
            let read = stream.read(&mut chunk).await.expect("read request body");
            assert!(read > 0, "connection closed before body");
            buffer.extend_from_slice(&chunk[..read]);
        }
        let body = buffer[body_start..body_start + content_length].to_vec();
        let (path, query) = match target.split_once('?') {
            Some((path, query)) => (path.to_owned(), parse_query(query)),
            None => (target.to_owned(), Vec::new()),
        };
        CapturedRequest {
            method,
            path,
            query,
            headers,
            body,
        }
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

    #[test]
    fn verify_attribute_response_rejects_short_handle_and_size_mismatches() {
        let handle = RAW_HANDLE;
        let payload = [0x11u8; 16];
        let valid = attribute_payload_body(handle, &payload);
        assert_eq!(
            verify_attribute_response(&valid, &handle).expect("valid response"),
            payload
        );

        for len in [0usize, 1, 8, 11] {
            let body = vec![0u8; len];
            match verify_attribute_response(&body, &handle) {
                Err(Error::UnexpectedResponse(message)) => {
                    assert_eq!(message, "invalid file attribute response");
                }
                other => panic!("expected short response error: {other:?}"),
            }
        }

        let mut wrong_handle = valid.clone();
        wrong_handle[0] ^= 0xff;
        match verify_attribute_response(&wrong_handle, &handle) {
            Err(Error::UnexpectedResponse(message)) => {
                assert_eq!(message, "file attribute handle mismatch");
            }
            other => panic!("expected handle mismatch: {other:?}"),
        }

        let mut too_large = valid.clone();
        too_large[8..12].copy_from_slice(&17u32.to_le_bytes());
        match verify_attribute_response(&too_large, &handle) {
            Err(Error::UnexpectedResponse(message)) => {
                assert_eq!(message, "file attribute size mismatch");
            }
            other => panic!("expected size mismatch: {other:?}"),
        }

        let mut too_small = valid.clone();
        too_small[8..12].copy_from_slice(&15u32.to_le_bytes());
        match verify_attribute_response(&too_small, &handle) {
            Err(Error::UnexpectedResponse(message)) => {
                assert_eq!(message, "file attribute size mismatch");
            }
            other => panic!("expected size mismatch: {other:?}"),
        }

        let header_only = attribute_payload_body(handle, &[]);
        assert_eq!(
            verify_attribute_response(&header_only, &handle).expect("empty payload"),
            b""
        );
    }

    #[test]
    fn attribute_url_validation_accepts_only_http_and_https_with_host() {
        assert!(is_valid_attribute_url("http://127.0.0.1:8080/attr"));
        assert!(is_valid_attribute_url(
            "https://attr.example.invalid/session"
        ));
        for url in [
            "",
            "ftp://attr.example.invalid/session",
            "file:///tmp/attr",
            "/relative/attr",
            "//attr.example.invalid/session",
            "not a url",
            "http://",
            "http://:8080/attr",
        ] {
            assert!(!is_valid_attribute_url(url), "accepted invalid URL: {url}");
        }
    }

    #[test]
    fn attribute_handle_decoding_requires_eight_raw_bytes() {
        assert_eq!(
            decode_attribute_handle(&handle_string()).expect("valid handle"),
            RAW_HANDLE
        );
        for bad in ["", "AAAA", "THUMB001", "!!!!", "AAAAAAAAAAAA"] {
            match decode_attribute_handle(bad) {
                Err(Error::InvalidInput(message)) => {
                    assert_eq!(message, "invalid file attribute handle");
                }
                other => panic!("expected invalid handle error for {bad:?}: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn download_file_attribute_returns_none_when_attribute_is_missing() {
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let no_attributes = file_node_with_attributes(Vec::new());
        let result = client
            .download_file_attribute(&no_attributes, FileAttributeType::Thumbnail, &cancel)
            .await
            .expect("missing attributes are not an error");
        assert!(result.is_none());

        let only_thumbnail = file_node_with_attributes(vec![FileAttribute::new(
            0,
            FileAttributeType::Thumbnail,
            handle_string(),
        )]);
        let result = client
            .download_file_attribute(&only_thumbnail, FileAttributeType::Preview, &cancel)
            .await
            .expect("missing preview is not an error");
        assert!(result.is_none());
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn download_file_attribute_thumbnail_roundtrip_verifies_request_and_response() {
        let plain = synthetic_image(32);
        let encrypted = encrypted_image(&plain);
        let server = MockServer::start(vec![
            attribute_url_responder("/attr/thumb"),
            attribute_payload_responder(RAW_HANDLE, encrypted),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let node = file_node_with_attributes(vec![
            FileAttribute::new(0, FileAttributeType::Thumbnail, handle_string()),
            FileAttribute::new(1, FileAttributeType::Preview, preview_handle_string()),
        ]);

        let downloaded = client
            .download_file_attribute(&node, FileAttributeType::Thumbnail, &cancel)
            .await
            .expect("download thumbnail")
            .expect("thumbnail exists");
        assert_eq!(downloaded, plain);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);

        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[0].query_param("sid"), Some(RESTORED_SID));
        assert_eq!(
            requests[0].json_body(),
            json!([{ "a": "ufa", "ssl": 2, "r": 1, "fah": handle_string() }])
        );

        assert_eq!(requests[1].method, "POST");
        assert_eq!(requests[1].path, "/attr/thumb/0");
        assert!(requests[1].query.is_empty());
        assert_eq!(
            requests[1].header("content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(requests[1].body, RAW_HANDLE);
    }

    #[tokio::test]
    async fn download_file_attribute_selects_preview_and_trims_url_slash() {
        let plain = synthetic_image(48);
        let encrypted = encrypted_image(&plain);
        let server = MockServer::start(vec![
            attribute_url_responder("/attr/preview/"),
            attribute_payload_responder(RAW_PREVIEW_HANDLE, encrypted),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let node = file_node_with_attributes(vec![
            FileAttribute::new(0, FileAttributeType::Thumbnail, handle_string()),
            FileAttribute::new(1, FileAttributeType::Preview, preview_handle_string()),
        ]);

        let downloaded = client
            .download_file_attribute(&node, FileAttributeType::Preview, &cancel)
            .await
            .expect("download preview")
            .expect("preview exists");
        assert_eq!(downloaded, plain);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].json_body(),
            json!([{ "a": "ufa", "ssl": 2, "r": 1, "fah": preview_handle_string() }])
        );
        assert_eq!(requests[1].path, "/attr/preview/0");
        assert_eq!(requests[1].body, RAW_PREVIEW_HANDLE);
    }

    #[tokio::test]
    async fn download_file_attribute_rejects_handle_mismatch_without_leaking_body() {
        let plain = synthetic_image(16);
        let encrypted = encrypted_image(&plain);
        let mut wrong_handle = RAW_HANDLE;
        wrong_handle[0] ^= 0xff;
        let server = MockServer::start(vec![
            attribute_url_responder("/attr/mismatch-handle"),
            attribute_payload_responder(wrong_handle, encrypted),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let node = file_node_with_attributes(vec![FileAttribute::new(
            0,
            FileAttributeType::Thumbnail,
            handle_string(),
        )]);

        let error = client
            .download_file_attribute(&node, FileAttributeType::Thumbnail, &cancel)
            .await
            .expect_err("handle mismatch must fail");
        match &error {
            Error::UnexpectedResponse(message) => {
                assert_eq!(message, "file attribute handle mismatch");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains("127.0.0.1"));
            assert!(!text.contains("/attr/mismatch-handle"));
            assert!(!text.contains(&handle_string()));
        }
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn download_file_attribute_rejects_size_mismatch() {
        let plain = synthetic_image(16);
        let encrypted = encrypted_image(&plain);
        let mut body = attribute_payload_body(RAW_HANDLE, &encrypted);
        body[8..12].copy_from_slice(&20u32.to_le_bytes());
        let server = MockServer::start(vec![
            attribute_url_responder("/attr/mismatch-size"),
            raw_responder(http_binary(&body)),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let node = file_node_with_attributes(vec![FileAttribute::new(
            0,
            FileAttributeType::Thumbnail,
            handle_string(),
        )]);

        let error = client
            .download_file_attribute(&node, FileAttributeType::Thumbnail, &cancel)
            .await
            .expect_err("size mismatch must fail");
        match error {
            Error::UnexpectedResponse(message) => {
                assert_eq!(message, "file attribute size mismatch");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn download_file_attribute_rejects_short_body_and_bad_payload_alignment() {
        let server = MockServer::start(vec![
            attribute_url_responder("/attr/short"),
            raw_responder(http_binary(&[0u8; 11])),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let node = file_node_with_attributes(vec![FileAttribute::new(
            0,
            FileAttributeType::Thumbnail,
            handle_string(),
        )]);
        let error = client
            .download_file_attribute(&node, FileAttributeType::Thumbnail, &cancel)
            .await
            .expect_err("short response must fail");
        match error {
            Error::UnexpectedResponse(message) => {
                assert_eq!(message, "invalid file attribute response");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(server.requests().await.len(), 2);

        let server = MockServer::start(vec![
            attribute_url_responder("/attr/unaligned"),
            attribute_payload_responder(RAW_HANDLE, vec![0x33; 10]),
        ])
        .await;
        let client = restored_client(&server);
        let error = client
            .download_file_attribute(&node, FileAttributeType::Thumbnail, &cancel)
            .await
            .expect_err("non-block-aligned payload must fail decryption");
        assert!(matches!(error, Error::Crypto(_)));
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn download_file_attribute_rejects_malformed_or_invalid_url_responses() {
        let server = MockServer::start(vec![json_responder(
            "[{\"p\":\"ftp://attr.example.invalid/session\"}]",
        )])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let node = file_node_with_attributes(vec![FileAttribute::new(
            0,
            FileAttributeType::Thumbnail,
            handle_string(),
        )]);
        let error = client
            .download_file_attribute(&node, FileAttributeType::Thumbnail, &cancel)
            .await
            .expect_err("invalid URL scheme must fail");
        match error {
            Error::UnexpectedResponse(message) => {
                assert_eq!(message, "invalid file attribute url response");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(server.requests().await.len(), 1);

        for body in ["[{}]", "[{\"p\":\"http://\"}]", "[{\"p\":42}]"] {
            let server = MockServer::start(vec![json_responder(body)]).await;
            let client = restored_client(&server);
            let error = client
                .download_file_attribute(&node, FileAttributeType::Thumbnail, &cancel)
                .await
                .expect_err("malformed URL response must fail");
            match error {
                Error::UnexpectedResponse(message) => {
                    assert_eq!(message, "invalid file attribute url response");
                }
                other => panic!("unexpected error: {other:?}"),
            }
            assert_eq!(server.requests().await.len(), 1);
        }
    }

    #[tokio::test]
    async fn download_file_attribute_propagates_sanitized_transport_errors() {
        let server = MockServer::start(vec![
            attribute_url_responder("/attr/URL_MARKER_ATTR"),
            raw_responder(
                b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nConnection: close\r\n\r\nBODY_MARKER_ATTR!!"
                    .to_vec(),
            ),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let node = file_node_with_attributes(vec![FileAttribute::new(
            0,
            FileAttributeType::Thumbnail,
            handle_string(),
        )]);

        let error = client
            .download_file_attribute(&node, FileAttributeType::Thumbnail, &cancel)
            .await
            .expect_err("HTTP status error");
        match &error {
            Error::Transport {
                kind: crate::TransportErrorKind::HttpStatus(404),
                detail,
            } => assert_eq!(*detail, "unexpected HTTP status"),
            other => panic!("unexpected error: {other:?}"),
        }
        for text in [error.to_string(), format!("{error:?}")] {
            for marker in ["127.0.0.1", "URL_MARKER_ATTR", "BODY_MARKER_ATTR", "/attr/"] {
                assert!(!text.contains(marker), "error leaked {marker}: {text}");
            }
        }
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn download_file_attribute_validates_inputs_and_session_before_requests() {
        let server = MockServer::start(Vec::new()).await;
        let cancel = CancellationToken::new();
        let node = file_node_with_attributes(vec![FileAttribute::new(
            0,
            FileAttributeType::Thumbnail,
            handle_string(),
        )]);

        let logged_out = server.client_with(AttributeTestOptions::default());
        let error = logged_out
            .download_file_attribute(&node, FileAttributeType::Thumbnail, &cancel)
            .await
            .expect_err("logged out");
        assert!(matches!(error, Error::NotLoggedIn));
        let missing = file_node_with_attributes(Vec::new());
        let error = logged_out
            .download_file_attribute(&missing, FileAttributeType::Thumbnail, &cancel)
            .await
            .expect_err("logged out session check precedes missing attribute");
        assert!(matches!(error, Error::NotLoggedIn));

        let client = restored_client(&server);
        let directory = directory_node();
        let error = client
            .download_file_attribute(&directory, FileAttributeType::Thumbnail, &cancel)
            .await
            .expect_err("directory node");
        assert!(matches!(error, Error::InvalidInput(message) if message.contains("file nodes")));

        let keyless = file_node_without_keys();
        let error = client
            .download_file_attribute(&keyless, FileAttributeType::Thumbnail, &cancel)
            .await
            .expect_err("missing node key");
        assert!(matches!(error, Error::InvalidInput(message) if message.contains("key material")));

        for bad_handle in ["THUMB001", "!!!!"] {
            let malformed = file_node_with_attributes(vec![FileAttribute::new(
                0,
                FileAttributeType::Thumbnail,
                bad_handle,
            )]);
            let error = client
                .download_file_attribute(&malformed, FileAttributeType::Thumbnail, &cancel)
                .await
                .expect_err("malformed attribute handle");
            assert!(
                matches!(error, Error::InvalidInput(message) if message.contains("attribute handle"))
            );
        }

        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn download_file_attribute_pre_cancelled_token_returns_cancelled_without_requests() {
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let node = file_node_with_attributes(vec![FileAttribute::new(
            0,
            FileAttributeType::Thumbnail,
            handle_string(),
        )]);

        let error = client
            .download_file_attribute(&node, FileAttributeType::Thumbnail, &cancel)
            .await
            .expect_err("pre-cancelled");
        assert!(matches!(error, Error::Cancelled));
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn download_file_attribute_in_flight_cancellation_returns_cancelled() {
        let (seen_tx, seen_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let server = MockServer::start(vec![
            attribute_url_responder("/attr/inflight"),
            Box::new(move |_request, stream| {
                Box::pin(async move {
                    let _ = seen_tx.send(());
                    let _ = release_rx.await;
                    drop(stream);
                })
            }),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let node = file_node_with_attributes(vec![FileAttribute::new(
            0,
            FileAttributeType::Thumbnail,
            handle_string(),
        )]);

        let download = client.download_file_attribute(&node, FileAttributeType::Thumbnail, &cancel);
        let canceller = async {
            seen_rx.await.expect("attribute request observed");
            cancel.cancel();
            let _ = release_tx.send(());
        };
        let (result, ()) = tokio::join!(download, canceller);
        let error = result.expect_err("cancelled while in flight");
        assert!(matches!(error, Error::Cancelled));
        assert_eq!(server.requests().await.len(), 2);
    }
}
