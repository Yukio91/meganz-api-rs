//! Node tree loading, node decoding and node query helpers.

use std::fmt;

use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::error::Error;
use crate::model::node::{decode_node, NodeInput, ShareKeyMap};
use crate::model::{Node, NodeType};
use crate::protocol::{ApiRequest, GetNodesRequest, GetNodesResponse, RawNode};
use crate::util::base64_decode;

use super::MegaClient;

/// Cached node state owned by [`MegaClient`].
pub(super) struct NodeCache {
    trash: Option<Node>,
}

impl NodeCache {
    pub(super) fn new() -> Self {
        Self { trash: None }
    }

    fn clear(&mut self) {
        self.trash = None;
    }
}

impl fmt::Debug for NodeCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeCache")
            .field("trash_node_id", &self.trash.as_ref().map(Node::id))
            .finish()
    }
}

impl MegaClient {
    /// Fetches and decodes all nodes returned by `f` with `c: 1`.
    ///
    /// Requires an active session and returns [`Error::NotLoggedIn`] before
    /// any request when logged out. Share keys from `ok`/`sk` are merged with
    /// the cached `^!keys` keys, with `^!keys` taking precedence for the same
    /// handle. Unsupported nodes (missing or invalid keys, undecodable
    /// attributes or unknown types) are excluded from the flat result.
    ///
    /// If a node references a share-key handle missing from the merged map,
    /// `^!keys` is loaded once and the same response is decoded again.
    /// Legacy accounts and still-unknown handles fall back to `ok`/`sk`
    /// without looping. The first trash node found is cached by type.
    pub async fn nodes(&self, cancel: &CancellationToken) -> Result<Vec<Node>, Error> {
        let request: ApiRequest = GetNodesRequest::new().into();
        let value = self.execute_with_session(&request, &[], cancel).await?;
        let response: GetNodesResponse = serde_json::from_value(value)
            .map_err(|_| Error::UnexpectedResponse("invalid nodes response".to_owned()))?;
        let master_key = Zeroizing::new(self.master_key()?);

        let mut share_keys = self.merge_share_keys(&response, &master_key);
        let mut decoded = decode_raw_nodes(&response.nodes, &master_key, &share_keys);
        let needs_refresh = response
            .nodes
            .iter()
            .zip(decoded.iter())
            .any(|(raw, decoded)| {
                decoded.is_none() && references_unseen_share_key(raw, &share_keys)
            });

        if needs_refresh && !self.keys_are_legacy() {
            self.load_keys(cancel).await?;
            share_keys = self.merge_share_keys(&response, &master_key);
            decoded = decode_raw_nodes(&response.nodes, &master_key, &share_keys);
        }

        let nodes: Vec<Node> = decoded.into_iter().flatten().collect();
        self.cache_trash_node(&nodes);
        Ok(nodes)
    }

    /// Returns the direct children of `parent`.
    ///
    /// Fetches the flat node list with [`MegaClient::nodes`] and keeps nodes
    /// whose parent id equals `parent.id()`. Requires an active session and
    /// propagates the same errors as [`MegaClient::nodes`].
    pub async fn children(
        &self,
        parent: &Node,
        cancel: &CancellationToken,
    ) -> Result<Vec<Node>, Error> {
        let parent_id = parent.id();
        let nodes = self.nodes(cancel).await?;
        Ok(nodes
            .into_iter()
            .filter(|node| node.parent_id() == Some(parent_id))
            .collect())
    }

    fn merge_share_keys(&self, response: &GetNodesResponse, master_key: &[u8; 16]) -> ShareKeyMap {
        let mut share_keys = response.share_keys(master_key);
        for (handle, key) in self.cached_share_keys() {
            share_keys.insert(handle, key);
        }
        share_keys
    }

    fn cache_trash_node(&self, nodes: &[Node]) {
        let mut cache = self.nodes_lock();
        if cache.trash.is_none() {
            if let Some(trash) = nodes
                .iter()
                .find(|node| node.node_type() == NodeType::Trash)
            {
                cache.trash = Some(trash.clone());
            }
        }
    }

    /// Returns the cached trash root node, if a node list has been fetched.
    // Reserved for trash moves in T-111.
    #[allow(dead_code)]
    pub(crate) fn cached_trash_node(&self) -> Option<Node> {
        self.nodes_lock().trash.clone()
    }

    /// Clears cached node state (including the trash node).
    pub(crate) fn clear_node_cache(&self) {
        self.nodes_lock().clear();
    }
}

fn decode_raw_nodes(
    raw_nodes: &[RawNode],
    master_key: &[u8; 16],
    share_keys: &ShareKeyMap,
) -> Vec<Option<Node>> {
    raw_nodes
        .iter()
        .map(|raw| {
            let input = NodeInput {
                id: &raw.id,
                node_type: raw.node_type,
                parent_id: raw.parent_id.as_deref(),
                owner: raw.owner.as_deref(),
                attributes: raw.attributes.as_deref(),
                key: raw.key.as_deref(),
                timestamp: raw.timestamp,
                size: raw.size,
                file_attributes: raw.file_attributes.as_deref(),
            };
            decode_node(&input, master_key, share_keys, None)
        })
        .collect()
}

fn references_unseen_share_key(raw: &RawNode, share_keys: &ShareKeyMap) -> bool {
    if !matches!(
        NodeType::from_code(raw.node_type),
        Some(NodeType::File | NodeType::Directory)
    ) {
        return false;
    }
    let Some(serialized) = raw.key.as_deref() else {
        return false;
    };
    serialized.split('/').any(|segment| {
        let Some((handle, encoded)) = segment.split_once(':') else {
            return false;
        };
        if handle.is_empty() || share_keys.contains_key(handle) {
            return false;
        }
        match base64_decode(encoded) {
            Ok(decoded) => decoded.len() == 16 || decoded.len() == 32,
            Err(_) => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::time::Duration;

    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes128Gcm, Nonce};
    use hkdf::Hkdf;
    use serde_json::{json, Value};
    use sha2::Sha256;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    use crate::crypto::attributes::Attributes;
    use crate::crypto::encrypt_key;
    use crate::crypto::file_cipher::build_full_key;
    use crate::model::node::NodeParts;
    use crate::model::{LogonSessionToken, Node, NodeType};
    use crate::options::ClientOptions;
    use crate::transport::HttpTransport;
    use crate::util::base64_url_encode;

    const RESTORED_SID: &str = "synthetic-restored-sid";
    const MASTER_KEY: [u8; 16] = [0x33; 16];

    fn restored_client(server: &MockServer) -> MegaClient {
        let client = server.client();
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

    fn f_response(nodes: Vec<Value>, shared_keys: Option<Vec<Value>>) -> Vec<u8> {
        let mut body = serde_json::Map::new();
        body.insert("f".to_owned(), Value::Array(nodes));
        if let Some(shared_keys) = shared_keys {
            body.insert("ok".to_owned(), Value::Array(shared_keys));
        }
        http_json(&Value::Array(vec![Value::Object(body)]).to_string())
    }

    fn ug_response(version: &str, container: &[u8]) -> Vec<u8> {
        let body = json!([{
            "^!keys": {
                "av": base64_url_encode(container),
                "v": version,
            }
        }])
        .to_string();
        http_json(&body)
    }

    fn system_nodes() -> Vec<Value> {
        vec![
            json!({"h": "ROOT0001", "t": 2, "p": null, "u": null}),
            json!({"h": "INBX0001", "t": 3}),
            json!({"h": "TRSH0001", "t": 4}),
        ]
    }

    fn attributes_wire(name: &str, node_key: &[u8; 16]) -> String {
        let attributes = Attributes::new(name);
        let encrypted = attributes.encrypt(node_key).expect("encrypt attributes");
        base64_url_encode(&encrypted)
    }

    fn key_entry(handle: &str, key: &[u8], wrapping_key: &[u8; 16]) -> String {
        let encrypted = encrypt_key(key, wrapping_key).expect("encrypt node key");
        format!("{handle}:{}", base64_url_encode(&encrypted))
    }

    fn encrypted_share_key(share_key: &[u8; 16], master_key: &[u8; 16]) -> String {
        let encrypted = encrypt_key(share_key, master_key).expect("encrypt share key");
        base64_url_encode(&encrypted)
    }

    fn test_container(
        master_key: &[u8; 16],
        generation: u32,
        share_keys: &[(&str, [u8; 16], u8)],
    ) -> Vec<u8> {
        let mut plaintext = Vec::new();
        plaintext.push(4);
        plaintext.extend_from_slice(&[0, 0, 4]);
        plaintext.extend_from_slice(&generation.to_be_bytes());
        let mut entries = Vec::new();
        for (handle, key, flags) in share_keys {
            let handle_bytes = base64_decode(handle).expect("decode synthetic handle");
            assert_eq!(handle_bytes.len(), 6);
            entries.extend_from_slice(&handle_bytes);
            entries.extend_from_slice(key);
            entries.push(*flags);
        }
        plaintext.push(48);
        let len = entries.len();
        plaintext.push(((len >> 16) & 0xff) as u8);
        plaintext.push(((len >> 8) & 0xff) as u8);
        plaintext.push((len & 0xff) as u8);
        plaintext.extend_from_slice(&entries);

        let hk = Hkdf::<Sha256>::new(None, master_key);
        let mut wrapping_key = [0u8; 16];
        hk.expand(&[1u8], &mut wrapping_key)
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
    async fn nodes_decodes_own_tree_and_excludes_unsupported_nodes() {
        let dir_key = [0x41u8; 16];
        let file_key = [0x42u8; 16];
        let file_iv = [0x43u8; 8];
        let file_mac = [0x44u8; 8];
        let file_full_key = build_full_key(&file_key, &file_iv, &file_mac);
        let mut nodes = system_nodes();
        nodes.push(json!({
            "h": "DIR00001",
            "t": 1,
            "p": "ROOT0001",
            "u": "OWNER001",
            "a": attributes_wire("Documents", &dir_key),
            "k": key_entry("DIR00001", &dir_key, &MASTER_KEY),
            "ts": 1700000100
        }));
        nodes.push(json!({
            "h": "FILE0001",
            "t": 0,
            "p": "DIR00001",
            "u": "OWNER001",
            "a": attributes_wire("notes.txt", &file_key),
            "k": key_entry("FILE0001", &file_full_key, &MASTER_KEY),
            "ts": 1700000200,
            "s": 1234,
            "fa": "0:0*THUMB001"
        }));
        nodes.push(json!({
            "h": "MISS0001",
            "t": 0,
            "p": "ROOT0001",
            "a": attributes_wire("missing-key", &[0x45u8; 16]),
            "ts": 1700000300
        }));
        nodes.push(json!({
            "h": "BADK0001",
            "t": 1,
            "p": "ROOT0001",
            "a": "not-decoded",
            "k": "BADK0001:!!!not-base64!!!",
            "ts": 1700000400
        }));
        nodes.push(json!({
            "h": "UNKN0001",
            "t": 99,
            "p": "ROOT0001",
            "ts": 1700000500
        }));
        let server = MockServer::start(vec![f_response(nodes, None)]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let nodes = client.nodes(&cancel).await.expect("fetch nodes");
        let ids: Vec<&str> = nodes.iter().map(Node::id).collect();
        assert_eq!(
            ids,
            vec!["ROOT0001", "INBX0001", "TRSH0001", "DIR00001", "FILE0001"]
        );
        assert_eq!(nodes[0].node_type(), NodeType::Root);
        assert_eq!(nodes[1].node_type(), NodeType::Inbox);
        assert_eq!(nodes[2].node_type(), NodeType::Trash);
        let directory = &nodes[3];
        assert_eq!(directory.node_type(), NodeType::Directory);
        assert_eq!(directory.parent_id(), Some("ROOT0001"));
        assert_eq!(directory.name(), Some("Documents"));
        assert_eq!(directory.key(), Some(&dir_key));
        let file = &nodes[4];
        assert_eq!(file.node_type(), NodeType::File);
        assert_eq!(file.parent_id(), Some("DIR00001"));
        assert_eq!(file.name(), Some("notes.txt"));
        assert_eq!(file.size(), 1234);
        assert_eq!(file.full_key(), Some(file_full_key.as_slice()));
        assert_eq!(file.iv(), Some(&file_iv));
        assert_eq!(file.meta_mac(), Some(&file_mac));
        assert_eq!(file.file_attributes().len(), 1);
        assert_eq!(file.file_attributes()[0].handle(), "THUMB001");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[0].action(), "f");
        assert_eq!(requests[0].body, json!([{"a": "f", "c": 1}]));
        assert_eq!(requests[0].query_param("sid"), Some(RESTORED_SID));
    }

    #[tokio::test]
    async fn nodes_decodes_shared_nodes_from_ok_and_sk() {
        let share_key = [0x52u8; 16];
        let dir_key = [0x53u8; 16];
        let file_key = [0x54u8; 16];
        let file_iv = [0x55u8; 8];
        let file_mac = [0x56u8; 8];
        let file_full_key = build_full_key(&file_key, &file_iv, &file_mac);
        let mut nodes = system_nodes();
        nodes.push(json!({
            "h": "SDIR0001",
            "t": 1,
            "p": "ROOT0001",
            "u": "OWNER001",
            "a": attributes_wire("Shared Folder", &dir_key),
            "k": key_entry("SDIR0001", &dir_key, &share_key),
            "ts": 1700001100
        }));
        nodes.push(json!({
            "h": "SFIL0001",
            "t": 0,
            "p": "SDIR0001",
            "u": "OWNER001",
            "a": attributes_wire("Shared File", &file_key),
            "k": key_entry("SFIL0001", &file_full_key, &share_key),
            "ts": 1700001200,
            "s": 2048,
            "sk": encrypted_share_key(&share_key, &MASTER_KEY)
        }));
        let ok = vec![json!({
            "h": "SDIR0001",
            "k": encrypted_share_key(&share_key, &MASTER_KEY)
        })];
        let server = MockServer::start(vec![f_response(nodes, Some(ok))]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let nodes = client.nodes(&cancel).await.expect("fetch nodes");
        assert_eq!(nodes.len(), 5);
        let directory = nodes
            .iter()
            .find(|node| node.id() == "SDIR0001")
            .expect("shared directory");
        assert_eq!(directory.name(), Some("Shared Folder"));
        assert_eq!(directory.shared_key(), Some(&share_key));
        let file = nodes
            .iter()
            .find(|node| node.id() == "SFIL0001")
            .expect("shared file");
        assert_eq!(file.name(), Some("Shared File"));
        assert_eq!(file.shared_key(), Some(&share_key));
        assert_eq!(file.full_key(), Some(file_full_key.as_slice()));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].action(), "f");
        assert_eq!(requests[0].body, json!([{"a": "f", "c": 1}]));
    }

    #[tokio::test]
    async fn nodes_u_keys_share_keys_override_ok_for_same_handle() {
        let cached_share_key = [0x62u8; 16];
        let stale_share_key = [0x61u8; 16];
        let dir_key = [0x63u8; 16];
        let container = test_container(&MASTER_KEY, 2, &[("SHAR0001", cached_share_key, 3)]);
        let mut nodes = system_nodes();
        nodes.push(json!({
            "h": "SHAR0001",
            "t": 1,
            "p": "ROOT0001",
            "u": "OWNER001",
            "a": attributes_wire("UKeys Folder", &dir_key),
            "k": key_entry("SHAR0001", &dir_key, &cached_share_key),
            "ts": 1700002100
        }));
        let ok = vec![json!({
            "h": "SHAR0001",
            "k": encrypted_share_key(&stale_share_key, &MASTER_KEY)
        })];
        let server = MockServer::start(vec![
            ug_response("keys-version-2", &container),
            f_response(nodes, Some(ok)),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        client.load_keys(&cancel).await.expect("load keys");
        let nodes = client.nodes(&cancel).await.expect("fetch nodes");
        let directory = nodes
            .iter()
            .find(|node| node.id() == "SHAR0001")
            .expect("u_keys directory decodes with cached key");
        assert_eq!(directory.name(), Some("UKeys Folder"));
        assert_eq!(directory.shared_key(), Some(&cached_share_key));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].action(), "ug");
        assert_eq!(requests[0].body, json!([{"a": "ug", "v": 1}]));
        assert_eq!(requests[1].action(), "f");
        assert_eq!(requests[1].body, json!([{"a": "f", "c": 1}]));
    }

    #[tokio::test]
    async fn nodes_refreshes_u_keys_once_for_unseen_share_key_handle() {
        let share_key = [0x72u8; 16];
        let dir_key = [0x73u8; 16];
        let container = test_container(&MASTER_KEY, 4, &[("SHAR0002", share_key, 3)]);
        let mut nodes = system_nodes();
        nodes.push(json!({
            "h": "SDIR0002",
            "t": 1,
            "p": "ROOT0001",
            "u": "OWNER001",
            "a": attributes_wire("Refreshed Folder", &dir_key),
            "k": key_entry("SHAR0002", &dir_key, &share_key),
            "ts": 1700003100
        }));
        let server = MockServer::start(vec![
            f_response(nodes, None),
            ug_response("keys-version-4", &container),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let nodes = client.nodes(&cancel).await.expect("fetch nodes");
        let directory = nodes
            .iter()
            .find(|node| node.id() == "SDIR0002")
            .expect("shared node decoded after ^!keys refresh");
        assert_eq!(directory.name(), Some("Refreshed Folder"));
        assert_eq!(directory.shared_key(), Some(&share_key));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].action(), "f");
        assert_eq!(requests[0].body, json!([{"a": "f", "c": 1}]));
        assert_eq!(requests[1].action(), "ug");
        assert_eq!(requests[1].body, json!([{"a": "ug", "v": 1}]));
        for request in &requests {
            assert_eq!(request.query_param("sid"), Some(RESTORED_SID));
        }
    }

    #[tokio::test]
    async fn nodes_reloads_u_keys_once_for_multiple_unknown_handles() {
        let container = test_container(&MASTER_KEY, 5, &[("OTHER001", [0x81u8; 16], 3)]);
        let other_key = [0x82u8; 16];
        let mut nodes = system_nodes();
        for (node_id, share_handle) in [("UNKN0002", "SHAR0003"), ("UNKN0003", "SHAR0004")] {
            let dir_key = [0x83u8; 16];
            nodes.push(json!({
                "h": node_id,
                "t": 1,
                "p": "ROOT0001",
                "a": attributes_wire("Unknown Share", &dir_key),
                "k": key_entry(share_handle, &dir_key, &other_key),
                "ts": 1700004100
            }));
        }
        let server = MockServer::start(vec![
            f_response(nodes, None),
            ug_response("keys-version-5", &container),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let nodes = client.nodes(&cancel).await.expect("fetch nodes");
        let ids: Vec<&str> = nodes.iter().map(Node::id).collect();
        assert_eq!(ids, vec!["ROOT0001", "INBX0001", "TRSH0001"]);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].action(), "f");
        assert_eq!(requests[1].action(), "ug");
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.action() == "ug")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn nodes_legacy_account_falls_back_without_looping() {
        let share_key = [0x91u8; 16];
        let dir_key = [0x92u8; 16];
        let mut nodes_with_unknown = system_nodes();
        nodes_with_unknown.push(json!({
            "h": "SDIR0003",
            "t": 1,
            "p": "ROOT0001",
            "a": attributes_wire("Legacy Share", &dir_key),
            "k": key_entry("SHAR0005", &dir_key, &share_key),
            "ts": 1700005100
        }));
        let server = MockServer::start(vec![
            f_response(nodes_with_unknown, None),
            http_json("[{}]"),
            f_response(system_nodes(), None),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let first = client.nodes(&cancel).await.expect("first node list");
        let ids: Vec<&str> = first.iter().map(Node::id).collect();
        assert_eq!(ids, vec!["ROOT0001", "INBX0001", "TRSH0001"]);
        assert!(client.keys_are_legacy());

        let second = client.nodes(&cancel).await.expect("second node list");
        assert_eq!(second.len(), 3);

        let requests = server.requests().await;
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["f", "ug", "f"]);
    }

    #[tokio::test]
    async fn children_filters_direct_children_by_parent_id() {
        let root_key = [0xA1u8; 16];
        let dir_key = [0xA2u8; 16];
        let file_key = [0xA3u8; 16];
        let file_full_key = build_full_key(&file_key, &[0xA4u8; 8], &[0xA5u8; 8]);
        let mut nodes = system_nodes();
        nodes.push(json!({
            "h": "DIR00001",
            "t": 1,
            "p": "ROOT0001",
            "a": attributes_wire("Folder One", &dir_key),
            "k": key_entry("DIR00001", &dir_key, &MASTER_KEY)
        }));
        nodes.push(json!({
            "h": "DIR00002",
            "t": 1,
            "p": "ROOT0001",
            "a": attributes_wire("Folder Two", &root_key),
            "k": key_entry("DIR00002", &root_key, &MASTER_KEY)
        }));
        nodes.push(json!({
            "h": "FILE0002",
            "t": 0,
            "p": "ROOT0001",
            "a": attributes_wire("root.txt", &file_key),
            "k": key_entry("FILE0002", &file_full_key, &MASTER_KEY),
            "s": 10
        }));
        nodes.push(json!({
            "h": "FILE0001",
            "t": 0,
            "p": "DIR00001",
            "a": attributes_wire("nested.txt", &file_key),
            "k": key_entry("FILE0001", &file_full_key, &MASTER_KEY),
            "s": 20
        }));
        let response = f_response(nodes, None);
        let server = MockServer::start(vec![response.clone(), response.clone(), response]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let all = client.nodes(&cancel).await.expect("all nodes");
        let root = all
            .iter()
            .find(|node| node.node_type() == NodeType::Root)
            .expect("root node");
        let children = client.children(root, &cancel).await.expect("children");
        let ids: Vec<&str> = children.iter().map(Node::id).collect();
        assert_eq!(ids, vec!["DIR00001", "DIR00002", "FILE0002"]);
        assert!(children
            .iter()
            .all(|node| node.parent_id() == Some("ROOT0001")));

        let folder_one = all
            .iter()
            .find(|node| node.id() == "DIR00001")
            .expect("folder one");
        let server_requests_handle = server.requests();
        let nested = client
            .children(folder_one, &cancel)
            .await
            .expect("nested children");
        let nested_ids: Vec<&str> = nested.iter().map(Node::id).collect();
        assert_eq!(nested_ids, vec!["FILE0001"]);
        let _ = server_requests_handle.await;
    }

    #[tokio::test]
    async fn nodes_and_children_require_session() {
        let server = MockServer::start(Vec::new()).await;
        let client = server.client();
        let cancel = CancellationToken::new();
        assert!(matches!(
            client.nodes(&cancel).await,
            Err(Error::NotLoggedIn)
        ));
        let parent = Node::from_parts(NodeParts {
            id: "ROOT0001".to_owned(),
            node_type: NodeType::Root,
            parent_id: None,
            owner: None,
            name: None,
            fingerprint: None,
            size: 0,
            creation_time: 0,
            modification_date: None,
            file_attributes: Vec::new(),
            keys: None,
        });
        assert!(matches!(
            client.children(&parent, &cancel).await,
            Err(Error::NotLoggedIn)
        ));
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn nodes_caches_trash_by_type_and_logout_clears_it() {
        let mut first_nodes = vec![json!({"h": "ROOT0001", "t": 2, "p": null, "u": null})];
        first_nodes.push(json!({"h": "TRSH0001", "t": 4}));
        let mut second_nodes = vec![json!({"h": "ROOT0001", "t": 2, "p": null, "u": null})];
        second_nodes.push(json!({"h": "TRSH0002", "t": 4}));
        let server = MockServer::start(vec![
            f_response(first_nodes, None),
            f_response(second_nodes, None),
            http_json("[{}]"),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        client.nodes(&cancel).await.expect("first node list");
        let cached = client.cached_trash_node().expect("cached trash");
        assert_eq!(cached.id(), "TRSH0001");

        client.nodes(&cancel).await.expect("second node list");
        let cached = client.cached_trash_node().expect("cached trash remains");
        assert_eq!(cached.id(), "TRSH0001");

        client.logout(&cancel).await.expect("logout");
        assert!(!client.is_logged_in());
        assert!(client.cached_trash_node().is_none());
        let debug = format!("{client:?}");
        assert!(debug.contains("NodeCache"));
        assert!(debug.contains("trash_node_id: None"));

        let requests = server.requests().await;
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["f", "f", "sml"]);
        assert_eq!(requests[2].body, json!([{"a": "sml"}]));
    }

    #[tokio::test]
    async fn nodes_malformed_response_is_unexpected_without_echoing_payload() {
        let marker = "synthetic-response-marker";
        let server = MockServer::start(vec![http_json(&format!(r#"[{{"f":"{marker}"}}]"#))]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let error = client
            .nodes(&cancel)
            .await
            .expect_err("malformed nodes response");
        assert!(matches!(error, Error::UnexpectedResponse(_)));
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(marker));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
    }
}
