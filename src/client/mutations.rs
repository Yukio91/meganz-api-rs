//! Node mutations: folder creation, rename, move and delete.

use rand::RngCore;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::crypto::attributes::Attributes;
use crate::crypto::encrypt_key;
use crate::error::Error;
use crate::model::node::{decode_node, NodeInput, ShareKeyMap};
use crate::model::{Node, NodeType};
use crate::protocol::mutations::{DeleteNodeRequest, MoveNodeRequest};
use crate::protocol::{ApiRequest, CreateFolderRequest, GetNodesResponse, RawNode, RenameRequest};
use crate::util::base64_url_encode;

use super::MegaClient;

impl MegaClient {
    fn merged_share_keys(&self, response: &GetNodesResponse, master_key: &[u8; 16]) -> ShareKeyMap {
        let mut share_keys = response.share_keys(master_key);
        for (handle, key) in self.cached_share_keys() {
            share_keys.insert(handle, key);
        }
        share_keys
    }

    async fn refreshed_node(
        &self,
        node_id: &str,
        cancel: &CancellationToken,
    ) -> Result<Node, Error> {
        let refreshed = self.nodes(cancel).await?;
        refreshed
            .into_iter()
            .find(|candidate| candidate.id() == node_id)
            .ok_or_else(|| Error::UnexpectedResponse("refreshed node not found".to_owned()))
    }

    /// Creates a folder named `name` under `parent` with `p`.
    ///
    /// Validates that `name` is non-empty and `parent` is not a file before
    /// any request. Generates a random 16-byte node key, encrypts the
    /// `{"n":name}` attributes with it, wraps the key with the account master
    /// key and decodes the created node from the response `f` list. Requires
    /// an active session; returns [`Error::NotLoggedIn`] before any request
    /// when logged out. Malformed or undecodable responses return
    /// [`Error::UnexpectedResponse`] without echoing the payload.
    pub async fn create_folder(
        &self,
        name: &str,
        parent: &Node,
        cancel: &CancellationToken,
    ) -> Result<Node, Error> {
        if name.is_empty() {
            return Err(Error::InvalidInput(
                "folder name must not be empty".to_owned(),
            ));
        }
        if parent.node_type() == NodeType::File {
            return Err(Error::InvalidInput(
                "parent node must not be a file".to_owned(),
            ));
        }
        let master_key = Zeroizing::new(self.master_key()?);
        let mut node_key = Zeroizing::new([0u8; 16]);
        rand::rngs::OsRng.fill_bytes(&mut node_key[..]);
        let encrypted_attributes = Zeroizing::new(Attributes::new(name).encrypt(&node_key[..])?);
        let encrypted_key = Zeroizing::new(encrypt_key(&node_key[..], &master_key[..])?);
        let request: ApiRequest = CreateFolderRequest::new(
            parent.id(),
            base64_url_encode(encrypted_attributes.as_slice()),
            base64_url_encode(encrypted_key.as_slice()),
        )
        .into();
        let value = self.execute_with_session(&request, &[], cancel).await?;
        let response: GetNodesResponse = serde_json::from_value(value)
            .map_err(|_| Error::UnexpectedResponse("invalid create folder response".to_owned()))?;
        let share_keys = self.merged_share_keys(&response, &master_key);
        response
            .nodes
            .iter()
            .find_map(|raw| decode_raw_node(raw, &master_key, &share_keys))
            .ok_or_else(|| Error::UnexpectedResponse("invalid create folder response".to_owned()))
    }

    /// Renames `node` to `new_name` with `a` and returns the refreshed node.
    ///
    /// Only file and directory nodes with key material are accepted; the new
    /// name must be non-empty. The attributes are re-encrypted with the node
    /// key while preserving the serialized fingerprint (`c`). After the
    /// mutation succeeds, nodes are re-fetched and the node matching
    /// `node.id()` is returned. Validation failures return
    /// [`Error::InvalidInput`] before any request; a logged-out client returns
    /// [`Error::NotLoggedIn`] before any request. A missing refreshed node
    /// returns [`Error::UnexpectedResponse`].
    pub async fn rename(
        &self,
        node: &Node,
        new_name: &str,
        cancel: &CancellationToken,
    ) -> Result<Node, Error> {
        if !matches!(node.node_type(), NodeType::File | NodeType::Directory) {
            return Err(Error::InvalidInput(
                "only files and directories can be renamed".to_owned(),
            ));
        }
        if new_name.is_empty() {
            return Err(Error::InvalidInput(
                "node name must not be empty".to_owned(),
            ));
        }
        let node_key = node
            .key()
            .ok_or_else(|| Error::InvalidInput("node has no key material".to_owned()))?;
        let attributes = match node.fingerprint() {
            Some(fingerprint) => Attributes::with_fingerprint(new_name, fingerprint),
            None => Attributes::new(new_name),
        };
        let encrypted_attributes = Zeroizing::new(attributes.encrypt(node_key)?);
        let request: ApiRequest = RenameRequest::new(
            node.id(),
            base64_url_encode(encrypted_attributes.as_slice()),
        )
        .into();
        let _ = self.execute_with_session(&request, &[], cancel).await?;
        self.refreshed_node(node.id(), cancel).await
    }

    /// Moves `node` under `destination` with `m` and returns the refreshed node.
    ///
    /// Only file and directory source nodes are accepted, and the destination
    /// must not be a file. Validation failures return [`Error::InvalidInput`]
    /// before any request. After the mutation succeeds, nodes are re-fetched
    /// and the node matching `node.id()` is returned. A logged-out client
    /// returns [`Error::NotLoggedIn`] before any request; a missing refreshed
    /// node returns [`Error::UnexpectedResponse`].
    pub async fn move_node(
        &self,
        node: &Node,
        destination: &Node,
        cancel: &CancellationToken,
    ) -> Result<Node, Error> {
        if !matches!(node.node_type(), NodeType::File | NodeType::Directory) {
            return Err(Error::InvalidInput(
                "only files and directories can be moved".to_owned(),
            ));
        }
        if destination.node_type() == NodeType::File {
            return Err(Error::InvalidInput(
                "destination node must not be a file".to_owned(),
            ));
        }
        let request: ApiRequest = MoveNodeRequest::new(node.id(), destination.id()).into();
        let _ = self.execute_with_session(&request, &[], cancel).await?;
        self.refreshed_node(node.id(), cancel).await
    }

    /// Deletes `node` permanently with `d`, or moves it to trash with `m`.
    ///
    /// Only file and directory nodes are accepted; roots, inbox, trash and
    /// other non-mutable nodes return [`Error::InvalidInput`] before any
    /// request. When `move_to_trash` is true, the cached trash root id is
    /// used as the `m` destination (fetching nodes once if the cache is
    /// empty) and the node is refreshed through [`MegaClient::move_node`].
    /// When false, `d` is sent for `node.id()`. A logged-out client returns
    /// [`Error::NotLoggedIn`] before any request; a missing trash node returns
    /// [`Error::UnexpectedResponse`].
    pub async fn delete(
        &self,
        node: &Node,
        move_to_trash: bool,
        cancel: &CancellationToken,
    ) -> Result<(), Error> {
        if !matches!(node.node_type(), NodeType::File | NodeType::Directory) {
            return Err(Error::InvalidInput(
                "only files and directories can be deleted".to_owned(),
            ));
        }
        if move_to_trash {
            let trash = match self.cached_trash_node() {
                Some(trash) => trash,
                None => {
                    let _ = self.nodes(cancel).await?;
                    match self.cached_trash_node() {
                        Some(trash) => trash,
                        None => {
                            return Err(Error::UnexpectedResponse(
                                "trash node not found".to_owned(),
                            ))
                        }
                    }
                }
            };
            let _ = self.move_node(node, &trash, cancel).await?;
        } else {
            let request: ApiRequest = DeleteNodeRequest::new(node.id()).into();
            let _ = self.execute_with_session(&request, &[], cancel).await?;
        }
        Ok(())
    }
}

fn decode_raw_node(raw: &RawNode, master_key: &[u8; 16], share_keys: &ShareKeyMap) -> Option<Node> {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::time::Duration;

    use serde_json::{json, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    use crate::crypto::decrypt_key;
    use crate::crypto::file_cipher::build_full_key;
    use crate::model::node::{NodeKeys, NodeParts};
    use crate::model::LogonSessionToken;
    use crate::options::ClientOptions;
    use crate::transport::HttpTransport;
    use crate::util::{base64_decode, serialize_long};

    const RESTORED_SID: &str = "synthetic-restored-sid";
    const MASTER_KEY: [u8; 16] = [0x33; 16];

    type TestResponder = Box<dyn Fn(&CapturedRequest) -> Vec<u8> + Send + 'static>;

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

    fn f_response(nodes: Vec<Value>) -> Vec<u8> {
        http_json(&json!([{"f": nodes}]).to_string())
    }

    fn fingerprint_with_mtime(seed: u8, mtime: u64) -> String {
        let mut bytes = vec![seed; 16];
        bytes.extend_from_slice(&serialize_long(mtime));
        base64_url_encode(&bytes)
    }

    fn attributes_wire(name: &str, fingerprint: Option<&str>, node_key: &[u8; 16]) -> String {
        let attributes = match fingerprint {
            Some(fingerprint) => Attributes::with_fingerprint(name, fingerprint),
            None => Attributes::new(name),
        };
        let encrypted = attributes.encrypt(node_key).expect("encrypt attributes");
        base64_url_encode(&encrypted)
    }

    fn key_entry(handle: &str, key: &[u8], wrapping_key: &[u8; 16]) -> String {
        let encrypted = encrypt_key(key, wrapping_key).expect("encrypt node key");
        format!("{handle}:{}", base64_url_encode(&encrypted))
    }

    fn node_without_keys(id: &str, node_type: NodeType) -> Node {
        Node::from_parts(NodeParts {
            id: id.to_owned(),
            node_type,
            parent_id: None,
            owner: None,
            name: None,
            fingerprint: None,
            size: 0,
            creation_time: 0,
            modification_date: None,
            file_attributes: Vec::new(),
            keys: None,
        })
    }

    fn node_with_key(id: &str, node_type: NodeType, key: [u8; 16]) -> Node {
        Node::from_parts(NodeParts {
            id: id.to_owned(),
            node_type,
            parent_id: None,
            owner: None,
            name: None,
            fingerprint: None,
            size: 0,
            creation_time: 0,
            modification_date: None,
            file_attributes: Vec::new(),
            keys: Some(NodeKeys::new(key, key.to_vec(), None, None, None)),
        })
    }

    fn root_wire() -> Value {
        json!({"h": "ROOT0001", "t": 2, "p": null, "u": null})
    }

    fn trash_wire() -> Value {
        json!({"h": "TRSH0001", "t": 4})
    }

    fn directory_wire(id: &str, parent: &str, name: &str) -> Value {
        let key = [0x41u8; 16];
        json!({
            "h": id,
            "t": 1,
            "p": parent,
            "u": "OWNER001",
            "a": attributes_wire(name, None, &key),
            "k": key_entry(id, &key, &MASTER_KEY),
            "ts": 1_700_000_100i64
        })
    }

    fn file_wire(id: &str, parent: &str, name: &str) -> Value {
        let key = [0x51u8; 16];
        let iv = [0x52u8; 8];
        let meta_mac = [0x53u8; 8];
        let full_key = build_full_key(&key, &iv, &meta_mac);
        json!({
            "h": id,
            "t": 0,
            "p": parent,
            "u": "OWNER001",
            "a": attributes_wire(name, None, &key),
            "k": key_entry(id, &full_key, &MASTER_KEY),
            "s": 123,
            "ts": 1_700_000_200i64
        })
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
            let responders: Vec<TestResponder> = responses
                .into_iter()
                .map(|response| {
                    let responder: TestResponder =
                        Box::new(move |_request: &CapturedRequest| response.clone());
                    responder
                })
                .collect();
            Self::start_with(responders).await
        }

        async fn start_with(responders: Vec<TestResponder>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback");
            let addr = listener.local_addr().expect("loopback address");
            let handle = tokio::spawn(async move {
                let mut captured = Vec::with_capacity(responders.len());
                for responder in responders {
                    let (mut stream, _) = listener.accept().await.expect("accept request");
                    let request = read_request(&mut stream).await;
                    let response = responder(&request);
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
    async fn create_folder_sends_p_encrypts_and_decodes_created_node() {
        let responder: TestResponder = Box::new(|request: &CapturedRequest| {
            let node = &request.body[0]["n"][0];
            let attributes = node["a"].as_str().expect("attributes field").to_owned();
            let key = node["k"].as_str().expect("key field");
            let body = json!([{
                "f": [{
                    "h": "NEWF0001",
                    "t": 1,
                    "p": "ROOT0001",
                    "u": "OWNER001",
                    "a": attributes,
                    "k": format!("NEWF0001:{key}"),
                    "ts": 1_700_000_100i64
                }]
            }]);
            http_json(&body.to_string())
        });
        let server = MockServer::start_with(vec![responder]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let parent = node_without_keys("ROOT0001", NodeType::Root);

        let created = client
            .create_folder("New Folder", &parent, &cancel)
            .await
            .expect("create folder");

        assert_eq!(created.id(), "NEWF0001");
        assert_eq!(created.node_type(), NodeType::Directory);
        assert_eq!(created.parent_id(), Some("ROOT0001"));
        assert_eq!(created.owner(), Some("OWNER001"));
        assert_eq!(created.name(), Some("New Folder"));
        assert_eq!(created.creation_time(), 1_700_000_100);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/cs");
        assert_eq!(request.action(), "p");
        assert_eq!(request.query_param("sid"), Some(RESTORED_SID));
        let body = request.body.as_array().expect("request envelope");
        assert_eq!(body.len(), 1);
        let object = body[0].as_object().expect("request object");
        assert_eq!(object.len(), 3);
        assert_eq!(object["a"].as_str(), Some("p"));
        assert_eq!(object["t"].as_str(), Some("ROOT0001"));
        let nodes = object["n"].as_array().expect("nodes array");
        assert_eq!(nodes.len(), 1);
        let node = nodes[0].as_object().expect("folder entry");
        assert_eq!(node.len(), 4);
        assert_eq!(node["h"].as_str(), Some("xxxxxxxx"));
        assert_eq!(node["t"].as_i64(), Some(1));
        let attributes_b64 = node["a"].as_str().expect("attributes string");
        let key_b64 = node["k"].as_str().expect("key string");
        assert_eq!(
            request.body,
            json!([{
                "a": "p",
                "t": "ROOT0001",
                "n": [{
                    "h": "xxxxxxxx",
                    "t": 1,
                    "a": attributes_b64,
                    "k": key_b64
                }]
            }])
        );

        let encrypted_attributes = base64_decode(attributes_b64).expect("decode attributes");
        let encrypted_key = base64_decode(key_b64).expect("decode key");
        assert_eq!(encrypted_key.len(), 16);
        let node_key = decrypt_key(&encrypted_key, &MASTER_KEY).expect("decrypt node key");
        let node_key_array: [u8; 16] = node_key.as_slice().try_into().expect("16-byte node key");
        let attributes =
            Attributes::decrypt(&encrypted_attributes, &node_key_array).expect("decrypt attrs");
        assert_eq!(attributes, Attributes::new("New Folder"));
        assert_eq!(created.key(), Some(&node_key_array));
        assert_eq!(created.full_key(), Some(node_key_array.as_slice()));
    }

    #[tokio::test]
    async fn create_folder_rejects_invalid_input_before_network() {
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let root = node_without_keys("ROOT0001", NodeType::Root);
        let file = node_without_keys("FILE0001", NodeType::File);

        assert!(matches!(
            client.create_folder("", &root, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.create_folder("Folder", &file, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.create_folder("", &file, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn create_folder_malformed_response_hides_payload() {
        let marker = "synthetic-mutation-marker";
        let response = http_json(&format!(r#"[{{"f":"{marker}"}}]"#));
        let server = MockServer::start(vec![response]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let parent = node_without_keys("ROOT0001", NodeType::Root);

        let error = client
            .create_folder("Folder", &parent, &cancel)
            .await
            .expect_err("malformed create response");
        assert!(matches!(error, Error::UnexpectedResponse(_)));
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(marker));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].action(), "p");
    }

    #[tokio::test]
    async fn rename_reencrypts_attributes_preserving_fingerprint_and_refreshes() {
        let dir_key = [0x41u8; 16];
        let fingerprint = fingerprint_with_mtime(0x42, 1_700_001_000);
        let root = json!({"h": "ROOT0001", "t": 2, "p": null, "u": null});
        let original = json!({
            "h": "DIR00001",
            "t": 1,
            "p": "ROOT0001",
            "u": "OWNER001",
            "a": attributes_wire("Old Folder", Some(&fingerprint), &dir_key),
            "k": key_entry("DIR00001", &dir_key, &MASTER_KEY),
            "ts": 1_700_000_500i64
        });
        let updated = json!({
            "h": "DIR00001",
            "t": 1,
            "p": "ROOT0001",
            "u": "OWNER001",
            "a": attributes_wire("Renamed Folder", Some(&fingerprint), &dir_key),
            "k": key_entry("DIR00001", &dir_key, &MASTER_KEY),
            "ts": 1_700_000_500i64
        });
        let server = MockServer::start(vec![
            f_response(vec![root.clone(), original]),
            http_json("[{}]"),
            f_response(vec![root, updated]),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let all = client.nodes(&cancel).await.expect("initial nodes");
        let before = all
            .iter()
            .find(|node| node.id() == "DIR00001")
            .expect("original directory");
        assert_eq!(before.name(), Some("Old Folder"));
        assert_eq!(before.fingerprint(), Some(fingerprint.as_str()));
        assert_eq!(before.modification_date(), Some(1_700_001_000));

        let renamed = client
            .rename(before, "Renamed Folder", &cancel)
            .await
            .expect("rename");
        assert_eq!(renamed.id(), "DIR00001");
        assert_eq!(renamed.node_type(), NodeType::Directory);
        assert_eq!(renamed.parent_id(), Some("ROOT0001"));
        assert_eq!(renamed.owner(), Some("OWNER001"));
        assert_eq!(renamed.name(), Some("Renamed Folder"));
        assert_eq!(renamed.fingerprint(), Some(fingerprint.as_str()));
        assert_eq!(renamed.modification_date(), Some(1_700_001_000));
        assert_eq!(renamed.key(), Some(&dir_key));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["f", "a", "f"]);
        let rename_request = &requests[1];
        assert_eq!(rename_request.method, "POST");
        assert_eq!(rename_request.path, "/cs");
        assert_eq!(rename_request.query_param("sid"), Some(RESTORED_SID));
        let object = rename_request.body[0]
            .as_object()
            .expect("rename request object");
        assert_eq!(object.len(), 3);
        assert_eq!(object["a"].as_str(), Some("a"));
        assert_eq!(object["n"].as_str(), Some("DIR00001"));
        let attr_b64 = object["attr"].as_str().expect("attr string");
        assert_eq!(
            rename_request.body,
            json!([{"a": "a", "n": "DIR00001", "attr": attr_b64}])
        );
        let encrypted = base64_decode(attr_b64).expect("decode attributes");
        let decoded_attrs = Attributes::decrypt(&encrypted, &dir_key).expect("decrypt attrs");
        assert_eq!(
            decoded_attrs,
            Attributes::with_fingerprint("Renamed Folder", &fingerprint)
        );
        assert_eq!(decoded_attrs.modification_date(), Some(1_700_001_000));
        assert_eq!(requests[2].body, json!([{"a": "f", "c": 1}]));
    }

    #[tokio::test]
    async fn rename_file_without_fingerprint_omits_c_and_returns_refreshed_node() {
        let file_key = [0x51u8; 16];
        let file_iv = [0x52u8; 8];
        let file_mac = [0x53u8; 8];
        let file_full_key = build_full_key(&file_key, &file_iv, &file_mac);
        let root = json!({"h": "ROOT0001", "t": 2, "p": null, "u": null});
        let original = json!({
            "h": "FILE0001",
            "t": 0,
            "p": "ROOT0001",
            "u": "OWNER001",
            "a": attributes_wire("old.bin", None, &file_key),
            "k": key_entry("FILE0001", &file_full_key, &MASTER_KEY),
            "s": 123,
            "ts": 1_700_000_600i64
        });
        let updated = json!({
            "h": "FILE0001",
            "t": 0,
            "p": "ROOT0001",
            "u": "OWNER001",
            "a": attributes_wire("new.bin", None, &file_key),
            "k": key_entry("FILE0001", &file_full_key, &MASTER_KEY),
            "s": 123,
            "ts": 1_700_000_600i64
        });
        let server = MockServer::start(vec![
            f_response(vec![root.clone(), original]),
            http_json("[{}]"),
            f_response(vec![root, updated]),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let all = client.nodes(&cancel).await.expect("initial nodes");
        let before = all
            .iter()
            .find(|node| node.id() == "FILE0001")
            .expect("original file");
        let renamed = client
            .rename(before, "new.bin", &cancel)
            .await
            .expect("rename file");
        assert_eq!(renamed.node_type(), NodeType::File);
        assert_eq!(renamed.name(), Some("new.bin"));
        assert_eq!(renamed.fingerprint(), None);
        assert_eq!(renamed.modification_date(), None);
        assert_eq!(renamed.size(), 123);
        assert_eq!(renamed.key(), Some(&file_key));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        let attr_b64 = requests[1].body[0]["attr"].as_str().expect("attr string");
        let encrypted = base64_decode(attr_b64).expect("decode attributes");
        let decoded_attrs = Attributes::decrypt(&encrypted, &file_key).expect("decrypt attrs");
        assert_eq!(decoded_attrs, Attributes::new("new.bin"));
        assert_eq!(decoded_attrs.fingerprint, None);
    }

    #[tokio::test]
    async fn rename_rejects_invalid_input_before_network() {
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let directory = node_with_key("DIR00001", NodeType::Directory, [0x61; 16]);
        let root = node_without_keys("ROOT0001", NodeType::Root);
        let inbox = node_without_keys("INBX0001", NodeType::Inbox);
        let trash = node_without_keys("TRSH0001", NodeType::Trash);
        let no_key_directory = node_without_keys("DIR00002", NodeType::Directory);

        assert!(matches!(
            client.rename(&directory, "", &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.rename(&root, "Name", &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.rename(&inbox, "Name", &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.rename(&trash, "Name", &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.rename(&no_key_directory, "Name", &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn rename_refresh_without_matching_node_returns_unexpected() {
        let directory = node_with_key("DIR00001", NodeType::Directory, [0x71; 16]);
        let root = json!({"h": "ROOT0001", "t": 2, "p": null, "u": null});
        let server = MockServer::start(vec![http_json("[{}]"), f_response(vec![root])]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let error = client
            .rename(&directory, "New Name", &cancel)
            .await
            .expect_err("missing refreshed node");
        assert!(matches!(error, Error::UnexpectedResponse(_)));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].action(), "a");
        assert_eq!(requests[1].action(), "f");
    }

    #[tokio::test]
    async fn mutations_require_session_before_network() {
        let server = MockServer::start(Vec::new()).await;
        let client = server.client();
        let cancel = CancellationToken::new();
        let root = node_without_keys("ROOT0001", NodeType::Root);
        let directory = node_with_key("DIR00001", NodeType::Directory, [0x81; 16]);

        assert!(matches!(
            client.create_folder("Folder", &root, &cancel).await,
            Err(Error::NotLoggedIn)
        ));
        assert!(matches!(
            client.rename(&directory, "Name", &cancel).await,
            Err(Error::NotLoggedIn)
        ));
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn move_node_sends_m_and_returns_refreshed_node() {
        let server = MockServer::start(vec![
            f_response(vec![
                root_wire(),
                directory_wire("DIR00001", "ROOT0001", "Destination"),
                file_wire("FILE0001", "ROOT0001", "report.bin"),
            ]),
            http_json("[{}]"),
            f_response(vec![
                root_wire(),
                directory_wire("DIR00001", "ROOT0001", "Destination"),
                file_wire("FILE0001", "DIR00001", "report.bin"),
            ]),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let all = client.nodes(&cancel).await.expect("initial nodes");
        let file = all
            .iter()
            .find(|node| node.id() == "FILE0001")
            .expect("source file");
        let destination = all
            .iter()
            .find(|node| node.id() == "DIR00001")
            .expect("destination directory");

        let moved = client
            .move_node(file, destination, &cancel)
            .await
            .expect("move node");
        assert_eq!(moved.id(), "FILE0001");
        assert_eq!(moved.node_type(), NodeType::File);
        assert_eq!(moved.parent_id(), Some("DIR00001"));
        assert_eq!(moved.name(), Some("report.bin"));
        assert_eq!(moved.size(), 123);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["f", "m", "f"]);
        assert_eq!(requests[1].method, "POST");
        assert_eq!(requests[1].path, "/cs");
        assert_eq!(requests[1].query_param("sid"), Some(RESTORED_SID));
        assert_eq!(
            requests[1].body,
            json!([{"a": "m", "n": "FILE0001", "t": "DIR00001"}])
        );
        assert_eq!(requests[2].body, json!([{"a": "f", "c": 1}]));
    }

    #[tokio::test]
    async fn delete_to_trash_uses_cached_trash_and_refreshes() {
        let server = MockServer::start(vec![
            f_response(vec![
                root_wire(),
                trash_wire(),
                file_wire("FILE0001", "ROOT0001", "report.bin"),
            ]),
            http_json("[{}]"),
            f_response(vec![
                root_wire(),
                trash_wire(),
                file_wire("FILE0001", "TRSH0001", "report.bin"),
            ]),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let all = client.nodes(&cancel).await.expect("initial nodes");
        let file = all
            .iter()
            .find(|node| node.id() == "FILE0001")
            .expect("source file");

        client
            .delete(file, true, &cancel)
            .await
            .expect("move to trash");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["f", "m", "f"]);
        assert_eq!(
            requests[1].body,
            json!([{"a": "m", "n": "FILE0001", "t": "TRSH0001"}])
        );
        assert_eq!(requests[2].body, json!([{"a": "f", "c": 1}]));
    }

    #[tokio::test]
    async fn delete_to_trash_loads_nodes_when_cache_is_empty() {
        let server = MockServer::start(vec![
            f_response(vec![
                root_wire(),
                trash_wire(),
                file_wire("FILE0001", "ROOT0001", "report.bin"),
            ]),
            http_json("[{}]"),
            f_response(vec![
                root_wire(),
                trash_wire(),
                file_wire("FILE0001", "TRSH0001", "report.bin"),
            ]),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let file = node_without_keys("FILE0001", NodeType::File);

        client
            .delete(&file, true, &cancel)
            .await
            .expect("move to trash");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["f", "m", "f"]);
        assert_eq!(requests[0].body, json!([{"a": "f", "c": 1}]));
        assert_eq!(
            requests[1].body,
            json!([{"a": "m", "n": "FILE0001", "t": "TRSH0001"}])
        );
    }

    #[tokio::test]
    async fn delete_permanently_sends_d_without_refresh() {
        let server = MockServer::start(vec![http_json("[{}]")]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let file = node_without_keys("FILE0001", NodeType::File);

        client
            .delete(&file, false, &cancel)
            .await
            .expect("permanent delete");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].action(), "d");
        assert_eq!(requests[0].body, json!([{"a": "d", "n": "FILE0001"}]));
    }

    #[tokio::test]
    async fn move_and_delete_reject_invalid_nodes_before_network() {
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let root = node_without_keys("ROOT0001", NodeType::Root);
        let inbox = node_without_keys("INBX0001", NodeType::Inbox);
        let trash = node_without_keys("TRSH0001", NodeType::Trash);
        let directory = node_without_keys("DIR00001", NodeType::Directory);
        let file = node_without_keys("FILE0001", NodeType::File);

        assert!(matches!(
            client.move_node(&root, &directory, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.move_node(&inbox, &root, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.move_node(&trash, &root, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.move_node(&file, &file, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.delete(&root, true, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.delete(&inbox, true, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.delete(&trash, true, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.delete(&root, false, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.delete(&inbox, false, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            client.delete(&trash, false, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn move_and_delete_require_session_before_network() {
        let server = MockServer::start(Vec::new()).await;
        let client = server.client();
        let cancel = CancellationToken::new();
        let directory = node_without_keys("DIR00001", NodeType::Directory);
        let file = node_without_keys("FILE0001", NodeType::File);

        assert!(matches!(
            client.move_node(&file, &directory, &cancel).await,
            Err(Error::NotLoggedIn)
        ));
        assert!(matches!(
            client.delete(&file, true, &cancel).await,
            Err(Error::NotLoggedIn)
        ));
        assert!(matches!(
            client.delete(&file, false, &cancel).await,
            Err(Error::NotLoggedIn)
        ));
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn delete_to_trash_without_trash_node_returns_unexpected() {
        let server = MockServer::start(vec![f_response(vec![root_wire()])]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let file = node_without_keys("FILE0001", NodeType::File);

        assert!(matches!(
            client.delete(&file, true, &cancel).await,
            Err(Error::UnexpectedResponse(_))
        ));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].action(), "f");
    }

    #[tokio::test]
    async fn move_node_refresh_without_matching_node_returns_unexpected() {
        let server =
            MockServer::start(vec![http_json("[{}]"), f_response(vec![root_wire()])]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let directory = node_without_keys("DIR00001", NodeType::Directory);
        let file = node_without_keys("FILE0001", NodeType::File);

        assert!(matches!(
            client.move_node(&file, &directory, &cancel).await,
            Err(Error::UnexpectedResponse(_))
        ));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].action(), "m");
        assert_eq!(requests[1].action(), "f");
    }
}
