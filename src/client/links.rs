//! Public link export and resolution.

use tokio_util::sync::CancellationToken;

use crate::crypto::attributes::Attributes;
use crate::crypto::file_cipher::split_full_key;
use crate::error::Error;
use crate::model::link::{parse_public_file_attributes, PublicLink};
use crate::model::node::{NodeKeys, NodeParts};
use crate::model::{Node, NodeType};
use crate::protocol::{
    ApiRequest, DownloadUrlResponse, GetDownloadLinkRequest, GetDownloadUrlRequest,
};
use crate::util::{base64_decode, base64_url_encode};

use super::MegaClient;

impl MegaClient {
    /// Exports `node` as a public file download link.
    ///
    /// Sends `l` with `{n:id}` and builds
    /// `<web_base_url>/file/<handle>#<base64url(full_key)>` from the returned
    /// export handle and the node's 32-byte full key. The returned URL embeds
    /// secret key material.
    ///
    /// Folder and other non-file nodes, as well as file nodes without a
    /// 32-byte full key, are rejected with [`Error::InvalidInput`] before any
    /// request. Requires an active session; returns [`Error::NotLoggedIn`]
    /// before any request when logged out. Malformed responses return
    /// [`Error::UnexpectedResponse`] without echoing the payload.
    pub async fn download_link(
        &self,
        node: &Node,
        cancel: &CancellationToken,
    ) -> Result<String, Error> {
        if node.node_type() != NodeType::File {
            return Err(Error::InvalidInput(
                "only file nodes can be exported as links".to_owned(),
            ));
        }
        let full_key = match node.full_key() {
            Some(key) => key,
            None => return Err(Error::InvalidInput("node has no key material".to_owned())),
        };
        if full_key.len() != 32 {
            return Err(Error::InvalidInput(
                "file node key must be 32 bytes".to_owned(),
            ));
        }

        let request: ApiRequest = GetDownloadLinkRequest::new(node.id()).into();
        let response = self.execute_with_session(&request, &[], cancel).await?;
        let handle: String = serde_json::from_value(response)
            .map_err(|_| Error::UnexpectedResponse("invalid download link response".to_owned()))?;
        if handle.is_empty() {
            return Err(Error::UnexpectedResponse(
                "invalid download link response".to_owned(),
            ));
        }

        let web_base_url = self.web_base_url.trim_end_matches('/');
        Ok(format!(
            "{web_base_url}/file/{handle}#{}",
            base64_url_encode(full_key)
        ))
    }

    /// Resolves a public file link into a public [`Node`].
    ///
    /// Sends `g` with `{g:1,p:id}` and decrypts the returned `at` attributes
    /// with the file key derived from the link's 32-byte full key. The `fa`
    /// file attributes are parsed best-effort. The returned node has type
    /// [`NodeType::File`], the link id, size and decrypted attributes, no
    /// parent or owner, creation time `0`, and key parts `(file_key, iv,
    /// meta_mac)` with the raw 32-byte link key as full key and no shared key.
    ///
    /// Folder links and file links whose decoded key is not 32 bytes are
    /// rejected with [`Error::InvalidInput`] before any request. Requires an
    /// active session, authenticated or anonymous; returns
    /// [`Error::NotLoggedIn`] before any request when logged out. Malformed or
    /// undecryptable responses return [`Error::UnexpectedResponse`] without
    /// echoing the payload.
    pub async fn node_from_link(
        &self,
        link: &PublicLink,
        cancel: &CancellationToken,
    ) -> Result<Node, Error> {
        if !link.is_file() {
            return Err(Error::InvalidInput(
                "only file links can be resolved".to_owned(),
            ));
        }
        if link.key().len() != 32 {
            return Err(Error::InvalidInput(
                "file link key must be 32 bytes".to_owned(),
            ));
        }
        let (file_key, iv, meta_mac) = split_full_key(link.key())
            .map_err(|_| Error::InvalidInput("file link key must be 32 bytes".to_owned()))?;

        let request: ApiRequest = GetDownloadUrlRequest::new(link.id()).into();
        let response = self.execute_with_session(&request, &[], cancel).await?;
        let response: DownloadUrlResponse = serde_json::from_value(response)
            .map_err(|_| Error::UnexpectedResponse("invalid download url response".to_owned()))?;
        let encrypted_attributes = match response.attributes.as_deref() {
            Some(encoded) => base64_decode(encoded).map_err(|_| {
                Error::UnexpectedResponse("invalid download url response".to_owned())
            })?,
            None => {
                return Err(Error::UnexpectedResponse(
                    "invalid download url response".to_owned(),
                ));
            }
        };
        let attributes = Attributes::decrypt(&encrypted_attributes, &file_key)
            .map_err(|_| Error::UnexpectedResponse("invalid download url response".to_owned()))?;
        let file_attributes = parse_public_file_attributes(response.file_attributes.as_deref());
        let modification_date = attributes.modification_date();

        Ok(Node::from_parts(NodeParts {
            id: link.id().to_owned(),
            node_type: NodeType::File,
            parent_id: None,
            owner: None,
            name: attributes.name,
            fingerprint: attributes.fingerprint,
            size: response.size,
            creation_time: 0,
            modification_date,
            file_attributes,
            keys: Some(NodeKeys::new(
                file_key,
                link.key().to_vec(),
                Some(iv),
                Some(meta_mac),
                None,
            )),
        }))
    }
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

    use crate::crypto::file_cipher::build_full_key;
    use crate::model::{FileAttribute, FileAttributeType, LogonSessionToken};
    use crate::options::ClientOptions;
    use crate::transport::HttpTransport;
    use crate::util::{base64_url_encode, serialize_long};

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

    fn file_node(
        id: &str,
        full_key: &[u8; 32],
        file_key: [u8; 16],
        iv: [u8; 8],
        meta_mac: [u8; 8],
    ) -> Node {
        Node::from_parts(NodeParts {
            id: id.to_owned(),
            node_type: NodeType::File,
            parent_id: None,
            owner: None,
            name: None,
            fingerprint: None,
            size: 0,
            creation_time: 0,
            modification_date: None,
            file_attributes: Vec::new(),
            keys: Some(NodeKeys::new(
                file_key,
                full_key.to_vec(),
                Some(iv),
                Some(meta_mac),
                None,
            )),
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
    async fn download_link_exports_file_and_roundtrips_to_public_node() {
        let file_key = [0x51u8; 16];
        let iv = [0x52u8; 8];
        let meta_mac = [0x53u8; 8];
        let full_key = build_full_key(&file_key, &iv, &meta_mac);
        let fingerprint = fingerprint_with_mtime(0x54, 1_700_002_000);
        let encrypted_attrs = attributes_wire("holiday.bin", Some(&fingerprint), &file_key);
        let fa = "0:0*THUMB001/1:1*PREV0002/2:2*UNKNOWN";
        let server = MockServer::start(vec![
            http_json(r#"["EXPORT01"]"#),
            http_json(
                &json!([{
                    "g": "https://dl.example.invalid/synthetic-download",
                    "s": 4096,
                    "at": encrypted_attrs,
                    "fa": fa
                }])
                .to_string(),
            ),
        ])
        .await;
        let mut client = restored_client(&server);
        client.web_base_url = "https://web.example.invalid/".to_owned();
        let cancel = CancellationToken::new();
        let export_node = file_node("FILE0001", &full_key, file_key, iv, meta_mac);

        let exported = client
            .download_link(&export_node, &cancel)
            .await
            .expect("export link");
        assert_eq!(
            exported,
            format!(
                "https://web.example.invalid/file/EXPORT01#{}",
                base64_url_encode(&full_key)
            )
        );
        let link = PublicLink::parse(&exported).expect("parse exported link");
        assert!(link.is_file());
        assert_eq!(link.id(), "EXPORT01");
        assert_eq!(link.key(), full_key.as_slice());

        let public = client
            .node_from_link(&link, &cancel)
            .await
            .expect("resolve link");
        assert_eq!(public.id(), "EXPORT01");
        assert_eq!(public.node_type(), NodeType::File);
        assert_eq!(public.parent_id(), None);
        assert_eq!(public.owner(), None);
        assert_eq!(public.name(), Some("holiday.bin"));
        assert_eq!(public.fingerprint(), Some(fingerprint.as_str()));
        assert_eq!(public.modification_date(), Some(1_700_002_000));
        assert_eq!(public.size(), 4096);
        assert_eq!(public.creation_time(), 0);
        assert_eq!(
            public.file_attributes(),
            [
                FileAttribute::new(0, FileAttributeType::Thumbnail, "THUMB001"),
                FileAttribute::new(1, FileAttributeType::Preview, "PREV0002"),
            ]
        );
        assert_eq!(public.key(), Some(&file_key));
        assert_eq!(public.full_key(), Some(full_key.as_slice()));
        assert_eq!(public.iv(), Some(&iv));
        assert_eq!(public.meta_mac(), Some(&meta_mac));
        assert_eq!(public.shared_key(), None);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[0].action(), "l");
        assert_eq!(requests[0].query_param("sid"), Some(RESTORED_SID));
        assert_eq!(requests[0].body, json!([{"a": "l", "n": "FILE0001"}]));
        assert_eq!(requests[1].method, "POST");
        assert_eq!(requests[1].path, "/cs");
        assert_eq!(requests[1].action(), "g");
        assert_eq!(requests[1].query_param("sid"), Some(RESTORED_SID));
        assert_eq!(
            requests[1].body,
            json!([{"a": "g", "g": 1, "p": "EXPORT01"}])
        );
    }

    #[tokio::test]
    async fn download_link_rejects_non_file_and_keyless_nodes_before_network() {
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let directory = Node::from_parts(NodeParts {
            id: "DIR00001".to_owned(),
            node_type: NodeType::Directory,
            parent_id: None,
            owner: None,
            name: None,
            fingerprint: None,
            size: 0,
            creation_time: 0,
            modification_date: None,
            file_attributes: Vec::new(),
            keys: Some(NodeKeys::new(
                [0x41u8; 16],
                vec![0x41u8; 16],
                None,
                None,
                None,
            )),
        });
        assert!(matches!(
            client.download_link(&directory, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        let root = Node::from_parts(NodeParts {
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
            client.download_link(&root, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        let file_keyless = Node::from_parts(NodeParts {
            id: "FILE0001".to_owned(),
            node_type: NodeType::File,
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
            client.download_link(&file_keyless, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        let file_invalid_key = Node::from_parts(NodeParts {
            id: "FILE0001".to_owned(),
            node_type: NodeType::File,
            parent_id: None,
            owner: None,
            name: None,
            fingerprint: None,
            size: 0,
            creation_time: 0,
            modification_date: None,
            file_attributes: Vec::new(),
            keys: Some(NodeKeys::new(
                [0x51u8; 16],
                vec![0x51u8; 16],
                Some([0x52u8; 8]),
                Some([0x53u8; 8]),
                None,
            )),
        });
        assert!(matches!(
            client.download_link(&file_invalid_key, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn public_link_operations_require_active_session_before_network() {
        let server = MockServer::start(Vec::new()).await;
        let client = server.client();
        let cancel = CancellationToken::new();
        let file_key = [0x51u8; 16];
        let iv = [0x52u8; 8];
        let meta_mac = [0x53u8; 8];
        let full_key = build_full_key(&file_key, &iv, &meta_mac);
        let export_node = file_node("FILE0001", &full_key, file_key, iv, meta_mac);
        let link = PublicLink::parse(&format!(
            "https://mega.nz/file/FILE0001#{}",
            base64_url_encode(&full_key)
        ))
        .expect("parse link");

        assert!(matches!(
            client.download_link(&export_node, &cancel).await,
            Err(Error::NotLoggedIn)
        ));
        assert!(matches!(
            client.node_from_link(&link, &cancel).await,
            Err(Error::NotLoggedIn)
        ));
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn node_from_link_rejects_folder_links_and_short_keys_before_network() {
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let folder_key_b64 = base64_url_encode(&[0x41u8; 16]);

        let folder_link =
            PublicLink::parse(&format!("https://mega.nz/folder/DIR00001#{folder_key_b64}"))
                .expect("parse folder link");
        assert!(matches!(
            client.node_from_link(&folder_link, &cancel).await,
            Err(Error::InvalidInput(_))
        ));

        let short_key_link =
            PublicLink::parse(&format!("https://mega.nz/file/FILE0001#{folder_key_b64}"))
                .expect("parse short-key link");
        assert!(matches!(
            client.node_from_link(&short_key_link, &cancel).await,
            Err(Error::InvalidInput(_))
        ));
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn node_from_link_supports_anonymous_session() {
        let file_key = [0x61u8; 16];
        let iv = [0x62u8; 8];
        let meta_mac = [0x63u8; 8];
        let full_key = build_full_key(&file_key, &iv, &meta_mac);
        let encrypted_attrs = attributes_wire("shared.bin", None, &file_key);
        let server = MockServer::start(vec![
            http_json(r#"["fake-user-handle"]"#),
            http_json(r#"[{"tsid":"short-tsid"}]"#),
            http_json(
                &json!([{
                    "g": "https://dl.example.invalid/anon-download",
                    "s": 777,
                    "at": encrypted_attrs
                }])
                .to_string(),
            ),
        ])
        .await;
        let client = server.client();
        let cancel = CancellationToken::new();
        client
            .login_anonymous(&cancel)
            .await
            .expect("anonymous login");

        let link = PublicLink::parse(&format!(
            "https://mega.nz/file/FILE0001#{}",
            base64_url_encode(&full_key)
        ))
        .expect("parse link");
        let node = client
            .node_from_link(&link, &cancel)
            .await
            .expect("resolve anonymous link");

        assert_eq!(node.id(), "FILE0001");
        assert_eq!(node.node_type(), NodeType::File);
        assert_eq!(node.name(), Some("shared.bin"));
        assert_eq!(node.size(), 777);
        assert!(node.file_attributes().is_empty());
        assert_eq!(node.key(), Some(&file_key));
        assert_eq!(node.full_key(), Some(full_key.as_slice()));
        assert_eq!(node.iv(), Some(&iv));
        assert_eq!(node.meta_mac(), Some(&meta_mac));
        assert_eq!(node.shared_key(), None);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["up", "us", "g"]);
        assert_eq!(requests[2].query_param("sid"), Some("short-tsid"));
        assert_eq!(
            requests[2].body,
            json!([{"a": "g", "g": 1, "p": "FILE0001"}])
        );
    }

    #[tokio::test]
    async fn malformed_link_responses_return_filtered_errors() {
        let file_key = [0x51u8; 16];
        let iv = [0x52u8; 8];
        let meta_mac = [0x53u8; 8];
        let full_key = build_full_key(&file_key, &iv, &meta_mac);
        let export_node = file_node("FILE0001", &full_key, file_key, iv, meta_mac);
        let cancel = CancellationToken::new();

        for body in ["[true]", "[\"\"]", "[{\"oops\":\"SyntheticLinkMarker\"}]"] {
            let server = MockServer::start(vec![http_json(body)]).await;
            let client = restored_client(&server);

            let error = client
                .download_link(&export_node, &cancel)
                .await
                .expect_err("malformed export response");
            assert!(matches!(error, Error::UnexpectedResponse(_)));
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains("SyntheticLinkMarker"));

            let requests = server.requests().await;
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].action(), "l");
        }

        let link = PublicLink::parse(&format!(
            "https://mega.nz/file/FILE0001#{}",
            base64_url_encode(&full_key)
        ))
        .expect("parse link");
        let wrong_key_attrs = attributes_wire("wrong.bin", None, &[0x99u8; 16]);
        let g_cases: Vec<String> = vec![
            r#"[{"g":"https://dl.example.invalid/x","s":10}]"#.to_owned(),
            r#"[{"g":"https://dl.example.invalid/x","s":10,"at":"SyntheticAtMarker!!!"}]"#
                .to_owned(),
            json!([{
                "g": "https://dl.example.invalid/x",
                "s": 10,
                "at": wrong_key_attrs
            }])
            .to_string(),
            json!([{"g": "https://dl.example.invalid/x", "s": 10, "at": ""}]).to_string(),
            r#"[{"g":"SyntheticGMarker","s":10}]"#.to_owned(),
            r#"[{"g":123,"s":10,"at":"x"}]"#.to_owned(),
        ];

        for body in g_cases {
            let server = MockServer::start(vec![http_json(&body)]).await;
            let client = restored_client(&server);

            let error = client
                .node_from_link(&link, &cancel)
                .await
                .expect_err("malformed url response");
            assert!(matches!(error, Error::UnexpectedResponse(_)));
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains("SyntheticAtMarker"));
            assert!(!rendered.contains("SyntheticGMarker"));
            assert!(!rendered.contains(&wrong_key_attrs));

            let requests = server.requests().await;
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].action(), "g");
            assert_eq!(
                requests[0].body,
                json!([{"a": "g", "g": 1, "p": "FILE0001"}])
            );
        }
    }
}
