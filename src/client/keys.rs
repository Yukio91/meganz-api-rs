//! `^!keys` load/update service and in-memory share-key cache.

use std::collections::BTreeMap;
use std::fmt;

use tokio::sync::MutexGuard as AsyncMutexGuard;
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::keys_attribute::KeysAttribute;
use crate::error::{api_code, Error};
use crate::protocol::{
    ApiRequest, UpdateUserKeysRequest, UpdateUserKeysResponse, UserKeysRequest, UserKeysResponse,
};
use crate::util::{base64_decode, base64_url_encode};

use super::MegaClient;

#[allow(dead_code)] // Consumed by the T-109/T-113 ^!keys flows.
const MAX_UPDATE_ATTEMPTS: u32 = 5;

/// Cached `^!keys` state owned by [`MegaClient`].
pub(super) struct KeysCache {
    loaded: bool,
    legacy: bool,
    version: Option<String>,
    container: Vec<u8>,
    attribute: Option<KeysAttribute>,
}

#[allow(dead_code)] // Cache transitions are driven by T-109/T-113 callers.
impl KeysCache {
    pub(super) fn new() -> Self {
        Self {
            loaded: false,
            legacy: false,
            version: None,
            container: Vec::new(),
            attribute: None,
        }
    }

    fn clear(&mut self) {
        self.wipe_secrets();
        self.loaded = false;
        self.legacy = false;
    }

    fn wipe_secrets(&mut self) {
        if let Some(attribute) = self.attribute.as_mut() {
            wipe_attribute(attribute);
        }
        self.attribute = None;
        self.container.zeroize();
        self.container.clear();
        self.version = None;
    }

    fn set_legacy(&mut self) {
        self.wipe_secrets();
        self.loaded = true;
        self.legacy = true;
    }

    fn replace(&mut self, version: String, container: Vec<u8>, attribute: KeysAttribute) {
        self.wipe_secrets();
        self.loaded = true;
        self.legacy = false;
        self.version = Some(version);
        self.container = container;
        self.attribute = Some(attribute);
    }

    fn generation(&self) -> Option<u32> {
        self.attribute
            .as_ref()
            .map(|attribute| attribute.generation)
    }

    fn share_key_count(&self) -> usize {
        self.attribute
            .as_ref()
            .map_or(0, |attribute| attribute.share_keys.len())
    }

    fn is_legacy(&self) -> bool {
        self.legacy
    }

    fn share_keys(&self) -> BTreeMap<String, [u8; 16]> {
        let mut keys = BTreeMap::new();
        if let Some(attribute) = &self.attribute {
            for share_key in &attribute.share_keys {
                keys.insert(share_key.node_id.clone(), share_key.key);
            }
        }
        keys
    }

    fn share_key(&self, node_id: &str) -> Option<([u8; 16], u8)> {
        self.attribute
            .as_ref()
            .and_then(|attribute| attribute.share_key(node_id))
            .map(|entry| (entry.key, entry.flags))
    }

    fn snapshot(&self) -> KeysSnapshot {
        if !self.loaded {
            return KeysSnapshot::NotLoaded;
        }
        if self.legacy {
            return KeysSnapshot::Legacy;
        }
        match (&self.attribute, &self.version) {
            (Some(attribute), Some(version)) => KeysSnapshot::Valid {
                attribute: attribute.clone(),
                version: version.clone(),
            },
            _ => KeysSnapshot::Unusable,
        }
    }
}

impl Drop for KeysCache {
    fn drop(&mut self) {
        self.clear();
    }
}

impl fmt::Debug for KeysCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeysCache")
            .field("loaded", &self.loaded)
            .field("legacy", &self.legacy)
            .field("version", &self.version)
            .field("generation", &self.generation())
            .field("share_key_count", &self.share_key_count())
            .field("container_len", &self.container.len())
            .finish()
    }
}

fn wipe_attribute(attribute: &mut KeysAttribute) {
    for share_key in &mut attribute.share_keys {
        share_key.node_id.zeroize();
        share_key.key.zeroize();
    }
    attribute.share_keys.clear();
}

#[allow(dead_code)]
enum KeysSnapshot {
    NotLoaded,
    Legacy,
    Unusable,
    Valid {
        attribute: KeysAttribute,
        version: String,
    },
}

#[allow(dead_code)]
enum FetchedKeys {
    Legacy,
    Unreadable,
    Valid {
        version: String,
        container: Vec<u8>,
        attribute: KeysAttribute,
    },
}

/// Fresh `^!keys` state used by folder export share flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeysExportState {
    /// Account has no `^!keys` attribute.
    Legacy,
    /// Account has a readable `^!keys` attribute.
    Migrated,
}

#[allow(dead_code)] // ^!keys service is consumed by T-109 and T-113.
impl MegaClient {
    async fn fetch_keys_attribute(&self, cancel: &CancellationToken) -> Result<FetchedKeys, Error> {
        let request: ApiRequest = UserKeysRequest::new().into();
        let value = self.execute_with_session(&request, &[], cancel).await?;
        let response: UserKeysResponse = serde_json::from_value(value)
            .map_err(|_| Error::UnexpectedResponse("invalid user keys response".to_owned()))?;
        let Some(user_keys) = response.user_keys else {
            return Ok(FetchedKeys::Legacy);
        };
        let master_key = Zeroizing::new(self.master_key()?);
        let mut container = match base64_decode(&user_keys.container) {
            Ok(bytes) => bytes,
            Err(_) => {
                tracing::debug!(legacy = false, "ignoring unreadable ^!keys container");
                return Ok(FetchedKeys::Unreadable);
            }
        };
        match KeysAttribute::parse(&container, &master_key[..]) {
            Ok(attribute) => Ok(FetchedKeys::Valid {
                version: user_keys.version,
                container,
                attribute,
            }),
            Err(_) => {
                container.zeroize();
                tracing::debug!(legacy = false, "ignoring unreadable ^!keys container");
                Ok(FetchedKeys::Unreadable)
            }
        }
    }

    fn apply_valid_keys_attribute(
        &self,
        version: String,
        mut container: Vec<u8>,
        mut attribute: KeysAttribute,
    ) {
        let generation = attribute.generation;
        let share_key_count = attribute.share_keys.len();
        {
            let mut cache = self.keys_lock();
            if cache.generation().is_some_and(|cached| generation < cached) {
                drop(cache);
                container.zeroize();
                wipe_attribute(&mut attribute);
                tracing::debug!(
                    legacy = false,
                    generation = generation,
                    share_key_count = share_key_count,
                    "ignored older ^!keys attribute"
                );
                return;
            }
            cache.replace(version, container, attribute);
        }
        tracing::debug!(
            legacy = false,
            generation = generation,
            share_key_count = share_key_count,
            "loaded ^!keys attribute"
        );
    }

    /// Loads the account `^!keys` attribute into the cache.
    ///
    /// A missing or `null` attribute marks the legacy state. Unreadable
    /// containers (invalid base64, decryption or parse failures) degrade
    /// gracefully to `Ok(())` and leave any cached state untouched. A valid
    /// attribute older than the cached generation is ignored.
    pub(crate) async fn load_keys(&self, cancel: &CancellationToken) -> Result<(), Error> {
        match self.fetch_keys_attribute(cancel).await? {
            FetchedKeys::Legacy => {
                {
                    let mut cache = self.keys_lock();
                    cache.set_legacy();
                }
                tracing::debug!(
                    legacy = true,
                    share_key_count = 0usize,
                    "loaded legacy ^!keys state"
                );
                Ok(())
            }
            FetchedKeys::Unreadable => Ok(()),
            FetchedKeys::Valid {
                version,
                container,
                attribute,
            } => {
                self.apply_valid_keys_attribute(version, container, attribute);
                Ok(())
            }
        }
    }

    /// Loads the account `^!keys` attribute for an export share flow.
    ///
    /// Unlike [`MegaClient::load_keys`], a present but unreadable attribute
    /// returns [`Error::Unsupported`] so migrated accounts are never treated as
    /// legacy. Missing, `null` or empty attributes mark the legacy state;
    /// readable attributes replace the cache unless an older generation is
    /// already cached.
    pub(crate) async fn load_keys_for_export(
        &self,
        cancel: &CancellationToken,
    ) -> Result<KeysExportState, Error> {
        match self.fetch_keys_attribute(cancel).await? {
            FetchedKeys::Legacy => {
                {
                    let mut cache = self.keys_lock();
                    cache.set_legacy();
                }
                tracing::debug!(
                    legacy = true,
                    share_key_count = 0usize,
                    "loaded legacy ^!keys state"
                );
                Ok(KeysExportState::Legacy)
            }
            FetchedKeys::Unreadable => Err(Error::Unsupported(
                "Unsupported ^!keys attribute".to_owned(),
            )),
            FetchedKeys::Valid {
                version,
                container,
                attribute,
            } => {
                self.apply_valid_keys_attribute(version, container, attribute);
                Ok(KeysExportState::Migrated)
            }
        }
    }

    /// Applies `mutate` to the cached `^!keys` attribute and saves it with
    /// `upv`.
    ///
    /// The mutation is applied to a clone, the generation is incremented and
    /// the serialized container is sent with the previous version. Up to five
    /// attempts are made; API error `-8` reloads the attribute locally and
    /// re-applies the mutation to the fresh attribute. The cache is only
    /// updated after a successful response. Legacy or unreadable accounts
    /// return [`Error::Unsupported`].
    pub(crate) async fn update_keys<F: FnMut(&mut KeysAttribute)>(
        &self,
        mut mutate: F,
        cancel: &CancellationToken,
    ) -> Result<(), Error> {
        if !self.is_logged_in() {
            return Err(Error::NotLoggedIn);
        }
        let _update_guard = self.acquire_keys_update(cancel).await?;

        let mut snapshot = self.keys_snapshot();
        if matches!(snapshot, KeysSnapshot::NotLoaded) {
            self.load_keys(cancel).await?;
            snapshot = self.keys_snapshot();
        }
        let (mut base_attribute, mut previous_version) = match snapshot {
            KeysSnapshot::Valid { attribute, version } => (attribute, version),
            KeysSnapshot::Legacy => {
                return Err(Error::Unsupported(
                    "^!keys attribute is unavailable for legacy accounts".to_owned(),
                ))
            }
            KeysSnapshot::NotLoaded | KeysSnapshot::Unusable => {
                return Err(Error::Unsupported(
                    "^!keys attribute is unavailable".to_owned(),
                ))
            }
        };
        let master_key = match self.master_key() {
            Ok(key) => Zeroizing::new(key),
            Err(error) => {
                wipe_attribute(&mut base_attribute);
                return Err(error);
            }
        };

        let mut attempt: u32 = 1;
        loop {
            if cancel.is_cancelled() {
                wipe_attribute(&mut base_attribute);
                return Err(Error::Cancelled);
            }
            let mut candidate = base_attribute.clone();
            mutate(&mut candidate);
            candidate.generation = match candidate.generation.checked_add(1) {
                Some(generation) => generation,
                None => {
                    wipe_attribute(&mut candidate);
                    wipe_attribute(&mut base_attribute);
                    return Err(Error::Crypto(
                        "^!keys generation counter overflow".to_owned(),
                    ));
                }
            };
            let mut container = match candidate.serialize(&master_key[..]) {
                Ok(container) => container,
                Err(error) => {
                    wipe_attribute(&mut candidate);
                    wipe_attribute(&mut base_attribute);
                    return Err(error);
                }
            };
            let request: ApiRequest =
                UpdateUserKeysRequest::new(base64_url_encode(&container), previous_version.clone())
                    .into();
            match self.execute_with_session(&request, &[], cancel).await {
                Ok(value) => {
                    let response: UpdateUserKeysResponse = match serde_json::from_value(value) {
                        Ok(response) => response,
                        Err(_) => {
                            container.zeroize();
                            wipe_attribute(&mut candidate);
                            wipe_attribute(&mut base_attribute);
                            return Err(Error::UnexpectedResponse(
                                "invalid update user keys response".to_owned(),
                            ));
                        }
                    };
                    let generation = candidate.generation;
                    let share_key_count = candidate.share_keys.len();
                    {
                        let mut cache = self.keys_lock();
                        cache.replace(response.version, container, candidate);
                    }
                    wipe_attribute(&mut base_attribute);
                    tracing::debug!(
                        legacy = false,
                        generation = generation,
                        share_key_count = share_key_count,
                        "updated ^!keys attribute"
                    );
                    return Ok(());
                }
                Err(error) => {
                    container.zeroize();
                    wipe_attribute(&mut candidate);
                    let expired = error.api_code() == Some(api_code::RESOURCE_EXPIRED);
                    if !expired || attempt >= MAX_UPDATE_ATTEMPTS {
                        wipe_attribute(&mut base_attribute);
                        return Err(error);
                    }
                    let generation = base_attribute.generation;
                    let share_key_count = base_attribute.share_keys.len();
                    tracing::debug!(
                        legacy = false,
                        generation = generation,
                        share_key_count = share_key_count,
                        "reloading ^!keys attribute after resource expired"
                    );
                    match self.fetch_keys_attribute(cancel).await {
                        Ok(FetchedKeys::Valid {
                            version,
                            mut container,
                            attribute,
                        }) => {
                            container.zeroize();
                            wipe_attribute(&mut base_attribute);
                            base_attribute = attribute;
                            previous_version = version;
                        }
                        Ok(FetchedKeys::Legacy) | Ok(FetchedKeys::Unreadable) => {
                            wipe_attribute(&mut base_attribute);
                            return Err(error);
                        }
                        Err(reload_error) => {
                            wipe_attribute(&mut base_attribute);
                            return Err(reload_error);
                        }
                    }
                    attempt += 1;
                }
            }
        }
    }

    async fn acquire_keys_update(
        &self,
        cancel: &CancellationToken,
    ) -> Result<AsyncMutexGuard<'_, ()>, Error> {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        tokio::select! {
            guard = self.keys_update.lock() => Ok(guard),
            _ = cancel.cancelled() => Err(Error::Cancelled),
        }
    }

    fn keys_snapshot(&self) -> KeysSnapshot {
        self.keys_lock().snapshot()
    }

    /// Returns the cached share keys keyed by node handle.
    pub(crate) fn cached_share_keys(&self) -> BTreeMap<String, [u8; 16]> {
        self.keys_lock().share_keys()
    }

    /// Returns the cached share key and flags for `node_id`, if present.
    pub(crate) fn cached_share_key(&self, node_id: &str) -> Option<([u8; 16], u8)> {
        self.keys_lock().share_key(node_id)
    }

    /// Returns whether the account is in the legacy `^!keys` state.
    pub(crate) fn keys_are_legacy(&self) -> bool {
        self.keys_lock().is_legacy()
    }

    /// Returns the cached `^!keys` generation, if a valid attribute is cached.
    pub(crate) fn keys_generation(&self) -> Option<u32> {
        self.keys_lock().generation()
    }

    /// Clears and zeroizes cached `^!keys` state.
    pub(crate) fn clear_keys_cache(&self) {
        self.keys_lock().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex as StdMutex};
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
    use tracing::field::{Field, Visit};
    use tracing::span;
    use tracing::{Event, Metadata, Subscriber};

    use crate::crypto::keys_attribute::{share_key_flags, ShareKey};
    use crate::model::LogonSessionToken;
    use crate::transport::HttpTransport;
    use crate::ClientOptions;

    const RESTORED_SID: &str = "synthetic-restored-sid";
    const MASTER_KEY: [u8; 16] = [0x33; 16];
    const HANDLE_A: &str = "Qy51yRAR";
    const HANDLE_B: &str = "s7wREBCK";
    const HANDLE_C: &str = "AQIDBAUG";

    fn restored_client(server: &MockServer) -> MegaClient {
        let client = server.client();
        client
            .login_with_token(&LogonSessionToken::new(RESTORED_SID, MASTER_KEY))
            .expect("restore synthetic session");
        client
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

    #[derive(Clone, Default)]
    struct CapturedEvents {
        entries: Arc<StdMutex<Vec<String>>>,
    }

    impl Subscriber for CapturedEvents {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            metadata.target().starts_with("meganz_api_rs")
                && metadata.level() <= &tracing::Level::DEBUG
        }

        fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
            Some(tracing::level_filters::LevelFilter::DEBUG)
        }

        fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }

        fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

        fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

        fn event(&self, event: &Event<'_>) {
            let mut visitor = EventVisitor::default();
            event.record(&mut visitor);
            self.entries
                .lock()
                .expect("event capture lock")
                .push(visitor.output);
        }

        fn enter(&self, _span: &span::Id) {}

        fn exit(&self, _span: &span::Id) {}
    }

    #[derive(Default)]
    struct EventVisitor {
        output: String,
    }

    impl Visit for EventVisitor {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.output, "{}={value:?} ", field.name());
        }
    }

    #[tokio::test]
    async fn load_keys_handles_missing_and_empty_attribute_as_legacy() {
        let server = MockServer::start(vec![
            http_json("[{}]"),
            http_json(r#"[{"^!keys":null}]"#),
            http_json(r#"[{"^!keys":""}]"#),
            http_json(r#"[{"^!keys":{}}]"#),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        for index in 1..=4 {
            client
                .load_keys(&cancel)
                .await
                .unwrap_or_else(|error| panic!("legacy load {index}: {error}"));
            assert!(client.keys_are_legacy());
            assert_eq!(client.keys_generation(), None);
            assert!(client.cached_share_keys().is_empty());
            assert!(client.keys_lock().loaded);
        }

        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
        for request in &requests {
            assert_eq!(request.method, "POST");
            assert_eq!(request.path, "/cs");
            assert_eq!(request.action(), "ug");
            assert_eq!(request.body, json!([{"a": "ug", "v": 1}]));
            assert_eq!(request.query_param("sid"), Some(RESTORED_SID));
        }
    }

    #[tokio::test]
    async fn load_keys_caches_version_container_generation_and_share_keys() {
        let container = test_container(
            &MASTER_KEY,
            7,
            &[(HANDLE_A, [0x11; 16], 3), (HANDLE_B, [0x22; 16], 1)],
        );
        let server = MockServer::start(vec![ug_response("synthetic-version-1", &container)]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        client.load_keys(&cancel).await.expect("load keys");
        assert!(!client.keys_are_legacy());
        assert_eq!(client.keys_generation(), Some(7));
        let keys = client.cached_share_keys();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys.get(HANDLE_A), Some(&[0x11; 16]));
        assert_eq!(keys.get(HANDLE_B), Some(&[0x22; 16]));

        {
            let cache = client.keys_lock();
            assert!(cache.loaded);
            assert_eq!(cache.version.as_deref(), Some("synthetic-version-1"));
            assert_eq!(cache.container, container);
            assert!(!cache.legacy);
            let attribute = cache.attribute.as_ref().expect("cached attribute");
            assert_eq!(attribute.generation, 7);
            assert_eq!(attribute.share_keys.len(), 2);
            assert_eq!(attribute.share_keys[0].flags, 3);
        }

        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].body, json!([{"a": "ug", "v": 1}]));
        assert_eq!(requests[0].action(), "ug");
        assert_eq!(requests[0].query_param("sid"), Some(RESTORED_SID));
    }

    #[tokio::test]
    async fn load_keys_bad_container_degrades_and_keeps_existing_cache() {
        let initial = test_container(&MASTER_KEY, 5, &[(HANDLE_A, [0x31; 16], 3)]);
        let wrong_key = test_container(&[0x77; 16], 9, &[(HANDLE_B, [0x32; 16], 1)]);
        let truncated = vec![20u8, 0, 1, 2, 3];
        let bad_b64 =
            json!([{"^!keys": {"av": "!!!not-base64!!!", "v": "bad-version"}}]).to_string();
        let wrong_key_body = json!([{
            "^!keys": {"av": base64_url_encode(&wrong_key), "v": "wrong-key-version"}
        }])
        .to_string();
        let truncated_body = json!([{
            "^!keys": {"av": base64_url_encode(&truncated), "v": "truncated-version"}
        }])
        .to_string();
        let server = MockServer::start(vec![
            ug_response("initial-version", &initial),
            http_json(&bad_b64),
            http_json(&wrong_key_body),
            http_json(&truncated_body),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        client.load_keys(&cancel).await.expect("initial load");
        for _ in 0..3 {
            client
                .load_keys(&cancel)
                .await
                .expect("unreadable load degrades");
        }
        assert!(!client.keys_are_legacy());
        assert_eq!(client.keys_generation(), Some(5));
        assert_eq!(client.cached_share_keys().get(HANDLE_A), Some(&[0x31; 16]));
        assert_eq!(client.cached_share_keys().len(), 1);
        {
            let cache = client.keys_lock();
            assert_eq!(cache.version.as_deref(), Some("initial-version"));
            assert_eq!(cache.container, initial);
        }

        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
        for request in &requests {
            assert_eq!(request.action(), "ug");
        }
    }

    #[tokio::test]
    async fn load_keys_unreadable_container_on_fresh_client_stays_empty() {
        let server = MockServer::start(vec![http_json(
            r#"[{"^!keys":{"av":"!!!not-base64!!!","v":"v1"}}]"#,
        )])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        client
            .load_keys(&cancel)
            .await
            .expect("unreadable degrades");
        assert!(client.is_logged_in());
        assert!(!client.keys_are_legacy());
        assert_eq!(client.keys_generation(), None);
        assert!(client.cached_share_keys().is_empty());
        {
            let cache = client.keys_lock();
            assert!(!cache.loaded);
            assert!(cache.version.is_none());
            assert!(cache.attribute.is_none());
            assert!(cache.container.is_empty());
        }

        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].action(), "ug");
    }

    #[tokio::test]
    async fn load_keys_ignores_older_generation_and_accepts_equal_or_newer() {
        let gen5 = test_container(&MASTER_KEY, 5, &[(HANDLE_A, [0x51; 16], 3)]);
        let gen4 = test_container(&MASTER_KEY, 4, &[(HANDLE_B, [0x41; 16], 1)]);
        let gen5_equal = test_container(&MASTER_KEY, 5, &[(HANDLE_B, [0x52; 16], 1)]);
        let gen6 = test_container(&MASTER_KEY, 6, &[(HANDLE_A, [0x61; 16], 3)]);
        let server = MockServer::start(vec![
            ug_response("version-5", &gen5),
            ug_response("version-4", &gen4),
            ug_response("version-5b", &gen5_equal),
            ug_response("version-6", &gen6),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        client.load_keys(&cancel).await.expect("load gen 5");
        client.load_keys(&cancel).await.expect("ignore gen 4");
        {
            let cache = client.keys_lock();
            assert_eq!(cache.version.as_deref(), Some("version-5"));
            assert_eq!(cache.container, gen5);
            assert_eq!(cache.generation(), Some(5));
        }
        assert_eq!(client.cached_share_keys().get(HANDLE_A), Some(&[0x51; 16]));
        assert!(!client.cached_share_keys().contains_key(HANDLE_B));

        client.load_keys(&cancel).await.expect("accept equal gen 5");
        {
            let cache = client.keys_lock();
            assert_eq!(cache.version.as_deref(), Some("version-5b"));
            assert_eq!(cache.container, gen5_equal);
            assert_eq!(cache.generation(), Some(5));
        }
        assert_eq!(client.cached_share_keys().get(HANDLE_B), Some(&[0x52; 16]));
        assert!(!client.cached_share_keys().contains_key(HANDLE_A));

        client.load_keys(&cancel).await.expect("accept gen 6");
        assert_eq!(client.keys_generation(), Some(6));
        assert_eq!(client.cached_share_keys().get(HANDLE_A), Some(&[0x61; 16]));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
    }

    #[tokio::test]
    async fn update_keys_sends_exact_upv_and_commits_on_success() {
        let initial = test_container(&MASTER_KEY, 7, &[(HANDLE_A, [0x11; 16], 3)]);
        let server = MockServer::start(vec![
            ug_response("synthetic-version-1", &initial),
            http_json(r#"[{"^!keys":"synthetic-version-2"}]"#),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        client.load_keys(&cancel).await.expect("initial load");
        let mut mutation_calls = 0usize;
        client
            .update_keys(
                |attribute| {
                    mutation_calls += 1;
                    attribute.share_keys.push(ShareKey {
                        node_id: HANDLE_B.to_owned(),
                        key: [0x44; 16],
                        flags: share_key_flags::TRUSTED | share_key_flags::IN_USE,
                    });
                },
                &cancel,
            )
            .await
            .expect("update keys");
        assert_eq!(mutation_calls, 1);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].action(), "ug");
        assert_eq!(requests[1].action(), "upv");
        assert_eq!(requests[1].query_param("sid"), Some(RESTORED_SID));
        let pair = requests[1].body[0]["^!keys"].as_array().expect("upv pair");
        assert_eq!(pair.len(), 2);
        assert_eq!(pair[1], "synthetic-version-1");
        let sent_b64 = pair[0].as_str().expect("sent container");
        assert_eq!(
            requests[1].body,
            json!([{"a": "upv", "^!keys": [sent_b64, "synthetic-version-1"]}])
        );

        let sent_bytes = base64_decode(sent_b64).expect("decode sent container");
        let reparsed = KeysAttribute::parse(&sent_bytes, &MASTER_KEY).expect("reparse sent");
        assert_eq!(reparsed.generation, 8);
        assert_eq!(reparsed.share_keys.len(), 2);
        assert!(reparsed.share_keys.iter().any(|entry| {
            entry.node_id == HANDLE_A && entry.key == [0x11; 16] && entry.flags == 3
        }));
        assert!(reparsed.share_keys.iter().any(|entry| {
            entry.node_id == HANDLE_B
                && entry.key == [0x44; 16]
                && entry.flags == (share_key_flags::TRUSTED | share_key_flags::IN_USE)
        }));

        let keys = client.cached_share_keys();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys.get(HANDLE_A), Some(&[0x11; 16]));
        assert_eq!(keys.get(HANDLE_B), Some(&[0x44; 16]));
        assert_eq!(client.keys_generation(), Some(8));
        assert!(!client.keys_are_legacy());
        let cache = client.keys_lock();
        assert_eq!(cache.version.as_deref(), Some("synthetic-version-2"));
        assert_eq!(cache.container, sent_bytes);
        let attribute = cache.attribute.as_ref().expect("cached attribute");
        assert_eq!(attribute.generation, 8);
        assert_eq!(attribute.share_keys.len(), 2);
    }

    #[tokio::test]
    async fn update_keys_fetches_keys_before_first_update() {
        let initial = test_container(&MASTER_KEY, 2, &[]);
        let server = MockServer::start(vec![
            ug_response("version-a", &initial),
            http_json(r#"[{"^!keys":"version-b"}]"#),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        client
            .update_keys(
                |attribute| {
                    attribute.share_keys.push(ShareKey {
                        node_id: HANDLE_A.to_owned(),
                        key: [0x21; 16],
                        flags: share_key_flags::TRUSTED,
                    });
                },
                &cancel,
            )
            .await
            .expect("update after implicit fetch");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].action(), "ug");
        assert_eq!(requests[0].body, json!([{"a": "ug", "v": 1}]));
        assert_eq!(requests[1].action(), "upv");
        let pair = requests[1].body[0]["^!keys"].as_array().expect("upv pair");
        assert_eq!(pair[1], "version-a");
        let sent = base64_decode(pair[0].as_str().expect("sent container")).expect("decode");
        let reparsed = KeysAttribute::parse(&sent, &MASTER_KEY).expect("reparse");
        assert_eq!(reparsed.generation, 3);
        assert_eq!(reparsed.share_keys.len(), 1);
        assert_eq!(client.keys_generation(), Some(3));
        assert_eq!(client.cached_share_keys().get(HANDLE_A), Some(&[0x21; 16]));
        assert_eq!(client.keys_lock().version.as_deref(), Some("version-b"));
    }

    #[tokio::test]
    async fn update_keys_retries_minus_eight_with_fresh_attribute() {
        let initial = test_container(&MASTER_KEY, 4, &[(HANDLE_A, [0x11; 16], 3)]);
        let fresh1 = test_container(
            &MASTER_KEY,
            6,
            &[(HANDLE_A, [0x22; 16], 3), (HANDLE_B, [0x33; 16], 1)],
        );
        let fresh2 = test_container(&MASTER_KEY, 8, &[(HANDLE_A, [0x44; 16], 1)]);
        let server = MockServer::start(vec![
            ug_response("version-initial", &initial),
            http_json("[-8]"),
            ug_response("version-fresh-1", &fresh1),
            http_json("[-8]"),
            ug_response("version-fresh-2", &fresh2),
            http_json(r#"[{"^!keys":"version-final"}]"#),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        client.load_keys(&cancel).await.expect("preload");

        let mut calls = 0usize;
        client
            .update_keys(
                |attribute| {
                    calls += 1;
                    attribute.share_keys.push(ShareKey {
                        node_id: HANDLE_C.to_owned(),
                        key: [0x55; 16],
                        flags: share_key_flags::TRUSTED,
                    });
                },
                &cancel,
            )
            .await
            .expect("update after retries");
        assert_eq!(calls, 3);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 6);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["ug", "upv", "ug", "upv", "ug", "upv"]);
        for index in [0usize, 2, 4] {
            assert_eq!(requests[index].body, json!([{"a": "ug", "v": 1}]));
        }

        let mut sent_containers = Vec::new();
        for (index, expected_prev, expected_generation, expected_key_a, expected_extra_b) in [
            (1usize, "version-initial", 5u32, [0x11u8; 16], false),
            (3, "version-fresh-1", 7, [0x22; 16], true),
            (5, "version-fresh-2", 9, [0x44; 16], false),
        ] {
            let pair = requests[index].body[0]["^!keys"].as_array().expect("pair");
            assert_eq!(pair.len(), 2);
            assert_eq!(pair[1], expected_prev);
            let raw = base64_decode(pair[0].as_str().expect("container b64")).expect("decode");
            let parsed = KeysAttribute::parse(&raw, &MASTER_KEY).expect("parse sent");
            assert_eq!(parsed.generation, expected_generation);
            let key_a = parsed
                .share_keys
                .iter()
                .find(|entry| entry.node_id == HANDLE_A)
                .expect("handle A");
            assert_eq!(key_a.key, expected_key_a);
            let key_c = parsed
                .share_keys
                .iter()
                .find(|entry| entry.node_id == HANDLE_C)
                .expect("handle C");
            assert_eq!(key_c.key, [0x55; 16]);
            assert_eq!(key_c.flags, share_key_flags::TRUSTED);
            let has_b = parsed
                .share_keys
                .iter()
                .any(|entry| entry.node_id == HANDLE_B);
            assert_eq!(has_b, expected_extra_b);
            assert_eq!(
                parsed.share_keys.len(),
                if expected_extra_b { 3 } else { 2 }
            );
            sent_containers.push(raw);
        }

        let cache = client.keys_lock();
        assert_eq!(cache.version.as_deref(), Some("version-final"));
        assert_eq!(cache.container, sent_containers[2]);
        assert_eq!(cache.generation(), Some(9));
        assert_eq!(
            cache
                .attribute
                .as_ref()
                .expect("cached attribute")
                .share_keys
                .len(),
            2
        );
        drop(cache);
        let keys = client.cached_share_keys();
        assert_eq!(keys.get(HANDLE_A), Some(&[0x44; 16]));
        assert_eq!(keys.get(HANDLE_C), Some(&[0x55; 16]));
        assert!(!keys.contains_key(HANDLE_B));
    }

    #[tokio::test]
    async fn update_keys_exhausted_retries_return_minus_eight_and_keep_cache() {
        let initial = test_container(&MASTER_KEY, 1, &[(HANDLE_A, [0x11; 16], 3)]);
        let fresh1 = test_container(&MASTER_KEY, 10, &[(HANDLE_B, [0x21; 16], 1)]);
        let fresh2 = test_container(&MASTER_KEY, 11, &[(HANDLE_B, [0x22; 16], 1)]);
        let fresh3 = test_container(&MASTER_KEY, 12, &[(HANDLE_B, [0x23; 16], 1)]);
        let fresh4 = test_container(&MASTER_KEY, 13, &[(HANDLE_B, [0x24; 16], 1)]);
        let server = MockServer::start(vec![
            ug_response("initial-version", &initial),
            http_json("[-8]"),
            ug_response("fresh-1", &fresh1),
            http_json("[-8]"),
            ug_response("fresh-2", &fresh2),
            http_json("[-8]"),
            ug_response("fresh-3", &fresh3),
            http_json("[-8]"),
            ug_response("fresh-4", &fresh4),
            http_json("[-8]"),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        client.load_keys(&cancel).await.expect("preload");

        let mut calls = 0usize;
        let error = client
            .update_keys(
                |attribute| {
                    calls += 1;
                    attribute.share_keys.push(ShareKey {
                        node_id: HANDLE_C.to_owned(),
                        key: [0x55; 16],
                        flags: share_key_flags::TRUSTED,
                    });
                },
                &cancel,
            )
            .await
            .expect_err("updates exhausted");
        assert!(matches!(error, Error::Api { code: -8, .. }));
        assert_eq!(error.api_code(), Some(-8));
        assert_eq!(calls, 5);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 10);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions.iter().filter(|action| **action == "upv").count(), 5);
        assert_eq!(actions.iter().filter(|action| **action == "ug").count(), 5);
        let expected_versions = [
            "initial-version",
            "fresh-1",
            "fresh-2",
            "fresh-3",
            "fresh-4",
        ];
        for (attempt, expected_version) in expected_versions.iter().enumerate() {
            let upv = &requests[1 + attempt * 2];
            assert_eq!(upv.action(), "upv");
            assert_eq!(upv.body[0]["^!keys"][1], *expected_version);
        }

        let cache = client.keys_lock();
        assert_eq!(cache.version.as_deref(), Some("initial-version"));
        assert_eq!(cache.container, initial);
        assert_eq!(cache.generation(), Some(1));
        assert_eq!(
            cache
                .attribute
                .as_ref()
                .expect("cached attribute")
                .share_keys
                .len(),
            1
        );
        drop(cache);
        let keys = client.cached_share_keys();
        assert_eq!(keys.get(HANDLE_A), Some(&[0x11; 16]));
        assert!(!keys.contains_key(HANDLE_B));
    }

    #[tokio::test]
    async fn update_keys_non_expired_error_keeps_cache_and_stops() {
        let initial = test_container(&MASTER_KEY, 3, &[(HANDLE_A, [0x13; 16], 3)]);
        let server = MockServer::start(vec![
            ug_response("stable-version", &initial),
            http_json("[-9]"),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        client.load_keys(&cancel).await.expect("preload");

        let mut calls = 0usize;
        let error = client
            .update_keys(
                |_| {
                    calls += 1;
                },
                &cancel,
            )
            .await
            .expect_err("non-expired error");
        assert!(matches!(error, Error::Api { code: -9, .. }));
        assert_eq!(calls, 1);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].action(), "ug");
        assert_eq!(requests[1].action(), "upv");
        let cache = client.keys_lock();
        assert_eq!(cache.version.as_deref(), Some("stable-version"));
        assert_eq!(cache.container, initial);
        assert_eq!(cache.generation(), Some(3));
        drop(cache);
        assert_eq!(client.cached_share_keys().get(HANDLE_A), Some(&[0x13; 16]));
    }

    #[tokio::test]
    async fn update_keys_malformed_response_keeps_cache_and_stops() {
        let initial = test_container(&MASTER_KEY, 3, &[(HANDLE_A, [0x14; 16], 3)]);
        let server = MockServer::start(vec![
            ug_response("stable-version", &initial),
            http_json(r#"[{"^!keys":["synthetic-update-marker"]}]"#),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        client.load_keys(&cancel).await.expect("preload");

        let mut calls = 0usize;
        let error = client
            .update_keys(
                |_| {
                    calls += 1;
                },
                &cancel,
            )
            .await
            .expect_err("malformed update response");
        assert!(matches!(error, Error::UnexpectedResponse(_)));
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains("synthetic-update-marker"));
        assert_eq!(calls, 1);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].action(), "upv");
        let cache = client.keys_lock();
        assert_eq!(cache.version.as_deref(), Some("stable-version"));
        assert_eq!(cache.container, initial);
        assert_eq!(cache.generation(), Some(3));
    }

    #[tokio::test]
    async fn keys_operations_require_session_and_honor_cancellation() {
        let server = MockServer::start(Vec::new()).await;
        let cancel = CancellationToken::new();
        let client = server.client();
        assert!(matches!(
            client.load_keys(&cancel).await,
            Err(Error::NotLoggedIn)
        ));
        assert!(matches!(
            client.update_keys(|_| {}, &cancel).await,
            Err(Error::NotLoggedIn)
        ));

        client
            .login_with_token(&LogonSessionToken::new(RESTORED_SID, MASTER_KEY))
            .expect("restore synthetic session");
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            client.load_keys(&cancelled).await,
            Err(Error::Cancelled)
        ));
        assert!(matches!(
            client.update_keys(|_| {}, &cancelled).await,
            Err(Error::Cancelled)
        ));

        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn update_keys_returns_unsupported_for_legacy_and_unreadable_cache() {
        let cancel = CancellationToken::new();

        let legacy_server = MockServer::start(vec![http_json("[{}]")]).await;
        let legacy_client = restored_client(&legacy_server);
        legacy_client.load_keys(&cancel).await.expect("legacy load");
        assert!(legacy_client.keys_are_legacy());
        let error = legacy_client
            .update_keys(|_| {}, &cancel)
            .await
            .expect_err("legacy account cannot update");
        assert!(matches!(error, Error::Unsupported(_)));
        let requests = legacy_server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].action(), "ug");

        let unreadable = json!([{"^!keys": {"av": "!!!not-base64!!!", "v": "v1"}}]).to_string();
        let unreadable_server =
            MockServer::start(vec![http_json(&unreadable), http_json(&unreadable)]).await;
        let unreadable_client = restored_client(&unreadable_server);
        unreadable_client
            .load_keys(&cancel)
            .await
            .expect("unreadable load degrades");
        let error = unreadable_client
            .update_keys(|_| {}, &cancel)
            .await
            .expect_err("unreadable cache cannot update");
        assert!(matches!(error, Error::Unsupported(_)));
        let requests = unreadable_server.requests().await;
        assert_eq!(requests.len(), 2);
        for request in &requests {
            assert_eq!(request.action(), "ug");
        }
    }

    #[tokio::test]
    async fn logout_clears_cached_keys_state() {
        let container = test_container(&MASTER_KEY, 2, &[(HANDLE_A, [0x11; 16], 3)]);
        let server = MockServer::start(vec![
            ug_response("version-1", &container),
            http_json("[{}]"),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        client.load_keys(&cancel).await.expect("load keys");
        assert_eq!(client.keys_generation(), Some(2));

        client.logout(&cancel).await.expect("logout");
        assert!(!client.is_logged_in());
        assert!(!client.keys_are_legacy());
        assert_eq!(client.keys_generation(), None);
        assert!(client.cached_share_keys().is_empty());
        {
            let cache = client.keys_lock();
            assert!(!cache.loaded);
            assert!(cache.version.is_none());
            assert!(cache.attribute.is_none());
            assert!(cache.container.is_empty());
        }

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].action(), "ug");
        assert_eq!(requests[1].action(), "sml");
        assert_eq!(requests[1].body, json!([{"a": "sml"}]));
        assert_eq!(requests[1].query_param("sid"), Some(RESTORED_SID));
    }

    #[tokio::test]
    async fn failed_logout_keeps_cached_keys_state() {
        let container = test_container(&MASTER_KEY, 3, &[(HANDLE_A, [0x12; 16], 1)]);
        let server = MockServer::start(vec![
            ug_response("version-keep", &container),
            http_json("[-15]"),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        client.load_keys(&cancel).await.expect("load keys");

        let error = client.logout(&cancel).await.expect_err("logout fails");
        assert_eq!(error.api_code(), Some(-15));
        assert!(client.is_logged_in());
        assert_eq!(client.keys_generation(), Some(3));
        assert_eq!(client.cached_share_keys().get(HANDLE_A), Some(&[0x12; 16]));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].action(), "sml");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn keys_logging_and_cache_debug_redact_secret_material() {
        let initial = test_container(&MASTER_KEY, 3, &[(HANDLE_A, [0xab; 16], 3)]);
        let initial_b64 = base64_url_encode(&initial);
        let server = MockServer::start(vec![
            ug_response("synthetic-version-1", &initial),
            http_json(r#"[{"^!keys":"synthetic-version-2"}]"#),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let entries = Arc::new(StdMutex::new(Vec::new()));
        let subscriber = CapturedEvents {
            entries: Arc::clone(&entries),
        };
        let guard = tracing::subscriber::set_default(subscriber);
        // A second registered dispatch keeps callsite interest "sometimes" when
        // parallel tests register the same callsites from threads without a
        // thread-local subscriber.
        let _noop_dispatch = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());

        client.load_keys(&cancel).await.expect("load keys");
        client
            .update_keys(
                |attribute| {
                    attribute.share_keys.push(ShareKey {
                        node_id: HANDLE_B.to_owned(),
                        key: [0xcd; 16],
                        flags: share_key_flags::TRUSTED,
                    });
                },
                &cancel,
            )
            .await
            .expect("update keys");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].action(), "ug");
        assert_eq!(requests[1].action(), "upv");
        let sent_b64 = requests[1].body[0]["^!keys"][0]
            .as_str()
            .expect("sent container")
            .to_owned();
        drop(guard);

        let captured = entries.lock().expect("captured events").join("\n");
        assert!(captured.contains("generation"), "captured: {captured}");
        assert!(captured.contains("share_key_count"));
        assert!(captured.contains("legacy"));
        for marker in [
            HANDLE_A,
            HANDLE_B,
            initial_b64.as_str(),
            sent_b64.as_str(),
            "ShareKey",
            "KeysAttribute",
        ] {
            assert!(
                !captured.contains(marker),
                "log event leaked {marker}: {captured}"
            );
        }
        assert!(
            !captured.contains("171"),
            "share key bytes leaked: {captured}"
        );
        assert!(
            !captured.contains("205"),
            "share key bytes leaked: {captured}"
        );

        let cache_debug = format!("{:?}", *client.keys_lock());
        let client_debug = format!("{client:?}");
        for rendered in [&cache_debug, &client_debug] {
            assert!(rendered.contains("KeysCache"));
            for marker in [
                HANDLE_A,
                HANDLE_B,
                initial_b64.as_str(),
                sent_b64.as_str(),
                "ShareKey",
                "KeysAttribute",
            ] {
                assert!(
                    !rendered.contains(marker),
                    "debug output leaked {marker}: {rendered}"
                );
            }
        }
        assert!(cache_debug.contains("share_key_count: 2"));
        assert!(cache_debug.contains("legacy: false"));
    }

    #[tokio::test]
    async fn load_keys_for_export_reports_states_and_rejects_unreadable() {
        let initial = test_container(
            &MASTER_KEY,
            4,
            &[(
                HANDLE_A,
                [0x31; 16],
                share_key_flags::TRUSTED | share_key_flags::IN_USE,
            )],
        );
        let older = test_container(&MASTER_KEY, 3, &[(HANDLE_B, [0x32; 16], 1)]);
        let unreadable =
            json!([{"^!keys": {"av": "!!!not-base64!!!", "v": "bad-version"}}]).to_string();
        let server = MockServer::start(vec![
            http_json("[{}]"),
            ug_response("export-version-4", &initial),
            ug_response("older-version-3", &older),
            http_json(&unreadable),
            http_json("[{}]"),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        assert_eq!(
            client
                .load_keys_for_export(&cancel)
                .await
                .expect("legacy export load"),
            KeysExportState::Legacy
        );
        assert!(client.keys_are_legacy());
        assert!(client.cached_share_keys().is_empty());

        assert_eq!(
            client
                .load_keys_for_export(&cancel)
                .await
                .expect("migrated export load"),
            KeysExportState::Migrated
        );
        assert!(!client.keys_are_legacy());
        assert_eq!(client.keys_generation(), Some(4));
        assert_eq!(
            client.cached_share_key(HANDLE_A),
            Some((
                [0x31; 16],
                share_key_flags::TRUSTED | share_key_flags::IN_USE
            ))
        );
        assert_eq!(client.cached_share_key(HANDLE_B), None);

        assert_eq!(
            client
                .load_keys_for_export(&cancel)
                .await
                .expect("older export load"),
            KeysExportState::Migrated
        );
        assert_eq!(client.keys_generation(), Some(4));
        assert_eq!(
            client.cached_share_key(HANDLE_A),
            Some((
                [0x31; 16],
                share_key_flags::TRUSTED | share_key_flags::IN_USE
            ))
        );
        assert_eq!(client.cached_share_key(HANDLE_B), None);

        let error = client
            .load_keys_for_export(&cancel)
            .await
            .expect_err("unreadable export load");
        assert!(matches!(error, Error::Unsupported(_)));
        assert_eq!(client.keys_generation(), Some(4));
        assert_eq!(
            client.cached_share_key(HANDLE_A),
            Some((
                [0x31; 16],
                share_key_flags::TRUSTED | share_key_flags::IN_USE
            ))
        );
        assert!(!client.keys_are_legacy());

        assert_eq!(
            client
                .load_keys_for_export(&cancel)
                .await
                .expect("legacy again"),
            KeysExportState::Legacy
        );
        assert!(client.keys_are_legacy());
        assert!(client.cached_share_keys().is_empty());
        assert_eq!(client.cached_share_key(HANDLE_A), None);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 5);
        for request in &requests {
            assert_eq!(request.action(), "ug");
            assert_eq!(request.query_param("sid"), Some(RESTORED_SID));
        }
    }

    #[tokio::test]
    async fn load_keys_for_export_fresh_unreadable_attribute_is_unsupported() {
        let server = MockServer::start(vec![http_json(
            r#"[{"^!keys":{"av":"!!!not-base64!!!","v":"v1"}}]"#,
        )])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let error = client
            .load_keys_for_export(&cancel)
            .await
            .expect_err("unreadable migrated attribute");
        assert!(matches!(error, Error::Unsupported(_)));
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains("not-base64"));
        assert!(!client.keys_are_legacy());
        assert_eq!(client.keys_generation(), None);
        assert!(client.cached_share_key(HANDLE_A).is_none());
        {
            let cache = client.keys_lock();
            assert!(!cache.loaded);
            assert!(cache.version.is_none());
            assert!(cache.attribute.is_none());
            assert!(cache.container.is_empty());
        }
        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].action(), "ug");
    }
}
