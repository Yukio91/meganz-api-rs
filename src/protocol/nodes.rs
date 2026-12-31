//! Node list (`f`) request/response DTOs and share-key decoding.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::crypto::decrypt_key;
use crate::error::Error;
use crate::protocol::ApiRequest;
use crate::util::base64_decode;

/// Request to list all nodes (`f`).
///
/// Serializes to `{"a":"f","c":1}` for the logged-in account and to
/// `{"a":"f","c":1,"r":1}` for a shared folder or folder link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GetNodesRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "c")]
    c: i32,
    #[serde(rename = "r", skip_serializing_if = "Option::is_none")]
    r: Option<i32>,
}

impl GetNodesRequest {
    /// Creates a node list request for the logged-in account.
    pub fn new() -> Self {
        Self {
            action: "f".to_owned(),
            c: 1,
            r: None,
        }
    }

    /// Creates a node list request for a shared folder or folder link.
    pub fn for_share() -> Self {
        Self {
            action: "f".to_owned(),
            c: 1,
            r: Some(1),
        }
    }
}

impl Default for GetNodesRequest {
    fn default() -> Self {
        Self::new()
    }
}

impl From<GetNodesRequest> for ApiRequest {
    fn from(req: GetNodesRequest) -> Self {
        let mut request = ApiRequest::new(req.action).field("c", req.c);
        if let Some(r) = req.r {
            request = request.field("r", r);
        }
        request
    }
}

/// Raw node entry from an `f` response.
///
/// The wire fields use MEGA's short names: `h`, `t`, `p`, `u`, `a`, `k`, `ts`,
/// `s`, `fa`, `sk` and `su`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawNode {
    /// Node handle (`h`).
    #[serde(rename = "h")]
    pub id: String,
    /// Raw node type code (`t`): 0 file, 1 directory, 2 root, 3 inbox, 4 trash.
    ///
    /// The public node decoder maps this code to `NodeType`.
    #[serde(rename = "t")]
    pub node_type: i64,
    /// Parent node handle (`p`).
    #[serde(rename = "p", default)]
    pub parent_id: Option<String>,
    /// Owner handle (`u`).
    #[serde(rename = "u", default)]
    pub owner: Option<String>,
    /// Base64url encrypted `MEGA{json}` attributes (`a`).
    #[serde(rename = "a", default)]
    pub attributes: Option<String>,
    /// `/`-separated `handle:base64key` node key entries (`k`).
    #[serde(rename = "k", default)]
    pub key: Option<String>,
    /// Creation time in Unix seconds (`ts`).
    #[serde(rename = "ts", default)]
    pub timestamp: i64,
    /// File size in bytes (`s`).
    #[serde(rename = "s", default)]
    pub size: i64,
    /// `/`-separated `id:type*handle` file attributes (`fa`).
    #[serde(rename = "fa", default)]
    pub file_attributes: Option<String>,
    /// Incoming share key encrypted with the account master key (`sk`).
    #[serde(rename = "sk", default)]
    pub sharing_key: Option<String>,
    /// Sharing id (`su`), not needed for decoding.
    #[serde(rename = "su", default)]
    pub sharing_id: Option<String>,
}

/// Entry of the `ok` share-key array of an `f` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedKeyEntry {
    /// Node handle owning the share key (`h`).
    #[serde(rename = "h")]
    pub handle: String,
    /// Base64url 16-byte share key encrypted with the account master key (`k`).
    #[serde(rename = "k")]
    pub key: String,
}

/// Response of the node list request (`f`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetNodesResponse {
    /// Raw nodes in the response (`f`).
    #[serde(rename = "f")]
    pub nodes: Vec<RawNode>,
    /// Account share keys (`ok`); absent or `null` means none.
    #[serde(rename = "ok", default, deserialize_with = "deserialize_null_default")]
    pub shared_keys: Vec<SharedKeyEntry>,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Decrypts one `ok[].k` or node `sk` share key with the account master key.
///
/// The base64url input must decode to a 16-byte AES-ECB ciphertext whose
/// plaintext is a 16-byte raw share key. All failures map to [`Error::Crypto`]
/// with static messages that never include the encoded input or key material.
pub fn decrypt_share_key(encoded: &str, master_key: &[u8; 16]) -> Result<[u8; 16], Error> {
    let decoded = Zeroizing::new(
        base64_decode(encoded)
            .map_err(|_| Error::Crypto("invalid share key encoding".to_owned()))?,
    );
    let decrypted = Zeroizing::new(
        decrypt_key(decoded.as_slice(), master_key)
            .map_err(|_| Error::Crypto("failed to decrypt share key".to_owned()))?,
    );
    let key: [u8; 16] = decrypted
        .as_slice()
        .try_into()
        .map_err(|_| Error::Crypto("share key has invalid length".to_owned()))?;
    Ok(key)
}

impl GetNodesResponse {
    /// Builds the raw share-key map for this response.
    ///
    /// The first decryptable `ok` entry for each handle is inserted. Node `sk`
    /// entries are then added for handles not already present, so `ok` wins
    /// over `sk` for the same handle. Malformed entries are skipped without
    /// failing. Callers that overlay raw keys from `^!keys` replace entries in
    /// this map before decoding nodes.
    pub fn share_keys(&self, master_key: &[u8; 16]) -> BTreeMap<String, [u8; 16]> {
        let mut keys = BTreeMap::new();
        for entry in &self.shared_keys {
            if keys.contains_key(&entry.handle) {
                continue;
            }
            if let Ok(key) = decrypt_share_key(&entry.key, master_key) {
                keys.insert(entry.handle.clone(), key);
            }
        }
        for node in &self.nodes {
            if keys.contains_key(&node.id) {
                continue;
            }
            if let Some(sharing_key) = node.sharing_key.as_deref() {
                if let Ok(key) = decrypt_share_key(sharing_key, master_key) {
                    keys.insert(node.id.clone(), key);
                }
            }
        }
        keys
    }
}

/// Request to resolve a file attribute download URL (`ufa`).
///
/// Serializes to `{"a":"ufa","ssl":2,"r":1,"fah":"<handle>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DownloadFileAttributeRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "ssl")]
    ssl: i32,
    #[serde(rename = "r")]
    r: i32,
    #[serde(rename = "fah")]
    handle: String,
}

impl DownloadFileAttributeRequest {
    /// Creates a file attribute URL request for `handle`.
    pub fn new(handle: impl Into<String>) -> Self {
        Self {
            action: "ufa".to_owned(),
            ssl: 2,
            r: 1,
            handle: handle.into(),
        }
    }

    /// Returns the opaque file attribute handle (`fah`).
    #[cfg(test)]
    pub fn handle(&self) -> &str {
        &self.handle
    }
}

impl From<DownloadFileAttributeRequest> for ApiRequest {
    fn from(req: DownloadFileAttributeRequest) -> Self {
        ApiRequest::new(req.action)
            .field("ssl", req.ssl)
            .field("r", req.r)
            .field("fah", req.handle)
    }
}

/// Response of the file attribute download URL request (`ufa`).
///
/// Wire field `p` is the temporary attribute URL. [`fmt::Debug`] redacts the
/// URL.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadFileAttributeResponse {
    /// Temporary file attribute URL (`p`).
    #[serde(rename = "p")]
    pub url: String,
}

impl fmt::Debug for DownloadFileAttributeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownloadFileAttributeResponse")
            .field("url", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::attributes::Attributes;
    use crate::crypto::encrypt_key;
    use crate::crypto::file_cipher::build_full_key;
    use crate::model::node::{decode_node as decode_model_node, NodeInput, ShareKeyMap};
    use crate::model::{FileAttribute, FileAttributeType, Node, NodeType};
    use crate::protocol::encode_request;
    use crate::util::{base64_url_encode, serialize_long};
    use serde_json::{json, Value};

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

    fn encrypted_share_key(share_key: &[u8; 16], master_key: &[u8; 16]) -> String {
        let encrypted = encrypt_key(share_key, master_key).expect("encrypt share key");
        base64_url_encode(&encrypted)
    }

    fn decode_raw(
        raw: &RawNode,
        master_key: &[u8; 16],
        share_keys: &ShareKeyMap,
        master_key_handle: Option<&str>,
    ) -> Option<Node> {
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
        decode_model_node(&input, master_key, share_keys, master_key_handle)
    }

    #[test]
    fn get_nodes_request_encodes_master_and_share_requests() {
        let request = GetNodesRequest::new();
        let encoded = encode_request(&request).expect("encode request");
        let parsed: Value = serde_json::from_str(&encoded).expect("request JSON");
        assert_eq!(parsed, json!([{"a": "f", "c": 1}]));
        assert_eq!(request, GetNodesRequest::default());
        assert_eq!(
            serde_json::to_value(ApiRequest::from(request)).expect("api request"),
            json!({"a": "f", "c": 1})
        );

        let shared = GetNodesRequest::for_share();
        let encoded = encode_request(&shared).expect("encode request");
        let parsed: Value = serde_json::from_str(&encoded).expect("request JSON");
        assert_eq!(parsed, json!([{"a": "f", "c": 1, "r": 1}]));
        assert_eq!(
            serde_json::to_value(ApiRequest::from(shared)).expect("api request"),
            json!({"a": "f", "c": 1, "r": 1})
        );
    }

    #[test]
    fn get_nodes_response_deserializes_wire_fields_and_optional_ok() {
        let response: GetNodesResponse = serde_json::from_value(json!({
            "f": [
                {
                    "h": "FILE0001",
                    "t": 0,
                    "p": "DIR00001",
                    "u": "OWNER001",
                    "a": "attrs-file",
                    "k": "FILE0001:key-file",
                    "ts": 1700000000,
                    "s": 123,
                    "fa": "0:0*thumb",
                    "sk": "share-key-file",
                    "su": "share-id-file",
                    "ignored": true
                },
                {
                    "h": "DIR00001",
                    "t": 1,
                    "p": "ROOT0001",
                    "u": "OWNER001",
                    "ts": 1700000001
                },
                {"h": "ROOT0001", "t": 2},
                {"h": "INBX0001", "t": 3},
                {"h": "TRSH0001", "t": 4}
            ],
            "ok": [{"h": "DIR00001", "k": "share-key-ok"}]
        }))
        .expect("valid get nodes response");

        assert_eq!(response.nodes.len(), 5);
        let mapped_types: Vec<NodeType> = response
            .nodes
            .iter()
            .map(|node| NodeType::from_code(node.node_type).expect("known node type"))
            .collect();
        assert_eq!(
            mapped_types,
            vec![
                NodeType::File,
                NodeType::Directory,
                NodeType::Root,
                NodeType::Inbox,
                NodeType::Trash,
            ]
        );

        let file = &response.nodes[0];
        assert_eq!(file.id, "FILE0001");
        assert_eq!(file.node_type, 0);
        assert_eq!(file.parent_id.as_deref(), Some("DIR00001"));
        assert_eq!(file.owner.as_deref(), Some("OWNER001"));
        assert_eq!(file.attributes.as_deref(), Some("attrs-file"));
        assert_eq!(file.key.as_deref(), Some("FILE0001:key-file"));
        assert_eq!(file.timestamp, 1_700_000_000);
        assert_eq!(file.size, 123);
        assert_eq!(file.file_attributes.as_deref(), Some("0:0*thumb"));
        assert_eq!(file.sharing_key.as_deref(), Some("share-key-file"));
        assert_eq!(file.sharing_id.as_deref(), Some("share-id-file"));

        let directory = &response.nodes[1];
        assert_eq!(directory.node_type, 1);
        assert_eq!(directory.parent_id.as_deref(), Some("ROOT0001"));
        assert_eq!(directory.timestamp, 1_700_000_001);

        let root = &response.nodes[2];
        assert_eq!(root.node_type, 2);
        assert_eq!(root.parent_id, None);
        assert_eq!(root.owner, None);
        assert_eq!(root.attributes, None);
        assert_eq!(root.key, None);
        assert_eq!(root.timestamp, 0);
        assert_eq!(root.size, 0);
        assert_eq!(root.file_attributes, None);
        assert_eq!(root.sharing_key, None);
        assert_eq!(root.sharing_id, None);
        assert_eq!(response.nodes[3].node_type, 3);
        assert_eq!(response.nodes[4].node_type, 4);

        assert_eq!(
            response.shared_keys,
            vec![SharedKeyEntry {
                handle: "DIR00001".to_owned(),
                key: "share-key-ok".to_owned(),
            }]
        );

        for payload in [json!({"f": []}), json!({"f": [], "ok": null})] {
            let parsed: GetNodesResponse =
                serde_json::from_value(payload).expect("valid response without ok");
            assert!(parsed.nodes.is_empty());
            assert!(parsed.shared_keys.is_empty());
        }

        let round_trip: GetNodesResponse =
            serde_json::from_value(serde_json::to_value(&response).expect("serialize"))
                .expect("deserialize roundtrip");
        assert_eq!(round_trip, response);
    }

    #[test]
    fn get_nodes_response_rejects_invalid_wire_shapes() {
        for payload in [
            json!({"f": [{"h": "NODE0001", "t": "0"}]}),
            json!({"f": [{"h": "NODE0001", "t": null}]}),
            json!({"f": [{"h": "NODE0001", "t": true}]}),
            json!({"f": [{"t": 0}]}),
            json!({"f": [{"h": "NODE0001"}]}),
            json!({"f": [{"h": 123, "t": 0}]}),
            json!({"f": "not-an-array"}),
            json!({"f": null}),
            json!({"ok": []}),
            json!({"f": [], "ok": [{"h": "NODE0001"}]}),
            json!({"f": [], "ok": [{"k": "encoded"}]}),
            json!({"f": [], "ok": [{"h": 1, "k": "encoded"}]}),
            json!({"f": [], "ok": "not-an-array"}),
        ] {
            assert!(
                serde_json::from_value::<GetNodesResponse>(payload.clone()).is_err(),
                "payload should fail: {payload}"
            );
        }
    }

    #[test]
    fn wire_fixture_decodes_shared_directory_and_file_via_ok_and_sk() {
        let master_key = [0x51u8; 16];
        let share_key = [0x52u8; 16];

        let dir_id = "SDIR0001";
        let dir_key = [0x53u8; 16];
        let dir_fp = fingerprint_with_mtime(0x54, 1_700_001_000);
        let file_id = "SFIL0001";
        let file_key = [0x55u8; 16];
        let file_iv = [0x56u8; 8];
        let file_mac = [0x57u8; 8];
        let file_full_key = build_full_key(&file_key, &file_iv, &file_mac);

        let fixture = json!({
            "f": [
                {
                    "h": dir_id,
                    "t": 1,
                    "p": "PARENT01",
                    "u": "OWNER001",
                    "a": attributes_wire("Shared Folder", Some(&dir_fp), &dir_key),
                    "k": key_entry(dir_id, &dir_key, &share_key),
                    "ts": 1700000500
                },
                {
                    "h": file_id,
                    "t": 0,
                    "p": dir_id,
                    "u": "OWNER001",
                    "a": attributes_wire("Shared File", None, &file_key),
                    "k": key_entry(file_id, &file_full_key, &share_key),
                    "ts": 1700000600,
                    "s": 2048,
                    "fa": "0:0*THUMB001/1:1*PREV0002",
                    "sk": encrypted_share_key(&share_key, &master_key)
                },
                {"h": "ROOT0001", "t": 2, "p": null, "u": null}
            ],
            "ok": [{"h": dir_id, "k": encrypted_share_key(&share_key, &master_key)}]
        });
        let response: GetNodesResponse = serde_json::from_value(fixture).expect("fixture response");
        let share_keys = response.share_keys(&master_key);
        assert_eq!(share_keys.get(dir_id), Some(&share_key));
        assert_eq!(share_keys.get(file_id), Some(&share_key));

        let directory = decode_raw(&response.nodes[0], &master_key, &share_keys, None)
            .expect("shared directory decodes");
        assert_eq!(directory.node_type(), NodeType::Directory);
        assert_eq!(directory.name(), Some("Shared Folder"));
        assert_eq!(directory.fingerprint(), Some(dir_fp.as_str()));
        assert_eq!(directory.modification_date(), Some(1_700_001_000));
        assert_eq!(directory.key(), Some(&dir_key));
        assert_eq!(directory.full_key(), Some(dir_key.as_slice()));
        assert_eq!(directory.shared_key(), Some(&share_key));

        let file = decode_raw(&response.nodes[1], &master_key, &share_keys, None)
            .expect("shared file decodes");
        assert_eq!(file.node_type(), NodeType::File);
        assert_eq!(file.name(), Some("Shared File"));
        assert_eq!(file.key(), Some(&file_key));
        assert_eq!(file.full_key(), Some(file_full_key.as_slice()));
        assert_eq!(file.iv(), Some(&file_iv));
        assert_eq!(file.meta_mac(), Some(&file_mac));
        assert_eq!(file.shared_key(), Some(&share_key));
        assert_eq!(
            file.file_attributes(),
            &[
                FileAttribute::new(0, FileAttributeType::Thumbnail, "THUMB001"),
                FileAttribute::new(1, FileAttributeType::Preview, "PREV0002"),
            ]
        );

        let root = decode_raw(&response.nodes[2], &master_key, &share_keys, None)
            .expect("root node decodes");
        assert_eq!(root.node_type(), NodeType::Root);
        assert_eq!(root.name(), None);
        assert_eq!(root.key(), None);

        let mut unknown_type = response.nodes[2].clone();
        unknown_type.node_type = 99;
        assert!(decode_raw(&unknown_type, &master_key, &share_keys, None).is_none());
    }

    #[test]
    fn share_keys_decrypts_valid_entries_and_skips_malformed() {
        let master_key = [0xC1u8; 16];
        let ok_share_key = [0xC2u8; 16];
        let sk_share_key = [0xC3u8; 16];
        let overridden_share_key = [0xC4u8; 16];
        let duplicate_first_key = [0xC5u8; 16];
        let duplicate_second_key = [0xC6u8; 16];
        let ok_handle = "OKKEY001";
        let sk_handle = "SKEY0001";
        let shared_handle = "BOTH0001";
        let duplicate_handle = "DUP00001";
        let long_encrypted = base64_url_encode(
            &encrypt_key(&[0x04u8; 32], &master_key).expect("wrap 32-byte value"),
        );
        let short_encrypted = base64_url_encode(&[0u8; 8]);

        let fixture = json!({
            "f": [
                {
                    "h": sk_handle,
                    "t": 1,
                    "sk": encrypted_share_key(&sk_share_key, &master_key)
                },
                {
                    "h": "BADSK001",
                    "t": 1,
                    "sk": "!!!not-base64!!!"
                },
                {
                    "h": "SHORTSK1",
                    "t": 1,
                    "sk": short_encrypted
                },
                {
                    "h": "LONGSK01",
                    "t": 1,
                    "sk": long_encrypted
                },
                {
                    "h": shared_handle,
                    "t": 1,
                    "sk": encrypted_share_key(&overridden_share_key, &master_key)
                }
            ],
            "ok": [
                {"h": ok_handle, "k": encrypted_share_key(&ok_share_key, &master_key)},
                {"h": shared_handle, "k": encrypted_share_key(&ok_share_key, &master_key)},
                {"h": duplicate_handle, "k": encrypted_share_key(&duplicate_first_key, &master_key)},
                {"h": duplicate_handle, "k": encrypted_share_key(&duplicate_second_key, &master_key)},
                {"h": "BADB64AA", "k": "!!!not-base64!!!"},
                {"h": "SHORTOK1", "k": short_encrypted},
                {"h": "LONGOK01", "k": long_encrypted}
            ]
        });
        let response: GetNodesResponse = serde_json::from_value(fixture).expect("fixture");
        let keys = response.share_keys(&master_key);
        assert_eq!(keys.len(), 4);
        assert_eq!(keys.get(ok_handle), Some(&ok_share_key));
        assert_eq!(keys.get(sk_handle), Some(&sk_share_key));
        assert_eq!(keys.get(shared_handle), Some(&ok_share_key));
        assert_eq!(keys.get(duplicate_handle), Some(&duplicate_first_key));
        assert!(!keys.contains_key("BADSK001"));
        assert!(!keys.contains_key("SHORTSK1"));
        assert!(!keys.contains_key("LONGSK01"));
        assert!(!keys.contains_key("BADB64AA"));
        assert!(!keys.contains_key("SHORTOK1"));
        assert!(!keys.contains_key("LONGOK01"));
    }

    #[test]
    fn decrypt_share_key_validates_encoding_and_length_without_leaking_input() {
        let master_key = [0xD1u8; 16];
        let share_key = [0xD2u8; 16];
        let encoded = encrypted_share_key(&share_key, &master_key);
        assert_eq!(
            decrypt_share_key(&encoded, &master_key).expect("decrypt"),
            share_key
        );

        let bad_base64 = "!!!synthetic-invalid-key!!!";
        let error = decrypt_share_key(bad_base64, &master_key).expect_err("bad base64");
        assert!(matches!(error, Error::Crypto(_)));
        assert!(!error.to_string().contains(bad_base64));

        let short = base64_url_encode(&[0x01u8; 8]);
        assert!(matches!(
            decrypt_share_key(&short, &master_key),
            Err(Error::Crypto(_))
        ));

        let long = base64_url_encode(&encrypt_key(&[0x02u8; 32], &master_key).expect("wrap"));
        let error = decrypt_share_key(&long, &master_key).expect_err("32-byte share key");
        assert!(matches!(error, Error::Crypto(_)));
        assert!(!error.to_string().contains(&long));
    }

    #[test]
    fn download_file_attribute_request_encodes_wire_fields() {
        let request = DownloadFileAttributeRequest::new("TESTHANDLE");
        assert_eq!(request.handle(), "TESTHANDLE");
        assert_eq!(
            serde_json::to_value(&request).expect("request JSON"),
            json!({"a": "ufa", "ssl": 2, "r": 1, "fah": "TESTHANDLE"})
        );
        let encoded = encode_request(&request).expect("encode request");
        let parsed: Value = serde_json::from_str(&encoded).expect("envelope JSON");
        assert_eq!(
            parsed,
            json!([{"a": "ufa", "ssl": 2, "r": 1, "fah": "TESTHANDLE"}])
        );
        assert_eq!(
            serde_json::to_value(ApiRequest::from(request)).expect("api request"),
            json!({"a": "ufa", "ssl": 2, "r": 1, "fah": "TESTHANDLE"})
        );
    }

    #[test]
    fn download_file_attribute_response_parses_url_and_redacts_debug() {
        let payload = json!({"p": "https://attr.example.invalid/session"});
        let response: DownloadFileAttributeResponse =
            serde_json::from_value(payload).expect("response");
        assert_eq!(response.url, "https://attr.example.invalid/session");
        let debug = format!("{response:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("attr.example.invalid"));
        assert!(serde_json::from_value::<DownloadFileAttributeResponse>(json!({})).is_err());
        assert!(
            serde_json::from_value::<DownloadFileAttributeResponse>(json!({"p": null})).is_err()
        );
    }
}
