//! Public node model types, node key material and node decoding.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::attributes::Attributes;
use crate::crypto::decrypt_key;
use crate::crypto::file_cipher::split_full_key;
use crate::util::base64_decode;

/// Kind of a MEGA node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeType {
    /// A file node (`t = 0`).
    File,
    /// A directory node (`t = 1`).
    Directory,
    /// The account root node (`t = 2`).
    Root,
    /// The inbox root node (`t = 3`).
    Inbox,
    /// The trash root node (`t = 4`).
    Trash,
}

impl NodeType {
    /// Maps a wire node type code to a [`NodeType`].
    ///
    /// Returns `None` for codes outside `0..=4`.
    pub fn from_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::File),
            1 => Some(Self::Directory),
            2 => Some(Self::Root),
            3 => Some(Self::Inbox),
            4 => Some(Self::Trash),
            _ => None,
        }
    }

    /// Returns the wire node type code.
    pub fn code(self) -> i64 {
        match self {
            Self::File => 0,
            Self::Directory => 1,
            Self::Root => 2,
            Self::Inbox => 3,
            Self::Trash => 4,
        }
    }
}

impl Serialize for NodeType {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_i64(self.code())
    }
}

impl<'de> Deserialize<'de> for NodeType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let code = i64::deserialize(deserializer)?;
        Self::from_code(code).ok_or_else(|| serde::de::Error::custom("invalid node type"))
    }
}

/// Kind of a node file attribute (thumbnail or preview).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAttributeType {
    /// Thumbnail image (`0`).
    Thumbnail,
    /// Preview image (`1`).
    Preview,
}

impl FileAttributeType {
    /// Maps a wire file attribute type code to a [`FileAttributeType`].
    ///
    /// Returns `None` for codes other than `0` and `1`.
    pub fn from_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::Thumbnail),
            1 => Some(Self::Preview),
            _ => None,
        }
    }

    /// Returns the wire file attribute type code.
    pub fn code(self) -> i64 {
        match self {
            Self::Thumbnail => 0,
            Self::Preview => 1,
        }
    }
}

/// Metadata pointer to a thumbnail or preview stored by MEGA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAttribute {
    id: i32,
    file_type: FileAttributeType,
    handle: String,
}

impl FileAttribute {
    /// Creates a file attribute entry.
    pub fn new(id: i32, file_type: FileAttributeType, handle: impl Into<String>) -> Self {
        Self {
            id,
            file_type,
            handle: handle.into(),
        }
    }

    /// Returns the attribute slot id.
    pub fn id(&self) -> i32 {
        self.id
    }

    /// Returns whether this attribute is a thumbnail or a preview.
    pub fn file_type(&self) -> FileAttributeType {
        self.file_type
    }

    /// Returns the opaque file attribute handle.
    pub fn handle(&self) -> &str {
        &self.handle
    }
}

/// Map of node handles to raw 16-byte share keys.
// Reserved for node queries and link decoding (T-109+).
#[allow(dead_code)]
pub(crate) type ShareKeyMap = BTreeMap<String, [u8; 16]>;

/// Crate-private wire fields needed to decode one node.
///
/// The protocol layer owns the JSON DTOs; the client maps their raw fields
/// into this input and calls [`decode_node`].
// Reserved for node queries and link decoding (T-109+).
#[allow(dead_code)]
pub(crate) struct NodeInput<'a> {
    pub(crate) id: &'a str,
    pub(crate) node_type: i64,
    pub(crate) parent_id: Option<&'a str>,
    pub(crate) owner: Option<&'a str>,
    pub(crate) attributes: Option<&'a str>,
    pub(crate) key: Option<&'a str>,
    pub(crate) timestamp: i64,
    pub(crate) size: i64,
    pub(crate) file_attributes: Option<&'a str>,
}

/// Decrypted key material of a file or directory node.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct NodeKeys {
    key: [u8; 16],
    full_key: Vec<u8>,
    iv: Option<[u8; 8]>,
    meta_mac: Option<[u8; 8]>,
    shared_key: Option<[u8; 16]>,
}

impl NodeKeys {
    // Reserved for node decoding in node queries and link resolution (T-109+).
    #[allow(dead_code)]
    pub(crate) fn new(
        key: [u8; 16],
        full_key: Vec<u8>,
        iv: Option<[u8; 8]>,
        meta_mac: Option<[u8; 8]>,
        shared_key: Option<[u8; 16]>,
    ) -> Self {
        Self {
            key,
            full_key,
            iv,
            meta_mac,
            shared_key,
        }
    }
}

impl Drop for NodeKeys {
    fn drop(&mut self) {
        self.key.zeroize();
        self.full_key.zeroize();
        if let Some(iv) = self.iv.as_mut() {
            iv.zeroize();
        }
        if let Some(meta_mac) = self.meta_mac.as_mut() {
            meta_mac.zeroize();
        }
        if let Some(shared_key) = self.shared_key.as_mut() {
            shared_key.zeroize();
        }
    }
}

/// Raw components used to construct a [`Node`].
// Reserved for node queries and link resolution (T-109+).
#[allow(dead_code)]
pub(crate) struct NodeParts {
    pub(crate) id: String,
    pub(crate) node_type: NodeType,
    pub(crate) parent_id: Option<String>,
    pub(crate) owner: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) fingerprint: Option<String>,
    pub(crate) size: i64,
    pub(crate) creation_time: i64,
    pub(crate) modification_date: Option<i64>,
    pub(crate) file_attributes: Vec<FileAttribute>,
    pub(crate) keys: Option<NodeKeys>,
}

/// A decoded MEGA node (file, directory, root, inbox or trash).
///
/// Node names, fingerprints and key material are secret: [`fmt::Debug`]
/// redacts them, and they are zeroized when the node is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Node {
    id: String,
    node_type: NodeType,
    parent_id: Option<String>,
    owner: Option<String>,
    name: Option<String>,
    fingerprint: Option<String>,
    size: i64,
    creation_time: i64,
    modification_date: Option<i64>,
    file_attributes: Vec<FileAttribute>,
    keys: Option<NodeKeys>,
}

impl Node {
    // Reserved for node queries and link resolution (T-109+).
    #[allow(dead_code)]
    pub(crate) fn from_parts(parts: NodeParts) -> Self {
        Self {
            id: parts.id,
            node_type: parts.node_type,
            parent_id: parts.parent_id,
            owner: parts.owner,
            name: parts.name,
            fingerprint: parts.fingerprint,
            size: parts.size,
            creation_time: parts.creation_time,
            modification_date: parts.modification_date,
            file_attributes: parts.file_attributes,
            keys: parts.keys,
        }
    }

    /// Returns the node handle (`h`).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the node type.
    pub fn node_type(&self) -> NodeType {
        self.node_type
    }

    /// Returns the parent node handle, if any.
    pub fn parent_id(&self) -> Option<&str> {
        self.parent_id.as_deref()
    }

    /// Returns the owner handle, if any.
    pub fn owner(&self) -> Option<&str> {
        self.owner.as_deref()
    }

    /// Returns the decrypted node name, if any.
    ///
    /// This value is secret material and must not be logged.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Returns the decrypted serialized fingerprint, if any.
    ///
    /// This value is secret material and must not be logged.
    pub fn fingerprint(&self) -> Option<&str> {
        self.fingerprint.as_deref()
    }

    /// Returns the node size in bytes.
    pub fn size(&self) -> i64 {
        self.size
    }

    /// Returns the creation time as Unix seconds (`ts`).
    pub fn creation_time(&self) -> i64 {
        self.creation_time
    }

    /// Returns the modification date decoded from the fingerprint, as Unix
    /// seconds.
    pub fn modification_date(&self) -> Option<i64> {
        self.modification_date
    }

    /// Returns the parsed file attributes (thumbnails and previews).
    pub fn file_attributes(&self) -> &[FileAttribute] {
        &self.file_attributes
    }

    /// Returns the 16-byte node key: the file key for files or the directory
    /// key for directories.
    // Reserved for node content, file attribute and link operations.
    #[allow(dead_code)]
    pub(crate) fn key(&self) -> Option<&[u8; 16]> {
        self.keys.as_ref().map(|keys| &keys.key)
    }

    /// Returns the decrypted full key (32 bytes for files, 16 bytes for
    /// directories).
    // Reserved for node content, file attribute and link operations.
    #[allow(dead_code)]
    pub(crate) fn full_key(&self) -> Option<&[u8]> {
        self.keys.as_ref().map(|keys| keys.full_key.as_slice())
    }

    /// Returns the 8-byte file IV, if this is a file node.
    // Reserved for node content and link operations.
    #[allow(dead_code)]
    pub(crate) fn iv(&self) -> Option<&[u8; 8]> {
        self.keys.as_ref().and_then(|keys| keys.iv.as_ref())
    }

    /// Returns the 8-byte file MetaMac, if this is a file node.
    // Reserved for node content and link operations.
    #[allow(dead_code)]
    pub(crate) fn meta_mac(&self) -> Option<&[u8; 8]> {
        self.keys.as_ref().and_then(|keys| keys.meta_mac.as_ref())
    }

    /// Returns the 16-byte share key used as work key when the node was
    /// decoded through a share key, if any.
    // Reserved for share and link operations.
    #[allow(dead_code)]
    pub(crate) fn shared_key(&self) -> Option<&[u8; 16]> {
        self.keys.as_ref().and_then(|keys| keys.shared_key.as_ref())
    }
}

impl fmt::Debug for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Node")
            .field("id", &self.id)
            .field("node_type", &self.node_type)
            .field("parent_id", &self.parent_id)
            .field("owner", &self.owner)
            .field("name", &"<redacted>")
            .field("fingerprint", &"<redacted>")
            .field("size", &self.size)
            .field("creation_time", &self.creation_time)
            .field("modification_date", &self.modification_date)
            .field("file_attributes", &self.file_attributes)
            .field("key_material", &"<redacted>")
            .finish()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(name) = self.name.as_mut() {
            name.zeroize();
        }
        if let Some(fingerprint) = self.fingerprint.as_mut() {
            fingerprint.zeroize();
        }
    }
}

/// Decodes one node record into a public [`Node`].
///
/// Root, inbox and trash nodes are always supported and returned without keys,
/// attributes or file attributes. File and directory nodes follow the
/// `Node.cs` key selection rules: the first `/`-separated `k` entry whose
/// handle is in `share_keys` wins, then the entry whose handle equals
/// `master_key_handle` (the folder-link root handle), then the first valid
/// entry. A matching share key is used as the work key and recorded as the
/// node's shared key; otherwise `master_key` is used. The selected encrypted
/// key must decode to 16 or 32 bytes and must decrypt to a 32-byte full key
/// for files or a 16-byte node key for directories. Attributes are decrypted
/// with the node key and `fa` entries are parsed best-effort.
///
/// Returns `None` when the node is unsupported: unknown type, no valid key
/// entry, invalid key length or decryption, or missing/undecodable attributes.
/// Never panics.
// Reserved for node queries and link resolution (T-109+).
#[allow(dead_code)]
pub(crate) fn decode_node(
    input: &NodeInput<'_>,
    master_key: &[u8; 16],
    share_keys: &ShareKeyMap,
    master_key_handle: Option<&str>,
) -> Option<Node> {
    let node_type = NodeType::from_code(input.node_type)?;
    if matches!(
        node_type,
        NodeType::Root | NodeType::Inbox | NodeType::Trash
    ) {
        return Some(Node::from_parts(NodeParts {
            id: input.id.to_owned(),
            node_type,
            parent_id: input.parent_id.map(str::to_owned),
            owner: input.owner.map(str::to_owned),
            name: None,
            fingerprint: None,
            size: input.size,
            creation_time: input.timestamp,
            modification_date: None,
            file_attributes: Vec::new(),
            keys: None,
        }));
    }

    let entries = parse_key_entries(input.key?);
    let selected = entries
        .iter()
        .find(|entry| share_keys.contains_key(entry.handle))
        .or_else(|| {
            master_key_handle.and_then(|handle| entries.iter().find(|entry| entry.handle == handle))
        })
        .or_else(|| entries.first())?;

    let (work_key, shared_key): (&[u8], Option<[u8; 16]>) = match share_keys.get(selected.handle) {
        Some(share_key) => (share_key.as_slice(), Some(*share_key)),
        None => (master_key.as_slice(), None),
    };
    let decrypted_full_key =
        Zeroizing::new(decrypt_key(selected.encrypted.as_slice(), work_key).ok()?);

    let (node_key, full_key, iv, meta_mac) = match node_type {
        NodeType::File => {
            let (file_key, iv, meta_mac) = split_full_key(&decrypted_full_key).ok()?;
            (
                file_key,
                decrypted_full_key.as_slice().to_vec(),
                Some(iv),
                Some(meta_mac),
            )
        }
        NodeType::Directory => {
            let node_key: [u8; 16] = decrypted_full_key.as_slice().try_into().ok()?;
            (node_key, decrypted_full_key.as_slice().to_vec(), None, None)
        }
        NodeType::Root | NodeType::Inbox | NodeType::Trash => return None,
    };

    let encrypted_attributes = base64_decode(input.attributes?).ok()?;
    let attributes = Attributes::decrypt(&encrypted_attributes, &node_key).ok()?;
    let modification_date = attributes.modification_date();
    let name = attributes.name;
    let fingerprint = attributes.fingerprint;
    let file_attributes = parse_file_attributes(input.file_attributes);

    Some(Node::from_parts(NodeParts {
        id: input.id.to_owned(),
        node_type,
        parent_id: input.parent_id.map(str::to_owned),
        owner: input.owner.map(str::to_owned),
        name,
        fingerprint,
        size: input.size,
        creation_time: input.timestamp,
        modification_date,
        file_attributes,
        keys: Some(NodeKeys::new(node_key, full_key, iv, meta_mac, shared_key)),
    }))
}

#[allow(dead_code)]
struct KeyEntry<'a> {
    handle: &'a str,
    encrypted: Zeroizing<Vec<u8>>,
}

#[allow(dead_code)]
fn parse_key_entries(serialized: &str) -> Vec<KeyEntry<'_>> {
    let mut entries = Vec::new();
    for segment in serialized.split('/') {
        let Some((handle, encoded)) = segment.split_once(':') else {
            continue;
        };
        if handle.is_empty() {
            continue;
        }
        let Ok(decoded) = base64_decode(encoded) else {
            continue;
        };
        if decoded.len() != 16 && decoded.len() != 32 {
            continue;
        }
        entries.push(KeyEntry {
            handle,
            encrypted: Zeroizing::new(decoded),
        });
    }
    entries
}

#[allow(dead_code)]
fn parse_file_attributes(serialized: Option<&str>) -> Vec<FileAttribute> {
    let Some(serialized) = serialized else {
        return Vec::new();
    };
    let mut attributes = Vec::new();
    for entry in serialized.split('/') {
        let Some((id_part, rest)) = entry.split_once(':') else {
            continue;
        };
        let Some((type_part, handle)) = rest.split_once('*') else {
            continue;
        };
        if id_part.is_empty() || !id_part.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(id) = id_part.parse::<i32>() else {
            continue;
        };
        if type_part.is_empty() || !type_part.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(type_code) = type_part.parse::<i64>() else {
            continue;
        };
        let Some(file_type) = FileAttributeType::from_code(type_code) else {
            continue;
        };
        if handle.is_empty()
            || !handle
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            continue;
        }
        attributes.push(FileAttribute::new(id, file_type, handle));
    }
    attributes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::encrypt_key;
    use crate::crypto::file_cipher::build_full_key;
    use crate::util::{base64_url_encode, serialize_long};

    #[test]
    fn node_type_codes_roundtrip_and_reject_unknown() {
        let variants = [
            (NodeType::File, 0),
            (NodeType::Directory, 1),
            (NodeType::Root, 2),
            (NodeType::Inbox, 3),
            (NodeType::Trash, 4),
        ];
        for (node_type, code) in variants {
            assert_eq!(node_type.code(), code);
            assert_eq!(NodeType::from_code(code), Some(node_type));

            let encoded = serde_json::to_value(node_type).expect("serialize node type");
            assert_eq!(encoded, serde_json::Value::from(code));
            let decoded: NodeType = serde_json::from_value(encoded).expect("deserialize node type");
            assert_eq!(decoded, node_type);
        }

        for code in [-1, 5, 42, i64::MAX, i64::MIN] {
            assert_eq!(NodeType::from_code(code), None);
        }
        for raw in [
            serde_json::json!(5),
            serde_json::json!(-1),
            serde_json::json!("0"),
        ] {
            assert!(serde_json::from_value::<NodeType>(raw).is_err());
        }
    }

    #[test]
    fn file_attribute_type_codes() {
        assert_eq!(FileAttributeType::Thumbnail.code(), 0);
        assert_eq!(FileAttributeType::Preview.code(), 1);
        assert_eq!(
            FileAttributeType::from_code(0),
            Some(FileAttributeType::Thumbnail)
        );
        assert_eq!(
            FileAttributeType::from_code(1),
            Some(FileAttributeType::Preview)
        );
        for code in [-1, 2, 42] {
            assert_eq!(FileAttributeType::from_code(code), None);
        }
    }

    #[test]
    fn node_debug_redacts_name_fingerprint_and_key_material() {
        let synthetic_name = "Synthetic Node Name";
        let synthetic_fingerprint = "synthetic-fingerprint-value";
        let node_key = [0xABu8; 16];
        let full_key = vec![0xCDu8; 32];
        let iv = [0x12u8; 8];
        let meta_mac = [0x34u8; 8];
        let shared_key = [0x56u8; 16];
        let node = Node::from_parts(NodeParts {
            id: "NODE0001".to_owned(),
            node_type: NodeType::File,
            parent_id: Some("PARENT01".to_owned()),
            owner: Some("OWNER001".to_owned()),
            name: Some(synthetic_name.to_owned()),
            fingerprint: Some(synthetic_fingerprint.to_owned()),
            size: 2048,
            creation_time: 1_700_000_000,
            modification_date: Some(1_700_000_100),
            file_attributes: vec![FileAttribute::new(
                0,
                FileAttributeType::Thumbnail,
                "thumb-handle",
            )],
            keys: Some(NodeKeys::new(
                node_key,
                full_key.clone(),
                Some(iv),
                Some(meta_mac),
                Some(shared_key),
            )),
        });

        assert_eq!(node.id(), "NODE0001");
        assert_eq!(node.node_type(), NodeType::File);
        assert_eq!(node.parent_id(), Some("PARENT01"));
        assert_eq!(node.owner(), Some("OWNER001"));
        assert_eq!(node.name(), Some(synthetic_name));
        assert_eq!(node.fingerprint(), Some(synthetic_fingerprint));
        assert_eq!(node.size(), 2048);
        assert_eq!(node.creation_time(), 1_700_000_000);
        assert_eq!(node.modification_date(), Some(1_700_000_100));
        assert_eq!(node.key(), Some(&node_key));
        assert_eq!(node.full_key(), Some(full_key.as_slice()));
        assert_eq!(node.iv(), Some(&iv));
        assert_eq!(node.meta_mac(), Some(&meta_mac));
        assert_eq!(node.shared_key(), Some(&shared_key));

        let debug = format!("{node:?}");
        assert!(debug.contains("id: \"NODE0001\""));
        assert!(debug.contains("node_type: File"));
        assert!(debug.contains("parent_id: Some(\"PARENT01\")"));
        assert!(debug.contains("owner: Some(\"OWNER001\")"));
        assert!(debug.contains("name: \"<redacted>\""));
        assert!(debug.contains("fingerprint: \"<redacted>\""));
        assert!(debug.contains("key_material: \"<redacted>\""));
        assert!(debug.contains("size: 2048"));
        assert!(debug.contains("creation_time: 1700000000"));
        assert!(debug.contains("modification_date: Some(1700000100)"));
        assert!(debug.contains("thumb-handle"));
        assert!(!debug.contains(synthetic_name));
        assert!(!debug.contains(synthetic_fingerprint));
        for encoded_key_bytes in [
            format!("{node_key:?}"),
            format!("{full_key:?}"),
            format!("{iv:?}"),
            format!("{meta_mac:?}"),
            format!("{shared_key:?}"),
        ] {
            assert!(!debug.contains(&encoded_key_bytes));
        }
    }

    #[test]
    fn node_without_keys_has_empty_crypto_getters() {
        let node = Node::from_parts(NodeParts {
            id: "ROOT0001".to_owned(),
            node_type: NodeType::Root,
            parent_id: None,
            owner: None,
            name: None,
            fingerprint: None,
            size: 0,
            creation_time: 1_700_000_000,
            modification_date: None,
            file_attributes: Vec::new(),
            keys: None,
        });
        assert_eq!(node.key(), None);
        assert_eq!(node.full_key(), None);
        assert_eq!(node.iv(), None);
        assert_eq!(node.meta_mac(), None);
        assert_eq!(node.shared_key(), None);
        let debug = format!("{node:?}");
        assert!(debug.contains("node_type: Root"));
        assert!(debug.contains("key_material: \"<redacted>\""));
    }

    struct TestNode {
        id: String,
        node_type_code: i64,
        parent_id: Option<String>,
        owner: Option<String>,
        attributes: Option<String>,
        key: Option<String>,
        timestamp: i64,
        size: i64,
        file_attributes: Option<String>,
    }

    impl TestNode {
        fn new(
            id: &str,
            node_type: NodeType,
            attributes: Option<String>,
            key: Option<String>,
        ) -> Self {
            Self {
                id: id.to_owned(),
                node_type_code: node_type.code(),
                parent_id: None,
                owner: None,
                attributes,
                key,
                timestamp: 1_700_000_000,
                size: 0,
                file_attributes: None,
            }
        }

        fn input(&self) -> NodeInput<'_> {
            NodeInput {
                id: &self.id,
                node_type: self.node_type_code,
                parent_id: self.parent_id.as_deref(),
                owner: self.owner.as_deref(),
                attributes: self.attributes.as_deref(),
                key: self.key.as_deref(),
                timestamp: self.timestamp,
                size: self.size,
                file_attributes: self.file_attributes.as_deref(),
            }
        }

        fn decode(
            &self,
            master_key: &[u8; 16],
            share_keys: &ShareKeyMap,
            master_key_handle: Option<&str>,
        ) -> Option<Node> {
            decode_node(&self.input(), master_key, share_keys, master_key_handle)
        }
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

    #[test]
    fn decode_own_file_and_directory() {
        let master_key = [0x11u8; 16];

        let file_key = [0x21u8; 16];
        let file_iv = [0x22u8; 8];
        let file_mac = [0x23u8; 8];
        let file_full_key = build_full_key(&file_key, &file_iv, &file_mac);
        let file_fp = fingerprint_with_mtime(0x31, 1_700_000_123);
        let mut file = TestNode::new(
            "FILE0001",
            NodeType::File,
            Some(attributes_wire("Own File", Some(&file_fp), &file_key)),
            Some(key_entry("FILE0001", &file_full_key, &master_key)),
        );
        file.parent_id = Some("DIR00001".to_owned());
        file.owner = Some("OWNER001".to_owned());
        file.size = 4096;
        file.timestamp = 1_700_000_000;
        file.file_attributes = Some("0:0*THUMB001/1:1*PREV0002".to_owned());

        let share_keys = ShareKeyMap::new();
        let decoded_file = file
            .decode(&master_key, &share_keys, None)
            .expect("own file");
        assert_eq!(decoded_file.id(), "FILE0001");
        assert_eq!(decoded_file.node_type(), NodeType::File);
        assert_eq!(decoded_file.parent_id(), Some("DIR00001"));
        assert_eq!(decoded_file.owner(), Some("OWNER001"));
        assert_eq!(decoded_file.name(), Some("Own File"));
        assert_eq!(decoded_file.fingerprint(), Some(file_fp.as_str()));
        assert_eq!(decoded_file.size(), 4096);
        assert_eq!(decoded_file.creation_time(), 1_700_000_000);
        assert_eq!(decoded_file.modification_date(), Some(1_700_000_123));
        assert_eq!(
            decoded_file.file_attributes(),
            &[
                FileAttribute::new(0, FileAttributeType::Thumbnail, "THUMB001"),
                FileAttribute::new(1, FileAttributeType::Preview, "PREV0002"),
            ]
        );
        assert_eq!(decoded_file.key(), Some(&file_key));
        assert_eq!(decoded_file.full_key(), Some(file_full_key.as_slice()));
        assert_eq!(decoded_file.iv(), Some(&file_iv));
        assert_eq!(decoded_file.meta_mac(), Some(&file_mac));
        assert_eq!(decoded_file.shared_key(), None);

        let dir_key = [0x41u8; 16];
        let mut directory = TestNode::new(
            "DIR00001",
            NodeType::Directory,
            Some(attributes_wire("Own Folder", None, &dir_key)),
            Some(key_entry("DIR00001", &dir_key, &master_key)),
        );
        directory.parent_id = Some("ROOT0001".to_owned());
        directory.owner = Some("OWNER001".to_owned());
        directory.timestamp = 1_699_999_000;
        let decoded_dir = directory
            .decode(&master_key, &share_keys, None)
            .expect("own directory");
        assert_eq!(decoded_dir.id(), "DIR00001");
        assert_eq!(decoded_dir.node_type(), NodeType::Directory);
        assert_eq!(decoded_dir.parent_id(), Some("ROOT0001"));
        assert_eq!(decoded_dir.owner(), Some("OWNER001"));
        assert_eq!(decoded_dir.name(), Some("Own Folder"));
        assert_eq!(decoded_dir.fingerprint(), None);
        assert_eq!(decoded_dir.size(), 0);
        assert_eq!(decoded_dir.creation_time(), 1_699_999_000);
        assert_eq!(decoded_dir.modification_date(), None);
        assert!(decoded_dir.file_attributes().is_empty());
        assert_eq!(decoded_dir.key(), Some(&dir_key));
        assert_eq!(decoded_dir.full_key(), Some(dir_key.as_slice()));
        assert_eq!(decoded_dir.iv(), None);
        assert_eq!(decoded_dir.meta_mac(), None);
        assert_eq!(decoded_dir.shared_key(), None);
    }

    #[test]
    fn decode_shared_directory_and_file_with_share_keys() {
        let master_key = [0x51u8; 16];
        let share_key = [0x52u8; 16];

        let dir_id = "SDIR0001";
        let dir_key = [0x53u8; 16];
        let dir_fp = fingerprint_with_mtime(0x54, 1_700_001_000);
        let mut directory = TestNode::new(
            dir_id,
            NodeType::Directory,
            Some(attributes_wire("Shared Folder", Some(&dir_fp), &dir_key)),
            Some(key_entry(dir_id, &dir_key, &share_key)),
        );
        directory.parent_id = Some("PARENT01".to_owned());
        directory.owner = Some("OWNER001".to_owned());
        directory.timestamp = 1_700_000_500;

        let file_id = "SFIL0001";
        let file_key = [0x55u8; 16];
        let file_iv = [0x56u8; 8];
        let file_mac = [0x57u8; 8];
        let file_full_key = build_full_key(&file_key, &file_iv, &file_mac);
        let mut file = TestNode::new(
            file_id,
            NodeType::File,
            Some(attributes_wire("Shared File", None, &file_key)),
            Some(key_entry(file_id, &file_full_key, &share_key)),
        );
        file.parent_id = Some(dir_id.to_owned());
        file.owner = Some("OWNER001".to_owned());
        file.timestamp = 1_700_000_600;
        file.size = 2048;

        let mut share_keys = ShareKeyMap::new();
        share_keys.insert(dir_id.to_owned(), share_key);
        share_keys.insert(file_id.to_owned(), share_key);

        let decoded_dir = directory
            .decode(&master_key, &share_keys, None)
            .expect("shared directory decodes");
        assert_eq!(decoded_dir.node_type(), NodeType::Directory);
        assert_eq!(decoded_dir.name(), Some("Shared Folder"));
        assert_eq!(decoded_dir.fingerprint(), Some(dir_fp.as_str()));
        assert_eq!(decoded_dir.modification_date(), Some(1_700_001_000));
        assert_eq!(decoded_dir.key(), Some(&dir_key));
        assert_eq!(decoded_dir.full_key(), Some(dir_key.as_slice()));
        assert_eq!(decoded_dir.shared_key(), Some(&share_key));

        let decoded_file = file
            .decode(&master_key, &share_keys, None)
            .expect("shared file decodes");
        assert_eq!(decoded_file.node_type(), NodeType::File);
        assert_eq!(decoded_file.name(), Some("Shared File"));
        assert_eq!(decoded_file.key(), Some(&file_key));
        assert_eq!(decoded_file.full_key(), Some(file_full_key.as_slice()));
        assert_eq!(decoded_file.iv(), Some(&file_iv));
        assert_eq!(decoded_file.meta_mac(), Some(&file_mac));
        assert_eq!(decoded_file.shared_key(), Some(&share_key));
    }

    #[test]
    fn share_key_map_overlay_changes_decode_work_key() {
        let master_key = [0x61u8; 16];
        let original_share_key = [0x62u8; 16];
        let replacement_share_key = [0x63u8; 16];
        let dir_id = "ODIR0001";
        let dir_key = [0x64u8; 16];

        let original_node = TestNode::new(
            dir_id,
            NodeType::Directory,
            Some(attributes_wire("Original Folder", None, &dir_key)),
            Some(key_entry(dir_id, &dir_key, &original_share_key)),
        );
        let replacement_node = TestNode::new(
            dir_id,
            NodeType::Directory,
            Some(attributes_wire("Replacement Folder", None, &dir_key)),
            Some(key_entry(dir_id, &dir_key, &replacement_share_key)),
        );

        let mut share_keys = ShareKeyMap::new();
        share_keys.insert(dir_id.to_owned(), original_share_key);
        let decoded = original_node
            .decode(&master_key, &share_keys, None)
            .expect("original share key decodes");
        assert_eq!(decoded.name(), Some("Original Folder"));
        assert_eq!(decoded.shared_key(), Some(&original_share_key));
        assert!(replacement_node
            .decode(&master_key, &share_keys, None)
            .is_none());

        share_keys.insert(dir_id.to_owned(), replacement_share_key);
        let decoded = replacement_node
            .decode(&master_key, &share_keys, None)
            .expect("overlaid share key decodes");
        assert_eq!(decoded.name(), Some("Replacement Folder"));
        assert_eq!(decoded.shared_key(), Some(&replacement_share_key));
        assert!(original_node
            .decode(&master_key, &share_keys, None)
            .is_none());
    }

    #[test]
    fn decode_prefers_entry_matching_known_share_key() {
        let master_key = [0x71u8; 16];
        let share_key = [0x72u8; 16];
        let dir_key = [0x73u8; 16];
        let first_handle = "OTHER001";
        let known_handle = "KNOWN001";
        let node_id = "NODE0001";
        let dir_attrs = attributes_wire("Selected Shared Folder", None, &dir_key);

        let mut share_keys = ShareKeyMap::new();
        share_keys.insert(known_handle.to_owned(), share_key);

        let mut node = TestNode::new(
            node_id,
            NodeType::Directory,
            Some(dir_attrs),
            Some(format!(
                "MALFORMED/{}:{}/{}",
                first_handle,
                base64_url_encode(&[0x74u8; 8]),
                [
                    key_entry(first_handle, &dir_key, &[0x75u8; 16]),
                    key_entry(known_handle, &dir_key, &share_key),
                ]
                .join("/")
            )),
        );
        node.parent_id = Some("PARENT01".to_owned());
        node.owner = Some("OWNER001".to_owned());

        let decoded = node
            .decode(&master_key, &share_keys, None)
            .expect("known share key entry is selected");
        assert_eq!(decoded.id(), node_id);
        assert_eq!(decoded.name(), Some("Selected Shared Folder"));
        assert_eq!(decoded.key(), Some(&dir_key));
        assert_eq!(decoded.shared_key(), Some(&share_key));
    }

    #[test]
    fn decode_folder_link_root_uses_master_key_handle() {
        let link_key = [0x81u8; 16];
        let master_key_handle = Some("FROOT001");
        let root_id = "FROOT001";
        let dir_key = [0x82u8; 16];
        let share_keys = ShareKeyMap::new();

        let root_node = TestNode::new(
            root_id,
            NodeType::Directory,
            Some(attributes_wire("Linked Folder", None, &dir_key)),
            Some(
                [
                    key_entry("OTHER001", &dir_key, &[0x83u8; 16]),
                    key_entry(root_id, &dir_key, &link_key),
                ]
                .join("/"),
            ),
        );

        let decoded = root_node
            .decode(&link_key, &share_keys, master_key_handle)
            .expect("folder link root decodes via master-key handle");
        assert_eq!(decoded.node_type(), NodeType::Directory);
        assert_eq!(decoded.name(), Some("Linked Folder"));
        assert_eq!(decoded.key(), Some(&dir_key));
        assert_eq!(decoded.full_key(), Some(dir_key.as_slice()));
        assert_eq!(decoded.shared_key(), None);

        assert!(
            root_node
                .decode(&link_key, &share_keys, Some("WRONG001"))
                .is_none(),
            "wrong master-key handle falls back to the first undecodable entry"
        );

        let fallback_node = TestNode::new(
            root_id,
            NodeType::Directory,
            Some(attributes_wire("Fallback Folder", None, &dir_key)),
            Some(
                [
                    key_entry("OTHER001", &dir_key, &link_key),
                    key_entry(root_id, &dir_key, &[0x84u8; 16]),
                ]
                .join("/"),
            ),
        );
        let fallback = fallback_node
            .decode(&link_key, &share_keys, Some("WRONG001"))
            .expect("unmatched handle falls back to first valid entry");
        assert_eq!(fallback.name(), Some("Fallback Folder"));
        assert_eq!(fallback.key(), Some(&dir_key));
        let without_handle = fallback_node
            .decode(&link_key, &share_keys, None)
            .expect("first valid entry");
        assert_eq!(without_handle.name(), Some("Fallback Folder"));
        assert!(
            fallback_node
                .decode(&link_key, &share_keys, master_key_handle)
                .is_none(),
            "matching master-key handle is selected instead of the first entry"
        );
    }

    #[test]
    fn decode_marks_invalid_nodes_unsupported_without_panicking() {
        let master_key = [0x91u8; 16];
        let file_key = [0x92u8; 16];
        let file_iv = [0x93u8; 8];
        let file_mac = [0x94u8; 8];
        let file_full_key = build_full_key(&file_key, &file_iv, &file_mac);
        let file_attrs = attributes_wire("Own File", None, &file_key);
        let dir_key = [0x95u8; 16];
        let dir_attrs = attributes_wire("Own Folder", None, &dir_key);
        let encrypted_dir_key =
            base64_url_encode(&encrypt_key(&dir_key, &master_key).expect("wrap dir key"));
        let encrypted_full_key =
            base64_url_encode(&encrypt_key(&file_full_key, &master_key).expect("wrap full key"));

        let mut invalid_json = b"MEGA{not-json".to_vec();
        let padding = 16 - (invalid_json.len() % 16);
        invalid_json.resize(invalid_json.len() + padding, 0);
        let invalid_json_attrs = base64_url_encode(
            &crate::crypto::encrypt_cbc_zero_iv(&invalid_json, &dir_key).expect("encrypt"),
        );

        let mut unknown_type = TestNode::new(
            "NODE0001",
            NodeType::Directory,
            Some(dir_attrs.clone()),
            Some(key_entry("NODE0001", &dir_key, &master_key)),
        );
        unknown_type.node_type_code = 5;

        let cases = [
            ("unknown node type", unknown_type),
            (
                "missing k",
                TestNode::new("FILE0001", NodeType::File, Some(file_attrs.clone()), None),
            ),
            (
                "empty k",
                TestNode::new(
                    "DIR00001",
                    NodeType::Directory,
                    Some(dir_attrs.clone()),
                    Some(String::new()),
                ),
            ),
            (
                "segments without separator",
                TestNode::new(
                    "DIR00001",
                    NodeType::Directory,
                    Some(dir_attrs.clone()),
                    Some("not-a-key-entry".to_owned()),
                ),
            ),
            (
                "empty handle",
                TestNode::new(
                    "DIR00001",
                    NodeType::Directory,
                    Some(dir_attrs.clone()),
                    Some(format!(":{encrypted_dir_key}")),
                ),
            ),
            (
                "bad base64 key",
                TestNode::new(
                    "DIR00001",
                    NodeType::Directory,
                    Some(dir_attrs.clone()),
                    Some("DIR00001:!!!not-base64!!!".to_owned()),
                ),
            ),
            (
                "8-byte encrypted key",
                TestNode::new(
                    "DIR00001",
                    NodeType::Directory,
                    Some(dir_attrs.clone()),
                    Some(format!("DIR00001:{}", base64_url_encode(&[0u8; 8]))),
                ),
            ),
            (
                "24-byte encrypted key",
                TestNode::new(
                    "DIR00001",
                    NodeType::Directory,
                    Some(dir_attrs.clone()),
                    Some(format!("DIR00001:{}", base64_url_encode(&[0u8; 24]))),
                ),
            ),
            (
                "file with 16-byte encrypted key",
                TestNode::new(
                    "FILE0001",
                    NodeType::File,
                    Some(file_attrs.clone()),
                    Some(format!("FILE0001:{encrypted_dir_key}")),
                ),
            ),
            (
                "directory with 32-byte encrypted key",
                TestNode::new(
                    "DIR00001",
                    NodeType::Directory,
                    Some(dir_attrs.clone()),
                    Some(format!("DIR00001:{encrypted_full_key}")),
                ),
            ),
            (
                "wrong wrapping key",
                TestNode::new(
                    "FILE0001",
                    NodeType::File,
                    Some(file_attrs.clone()),
                    Some(key_entry("FILE0001", &file_full_key, &[0x96u8; 16])),
                ),
            ),
            (
                "missing attributes",
                TestNode::new(
                    "DIR00001",
                    NodeType::Directory,
                    None,
                    Some(key_entry("DIR00001", &dir_key, &master_key)),
                ),
            ),
            (
                "invalid base64 attributes",
                TestNode::new(
                    "DIR00001",
                    NodeType::Directory,
                    Some("!!!not-base64!!!".to_owned()),
                    Some(key_entry("DIR00001", &dir_key, &master_key)),
                ),
            ),
            (
                "non-MEGA attributes",
                TestNode::new(
                    "DIR00001",
                    NodeType::Directory,
                    Some(base64_url_encode(&[0u8; 16])),
                    Some(key_entry("DIR00001", &dir_key, &master_key)),
                ),
            ),
            (
                "undecodable attributes JSON",
                TestNode::new(
                    "DIR00001",
                    NodeType::Directory,
                    Some(invalid_json_attrs),
                    Some(key_entry("DIR00001", &dir_key, &master_key)),
                ),
            ),
        ];

        let share_keys = ShareKeyMap::new();
        for (label, raw) in &cases {
            assert!(
                raw.decode(&master_key, &share_keys, None).is_none(),
                "{label} should be marked unsupported"
            );
        }
    }

    #[test]
    fn decode_root_inbox_and_trash_are_supported_without_keys() {
        let master_key = [0xA1u8; 16];
        let share_keys = ShareKeyMap::new();

        let mut root = TestNode::new(
            "ROOT0001",
            NodeType::Root,
            Some("ignored-attributes".to_owned()),
            Some("ignored-key".to_owned()),
        );
        root.file_attributes = Some("0:0*ignored".to_owned());
        let decoded = root
            .decode(&master_key, &share_keys, None)
            .expect("root is supported");
        assert_eq!(decoded.id(), "ROOT0001");
        assert_eq!(decoded.node_type(), NodeType::Root);
        assert_eq!(decoded.parent_id(), None);
        assert_eq!(decoded.owner(), None);
        assert_eq!(decoded.name(), None);
        assert_eq!(decoded.fingerprint(), None);
        assert_eq!(decoded.size(), 0);
        assert_eq!(decoded.creation_time(), 1_700_000_000);
        assert_eq!(decoded.modification_date(), None);
        assert!(decoded.file_attributes().is_empty());
        assert_eq!(decoded.key(), None);
        assert_eq!(decoded.full_key(), None);
        assert_eq!(decoded.iv(), None);
        assert_eq!(decoded.meta_mac(), None);
        assert_eq!(decoded.shared_key(), None);

        for node_type in [NodeType::Inbox, NodeType::Trash] {
            let raw = TestNode::new("ROOT0002", node_type, None, None);
            let decoded = raw
                .decode(&master_key, &share_keys, None)
                .expect("root type is supported");
            assert_eq!(decoded.node_type(), node_type);
            assert_eq!(decoded.name(), None);
            assert_eq!(decoded.key(), None);
        }
    }

    #[test]
    fn decode_parses_file_attributes_and_ignores_invalid_entries() {
        let master_key = [0xB1u8; 16];
        let dir_key = [0xB2u8; 16];
        let dir_id = "FADIR001";
        let serialized = "0:0*thumb_01-A/1:1*prev_02/2:2*unknown-type/3:0missing-star/\
            x:0*bad-id/4:0*/5:0*bad!handle/6:*no-type/7:0*extra*star/-1:0*negative-id/\
            999999999999:0*overflow-id/8:0* trailing/9:0*ok_09";
        let dir_attrs = attributes_wire("FA Folder", None, &dir_key);
        let dir_key_entry = key_entry(dir_id, &dir_key, &master_key);
        let mut node = TestNode::new(
            dir_id,
            NodeType::Directory,
            Some(dir_attrs.clone()),
            Some(dir_key_entry.clone()),
        );
        node.file_attributes = Some(serialized.to_owned());

        let share_keys = ShareKeyMap::new();
        let decoded = node
            .decode(&master_key, &share_keys, None)
            .expect("decodes");
        assert_eq!(
            decoded.file_attributes(),
            &[
                FileAttribute::new(0, FileAttributeType::Thumbnail, "thumb_01-A"),
                FileAttribute::new(1, FileAttributeType::Preview, "prev_02"),
                FileAttribute::new(9, FileAttributeType::Thumbnail, "ok_09"),
            ]
        );

        let no_file_attributes = TestNode::new(
            dir_id,
            NodeType::Directory,
            Some(dir_attrs.clone()),
            Some(dir_key_entry.clone()),
        );
        let decoded = no_file_attributes
            .decode(&master_key, &share_keys, None)
            .expect("decodes without fa");
        assert!(decoded.file_attributes().is_empty());

        let mut empty_file_attributes = TestNode::new(
            dir_id,
            NodeType::Directory,
            Some(dir_attrs),
            Some(dir_key_entry),
        );
        empty_file_attributes.file_attributes = Some(String::new());
        let decoded = empty_file_attributes
            .decode(&master_key, &share_keys, None)
            .expect("decodes with empty fa");
        assert!(decoded.file_attributes().is_empty());
    }
}
