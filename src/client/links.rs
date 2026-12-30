//! Public link export and resolution.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rand::RngCore;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::crypto::attributes::Attributes;
use crate::crypto::encrypt_key;
use crate::crypto::file_cipher::split_full_key;
use crate::crypto::keys_attribute::{share_key_flags, ShareKey};
use crate::error::Error;
use crate::model::link::{parse_public_file_attributes, PublicLink};
use crate::model::node::{decode_node, NodeInput, NodeKeys, NodeParts, ShareKeyMap};
use crate::model::{Node, NodeType};
use crate::protocol::links::{ShareData, ShareNodeRequest};
use crate::protocol::{
    ApiRequest, DownloadUrlResponse, GetDownloadLinkRequest, GetDownloadUrlRequest,
    GetNodesRequest, GetNodesResponse, RawNode,
};
use crate::util::{base64_decode, base64_url_encode};

use super::keys::KeysExportState;
use super::MegaClient;

/// A node resolved from a public folder link.
///
/// Wraps the decoded [`Node`] with the share id from the folder link. The
/// share root is normalized to [`NodeType::Root`] and has no parent. Node
/// names, fingerprints and key material are secret: [`fmt::Debug`] forwards
/// the redacted [`Node`] representation.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicNode {
    node: Node,
    share_id: String,
    is_share_root: bool,
}

impl PublicNode {
    fn new(node: Node, share_id: String, is_share_root: bool) -> Self {
        Self {
            node,
            share_id,
            is_share_root,
        }
    }

    /// Returns the folder share id (`n`) this node belongs to.
    pub fn share_id(&self) -> &str {
        &self.share_id
    }

    /// Returns the node handle (`id`).
    pub fn id(&self) -> &str {
        self.node.id()
    }

    /// Returns the normalized node type.
    ///
    /// The folder link share root directory is reported as
    /// [`NodeType::Root`]; all other nodes forward their decoded type.
    pub fn node_type(&self) -> NodeType {
        if self.is_share_root && self.node.node_type() == NodeType::Directory {
            NodeType::Root
        } else {
            self.node.node_type()
        }
    }

    /// Returns the parent node handle, or `None` for the share root.
    pub fn parent_id(&self) -> Option<&str> {
        if self.is_share_root {
            None
        } else {
            self.node.parent_id()
        }
    }

    /// Returns the owner handle, if any.
    pub fn owner(&self) -> Option<&str> {
        self.node.owner()
    }

    /// Returns the decrypted node name, if any.
    ///
    /// This value is secret material and must not be logged.
    pub fn name(&self) -> Option<&str> {
        self.node.name()
    }

    /// Returns the decrypted serialized fingerprint, if any.
    ///
    /// This value is secret material and must not be logged.
    pub fn fingerprint(&self) -> Option<&str> {
        self.node.fingerprint()
    }

    /// Returns the node size in bytes (`s`).
    pub fn size(&self) -> i64 {
        self.node.size()
    }

    /// Returns the creation time as Unix seconds (`ts`).
    pub fn creation_time(&self) -> i64 {
        self.node.creation_time()
    }

    /// Returns the modification date decoded from the fingerprint, if any.
    pub fn modification_date(&self) -> Option<i64> {
        self.node.modification_date()
    }

    /// Returns the parsed file attributes (thumbnails and previews).
    pub fn file_attributes(&self) -> &[crate::model::FileAttribute] {
        self.node.file_attributes()
    }

    /// Returns the underlying decoded node.
    ///
    /// The inner node keeps the raw share-root type and parent handle; use
    /// the [`PublicNode`] getters for the normalized view.
    pub fn node(&self) -> &Node {
        &self.node
    }

    #[allow(dead_code)] // Consumed by the T-114 public node download/property flows.
    pub(crate) fn key(&self) -> Option<&[u8; 16]> {
        self.node.key()
    }

    #[allow(dead_code)] // Consumed by the T-114 public node download/property flows.
    pub(crate) fn full_key(&self) -> Option<&[u8]> {
        self.node.full_key()
    }

    #[allow(dead_code)] // Consumed by the T-114 public node download/property flows.
    pub(crate) fn iv(&self) -> Option<&[u8; 8]> {
        self.node.iv()
    }

    #[allow(dead_code)] // Consumed by the T-114 public node download/property flows.
    pub(crate) fn meta_mac(&self) -> Option<&[u8; 8]> {
        self.node.meta_mac()
    }

    #[allow(dead_code)] // Consumed by the T-114 public node download/property flows.
    pub(crate) fn shared_key(&self) -> Option<&[u8; 16]> {
        self.node.shared_key()
    }
}

impl fmt::Debug for PublicNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicNode")
            .field("node", &self.node)
            .field("share_id", &self.share_id)
            .field("is_share_root", &self.is_share_root)
            .finish()
    }
}

impl MegaClient {
    /// Exports `node` as a public download link.
    ///
    /// File nodes send `l` with `{n:id}` and return
    /// `<web_base_url>/file/<handle>#<base64url(full_key)>` from the export
    /// handle and the node's 32-byte full key. Directory nodes ensure an
    /// export share first: legacy accounts send `s2` with encrypted `ok`/`ha`
    /// and recursive `cr` share data, then re-fetch nodes to read the
    /// resulting share key; migrated `^!keys` accounts store the share key in
    /// `^!keys`, send zero-filled `ok`/`ha` and omit `cr` when the key is
    /// already in use, then send `l` and return
    /// `<web_base_url>/folder/<handle>#<base64url(share_key)>`. The returned
    /// URL embeds secret key material.
    ///
    /// File nodes without a 32-byte full key, directory nodes without a
    /// 16-byte full key and root/inbox/trash nodes are rejected with
    /// [`Error::InvalidInput`] before any request. Requires an active session;
    /// returns [`Error::NotLoggedIn`] before any request when logged out.
    /// Malformed responses and unreadable migrated `^!keys` attributes return
    /// [`Error::UnexpectedResponse`] or [`Error::Unsupported`] without echoing
    /// payloads or key material.
    pub async fn download_link(
        &self,
        node: &Node,
        cancel: &CancellationToken,
    ) -> Result<String, Error> {
        match node.node_type() {
            NodeType::File => self.export_file_link(node, cancel).await,
            NodeType::Directory => self.export_folder_link(node, cancel).await,
            _ => Err(Error::InvalidInput(
                "only file and directory nodes can be exported as links".to_owned(),
            )),
        }
    }

    async fn export_file_link(
        &self,
        node: &Node,
        cancel: &CancellationToken,
    ) -> Result<String, Error> {
        let full_key = match node.full_key() {
            Some(key) => key,
            None => return Err(Error::InvalidInput("node has no key material".to_owned())),
        };
        if full_key.len() != 32 {
            return Err(Error::InvalidInput(
                "file node key must be 32 bytes".to_owned(),
            ));
        }
        let handle = self.request_export_handle(node.id(), cancel).await?;
        Ok(self.build_link_url("file", &handle, full_key))
    }

    async fn export_folder_link(
        &self,
        node: &Node,
        cancel: &CancellationToken,
    ) -> Result<String, Error> {
        match node.full_key() {
            Some(key) if key.len() == 16 => {}
            Some(_) => {
                return Err(Error::InvalidInput(
                    "directory node key must be 16 bytes".to_owned(),
                ))
            }
            None => return Err(Error::InvalidInput("node has no key material".to_owned())),
        }

        let share_key = match self.load_keys_for_export(cancel).await? {
            KeysExportState::Legacy => self.legacy_folder_share_key(node, cancel).await?,
            KeysExportState::Migrated => self.migrated_folder_share_key(node, cancel).await?,
        };
        let handle = self.request_export_handle(node.id(), cancel).await?;
        Ok(self.build_link_url("folder", &handle, &share_key[..]))
    }

    async fn legacy_folder_share_key(
        &self,
        node: &Node,
        cancel: &CancellationToken,
    ) -> Result<Zeroizing<[u8; 16]>, Error> {
        let master_key = Zeroizing::new(self.master_key()?);
        let existing_key = node.shared_key().copied();
        let share_key = match existing_key {
            Some(key) => Zeroizing::new(key),
            None => Zeroizing::new(generate_share_key()?),
        };
        let encrypted_share_key = Zeroizing::new(encrypt_key(&share_key[..], &master_key[..])?);
        let shared_key_b64 = base64_url_encode(encrypted_share_key.as_slice());
        let handle_auth_input = format!("{}{}", node.id(), node.id());
        let encrypted_handle_auth =
            Zeroizing::new(encrypt_key(handle_auth_input.as_bytes(), &master_key[..])?);
        let handle_auth_b64 = base64_url_encode(encrypted_handle_auth.as_slice());

        let mut request = ShareNodeRequest::new(node.id(), handle_auth_b64, shared_key_b64);
        if existing_key.is_none() {
            let share_data = self.build_share_data(node, &share_key, cancel).await?;
            request = request.with_share_data(share_data);
        }
        let request: ApiRequest = request.into();
        self.execute_with_session(&request, &[], cancel).await?;

        let nodes = self.nodes(cancel).await?;
        let shared_key = nodes
            .iter()
            .find(|candidate| candidate.id() == node.id())
            .and_then(|candidate| candidate.shared_key())
            .copied()
            .ok_or_else(|| {
                Error::UnexpectedResponse("share key missing from node response".to_owned())
            })?;
        Ok(Zeroizing::new(shared_key))
    }

    async fn migrated_folder_share_key(
        &self,
        node: &Node,
        cancel: &CancellationToken,
    ) -> Result<Zeroizing<[u8; 16]>, Error> {
        let (share_key, flags) = match self.cached_share_key(node.id()) {
            Some(entry) => entry,
            None => {
                let new_key = generate_share_key()?;
                let node_id = node.id().to_owned();
                self.update_keys(
                    move |attribute| {
                        if attribute.share_key(&node_id).is_none() {
                            attribute.share_keys.push(ShareKey {
                                node_id: node_id.clone(),
                                key: new_key,
                                flags: share_key_flags::TRUSTED,
                            });
                        }
                    },
                    cancel,
                )
                .await?;
                self.cached_share_key(node.id()).ok_or_else(|| {
                    Error::UnexpectedResponse("share key missing after keys update".to_owned())
                })?
            }
        };

        let in_use = (flags & share_key_flags::IN_USE) != 0;
        let zero_key = base64_url_encode(&[0u8; 16]);
        let mut request = ShareNodeRequest::new(node.id(), zero_key.clone(), zero_key);
        if !in_use {
            let share_data = self.build_share_data(node, &share_key, cancel).await?;
            request = request.with_share_data(share_data);
        }
        let request: ApiRequest = request.into();
        self.execute_with_session(&request, &[], cancel).await?;

        if !in_use && (flags & share_key_flags::TRUSTED) != 0 {
            let node_id = node.id().to_owned();
            self.update_keys(
                move |attribute| {
                    if let Some(entry) = attribute
                        .share_keys
                        .iter_mut()
                        .find(|entry| entry.node_id == node_id)
                    {
                        entry.flags |= share_key_flags::IN_USE;
                    }
                },
                cancel,
            )
            .await?;
        }
        Ok(Zeroizing::new(share_key))
    }

    async fn build_share_data(
        &self,
        node: &Node,
        share_key: &[u8; 16],
        cancel: &CancellationToken,
    ) -> Result<ShareData, Error> {
        let nodes = self.nodes(cancel).await?;
        let root_key = node
            .full_key()
            .ok_or_else(|| Error::InvalidInput("node has no key material".to_owned()))?;
        let encrypted_root = Zeroizing::new(encrypt_key(root_key, share_key)?);
        let mut share_data = ShareData::new(node.id());
        share_data.push_item(node.id(), base64_url_encode(encrypted_root.as_slice()));

        let parents: BTreeMap<&str, Option<&str>> = nodes
            .iter()
            .map(|candidate| (candidate.id(), candidate.parent_id()))
            .collect();
        for candidate in &nodes {
            if !matches!(candidate.node_type(), NodeType::File | NodeType::Directory) {
                continue;
            }
            if candidate.id() == node.id() || !is_descendant_of(candidate.id(), node.id(), &parents)
            {
                continue;
            }
            let full_key = candidate.full_key().ok_or_else(|| {
                Error::UnexpectedResponse("node key missing from share data".to_owned())
            })?;
            let encrypted = Zeroizing::new(encrypt_key(full_key, share_key)?);
            share_data.push_item(candidate.id(), base64_url_encode(encrypted.as_slice()));
        }
        Ok(share_data)
    }

    async fn request_export_handle(
        &self,
        node_id: &str,
        cancel: &CancellationToken,
    ) -> Result<String, Error> {
        let request: ApiRequest = GetDownloadLinkRequest::new(node_id).into();
        let response = self.execute_with_session(&request, &[], cancel).await?;
        let handle: String = serde_json::from_value(response)
            .map_err(|_| Error::UnexpectedResponse("invalid download link response".to_owned()))?;
        if handle.is_empty() {
            return Err(Error::UnexpectedResponse(
                "invalid download link response".to_owned(),
            ));
        }
        Ok(handle)
    }

    fn build_link_url(&self, kind: &str, handle: &str, key: &[u8]) -> String {
        let web_base_url = self.web_base_url.trim_end_matches('/');
        format!("{web_base_url}/{kind}/{handle}#{}", base64_url_encode(key))
    }

    /// Resolves a public folder link into [`PublicNode`] values.
    ///
    /// Sends `f` with query `n=<shareId>` and body `{c:1,r:1}`, decrypts the
    /// returned nodes with the link's 16-byte key and the share-root handle,
    /// and omits unsupported nodes. The share root is normalized to
    /// [`NodeType::Root`] with no parent and every returned node carries the
    /// link share id.
    ///
    /// File links and folder links whose key is not 16 bytes are rejected
    /// with [`Error::InvalidInput`] before any request. Requires an active
    /// session, authenticated or anonymous; returns [`Error::NotLoggedIn`]
    /// before any request when logged out. Malformed responses return
    /// [`Error::UnexpectedResponse`] without echoing the payload.
    pub async fn nodes_from_link(
        &self,
        link: &PublicLink,
        cancel: &CancellationToken,
    ) -> Result<Vec<PublicNode>, Error> {
        if link.is_file() {
            return Err(Error::InvalidInput(
                "only folder links can be resolved".to_owned(),
            ));
        }
        let link_key: [u8; 16] = link
            .key()
            .try_into()
            .map_err(|_| Error::InvalidInput("folder link key must be 16 bytes".to_owned()))?;

        let request: ApiRequest = GetNodesRequest::for_share().into();
        let query = [("n", link.id())];
        let value = self.execute_with_session(&request, &query, cancel).await?;
        let response: GetNodesResponse = serde_json::from_value(value).map_err(|_| {
            Error::UnexpectedResponse("invalid folder link nodes response".to_owned())
        })?;
        let root_handle = find_share_root_handle(&response.nodes).unwrap_or(link.id());
        let share_keys = ShareKeyMap::new();
        let mut public_nodes = Vec::with_capacity(response.nodes.len());
        for raw in &response.nodes {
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
            if let Some(node) = decode_node(&input, &link_key, &share_keys, Some(root_handle)) {
                let is_share_root = node.id() == root_handle;
                public_nodes.push(PublicNode::new(node, link.id().to_owned(), is_share_root));
            }
        }
        Ok(public_nodes)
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

fn generate_share_key() -> Result<[u8; 16], Error> {
    let mut key = [0u8; 16];
    let mut rng = rand::rngs::OsRng;
    rng.try_fill_bytes(&mut key)
        .map_err(|_| Error::Crypto("failed to generate random share key".to_owned()))?;
    Ok(key)
}

fn find_share_root_handle(nodes: &[RawNode]) -> Option<&str> {
    let ids: BTreeSet<&str> = nodes.iter().map(|node| node.id.as_str()).collect();
    nodes
        .iter()
        .find(|node| {
            !node
                .parent_id
                .as_deref()
                .is_some_and(|parent| ids.contains(parent))
        })
        .map(|node| node.id.as_str())
}

fn is_descendant_of(
    start_id: &str,
    ancestor_id: &str,
    parents: &BTreeMap<&str, Option<&str>>,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut current = start_id;
    while visited.insert(current) {
        match parents.get(current).copied().flatten() {
            Some(parent) if parent == ancestor_id => return true,
            Some(parent) => current = parent,
            None => return false,
        }
    }
    false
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

    use crate::crypto::decrypt_key;
    use crate::crypto::file_cipher::build_full_key;
    use crate::crypto::keys_attribute::KeysAttribute;
    use crate::model::{FileAttribute, FileAttributeType, LogonSessionToken};
    use crate::options::ClientOptions;
    use crate::transport::HttpTransport;
    use crate::util::{base64_decode, base64_url_encode, serialize_long};

    const RESTORED_SID: &str = "synthetic-restored-sid";
    const MASTER_KEY: [u8; 16] = [0x33; 16];
    const DIR_ID: &str = "Qy51yRAR";
    const CHILD_DIR_ID: &str = "s7wREBCK";
    const CHILD_FILE_ID: &str = "AQIDBAUG";
    const TOP_FILE_ID: &str = "EBESExQV";
    const FOREIGN_ID: &str = "ISIjJCUm";
    const OWNER_HANDLE: &str = "OWNER0001";

    fn zero_key_b64() -> String {
        base64_url_encode(&[0u8; 16])
    }

    #[derive(Clone, Copy)]
    struct TreeKeys {
        dir_key: [u8; 16],
        child_dir_key: [u8; 16],
        child_file_key: [u8; 16],
        child_file_iv: [u8; 8],
        child_file_mac: [u8; 8],
        top_file_key: [u8; 16],
        top_file_iv: [u8; 8],
        top_file_mac: [u8; 8],
        outside_file_key: [u8; 16],
        outside_file_iv: [u8; 8],
        outside_file_mac: [u8; 8],
    }

    impl TreeKeys {
        fn new() -> Self {
            Self {
                dir_key: [0x41; 16],
                child_dir_key: [0x42; 16],
                child_file_key: [0x43; 16],
                child_file_iv: [0x44; 8],
                child_file_mac: [0x45; 8],
                top_file_key: [0x46; 16],
                top_file_iv: [0x47; 8],
                top_file_mac: [0x48; 8],
                outside_file_key: [0x49; 16],
                outside_file_iv: [0x4a; 8],
                outside_file_mac: [0x4b; 8],
            }
        }

        fn child_file_full_key(&self) -> [u8; 32] {
            build_full_key(
                &self.child_file_key,
                &self.child_file_iv,
                &self.child_file_mac,
            )
        }

        fn top_file_full_key(&self) -> [u8; 32] {
            build_full_key(&self.top_file_key, &self.top_file_iv, &self.top_file_mac)
        }

        fn outside_file_full_key(&self) -> [u8; 32] {
            build_full_key(
                &self.outside_file_key,
                &self.outside_file_iv,
                &self.outside_file_mac,
            )
        }
    }

    fn system_nodes() -> Vec<Value> {
        vec![
            json!({"h": "ROOT0001", "t": 2, "p": null, "u": null}),
            json!({"h": "INBX0001", "t": 3}),
            json!({"h": "TRSH0001", "t": 4}),
        ]
    }

    fn account_tree_nodes(keys: &TreeKeys) -> Vec<Value> {
        let mut nodes = system_nodes();
        nodes.push(json!({
            "h": DIR_ID,
            "t": 1,
            "p": "ROOT0001",
            "u": OWNER_HANDLE,
            "a": attributes_wire("Shared", None, &keys.dir_key),
            "k": key_entry(OWNER_HANDLE, &keys.dir_key, &MASTER_KEY),
            "ts": 1700000100
        }));
        nodes.push(json!({
            "h": CHILD_DIR_ID,
            "t": 1,
            "p": DIR_ID,
            "u": OWNER_HANDLE,
            "a": attributes_wire("Nested", None, &keys.child_dir_key),
            "k": key_entry(OWNER_HANDLE, &keys.child_dir_key, &MASTER_KEY),
            "ts": 1700000200
        }));
        nodes.push(json!({
            "h": CHILD_FILE_ID,
            "t": 0,
            "p": CHILD_DIR_ID,
            "u": OWNER_HANDLE,
            "a": attributes_wire("deep.bin", None, &keys.child_file_key),
            "k": key_entry(OWNER_HANDLE, &keys.child_file_full_key(), &MASTER_KEY),
            "ts": 1700000300,
            "s": 1234
        }));
        nodes.push(json!({
            "h": TOP_FILE_ID,
            "t": 0,
            "p": DIR_ID,
            "u": OWNER_HANDLE,
            "a": attributes_wire("top.txt", None, &keys.top_file_key),
            "k": key_entry(OWNER_HANDLE, &keys.top_file_full_key(), &MASTER_KEY),
            "ts": 1700000400,
            "s": 55
        }));
        nodes.push(json!({
            "h": "OUTSIDE1",
            "t": 0,
            "p": "ROOT0001",
            "u": OWNER_HANDLE,
            "a": attributes_wire("outside.txt", None, &keys.outside_file_key),
            "k": key_entry(OWNER_HANDLE, &keys.outside_file_full_key(), &MASTER_KEY),
            "ts": 1700000500,
            "s": 9
        }));
        nodes
    }

    fn directory_node(
        id: &str,
        key: [u8; 16],
        parent_id: Option<&str>,
        name: Option<&str>,
        shared_key: Option<[u8; 16]>,
    ) -> Node {
        Node::from_parts(NodeParts {
            id: id.to_owned(),
            node_type: NodeType::Directory,
            parent_id: parent_id.map(str::to_owned),
            owner: Some(OWNER_HANDLE.to_owned()),
            name: name.map(str::to_owned),
            fingerprint: None,
            size: 0,
            creation_time: 1_700_000_000,
            modification_date: None,
            file_attributes: Vec::new(),
            keys: Some(NodeKeys::new(key, key.to_vec(), None, None, shared_key)),
        })
    }

    fn bare_node(node_type: NodeType, keys: Option<NodeKeys>) -> Node {
        Node::from_parts(NodeParts {
            id: "NODE0001".to_owned(),
            node_type,
            parent_id: None,
            owner: None,
            name: None,
            fingerprint: None,
            size: 0,
            creation_time: 0,
            modification_date: None,
            file_attributes: Vec::new(),
            keys,
        })
    }

    fn key_entry(handle: &str, key: &[u8], wrapping_key: &[u8; 16]) -> String {
        let encrypted = encrypt_key(key, wrapping_key).expect("encrypt synthetic node key");
        format!("{handle}:{}", base64_url_encode(&encrypted))
    }

    fn encrypted_share_key(share_key: &[u8; 16], master_key: &[u8; 16]) -> String {
        let encrypted = encrypt_key(share_key, master_key).expect("encrypt synthetic share key");
        base64_url_encode(&encrypted)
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

    fn legacy_ug_response() -> Vec<u8> {
        http_json(r#"[{"^!keys":null}]"#)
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

    fn expected_share_data(root_id: &str, share_key: &[u8; 16], tree: &TreeKeys) -> Value {
        let enc = |data: &[u8]| {
            base64_url_encode(&encrypt_key(data, share_key).expect("encrypt share data key"))
        };
        json!([
            [root_id],
            [root_id, CHILD_DIR_ID, CHILD_FILE_ID, TOP_FILE_ID],
            [
                0,
                0,
                enc(&tree.dir_key),
                0,
                1,
                enc(&tree.child_dir_key),
                0,
                2,
                enc(&tree.child_file_full_key()),
                0,
                3,
                enc(&tree.top_file_full_key()),
            ]
        ])
    }

    fn upv_container(request: &CapturedRequest) -> (Vec<u8>, String) {
        let pair = request.body[0]["^!keys"].as_array().expect("upv pair");
        assert_eq!(pair.len(), 2);
        let encoded = pair[0].as_str().expect("upv container");
        let previous = pair[1].as_str().expect("upv previous version").to_owned();
        let raw = base64_decode(encoded).expect("decode upv container");
        (raw, previous)
    }

    fn captured_share_key(
        request: &CapturedRequest,
        field: &str,
        wrapping_key: &[u8; 16],
    ) -> [u8; 16] {
        let encoded = request.body[0][field].as_str().expect("encrypted field");
        let raw = Zeroizing::new(base64_decode(encoded).expect("decode field"));
        let decrypted = Zeroizing::new(decrypt_key(&raw, wrapping_key).expect("decrypt field"));
        let mut key = [0u8; 16];
        key.copy_from_slice(&decrypted);
        key
    }

    fn folder_link_nodes(share_id: &str, link_key: &[u8; 16], tree: &TreeKeys) -> Vec<Value> {
        let root_fingerprint = fingerprint_with_mtime(0x71, 1_700_000_100);
        let child_fingerprint = fingerprint_with_mtime(0x72, 1_700_000_200);
        vec![
            json!({
                "h": share_id,
                "t": 1,
                "p": "ROOT0001",
                "u": OWNER_HANDLE,
                "a": attributes_wire("Shared Root", Some(&root_fingerprint), &tree.dir_key),
                "k": format!(
                    "{}/{}",
                    key_entry("OTHERN000", &tree.dir_key, &[0xEEu8; 16]),
                    key_entry(share_id, &tree.dir_key, link_key)
                ),
                "ts": 1700000100
            }),
            json!({
                "h": CHILD_DIR_ID,
                "t": 1,
                "p": share_id,
                "u": OWNER_HANDLE,
                "a": attributes_wire("Nested", None, &tree.child_dir_key),
                "k": key_entry(share_id, &tree.child_dir_key, link_key),
                "ts": 1700000200
            }),
            json!({
                "h": CHILD_FILE_ID,
                "t": 0,
                "p": CHILD_DIR_ID,
                "u": OWNER_HANDLE,
                "a": attributes_wire("deep.bin", Some(&child_fingerprint), &tree.child_file_key),
                "k": key_entry(share_id, &tree.child_file_full_key(), link_key),
                "ts": 1700000300,
                "s": 1234,
                "fa": "0:0*THUMB001/1:1*PREV0002"
            }),
            json!({
                "h": TOP_FILE_ID,
                "t": 0,
                "p": share_id,
                "u": OWNER_HANDLE,
                "a": attributes_wire("top.txt", None, &tree.top_file_key),
                "k": key_entry(share_id, &tree.top_file_full_key(), link_key),
                "ts": 1700000400,
                "s": 55
            }),
            json!({
                "h": "UNKNOWN1",
                "t": 9,
                "p": share_id
            }),
            json!({
                "h": "BADFILE1",
                "t": 0,
                "p": share_id,
                "u": OWNER_HANDLE,
                "a": "!!!not-attributes!!!",
                "k": "broken-key-entry"
            }),
        ]
    }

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

    type TestResponder = Box<dyn Fn(&CapturedRequest) -> Vec<u8> + Send + 'static>;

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
    async fn download_link_rejects_invalid_nodes_before_network() {
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let cases = vec![
            bare_node(NodeType::Root, None),
            bare_node(NodeType::Inbox, None),
            bare_node(NodeType::Trash, None),
            bare_node(NodeType::Directory, None),
            bare_node(
                NodeType::Directory,
                Some(NodeKeys::new(
                    [0x41u8; 16],
                    vec![0x41u8; 32],
                    None,
                    None,
                    None,
                )),
            ),
            bare_node(
                NodeType::Directory,
                Some(NodeKeys::new([0x41u8; 16], Vec::new(), None, None, None)),
            ),
            bare_node(NodeType::File, None),
            bare_node(
                NodeType::File,
                Some(NodeKeys::new(
                    [0x51u8; 16],
                    vec![0x51u8; 16],
                    Some([0x52u8; 8]),
                    Some([0x53u8; 8]),
                    None,
                )),
            ),
        ];
        for node in &cases {
            assert!(
                matches!(
                    client.download_link(node, &cancel).await,
                    Err(Error::InvalidInput(_))
                ),
                "node {:?} should be rejected",
                node.node_type()
            );
        }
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
        let directory = directory_node(DIR_ID, [0x41u8; 16], Some("ROOT0001"), None, None);
        let folder_link = PublicLink::parse(&format!(
            "https://mega.nz/folder/ROOTF001#{}",
            base64_url_encode(&[0x42u8; 16])
        ))
        .expect("parse folder link");

        assert!(matches!(
            client.download_link(&export_node, &cancel).await,
            Err(Error::NotLoggedIn)
        ));
        assert!(matches!(
            client.download_link(&directory, &cancel).await,
            Err(Error::NotLoggedIn)
        ));
        assert!(matches!(
            client.node_from_link(&link, &cancel).await,
            Err(Error::NotLoggedIn)
        ));
        assert!(matches!(
            client.nodes_from_link(&folder_link, &cancel).await,
            Err(Error::NotLoggedIn)
        ));
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn nodes_from_link_rejects_file_links_and_wrong_key_lengths_before_network() {
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let file_link = PublicLink::parse(&format!(
            "https://mega.nz/file/FILE0001#{}",
            base64_url_encode(&[0x41u8; 32])
        ))
        .expect("parse file link");
        let long_folder_link = PublicLink::parse(&format!(
            "https://mega.nz/folder/ROOTF001#{}",
            base64_url_encode(&[0x41u8; 32])
        ))
        .expect("parse long folder link");
        let short_folder_link = PublicLink::parse(&format!(
            "https://mega.nz/folder/ROOTF001#{}",
            base64_url_encode(&[0x41u8; 8])
        ))
        .expect("parse short folder link");

        for link in [&file_link, &long_folder_link, &short_folder_link] {
            assert!(matches!(
                client.nodes_from_link(link, &cancel).await,
                Err(Error::InvalidInput(_))
            ));
        }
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

    #[tokio::test]
    async fn folder_download_link_legacy_without_share_key_sends_recursive_share_data() {
        let tree = TreeKeys::new();
        let captured_key: Arc<StdMutex<Option<[u8; 16]>>> = Arc::new(StdMutex::new(None));
        let slot_for_s2 = Arc::clone(&captured_key);
        let slot_for_f = Arc::clone(&captured_key);
        let first_f_nodes = account_tree_nodes(&tree);
        let responders: Vec<TestResponder> = vec![
            Box::new(|_request: &CapturedRequest| legacy_ug_response()),
            Box::new(move |_request: &CapturedRequest| f_response(first_f_nodes.clone(), None)),
            Box::new(move |request: &CapturedRequest| {
                let key = captured_share_key(request, "ok", &MASTER_KEY);
                *slot_for_s2.lock().expect("capture share key") = Some(key);
                http_json("[{}]")
            }),
            Box::new(move |_request: &CapturedRequest| {
                let share_key = (*slot_for_f.lock().expect("share key slot"))
                    .expect("share key captured before refetch");
                let mut nodes = system_nodes();
                nodes.push(json!({
                    "h": DIR_ID,
                    "t": 1,
                    "p": "ROOT0001",
                    "u": OWNER_HANDLE,
                    "a": attributes_wire("Shared", None, &tree.dir_key),
                    "k": key_entry(DIR_ID, &tree.dir_key, &share_key),
                    "ts": 1700000100
                }));
                let ok = vec![json!({
                    "h": DIR_ID,
                    "k": encrypted_share_key(&share_key, &MASTER_KEY)
                })];
                f_response(nodes, Some(ok))
            }),
            Box::new(|_request: &CapturedRequest| http_json(r#"["EXPORT01"]"#)),
        ];
        let server = MockServer::start_with(responders).await;
        let mut client = restored_client(&server);
        client.web_base_url = "https://web.example.invalid/".to_owned();
        let cancel = CancellationToken::new();
        let directory =
            directory_node(DIR_ID, tree.dir_key, Some("ROOT0001"), Some("Shared"), None);

        let exported = client
            .download_link(&directory, &cancel)
            .await
            .expect("export legacy folder link");
        let share_key =
            (*captured_key.lock().expect("share key slot")).expect("share key captured from s2");
        assert_eq!(
            exported,
            format!(
                "https://web.example.invalid/folder/EXPORT01#{}",
                base64_url_encode(&share_key)
            )
        );
        let parsed = PublicLink::parse(&exported).expect("parse exported folder link");
        assert!(parsed.is_folder());
        assert_eq!(parsed.id(), "EXPORT01");
        assert_eq!(parsed.key(), share_key.as_slice());
        assert!(client.keys_are_legacy());
        assert!(client.cached_share_keys().is_empty());

        let requests = server.requests().await;
        assert_eq!(requests.len(), 5);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["ug", "f", "s2", "f", "l"]);
        for request in &requests {
            assert_eq!(request.method, "POST");
            assert_eq!(request.path, "/cs");
            assert_eq!(request.query_param("sid"), Some(RESTORED_SID));
        }
        assert_eq!(requests[0].body, json!([{"a": "ug", "v": 1}]));
        assert_eq!(requests[1].body, json!([{"a": "f", "c": 1}]));
        let s2 = requests[2].body[0].as_object().expect("s2 object");
        let mut keys: Vec<&str> = s2.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["a", "cr", "ha", "n", "ok", "s"]);
        assert_eq!(s2["a"], "s2");
        assert_eq!(s2["n"], DIR_ID);
        assert_eq!(s2["s"], json!([{"r": 0, "u": "EXP"}]));
        assert_eq!(
            captured_share_key(&requests[2], "ok", &MASTER_KEY),
            share_key
        );
        let mut expected_ha = [0u8; 16];
        expected_ha.copy_from_slice(format!("{DIR_ID}{DIR_ID}").as_bytes());
        assert_eq!(
            captured_share_key(&requests[2], "ha", &MASTER_KEY),
            expected_ha
        );
        assert_eq!(s2["cr"], expected_share_data(DIR_ID, &share_key, &tree));
        assert_eq!(requests[3].body, json!([{"a": "f", "c": 1}]));
        assert_eq!(requests[4].body, json!([{"a": "l", "n": DIR_ID}]));
    }

    #[tokio::test]
    async fn folder_download_link_legacy_with_existing_share_key_omits_share_data() {
        let tree = TreeKeys::new();
        let share_key = [0x59u8; 16];
        let responders: Vec<TestResponder> = vec![
            Box::new(|_request: &CapturedRequest| legacy_ug_response()),
            Box::new(move |_request: &CapturedRequest| http_json("[{}]")),
            Box::new(move |_request: &CapturedRequest| {
                let mut nodes = system_nodes();
                nodes.push(json!({
                    "h": DIR_ID,
                    "t": 1,
                    "p": "ROOT0001",
                    "u": OWNER_HANDLE,
                    "a": attributes_wire("Shared", None, &tree.dir_key),
                    "k": key_entry(DIR_ID, &tree.dir_key, &share_key),
                    "ts": 1700000100
                }));
                let ok = vec![json!({
                    "h": DIR_ID,
                    "k": encrypted_share_key(&share_key, &MASTER_KEY)
                })];
                f_response(nodes, Some(ok))
            }),
            Box::new(|_request: &CapturedRequest| http_json(r#"["EXPORT02"]"#)),
        ];
        let server = MockServer::start_with(responders).await;
        let mut client = restored_client(&server);
        client.web_base_url = "https://web.example.invalid".to_owned();
        let cancel = CancellationToken::new();
        let directory = directory_node(
            DIR_ID,
            tree.dir_key,
            Some("ROOT0001"),
            Some("Shared"),
            Some(share_key),
        );

        let exported = client
            .download_link(&directory, &cancel)
            .await
            .expect("export legacy folder link with existing key");
        assert_eq!(
            exported,
            format!(
                "https://web.example.invalid/folder/EXPORT02#{}",
                base64_url_encode(&share_key)
            )
        );

        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["ug", "s2", "f", "l"]);
        let s2 = requests[1].body[0].as_object().expect("s2 object");
        let mut keys: Vec<&str> = s2.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["a", "ha", "n", "ok", "s"]);
        assert_eq!(s2["n"], DIR_ID);
        assert_eq!(s2["s"], json!([{"r": 0, "u": "EXP"}]));
        assert_eq!(
            captured_share_key(&requests[1], "ok", &MASTER_KEY),
            share_key
        );
        let mut expected_ha = [0u8; 16];
        expected_ha.copy_from_slice(format!("{DIR_ID}{DIR_ID}").as_bytes());
        assert_eq!(
            captured_share_key(&requests[1], "ha", &MASTER_KEY),
            expected_ha
        );
        assert_eq!(requests[2].body, json!([{"a": "f", "c": 1}]));
        assert_eq!(requests[3].body, json!([{"a": "l", "n": DIR_ID}]));
    }

    #[tokio::test]
    async fn folder_download_link_legacy_missing_refetched_share_key_is_unexpected_response() {
        let tree = TreeKeys::new();
        let first_nodes = account_tree_nodes(&tree);
        let second_nodes = account_tree_nodes(&tree);
        let responders: Vec<TestResponder> = vec![
            Box::new(|_request: &CapturedRequest| legacy_ug_response()),
            Box::new(move |_request: &CapturedRequest| f_response(first_nodes.clone(), None)),
            Box::new(|_request: &CapturedRequest| http_json("[{}]")),
            Box::new(move |_request: &CapturedRequest| f_response(second_nodes.clone(), None)),
        ];
        let server = MockServer::start_with(responders).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let directory =
            directory_node(DIR_ID, tree.dir_key, Some("ROOT0001"), Some("Shared"), None);

        let error = client
            .download_link(&directory, &cancel)
            .await
            .expect_err("missing refetched share key");
        assert!(matches!(error, Error::UnexpectedResponse(_)));
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(DIR_ID));
        assert!(!rendered.contains(CHILD_DIR_ID));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["ug", "f", "s2", "f"]);
    }

    #[tokio::test]
    async fn folder_download_link_migrated_in_use_share_sends_zero_keys_without_share_data() {
        let tree = TreeKeys::new();
        let share_key = [0x61u8; 16];
        let flags = share_key_flags::TRUSTED | share_key_flags::IN_USE;
        let container = test_container(&MASTER_KEY, 3, &[(DIR_ID, share_key, flags)]);
        let server = MockServer::start(vec![
            ug_response("keys-v1", &container),
            http_json("[{}]"),
            http_json(r#"["EXPORT03"]"#),
        ])
        .await;
        let mut client = restored_client(&server);
        client.web_base_url = "https://web.example.invalid".to_owned();
        let cancel = CancellationToken::new();
        let directory =
            directory_node(DIR_ID, tree.dir_key, Some("ROOT0001"), Some("Shared"), None);

        let exported = client
            .download_link(&directory, &cancel)
            .await
            .expect("export migrated folder link");
        assert_eq!(
            exported,
            format!(
                "https://web.example.invalid/folder/EXPORT03#{}",
                base64_url_encode(&share_key)
            )
        );
        assert!(!client.keys_are_legacy());
        assert_eq!(client.keys_generation(), Some(3));
        assert_eq!(client.cached_share_key(DIR_ID), Some((share_key, flags)));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["ug", "s2", "l"]);
        let zero = zero_key_b64();
        assert_eq!(
            requests[1].body,
            json!([{
                "a": "s2",
                "n": DIR_ID,
                "ha": zero,
                "s": [{"r": 0, "u": "EXP"}],
                "ok": zero
            }])
        );
        assert_eq!(requests[2].body, json!([{"a": "l", "n": DIR_ID}]));
    }

    #[tokio::test]
    async fn folder_download_link_migrated_trusted_share_sends_share_data_and_sets_in_use() {
        let tree = TreeKeys::new();
        let share_key = [0x62u8; 16];
        let container = test_container(
            &MASTER_KEY,
            4,
            &[(DIR_ID, share_key, share_key_flags::TRUSTED)],
        );
        let nodes = account_tree_nodes(&tree);
        let responders: Vec<TestResponder> = vec![
            Box::new(move |_request: &CapturedRequest| ug_response("keys-v1", &container)),
            Box::new(move |request: &CapturedRequest| {
                assert_eq!(request.body, json!([{"a": "f", "c": 1}]));
                f_response(nodes.clone(), None)
            }),
            Box::new(|_request: &CapturedRequest| http_json("[{}]")),
            Box::new(|_request: &CapturedRequest| http_json(r#"[{"^!keys":"keys-v2"}]"#)),
            Box::new(|_request: &CapturedRequest| http_json(r#"["EXPORT04"]"#)),
        ];
        let server = MockServer::start_with(responders).await;
        let mut client = restored_client(&server);
        client.web_base_url = "https://web.example.invalid".to_owned();
        let cancel = CancellationToken::new();
        let directory =
            directory_node(DIR_ID, tree.dir_key, Some("ROOT0001"), Some("Shared"), None);

        let exported = client
            .download_link(&directory, &cancel)
            .await
            .expect("export trusted migrated folder link");
        assert_eq!(
            exported,
            format!(
                "https://web.example.invalid/folder/EXPORT04#{}",
                base64_url_encode(&share_key)
            )
        );
        assert_eq!(
            client.cached_share_key(DIR_ID),
            Some((
                share_key,
                share_key_flags::TRUSTED | share_key_flags::IN_USE
            ))
        );
        assert_eq!(client.keys_generation(), Some(5));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 5);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["ug", "f", "s2", "upv", "l"]);
        let zero = zero_key_b64();
        let s2 = requests[2].body[0].as_object().expect("s2 object");
        let mut keys: Vec<&str> = s2.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["a", "cr", "ha", "n", "ok", "s"]);
        assert_eq!(s2["ha"], zero);
        assert_eq!(s2["ok"], zero);
        assert_eq!(s2["cr"], expected_share_data(DIR_ID, &share_key, &tree));
        let (raw, previous) = upv_container(&requests[3]);
        assert_eq!(previous, "keys-v1");
        let parsed = KeysAttribute::parse(&raw, &MASTER_KEY).expect("parse upv container");
        assert_eq!(parsed.generation, 5);
        assert_eq!(parsed.share_keys.len(), 1);
        let entry = parsed.share_key(DIR_ID).expect("share key entry");
        assert_eq!(entry.key, share_key);
        assert_eq!(
            entry.flags,
            share_key_flags::TRUSTED | share_key_flags::IN_USE
        );
        assert_eq!(requests[4].body, json!([{"a": "l", "n": DIR_ID}]));
    }

    #[tokio::test]
    async fn folder_download_link_migrated_untrusted_share_key_keeps_flags() {
        let tree = TreeKeys::new();
        let share_key = [0x63u8; 16];
        let container = test_container(&MASTER_KEY, 6, &[(DIR_ID, share_key, 0)]);
        let nodes = account_tree_nodes(&tree);
        let responders: Vec<TestResponder> = vec![
            Box::new(move |_request: &CapturedRequest| ug_response("keys-v1", &container)),
            Box::new(move |_request: &CapturedRequest| f_response(nodes.clone(), None)),
            Box::new(|_request: &CapturedRequest| http_json("[{}]")),
            Box::new(|_request: &CapturedRequest| http_json(r#"["EXPORT07"]"#)),
        ];
        let server = MockServer::start_with(responders).await;
        let mut client = restored_client(&server);
        client.web_base_url = "https://web.example.invalid".to_owned();
        let cancel = CancellationToken::new();
        let directory =
            directory_node(DIR_ID, tree.dir_key, Some("ROOT0001"), Some("Shared"), None);

        let exported = client
            .download_link(&directory, &cancel)
            .await
            .expect("export untrusted migrated folder link");
        assert_eq!(
            exported,
            format!(
                "https://web.example.invalid/folder/EXPORT07#{}",
                base64_url_encode(&share_key)
            )
        );
        assert_eq!(client.cached_share_key(DIR_ID), Some((share_key, 0)));
        assert_eq!(client.keys_generation(), Some(6));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["ug", "f", "s2", "l"]);
        let zero = zero_key_b64();
        let s2 = requests[2].body[0].as_object().expect("s2 object");
        assert_eq!(s2["ha"], zero);
        assert_eq!(s2["ok"], zero);
        assert_eq!(s2["cr"], expected_share_data(DIR_ID, &share_key, &tree));
        assert_eq!(requests[3].body, json!([{"a": "l", "n": DIR_ID}]));
    }

    #[tokio::test]
    async fn folder_download_link_migrated_missing_share_key_adds_key_and_marks_in_use() {
        let tree = TreeKeys::new();
        let foreign_key = [0x66u8; 16];
        let container = test_container(&MASTER_KEY, 2, &[(FOREIGN_ID, foreign_key, 3)]);
        let nodes = account_tree_nodes(&tree);
        let responders: Vec<TestResponder> = vec![
            Box::new(move |_request: &CapturedRequest| ug_response("keys-v1", &container)),
            Box::new(|_request: &CapturedRequest| http_json(r#"[{"^!keys":"keys-v2"}]"#)),
            Box::new(move |_request: &CapturedRequest| f_response(nodes.clone(), None)),
            Box::new(|_request: &CapturedRequest| http_json("[{}]")),
            Box::new(|_request: &CapturedRequest| http_json(r#"[{"^!keys":"keys-v3"}]"#)),
            Box::new(|_request: &CapturedRequest| http_json(r#"["EXPORT05"]"#)),
        ];
        let server = MockServer::start_with(responders).await;
        let mut client = restored_client(&server);
        client.web_base_url = "https://web.example.invalid".to_owned();
        let cancel = CancellationToken::new();
        let directory =
            directory_node(DIR_ID, tree.dir_key, Some("ROOT0001"), Some("Shared"), None);

        let exported = client
            .download_link(&directory, &cancel)
            .await
            .expect("export missing-key migrated folder link");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 6);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["ug", "upv", "f", "s2", "upv", "l"]);
        assert_eq!(requests[2].body, json!([{"a": "f", "c": 1}]));

        let (raw, previous) = upv_container(&requests[1]);
        assert_eq!(previous, "keys-v1");
        let first = KeysAttribute::parse(&raw, &MASTER_KEY).expect("parse first upv");
        assert_eq!(first.generation, 3);
        assert_eq!(first.share_keys.len(), 2);
        let preserved = first
            .share_key(FOREIGN_ID)
            .expect("foreign entry preserved");
        assert_eq!(preserved.key, foreign_key);
        assert_eq!(preserved.flags, 3);
        let added = first.share_key(DIR_ID).expect("new share key entry");
        assert_eq!(added.flags, share_key_flags::TRUSTED);
        let new_key = added.key;
        assert_eq!(
            exported,
            format!(
                "https://web.example.invalid/folder/EXPORT05#{}",
                base64_url_encode(&new_key)
            )
        );

        let zero = zero_key_b64();
        let s2 = requests[3].body[0].as_object().expect("s2 object");
        let mut keys: Vec<&str> = s2.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["a", "cr", "ha", "n", "ok", "s"]);
        assert_eq!(s2["ha"], zero);
        assert_eq!(s2["ok"], zero);
        assert_eq!(s2["cr"], expected_share_data(DIR_ID, &new_key, &tree));

        let (raw, previous) = upv_container(&requests[4]);
        assert_eq!(previous, "keys-v2");
        let second = KeysAttribute::parse(&raw, &MASTER_KEY).expect("parse second upv");
        assert_eq!(second.generation, 4);
        assert_eq!(second.share_keys.len(), 2);
        let preserved = second.share_key(FOREIGN_ID).expect("foreign entry kept");
        assert_eq!(preserved.key, foreign_key);
        assert_eq!(preserved.flags, 3);
        let marked = second.share_key(DIR_ID).expect("marked share key entry");
        assert_eq!(marked.key, new_key);
        assert_eq!(
            marked.flags,
            share_key_flags::TRUSTED | share_key_flags::IN_USE
        );
        assert_eq!(requests[5].body, json!([{"a": "l", "n": DIR_ID}]));
        assert_eq!(
            client.cached_share_key(DIR_ID),
            Some((new_key, share_key_flags::TRUSTED | share_key_flags::IN_USE))
        );
        assert_eq!(client.keys_generation(), Some(4));
    }

    #[tokio::test]
    async fn folder_download_link_migrated_add_key_retries_after_resource_expired() {
        let tree = TreeKeys::new();
        let initial_foreign_key = [0x66u8; 16];
        let fresh_foreign_key = [0x77u8; 16];
        let fresh_child_key = [0x78u8; 16];
        let initial = test_container(&MASTER_KEY, 2, &[(FOREIGN_ID, initial_foreign_key, 3)]);
        let fresh = test_container(
            &MASTER_KEY,
            5,
            &[
                (FOREIGN_ID, fresh_foreign_key, 3),
                (CHILD_DIR_ID, fresh_child_key, 1),
            ],
        );
        let nodes = account_tree_nodes(&tree);
        let responders: Vec<TestResponder> = vec![
            Box::new(move |_request: &CapturedRequest| ug_response("keys-v1", &initial)),
            Box::new(|_request: &CapturedRequest| http_json("[-8]")),
            Box::new(move |_request: &CapturedRequest| ug_response("keys-fresh", &fresh)),
            Box::new(|_request: &CapturedRequest| http_json(r#"[{"^!keys":"keys-v2"}]"#)),
            Box::new(move |_request: &CapturedRequest| f_response(nodes.clone(), None)),
            Box::new(|_request: &CapturedRequest| http_json("[{}]")),
            Box::new(|_request: &CapturedRequest| http_json(r#"[{"^!keys":"keys-v3"}]"#)),
            Box::new(|_request: &CapturedRequest| http_json(r#"["EXPORT06"]"#)),
        ];
        let server = MockServer::start_with(responders).await;
        let mut client = restored_client(&server);
        client.web_base_url = "https://web.example.invalid".to_owned();
        let cancel = CancellationToken::new();
        let directory =
            directory_node(DIR_ID, tree.dir_key, Some("ROOT0001"), Some("Shared"), None);

        let exported = client
            .download_link(&directory, &cancel)
            .await
            .expect("export folder link after retry");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 8);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(
            actions,
            vec!["ug", "upv", "ug", "upv", "f", "s2", "upv", "l"]
        );
        assert_eq!(requests[2].body, json!([{"a": "ug", "v": 1}]));

        let (raw, previous) = upv_container(&requests[1]);
        assert_eq!(previous, "keys-v1");
        let first = KeysAttribute::parse(&raw, &MASTER_KEY).expect("parse first upv");
        assert_eq!(first.generation, 3);
        assert_eq!(first.share_keys.len(), 2);
        assert_eq!(
            first
                .share_key(FOREIGN_ID)
                .expect("initial foreign key")
                .key,
            initial_foreign_key
        );
        let added = first.share_key(DIR_ID).expect("added entry");
        assert_eq!(added.flags, share_key_flags::TRUSTED);
        let new_key = added.key;

        let (raw, previous) = upv_container(&requests[3]);
        assert_eq!(previous, "keys-fresh");
        let retried = KeysAttribute::parse(&raw, &MASTER_KEY).expect("parse retried upv");
        assert_eq!(retried.generation, 6);
        assert_eq!(retried.share_keys.len(), 3);
        let foreign = retried.share_key(FOREIGN_ID).expect("fresh foreign key");
        assert_eq!(foreign.key, fresh_foreign_key);
        assert_eq!(foreign.flags, 3);
        let child = retried.share_key(CHILD_DIR_ID).expect("fresh child key");
        assert_eq!(child.key, fresh_child_key);
        assert_eq!(child.flags, 1);
        let matches: Vec<_> = retried
            .share_keys
            .iter()
            .filter(|entry| entry.node_id == DIR_ID)
            .collect();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].key, new_key);
        assert_eq!(matches[0].flags, share_key_flags::TRUSTED);

        assert_eq!(requests[4].body, json!([{"a": "f", "c": 1}]));
        let zero = zero_key_b64();
        let s2 = requests[5].body[0].as_object().expect("s2 object");
        assert_eq!(s2["ha"], zero);
        assert_eq!(s2["ok"], zero);
        assert_eq!(s2["cr"], expected_share_data(DIR_ID, &new_key, &tree));

        let (raw, previous) = upv_container(&requests[6]);
        assert_eq!(previous, "keys-v2");
        let final_attribute = KeysAttribute::parse(&raw, &MASTER_KEY).expect("parse final upv");
        assert_eq!(final_attribute.generation, 7);
        assert_eq!(final_attribute.share_keys.len(), 3);
        let marked = final_attribute.share_key(DIR_ID).expect("marked share key");
        assert_eq!(marked.key, new_key);
        assert_eq!(
            marked.flags,
            share_key_flags::TRUSTED | share_key_flags::IN_USE
        );
        assert_eq!(
            final_attribute
                .share_key(FOREIGN_ID)
                .expect("foreign key")
                .key,
            fresh_foreign_key
        );
        assert_eq!(
            final_attribute
                .share_key(CHILD_DIR_ID)
                .expect("child key")
                .key,
            fresh_child_key
        );
        assert_eq!(requests[7].body, json!([{"a": "l", "n": DIR_ID}]));
        assert_eq!(
            exported,
            format!(
                "https://web.example.invalid/folder/EXPORT06#{}",
                base64_url_encode(&new_key)
            )
        );
        assert_eq!(
            client.cached_share_key(DIR_ID),
            Some((new_key, share_key_flags::TRUSTED | share_key_flags::IN_USE))
        );
        assert_eq!(
            client.cached_share_key(FOREIGN_ID),
            Some((fresh_foreign_key, 3))
        );
        assert_eq!(
            client.cached_share_key(CHILD_DIR_ID),
            Some((fresh_child_key, 1))
        );
        assert_eq!(client.keys_generation(), Some(7));
    }

    #[tokio::test]
    async fn folder_download_link_migrated_unreadable_attribute_is_unsupported() {
        let tree = TreeKeys::new();
        let bad_container = base64_url_encode(&[0x99u8; 40]);
        let cases = vec![
            (
                r#"[{"^!keys":{"av":"!!!not-base64!!!","v":"keys-v1"}}]"#.to_owned(),
                "not-base64".to_owned(),
            ),
            (
                json!([{"^!keys": {"av": bad_container, "v": "keys-v1"}}]).to_string(),
                bad_container,
            ),
        ];
        for (body, marker) in cases {
            let server = MockServer::start(vec![http_json(&body)]).await;
            let client = restored_client(&server);
            let cancel = CancellationToken::new();
            let directory =
                directory_node(DIR_ID, tree.dir_key, Some("ROOT0001"), Some("Shared"), None);

            let error = client
                .download_link(&directory, &cancel)
                .await
                .expect_err("unreadable ^!keys attribute");
            assert!(matches!(error, Error::Unsupported(_)));
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains(&marker));
            assert!(client.cached_share_key(DIR_ID).is_none());
            assert_eq!(client.keys_generation(), None);
            assert!(!client.keys_are_legacy());

            let requests = server.requests().await;
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].action(), "ug");
            assert_eq!(requests[0].body, json!([{"a": "ug", "v": 1}]));
        }
    }

    #[tokio::test]
    async fn folder_download_link_malformed_handle_response_returns_filtered_error() {
        let tree = TreeKeys::new();
        let share_key = [0x6au8; 16];
        let flags = share_key_flags::TRUSTED | share_key_flags::IN_USE;
        let container = test_container(&MASTER_KEY, 3, &[(DIR_ID, share_key, flags)]);
        let cancel = CancellationToken::new();
        for body in [
            "[true]",
            "[\"\"]",
            "[{\"oops\":\"SyntheticFolderLinkMarker\"}]",
        ] {
            let server = MockServer::start(vec![
                ug_response("keys-v1", &container),
                http_json("[{}]"),
                http_json(body),
            ])
            .await;
            let client = restored_client(&server);
            let directory =
                directory_node(DIR_ID, tree.dir_key, Some("ROOT0001"), Some("Shared"), None);

            let error = client
                .download_link(&directory, &cancel)
                .await
                .expect_err("malformed folder link response");
            assert!(matches!(error, Error::UnexpectedResponse(_)));
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains("SyntheticFolderLinkMarker"));
            assert!(!rendered.contains(DIR_ID));

            let requests = server.requests().await;
            assert_eq!(requests.len(), 3);
            let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
            assert_eq!(actions, vec!["ug", "s2", "l"]);
        }
    }

    #[tokio::test]
    async fn nodes_from_link_decodes_folder_tree_and_normalizes_root() {
        let tree = TreeKeys::new();
        let link_key = [0x81u8; 16];
        let nodes = folder_link_nodes(DIR_ID, &link_key, &tree);
        let body = json!([{"f": nodes}]).to_string();
        let server = MockServer::start(vec![http_json(&body)]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let link = PublicLink::parse(&format!(
            "https://mega.nz/folder/{DIR_ID}#{}",
            base64_url_encode(&link_key)
        ))
        .expect("parse folder link");

        let public_nodes = client
            .nodes_from_link(&link, &cancel)
            .await
            .expect("resolve folder link");
        assert_eq!(public_nodes.len(), 4);
        assert!(public_nodes.iter().all(|node| node.share_id() == DIR_ID));

        let root = &public_nodes[0];
        assert_eq!(root.id(), DIR_ID);
        assert_eq!(root.node_type(), NodeType::Root);
        assert_eq!(root.parent_id(), None);
        assert_eq!(root.node().node_type(), NodeType::Directory);
        assert_eq!(root.node().parent_id(), Some("ROOT0001"));
        assert_eq!(root.owner(), Some(OWNER_HANDLE));
        assert_eq!(root.name(), Some("Shared Root"));
        let root_fingerprint = fingerprint_with_mtime(0x71, 1_700_000_100);
        assert_eq!(root.fingerprint(), Some(root_fingerprint.as_str()));
        assert_eq!(root.modification_date(), Some(1_700_000_100));
        assert_eq!(root.size(), 0);
        assert_eq!(root.creation_time(), 1_700_000_100);
        assert!(root.file_attributes().is_empty());
        assert_eq!(root.key(), Some(&tree.dir_key));
        assert_eq!(root.full_key(), Some(tree.dir_key.as_slice()));
        assert_eq!(root.iv(), None);
        assert_eq!(root.meta_mac(), None);
        assert_eq!(root.shared_key(), None);

        let nested = &public_nodes[1];
        assert_eq!(nested.id(), CHILD_DIR_ID);
        assert_eq!(nested.node_type(), NodeType::Directory);
        assert_eq!(nested.parent_id(), Some(DIR_ID));
        assert_eq!(nested.node().parent_id(), Some(DIR_ID));
        assert_eq!(nested.name(), Some("Nested"));
        assert_eq!(nested.modification_date(), None);
        assert_eq!(nested.creation_time(), 1_700_000_200);
        assert_eq!(nested.key(), Some(&tree.child_dir_key));
        assert_eq!(nested.full_key(), Some(tree.child_dir_key.as_slice()));

        let deep = &public_nodes[2];
        assert_eq!(deep.id(), CHILD_FILE_ID);
        assert_eq!(deep.node_type(), NodeType::File);
        assert_eq!(deep.parent_id(), Some(CHILD_DIR_ID));
        assert_eq!(deep.name(), Some("deep.bin"));
        let child_fingerprint = fingerprint_with_mtime(0x72, 1_700_000_200);
        assert_eq!(deep.fingerprint(), Some(child_fingerprint.as_str()));
        assert_eq!(deep.modification_date(), Some(1_700_000_200));
        assert_eq!(deep.size(), 1234);
        assert_eq!(deep.creation_time(), 1_700_000_300);
        assert_eq!(
            deep.file_attributes(),
            [
                FileAttribute::new(0, FileAttributeType::Thumbnail, "THUMB001"),
                FileAttribute::new(1, FileAttributeType::Preview, "PREV0002"),
            ]
        );
        let child_full = tree.child_file_full_key();
        assert_eq!(deep.key(), Some(&tree.child_file_key));
        assert_eq!(deep.full_key(), Some(child_full.as_slice()));
        assert_eq!(deep.iv(), Some(&tree.child_file_iv));
        assert_eq!(deep.meta_mac(), Some(&tree.child_file_mac));
        assert_eq!(deep.shared_key(), None);

        let top = &public_nodes[3];
        assert_eq!(top.id(), TOP_FILE_ID);
        assert_eq!(top.node_type(), NodeType::File);
        assert_eq!(top.parent_id(), Some(DIR_ID));
        assert_eq!(top.name(), Some("top.txt"));
        assert_eq!(top.size(), 55);
        let top_full = tree.top_file_full_key();
        assert_eq!(top.key(), Some(&tree.top_file_key));
        assert_eq!(top.full_key(), Some(top_full.as_slice()));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[0].action(), "f");
        assert_eq!(requests[0].query_param("sid"), Some(RESTORED_SID));
        assert_eq!(requests[0].query_param("n"), Some(DIR_ID));
        assert_eq!(requests[0].body, json!([{"a": "f", "c": 1, "r": 1}]));
    }

    #[tokio::test]
    async fn nodes_from_link_supports_anonymous_session_and_link_share_id() {
        let tree = TreeKeys::new();
        let link_key = [0x82u8; 16];
        let share_id = "ROOTF001";
        let mut nodes = folder_link_nodes(DIR_ID, &link_key, &tree);
        let root = nodes.remove(0);
        nodes.push(root);
        let body = json!([{"f": nodes}]).to_string();
        let server = MockServer::start(vec![
            http_json(r#"["fake-user-handle"]"#),
            http_json(r#"[{"tsid":"short-tsid"}]"#),
            http_json(&body),
        ])
        .await;
        let client = server.client();
        let cancel = CancellationToken::new();
        client
            .login_anonymous(&cancel)
            .await
            .expect("anonymous login");
        let link = PublicLink::parse(&format!(
            "https://mega.nz/folder/{share_id}#{}",
            base64_url_encode(&link_key)
        ))
        .expect("parse folder link");
        let public_nodes = client
            .nodes_from_link(&link, &cancel)
            .await
            .expect("resolve anonymous folder link");
        assert_eq!(public_nodes.len(), 4);
        assert!(public_nodes.iter().all(|node| node.share_id() == share_id));
        let root = public_nodes
            .iter()
            .find(|node| node.id() == DIR_ID)
            .expect("share root node");
        assert_eq!(root.node_type(), NodeType::Root);
        assert_eq!(root.parent_id(), None);
        assert_eq!(public_nodes[0].id(), CHILD_DIR_ID);
        assert_eq!(public_nodes[0].parent_id(), Some(DIR_ID));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        let actions: Vec<&str> = requests.iter().map(CapturedRequest::action).collect();
        assert_eq!(actions, vec!["up", "us", "f"]);
        assert_eq!(requests[2].query_param("sid"), Some("short-tsid"));
        assert_eq!(requests[2].query_param("n"), Some(share_id));
        assert_eq!(requests[2].body, json!([{"a": "f", "c": 1, "r": 1}]));
    }

    #[tokio::test]
    async fn nodes_from_link_handles_empty_and_unsupported_nodes() {
        let link_key = [0x83u8; 16];
        let cancel = CancellationToken::new();
        let link = PublicLink::parse(&format!(
            "https://mega.nz/folder/{DIR_ID}#{}",
            base64_url_encode(&link_key)
        ))
        .expect("parse folder link");

        let cases = [
            r#"[{"f":[]}]"#,
            r#"[{"f":[{"h":"UNKNOWN1","t":9},{"h":"BADFILE1","t":0,"k":"broken"}]}]"#,
        ];
        for body in cases {
            let server = MockServer::start(vec![http_json(body)]).await;
            let client = restored_client(&server);
            let public_nodes = client
                .nodes_from_link(&link, &cancel)
                .await
                .expect("resolve without supported nodes");
            assert!(public_nodes.is_empty());
            let requests = server.requests().await;
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].action(), "f");
        }
    }

    #[tokio::test]
    async fn nodes_from_link_rejects_malformed_responses_without_echoing_payloads() {
        let link_key = [0x83u8; 16];
        let cancel = CancellationToken::new();
        let link = PublicLink::parse(&format!(
            "https://mega.nz/folder/{DIR_ID}#{}",
            base64_url_encode(&link_key)
        ))
        .expect("parse folder link");

        for body in [
            "[true]",
            "[\"\"]",
            r#"[{"oops":"SyntheticFolderNodesMarker"}]"#,
            r#"[{"f":"not-an-array"}]"#,
            r#"[{"f":[{"h":"BADNODE","t":"not-a-number"}]}]"#,
        ] {
            let server = MockServer::start(vec![http_json(body)]).await;
            let client = restored_client(&server);
            let error = client
                .nodes_from_link(&link, &cancel)
                .await
                .expect_err("malformed folder nodes response");
            assert!(matches!(error, Error::UnexpectedResponse(_)));
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains("SyntheticFolderNodesMarker"));
            assert!(!rendered.contains(DIR_ID));

            let requests = server.requests().await;
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].action(), "f");
        }
    }

    #[tokio::test]
    async fn public_node_debug_redacts_secret_material() {
        let tree = TreeKeys::new();
        let link_key = [0x84u8; 16];
        let nodes = vec![
            json!({
                "h": DIR_ID,
                "t": 1,
                "p": "ROOT0001",
                "u": OWNER_HANDLE,
                "a": attributes_wire("SecretNameMarker", None, &tree.dir_key),
                "k": key_entry(DIR_ID, &tree.dir_key, &link_key),
                "ts": 1700000100
            }),
            json!({
                "h": TOP_FILE_ID,
                "t": 0,
                "p": DIR_ID,
                "u": OWNER_HANDLE,
                "a": attributes_wire("SecretFileNameMarker", None, &tree.top_file_key),
                "k": key_entry(DIR_ID, &tree.top_file_full_key(), &link_key),
                "ts": 1700000200,
                "s": 12,
                "fa": "0:0*THUMB001"
            }),
        ];
        let body = json!([{"f": nodes}]).to_string();
        let server = MockServer::start(vec![http_json(&body)]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let link = PublicLink::parse(&format!(
            "https://mega.nz/folder/{DIR_ID}#{}",
            base64_url_encode(&link_key)
        ))
        .expect("parse folder link");
        let public_nodes = client
            .nodes_from_link(&link, &cancel)
            .await
            .expect("resolve folder link");

        let root_debug = format!("{:?}", public_nodes[0]);
        assert!(root_debug.contains("name: \"<redacted>\""));
        assert!(root_debug.contains("key_material: \"<redacted>\""));
        assert!(root_debug.contains("share_id: \"Qy51yRAR\""));
        assert!(!root_debug.contains("SecretNameMarker"));
        assert!(!root_debug.contains(&base64_url_encode(&link_key)));
        assert!(!root_debug.contains(&base64_url_encode(&tree.dir_key)));

        let file_debug = format!("{:?}", public_nodes[1]);
        assert!(file_debug.contains("name: \"<redacted>\""));
        assert!(file_debug.contains("key_material: \"<redacted>\""));
        assert!(!file_debug.contains("SecretFileNameMarker"));
        assert!(!file_debug.contains(&base64_url_encode(&link_key)));
        let top_full = tree.top_file_full_key();
        assert!(!file_debug.contains(&base64_url_encode(&top_full)));
    }

    #[tokio::test]
    async fn folder_link_operations_honor_cancelled_token_before_network() {
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        cancel.cancel();

        let directory =
            directory_node(DIR_ID, [0x41u8; 16], Some("ROOT0001"), Some("Shared"), None);
        let link = PublicLink::parse(&format!(
            "https://mega.nz/folder/{DIR_ID}#{}",
            base64_url_encode(&[0x42u8; 16])
        ))
        .expect("parse folder link");

        assert!(matches!(
            client.download_link(&directory, &cancel).await,
            Err(Error::Cancelled)
        ));
        assert!(matches!(
            client.nodes_from_link(&link, &cancel).await,
            Err(Error::Cancelled)
        ));

        let requests = server.requests().await;
        assert!(requests.is_empty());
    }
}
