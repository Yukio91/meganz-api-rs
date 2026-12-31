//! Node mutation request DTOs for folder creation (`p`), rename (`a`), move
//! (`m`) and permanent delete (`d`).

use serde::Serialize;
use serde_json::{json, Value};

use crate::protocol::ApiRequest;

const FOLDER_COMPLETION_HANDLE: &str = "xxxxxxxx";

/// Request to create a folder node under a parent (`p`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateFolderRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "t")]
    parent_id: String,
    #[serde(rename = "n")]
    nodes: Vec<CreateFolderNode>,
}

impl CreateFolderRequest {
    /// Creates a folder creation request under `parent_id`.
    ///
    /// `attributes` and `encrypted_key` are base64url-encoded wire values.
    pub fn new(
        parent_id: impl Into<String>,
        attributes: impl Into<String>,
        encrypted_key: impl Into<String>,
    ) -> Self {
        Self {
            action: "p".to_owned(),
            parent_id: parent_id.into(),
            nodes: vec![CreateFolderNode {
                completion_handle: FOLDER_COMPLETION_HANDLE.to_owned(),
                node_type: 1,
                attributes: attributes.into(),
                encrypted_key: encrypted_key.into(),
            }],
        }
    }

    /// Returns the destination parent node handle (`t`).
    #[cfg(test)]
    pub fn parent_id(&self) -> &str {
        &self.parent_id
    }

    /// Returns the folder node entries (`n`).
    #[cfg(test)]
    pub fn nodes(&self) -> &[CreateFolderNode] {
        &self.nodes
    }
}

impl From<CreateFolderRequest> for ApiRequest {
    fn from(req: CreateFolderRequest) -> Self {
        let nodes: Vec<Value> = req.nodes.iter().map(CreateFolderNode::to_json).collect();
        ApiRequest::new(req.action)
            .field("t", req.parent_id)
            .field("n", nodes)
    }
}

/// Folder entry carried by [`CreateFolderRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateFolderNode {
    #[serde(rename = "h")]
    completion_handle: String,
    #[serde(rename = "t")]
    node_type: i64,
    #[serde(rename = "a")]
    attributes: String,
    #[serde(rename = "k")]
    encrypted_key: String,
}

impl CreateFolderNode {
    /// Returns the temporary completion handle (`h`).
    #[cfg(test)]
    pub fn completion_handle(&self) -> &str {
        &self.completion_handle
    }

    /// Returns the node type code (`t`).
    #[cfg(test)]
    pub fn node_type(&self) -> i64 {
        self.node_type
    }

    /// Returns the encrypted attributes (`a`).
    #[cfg(test)]
    pub fn attributes(&self) -> &str {
        &self.attributes
    }

    /// Returns the encrypted node key (`k`).
    #[cfg(test)]
    pub fn encrypted_key(&self) -> &str {
        &self.encrypted_key
    }

    fn to_json(&self) -> Value {
        json!({
            "h": self.completion_handle.as_str(),
            "t": self.node_type,
            "a": self.attributes.as_str(),
            "k": self.encrypted_key.as_str(),
        })
    }
}

/// Request to rename a file or folder node (`a`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RenameRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "n")]
    node_id: String,
    #[serde(rename = "attr")]
    attributes: String,
}

impl RenameRequest {
    /// Creates a rename request for `node_id`.
    ///
    /// `attributes` is the base64url-encoded re-encrypted attribute payload.
    pub fn new(node_id: impl Into<String>, attributes: impl Into<String>) -> Self {
        Self {
            action: "a".to_owned(),
            node_id: node_id.into(),
            attributes: attributes.into(),
        }
    }

    /// Returns the target node handle (`n`).
    #[cfg(test)]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Returns the encrypted attributes (`attr`).
    #[cfg(test)]
    pub fn attributes(&self) -> &str {
        &self.attributes
    }
}

impl From<RenameRequest> for ApiRequest {
    fn from(req: RenameRequest) -> Self {
        ApiRequest::new(req.action)
            .field("n", req.node_id)
            .field("attr", req.attributes)
    }
}

/// Request to move a file or folder node (`m`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MoveNodeRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "n")]
    node_id: String,
    #[serde(rename = "t")]
    destination_id: String,
}

impl MoveNodeRequest {
    /// Creates a move request for `node_id` under `destination_id`.
    pub fn new(node_id: impl Into<String>, destination_id: impl Into<String>) -> Self {
        Self {
            action: "m".to_owned(),
            node_id: node_id.into(),
            destination_id: destination_id.into(),
        }
    }

    /// Returns the source node handle (`n`).
    #[cfg(test)]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Returns the destination parent handle (`t`).
    #[cfg(test)]
    pub fn destination_id(&self) -> &str {
        &self.destination_id
    }
}

impl From<MoveNodeRequest> for ApiRequest {
    fn from(req: MoveNodeRequest) -> Self {
        ApiRequest::new(req.action)
            .field("n", req.node_id)
            .field("t", req.destination_id)
    }
}

/// Request to permanently delete a node (`d`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeleteNodeRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "n")]
    node_id: String,
}

impl DeleteNodeRequest {
    /// Creates a permanent delete request for `node_id`.
    pub fn new(node_id: impl Into<String>) -> Self {
        Self {
            action: "d".to_owned(),
            node_id: node_id.into(),
        }
    }

    /// Returns the node handle (`n`).
    #[cfg(test)]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }
}

impl From<DeleteNodeRequest> for ApiRequest {
    fn from(req: DeleteNodeRequest) -> Self {
        ApiRequest::new(req.action).field("n", req.node_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::encode_request;
    use serde_json::Value;

    #[test]
    fn create_folder_request_encodes_exact_wire_shape() {
        let request = CreateFolderRequest::new("PARENT01", "synthetic-attrs", "synthetic-key");
        assert_eq!(request.parent_id(), "PARENT01");
        assert_eq!(request.nodes().len(), 1);
        let node = &request.nodes()[0];
        assert_eq!(node.completion_handle(), "xxxxxxxx");
        assert_eq!(node.node_type(), 1);
        assert_eq!(node.attributes(), "synthetic-attrs");
        assert_eq!(node.encrypted_key(), "synthetic-key");

        let expected = json!([{
            "a": "p",
            "t": "PARENT01",
            "n": [{
                "h": "xxxxxxxx",
                "t": 1,
                "a": "synthetic-attrs",
                "k": "synthetic-key"
            }]
        }]);
        let encoded = encode_request(&request).expect("encode request");
        let parsed: Value = serde_json::from_str(&encoded).expect("request JSON");
        assert_eq!(parsed, expected);
        assert_eq!(
            serde_json::to_value(&request).expect("serialize request"),
            expected[0]
        );
        assert_eq!(
            serde_json::to_value(ApiRequest::from(request.clone())).expect("api request"),
            expected[0]
        );
    }

    #[test]
    fn rename_request_encodes_exact_wire_shape() {
        let request = RenameRequest::new("NODE0001", "synthetic-attrs");
        assert_eq!(request.node_id(), "NODE0001");
        assert_eq!(request.attributes(), "synthetic-attrs");

        let expected = json!([{
            "a": "a",
            "n": "NODE0001",
            "attr": "synthetic-attrs"
        }]);
        let encoded = encode_request(&request).expect("encode request");
        let parsed: Value = serde_json::from_str(&encoded).expect("request JSON");
        assert_eq!(parsed, expected);
        assert_eq!(
            serde_json::to_value(&request).expect("serialize request"),
            expected[0]
        );
        assert_eq!(
            serde_json::to_value(ApiRequest::from(request.clone())).expect("api request"),
            expected[0]
        );
    }

    #[test]
    fn move_node_request_encodes_exact_wire_shape() {
        let request = MoveNodeRequest::new("NODE0001", "DEST0001");
        assert_eq!(request.node_id(), "NODE0001");
        assert_eq!(request.destination_id(), "DEST0001");

        let expected = json!([{
            "a": "m",
            "n": "NODE0001",
            "t": "DEST0001"
        }]);
        let encoded = encode_request(&request).expect("encode request");
        let parsed: Value = serde_json::from_str(&encoded).expect("request JSON");
        assert_eq!(parsed, expected);
        assert_eq!(
            serde_json::to_value(&request).expect("serialize request"),
            expected[0]
        );
        assert_eq!(
            serde_json::to_value(ApiRequest::from(request.clone())).expect("api request"),
            expected[0]
        );
    }

    #[test]
    fn delete_node_request_encodes_exact_wire_shape() {
        let request = DeleteNodeRequest::new("NODE0001");
        assert_eq!(request.node_id(), "NODE0001");

        let expected = json!([{
            "a": "d",
            "n": "NODE0001"
        }]);
        let encoded = encode_request(&request).expect("encode request");
        let parsed: Value = serde_json::from_str(&encoded).expect("request JSON");
        assert_eq!(parsed, expected);
        assert_eq!(
            serde_json::to_value(&request).expect("serialize request"),
            expected[0]
        );
        assert_eq!(
            serde_json::to_value(ApiRequest::from(request.clone())).expect("api request"),
            expected[0]
        );
    }
}
