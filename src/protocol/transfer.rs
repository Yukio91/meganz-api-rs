//! Upload transfer protocol DTOs for upload URL reservation (`u`) and file
//! node creation (`p`).

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::protocol::ApiRequest;

const FILE_NODE_TYPE: i64 = 0;

/// Request to reserve a temporary upload URL for `size` encrypted bytes (`u`).
///
/// Serializes to `{"a":"u","s":<size>}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UploadUrlRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "s")]
    size: u64,
}

impl UploadUrlRequest {
    /// Creates an upload URL request for `size` file bytes.
    pub fn new(size: u64) -> Self {
        Self {
            action: "u".to_owned(),
            size,
        }
    }

    /// Returns the file size in bytes (`s`).
    #[cfg(test)]
    pub fn size(&self) -> u64 {
        self.size
    }
}

impl From<UploadUrlRequest> for ApiRequest {
    fn from(req: UploadUrlRequest) -> Self {
        ApiRequest::new(req.action).field("s", req.size)
    }
}

/// Response of the upload URL request (`u`).
///
/// Wire field `p` is the temporary upload URL. [`fmt::Debug`] redacts the URL.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadUrlResponse {
    /// Temporary upload URL (`p`).
    #[serde(rename = "p")]
    pub url: String,
}

impl fmt::Debug for UploadUrlResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadUrlResponse")
            .field("url", &"<redacted>")
            .finish()
    }
}

/// Request to create a file node from an uploaded completion handle (`p`).
///
/// Serializes to
/// `{"a":"p","t":"<parentId>","n":[{"h":"<handle>","t":0,"a":"<attrs>","k":"<key>"}]}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateFileRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "t")]
    parent_id: String,
    #[serde(rename = "n")]
    nodes: Vec<CreateFileNode>,
}

impl CreateFileRequest {
    /// Creates a file node creation request under `parent_id`.
    ///
    /// `completion_handle` is the handle returned by the final upload pack;
    /// `attributes` and `encrypted_key` are the base64url-encoded encrypted
    /// attributes and master-key-encrypted full file key.
    pub fn new(
        parent_id: impl Into<String>,
        completion_handle: impl Into<String>,
        attributes: impl Into<String>,
        encrypted_key: impl Into<String>,
    ) -> Self {
        Self {
            action: "p".to_owned(),
            parent_id: parent_id.into(),
            nodes: vec![CreateFileNode {
                completion_handle: completion_handle.into(),
                node_type: FILE_NODE_TYPE,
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

    /// Returns the created file node entries (`n`).
    #[cfg(test)]
    pub fn nodes(&self) -> &[CreateFileNode] {
        &self.nodes
    }
}

impl From<CreateFileRequest> for ApiRequest {
    fn from(req: CreateFileRequest) -> Self {
        let nodes: Vec<Value> = req.nodes.iter().map(CreateFileNode::to_json).collect();
        ApiRequest::new(req.action)
            .field("t", req.parent_id)
            .field("n", nodes)
    }
}

/// File entry carried by [`CreateFileRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateFileNode {
    #[serde(rename = "h")]
    completion_handle: String,
    #[serde(rename = "t")]
    node_type: i64,
    #[serde(rename = "a")]
    attributes: String,
    #[serde(rename = "k")]
    encrypted_key: String,
}

impl CreateFileNode {
    /// Returns the upload completion handle (`h`).
    #[cfg(test)]
    pub fn completion_handle(&self) -> &str {
        &self.completion_handle
    }

    /// Returns the node type code (`t`), always `0` for files.
    #[cfg(test)]
    pub fn node_type(&self) -> i64 {
        self.node_type
    }

    /// Returns the encrypted attributes (`a`).
    #[cfg(test)]
    pub fn attributes(&self) -> &str {
        &self.attributes
    }

    /// Returns the encrypted full file key (`k`).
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::encode_request;
    use serde_json::json;

    #[test]
    fn upload_url_request_encodes_u_action_with_size() {
        let request = UploadUrlRequest::new(1_234_567);
        assert_eq!(request.size(), 1_234_567);
        let encoded = encode_request(&request).expect("encode upload URL request");
        let parsed: Value = serde_json::from_str(&encoded).expect("request JSON");
        assert_eq!(parsed, json!([{"a": "u", "s": 1_234_567}]));

        let api = ApiRequest::from(UploadUrlRequest::new(0));
        assert_eq!(
            serde_json::to_value(api).expect("api request"),
            json!({"a": "u", "s": 0})
        );
    }

    #[test]
    fn upload_url_response_deserializes_and_redacts_url() {
        let response: UploadUrlResponse =
            serde_json::from_value(json!({"p": "http://upload.example.invalid/u/secret"}))
                .expect("upload URL response");
        assert_eq!(response.url, "http://upload.example.invalid/u/secret");
        let round_trip: UploadUrlResponse =
            serde_json::from_value(serde_json::to_value(&response).expect("serialize response"))
                .expect("roundtrip response");
        assert_eq!(round_trip, response);

        let debug = format!("{response:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("example.invalid"));
        assert!(!debug.contains("/u/secret"));

        for payload in [
            json!({}),
            json!({"p": 1}),
            json!({"p": null}),
            json!([{"p": "http://upload.example.invalid/u"}]),
        ] {
            assert!(
                serde_json::from_value::<UploadUrlResponse>(payload.clone()).is_err(),
                "payload should fail: {payload}"
            );
        }
    }

    #[test]
    fn create_file_request_encodes_p_action_and_file_entry() {
        let request = CreateFileRequest::new("PARENT01", "COMPLETION", "attrs-value", "key-value");
        assert_eq!(request.parent_id(), "PARENT01");
        assert_eq!(request.nodes().len(), 1);
        let node = &request.nodes()[0];
        assert_eq!(node.completion_handle(), "COMPLETION");
        assert_eq!(node.node_type(), 0);
        assert_eq!(node.attributes(), "attrs-value");
        assert_eq!(node.encrypted_key(), "key-value");

        let encoded = encode_request(&request).expect("encode create file request");
        let parsed: Value = serde_json::from_str(&encoded).expect("request JSON");
        assert_eq!(
            parsed,
            json!([{
                "a": "p",
                "t": "PARENT01",
                "n": [{
                    "h": "COMPLETION",
                    "t": 0,
                    "a": "attrs-value",
                    "k": "key-value"
                }]
            }])
        );

        let api = ApiRequest::from(request);
        assert_eq!(
            serde_json::to_value(api).expect("api request"),
            json!({
                "a": "p",
                "t": "PARENT01",
                "n": [{
                    "h": "COMPLETION",
                    "t": 0,
                    "a": "attrs-value",
                    "k": "key-value"
                }]
            })
        );
    }
}
