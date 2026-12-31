//! Public link protocol DTOs for file link export (`l`), folder export share
//! (`s2`) and public download URL resolution (`g`).

use std::fmt;

use serde::ser::{SerializeSeq, SerializeTuple, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::protocol::ApiRequest;

/// Request to export a file download link handle (`l`).
///
/// Serializes to `{"a":"l","n":"<nodeId>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GetDownloadLinkRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "n")]
    node_id: String,
}

impl GetDownloadLinkRequest {
    /// Creates a download link request for the file node `node_id`.
    pub fn new(node_id: impl Into<String>) -> Self {
        Self {
            action: "l".to_owned(),
            node_id: node_id.into(),
        }
    }

    /// Returns the target file node handle (`n`).
    #[cfg(test)]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }
}

impl From<GetDownloadLinkRequest> for ApiRequest {
    fn from(req: GetDownloadLinkRequest) -> Self {
        ApiRequest::new(req.action).field("n", req.node_id)
    }
}

/// Request to resolve a download URL for a public file id (`g`).
///
/// Serializes to `{"a":"g","g":1,"p":"<id>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GetDownloadUrlRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "g")]
    g: i32,
    #[serde(rename = "p")]
    public_id: String,
}

impl GetDownloadUrlRequest {
    /// Creates a download URL request for the public file handle `public_id`.
    pub fn new(public_id: impl Into<String>) -> Self {
        Self {
            action: "g".to_owned(),
            g: 1,
            public_id: public_id.into(),
        }
    }

    /// Returns the public file handle (`p`).
    #[cfg(test)]
    pub fn public_id(&self) -> &str {
        &self.public_id
    }
}

impl From<GetDownloadUrlRequest> for ApiRequest {
    fn from(req: GetDownloadUrlRequest) -> Self {
        ApiRequest::new(req.action)
            .field("g", req.g)
            .field("p", req.public_id)
    }
}

/// Response of the public download URL request (`g`).
///
/// Wire fields: `g` is the temporary download URL, `s` the size in bytes,
/// `at` the base64 node attributes and `fa` the optional file attributes.
/// [`fmt::Debug`] redacts the URL and encrypted attributes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadUrlResponse {
    /// Temporary download URL (`g`).
    #[serde(rename = "g")]
    pub url: String,
    /// File size in bytes (`s`).
    #[serde(rename = "s")]
    pub size: i64,
    /// Base64 encrypted `MEGA{json}` attributes (`at`).
    #[serde(rename = "at", default)]
    pub attributes: Option<String>,
    /// `/`-separated `id:type*handle` file attributes (`fa`).
    #[serde(rename = "fa", default)]
    pub file_attributes: Option<String>,
}

impl fmt::Debug for DownloadUrlResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownloadUrlResponse")
            .field("url", &"<redacted>")
            .field("size", &self.size)
            .field(
                "attributes",
                &self.attributes.as_ref().map(|_| "<redacted>"),
            )
            .field("file_attributes", &self.file_attributes)
            .finish()
    }
}

/// Folder export share data (`cr`) listing the shared root, its items and
/// their base64url encrypted node keys.
///
/// Serializes to a three-element JSON array:
/// `[[root_id], [item_id_0, item_id_1, ...], [0, 0, key_0, 0, 1, key_1, ...]]`.
/// The third array is empty when there are no items. [`fmt::Debug`] redacts
/// the encrypted keys while showing the root id, item node ids and count.
#[derive(Clone, PartialEq, Eq)]
pub struct ShareData {
    root_id: String,
    items: Vec<(String, String)>,
}

impl ShareData {
    /// Creates empty share data for the shared root node `root_id`.
    pub fn new(root_id: impl Into<String>) -> Self {
        Self {
            root_id: root_id.into(),
            items: Vec::new(),
        }
    }

    /// Appends an item node id with its base64url encrypted node key.
    pub fn push_item(&mut self, node_id: impl Into<String>, encrypted_key: impl Into<String>) {
        self.items.push((node_id.into(), encrypted_key.into()));
    }

    /// Returns the number of items in the share data.
    #[cfg(test)]
    pub fn item_count(&self) -> usize {
        self.items.len()
    }

    /// Returns the shared root node id.
    #[cfg(test)]
    pub fn root_id(&self) -> &str {
        &self.root_id
    }

    /// Iterates over the item node ids and their encrypted keys in order.
    pub fn items(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.items
            .iter()
            .map(|(node_id, encrypted_key)| (node_id.as_str(), encrypted_key.as_str()))
    }
}

struct ShareKeyEntries<'a>(&'a [(String, String)]);

impl Serialize for ShareKeyEntries<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.0.len().saturating_mul(3)))?;
        for (index, (_, encrypted_key)) in self.0.iter().enumerate() {
            seq.serialize_element(&0u32)?;
            seq.serialize_element(&index)?;
            seq.serialize_element(encrypted_key)?;
        }
        seq.end()
    }
}

impl Serialize for ShareData {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut outer = serializer.serialize_tuple(3)?;
        outer.serialize_element(&[self.root_id.as_str()])?;
        let node_ids: Vec<&str> = self
            .items
            .iter()
            .map(|(node_id, _)| node_id.as_str())
            .collect();
        outer.serialize_element(&node_ids)?;
        outer.serialize_element(&ShareKeyEntries(&self.items))?;
        outer.end()
    }
}

impl fmt::Debug for ShareData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let items: Vec<(&str, &str)> = self
            .items()
            .map(|(node_id, _)| (node_id, "<redacted>"))
            .collect();
        f.debug_struct("ShareData")
            .field("root_id", &self.root_id)
            .field("item_count", &self.items.len())
            .field("items", &items)
            .finish()
    }
}

/// Sharing option entry carried in the `s` array of a [`ShareNodeRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct ShareOption {
    r: i32,
    u: &'static str,
}

/// Request to create or update a folder export share (`s2`).
///
/// Serializes to
/// `{"a":"s2","n":"<nodeId>","ha":"<handleAuth>","s":[{"r":0,"u":"EXP"}],"ok":"<sharedKey>"}`
/// with an optional `cr` field when [`ShareData`] was attached. [`fmt::Debug`]
/// redacts `ha`, `ok` and the encrypted keys inside `cr`.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct ShareNodeRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "n")]
    node_id: String,
    #[serde(rename = "ha")]
    handle_auth: String,
    #[serde(rename = "s")]
    options: [ShareOption; 1],
    #[serde(rename = "cr", skip_serializing_if = "Option::is_none")]
    share_data: Option<ShareData>,
    #[serde(rename = "ok")]
    shared_key: String,
}

impl ShareNodeRequest {
    /// Creates an `s2` request for `node_id` with the encrypted handle auth
    /// and encrypted shared key.
    pub fn new(
        node_id: impl Into<String>,
        handle_auth: impl Into<String>,
        shared_key: impl Into<String>,
    ) -> Self {
        Self {
            action: "s2".to_owned(),
            node_id: node_id.into(),
            handle_auth: handle_auth.into(),
            options: [ShareOption { r: 0, u: "EXP" }],
            share_data: None,
            shared_key: shared_key.into(),
        }
    }

    /// Attaches the folder export share data (`cr`).
    pub fn with_share_data(mut self, share_data: ShareData) -> Self {
        self.share_data = Some(share_data);
        self
    }

    /// Returns the target node id (`n`).
    #[cfg(test)]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Returns the encrypted handle auth (`ha`).
    #[cfg(test)]
    pub fn handle_auth(&self) -> &str {
        &self.handle_auth
    }

    /// Returns the encrypted shared key (`ok`).
    #[cfg(test)]
    pub fn shared_key(&self) -> &str {
        &self.shared_key
    }

    /// Returns the attached share data (`cr`), if any.
    #[cfg(test)]
    pub fn share_data(&self) -> Option<&ShareData> {
        self.share_data.as_ref()
    }
}

impl fmt::Debug for ShareNodeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareNodeRequest")
            .field("a", &self.action)
            .field("n", &self.node_id)
            .field("ha", &"<redacted>")
            .field("s", &self.options)
            .field("cr", &self.share_data)
            .field("ok", &"<redacted>")
            .finish()
    }
}

impl From<ShareNodeRequest> for ApiRequest {
    fn from(req: ShareNodeRequest) -> Self {
        let cr = req.share_data.map(share_data_value);
        ApiRequest::new(req.action)
            .field("n", req.node_id)
            .field("ha", req.handle_auth)
            .field("s", serde_json::json!([{"r": 0, "u": "EXP"}]))
            .optional_field("cr", cr)
            .field("ok", req.shared_key)
    }
}

fn share_data_value(data: ShareData) -> Value {
    let ShareData { root_id, items } = data;
    let mut node_ids = Vec::with_capacity(items.len());
    let mut entries = Vec::with_capacity(items.len().saturating_mul(3));
    for (index, (node_id, encrypted_key)) in items.into_iter().enumerate() {
        node_ids.push(Value::String(node_id));
        entries.push(Value::from(0u32));
        entries.push(Value::from(index));
        entries.push(Value::String(encrypted_key));
    }
    Value::Array(vec![
        Value::Array(vec![Value::String(root_id)]),
        Value::Array(node_ids),
        Value::Array(entries),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::encode_request;
    use serde_json::{json, Value};

    #[test]
    fn get_download_link_request_encodes_exact_wire_shape() {
        let request = GetDownloadLinkRequest::new("FILE0001");
        assert_eq!(request.node_id(), "FILE0001");

        let expected = json!([{"a": "l", "n": "FILE0001"}]);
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
    fn get_download_url_request_encodes_exact_wire_shape() {
        let request = GetDownloadUrlRequest::new("PUBL0001");
        assert_eq!(request.public_id(), "PUBL0001");

        let expected = json!([{"a": "g", "g": 1, "p": "PUBL0001"}]);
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
    fn download_url_response_deserializes_optional_fields_and_roundtrips() {
        let full: DownloadUrlResponse = serde_json::from_value(json!({
            "g": "https://dl.example.invalid/synthetic-download",
            "s": 4096,
            "at": "synthetic-attrs",
            "fa": "0:0*THUMB001/1:1*PREV0002",
            "ignored": true
        }))
        .expect("deserialize full object");
        assert_eq!(full.url, "https://dl.example.invalid/synthetic-download");
        assert_eq!(full.size, 4096);
        assert_eq!(full.attributes.as_deref(), Some("synthetic-attrs"));
        assert_eq!(
            full.file_attributes.as_deref(),
            Some("0:0*THUMB001/1:1*PREV0002")
        );

        let roundtrip: DownloadUrlResponse =
            serde_json::from_value(serde_json::to_value(&full).expect("serialize"))
                .expect("deserialize roundtrip");
        assert_eq!(roundtrip, full);

        for payload in [
            json!({"g": "https://dl.example.invalid/synthetic-download", "s": 0}),
            json!({"g": "https://dl.example.invalid/synthetic-download", "s": 1, "at": null, "fa": null}),
        ] {
            let minimal: DownloadUrlResponse =
                serde_json::from_value(payload).expect("valid minimal response");
            assert_eq!(minimal.attributes, None);
            assert_eq!(minimal.file_attributes, None);
        }
    }

    #[test]
    fn download_url_response_rejects_invalid_wire_shapes() {
        for payload in [
            json!({"s": 4096}),
            json!({"g": "https://dl.example.invalid/synthetic-download"}),
            json!({"g": 1, "s": 1}),
            json!({"g": "https://dl.example.invalid/synthetic-download", "s": "big"}),
            json!({"g": "https://dl.example.invalid/synthetic-download", "s": 1, "at": 2}),
            json!({"g": "https://dl.example.invalid/synthetic-download", "s": 1, "fa": []}),
        ] {
            assert!(
                serde_json::from_value::<DownloadUrlResponse>(payload.clone()).is_err(),
                "payload should fail: {payload}"
            );
        }
    }

    #[test]
    fn download_url_response_debug_redacts_url_and_attributes() {
        let response = DownloadUrlResponse {
            url: "SyntheticDownloadUrlMarker".to_owned(),
            size: 4096,
            attributes: Some("SyntheticAttributesMarker".to_owned()),
            file_attributes: Some("SyntheticFileAttrMarker".to_owned()),
        };

        let debug = format!("{response:?}");
        assert!(debug.contains("url: \"<redacted>\""));
        assert!(debug.contains("size: 4096"));
        assert!(debug.contains("attributes: Some(\"<redacted>\")"));
        assert!(debug.contains("file_attributes: Some(\"SyntheticFileAttrMarker\")"));
        assert!(!debug.contains("SyntheticDownloadUrlMarker"));
        assert!(!debug.contains("SyntheticAttributesMarker"));
    }

    #[test]
    fn share_data_serializes_exact_three_array_shape() {
        let empty = ShareData::new("ROOT0001");
        assert_eq!(empty.root_id(), "ROOT0001");
        assert_eq!(empty.item_count(), 0);
        assert_eq!(empty.items().count(), 0);
        let expected_empty = json!([["ROOT0001"], [], []]);
        assert_eq!(
            serde_json::to_value(&empty).expect("serialize empty share data"),
            expected_empty
        );
        assert_eq!(
            serde_json::to_string(&empty).expect("encode empty share data"),
            r#"[["ROOT0001"],[],[]]"#
        );

        let mut data = ShareData::new("ROOT0001");
        data.push_item("FILE0001", "EncKeyMarker0001");
        data.push_item("DIR00001", "EncKeyMarker0002");
        assert_eq!(data.item_count(), 2);
        let items: Vec<(&str, &str)> = data.items().collect();
        assert_eq!(
            items,
            vec![
                ("FILE0001", "EncKeyMarker0001"),
                ("DIR00001", "EncKeyMarker0002"),
            ]
        );
        let expected = json!([
            ["ROOT0001"],
            ["FILE0001", "DIR00001"],
            [0, 0, "EncKeyMarker0001", 0, 1, "EncKeyMarker0002"]
        ]);
        assert_eq!(
            serde_json::to_value(&data).expect("serialize share data"),
            expected
        );
        assert_eq!(
            serde_json::to_string(&data).expect("encode share data"),
            r#"[["ROOT0001"],["FILE0001","DIR00001"],[0,0,"EncKeyMarker0001",0,1,"EncKeyMarker0002"]]"#
        );
    }

    #[test]
    fn share_node_request_encodes_exact_s2_wire_shape_without_share_data() {
        let request = ShareNodeRequest::new("DIR00001", "HandleAuthMarker01", "SharedKeyMarker001");
        assert_eq!(request.node_id(), "DIR00001");
        assert_eq!(request.handle_auth(), "HandleAuthMarker01");
        assert_eq!(request.shared_key(), "SharedKeyMarker001");
        assert_eq!(request.share_data(), None);

        let expected = json!([{
            "a": "s2",
            "n": "DIR00001",
            "ha": "HandleAuthMarker01",
            "s": [{"r": 0, "u": "EXP"}],
            "ok": "SharedKeyMarker001"
        }]);
        let encoded = encode_request(&request).expect("encode request");
        assert_eq!(
            encoded,
            r#"[{"a":"s2","n":"DIR00001","ha":"HandleAuthMarker01","s":[{"r":0,"u":"EXP"}],"ok":"SharedKeyMarker001"}]"#
        );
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
    fn share_node_request_encodes_exact_s2_wire_shape_with_share_data() {
        let mut data = ShareData::new("DIR00001");
        data.push_item("DIR00001", "EncKeyMarker0001");
        data.push_item("FILE0001", "EncKeyMarker0002");
        let request = ShareNodeRequest::new("DIR00001", "HandleAuthMarker01", "SharedKeyMarker001")
            .with_share_data(data.clone());
        assert_eq!(request.share_data(), Some(&data));
        assert_eq!(request.share_data().expect("share data").item_count(), 2);

        let cr = json!([
            ["DIR00001"],
            ["DIR00001", "FILE0001"],
            [0, 0, "EncKeyMarker0001", 0, 1, "EncKeyMarker0002"]
        ]);
        let expected = json!([{
            "a": "s2",
            "n": "DIR00001",
            "ha": "HandleAuthMarker01",
            "s": [{"r": 0, "u": "EXP"}],
            "cr": cr,
            "ok": "SharedKeyMarker001"
        }]);
        let encoded = encode_request(&request).expect("encode request");
        assert_eq!(
            encoded,
            r#"[{"a":"s2","n":"DIR00001","ha":"HandleAuthMarker01","s":[{"r":0,"u":"EXP"}],"cr":[["DIR00001"],["DIR00001","FILE0001"],[0,0,"EncKeyMarker0001",0,1,"EncKeyMarker0002"]],"ok":"SharedKeyMarker001"}]"#
        );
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
    fn share_data_debug_redacts_encrypted_keys_and_shows_count() {
        let mut data = ShareData::new("RootIdMarker0001");
        data.push_item("NodeIdMarker0001", "EncKeyMarker0001");
        data.push_item("NodeIdMarker0002", "EncKeyMarker0002");

        let debug = format!("{data:?}");
        assert!(debug.contains("root_id: \"RootIdMarker0001\""));
        assert!(debug.contains("item_count: 2"));
        assert!(debug.contains("NodeIdMarker0001"));
        assert!(debug.contains("NodeIdMarker0002"));
        assert_eq!(debug.matches("\"<redacted>\"").count(), 2);
        assert!(!debug.contains("EncKeyMarker0001"));
        assert!(!debug.contains("EncKeyMarker0002"));
    }

    #[test]
    fn share_node_request_debug_redacts_key_material_and_shows_options() {
        let mut data = ShareData::new("RootIdMarker0001");
        data.push_item("NodeIdMarker0001", "EncKeyMarker0001");
        let request = ShareNodeRequest::new(
            "NodeIdMarker0001",
            "HandleAuthMarker01",
            "SharedKeyMarker01",
        )
        .with_share_data(data);

        let debug = format!("{request:?}");
        assert!(debug.contains("n: \"NodeIdMarker0001\""));
        assert!(debug.contains("ha: \"<redacted>\""));
        assert!(debug.contains("ok: \"<redacted>\""));
        assert!(debug.contains("r: 0"));
        assert!(debug.contains("u: \"EXP\""));
        assert!(debug.contains("item_count: 1"));
        assert!(debug.contains("NodeIdMarker0001"));
        assert!(!debug.contains("HandleAuthMarker01"));
        assert!(!debug.contains("SharedKeyMarker01"));
        assert!(!debug.contains("EncKeyMarker0001"));

        let plain = ShareNodeRequest::new(
            "NodeIdMarker0001",
            "HandleAuthMarker01",
            "SharedKeyMarker01",
        );
        let plain_debug = format!("{plain:?}");
        assert!(plain_debug.contains("ha: \"<redacted>\""));
        assert!(plain_debug.contains("ok: \"<redacted>\""));
        assert!(plain_debug.contains("cr: None"));
        assert!(!plain_debug.contains("HandleAuthMarker01"));
        assert!(!plain_debug.contains("SharedKeyMarker01"));
    }
}
