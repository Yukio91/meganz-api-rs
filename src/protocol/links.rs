//! Public link protocol DTOs for file link export (`l`) and public download
//! URL resolution (`g`).

use std::fmt;

use serde::{Deserialize, Serialize};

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
}
