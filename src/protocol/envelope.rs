//! MEGA API request and response envelope codecs.

use serde::Serialize;
use serde_json::{Map, Value};

use crate::error::{api_code, Error};

/// A single MEGA API request action.
///
/// Serializes to the JSON object inside the single-element request array, for
/// example `{"a":"us0","user":"user@example.invalid"}`. Optional fields added
/// with [`ApiRequest::optional_field`] are omitted when they are `None`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ApiRequest {
    a: String,
    #[serde(flatten)]
    fields: Map<String, Value>,
}

impl ApiRequest {
    /// Starts a request for `action` with no extra fields.
    pub fn new(action: impl Into<String>) -> Self {
        Self {
            a: action.into(),
            fields: Map::new(),
        }
    }

    /// Adds a field to the request object.
    pub fn field(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.fields.insert(name.into(), value.into());
        self
    }

    /// Adds an optional field, omitting it from JSON when `value` is `None`.
    pub fn optional_field(mut self, name: impl Into<String>, value: Option<Value>) -> Self {
        if let Some(value) = value {
            self.fields.insert(name.into(), value);
        }
        self
    }

    /// Returns the action name (the `a` field).
    #[cfg(test)]
    pub fn action(&self) -> &str {
        &self.a
    }
}

/// Serializes a request object as a single-element JSON array.
///
/// The resulting body matches the MEGA API wire shape
/// `[{"a":"<action>", ...fields}]`.
pub fn encode_request<T: Serialize>(request: &T) -> Result<String, Error> {
    serde_json::to_string(&[request]).map_err(Error::from)
}

/// Decodes a MEGA API response body into its JSON payload.
///
/// A success response whose single-element array holds an object, array or
/// string payload (for example `[{"v":1}]`, `[[...]]` or `["<handle>"]`)
/// returns that first element. API_OK result code `0` — scalar `0` or the
/// single-element array `[0]` returned by actions without a payload such as
/// `sml` — is also success and decodes to JSON `0`. Nonzero numeric errors
/// `[<code>]` and `<code>` become [`Error::Api`] with the numeric code
/// preserved. Empty or whitespace-only bodies and JSON `null` map to the
/// retryable `-3` API error.
///
/// Malformed JSON, non-array top-level values, empty or multi-element arrays,
/// out-of-range codes and unexpected payload types return
/// [`Error::UnexpectedResponse`] with a static message that never includes
/// the raw response body.
pub fn decode_response(body: &[u8]) -> Result<Value, Error> {
    let trimmed = trim_ascii_whitespace(body);
    if trimmed.is_empty() {
        return Err(Error::api(api_code::REQUEST_FAILED_RETRY));
    }

    let value: Value = serde_json::from_slice(trimmed)
        .map_err(|_| Error::UnexpectedResponse("invalid JSON response".to_owned()))?;

    match value {
        Value::Null => Err(Error::api(api_code::REQUEST_FAILED_RETRY)),
        Value::Number(number) => code_result(&number),
        Value::Array(mut items) => {
            if items.is_empty() {
                return Err(Error::UnexpectedResponse("empty response array".to_owned()));
            }
            if items.len() != 1 {
                return Err(Error::UnexpectedResponse(
                    "unexpected response array length".to_owned(),
                ));
            }
            match items.remove(0) {
                Value::Number(number) => code_result(&number),
                payload @ (Value::Object(_) | Value::Array(_) | Value::String(_)) => Ok(payload),
                _ => Err(Error::UnexpectedResponse(
                    "unexpected response payload".to_owned(),
                )),
            }
        }
        Value::Object(_) => Err(Error::UnexpectedResponse(
            "response must be a JSON array".to_owned(),
        )),
        Value::String(_) | Value::Bool(_) => Err(Error::UnexpectedResponse(
            "unexpected response shape".to_owned(),
        )),
    }
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if !first.is_ascii_whitespace() {
            break;
        }
        bytes = rest;
    }
    while let Some((last, rest)) = bytes.split_last() {
        if !last.is_ascii_whitespace() {
            break;
        }
        bytes = rest;
    }
    bytes
}

fn code_result(number: &serde_json::Number) -> Result<Value, Error> {
    let code = match number.as_i64() {
        Some(code) => code,
        None => {
            return Err(Error::UnexpectedResponse(
                "unexpected API result code".to_owned(),
            ))
        }
    };
    let code = match i32::try_from(code) {
        Ok(code) => code,
        Err(_) => {
            return Err(Error::UnexpectedResponse(
                "API result code out of range".to_owned(),
            ))
        }
    };
    if code == 0 {
        return Ok(Value::from(0));
    }
    Err(Error::api(code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::api_code;
    use serde_json::json;

    #[test]
    fn encode_request_wraps_action_in_single_element_array() {
        let request = ApiRequest::new("us0").field("user", "user@example.invalid");
        assert_eq!(request.action(), "us0");

        let encoded = encode_request(&request).expect("request should encode");
        let parsed: Value = serde_json::from_str(&encoded).expect("encoded request is JSON");
        assert_eq!(
            parsed,
            json!([{"a": "us0", "user": "user@example.invalid"}])
        );
    }

    #[test]
    fn optional_fields_are_omitted_when_absent() {
        let without_mfa = ApiRequest::new("us")
            .field("user", "user@example.invalid")
            .optional_field("mfa", None);
        let encoded = encode_request(&without_mfa).expect("request should encode");
        let parsed: Value = serde_json::from_str(&encoded).expect("encoded request is JSON");
        assert_eq!(parsed, json!([{"a": "us", "user": "user@example.invalid"}]));

        let with_mfa = without_mfa.optional_field("mfa", Some(json!("123456")));
        let encoded = encode_request(&with_mfa).expect("request should encode");
        let parsed: Value = serde_json::from_str(&encoded).expect("encoded request is JSON");
        assert_eq!(
            parsed,
            json!([{"a": "us", "user": "user@example.invalid", "mfa": "123456"}])
        );
    }

    #[test]
    fn decode_success_object() {
        let payload = decode_response(br#"[{"v":2,"s":"salt"}]"#).expect("valid response");
        assert_eq!(payload, json!({"v": 2, "s": "salt"}));
    }

    #[test]
    fn decode_success_array_payload() {
        let payload = decode_response(br#"[[{"row":1}]]"#).expect("valid response");
        assert_eq!(payload, json!([{"row": 1}]));
    }

    #[test]
    fn decode_array_error_preserves_code_and_name() {
        let error = decode_response(b"[-3]").expect_err("error response");
        assert_eq!(error.api_code(), Some(-3));
        assert!(error.to_string().contains("RequestFailedRetry"));
        assert!(format!("{error:?}").contains("RequestFailedRetry"));
    }

    #[test]
    fn decode_scalar_error_preserves_code_and_name() {
        let error = decode_response(b"-9").expect_err("error response");
        assert_eq!(error.api_code(), Some(-9));
        assert!(error.to_string().contains("ResourceNotExists"));
        assert!(format!("{error:?}").contains("ResourceNotExists"));
    }

    #[test]
    fn empty_and_null_bodies_are_retryable() {
        for body in [b"".as_slice(), b"  \n\t".as_slice(), b"null".as_slice()] {
            let error = decode_response(body).expect_err("retryable response");
            assert_eq!(error.api_code(), Some(api_code::REQUEST_FAILED_RETRY));
            assert!(error.to_string().contains("RequestFailedRetry"));
        }
    }

    #[test]
    fn malformed_json_is_unexpected_response() {
        let error = decode_response(br#"{"broken": "#).expect_err("malformed JSON");
        assert!(matches!(error, Error::UnexpectedResponse(_)));
    }

    #[test]
    fn non_array_object_is_unexpected_response() {
        let error = decode_response(br#"{"x":1}"#).expect_err("object is not an envelope");
        assert!(matches!(error, Error::UnexpectedResponse(_)));
    }

    #[test]
    fn empty_and_multi_element_arrays_are_unexpected() {
        for body in [b"[]".as_slice(), b"[{},{}]".as_slice()] {
            let error = decode_response(body).expect_err("invalid array length");
            assert!(matches!(error, Error::UnexpectedResponse(_)));
        }
    }

    #[test]
    fn zero_api_ok_is_success_payload() {
        for body in [b"0".as_slice(), b"[0]".as_slice(), b" 0 \n".as_slice()] {
            let payload = decode_response(body).expect("API_OK response");
            assert_eq!(payload, json!(0));
        }
    }

    #[test]
    fn out_of_range_codes_are_unexpected() {
        for body in [b"4294967296".as_slice(), b"[4294967296]".as_slice()] {
            let error = decode_response(body).expect_err("invalid result code");
            assert!(matches!(error, Error::UnexpectedResponse(_)));
        }
    }

    #[test]
    fn string_payload_is_accepted() {
        let payload = decode_response(br#"["user-handle"]"#).expect("string payload");
        assert_eq!(payload, json!("user-handle"));
    }

    #[test]
    fn unexpected_payload_types_are_unexpected() {
        for body in [
            b"[null]".as_slice(),
            b"[true]".as_slice(),
            b"[1.5]".as_slice(),
            b"true".as_slice(),
            br#""text""#.as_slice(),
        ] {
            let error = decode_response(body).expect_err("unexpected payload");
            assert!(matches!(error, Error::UnexpectedResponse(_)));
        }
    }

    #[test]
    fn error_text_never_leaks_raw_body() {
        let invalid = decode_response(br#"{"RAW_BODY_MARKER": "#).expect_err("invalid JSON");
        assert!(!invalid.to_string().contains("RAW_BODY_MARKER"));
        assert!(!format!("{invalid:?}").contains("RAW_BODY_MARKER"));

        let wrong_shape = decode_response(br#"{"LEAK_MARKER":1}"#).expect_err("wrong shape");
        assert!(!wrong_shape.to_string().contains("LEAK_MARKER"));
        assert!(!format!("{wrong_shape:?}").contains("LEAK_MARKER"));
    }
}
