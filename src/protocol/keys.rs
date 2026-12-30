//! `^!keys` user attribute (`ug` / `upv`) request and response DTOs.

use std::fmt;

use serde::de::{self, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::protocol::ApiRequest;

/// Request to fetch the account `^!keys` user attribute (`ug`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserKeysRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "v")]
    version: i32,
}

impl UserKeysRequest {
    /// Creates a `ug` request with `v: 1`.
    pub fn new() -> Self {
        Self {
            action: "ug".to_owned(),
            version: 1,
        }
    }
}

impl Default for UserKeysRequest {
    fn default() -> Self {
        Self::new()
    }
}

impl From<UserKeysRequest> for ApiRequest {
    fn from(req: UserKeysRequest) -> Self {
        ApiRequest::new(req.action).field("v", req.version)
    }
}

/// Response of the `^!keys` fetch request (`ug`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserKeysResponse {
    /// The `^!keys` attribute; absent, `null` or empty marks a legacy account.
    #[serde(rename = "^!keys", default)]
    pub user_keys: Option<UserKeysAttribute>,
}

fn parse_user_keys_field(
    value: Option<serde_json::Value>,
) -> Result<Option<UserKeysAttribute>, serde_json::Error> {
    match value {
        None => Ok(None),
        Some(serde_json::Value::Object(ref object)) if object.is_empty() => Ok(None),
        Some(serde_json::Value::String(ref text)) if text.is_empty() => Ok(None),
        Some(value) => serde_json::from_value(value).map(Some),
    }
}

impl<'de> Deserialize<'de> for UserKeysResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UserKeysResponseVisitor;

        impl<'de> Visitor<'de> for UserKeysResponseVisitor {
            type Value = UserKeysResponse;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut user_keys: Option<Option<UserKeysAttribute>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "^!keys" {
                        if user_keys.is_some() {
                            return Err(de::Error::duplicate_field("^!keys"));
                        }
                        user_keys = Some(
                            parse_user_keys_field(map.next_value()?).map_err(de::Error::custom)?,
                        );
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(UserKeysResponse {
                    user_keys: user_keys.flatten(),
                })
            }
        }

        deserializer.deserialize_map(UserKeysResponseVisitor)
    }
}

/// Versioned `^!keys` attribute payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserKeysAttribute {
    /// Base64 `^!keys` container (`av`).
    #[serde(rename = "av")]
    pub container: String,
    /// Attribute version (`v`) required for updates.
    #[serde(rename = "v")]
    pub version: String,
}

impl<'de> Deserialize<'de> for UserKeysAttribute {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UserKeysAttributeVisitor;

        impl<'de> Visitor<'de> for UserKeysAttributeVisitor {
            type Value = UserKeysAttribute;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a ^!keys JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut container: Option<String> = None;
                let mut version: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "av" => {
                            if container.is_some() {
                                return Err(de::Error::duplicate_field("av"));
                            }
                            container = Some(map.next_value()?);
                        }
                        "v" => {
                            if version.is_some() {
                                return Err(de::Error::duplicate_field("v"));
                            }
                            version = Some(map.next_value()?);
                        }
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }
                let container = container.ok_or_else(|| de::Error::missing_field("av"))?;
                let version = version.ok_or_else(|| de::Error::missing_field("v"))?;
                Ok(UserKeysAttribute { container, version })
            }
        }

        deserializer.deserialize_map(UserKeysAttributeVisitor)
    }
}

/// Request to update the account `^!keys` user attribute (`upv`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateUserKeysRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "^!keys")]
    user_keys: [String; 2],
}

impl UpdateUserKeysRequest {
    /// Creates an `upv` request from the encoded container and the previous
    /// attribute version.
    pub fn new(container: impl Into<String>, previous_version: impl Into<String>) -> Self {
        Self {
            action: "upv".to_owned(),
            user_keys: [container.into(), previous_version.into()],
        }
    }
}

impl From<UpdateUserKeysRequest> for ApiRequest {
    fn from(req: UpdateUserKeysRequest) -> Self {
        let [container, previous_version] = req.user_keys;
        ApiRequest::new(req.action).field("^!keys", vec![container, previous_version])
    }
}

/// Response of the `^!keys` update request (`upv`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateUserKeysResponse {
    /// New attribute version returned by the API (`^!keys`).
    #[serde(rename = "^!keys")]
    pub version: String,
}

impl<'de> Deserialize<'de> for UpdateUserKeysResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UpdateUserKeysResponseVisitor;

        impl<'de> Visitor<'de> for UpdateUserKeysResponseVisitor {
            type Value = UpdateUserKeysResponse;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut version: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "^!keys" {
                        if version.is_some() {
                            return Err(de::Error::duplicate_field("^!keys"));
                        }
                        version = Some(map.next_value()?);
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                let version = version.ok_or_else(|| de::Error::missing_field("^!keys"))?;
                Ok(UpdateUserKeysResponse { version })
            }
        }

        deserializer.deserialize_map(UpdateUserKeysResponseVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn user_keys_request_is_exact_ug_v1() {
        let request = UserKeysRequest::new();
        assert_eq!(
            serde_json::to_string(&request).expect("request JSON"),
            r#"{"a":"ug","v":1}"#
        );
        assert_eq!(request, UserKeysRequest::default());
        assert_eq!(
            serde_json::to_value(ApiRequest::from(request.clone())).expect("api request"),
            serde_json::to_value(&request).expect("request value")
        );
    }

    #[test]
    fn update_user_keys_request_is_exact_upv_pair() {
        let request = UpdateUserKeysRequest::new("container-value", "previous-version");
        assert_eq!(
            serde_json::to_string(&request).expect("request JSON"),
            r#"{"a":"upv","^!keys":["container-value","previous-version"]}"#
        );
        assert_eq!(
            serde_json::to_value(ApiRequest::from(request.clone())).expect("api request"),
            serde_json::to_value(&request).expect("request value")
        );
        assert_eq!(
            serde_json::to_value(ApiRequest::from(request)).expect("api request"),
            json!({"a": "upv", "^!keys": ["container-value", "previous-version"]})
        );
    }

    #[test]
    fn user_keys_response_handles_missing_null_empty_and_present_attribute() {
        for payload in [
            json!({}),
            json!({"^!keys": null}),
            json!({"^!keys": ""}),
            json!({"^!keys": {}}),
        ] {
            let response: UserKeysResponse =
                serde_json::from_value(payload).expect("legacy response");
            assert_eq!(response.user_keys, None);
        }

        let payload = json!({
            "^!keys": {
                "av": "synthetic-container",
                "v": "synthetic-version",
            }
        });
        let response: UserKeysResponse = serde_json::from_value(payload).expect("present");
        assert_eq!(
            response.user_keys,
            Some(UserKeysAttribute {
                container: "synthetic-container".to_owned(),
                version: "synthetic-version".to_owned(),
            })
        );
        let round_trip: UserKeysResponse =
            serde_json::from_value(serde_json::to_value(&response).expect("serialize"))
                .expect("roundtrip");
        assert_eq!(round_trip, response);
    }

    #[test]
    fn user_keys_response_rejects_malformed_shapes() {
        for payload in [
            json!([]),
            json!("text"),
            json!({"^!keys": "not-an-object"}),
            json!({"^!keys": []}),
            json!({"^!keys": {"av": "container"}}),
            json!({"^!keys": {"v": "version"}}),
            json!({"^!keys": {"av": 1, "v": "version"}}),
            json!({"^!keys": {"av": "container", "v": 2}}),
            json!({"^!keys": {"av": null, "v": "version"}}),
        ] {
            assert!(
                serde_json::from_value::<UserKeysResponse>(payload.clone()).is_err(),
                "payload should fail: {payload}"
            );
        }
    }

    #[test]
    fn update_user_keys_response_reads_version_and_rejects_malformed_shapes() {
        let response: UpdateUserKeysResponse =
            serde_json::from_value(json!({"^!keys": "new-version"})).expect("response");
        assert_eq!(response.version, "new-version");
        let round_trip: UpdateUserKeysResponse =
            serde_json::from_value(serde_json::to_value(&response).expect("serialize"))
                .expect("roundtrip");
        assert_eq!(round_trip, response);

        for payload in [
            json!({}),
            json!({"^!keys": null}),
            json!({"^!keys": 1}),
            json!({"^!keys": ["new-version"]}),
            json!({"^!keys": {"v": "new-version"}}),
            json!([]),
            json!("new-version"),
        ] {
            assert!(
                serde_json::from_value::<UpdateUserKeysResponse>(payload.clone()).is_err(),
                "payload should fail: {payload}"
            );
        }

        let extra: Value = json!({"^!keys": "new-version", "ignored": true});
        let parsed: UpdateUserKeysResponse =
            serde_json::from_value(extra).expect("extra fields are ignored");
        assert_eq!(parsed.version, "new-version");
    }
}
