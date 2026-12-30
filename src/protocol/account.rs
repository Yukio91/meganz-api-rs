use crate::protocol::ApiRequest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Request to get account information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountInformationRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "strg")]
    storage: i32,
    #[serde(rename = "xfer")]
    transfer: i32,
    #[serde(rename = "pro")]
    pro: i32,
}

impl AccountInformationRequest {
    /// Creates a new `AccountInformationRequest` with default values.
    pub fn new() -> Self {
        AccountInformationRequest {
            action: "uq".to_string(),
            storage: 1,
            transfer: 0,
            pro: 0,
        }
    }
}

impl Default for AccountInformationRequest {
    fn default() -> Self {
        Self::new()
    }
}

impl From<AccountInformationRequest> for ApiRequest {
    fn from(req: AccountInformationRequest) -> Self {
        ApiRequest::new(req.action)
            .field("strg", req.storage)
            .field("xfer", req.transfer)
            .field("pro", req.pro)
    }
}

/// Response containing account information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountInformationResponse {
    #[serde(rename = "mstrg")]
    pub total_quota: i64,
    #[serde(rename = "cstrg")]
    pub used_quota: i64,
    #[serde(rename = "cstrgn")]
    pub storage_metrics: BTreeMap<String, [i64; 3]>,
}

/// Request to get session history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionHistoryRequest {
    #[serde(rename = "a")]
    action: String,
    #[serde(rename = "x")]
    load_session_ids: i32,
}

impl SessionHistoryRequest {
    /// Creates a new `SessionHistoryRequest` with default values.
    pub fn new() -> Self {
        SessionHistoryRequest {
            action: "usl".to_string(),
            load_session_ids: 1,
        }
    }
}

impl Default for SessionHistoryRequest {
    fn default() -> Self {
        Self::new()
    }
}

impl From<SessionHistoryRequest> for ApiRequest {
    fn from(req: SessionHistoryRequest) -> Self {
        ApiRequest::new(req.action).field("x", req.load_session_ids)
    }
}

/// Helper struct to wire `SessionHistoryRow` as a JSON array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SessionHistoryRowWire(i64, i64, String, String, String, i64, String, i64);

impl From<SessionHistoryRowWire> for SessionHistoryRow {
    fn from(wire: SessionHistoryRowWire) -> Self {
        SessionHistoryRow {
            login_time: wire.0,
            last_seen: wire.1,
            client: wire.2,
            ip: wire.3,
            country: wire.4,
            current: wire.5,
            session_id: wire.6,
            active: wire.7,
        }
    }
}

impl From<SessionHistoryRow> for SessionHistoryRowWire {
    fn from(row: SessionHistoryRow) -> Self {
        SessionHistoryRowWire(
            row.login_time,
            row.last_seen,
            row.client,
            row.ip,
            row.country,
            row.current,
            row.session_id,
            row.active,
        )
    }
}

/// Response containing session history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionHistoryResponse {
    pub rows: Vec<SessionHistoryRow>,
}

/// Row in the session history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "SessionHistoryRowWire", into = "SessionHistoryRowWire")]
pub struct SessionHistoryRow {
    pub login_time: i64,
    pub last_seen: i64,
    pub client: String,
    pub ip: String,
    pub country: String,
    pub current: i64,
    pub session_id: String,
    pub active: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_account_information_request() {
        let req = AccountInformationRequest::new();
        assert_eq!(
            serde_json::to_value(&req).unwrap(),
            json!({"a":"uq","strg":1,"xfer":0,"pro":0})
        );
        assert_eq!(
            serde_json::to_value(ApiRequest::from(req.clone())).unwrap(),
            serde_json::to_value(&req).unwrap()
        );
        assert_eq!(req, AccountInformationRequest::default());
    }

    #[test]
    fn test_session_history_request() {
        let req = SessionHistoryRequest::new();
        assert_eq!(
            serde_json::to_value(&req).unwrap(),
            json!({"a":"usl","x":1})
        );
        assert_eq!(
            serde_json::to_value(ApiRequest::from(req.clone())).unwrap(),
            serde_json::to_value(&req).unwrap()
        );
        assert_eq!(req, SessionHistoryRequest::default());
    }

    #[test]
    fn test_account_information_response() {
        let response = AccountInformationResponse {
            total_quota: 1000000,
            used_quota: 250000,
            storage_metrics: BTreeMap::from([
                ("nodeA".to_string(), [100, 2, 1]),
                ("nodeB".to_string(), [50, 0, 1]),
            ]),
        };
        assert_eq!(
            serde_json::to_value(&response).unwrap(),
            json!({
                "mstrg": 1000000,
                "cstrg": 250000,
                "cstrgn": {
                    "nodeA": [100, 2, 1],
                    "nodeB": [50, 0, 1],
                },
            })
        );
        let parsed: AccountInformationResponse = serde_json::from_value(json!({
            "mstrg": 1000000,
            "cstrg": 250000,
            "cstrgn": {
                "nodeA": [100, 2, 1],
                "nodeB": [50, 0, 1],
            },
        }))
        .unwrap();
        assert_eq!(parsed, response);
        let empty_metrics: AccountInformationResponse = serde_json::from_value(json!({
            "mstrg": 1000000,
            "cstrg": 250000,
            "cstrgn": {},
        }))
        .unwrap();
        assert_eq!(empty_metrics.storage_metrics, BTreeMap::new());
    }

    #[test]
    fn test_account_information_response_errors() {
        assert!(serde_json::from_value::<AccountInformationResponse>(json!({
            "cstrg": 250000,
            "cstrgn": {},
        }))
        .is_err());
        assert!(serde_json::from_value::<AccountInformationResponse>(json!({
            "mstrg": 1000000,
            "cstrgn": {},
        }))
        .is_err());
        assert!(serde_json::from_value::<AccountInformationResponse>(json!({
            "mstrg": 1000000,
            "cstrg": 250000,
        }))
        .is_err());
        assert!(serde_json::from_value::<AccountInformationResponse>(json!({
            "mstrg": "1000000",
            "cstrg": 250000,
            "cstrgn": {},
        }))
        .is_err());
        assert!(serde_json::from_value::<AccountInformationResponse>(json!({
            "mstrg": 1000000,
            "cstrg": 250000,
            "cstrgn": ["nodeA"],
        }))
        .is_err());
        assert!(serde_json::from_value::<AccountInformationResponse>(json!({
            "mstrg": 1000000,
            "cstrg": 250000,
            "cstrgn": {
                "nodeA": [100, 2],
            },
        }))
        .is_err());
        assert!(serde_json::from_value::<AccountInformationResponse>(json!({
            "mstrg": 1000000,
            "cstrg": 250000,
            "cstrgn": {
                "nodeA": [100, 2, 1, 4],
            },
        }))
        .is_err());
        assert!(serde_json::from_value::<AccountInformationResponse>(json!({
            "mstrg": 1000000,
            "cstrg": 250000,
            "cstrgn": {
                "nodeA": [100, "two", 1],
            },
        }))
        .is_err());
        assert!(serde_json::from_value::<AccountInformationResponse>(json!([])).is_err());
    }

    #[test]
    fn test_session_history_response() {
        let response = SessionHistoryResponse {
            rows: vec![
                SessionHistoryRow {
                    login_time: 1700000000,
                    last_seen: 1700000100,
                    client: "client-a".to_string(),
                    ip: "198.51.100.10".to_string(),
                    country: "US".to_string(),
                    current: 1,
                    session_id: "fake-session-1".to_string(),
                    active: 1,
                },
                SessionHistoryRow {
                    login_time: 1700000200,
                    last_seen: 1700000300,
                    client: "client-b".to_string(),
                    ip: "198.51.100.11".to_string(),
                    country: "DE".to_string(),
                    current: 0,
                    session_id: "fake-session-2".to_string(),
                    active: 0,
                },
            ],
        };
        assert_eq!(
            serde_json::to_value(&response).unwrap(),
            json!([
                [
                    1700000000,
                    1700000100,
                    "client-a",
                    "198.51.100.10",
                    "US",
                    1,
                    "fake-session-1",
                    1
                ],
                [
                    1700000200,
                    1700000300,
                    "client-b",
                    "198.51.100.11",
                    "DE",
                    0,
                    "fake-session-2",
                    0
                ],
            ])
        );
        let parsed: SessionHistoryResponse = serde_json::from_value(json!([
            [
                1700000000,
                1700000100,
                "client-a",
                "198.51.100.10",
                "US",
                1,
                "fake-session-1",
                1
            ],
            [
                1700000200,
                1700000300,
                "client-b",
                "198.51.100.11",
                "DE",
                0,
                "fake-session-2",
                0
            ],
        ]))
        .unwrap();
        assert_eq!(parsed, response);
    }

    #[test]
    fn test_session_history_response_errors() {
        assert!(serde_json::from_value::<SessionHistoryResponse>(json!([[
            1700000000,
            1700000100,
            "client-a",
            "198.51.100.10",
            "US",
            1,
            "fake-session-1"
        ],]))
        .is_err());
        assert!(serde_json::from_value::<SessionHistoryResponse>(json!([[
            1700000000,
            1700000100,
            "client-a",
            "198.51.100.10",
            "US",
            1,
            "fake-session-1",
            1,
            2
        ],]))
        .is_err());
        assert!(serde_json::from_value::<SessionHistoryResponse>(json!([[
            1700000000,
            "1700000100",
            "client-a",
            "198.51.100.10",
            "US",
            1,
            "fake-session-1",
            1
        ],]))
        .is_err());
        assert!(serde_json::from_value::<SessionHistoryResponse>(json!([[
            1700000000,
            1700000100,
            12345,
            "198.51.100.10",
            "US",
            1,
            "fake-session-1",
            1
        ],]))
        .is_err());
        assert!(serde_json::from_value::<SessionHistoryResponse>(json!([[
            1700000000,
            1700000100,
            "client-a",
            "198.51.100.10",
            12345,
            1,
            "fake-session-1",
            1
        ],]))
        .is_err());
        assert!(serde_json::from_value::<SessionHistoryResponse>(json!([[
            1700000000,
            1700000100,
            "client-a",
            "198.51.100.10",
            "US",
            1,
            12345,
            1
        ],]))
        .is_err());
        assert!(serde_json::from_value::<SessionHistoryResponse>(json!({})).is_err());
        assert!(serde_json::from_value::<SessionHistoryResponse>(json!("string")).is_err());
    }
}
