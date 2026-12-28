use crate::protocol::ApiRequest;
use serde::{Deserialize, Serialize};

/// DTO for pre-login request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreloginRequest {
    #[serde(rename = "a")]
    action: String,
    user: String,
}

impl PreloginRequest {
    /// Creates a new pre-login request with the given user.
    pub fn new(user: impl Into<String>) -> Self {
        PreloginRequest {
            action: "us0".to_string(),
            user: user.into(),
        }
    }
}

/// DTO for login request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoginRequest {
    #[serde(rename = "a")]
    action: String,
    user: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    uh: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mfa: Option<String>,
}

impl LoginRequest {
    /// Creates a new login request with the given user and uh.
    pub fn new(user: impl Into<String>, uh: impl Into<String>) -> Self {
        LoginRequest {
            action: "us".to_string(),
            user: user.into(),
            uh: Some(uh.into()),
            mfa: None,
        }
    }

    /// Creates a new anonymous login request with the given user.
    pub fn anonymous(user: impl Into<String>) -> Self {
        LoginRequest {
            action: "us".to_string(),
            user: user.into(),
            uh: None,
            mfa: None,
        }
    }

    /// Adds MFA to the login request.
    pub fn with_mfa(mut self, mfa: impl Into<String>) -> Self {
        self.mfa = Some(mfa.into());
        self
    }
}

/// DTO for logout request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogoutRequest {
    #[serde(rename = "a")]
    action: String,
}

impl LogoutRequest {
    /// Creates a new logout request.
    pub fn new() -> Self {
        LogoutRequest {
            action: "sml".to_string(),
        }
    }
}

impl Default for LogoutRequest {
    fn default() -> Self {
        Self::new()
    }
}

/// DTO for anonymous login request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnonymousLoginRequest {
    #[serde(rename = "a")]
    action: String,
    k: String,
    ts: String,
}

impl AnonymousLoginRequest {
    /// Creates a new anonymous login request with the given k and ts.
    pub fn new(k: impl Into<String>, ts: impl Into<String>) -> Self {
        AnonymousLoginRequest {
            action: "up".to_string(),
            k: k.into(),
            ts: ts.into(),
        }
    }
}

impl From<PreloginRequest> for crate::protocol::ApiRequest {
    fn from(req: PreloginRequest) -> Self {
        ApiRequest::new(req.action).field("user", req.user)
    }
}

impl From<LoginRequest> for crate::protocol::ApiRequest {
    fn from(req: LoginRequest) -> Self {
        let mut r = ApiRequest::new(req.action).field("user", req.user);
        if let Some(uh) = req.uh {
            r = r.field("uh", uh);
        }
        if let Some(mfa) = req.mfa {
            r = r.field("mfa", mfa);
        }
        r
    }
}

impl From<LogoutRequest> for crate::protocol::ApiRequest {
    fn from(req: LogoutRequest) -> Self {
        ApiRequest::new(req.action)
    }
}

impl From<AnonymousLoginRequest> for crate::protocol::ApiRequest {
    fn from(req: AnonymousLoginRequest) -> Self {
        ApiRequest::new(req.action)
            .field("k", req.k)
            .field("ts", req.ts)
    }
}

/// DTO for pre-login response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreloginResponse {
    #[serde(rename = "v")]
    pub version: i32,
    #[serde(rename = "s", default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
}

/// DTO for login response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginResponse {
    #[serde(rename = "k")]
    pub master_key: String,
    #[serde(rename = "privk")]
    pub private_key: String,
    #[serde(rename = "csid")]
    pub session_id: String,
    #[serde(rename = "tsid", default, skip_serializing_if = "Option::is_none")]
    pub temporary_session_id: Option<String>,
}

/// DTO for temporary session response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporarySessionResponse {
    #[serde(rename = "tsid")]
    pub temporary_session_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prelogin_request() {
        let req = PreloginRequest::new("user@example.invalid");
        assert_eq!(
            serde_json::to_string(&req).unwrap(),
            r#"{"a":"us0","user":"user@example.invalid"}"#
        );
    }

    #[test]
    fn test_login_request_with_uh() {
        let req = LoginRequest::new("user@example.invalid", "uh-example");
        assert_eq!(
            serde_json::to_string(&req).unwrap(),
            r#"{"a":"us","user":"user@example.invalid","uh":"uh-example"}"#
        );
    }

    #[test]
    fn test_login_request_with_mfa() {
        let req = LoginRequest::new("user@example.invalid", "uh-example").with_mfa("123456");
        assert_eq!(
            serde_json::to_string(&req).unwrap(),
            r#"{"a":"us","user":"user@example.invalid","uh":"uh-example","mfa":"123456"}"#
        );
    }

    #[test]
    fn test_login_request_anonymous() {
        let req = LoginRequest::anonymous("user@example.invalid");
        assert_eq!(
            serde_json::to_string(&req).unwrap(),
            r#"{"a":"us","user":"user@example.invalid"}"#
        );
    }

    #[test]
    fn test_logout_request() {
        let req = LogoutRequest::new();
        assert_eq!(serde_json::to_string(&req).unwrap(), r#"{"a":"sml"}"#);
        assert_eq!(LogoutRequest::default(), LogoutRequest::new());
    }

    #[test]
    fn test_anonymous_login_request() {
        let req = AnonymousLoginRequest::new("AAAA", "fake-ts");
        assert_eq!(
            serde_json::to_string(&req).unwrap(),
            r#"{"a":"up","k":"AAAA","ts":"fake-ts"}"#
        );
    }

    #[test]
    fn test_api_request_conversion() {
        let prelogin = PreloginRequest::new("user@example.invalid");
        assert_eq!(
            serde_json::to_value(ApiRequest::from(prelogin.clone())).unwrap(),
            serde_json::to_value(&prelogin).unwrap()
        );

        let login = LoginRequest::new("user@example.invalid", "uh-example");
        assert_eq!(
            serde_json::to_value(ApiRequest::from(login.clone())).unwrap(),
            serde_json::to_value(&login).unwrap()
        );

        let login_mfa = LoginRequest::new("user@example.invalid", "uh-example").with_mfa("123456");
        assert_eq!(
            serde_json::to_value(ApiRequest::from(login_mfa.clone())).unwrap(),
            serde_json::to_value(&login_mfa).unwrap()
        );

        let login_anonymous = LoginRequest::anonymous("user@example.invalid");
        assert_eq!(
            serde_json::to_value(ApiRequest::from(login_anonymous.clone())).unwrap(),
            serde_json::to_value(&login_anonymous).unwrap()
        );

        let logout = LogoutRequest::new();
        assert_eq!(
            serde_json::to_value(ApiRequest::from(logout.clone())).unwrap(),
            serde_json::to_value(&logout).unwrap()
        );

        let anonymous = AnonymousLoginRequest::new("AAAA", "fake-ts");
        assert_eq!(
            serde_json::to_value(ApiRequest::from(anonymous.clone())).unwrap(),
            serde_json::to_value(&anonymous).unwrap()
        );
    }

    #[test]
    fn test_prelogin_response() {
        let resp = PreloginResponse {
            version: 2,
            salt: Some("fake-salt".to_string()),
        };
        assert_eq!(
            serde_json::to_string(&resp).unwrap(),
            r#"{"v":2,"s":"fake-salt"}"#
        );

        let resp_no_salt = PreloginResponse {
            version: 1,
            salt: None,
        };
        assert_eq!(serde_json::to_string(&resp_no_salt).unwrap(), r#"{"v":1}"#);
    }

    #[test]
    fn test_login_response() {
        let resp = LoginResponse {
            master_key: "fake-master-key".to_string(),
            private_key: "fake-private-key".to_string(),
            session_id: "fake-session-id".to_string(),
            temporary_session_id: Some("fake-temp-session-id".to_string()),
        };
        assert_eq!(
            serde_json::to_string(&resp).unwrap(),
            r#"{"k":"fake-master-key","privk":"fake-private-key","csid":"fake-session-id","tsid":"fake-temp-session-id"}"#
        );

        let resp_no_tsid = LoginResponse {
            master_key: "fake-master-key".to_string(),
            private_key: "fake-private-key".to_string(),
            session_id: "fake-session-id".to_string(),
            temporary_session_id: None,
        };
        assert_eq!(
            serde_json::to_string(&resp_no_tsid).unwrap(),
            r#"{"k":"fake-master-key","privk":"fake-private-key","csid":"fake-session-id"}"#
        );
    }

    #[test]
    fn test_temporary_session_response() {
        let resp = TemporarySessionResponse {
            temporary_session_id: "fake-temp-session-id".to_string(),
        };
        assert_eq!(
            serde_json::to_string(&resp).unwrap(),
            r#"{"tsid":"fake-temp-session-id"}"#
        );
    }

    #[test]
    fn test_deserialize_prelogin_response() {
        let resp: PreloginResponse = serde_json::from_str(r#"{"v":2,"s":"fake-salt"}"#).unwrap();
        assert_eq!(resp.version, 2);
        assert_eq!(resp.salt, Some("fake-salt".to_string()));

        let resp_no_salt: PreloginResponse = serde_json::from_str(r#"{"v":1}"#).unwrap();
        assert_eq!(resp_no_salt.version, 1);
        assert_eq!(resp_no_salt.salt, None);

        let resp_extra: PreloginResponse =
            serde_json::from_str(r#"{"v":2,"s":"fake-salt","extra":"ignored"}"#).unwrap();
        assert_eq!(resp_extra.version, 2);
        assert_eq!(resp_extra.salt, Some("fake-salt".to_string()));
    }

    #[test]
    fn test_deserialize_login_response() {
        let resp: LoginResponse = serde_json::from_str(
            r#"{"k":"fake-master-key","privk":"fake-private-key","csid":"fake-session-id","tsid":"fake-temp-session-id"}"#,
        )
        .unwrap();
        assert_eq!(resp.master_key, "fake-master-key");
        assert_eq!(resp.private_key, "fake-private-key");
        assert_eq!(resp.session_id, "fake-session-id");
        assert_eq!(
            resp.temporary_session_id,
            Some("fake-temp-session-id".to_string())
        );

        let resp_no_tsid: LoginResponse = serde_json::from_str(
            r#"{"k":"fake-master-key","privk":"fake-private-key","csid":"fake-session-id"}"#,
        )
        .unwrap();
        assert_eq!(resp_no_tsid.master_key, "fake-master-key");
        assert_eq!(resp_no_tsid.private_key, "fake-private-key");
        assert_eq!(resp_no_tsid.session_id, "fake-session-id");
        assert_eq!(resp_no_tsid.temporary_session_id, None);

        let resp_extra_field: LoginResponse = serde_json::from_str(
            r#"{"k":"fake-master-key","privk":"fake-private-key","csid":"fake-session-id","tsid":"fake-temp-session-id","extra":"field"}"#,
        )
        .unwrap();
        assert_eq!(resp_extra_field.master_key, "fake-master-key");
        assert_eq!(resp_extra_field.private_key, "fake-private-key");
        assert_eq!(resp_extra_field.session_id, "fake-session-id");
        assert_eq!(
            resp_extra_field.temporary_session_id,
            Some("fake-temp-session-id".to_string())
        );
    }

    #[test]
    fn test_deserialize_temporary_session_response() {
        let resp: TemporarySessionResponse =
            serde_json::from_str(r#"{"tsid":"fake-temp-session-id"}"#).unwrap();
        assert_eq!(resp.temporary_session_id, "fake-temp-session-id");
    }

    #[test]
    fn test_missing_fields_fail() {
        assert!(serde_json::from_str::<PreloginResponse>(r#"{}"#).is_err());
        assert!(serde_json::from_str::<PreloginResponse>(r#"{"s":"fake-salt"}"#).is_err());
        assert!(serde_json::from_str::<LoginResponse>(r#"{"privk":"y","csid":"z"}"#).is_err());
        assert!(serde_json::from_str::<LoginResponse>(r#"{"k":"x","csid":"z"}"#).is_err());
        assert!(serde_json::from_str::<LoginResponse>(r#"{"k":"x","privk":"y"}"#).is_err());
        assert!(serde_json::from_str::<TemporarySessionResponse>(r#"{}"#).is_err());
    }

    #[test]
    fn test_wrong_types_fail() {
        assert!(serde_json::from_str::<PreloginResponse>(r#"{"v":"2"}"#).is_err());
        assert!(serde_json::from_str::<PreloginResponse>(r#"{"v":1,"s":123}"#).is_err());
        assert!(
            serde_json::from_str::<LoginResponse>(r#"{"k":1,"privk":"x","csid":"y"}"#).is_err()
        );
        assert!(
            serde_json::from_str::<LoginResponse>(r#"{"k":"x","privk":"y","csid":5}"#).is_err()
        );
        assert!(serde_json::from_str::<PreloginResponse>(r#"[]"#).is_err());
        assert!(serde_json::from_str::<TemporarySessionResponse>(r#""str""#).is_err());
    }
}
