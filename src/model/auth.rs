//! Authentication and session secret-bearing data types.

use std::fmt;

use zeroize::Zeroize;

/// Reusable authentication material derived from an email and password.
///
/// The login hash, password key and optional MFA code are secret material:
/// they are redacted in [`fmt::Debug`] and [`fmt::Display`] output and zeroized
/// when the value is dropped.
pub struct AuthInfos {
    email: String,
    login_hash: String,
    password_key: [u8; 16],
    mfa_code: Option<String>,
}

impl AuthInfos {
    /// Creates authentication information from derived credentials.
    pub fn new(
        email: impl Into<String>,
        login_hash: impl Into<String>,
        password_key: [u8; 16],
        mfa_code: Option<String>,
    ) -> Self {
        Self {
            email: email.into(),
            login_hash: login_hash.into(),
            password_key,
            mfa_code,
        }
    }

    /// Returns the account email.
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Returns whether one-time MFA code material is present.
    pub fn has_mfa(&self) -> bool {
        self.mfa_code.is_some()
    }

    pub(crate) fn login_hash(&self) -> &str {
        &self.login_hash
    }

    pub(crate) fn password_key(&self) -> &[u8; 16] {
        &self.password_key
    }

    pub(crate) fn mfa_code(&self) -> Option<&str> {
        self.mfa_code.as_deref()
    }
}

impl fmt::Debug for AuthInfos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthInfos")
            .field("email", &self.email)
            .field("login_hash", &"<redacted>")
            .field("password_key", &"<redacted>")
            .field("mfa_code", &self.mfa_code.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl fmt::Display for AuthInfos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthInfos(<redacted>)")
    }
}

impl Drop for AuthInfos {
    fn drop(&mut self) {
        self.login_hash.zeroize();
        self.password_key.zeroize();
        if let Some(code) = self.mfa_code.as_mut() {
            code.zeroize();
        }
    }
}

/// Restorable session token containing a session id and master key.
///
/// Both fields are secret material: they are redacted in [`fmt::Debug`] and
/// [`fmt::Display`] output and zeroized when the token is dropped.
pub struct LogonSessionToken {
    session_id: String,
    master_key: [u8; 16],
}

impl LogonSessionToken {
    /// Creates a session token from a session id and 16-byte master key.
    pub fn new(session_id: impl Into<String>, master_key: [u8; 16]) -> Self {
        Self {
            session_id: session_id.into(),
            master_key,
        }
    }

    pub(crate) fn session_id(&self) -> &str {
        &self.session_id
    }

    pub(crate) fn master_key(&self) -> &[u8; 16] {
        &self.master_key
    }
}

impl fmt::Debug for LogonSessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogonSessionToken")
            .field("session_id", &"<redacted>")
            .field("master_key", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for LogonSessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogonSessionToken(<redacted>)")
    }
}

impl Drop for LogonSessionToken {
    fn drop(&mut self) {
        self.session_id.zeroize();
        self.master_key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_bytes() -> [u8; 16] {
        [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xf0, 0x01,
        ]
    }

    #[test]
    fn auth_infos_getters_and_redaction() {
        let auth = AuthInfos::new(
            "user@example.invalid",
            "synthetic-login-hash",
            key_bytes(),
            Some("one-time-code".to_owned()),
        );
        assert_eq!(auth.email(), "user@example.invalid");
        assert!(auth.has_mfa());
        assert_eq!(auth.login_hash(), "synthetic-login-hash");
        assert_eq!(auth.password_key(), &key_bytes());
        assert_eq!(auth.mfa_code(), Some("one-time-code"));

        let debug = format!("{auth:?}");
        assert_eq!(
            debug,
            "AuthInfos { email: \"user@example.invalid\", login_hash: \"<redacted>\", password_key: \"<redacted>\", mfa_code: Some(\"<redacted>\") }"
        );
        assert!(!debug.contains("synthetic-login-hash"));
        assert!(!debug.contains("one-time-code"));
        assert_eq!(format!("{auth}"), "AuthInfos(<redacted>)");
    }

    #[test]
    fn auth_infos_without_mfa_reports_none() {
        let auth = AuthInfos::new("user@example.invalid", "short-hash", key_bytes(), None);
        assert!(!auth.has_mfa());
        assert_eq!(auth.mfa_code(), None);
        assert_eq!(
            format!("{auth:?}"),
            "AuthInfos { email: \"user@example.invalid\", login_hash: \"<redacted>\", password_key: \"<redacted>\", mfa_code: None }"
        );
    }

    #[test]
    fn logon_session_token_getters_and_redaction() {
        let token = LogonSessionToken::new("synthetic-session-id", key_bytes());
        assert_eq!(token.session_id(), "synthetic-session-id");
        assert_eq!(token.master_key(), &key_bytes());

        let debug = format!("{token:?}");
        assert_eq!(
            debug,
            "LogonSessionToken { session_id: \"<redacted>\", master_key: \"<redacted>\" }"
        );
        assert!(!debug.contains("synthetic-session-id"));
        assert_eq!(format!("{token}"), "LogonSessionToken(<redacted>)");
    }
}
