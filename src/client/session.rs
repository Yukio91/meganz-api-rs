//! Session lifecycle and credential derivation.

use std::fmt;

use rand::RngCore;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::password::{derive_key_v2, generate_hash_v1, prepare_key_v1};
use crate::crypto::rsa::RsaPrivateKey;
use crate::crypto::{decrypt_key, encrypt_key};
use crate::error::Error;
use crate::model::{AuthInfos, LogonSessionToken};
use crate::protocol::{
    AnonymousLoginRequest, ApiRequest, LoginRequest, LoginResponse, LogoutRequest, PreloginRequest,
    PreloginResponse, TemporarySessionResponse,
};
use crate::util::{base64_decode, base64_url_encode};

use super::MegaClient;

/// Mutable session state owned by [`MegaClient`].
pub(super) struct SessionState {
    session_id: Option<String>,
    master_key: Option<[u8; 16]>,
    authenticated: bool,
}

impl SessionState {
    pub(super) fn new() -> Self {
        Self {
            session_id: None,
            master_key: None,
            authenticated: false,
        }
    }

    pub(super) fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    pub(super) fn master_key_copy(&self) -> Option<[u8; 16]> {
        self.master_key
    }

    fn is_logged_in(&self) -> bool {
        self.session_id.is_some()
    }

    fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    fn clear(&mut self) {
        if let Some(session_id) = self.session_id.as_mut() {
            session_id.zeroize();
        }
        self.session_id = None;
        if let Some(master_key) = self.master_key.as_mut() {
            master_key.zeroize();
        }
        self.master_key = None;
        self.authenticated = false;
    }
}

impl Drop for SessionState {
    fn drop(&mut self) {
        self.clear();
    }
}

impl fmt::Debug for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionState")
            .field("logged_in", &self.is_logged_in())
            .field("authenticated", &self.authenticated)
            .finish()
    }
}

fn parse_response<T: DeserializeOwned>(value: Value, context: &'static str) -> Result<T, Error> {
    serde_json::from_value(value).map_err(|_| Error::UnexpectedResponse(context.to_owned()))
}

fn normalize_mfa(mfa_code: Option<&str>) -> Option<String> {
    mfa_code.filter(|code| !code.is_empty()).map(str::to_owned)
}

impl MegaClient {
    /// Returns whether a session is active (authenticated or anonymous).
    pub fn is_logged_in(&self) -> bool {
        self.session_lock().is_logged_in()
    }

    /// Returns the base64url recovery key (master key) for an authenticated
    /// session.
    ///
    /// A logged-out client returns [`Error::NotLoggedIn`]; an anonymous
    /// session returns [`Error::Unsupported`].
    pub fn recovery_key(&self) -> Result<String, Error> {
        let state = self.session_lock();
        if !state.is_logged_in() {
            return Err(Error::NotLoggedIn);
        }
        if !state.is_authenticated() {
            return Err(Error::Unsupported(
                "recovery key requires an authenticated session".to_owned(),
            ));
        }
        let mut key = state.master_key_copy().ok_or(Error::NotLoggedIn)?;
        let encoded = base64_url_encode(&key);
        key.zeroize();
        Ok(encoded)
    }

    async fn derive_auth_infos(
        &self,
        email: &str,
        password: &str,
        mfa_code: Option<&str>,
        cancel: &CancellationToken,
    ) -> Result<AuthInfos, Error> {
        if email.is_empty() || password.is_empty() {
            return Err(Error::InvalidInput(
                "email and password must not be empty".to_owned(),
            ));
        }
        let request: ApiRequest = PreloginRequest::new(email).into();
        let value = self.transport.execute(&request, None, &[], cancel).await?;
        let prelogin: PreloginResponse = parse_response(value, "invalid prelogin response")?;

        let (password_key, login_hash) = match prelogin.version {
            1 => {
                let key = Zeroizing::new(prepare_key_v1(password));
                let login_hash = generate_hash_v1(email, &key);
                (*key, login_hash)
            }
            2 => {
                let salt = prelogin
                    .salt
                    .as_deref()
                    .filter(|salt| !salt.is_empty())
                    .ok_or_else(|| {
                        Error::Unsupported("account version 2 requires a salt".to_owned())
                    })?;
                let salt_bytes = base64_decode(salt)?;
                if salt_bytes.is_empty() {
                    return Err(Error::Unsupported(
                        "account version 2 requires a salt".to_owned(),
                    ));
                }
                let derived = Zeroizing::new(derive_key_v2(password, &salt_bytes)?);
                let mut key = [0u8; 16];
                key.copy_from_slice(&derived[..16]);
                let login_hash = base64_url_encode(&derived[16..32]);
                (key, login_hash)
            }
            version => {
                return Err(Error::Unsupported(format!("account version {version}")));
            }
        };

        Ok(AuthInfos::new(
            email,
            login_hash,
            password_key,
            normalize_mfa(mfa_code),
        ))
    }

    /// Derives reusable authentication information from credentials.
    ///
    /// Performs a `us0` prelogin request and selects password derivation v2
    /// when the account reports version 2 with a non-empty salt, or v1 for
    /// version 1. Other versions return [`Error::Unsupported`].
    pub async fn auth_infos(
        &self,
        email: &str,
        password: &str,
        mfa_code: Option<&str>,
        cancel: &CancellationToken,
    ) -> Result<AuthInfos, Error> {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        self.derive_auth_infos(email, password, mfa_code, cancel)
            .await
    }

    async fn perform_login(
        &self,
        auth_infos: &AuthInfos,
        cancel: &CancellationToken,
    ) -> Result<LogonSessionToken, Error> {
        if auth_infos.email().is_empty() || auth_infos.login_hash().is_empty() {
            return Err(Error::InvalidInput(
                "email and login hash must not be empty".to_owned(),
            ));
        }
        let mut login_request = LoginRequest::new(auth_infos.email(), auth_infos.login_hash());
        if let Some(code) = auth_infos.mfa_code() {
            login_request = login_request.with_mfa(code);
        }
        let request: ApiRequest = login_request.into();
        let value = self.transport.execute(&request, None, &[], cancel).await?;
        let response: LoginResponse = parse_response(value, "invalid login response")?;

        let encrypted_master_key = base64_decode(&response.master_key)?;
        let mut decrypted_master_key =
            decrypt_key(&encrypted_master_key, auth_infos.password_key())?;
        let master_key_result: Result<[u8; 16], Error> =
            match decrypted_master_key.as_slice().try_into() {
                Ok(key) => Ok(key),
                Err(_) => Err(Error::Crypto("invalid master key length".to_owned())),
            };
        decrypted_master_key.zeroize();
        let master_key = Zeroizing::new(master_key_result?);

        let encrypted_private_key = base64_decode(&response.private_key)?;
        let rsa = RsaPrivateKey::parse(&encrypted_private_key, &master_key[..])?;

        let encrypted_session_id = base64_decode(&response.session_id)?;
        let mut session_id = rsa.decrypt_session_id(&encrypted_session_id)?;
        if session_id.is_empty() {
            return Err(Error::UnexpectedResponse(
                "invalid login response".to_owned(),
            ));
        }

        {
            let mut state = self.session_lock();
            if state.is_logged_in() {
                session_id.zeroize();
                return Err(Error::AlreadyLoggedIn);
            }
            state.session_id = Some(session_id.clone());
            state.master_key = Some(*master_key);
            state.authenticated = true;
        }
        Ok(LogonSessionToken::new(session_id, *master_key))
    }

    /// Logs in with previously derived authentication information.
    ///
    /// Sends `us` with the login hash and optional MFA code, decrypts the
    /// master key, RSA private key and session id, and commits the session
    /// only after the complete response has been validated.
    pub async fn login_with_auth(
        &self,
        auth_infos: &AuthInfos,
        cancel: &CancellationToken,
    ) -> Result<LogonSessionToken, Error> {
        let _guard = self.acquire_lifecycle(cancel).await?;
        if self.is_logged_in() {
            return Err(Error::AlreadyLoggedIn);
        }
        self.perform_login(auth_infos, cancel).await
    }

    /// Logs in with email and password.
    pub async fn login(
        &self,
        email: &str,
        password: &str,
        cancel: &CancellationToken,
    ) -> Result<LogonSessionToken, Error> {
        let _guard = self.acquire_lifecycle(cancel).await?;
        if self.is_logged_in() {
            return Err(Error::AlreadyLoggedIn);
        }
        if email.is_empty() || password.is_empty() {
            return Err(Error::InvalidInput(
                "email and password must not be empty".to_owned(),
            ));
        }
        let auth_infos = self
            .derive_auth_infos(email, password, None, cancel)
            .await?;
        self.perform_login(&auth_infos, cancel).await
    }

    /// Logs in with email, password and a one-time MFA code.
    pub async fn login_with_mfa(
        &self,
        email: &str,
        password: &str,
        mfa_code: &str,
        cancel: &CancellationToken,
    ) -> Result<LogonSessionToken, Error> {
        let _guard = self.acquire_lifecycle(cancel).await?;
        if self.is_logged_in() {
            return Err(Error::AlreadyLoggedIn);
        }
        if email.is_empty() || password.is_empty() {
            return Err(Error::InvalidInput(
                "email and password must not be empty".to_owned(),
            ));
        }
        let auth_infos = self
            .derive_auth_infos(email, password, Some(mfa_code), cancel)
            .await?;
        self.perform_login(&auth_infos, cancel).await
    }

    /// Restores an authenticated session from a token without network I/O.
    pub fn login_with_token(&self, token: &LogonSessionToken) -> Result<(), Error> {
        if token.session_id().is_empty() {
            return Err(Error::InvalidInput(
                "session id must not be empty".to_owned(),
            ));
        }
        let mut state = self.session_lock();
        if state.is_logged_in() {
            return Err(Error::AlreadyLoggedIn);
        }
        state.session_id = Some(token.session_id().to_owned());
        state.master_key = Some(*token.master_key());
        state.authenticated = true;
        Ok(())
    }

    /// Logs in anonymously via `up` and `us`, marking the session anonymous.
    pub async fn login_anonymous(&self, cancel: &CancellationToken) -> Result<(), Error> {
        let _guard = self.acquire_lifecycle(cancel).await?;
        if self.is_logged_in() {
            return Err(Error::AlreadyLoggedIn);
        }

        let mut master_key = Zeroizing::new([0u8; 16]);
        let mut password_key = Zeroizing::new([0u8; 16]);
        let mut challenge = Zeroizing::new([0u8; 16]);
        let mut rng = rand::rngs::OsRng;
        rng.try_fill_bytes(&mut master_key[..])
            .map_err(|_| Error::Crypto("failed to generate random material".to_owned()))?;
        rng.try_fill_bytes(&mut password_key[..])
            .map_err(|_| Error::Crypto("failed to generate random material".to_owned()))?;
        rng.try_fill_bytes(&mut challenge[..])
            .map_err(|_| Error::Crypto("failed to generate random material".to_owned()))?;

        let encrypted_master_key = encrypt_key(&master_key[..], &password_key[..])?;
        let encrypted_challenge = encrypt_key(&challenge[..], &master_key[..])?;
        let mut ts = Vec::with_capacity(32);
        ts.extend_from_slice(&challenge[..]);
        ts.extend_from_slice(&encrypted_challenge);
        let ts_encoded = base64_url_encode(&ts);
        ts.zeroize();

        let request: ApiRequest =
            AnonymousLoginRequest::new(base64_url_encode(&encrypted_master_key), ts_encoded).into();
        let value = self.transport.execute(&request, None, &[], cancel).await?;
        let user_handle = match value {
            Value::String(handle) if !handle.is_empty() => handle,
            _ => {
                return Err(Error::UnexpectedResponse(
                    "invalid anonymous login response".to_owned(),
                ))
            }
        };

        let request: ApiRequest = LoginRequest::anonymous(user_handle).into();
        let value = self.transport.execute(&request, None, &[], cancel).await?;
        let response: TemporarySessionResponse =
            parse_response(value, "invalid temporary session response")?;
        let mut tsid = response.temporary_session_id;
        if tsid.is_empty() {
            return Err(Error::UnexpectedResponse(
                "invalid temporary session response".to_owned(),
            ));
        }

        {
            let mut state = self.session_lock();
            if state.is_logged_in() {
                tsid.zeroize();
                return Err(Error::AlreadyLoggedIn);
            }
            state.session_id = Some(tsid);
            state.master_key = Some(*master_key);
            state.authenticated = false;
        }
        Ok(())
    }

    /// Logs out and clears all session state.
    ///
    /// Authenticated sessions send `sml` before clearing state; anonymous
    /// sessions only clear local state. A failed or cancelled request leaves
    /// the local session active.
    pub async fn logout(&self, cancel: &CancellationToken) -> Result<(), Error> {
        let _guard = self.acquire_lifecycle(cancel).await?;
        let authenticated = {
            let state = self.session_lock();
            if !state.is_logged_in() {
                return Err(Error::NotLoggedIn);
            }
            state.is_authenticated()
        };
        if authenticated {
            let request: ApiRequest = LogoutRequest::new().into();
            self.execute_with_session(&request, &[], cancel).await?;
        }
        self.session_lock().clear();
        self.clear_keys_cache();
        self.clear_node_cache();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::SessionState;

    #[test]
    fn session_state_debug_redacts_secrets() {
        let mut state = SessionState::new();
        state.session_id = Some("synthetic-session-id".to_owned());
        state.master_key = Some([0x42; 16]);
        state.authenticated = true;

        assert!(state.is_logged_in());
        assert!(state.is_authenticated());
        let debug = format!("{state:?}");
        assert!(debug.contains("logged_in: true"));
        assert!(debug.contains("authenticated: true"));
        assert!(!debug.contains("synthetic-session-id"));
        assert!(!debug.contains("master_key"));
        assert!(!debug.contains("session_id"));
    }
}
