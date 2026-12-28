//! Account information and session history queries.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::error::Error;
use crate::model::{AccountInfo, SessionInfo, SessionStatus, StorageMetrics};
use crate::protocol::{
    AccountInformationRequest, AccountInformationResponse, ApiRequest, SessionHistoryRequest,
    SessionHistoryResponse,
};

use super::MegaClient;

fn parse_response<T: DeserializeOwned>(value: Value, context: &'static str) -> Result<T, Error> {
    serde_json::from_value(value).map_err(|_| Error::UnexpectedResponse(context.to_owned()))
}

impl MegaClient {
    /// Fetches account quota and per-node storage metrics with `uq`.
    ///
    /// Requires an active session and returns [`Error::NotLoggedIn`] before
    /// any request when logged out. Malformed responses return
    /// [`Error::UnexpectedResponse`] without echoing the raw payload.
    pub async fn account_info(&self, cancel: &CancellationToken) -> Result<AccountInfo, Error> {
        let request: ApiRequest = AccountInformationRequest::new().into();
        let value = self.execute_with_session(&request, &[], cancel).await?;
        let response: AccountInformationResponse =
            parse_response(value, "invalid account info response")?;
        let metrics: BTreeMap<String, StorageMetrics> = response
            .storage_metrics
            .into_iter()
            .map(|(node_id, [bytes, files, folders])| {
                (node_id, StorageMetrics::new(bytes, files, folders))
            })
            .collect();
        Ok(AccountInfo::new(
            response.total_quota,
            response.used_quota,
            metrics,
        ))
    }

    /// Fetches account session history with `usl` and `x:1`.
    ///
    /// Requires an active session and returns [`Error::NotLoggedIn`] before
    /// any request when logged out. Each row becomes a [`SessionInfo`] with
    /// [`SessionStatus`] flags; malformed rows or invalid IP addresses return
    /// [`Error::UnexpectedResponse`] without echoing row contents.
    pub async fn session_history(
        &self,
        cancel: &CancellationToken,
    ) -> Result<Vec<SessionInfo>, Error> {
        let request: ApiRequest = SessionHistoryRequest::new().into();
        let value = self.execute_with_session(&request, &[], cancel).await?;
        let response: SessionHistoryResponse =
            parse_response(value, "invalid session history response")?;
        let mut sessions = Vec::with_capacity(response.rows.len());
        for row in response.rows {
            let ip: IpAddr = row.ip.parse().map_err(|_| {
                Error::UnexpectedResponse("invalid session history response".to_owned())
            })?;
            let status = SessionStatus::from_flags(row.current == 1, row.active == 1);
            sessions.push(SessionInfo::new(
                row.login_time,
                row.last_seen,
                row.client,
                ip,
                row.country,
                status,
                row.session_id,
            ));
        }
        Ok(sessions)
    }
}
