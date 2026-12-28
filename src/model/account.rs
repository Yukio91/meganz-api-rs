//! Account quota and session history model types.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::ops::{BitOr, BitOrAssign};

use zeroize::Zeroize;

/// Storage usage metrics for one node subtree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageMetrics {
    bytes: i64,
    files: i64,
    folders: i64,
}

impl StorageMetrics {
    /// Creates storage metrics from byte, file and folder counts.
    pub fn new(bytes: i64, files: i64, folders: i64) -> Self {
        Self {
            bytes,
            files,
            folders,
        }
    }

    /// Returns the used bytes.
    pub fn bytes(&self) -> i64 {
        self.bytes
    }

    /// Returns the number of files.
    pub fn files(&self) -> i64 {
        self.files
    }

    /// Returns the number of folders.
    pub fn folders(&self) -> i64 {
        self.folders
    }
}

/// Account quota information and per-node storage metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    total_quota: i64,
    used_quota: i64,
    metrics: BTreeMap<String, StorageMetrics>,
}

impl AccountInfo {
    /// Creates account information from quotas and per-node metrics.
    pub fn new(
        total_quota: i64,
        used_quota: i64,
        metrics: BTreeMap<String, StorageMetrics>,
    ) -> Self {
        Self {
            total_quota,
            used_quota,
            metrics,
        }
    }

    /// Returns the total storage quota in bytes.
    pub fn total_quota(&self) -> i64 {
        self.total_quota
    }

    /// Returns the used storage quota in bytes.
    pub fn used_quota(&self) -> i64 {
        self.used_quota
    }

    /// Returns per-node storage metrics keyed by node id.
    pub fn metrics(&self) -> &BTreeMap<String, StorageMetrics> {
        &self.metrics
    }
}

/// Status flags for one entry of the account session history.
///
/// A row sets [`SessionStatus::CURRENT`] when its current flag is `1` and
/// [`SessionStatus::ACTIVE`] when its active flag is `1`. When neither flag
/// is set the entry is marked [`SessionStatus::EXPIRED`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionStatus(u8);

impl SessionStatus {
    /// The session is the one used by the current client.
    pub const CURRENT: Self = Self(1);
    /// The session has been active recently.
    pub const ACTIVE: Self = Self(2);
    /// The session is neither current nor active.
    pub const EXPIRED: Self = Self(4);

    pub(crate) fn from_flags(current: bool, active: bool) -> Self {
        let mut status = Self(0);
        if current {
            status |= Self::CURRENT;
        }
        if active {
            status |= Self::ACTIVE;
        }
        if status.0 == 0 {
            status = Self::EXPIRED;
        }
        status
    }

    /// Returns the raw flag bits.
    pub fn bits(self) -> u8 {
        self.0
    }

    /// Returns whether all flags in `flag` are set.
    pub fn contains(self, flag: Self) -> bool {
        self.0 & flag.0 == flag.0
    }

    /// Returns whether [`SessionStatus::CURRENT`] is set.
    pub fn is_current(self) -> bool {
        self.contains(Self::CURRENT)
    }

    /// Returns whether [`SessionStatus::ACTIVE`] is set.
    pub fn is_active(self) -> bool {
        self.contains(Self::ACTIVE)
    }

    /// Returns whether [`SessionStatus::EXPIRED`] is set.
    pub fn is_expired(self) -> bool {
        self.contains(Self::EXPIRED)
    }
}

impl BitOr for SessionStatus {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for SessionStatus {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// One entry from the account session history.
///
/// The session id is secret material: it is redacted in [`fmt::Debug`] output,
/// zeroized on drop, and its accessor should not be logged or embedded in
/// error messages.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionInfo {
    login_time: i64,
    last_seen: i64,
    client: String,
    ip: IpAddr,
    country: String,
    status: SessionStatus,
    session_id: String,
}

impl SessionInfo {
    /// Creates a session history entry from parsed row values.
    pub fn new(
        login_time: i64,
        last_seen: i64,
        client: impl Into<String>,
        ip: IpAddr,
        country: impl Into<String>,
        status: SessionStatus,
        session_id: impl Into<String>,
    ) -> Self {
        Self {
            login_time,
            last_seen,
            client: client.into(),
            ip,
            country: country.into(),
            status,
            session_id: session_id.into(),
        }
    }

    /// Returns the login time as Unix seconds.
    pub fn login_time(&self) -> i64 {
        self.login_time
    }

    /// Returns the last seen time as Unix seconds.
    pub fn last_seen(&self) -> i64 {
        self.last_seen
    }

    /// Returns the client description reported by the API.
    pub fn client(&self) -> &str {
        &self.client
    }

    /// Returns the client IP address.
    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    /// Returns the country code reported by the API.
    pub fn country(&self) -> &str {
        &self.country
    }

    /// Returns the session status flags.
    pub fn status(&self) -> SessionStatus {
        self.status
    }

    /// Returns the session id.
    ///
    /// This value is secret material and must not be logged.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }
}

impl fmt::Debug for SessionInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionInfo")
            .field("login_time", &self.login_time)
            .field("last_seen", &self.last_seen)
            .field("client", &self.client)
            .field("ip", &self.ip)
            .field("country", &self.country)
            .field("status", &self.status)
            .field("session_id", &"<redacted>")
            .finish()
    }
}

impl Drop for SessionInfo {
    fn drop(&mut self) {
        self.session_id.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_info_exposes_quotas_and_metrics() {
        let nodes = BTreeMap::from([
            ("nodeA".to_owned(), StorageMetrics::new(100, 2, 1)),
            ("nodeB".to_owned(), StorageMetrics::new(50, 0, 1)),
        ]);
        let info = AccountInfo::new(1_000_000, 250_000, nodes.clone());
        assert_eq!(info.total_quota(), 1_000_000);
        assert_eq!(info.used_quota(), 250_000);
        assert_eq!(info.metrics(), &nodes);

        let metric = info.metrics()["nodeA"];
        assert_eq!(metric.bytes(), 100);
        assert_eq!(metric.files(), 2);
        assert_eq!(metric.folders(), 1);
    }

    #[test]
    fn session_status_follows_reference_flag_rules() {
        let both = SessionStatus::from_flags(true, true);
        assert_eq!(both, SessionStatus::CURRENT | SessionStatus::ACTIVE);
        assert_eq!(both.bits(), 3);
        assert!(both.contains(SessionStatus::CURRENT));
        assert!(both.contains(SessionStatus::ACTIVE));
        assert!(both.is_current());
        assert!(both.is_active());
        assert!(!both.is_expired());

        let active_only = SessionStatus::from_flags(false, true);
        assert_eq!(active_only, SessionStatus::ACTIVE);
        assert!(!active_only.is_current());
        assert!(active_only.is_active());
        assert!(!active_only.is_expired());

        let current_only = SessionStatus::from_flags(true, false);
        assert_eq!(current_only, SessionStatus::CURRENT);
        assert!(current_only.is_current());
        assert!(!current_only.is_active());

        let expired = SessionStatus::from_flags(false, false);
        assert_eq!(expired, SessionStatus::EXPIRED);
        assert!(!expired.is_current());
        assert!(!expired.is_active());
        assert!(expired.is_expired());
        assert_eq!(expired.bits(), 4);
    }

    #[test]
    fn session_info_getters_and_debug_redacts_session_id() {
        let synthetic_sid = "synthetic-history-record-secret";
        let ip: IpAddr = "192.0.2.10".parse().expect("synthetic IP");
        let status = SessionStatus::CURRENT | SessionStatus::ACTIVE;
        let info = SessionInfo::new(
            1_700_000_000,
            1_700_000_100,
            "client-a",
            ip,
            "US",
            status,
            synthetic_sid,
        );

        assert_eq!(info.login_time(), 1_700_000_000);
        assert_eq!(info.last_seen(), 1_700_000_100);
        assert_eq!(info.client(), "client-a");
        assert_eq!(info.ip(), ip);
        assert_eq!(info.country(), "US");
        assert_eq!(info.status(), status);
        assert_eq!(info.session_id(), synthetic_sid);

        let debug = format!("{info:?}");
        assert!(debug.contains("client-a"));
        assert!(debug.contains("192.0.2.10"));
        assert!(debug.contains("session_id: \"<redacted>\""));
        assert!(!debug.contains(synthetic_sid));
    }
}
