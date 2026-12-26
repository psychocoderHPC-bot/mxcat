// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Pending interactive login state and auth-metadata login selection.
//!
//! The internal device code belongs to the Matrix backend and is never placed
//! in this state, IPC results, events or logs. Device-code flows reuse the
//! transport-neutral RFC 8628 state machine from `mxcat-matrix`; browser PKCE
//! flows track the same safe prompt/expiry fields without inventing a user code.

use mxcat_matrix::identity::{
    AuthMetadata, DeviceCodeError, DeviceCodeFlow, DeviceCodePoll, DeviceCodeStatus,
    LEGACY_SSO_AVAILABLE, LoginMethod, choose_login_method,
};

use super::EngineError;
use super::backend::InstalledSession;
use crate::store::{SecretText, StoredCredentials};

const BROWSER_PKCE_POLL_MS: u64 = 1_000;
const SLOW_DOWN_INCREMENT_MS: u64 = 5_000;

/// Login method selected from validated `auth_metadata`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartupLoginChoice {
    /// OAuth device authorization (RFC 8628).
    DeviceCode,
    /// OAuth authorization code with PKCE in a browser.
    BrowserPkce,
    /// No usable login method; diagnostic is safe to display.
    Unsupported(String),
}

/// Chooses the headless login path from server auth metadata.
///
/// Device code is preferred. Browser PKCE is selected when advertised so the
/// caller can start its loopback callback flow. Legacy SSO and missing methods
/// produce a clear diagnostic instead of a silent wrong flow, password
/// scraping or token copy.
#[must_use]
pub fn choose_startup_login(metadata: &AuthMetadata) -> StartupLoginChoice {
    match choose_login_method(metadata, LEGACY_SSO_AVAILABLE) {
        LoginMethod::DeviceCode => StartupLoginChoice::DeviceCode,
        LoginMethod::OAuthBrowserPkce => StartupLoginChoice::BrowserPkce,
        LoginMethod::LegacySso => StartupLoginChoice::Unsupported(
            "homeserver advertises legacy Matrix SSO, which is unavailable in this headless build; device-code or browser PKCE login is required"
                .to_owned(),
        ),
        LoginMethod::Unsupported { diagnostic } => StartupLoginChoice::Unsupported(diagnostic),
    }
}

enum PendingLoginKind {
    DeviceCode(DeviceCodeFlow),
    BrowserPkce {
        verification_uri: String,
        interval_ms: u64,
        expires_at_ms: u64,
        next_poll_at_ms: u64,
        status: DeviceCodeStatus,
    },
}

/// Coherent prior credentials and optional live backend session captured
/// before a re-login attempt so a rejected candidate cannot destroy the prior
/// session.
#[derive(Clone)]
pub struct PriorLoginSession {
    /// Stored credentials that were live or persisted before the re-login
    /// attempt.
    pub credentials: StoredCredentials,
    /// Exact backend session installed for those credentials, when one was
    /// attached.
    pub session: Option<InstalledSession>,
    /// Whether the runtime already held these credentials in memory before the
    /// re-login attempt.
    pub(crate) had_auth_credentials: bool,
    /// Whether a persistent account binding existed before the re-login
    /// attempt.
    pub(crate) had_account_binding: bool,
}

/// One pending interactive login flow held by the daemon.
pub struct PendingLogin {
    /// Opaque flow identifier used by poll/cancel requests.
    pub id: String,
    /// Requested Matrix user identifier.
    pub user: String,
    /// Safe login method label.
    pub method: String,
    /// Approved/resolved homeserver base URL when known.
    pub homeserver: Option<String>,
    /// Device identifier expected from the authorization response.
    pub expected_device: Option<String>,
    /// Initial safe flow state label.
    pub state: String,
    /// Whether a previously bound/live session existed when this login flow
    /// started and must be left intact if only this new attempt fails.
    pub preserve_existing_session: bool,
    /// Daemon connection that started this pending flow, if any. The flow is
    /// cancelled on disconnect so an unacknowledged start cannot linger.
    pub owner_connection_id: Option<u64>,
    /// Coherent prior credentials/session to preserve if only the new login
    /// candidate is rejected.
    pub prior_session: Option<PriorLoginSession>,
    /// Passphrase supplied for this login flow, retained only while pending so
    /// a rejected candidate can reattach the prior encrypted session.
    pub restore_passphrase: Option<SecretText>,
    kind: PendingLoginKind,
}

impl PendingLogin {
    /// Builds a pending device-code flow from safe backend prompt fields.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        user: String,
        homeserver: Option<String>,
        expected_device: Option<String>,
        state: String,
        verification_uri: String,
        verification_uri_complete: Option<String>,
        user_code: String,
        interval_ms: Option<u64>,
        expires_in_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<Self, EngineError> {
        // The flow only uses this placeholder for its redacted internal
        // secret field; the real device code remains inside the backend.
        let flow = DeviceCodeFlow::new(
            verification_uri,
            verification_uri_complete,
            user_code,
            format!("internal-{id}"),
            expires_in_ms.unwrap_or(600_000),
            interval_ms,
            now_ms,
        )
        .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
        Ok(Self {
            id,
            user,
            method: "device_code".to_owned(),
            homeserver,
            expected_device,
            state,
            preserve_existing_session: false,
            owner_connection_id: None,
            prior_session: None,
            restore_passphrase: None,
            kind: PendingLoginKind::DeviceCode(flow),
        })
    }

    /// Builds a pending browser PKCE flow with no user code.
    #[allow(clippy::too_many_arguments)]
    pub fn new_browser_pkce(
        id: String,
        user: String,
        homeserver: Option<String>,
        expected_device: Option<String>,
        state: String,
        verification_uri: String,
        interval_ms: Option<u64>,
        expires_in_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<Self, EngineError> {
        if verification_uri.is_empty() {
            return Err(EngineError::InvalidRequest(
                "browser login requires a verification URL".into(),
            ));
        }
        let expires_in = expires_in_ms.unwrap_or(600_000).max(1);
        let interval = interval_ms.unwrap_or(BROWSER_PKCE_POLL_MS).max(100);
        Ok(Self {
            id,
            user,
            method: "browser_pkce".to_owned(),
            homeserver,
            expected_device,
            state,
            preserve_existing_session: false,
            owner_connection_id: None,
            prior_session: None,
            restore_passphrase: None,
            kind: PendingLoginKind::BrowserPkce {
                verification_uri,
                interval_ms: interval,
                expires_at_ms: now_ms.saturating_add(expires_in),
                next_poll_at_ms: now_ms.saturating_add(interval),
                status: DeviceCodeStatus::Pending,
            },
        })
    }

    /// Public verification URL when available.
    #[must_use]
    pub fn verification_uri(&self) -> Option<&str> {
        match &self.kind {
            PendingLoginKind::DeviceCode(flow) => Some(flow.verification_uri()),
            PendingLoginKind::BrowserPkce {
                verification_uri, ..
            } => Some(verification_uri),
        }
    }

    /// Optional complete verification URL.
    #[must_use]
    pub fn verification_uri_complete(&self) -> Option<&str> {
        match &self.kind {
            PendingLoginKind::DeviceCode(flow) => flow.verification_uri_complete(),
            PendingLoginKind::BrowserPkce { .. } => None,
        }
    }

    /// User code when this is a device-code flow.
    #[must_use]
    pub fn user_code(&self) -> Option<&str> {
        match &self.kind {
            PendingLoginKind::DeviceCode(flow) => Some(flow.user_code()),
            PendingLoginKind::BrowserPkce { .. } => None,
        }
    }

    /// Current polling interval.
    #[must_use]
    pub fn interval_ms(&self) -> u64 {
        match &self.kind {
            PendingLoginKind::DeviceCode(flow) => flow.interval_ms(),
            PendingLoginKind::BrowserPkce { interval_ms, .. } => *interval_ms,
        }
    }

    /// Expiry timestamp.
    #[must_use]
    pub fn expires_at_ms(&self) -> u64 {
        match &self.kind {
            PendingLoginKind::DeviceCode(flow) => flow.expires_at_ms(),
            PendingLoginKind::BrowserPkce { expires_at_ms, .. } => *expires_at_ms,
        }
    }

    /// Current status.
    #[must_use]
    pub fn status(&self) -> DeviceCodeStatus {
        match &self.kind {
            PendingLoginKind::DeviceCode(flow) => flow.status(),
            PendingLoginKind::BrowserPkce { status, .. } => *status,
        }
    }

    /// Current flow status label.
    #[must_use]
    pub fn status_label(&self) -> &'static str {
        match &self.kind {
            PendingLoginKind::DeviceCode(flow) => match flow.status() {
                DeviceCodeStatus::Pending => "device_code_pending",
                DeviceCodeStatus::Complete => "complete",
                DeviceCodeStatus::Denied => "denied",
                DeviceCodeStatus::Expired => "expired",
                DeviceCodeStatus::Cancelled => "cancelled",
            },
            PendingLoginKind::BrowserPkce { status, .. } => match status {
                DeviceCodeStatus::Pending => "browser_pkce_pending",
                DeviceCodeStatus::Complete => "complete",
                DeviceCodeStatus::Denied => "denied",
                DeviceCodeStatus::Expired => "expired",
                DeviceCodeStatus::Cancelled => "cancelled",
            },
        }
    }

    /// Returns what to do at `now_ms`, enforcing expiry and polling interval.
    pub fn next_action(&mut self, now_ms: u64) -> mxcat_matrix::identity::DeviceCodeAction {
        match &mut self.kind {
            PendingLoginKind::DeviceCode(flow) => flow.next_action(now_ms),
            PendingLoginKind::BrowserPkce {
                expires_at_ms,
                next_poll_at_ms,
                status,
                ..
            } => {
                if *status != DeviceCodeStatus::Pending {
                    return mxcat_matrix::identity::DeviceCodeAction::Terminal(*status);
                }
                if now_ms >= *expires_at_ms {
                    *status = DeviceCodeStatus::Expired;
                    return mxcat_matrix::identity::DeviceCodeAction::Terminal(
                        DeviceCodeStatus::Expired,
                    );
                }
                if now_ms < *next_poll_at_ms {
                    return mxcat_matrix::identity::DeviceCodeAction::WaitUntil(
                        (*next_poll_at_ms).min(*expires_at_ms),
                    );
                }
                mxcat_matrix::identity::DeviceCodeAction::PollNow
            }
        }
    }

    /// Applies one poll result at `now_ms`.
    pub fn on_poll_response(
        &mut self,
        now_ms: u64,
        response: DeviceCodePoll,
    ) -> Result<(), DeviceCodeError> {
        match &mut self.kind {
            PendingLoginKind::DeviceCode(flow) => flow.on_poll_response(now_ms, response),
            PendingLoginKind::BrowserPkce {
                interval_ms,
                expires_at_ms,
                next_poll_at_ms,
                status,
                ..
            } => {
                if *status != DeviceCodeStatus::Pending {
                    return Err(match *status {
                        DeviceCodeStatus::Expired => DeviceCodeError::Expired,
                        DeviceCodeStatus::Cancelled => DeviceCodeError::Cancelled,
                        _ => DeviceCodeError::Terminal,
                    });
                }
                if now_ms >= *expires_at_ms {
                    *status = DeviceCodeStatus::Expired;
                    return Err(DeviceCodeError::Expired);
                }
                match response {
                    DeviceCodePoll::AuthorizationPending => {
                        *next_poll_at_ms = now_ms.saturating_add(*interval_ms);
                        Ok(())
                    }
                    DeviceCodePoll::SlowDown => {
                        *interval_ms = interval_ms.saturating_add(SLOW_DOWN_INCREMENT_MS);
                        *next_poll_at_ms = now_ms.saturating_add(*interval_ms);
                        Ok(())
                    }
                    DeviceCodePoll::AccessDenied => {
                        *status = DeviceCodeStatus::Denied;
                        Ok(())
                    }
                    DeviceCodePoll::ExpiredToken => {
                        *status = DeviceCodeStatus::Expired;
                        Ok(())
                    }
                    DeviceCodePoll::Success => {
                        *status = DeviceCodeStatus::Complete;
                        Ok(())
                    }
                }
            }
        }
    }

    /// Cancels the flow, translating terminal states to errors.
    pub fn cancel(&mut self) -> Result<(), EngineError> {
        match &mut self.kind {
            PendingLoginKind::DeviceCode(flow) => flow.cancel().map_err(map_device_code_error),
            PendingLoginKind::BrowserPkce { status, .. } => {
                if *status != DeviceCodeStatus::Pending {
                    return Err(match *status {
                        DeviceCodeStatus::Expired => {
                            EngineError::LoginExpired("login flow expired".into())
                        }
                        DeviceCodeStatus::Cancelled => {
                            EngineError::LoginCancelled("login flow was cancelled".into())
                        }
                        _ => EngineError::LoginDenied("login flow already finished".into()),
                    });
                }
                *status = DeviceCodeStatus::Cancelled;
                Ok(())
            }
        }
    }
}

/// Translate RFC 8628 scheduler errors into stable engine errors.
pub fn map_device_code_error(error: DeviceCodeError) -> EngineError {
    match error {
        DeviceCodeError::Expired => EngineError::LoginExpired("device code expired".into()),
        DeviceCodeError::Cancelled => {
            EngineError::LoginCancelled("device-code login was cancelled".into())
        }
        DeviceCodeError::Terminal => {
            EngineError::LoginDenied("device-code login already reached a terminal state".into())
        }
        DeviceCodeError::InvalidPrompt => EngineError::InvalidRequest(
            "device-code login prompt contains invalid control characters".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE_CODE_METADATA: &str = r#"{
        "issuer":"https://auth.example.org",
        "authorization_endpoint":"https://auth.example.org/auth",
        "token_endpoint":"https://auth.example.org/token",
        "device_authorization_endpoint":"https://auth.example.org/device",
        "grant_types_supported":["authorization_code","urn:ietf:params:oauth:grant-type:device_code"],
        "code_challenge_methods_supported":["S256"]
    }"#;

    #[test]
    fn mock_auth_metadata_prefers_device_code_and_selects_browser_pkce() {
        let metadata = AuthMetadata::parse(DEVICE_CODE_METADATA).unwrap();
        assert_eq!(
            choose_startup_login(&metadata),
            StartupLoginChoice::DeviceCode
        );

        let pkce_only =
            DEVICE_CODE_METADATA.replace(",\"urn:ietf:params:oauth:grant-type:device_code\"", "");
        let metadata = AuthMetadata::parse(&pkce_only).unwrap();
        assert_eq!(
            choose_startup_login(&metadata),
            StartupLoginChoice::BrowserPkce
        );

        let no_device_endpoint = DEVICE_CODE_METADATA.replace(
            "\"device_authorization_endpoint\":\"https://auth.example.org/device\",",
            "",
        );
        let metadata = AuthMetadata::parse(&no_device_endpoint).unwrap();
        assert_eq!(
            choose_startup_login(&metadata),
            StartupLoginChoice::BrowserPkce
        );
    }

    #[test]
    fn mock_auth_metadata_unsupported_returns_clear_diagnostic() {
        let metadata = AuthMetadata::parse("{}").unwrap();
        match choose_startup_login(&metadata) {
            StartupLoginChoice::Unsupported(diagnostic) => {
                assert!(diagnostic.contains("device-code"));
                assert!(diagnostic.contains("PKCE"));
                assert!(!diagnostic.to_lowercase().contains("password"));
            }
            other => panic!("expected unsupported, got {other:?}"),
        }
        let legacy_only = r#"{
            "issuer":"https://auth.example.org",
            "authorization_endpoint":"https://auth.example.org/auth",
            "token_endpoint":"https://auth.example.org/token",
            "grant_types_supported":["authorization_code"]
        }"#;
        let metadata = AuthMetadata::parse(legacy_only).unwrap();
        assert!(matches!(
            choose_startup_login(&metadata),
            StartupLoginChoice::Unsupported(_)
        ));
    }

    #[test]
    fn browser_pkce_pending_state_enforces_interval_expiry_and_cancel() {
        let mut pending = PendingLogin::new_browser_pkce(
            "login-1".into(),
            "@alice:example.org".into(),
            Some("https://matrix.example.org".into()),
            None,
            "browser_pkce_pending".into(),
            "https://auth.example.org/auth?state=opaque".into(),
            Some(1_000),
            Some(5_000),
            1_000,
        )
        .unwrap();
        assert_eq!(pending.method, "browser_pkce");
        assert_eq!(pending.user_code(), None);
        assert_eq!(
            pending.verification_uri(),
            Some("https://auth.example.org/auth?state=opaque")
        );
        assert_eq!(pending.status_label(), "browser_pkce_pending");
        assert_eq!(
            pending.next_action(1_000),
            mxcat_matrix::identity::DeviceCodeAction::WaitUntil(2_000)
        );
        assert_eq!(
            pending.next_action(2_000),
            mxcat_matrix::identity::DeviceCodeAction::PollNow
        );
        pending
            .on_poll_response(2_000, DeviceCodePoll::AuthorizationPending)
            .unwrap();
        assert_eq!(pending.status_label(), "browser_pkce_pending");
        assert_eq!(
            pending.next_action(2_500),
            mxcat_matrix::identity::DeviceCodeAction::WaitUntil(3_000)
        );
        pending.cancel().unwrap();
        assert_eq!(pending.status_label(), "cancelled");

        let mut expiring = PendingLogin::new_browser_pkce(
            "login-2".into(),
            "@alice:example.org".into(),
            None,
            None,
            "browser_pkce_pending".into(),
            "https://auth.example.org/auth".into(),
            Some(1_000),
            Some(1_000),
            0,
        )
        .unwrap();
        assert_eq!(
            expiring.next_action(1_000),
            mxcat_matrix::identity::DeviceCodeAction::Terminal(DeviceCodeStatus::Expired)
        );
        assert_eq!(expiring.status_label(), "expired");

        let mut clamped = PendingLogin::new_browser_pkce(
            "login-3".into(),
            "@alice:example.org".into(),
            None,
            None,
            "browser_pkce_pending".into(),
            "https://auth.example.org/auth".into(),
            Some(5_000),
            Some(1_000),
            0,
        )
        .unwrap();
        assert_eq!(
            clamped.next_action(0),
            mxcat_matrix::identity::DeviceCodeAction::WaitUntil(1_000)
        );
        assert_eq!(
            clamped.next_action(1_000),
            mxcat_matrix::identity::DeviceCodeAction::Terminal(DeviceCodeStatus::Expired)
        );
    }
}
