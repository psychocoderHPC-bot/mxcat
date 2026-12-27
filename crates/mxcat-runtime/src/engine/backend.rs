// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Narrow Matrix/signaling backend boundary and the production SDK adapter.
//!
//! The engine depends only on this boundary. Tests inject an in-memory
//! loopback backend implementing the same authenticated message semantics.
//! The production adapter is compiled with the `matrix-sdk` feature and uses
//! the pinned `mxcat-matrix` SDK path; it never falls back to plaintext or
//! rooms.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use mxcat_matrix::identity::{DeviceDisplayName, ResolvedHomeserver, ServerName};
use mxcat_protocol::{EnrollmentKind, EnrollmentMessage, Message};

use super::EngineError;
use crate::store::{ApprovalState, SecretText, StoredCredentials};

/// Boxed backend future.
pub type BackendFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, EngineError>> + Send + 'a>>;

/// Boxed credential refresh future used by live-session auth recovery.
pub type AuthRefreshFuture =
    Pin<Box<dyn Future<Output = Result<(), EngineError>> + Send + 'static>>;

/// Callback that invokes the engine's single-owner OAuth refresh and
/// persistence path when the live SDK observes authentication rejection.
pub type AuthRefreshCallback = Arc<dyn Fn() -> AuthRefreshFuture + Send + Sync>;

/// Boxed result future for session restore, whose failure may still carry
/// credentials rotated by a successful OAuth refresh.
pub type RestoreFuture<'a> =
    Pin<Box<dyn Future<Output = Result<RestoreOutcome, RestoreFailure>> + Send + 'a>>;

/// Session restore failure that keeps rotated credentials available to the
/// caller for atomic persistence even though the session was not attached.
#[derive(Debug)]
pub struct RestoreFailure {
    /// Underlying restore failure.
    pub error: EngineError,
    /// Credentials rotated by a successful refresh before a later step failed.
    pub refreshed_credentials: Option<StoredCredentials>,
}

impl From<EngineError> for RestoreFailure {
    fn from(error: EngineError) -> Self {
        Self {
            error,
            refreshed_credentials: None,
        }
    }
}

/// One directory device reported by the trusted Matrix backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryDevice {
    /// Matrix device identifier.
    pub device_id: String,
    /// Optional display label.
    pub label: Option<String>,
    /// Full device key used for pinned verification.
    pub key: Option<String>,
    /// Whether Matrix verification succeeded for this key.
    pub verified: bool,
    /// Whether the current key is cross-signed by the account owner. This can
    /// be true before our own identity is trusted and only permits starting
    /// SAS verification; it never satisfies trust or approval checks.
    pub cross_signed_by_owner: bool,
}

/// Own installation identity reported by the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnIdentity {
    /// Matrix user identifier.
    pub user_id: String,
    /// Local Matrix device identifier.
    pub device_id: String,
    /// Local device key when the backend can attest it.
    pub device_key: Option<String>,
}

impl OwnIdentity {
    /// Whether two identities name the same Matrix account and device.
    #[must_use]
    pub fn same_account_device(&self, other: &Self) -> bool {
        self.user_id == other.user_id && self.device_id == other.device_id
    }
}

/// Monotonic generation assigned to one backend live-session installation.
///
/// Engine cleanup uses the generation together with the account/device identity
/// so a stale logout or rejected speculative restore never tears down a newer
/// session, including a same-device re-login or refresh.
pub type SessionGeneration = u64;

/// One exact backend live-session installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledSession {
    /// Account and device identity of the installed session.
    pub identity: OwnIdentity,
    /// Unique per-install generation; bumped on every live-session install.
    pub generation: SessionGeneration,
}

impl InstalledSession {
    /// Whether this binding names the same account, device and install
    /// generation as `other`.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        self.generation == other.generation && self.identity.same_account_device(&other.identity)
    }
}

/// Input for starting one explicit Matrix login flow.
#[derive(Clone)]
pub struct LoginStartRequest {
    /// Full Matrix user identifier.
    pub user: String,
    /// Optional validated and normalized HTTPS homeserver base URL override.
    pub homeserver: Option<String>,
    /// Optional profile store passphrase used by the SDK adapter (never logged).
    pub passphrase: Option<SecretText>,
    /// Private profile state directory for the encrypted SDK session store.
    pub state_dir: Option<PathBuf>,
    /// Optional validated Matrix device display name set after login confirms
    /// the new device; `None` leaves the server-assigned name unchanged.
    pub device_name: Option<DeviceDisplayName>,
    /// Opaque runtime login flow identifier bound to this backend attempt so
    /// a stale poll cannot consume or log out a replacement flow.
    pub flow_id: String,
    /// Current wall time in milliseconds.
    pub now_ms: u64,
}

impl std::fmt::Debug for LoginStartRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginStartRequest")
            .field("user", &self.user)
            .field("homeserver", &self.homeserver)
            .field("passphrase", &self.passphrase)
            .field("state_dir", &self.state_dir)
            .field("device_name", &self.device_name)
            .field("flow_id", &self.flow_id)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

/// Result of starting a login flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginStart {
    /// Safe state label for IPC output.
    pub state: String,
    /// Safe login method label (`device_code` or `browser_pkce`).
    pub method: String,
    /// Credentials if the backend completed login synchronously.
    pub credentials: Option<StoredCredentials>,
    /// User-safe verification URL when the backend has one.
    pub verification_uri: Option<String>,
    /// Optional complete user-safe verification URL.
    pub verification_uri_complete: Option<String>,
    /// User-safe verification code when the backend has one.
    pub user_code: Option<String>,
    /// Polling interval recommended by the authorization server.
    pub interval_ms: Option<u64>,
    /// Lifetime of the user code in milliseconds.
    pub expires_in_ms: Option<u64>,
    /// Device identifier reserved by the device authorization request.
    pub expected_device: Option<String>,
    /// Resolved/approved homeserver base URL when known.
    pub homeserver: Option<String>,
}

/// Account confirmation returned by a completed login or refresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginConfirmation {
    /// Confirmed Matrix user identifier.
    pub user_id: String,
    /// Confirmed device identifier.
    pub device_id: String,
    /// Whether the server marked the account as a guest.
    pub is_guest: bool,
}

/// Outcome of one device-code poll.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum LoginPollOutcome {
    /// Authorization is still pending.
    Pending,
    /// RFC 8628 `slow_down` response.
    SlowDown,
    /// Authorization was denied.
    AccessDenied,
    /// The device code expired.
    ExpiredToken,
    /// Login completed with confirmed identity and pending credentials.
    Success {
        /// Confirmed account and device.
        confirmation: LoginConfirmation,
        /// Credentials to persist atomically after validation.
        credentials: StoredCredentials,
        /// Exact backend live session installed for this login.
        session: InstalledSession,
    },
    /// Returned account, device or guest state did not match the request.
    AccountMismatch,
    /// Backend failure with a non-secret diagnostic.
    Failed(String),
}

/// Input for restoring an encrypted SDK session after unlock or restart.
#[derive(Clone)]
pub struct RestoreSessionRequest {
    /// Stored account/device metadata and encrypted OAuth session material.
    pub credentials: StoredCredentials,
    /// Private profile state directory for the SDK store.
    pub state_dir: Option<PathBuf>,
    /// Unlocked profile store passphrase for the SDK store (never logged).
    pub passphrase: Option<SecretText>,
    /// Current wall time in milliseconds.
    pub now_ms: u64,
}

impl std::fmt::Debug for RestoreSessionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoreSessionRequest")
            .field("credentials", &self.credentials)
            .field("state_dir", &self.state_dir)
            .field("passphrase", &self.passphrase)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

/// Outcome of restoring a backend session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    /// Restored backend session when one was attached.
    pub session: Option<InstalledSession>,
    /// Credentials rotated by restore-time OAuth refresh, to persist and
    /// install atomically under the runtime credential lock.
    pub refreshed_credentials: Option<StoredCredentials>,
}

impl RestoreOutcome {
    /// No session attached and no credentials refreshed.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            session: None,
            refreshed_credentials: None,
        }
    }
}

/// Outcome of a token refresh attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum RefreshOutcome {
    /// Refreshed and still bound to the same account and device.
    Refreshed {
        /// Confirmed account and device.
        confirmation: LoginConfirmation,
        /// Refreshed credentials to persist atomically.
        credentials: StoredCredentials,
    },
    /// OAuth refresh rotated credentials, but the follow-up whoami
    /// confirmation failed. The rotated credentials must be persisted before
    /// the failure is reported so the single-use refresh token is not lost.
    RotatedUnconfirmed {
        /// Rotated credentials to validate and persist atomically.
        credentials: StoredCredentials,
        /// Non-secret diagnostic for the confirmation failure.
        message: String,
    },
    /// Transient network/server failure; stored credentials remain usable.
    Transient {
        /// Non-secret diagnostic.
        message: String,
    },
    /// Terminal revocation; local credentials must be deleted and login required.
    Terminal {
        /// Non-secret diagnostic.
        message: String,
    },
}

/// Time-bounded Matrix TURN credentials used by the runtime RTC scheduler.
///
/// Deadlines mirror `mxcat-matrix::turn::TurnLease` so refresh happens before
/// expiry and expired credentials are rejected before any future allocation.
#[derive(Clone)]
pub struct TurnCredentialsLease {
    /// In-memory credentials passed to the RTC adapter.
    pub credentials: mxcat_rtc::TurnCredentials,
    /// Issue timestamp in milliseconds from the injected runtime clock.
    pub issued_at_ms: u64,
    /// Expiry timestamp in milliseconds.
    pub expires_at_ms: u64,
    /// Timestamp when a refresh should be attempted before expiry.
    pub refresh_at_ms: u64,
}

impl std::fmt::Debug for TurnCredentialsLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnCredentialsLease")
            .field("credentials", &self.credentials)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("refresh_at_ms", &self.refresh_at_ms)
            .finish()
    }
}

impl TurnCredentialsLease {
    /// Builds a lease from credentials using the Matrix refresh margin.
    #[must_use]
    pub fn new(credentials: mxcat_rtc::TurnCredentials, now_ms: u64) -> Self {
        let ttl_ms = u64::try_from(credentials.ttl.as_millis()).unwrap_or(u64::MAX);
        let expires_at_ms = now_ms.saturating_add(ttl_ms);
        let margin = (ttl_ms / 4).min(mxcat_matrix::turn::TURN_REFRESH_MARGIN_MS);
        let refresh_at_ms = expires_at_ms.saturating_sub(margin);
        Self {
            credentials,
            issued_at_ms: now_ms,
            expires_at_ms,
            refresh_at_ms,
        }
    }

    /// Builds a lease from explicit deadlines (for scripted/test backends).
    #[must_use]
    pub fn from_deadlines(
        credentials: mxcat_rtc::TurnCredentials,
        issued_at_ms: u64,
        expires_at_ms: u64,
        refresh_at_ms: u64,
    ) -> Self {
        Self {
            credentials,
            issued_at_ms,
            expires_at_ms,
            refresh_at_ms,
        }
    }

    /// Whether the credentials are expired at `now_ms`.
    #[must_use]
    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }

    /// Whether a future allocation must refresh first at `now_ms`.
    #[must_use]
    pub fn needs_refresh(&self, now_ms: u64) -> bool {
        now_ms >= self.refresh_at_ms
    }

    /// Remaining validity at `now_ms`.
    #[must_use]
    pub fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.expires_at_ms.saturating_sub(now_ms)
    }
}

/// Validates an explicit homeserver base URL without any network access.
///
/// Only HTTPS URLs without credentials, query or fragment are accepted, and
/// the URL authority must belong to the Matrix server-name domain.
pub fn validate_homeserver_override(
    server: &ServerName,
    raw: &str,
) -> Result<ResolvedHomeserver, EngineError> {
    mxcat_matrix::identity::resolve_explicit_homeserver(server, raw)
        .map_err(|err| EngineError::InvalidRequest(format!("invalid homeserver URL: {err}")))
}

/// Validate the transport-origin constraints for one outgoing enrollment
/// message.
///
/// A device may send its own requester enrollment request and its own named
/// approver approval/denial. A listener may relay a remote approver's
/// [`EnrollmentKind::EnrollmentDenial`] to the named requester, so a denial
/// addressed to the requester named in the message is accepted even when the
/// transport sender is not the named approver. The recipient-side actor still
/// enforces that the transport sender is the prompt's listener and that the
/// named approver matches the prompt's approver.
pub fn validate_enrollment_send(
    own_device: &str,
    recipient_device: &str,
    message: &EnrollmentMessage,
) -> Result<(), EngineError> {
    if recipient_device == own_device {
        return Err(EngineError::AuthDenied(
            "refusing enrollment message to the local device".into(),
        ));
    }
    if message.to.as_str() != recipient_device {
        return Err(EngineError::InvalidRequest(
            "enrollment recipient does not match message target".into(),
        ));
    }
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    match message.kind {
        EnrollmentKind::EnrollmentRequest => {
            if message.requester_device.as_ref().map(|d| d.as_str()) != Some(own_device) {
                return Err(EngineError::AuthDenied(
                    "enrollment request must originate from this device".into(),
                ));
            }
        }
        EnrollmentKind::EnrollmentApproval => {
            if message.approver.as_ref().map(|d| d.as_str()) != Some(own_device) {
                return Err(EngineError::AuthDenied(
                    "enrollment decision must be sent by the named approver device".into(),
                ));
            }
        }
        EnrollmentKind::EnrollmentDenial => {
            let approver_is_own = message.approver.as_ref().map(|d| d.as_str()) == Some(own_device);
            let relayed_to_requester = message
                .requester_device
                .as_ref()
                .is_some_and(|device| device.as_str() == recipient_device)
                && message.requester_key.is_some();
            if !approver_is_own && !relayed_to_requester {
                return Err(EngineError::AuthDenied(
                    "enrollment denial must be sent by the named approver device or relayed to its named requester"
                        .into(),
                ));
            }
        }
        EnrollmentKind::EnrollmentChallenge => {
            let requester = message
                .requester_device
                .as_ref()
                .map(|device| device.as_str())
                .unwrap_or("");
            let approver = message
                .approver
                .as_ref()
                .map(|device| device.as_str())
                .unwrap_or("");
            if recipient_device != requester && recipient_device != approver {
                return Err(EngineError::AuthDenied(
                    "enrollment challenge must target the requester or named approver".into(),
                ));
            }
        }
        EnrollmentKind::EnrollmentConfirmed
        | EnrollmentKind::ApproverAdd
        | EnrollmentKind::ApproverRemove => {}
    }
    Ok(())
}

/// Validate that a listener-relayed denial's named requester binding matches a
/// verified device directory entry before the message is sent.
#[cfg_attr(not(any(feature = "matrix-sdk", test)), allow(dead_code))]
fn validate_relayed_denial_requester(
    directory: &mxcat_matrix::identity::DeviceDirectory,
    recipient_device: &str,
    message: &EnrollmentMessage,
) -> Result<(), EngineError> {
    let requester_device = message
        .requester_device
        .as_ref()
        .map(|device| device.as_str())
        .ok_or_else(|| {
            EngineError::AuthDenied("relayed enrollment denial is missing its requester".into())
        })?;
    if requester_device != recipient_device {
        return Err(EngineError::AuthDenied(
            "relayed enrollment denial must be addressed to its named requester".into(),
        ));
    }
    let requester_key = message
        .requester_key
        .as_ref()
        .ok_or_else(|| {
            EngineError::AuthDenied("relayed enrollment denial is missing its requester key".into())
        })
        .and_then(|key| {
            mxcat_matrix::identity::DeviceKey::parse(key.as_str()).map_err(|_| {
                EngineError::AuthDenied("relayed enrollment denial requester key is invalid".into())
            })
        })?;
    let requester_id = mxcat_matrix::identity::DeviceId::parse(requester_device).map_err(|_| {
        EngineError::AuthDenied("relayed enrollment denial requester device is invalid".into())
    })?;
    let requester_ok = directory.get(&requester_id).is_some_and(|record| {
        !record.session_revoked
            && record.verification == mxcat_matrix::identity::VerificationState::Verified
            && record
                .key
                .as_ref()
                .is_some_and(|key| key.full_fingerprint() == requester_key.full_fingerprint())
    });
    if !requester_ok {
        return Err(EngineError::AuthDenied(
            "relayed enrollment denial requester key does not match a verified device directory entry"
                .into(),
        ));
    }
    Ok(())
}

/// Authenticated inbound protocol event.
#[derive(Debug, Clone)]
pub struct InboundProtocol {
    /// Authenticated sender device id.
    pub sender_device: String,
    /// Authenticated sender key token.
    pub sender_key: String,
    /// Full SHA-256 sender key fingerprint.
    pub sender_key_fingerprint: String,
    /// Matrix verification state for the sender key.
    pub verified: bool,
    /// Whether the sender has local approval according to the backend.
    pub approved: bool,
    /// Decoded protocol message.
    pub message: Message,
}

/// Authenticated inbound enrollment event.
#[derive(Debug, Clone)]
pub struct InboundEnrollment {
    /// Authenticated sender device id.
    pub sender_device: String,
    /// Authenticated sender key token.
    pub sender_key: String,
    /// Full SHA-256 sender key fingerprint.
    pub sender_key_fingerprint: String,
    /// Matrix verification state for the sender key.
    pub verified: bool,
    /// Decoded enrollment message.
    pub message: EnrollmentMessage,
}

/// Inbound event delivered by the backend.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum InboundEvent {
    /// Protocol-family signaling message.
    Protocol(InboundProtocol),
    /// Delegated enrollment-family message.
    Enrollment(InboundEnrollment),
    /// Matrix sync control-plane transition or trust change.
    Sync(super::sync::SyncControl),
}

/// One SAS emoji symbol exposed through the runtime boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SasEmojiPrompt {
    /// Emoji glyph.
    pub symbol: String,
    /// Human-readable description.
    pub description: String,
}

/// SAS short authentication string presented for local comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SasPrompt {
    /// Seven emoji entries when the peer supports the emoji method.
    pub emojis: Vec<SasEmojiPrompt>,
    /// Three decimal numbers.
    pub decimals: [u16; 3],
}

/// Coarse verification cancellation classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationCancelKind {
    /// Local or remote user cancellation.
    User,
    /// Verification timed out.
    Timeout,
    /// SAS symbols did not match.
    Mismatch,
    /// Method unsupported.
    Unsupported,
    /// Request denied or rejected.
    Denied,
    /// Other cancellation.
    Other,
}

/// Runtime snapshot of one SAS verification flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationSnapshot {
    /// Matrix flow identifier.
    pub verification_id: String,
    /// Target Matrix device identifier.
    pub device: String,
    /// Current verification status.
    pub status: VerificationStatus,
}

/// Phase/status of one SAS verification flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationStatus {
    /// Request sent, waiting for the other device to accept.
    Requested,
    /// Request accepted; waiting for SAS keys or confirmation.
    Accepted,
    /// SAS symbols are ready and require explicit human confirmation.
    Prompt(SasPrompt),
    /// This side confirmed; waiting for the other device.
    Confirmed,
    /// Both sides confirmed.
    Done,
    /// Flow cancelled or denied.
    Cancelled {
        /// Cancellation classification.
        kind: VerificationCancelKind,
        /// Safe reason.
        reason: String,
    },
    /// Runtime deadline elapsed.
    TimedOut,
}

/// Backend directory verification state before an explicit SAS completion mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceVerificationState {
    /// The device was present but not Matrix-verified.
    Unverified,
    /// The device was already Matrix-verified for the expected key.
    Verified,
    /// The device required fresh SAS verification after a reset.
    Reset,
}

/// Effect of marking a target device verified in the backend directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceVerificationMark {
    /// The target was already verified; the mark changed nothing.
    AlreadyVerified,
    /// The target moved to verified from the captured previous state.
    Changed {
        /// Verification state from before the mark.
        previous: DeviceVerificationState,
    },
}

/// Verification error classification preserved when crossing engine tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationFailureKind {
    /// Denied or rejected.
    Denied,
    /// Unsupported target/method.
    Unsupported,
    /// SAS mismatch / local rejection.
    Mismatch,
    /// Cancelled.
    Cancelled,
    /// Timed out.
    Timeout,
    /// Network/negotiation failure.
    Network,
    /// Backend failure.
    Backend,
    /// Target/session not found.
    NotFound,
    /// Invalid request.
    InvalidRequest,
    /// Backend session unavailable.
    Unavailable,
}

/// Cloneable verification failure used by actor messages and IPC replies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationFailure {
    /// Failure classification.
    pub kind: VerificationFailureKind,
    /// Safe message.
    pub message: String,
}

impl VerificationFailure {
    /// Convert an engine error into a cloneable verification failure.
    #[must_use]
    pub fn from_engine_error(error: &EngineError) -> Self {
        let kind = match error {
            EngineError::VerificationDenied(_) => VerificationFailureKind::Denied,
            EngineError::VerificationUnsupported(_) => VerificationFailureKind::Unsupported,
            EngineError::VerificationMismatch(_) => VerificationFailureKind::Mismatch,
            EngineError::VerificationCancelled(_) => VerificationFailureKind::Cancelled,
            EngineError::VerificationTimeout(_) => VerificationFailureKind::Timeout,
            EngineError::Network(_) | EngineError::Negotiation(_) => {
                VerificationFailureKind::Network
            }
            EngineError::NotFound(_) => VerificationFailureKind::NotFound,
            EngineError::InvalidRequest(_) => VerificationFailureKind::InvalidRequest,
            EngineError::BackendUnavailable(_) => VerificationFailureKind::Unavailable,
            _ => VerificationFailureKind::Backend,
        };
        Self {
            kind,
            message: error.to_string(),
        }
    }

    /// Reconstruct the engine error.
    #[must_use]
    pub fn into_engine_error(self) -> EngineError {
        match self.kind {
            VerificationFailureKind::Denied => EngineError::VerificationDenied(self.message),
            VerificationFailureKind::Unsupported => {
                EngineError::VerificationUnsupported(self.message)
            }
            VerificationFailureKind::Mismatch => EngineError::VerificationMismatch(self.message),
            VerificationFailureKind::Cancelled => EngineError::VerificationCancelled(self.message),
            VerificationFailureKind::Timeout => EngineError::VerificationTimeout(self.message),
            VerificationFailureKind::Network => EngineError::Network(self.message),
            VerificationFailureKind::Backend => EngineError::Backend(self.message),
            VerificationFailureKind::NotFound => EngineError::NotFound(self.message),
            VerificationFailureKind::InvalidRequest => EngineError::InvalidRequest(self.message),
            VerificationFailureKind::Unavailable => EngineError::BackendUnavailable(self.message),
        }
    }
}

/// Cloneable verification outcome crossing actor messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutcome {
    /// Current snapshot.
    Snapshot(VerificationSnapshot),
    /// Terminal failure.
    Failed(VerificationFailure),
}

impl VerificationOutcome {
    /// Convert a snapshot into an outcome.
    #[must_use]
    pub fn snapshot(snapshot: VerificationSnapshot) -> Self {
        Self::Snapshot(snapshot)
    }

    /// Convert an engine error into a failed outcome.
    #[must_use]
    pub fn from_error(error: &EngineError) -> Self {
        Self::Failed(VerificationFailure::from_engine_error(error))
    }
}

/// Matrix identity, device, approval, signaling and TURN boundary.
pub trait MatrixBackend: Send + Sync {
    /// Start a device-code login flow for one Matrix user.
    fn start_login<'a>(&'a self, request: LoginStartRequest) -> BackendFuture<'a, LoginStart>;

    /// Poll the pending device-code flow once for the exact runtime flow id.
    fn poll_login<'a>(
        &'a self,
        _now_ms: u64,
        _flow_id: &'a str,
    ) -> BackendFuture<'a, LoginPollOutcome> {
        Box::pin(async { Ok(LoginPollOutcome::Pending) })
    }

    /// Cancel and discard any pending login flow.
    fn cancel_login<'a>(&'a self) -> BackendFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Restore an encrypted live Matrix session from stored credentials.
    ///
    /// The default is used by transport-neutral test backends and returns the
    /// stored account identity without network access. Production backends
    /// attach the SDK session and fail closed when unlock material is absent.
    fn restore_session<'a>(&'a self, request: RestoreSessionRequest) -> RestoreFuture<'a> {
        Box::pin(async move {
            Ok(RestoreOutcome {
                session: Some(InstalledSession {
                    identity: OwnIdentity {
                        user_id: request.credentials.user_id,
                        device_id: request.credentials.device_id,
                        device_key: None,
                    },
                    generation: 0,
                }),
                refreshed_credentials: None,
            })
        })
    }

    /// Refresh the live session under a single owner.
    fn refresh_session<'a>(&'a self, _now_ms: u64) -> BackendFuture<'a, RefreshOutcome> {
        Box::pin(async {
            Err(EngineError::BackendUnavailable(
                "session refresh is not supported by this backend".into(),
            ))
        })
    }

    /// List own same-account devices with verification and key state.
    fn list_devices<'a>(&'a self) -> BackendFuture<'a, Vec<DirectoryDevice>>;

    /// Attempt remote Matrix logout of the current live session.
    fn logout<'a>(&'a self) -> BackendFuture<'a, ()>;

    /// Attempt remote Matrix logout only when the currently attached live
    /// session matches `expected` exactly (account/device and install
    /// generation). Returns `true` only when that exact session was logged out;
    /// returns `false` without touching a newer or different live session.
    fn logout_session<'a>(&'a self, _expected: &'a InstalledSession) -> BackendFuture<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    /// Current live-session identity and install generation, when attached.
    fn live_session(&self) -> Option<InstalledSession> {
        self.own_identity().map(|identity| InstalledSession {
            identity,
            generation: 0,
        })
    }

    /// Discard the exact speculative backend session `session` after the
    /// engine rejected its restore because credentials changed while the
    /// restore was awaiting. Implementations must bind the match to the
    /// install generation and must never tear down a different or newer live
    /// session. The default is a safe no-op for backends without session
    /// generations.
    fn discard_session<'a>(&'a self, _session: &'a InstalledSession) -> BackendFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Send one authenticated protocol message to one explicit recipient.
    fn send_protocol<'a>(&'a self, recipient: &'a str, message: Message) -> BackendFuture<'a, ()>;

    /// Send one enrollment-family message to one explicit verified recipient.
    fn send_enrollment<'a>(
        &'a self,
        recipient: &'a str,
        message: EnrollmentMessage,
    ) -> BackendFuture<'a, ()>;

    /// Receive the next authenticated inbound event.
    fn next_inbound<'a>(&'a self) -> BackendFuture<'a, Option<InboundEvent>>;

    /// Fetch in-memory Matrix TURN credentials for the current session.
    fn turn_credentials<'a>(&'a self) -> BackendFuture<'a, mxcat_rtc::TurnCredentials>;

    /// Fetch Matrix TURN credentials with lease/refresh deadlines.
    ///
    /// Test backends that only implement [`Self::turn_credentials`] inherit a
    /// lease derived from the credentials TTL and `now_ms`.
    fn turn_lease<'a>(&'a self, now_ms: u64) -> BackendFuture<'a, TurnCredentialsLease> {
        Box::pin(async move {
            let credentials = self.turn_credentials().await?;
            Ok(TurnCredentialsLease::new(credentials, now_ms))
        })
    }

    /// Synthesize local approval state into the backend's pinned directory.
    fn sync_approvals<'a>(&'a self, _approvals: &'a ApprovalState) -> BackendFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Local identity cached by the backend, when logged in.
    fn own_identity(&self) -> Option<OwnIdentity>;

    /// Explicit network probe used only by `doctor --network`.
    fn probe_network<'a>(&'a self) -> BackendFuture<'a, String> {
        Box::pin(async { Ok("network probe unavailable".to_owned()) })
    }

    /// Start SAS verification toward one existing same-account device.
    fn verification_start<'a>(
        &'a self,
        _device: String,
    ) -> BackendFuture<'a, VerificationSnapshot> {
        Box::pin(async {
            Err(EngineError::BackendUnavailable(
                "matrix verification is not supported by this backend".into(),
            ))
        })
    }

    /// Observe and advance one active verification flow without confirming.
    fn verification_poll<'a>(
        &'a self,
        _verification_id: String,
    ) -> BackendFuture<'a, VerificationSnapshot> {
        Box::pin(async {
            Err(EngineError::BackendUnavailable(
                "matrix verification is not supported by this backend".into(),
            ))
        })
    }

    /// Submit the user's explicit SAS confirmation.
    fn verification_confirm<'a>(
        &'a self,
        _verification_id: String,
    ) -> BackendFuture<'a, VerificationSnapshot> {
        Box::pin(async {
            Err(EngineError::BackendUnavailable(
                "matrix verification is not supported by this backend".into(),
            ))
        })
    }

    /// Submit a mismatch/cancel decision.
    fn verification_mismatch<'a>(
        &'a self,
        _verification_id: String,
    ) -> BackendFuture<'a, VerificationSnapshot> {
        Box::pin(async {
            Err(EngineError::BackendUnavailable(
                "matrix verification is not supported by this backend".into(),
            ))
        })
    }

    /// Cancel and discard one active verification flow.
    fn verification_cancel<'a>(&'a self, _verification_id: String) -> BackendFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Mark a target device verified after the runtime observed an explicit
    /// SAS confirmation reach terminal `Done`.
    ///
    /// `expected_key_fingerprint` is the key captured when the SAS flow
    /// started. Backends that keep a local pinned directory must refuse to
    /// mark a device verified when its current key no longer matches. Backends
    /// without a local directory inherit a no-op. The returned mark captures
    /// whether the target was already verified or which previous verification
    /// state the mark replaced so callers can roll back only that change.
    fn mark_device_verified<'a>(
        &'a self,
        _device: String,
        _expected_key_fingerprint: String,
    ) -> BackendFuture<'a, DeviceVerificationMark> {
        Box::pin(async { Ok(DeviceVerificationMark::AlreadyVerified) })
    }

    /// Restores the exact verification state captured by a mark that changed
    /// the target device. Approval, pinned key and session revocation are not
    /// modified. Backends with a local directory only restore when the current
    /// live session matches `session`, the target key still matches
    /// `expected_key_fingerprint`, and the target still holds the marked
    /// verified state; a missing, mismatched, replaced or concurrently changed
    /// target is left untouched.
    fn restore_device_verification<'a>(
        &'a self,
        _device: String,
        _previous: DeviceVerificationState,
        _expected_key_fingerprint: String,
        _session: Option<InstalledSession>,
    ) -> BackendFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Fail-closed reset of a device verification mark after a concurrent
    /// local trust change reset the target or the completion was cancelled.
    /// Backends with a local directory reset the device verification state and
    /// fail closed only when the current live session matches `session`; a
    /// missing, mismatched or replaced session is left untouched.
    fn reset_device_verification<'a>(
        &'a self,
        _device: String,
        _session: Option<InstalledSession>,
    ) -> BackendFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Install the engine-owned single-owner OAuth refresh callback used when
    /// a live sync or TURN request is rejected with authentication-required.
    fn set_auth_refresh_callback(&self, _callback: AuthRefreshCallback) {}

    /// Stop background Matrix tasks (sync, subscriptions, pending login).
    ///
    /// This is a local cancellation only; it does not revoke the Matrix
    /// session on the homeserver.
    fn shutdown<'a>(&'a self) -> BackendFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// Production backend that fails live operations cleanly when no live Matrix
/// session is attached.
pub struct ProductionMatrixBackend {
    #[cfg(feature = "matrix-sdk")]
    inner: production::ProductionInner,
}

impl Default for ProductionMatrixBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl ProductionMatrixBackend {
    /// Create a production backend without an attached live session.
    ///
    /// Live homeserver operations return `MATRIX_BACKEND_UNAVAILABLE` until a
    /// live SDK session is attached by the embedding CLI/daemon.
    pub fn new() -> Self {
        Self {
            #[cfg(feature = "matrix-sdk")]
            inner: production::ProductionInner::new(),
        }
    }

    /// Attach a live SDK session constructed with an explicit state directory
    /// and passphrase-backed secure store.
    #[cfg(feature = "matrix-sdk")]
    pub async fn connect_sdk(
        config: mxcat_matrix::sdk::SdkConfig,
        own_user: mxcat_matrix::identity::UserId,
        own_device: mxcat_matrix::identity::DeviceId,
    ) -> Result<Self, EngineError> {
        Ok(Self {
            inner: production::ProductionInner::connect_sdk(config, own_user, own_device).await?,
        })
    }

    /// Configure secure state storage used by live login and restore when a
    /// request does not carry an explicit state directory and passphrase.
    #[cfg(feature = "matrix-sdk")]
    pub fn with_login_store(mut self, state_dir: std::path::PathBuf, passphrase: String) -> Self {
        self.inner.set_login_store(state_dir, passphrase);
        self
    }
}

impl MatrixBackend for ProductionMatrixBackend {
    fn start_login<'a>(&'a self, request: LoginStartRequest) -> BackendFuture<'a, LoginStart> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.start_login(request)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = request;
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn poll_login<'a>(
        &'a self,
        now_ms: u64,
        flow_id: &'a str,
    ) -> BackendFuture<'a, LoginPollOutcome> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.poll_login_for(now_ms, flow_id)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = (now_ms, flow_id);
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn cancel_login<'a>(&'a self) -> BackendFuture<'a, ()> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.cancel_login()
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn restore_session<'a>(&'a self, request: RestoreSessionRequest) -> RestoreFuture<'a> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.restore_session(request)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = request;
            Box::pin(async {
                Err(RestoreFailure::from(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                )))
            })
        }
    }

    fn refresh_session<'a>(&'a self, now_ms: u64) -> BackendFuture<'a, RefreshOutcome> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.refresh_session(now_ms)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = now_ms;
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn list_devices<'a>(&'a self) -> BackendFuture<'a, Vec<DirectoryDevice>> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.list_devices()
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn logout<'a>(&'a self) -> BackendFuture<'a, ()> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.logout()
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn logout_session<'a>(&'a self, expected: &'a InstalledSession) -> BackendFuture<'a, bool> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.logout_session(expected)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = expected;
            Box::pin(async { Ok(false) })
        }
    }

    fn live_session(&self) -> Option<InstalledSession> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.live_session()
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            None
        }
    }

    fn discard_session<'a>(&'a self, session: &'a InstalledSession) -> BackendFuture<'a, ()> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.discard_session(session)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = session;
            Box::pin(async { Ok(()) })
        }
    }

    fn send_protocol<'a>(&'a self, recipient: &'a str, message: Message) -> BackendFuture<'a, ()> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.send_protocol(recipient, message)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = (recipient, message);
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn send_enrollment<'a>(
        &'a self,
        recipient: &'a str,
        message: EnrollmentMessage,
    ) -> BackendFuture<'a, ()> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.send_enrollment(recipient, message)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = (recipient, message);
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn next_inbound<'a>(&'a self) -> BackendFuture<'a, Option<InboundEvent>> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.next_inbound()
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn turn_credentials<'a>(&'a self) -> BackendFuture<'a, mxcat_rtc::TurnCredentials> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.turn_credentials()
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn turn_lease<'a>(&'a self, now_ms: u64) -> BackendFuture<'a, TurnCredentialsLease> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.turn_lease(now_ms)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = now_ms;
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn sync_approvals<'a>(&'a self, approvals: &'a ApprovalState) -> BackendFuture<'a, ()> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.sync_approvals(approvals)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = approvals;
            Box::pin(async { Ok(()) })
        }
    }

    fn own_identity(&self) -> Option<OwnIdentity> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.own_identity()
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            None
        }
    }

    fn probe_network<'a>(&'a self) -> BackendFuture<'a, String> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.probe_network()
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn verification_start<'a>(&'a self, device: String) -> BackendFuture<'a, VerificationSnapshot> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.verification_start(device)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = device;
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn verification_poll<'a>(
        &'a self,
        verification_id: String,
    ) -> BackendFuture<'a, VerificationSnapshot> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.verification_poll(verification_id)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = verification_id;
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn verification_confirm<'a>(
        &'a self,
        verification_id: String,
    ) -> BackendFuture<'a, VerificationSnapshot> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.verification_confirm(verification_id)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = verification_id;
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn verification_mismatch<'a>(
        &'a self,
        verification_id: String,
    ) -> BackendFuture<'a, VerificationSnapshot> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.verification_mismatch(verification_id)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = verification_id;
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "matrix-sdk feature is not enabled".into(),
                ))
            })
        }
    }

    fn verification_cancel<'a>(&'a self, verification_id: String) -> BackendFuture<'a, ()> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.verification_cancel(verification_id)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = verification_id;
            Box::pin(async { Ok(()) })
        }
    }

    fn mark_device_verified<'a>(
        &'a self,
        device: String,
        expected_key_fingerprint: String,
    ) -> BackendFuture<'a, DeviceVerificationMark> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner
                .mark_device_verified(device, expected_key_fingerprint)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = (device, expected_key_fingerprint);
            Box::pin(async { Ok(DeviceVerificationMark::AlreadyVerified) })
        }
    }

    fn restore_device_verification<'a>(
        &'a self,
        device: String,
        previous: DeviceVerificationState,
        expected_key_fingerprint: String,
        session: Option<InstalledSession>,
    ) -> BackendFuture<'a, ()> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.restore_device_verification(
                device,
                previous,
                expected_key_fingerprint,
                session,
            )
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = (device, previous, expected_key_fingerprint, session);
            Box::pin(async { Ok(()) })
        }
    }

    fn reset_device_verification<'a>(
        &'a self,
        device: String,
        session: Option<InstalledSession>,
    ) -> BackendFuture<'a, ()> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.reset_device_verification(device, session)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = (device, session);
            Box::pin(async { Ok(()) })
        }
    }

    fn set_auth_refresh_callback(&self, callback: AuthRefreshCallback) {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.set_auth_refresh_callback(callback);
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = callback;
        }
    }

    fn shutdown<'a>(&'a self) -> BackendFuture<'a, ()> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.shutdown()
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            Box::pin(async { Ok(()) })
        }
    }
}

/// Shared engine backend handle.
pub type SharedBackend = Arc<dyn MatrixBackend>;

#[cfg(feature = "matrix-sdk")]
mod production {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Duration;

    use futures_util::StreamExt;
    use mxcat_matrix::event_namespace::{EVENT_TYPE_ENROLLMENT, EVENT_TYPE_SIGNAL};
    use mxcat_matrix::identity::{
        Credentials as MatrixCredentials, DeviceDirectory, DeviceId as MatrixDeviceId, DeviceKey,
        DeviceUpdate as MatrixDeviceUpdate, UserId, VerificationState,
    };
    use mxcat_matrix::privacy::{AllowedSyncSummary, SyncSettingsPlan};
    use mxcat_matrix::sdk::{
        FetchedDevice, RefreshClass, SdkConfig, SdkError, SdkMatrix, SdkSessionInfo,
        SdkVerification, map_to_device_message,
    };
    use mxcat_matrix::signaling::{
        EventFamily, IncomingTransportEvent, ProtocolEnvelope, ProtocolKind, SignalingError,
        SignalingService,
    };
    use mxcat_matrix::turn::{TurnCredentials as MatrixTurnCredentials, TurnError};
    use mxcat_protocol::{EnrollmentKind, EnrollmentMessage, Message};
    use serde_json::{Map, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::{Mutex, mpsc, oneshot};
    use tokio_util::sync::CancellationToken;

    use super::super::login::{StartupLoginChoice, choose_startup_login};
    use super::super::sync::{
        FilteredSyncSource, SyncFailure, SyncFuture, SyncLoopEvent, SyncLoopHandle,
        SyncSubscriptions, SyncTiming, TrustRefresh, spawn_filtered_sync,
    };
    use super::{
        BackendFuture, DeviceVerificationMark, DeviceVerificationState, DirectoryDevice,
        InboundEnrollment, InboundEvent, InboundProtocol, LoginConfirmation, LoginPollOutcome,
        LoginStart, LoginStartRequest, OwnIdentity, RefreshOutcome, RestoreFailure, RestoreFuture,
        RestoreOutcome, RestoreSessionRequest, SasEmojiPrompt, SasPrompt, TurnCredentialsLease,
        VerificationCancelKind, VerificationSnapshot, VerificationStatus,
    };
    use crate::engine::EngineError;
    use crate::engine::state::sanitize_approval_provenance;
    use crate::store::{ApprovalState, CREDENTIALS_SCHEMA_VERSION, SecretText, StoredCredentials};
    use mxcat_matrix::identity::DeviceDisplayName;

    const BROWSER_PKCE_EXPIRY_MS: u64 = 600_000;
    const BROWSER_PKCE_POLL_MS: u64 = 1_000;

    struct LiveShared {
        sdk: Arc<SdkMatrix>,
        own_user: UserId,
        own_device: MatrixDeviceId,
        generation: super::SessionGeneration,
        own_key: StdMutex<Option<DeviceKey>>,
        signaling: StdMutex<SignalingService>,
        directory: StdMutex<DeviceDirectory>,
        local_sequence: AtomicU64,
        local_mutations: StdMutex<BTreeMap<MatrixDeviceId, u64>>,
        next_fetch_generation: AtomicU64,
        applied_fetch_generation: AtomicU64,
    }

    fn previous_generation_conflicts(
        expected: Option<super::SessionGeneration>,
        current: Option<super::SessionGeneration>,
    ) -> bool {
        current != expected
    }

    struct DirectoryFetchContext {
        generation: u64,
        before_ids: Vec<MatrixDeviceId>,
        local_mutations: BTreeMap<MatrixDeviceId, u64>,
    }

    impl LiveShared {
        fn new(
            sdk: Arc<SdkMatrix>,
            own_user: UserId,
            own_device: MatrixDeviceId,
            generation: super::SessionGeneration,
        ) -> Self {
            Self {
                sdk,
                own_user: own_user.clone(),
                own_device: own_device.clone(),
                generation,
                own_key: StdMutex::new(None),
                signaling: StdMutex::new(SignalingService::new(own_user, own_device)),
                directory: StdMutex::new(DeviceDirectory::new()),
                local_sequence: AtomicU64::new(0),
                local_mutations: StdMutex::new(BTreeMap::new()),
                next_fetch_generation: AtomicU64::new(0),
                applied_fetch_generation: AtomicU64::new(0),
            }
        }

        fn directory_snapshot(&self) -> DeviceDirectory {
            self.directory
                .lock()
                .expect("directory mutex poisoned")
                .clone()
        }

        fn mark_local_mutation(&self, device_id: &MatrixDeviceId) {
            let sequence = self
                .local_sequence
                .fetch_add(1, Ordering::SeqCst)
                .wrapping_add(1);
            self.local_mutations
                .lock()
                .expect("local mutation mutex poisoned")
                .insert(device_id.clone(), sequence);
        }

        fn apply_approvals(&self, approvals: &ApprovalState) {
            let mut directory = self.directory.lock().expect("directory mutex poisoned");
            let changed = apply_approvals_to_directory(&mut directory, approvals);
            for device_id in changed {
                if let Ok(device_id) = MatrixDeviceId::parse(&device_id) {
                    self.mark_local_mutation(&device_id);
                }
            }
        }

        fn begin_directory_fetch(&self) -> DirectoryFetchContext {
            let generation = self
                .next_fetch_generation
                .fetch_add(1, Ordering::SeqCst)
                .wrapping_add(1)
                .max(1);
            let directory = self.directory.lock().expect("directory mutex poisoned");
            let before_ids = directory
                .list()
                .into_iter()
                .map(|summary| summary.device_id)
                .collect();
            let local_mutations = self
                .local_mutations
                .lock()
                .expect("local mutation mutex poisoned")
                .clone();
            DirectoryFetchContext {
                generation,
                before_ids,
                local_mutations,
            }
        }

        fn finish_directory_fetch_inner(
            &self,
            context: DirectoryFetchContext,
            fetched: &[FetchedDevice],
        ) -> (Vec<MatrixDeviceUpdate>, Vec<MatrixDeviceId>) {
            let mut directory = self.directory.lock().expect("directory mutex poisoned");
            let applied = self.applied_fetch_generation.load(Ordering::SeqCst);
            if applied != 0 && context.generation <= applied {
                tracing::debug!(
                    fetch_generation = context.generation,
                    applied_fetch_generation = applied,
                    "discarding older device directory fetch result"
                );
                return (Vec::new(), Vec::new());
            }
            let current_local_mutations = self
                .local_mutations
                .lock()
                .expect("local mutation mutex poisoned")
                .clone();
            let (updates, missing, own_key) = revalidate_directory_with_fetch_preserving_local(
                &mut directory,
                &self.own_device,
                &context.before_ids,
                &context.local_mutations,
                &current_local_mutations,
                fetched,
            );
            // Clearing the cache when the own device is absent or has no key
            // prevents a removed device key from remaining live.
            *self.own_key.lock().expect("own key mutex poisoned") = own_key;
            self.applied_fetch_generation
                .store(context.generation, Ordering::SeqCst);
            (updates, missing)
        }

        #[cfg(test)]
        fn finish_directory_fetch(
            &self,
            context: DirectoryFetchContext,
            fetched: &[FetchedDevice],
        ) -> Result<(Vec<MatrixDeviceUpdate>, Vec<MatrixDeviceId>), SdkError> {
            Ok(self.finish_directory_fetch_inner(context, fetched))
        }

        async fn refresh_directory(
            &self,
        ) -> Result<(Vec<MatrixDeviceUpdate>, Vec<MatrixDeviceId>), SdkError> {
            let context = self.begin_directory_fetch();
            let fetched = self.sdk.fetch_device_directory(&self.own_user).await?;
            Ok(self.finish_directory_fetch_inner(context, &fetched))
        }
    }

    #[cfg(test)]
    fn revalidate_directory_with_fetch(
        directory: &mut DeviceDirectory,
        own_device: &MatrixDeviceId,
        fetched: &[FetchedDevice],
    ) -> (
        Vec<MatrixDeviceUpdate>,
        Vec<MatrixDeviceId>,
        Option<DeviceKey>,
    ) {
        let before_ids: Vec<MatrixDeviceId> = directory
            .list()
            .into_iter()
            .map(|summary| summary.device_id)
            .collect();
        revalidate_directory_with_fetch_known_before(directory, own_device, &before_ids, fetched)
    }

    #[cfg(test)]
    fn revalidate_directory_with_fetch_known_before(
        directory: &mut DeviceDirectory,
        own_device: &MatrixDeviceId,
        before_ids: &[MatrixDeviceId],
        fetched: &[FetchedDevice],
    ) -> (
        Vec<MatrixDeviceUpdate>,
        Vec<MatrixDeviceId>,
        Option<DeviceKey>,
    ) {
        let mut seen = BTreeSet::new();
        let mut updates = Vec::with_capacity(fetched.len());
        let mut own_key = None;
        for device in fetched {
            seen.insert(device.device_id.clone());
            let already_revoked = directory
                .get(&device.device_id)
                .is_some_and(|record| record.session_revoked);
            if &device.device_id == own_device && !already_revoked {
                own_key = device.key.clone();
            }
            if already_revoked {
                // Revocation is sticky; a stale directory snapshot must not
                // restore a revoked device session or its trust state.
                continue;
            }
            updates.push(directory.update_device(
                device.device_id.clone(),
                device.label.clone(),
                device.key.clone(),
                device.verified,
                device.cross_signed_by_owner,
            ));
        }
        let mut missing = Vec::new();
        for device_id in before_ids {
            if seen.contains(device_id) {
                continue;
            }
            let already_revoked = directory
                .get(device_id)
                .is_some_and(|record| record.session_revoked);
            if let Ok(update) = directory.revoke_matrix_session(device_id)
                && !already_revoked
            {
                updates.push(update);
            }
            if !already_revoked {
                missing.push(device_id.clone());
            }
        }
        (updates, missing, own_key)
    }

    fn revalidate_directory_with_fetch_preserving_local(
        directory: &mut DeviceDirectory,
        own_device: &MatrixDeviceId,
        before_ids: &[MatrixDeviceId],
        before_local_mutations: &BTreeMap<MatrixDeviceId, u64>,
        current_local_mutations: &BTreeMap<MatrixDeviceId, u64>,
        fetched: &[FetchedDevice],
    ) -> (
        Vec<MatrixDeviceUpdate>,
        Vec<MatrixDeviceId>,
        Option<DeviceKey>,
    ) {
        let mut seen = BTreeSet::new();
        let mut updates = Vec::with_capacity(fetched.len());
        let mut own_key = None;
        for device in fetched {
            seen.insert(device.device_id.clone());
            let already_revoked = directory
                .get(&device.device_id)
                .is_some_and(|record| record.session_revoked);
            if &device.device_id == own_device && !already_revoked {
                own_key = device.key.clone();
            }
            if already_revoked {
                continue;
            }
            let locally_changed = before_local_mutations.get(&device.device_id)
                != current_local_mutations.get(&device.device_id);
            let update = if locally_changed {
                directory.update_device_preserving_local_trust(
                    device.device_id.clone(),
                    device.label.clone(),
                    device.key.clone(),
                    device.verified,
                    device.cross_signed_by_owner,
                )
            } else {
                directory.update_device(
                    device.device_id.clone(),
                    device.label.clone(),
                    device.key.clone(),
                    device.verified,
                    device.cross_signed_by_owner,
                )
            };
            updates.push(update);
        }
        let mut missing = Vec::new();
        for device_id in before_ids {
            if seen.contains(device_id) {
                continue;
            }
            let already_revoked = directory
                .get(device_id)
                .is_some_and(|record| record.session_revoked);
            if let Ok(update) = directory.revoke_matrix_session(device_id)
                && !already_revoked
            {
                updates.push(update);
            }
            if !already_revoked {
                missing.push(device_id.clone());
            }
        }
        (updates, missing, own_key)
    }

    /// Drops every persisted approval or approver that is missing from the
    /// current directory, revoked, reset, no longer verified, pinned to a
    /// different key, or violates the section 4.2 non-transitive approver
    /// provenance chain. Unknown/missing devices fail closed. Returns the
    /// affected ids so the sync loop persists removal and revokes sessions
    /// and pending attempts.
    fn reconcile_approvals_with_directory(
        approvals: &mut ApprovalState,
        directory: &DeviceDirectory,
    ) -> (BTreeSet<String>, BTreeSet<String>) {
        let record_matches = |device_id: &str, fingerprint: &str| {
            MatrixDeviceId::parse(device_id)
                .ok()
                .and_then(|device_id| directory.get(&device_id))
                .is_some_and(|record| {
                    !record.session_revoked
                        && record.verification == VerificationState::Verified
                        && record
                            .key
                            .as_ref()
                            .map(DeviceKey::full_fingerprint)
                            .as_deref()
                            == Some(fingerprint)
                })
        };
        let changed = sanitize_approval_provenance(approvals, record_matches);
        (changed.clone(), changed)
    }

    fn trust_refresh_from_revalidation(
        updates: Vec<MatrixDeviceUpdate>,
        missing: Vec<MatrixDeviceId>,
        approval_revoked: BTreeSet<String>,
        approval_changed: BTreeSet<String>,
    ) -> TrustRefresh {
        let mut revoked = approval_revoked;
        let mut changed = approval_changed;
        for update in updates {
            let Some(device_id) = update.device_id else {
                continue;
            };
            let text = device_id.as_str().to_owned();
            if update.approval_removed || update.session_revoked {
                revoked.insert(text.clone());
            }
            if update.key_changed
                || update.verification_reset
                || update.approval_removed
                || update.session_revoked
            {
                changed.insert(text);
            }
        }
        for device_id in missing {
            let text = device_id.as_str().to_owned();
            revoked.insert(text.clone());
            changed.insert(text);
        }
        TrustRefresh {
            revoked_devices: revoked.into_iter().collect(),
            changed_devices: changed.into_iter().collect(),
        }
    }

    fn apply_approvals_to_directory(
        directory: &mut DeviceDirectory,
        approvals: &ApprovalState,
    ) -> BTreeSet<String> {
        let mut changed = BTreeSet::new();
        let approved_ids: BTreeMap<&str, &str> = approvals
            .approved_devices
            .iter()
            .map(|device| (device.device_id.as_str(), device.key_fingerprint.as_str()))
            .collect();
        let device_ids: Vec<MatrixDeviceId> = directory
            .list()
            .into_iter()
            .map(|summary| summary.device_id)
            .collect();
        let now = crate::engine::proto::now_ms();
        for device_id in device_ids {
            let mut applied = false;
            if let Some(expected) = approved_ids.get(device_id.as_str())
                && let Some(record) = directory.get(&device_id)
                && !record.session_revoked
                && record.verification == VerificationState::Verified
                && let Some(key) = record.key.clone()
                && key.full_fingerprint() == *expected
            {
                applied = true;
                if !record.approval.is_approved()
                    && directory.trust_device(&device_id, &key, now).is_ok()
                {
                    changed.insert(device_id.as_str().to_owned());
                }
            }
            if !applied
                && directory
                    .get(&device_id)
                    .is_some_and(|record| record.approval.is_approved())
                && matches!(directory.revoke_trust(&device_id), Ok(true))
            {
                changed.insert(device_id.as_str().to_owned());
            }
        }
        changed
    }

    fn validate_verification_binding_fields(
        expected_generation: super::SessionGeneration,
        current_generation: Option<super::SessionGeneration>,
        directory: Option<&DeviceDirectory>,
        device: &str,
        expected_key_fingerprint: Option<&str>,
    ) -> Result<(), EngineError> {
        if current_generation != Some(expected_generation) {
            return Err(EngineError::LoginRequired(
                "Matrix session changed while SAS verification was active; verify again".into(),
            ));
        }
        let directory = directory.ok_or_else(|| {
            EngineError::LoginRequired(
                "Matrix session ended while SAS verification was active".into(),
            )
        })?;
        let expected = expected_key_fingerprint.ok_or_else(|| {
            EngineError::TrustRequired(
                "target device key was unavailable when SAS verification started".into(),
            )
        })?;
        let device_id = MatrixDeviceId::parse(device)
            .map_err(|err| EngineError::InvalidRequest(format!("invalid device id: {err}")))?;
        let record = directory.get(&device_id).ok_or_else(|| {
            EngineError::TrustRequired(
                "target device is no longer known during SAS verification".into(),
            )
        })?;
        if record.session_revoked {
            return Err(EngineError::TrustRequired(
                "device session was revoked during SAS verification".into(),
            ));
        }
        let key = record.key.as_ref().ok_or_else(|| {
            EngineError::TrustRequired("target device has no key during SAS verification".into())
        })?;
        if key.full_fingerprint() != expected {
            return Err(EngineError::TrustRequired(
                "device key changed during verification; verification cannot restore trust".into(),
            ));
        }
        Ok(())
    }

    struct ProductionSyncSource {
        live: Arc<LiveShared>,
        approvals: Arc<StdMutex<ApprovalState>>,
        approval_directory: Arc<Mutex<()>>,
        auth_refresh: Arc<StdMutex<Option<super::AuthRefreshCallback>>>,
    }

    fn fail_closed_device_updates(_error: SdkError) -> SyncFailure {
        SyncFailure::Terminal("matrix device update stream unavailable".to_owned())
    }

    fn map_sync_sdk_failure(error: SdkError) -> SyncFailure {
        match error {
            SdkError::Privacy(violation) => SyncFailure::Privacy(violation),
            SdkError::PrivacyPersistence { violation, .. } => SyncFailure::Privacy(violation),
            SdkError::PrivacyRoomContentInStore => {
                SyncFailure::Privacy(mxcat_matrix::privacy::PrivacyViolation::RoomContent)
            }
            SdkError::PrivacyPoisonedStore => {
                SyncFailure::Privacy(mxcat_matrix::privacy::PrivacyViolation::Poisoned)
            }
            SdkError::AuthenticationRequired
            | SdkError::NotLoggedIn
            | SdkError::MalformedSession
            | SdkError::AccountMismatch
            | SdkError::RefreshTerminal => {
                SyncFailure::Terminal("matrix authentication required".to_owned())
            }
            SdkError::Network | SdkError::Http => {
                SyncFailure::Transient("matrix network error".to_owned())
            }
            SdkError::HttpApi(status) if status == 401 || status == 403 => {
                SyncFailure::Terminal(format!("matrix authentication rejected (status {status})"))
            }
            SdkError::HttpApi(status) => {
                SyncFailure::Transient(format!("matrix server error (status {status})"))
            }
            SdkError::Sdk(kind) => {
                if kind == "authentication required" {
                    SyncFailure::Terminal("matrix authentication required".to_owned())
                } else {
                    SyncFailure::Transient(kind)
                }
            }
            _ => SyncFailure::Transient("matrix sync operation failed".to_owned()),
        }
    }

    async fn refresh_live_credentials(
        live: &Arc<LiveShared>,
        auth_refresh: &Arc<StdMutex<Option<super::AuthRefreshCallback>>>,
        now_ms: u64,
    ) -> Result<(), EngineError> {
        let callback = auth_refresh
            .lock()
            .expect("auth refresh callback mutex poisoned")
            .clone();
        if let Some(callback) = callback {
            return callback().await;
        }
        // Backends constructed directly without an engine still refresh the
        // SDK client's in-memory tokens once before retrying.
        let refresh = match live.sdk.refresh_oauth_session_async(now_ms).await {
            Ok(outcome) => outcome,
            Err(error) => {
                let (source, _) = error.into_restore_parts();
                return Err(EngineError::Backend(source.to_string()));
            }
        };
        match refresh {
            Ok(refreshed) => {
                let device_matches = refreshed
                    .whoami
                    .device_id
                    .as_ref()
                    .is_some_and(|device| device == &live.own_device);
                let credentials_match = refreshed.credentials.user_id == live.own_user
                    && refreshed.credentials.device_id == live.own_device
                    && refreshed.credentials.oauth_session_json.is_some()
                    && homeserver_urls_equal(
                        &refreshed.credentials.homeserver,
                        live.sdk.homeserver().base_url(),
                    );
                if refreshed.whoami.user_id != live.own_user
                    || !device_matches
                    || refreshed.whoami.is_guest
                    || !credentials_match
                {
                    let _ = live.sdk.logout().await;
                    return Err(EngineError::LoginAccountMismatch(
                        "session refresh changed account, device, homeserver, OAuth session or guest status; login required"
                            .into(),
                    ));
                }
                Ok(())
            }
            Err(RefreshClass::Terminal(reason)) => Err(EngineError::LoginRequired(format!(
                "Matrix session refresh rejected: {reason}; run mxcat login"
            ))),
            Err(RefreshClass::Transient(reason)) => Err(EngineError::Network(format!(
                "Matrix session refresh failed: {reason}"
            ))),
        }
    }

    fn map_auth_refresh_failure(error: EngineError) -> SyncFailure {
        match error {
            EngineError::LoginRequired(_)
            | EngineError::LoginAccountMismatch(_)
            | EngineError::Storage(_) => {
                SyncFailure::Terminal("matrix authentication required".to_owned())
            }
            other => {
                SyncFailure::Transient(format!("matrix authentication refresh failed: {other}"))
            }
        }
    }

    impl FilteredSyncSource for ProductionSyncSource {
        fn start<'a>(&'a self) -> SyncFuture<'a, SyncSubscriptions> {
            Box::pin(async move {
                let own_device = self.live.own_device.clone();
                let stream = self.live.sdk.subscribe_signaling();
                let events = stream
                    .filter_map(move |message| {
                        let own = own_device.clone();
                        let mapped = match map_to_device_message(message, &own) {
                            Ok(event) => Some(event),
                            Err(reason) => {
                                tracing::debug!(%reason, "rejected malformed encrypted to-device event");
                                None
                            }
                        };
                        futures_util::future::ready(mapped)
                    })
                    .boxed();
                let device_updates = self
                    .live
                    .sdk
                    .subscribe_device_updates()
                    .await
                    .map_err(fail_closed_device_updates)?;
                Ok(SyncSubscriptions {
                    events,
                    device_updates,
                })
            })
        }

        fn sync_once<'a>(
            &'a self,
            plan: &'a SyncSettingsPlan,
        ) -> SyncFuture<'a, AllowedSyncSummary> {
            Box::pin(async move {
                match self.live.sdk.sync_once_with_plan(plan).await {
                    Ok(summary) => Ok(summary),
                    Err(SdkError::AuthenticationRequired) => {
                        // The live access token was rejected before its modeled
                        // expiry. Trigger the engine's single-owner refresh and
                        // retry this sync once with the rotated token.
                        refresh_live_credentials(
                            &self.live,
                            &self.auth_refresh,
                            crate::engine::proto::now_ms(),
                        )
                        .await
                        .map_err(map_auth_refresh_failure)?;
                        self.live
                            .sdk
                            .sync_once_with_plan(plan)
                            .await
                            .map_err(map_sync_sdk_failure)
                    }
                    Err(error) => Err(map_sync_sdk_failure(error)),
                }
            })
        }

        fn refresh_trust<'a>(&'a self) -> SyncFuture<'a, TrustRefresh> {
            Box::pin(async move {
                // Unreachable/unknown directory state fails closed: a failed SDK
                // device query is returned as a typed SyncFailure and the sync
                // loop stops admissions until a later revalidation succeeds.
                let (updates, missing) = match self.live.refresh_directory().await {
                    Ok(result) => result,
                    Err(SdkError::AuthenticationRequired) => {
                        refresh_live_credentials(
                            &self.live,
                            &self.auth_refresh,
                            crate::engine::proto::now_ms(),
                        )
                        .await
                        .map_err(map_auth_refresh_failure)?;
                        self.live
                            .refresh_directory()
                            .await
                            .map_err(map_sync_sdk_failure)?
                    }
                    Err(error) => return Err(map_sync_sdk_failure(error)),
                };
                self.apply_trust_refresh(updates, missing).await
            })
        }
    }

    impl ProductionSyncSource {
        /// Reconcile the current approval snapshot and apply it to the live
        /// directory under one common serialization lock so a stale refresh
        /// snapshot cannot overwrite a concurrent approval revocation/grant.
        async fn apply_trust_refresh(
            &self,
            updates: Vec<MatrixDeviceUpdate>,
            missing: Vec<MatrixDeviceId>,
        ) -> Result<TrustRefresh, SyncFailure> {
            let _approval_guard = self.approval_directory.lock().await;
            let directory = self.live.directory_snapshot();
            let (approvals, approval_revoked, approval_changed) = {
                let mut guard = self.approvals.lock().expect("approvals mutex poisoned");
                let (revoked, changed) = reconcile_approvals_with_directory(&mut guard, &directory);
                (guard.clone(), revoked, changed)
            };
            self.live.apply_approvals(&approvals);
            Ok(trust_refresh_from_revalidation(
                updates,
                missing,
                approval_revoked,
                approval_changed,
            ))
        }
    }

    struct LoginStoreConfig {
        state_dir: PathBuf,
        passphrase: String,
    }

    struct ProductionPendingLogin {
        flow_id: String,
        sdk: Arc<SdkMatrix>,
        expected_user: UserId,
        expected_device: Option<MatrixDeviceId>,
        device_name: Option<DeviceDisplayName>,
        receiver: oneshot::Receiver<Result<SdkSessionInfo, SdkError>>,
        task: tokio::task::JoinHandle<()>,
        cancel: CancellationToken,
        expires_at_ms: u64,
        homeserver: String,
    }

    struct ActiveLogin {
        cancel: CancellationToken,
    }

    struct InboundControl {
        cancel: CancellationToken,
        epoch: u64,
    }

    /// Owns one checked-out inbound receiver while waiting for the next event
    /// without holding the receiver-slot mutex across `recv().await`.
    struct InboundReceiverGuard {
        inbound_rx: Arc<Mutex<Option<mpsc::Receiver<SyncLoopEvent>>>>,
        inbound_control: Arc<StdMutex<InboundControl>>,
        rx: Option<mpsc::Receiver<SyncLoopEvent>>,
        cancel: CancellationToken,
        epoch: u64,
    }

    impl InboundReceiverGuard {
        fn receiver(&mut self) -> &mut mpsc::Receiver<SyncLoopEvent> {
            self.rx.as_mut().expect("inbound receiver present")
        }

        /// Returns the checked-out receiver only once the caller already holds
        /// the slot lock. Keeping the receiver in the guard until then means
        /// cancellation while waiting for the lock cannot drop it.
        fn restore_into(&mut self, slot: &mut Option<mpsc::Receiver<SyncLoopEvent>>) {
            let Some(rx) = self.rx.take() else {
                return;
            };
            let control = self
                .inbound_control
                .lock()
                .expect("inbound control mutex poisoned");
            if control.epoch == self.epoch && !self.cancel.is_cancelled() && slot.is_none() {
                *slot = Some(rx);
            }
        }

        async fn restore(mut self) {
            if self.rx.is_none() {
                return;
            }
            let inbound_rx = Arc::clone(&self.inbound_rx);
            let mut slot = inbound_rx.lock().await;
            self.restore_into(&mut slot);
        }
    }

    impl Drop for InboundReceiverGuard {
        fn drop(&mut self) {
            if self.rx.is_none() {
                return;
            }
            // Prefer synchronous restore so an immediate following
            // next_inbound or poison drain observes the receiver without
            // waiting for a spawned task.
            let inbound_rx = Arc::clone(&self.inbound_rx);
            if let Ok(mut slot) = inbound_rx.try_lock() {
                self.restore_into(&mut slot);
                return;
            }
            let Some(rx) = self.rx.take() else {
                return;
            };
            let inbound_rx = self.inbound_rx.clone();
            let inbound_control = self.inbound_control.clone();
            let cancel = self.cancel.clone();
            let epoch = self.epoch;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    return_inbound_rx(inbound_rx, inbound_control, rx, cancel, epoch).await;
                });
            }
        }
    }

    async fn return_inbound_rx(
        inbound_rx: Arc<Mutex<Option<mpsc::Receiver<SyncLoopEvent>>>>,
        inbound_control: Arc<StdMutex<InboundControl>>,
        rx: mpsc::Receiver<SyncLoopEvent>,
        cancel: CancellationToken,
        epoch: u64,
    ) {
        let mut slot = inbound_rx.lock().await;
        let control = inbound_control
            .lock()
            .expect("inbound control mutex poisoned");
        if control.epoch == epoch && !cancel.is_cancelled() && slot.is_none() {
            *slot = Some(rx);
        }
    }

    struct ActiveProductionVerification<T = SdkVerification> {
        device: String,
        key_fingerprint: Option<String>,
        generation: super::SessionGeneration,
        handle: Arc<Mutex<T>>,
    }

    #[cfg(test)]
    #[derive(Clone)]
    struct InstallRefreshGate {
        entered: Arc<tokio::sync::Semaphore>,
        release: Arc<tokio::sync::Semaphore>,
    }

    #[cfg(test)]
    impl InstallRefreshGate {
        fn new() -> Self {
            Self {
                entered: Arc::new(tokio::sync::Semaphore::new(0)),
                release: Arc::new(tokio::sync::Semaphore::new(0)),
            }
        }

        async fn wait_entered(&self, timeout: Duration) -> bool {
            tokio::time::timeout(timeout, self.entered.acquire())
                .await
                .is_ok_and(|permit| permit.is_ok())
        }

        fn release(&self) {
            self.release.add_permits(1);
        }

        async fn block(&self) {
            self.entered.add_permits(1);
            let _permit = self.release.acquire().await;
        }
    }

    const VERIFICATION_CANCEL_TIMEOUT: Duration = Duration::from_secs(2);

    trait VerificationCancelTarget: Send + 'static {
        fn cancel_verification(
            &mut self,
        ) -> impl std::future::Future<Output = Result<(), SdkError>> + Send;
    }

    impl VerificationCancelTarget for SdkVerification {
        fn cancel_verification(
            &mut self,
        ) -> impl std::future::Future<Output = Result<(), SdkError>> + Send {
            self.cancel()
        }
    }

    trait VerificationMismatchTarget: VerificationCancelTarget {
        fn mismatch_verification(
            &mut self,
        ) -> impl std::future::Future<
            Output = Result<mxcat_matrix::verification::VerificationSnapshot, SdkError>,
        > + Send;
    }

    impl VerificationMismatchTarget for SdkVerification {
        fn mismatch_verification(
            &mut self,
        ) -> impl std::future::Future<
            Output = Result<mxcat_matrix::verification::VerificationSnapshot, SdkError>,
        > + Send {
            self.mismatch()
        }
    }

    async fn bounded_verification_cancel<T>(
        handle: &Arc<Mutex<T>>,
    ) -> Result<Result<(), SdkError>, tokio::time::error::Elapsed>
    where
        T: VerificationCancelTarget,
    {
        tokio::time::timeout(VERIFICATION_CANCEL_TIMEOUT, async {
            let mut verification = handle.lock().await;
            verification.cancel_verification().await
        })
        .await
    }

    async fn cancel_verification_entry<T>(verification_id: String, handle: Arc<Mutex<T>>)
    where
        T: VerificationCancelTarget,
    {
        let attempt = bounded_verification_cancel(&handle).await;
        match attempt {
            Ok(Ok(())) => {
                tracing::debug!(
                    verification_id = %verification_id,
                    "cancelled active Matrix verification during lifecycle change"
                );
            }
            Ok(Err(error)) => {
                tracing::debug!(
                    verification_id = %verification_id,
                    %error,
                    "failed to cancel active Matrix verification during lifecycle change"
                );
            }
            Err(_) => {
                tracing::debug!(
                    verification_id = %verification_id,
                    "timed out cancelling active Matrix verification; retrying when handle is available"
                );
                if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                    runtime.spawn(async move {
                        match bounded_verification_cancel(&handle).await {
                            Ok(Ok(())) => {
                                tracing::debug!(
                                    verification_id = %verification_id,
                                    "cancelled active Matrix verification after retry"
                                );
                            }
                            Ok(Err(error)) => {
                                tracing::debug!(
                                    verification_id = %verification_id,
                                    %error,
                                    "retried Matrix verification cancellation failed"
                                );
                            }
                            Err(_) => {
                                tracing::debug!(
                                    verification_id = %verification_id,
                                    "timed out retrying Matrix verification cancellation; abandoning cancellation"
                                );
                            }
                        }
                    });
                }
            }
        }
    }

    async fn cancel_verification_entries(entries: Vec<(String, Arc<Mutex<SdkVerification>>)>) {
        for (verification_id, handle) in entries {
            cancel_verification_entry(verification_id, handle).await;
        }
    }

    async fn cleanup_pending_login(pending: ProductionPendingLogin) {
        let ProductionPendingLogin {
            sdk,
            mut task,
            cancel,
            ..
        } = pending;
        cancel.cancel();
        // A poll_login task may already have been joined (output consumed)
        // before cleanup ran; polling a completed JoinHandle again panics.
        if !task.is_finished()
            && tokio::time::timeout(Duration::from_millis(500), &mut task)
                .await
                .is_err()
        {
            task.abort();
            let _ = task.await;
        }
        // A task that already completed authorization leaves an authenticated
        // SDK session behind even though no runtime flow installed it. Revoke
        // it before dropping the client; an unauthenticated client returns
        // immediately without network I/O.
        let _ = tokio::time::timeout(Duration::from_secs(2), sdk.logout()).await;
    }

    /// Owns the pending login removed from the slot while poll_login performs
    /// awaits. Dropping it without disarming spawns detached cleanup so a
    /// cancelled poll cannot leak an authenticated SDK session or stale active
    /// cancel token.
    struct PendingLoginCleanupGuard {
        pending: Option<ProductionPendingLogin>,
        active_login_cancel: Arc<Mutex<Option<ActiveLogin>>>,
        #[cfg(test)]
        pending_login_logout_calls: Arc<AtomicU64>,
    }

    impl PendingLoginCleanupGuard {
        fn new(inner: &ProductionInner, pending: ProductionPendingLogin) -> Self {
            Self {
                pending: Some(pending),
                active_login_cancel: inner.active_login_cancel.clone(),
                #[cfg(test)]
                pending_login_logout_calls: inner.pending_login_logout_calls.clone(),
            }
        }

        fn pending(&self) -> &ProductionPendingLogin {
            self.pending.as_ref().expect("pending login present")
        }

        fn pending_mut(&mut self) -> &mut ProductionPendingLogin {
            self.pending.as_mut().expect("pending login present")
        }

        fn disarm(&mut self) -> ProductionPendingLogin {
            self.pending.take().expect("pending login present")
        }
    }

    impl Drop for PendingLoginCleanupGuard {
        fn drop(&mut self) {
            let Some(pending) = self.pending.take() else {
                return;
            };
            pending.cancel.cancel();
            let active_login_cancel = self.active_login_cancel.clone();
            #[cfg(test)]
            let pending_login_logout_calls = self.pending_login_logout_calls.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    {
                        let mut active = active_login_cancel.lock().await;
                        if active
                            .as_ref()
                            .is_some_and(|entry| entry.cancel.is_cancelled())
                        {
                            active.take();
                        }
                    }
                    cleanup_pending_login(pending).await;
                    #[cfg(test)]
                    pending_login_logout_calls.fetch_add(1, Ordering::SeqCst);
                });
            } else {
                pending.task.abort();
                if let Ok(mut active) = active_login_cancel.try_lock()
                    && active
                        .as_ref()
                        .is_some_and(|entry| entry.cancel.is_cancelled())
                {
                    active.take();
                }
            }
        }
    }

    /// Fail-closed rollback for an install that started tearing down the
    /// previous live session but did not publish its replacement because the
    /// caller future was cancelled. Dropping the un-disarmed guard clears the
    /// previous live session and advances the lifecycle epoch so no live
    /// session is advertised without its sync owner.
    struct InstallRollback<'a> {
        inner: &'a ProductionInner,
        expected_generation: Option<super::SessionGeneration>,
        armed: bool,
    }

    impl<'a> InstallRollback<'a> {
        fn new(
            inner: &'a ProductionInner,
            expected_generation: Option<super::SessionGeneration>,
        ) -> Self {
            Self {
                inner,
                expected_generation,
                armed: true,
            }
        }

        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for InstallRollback<'_> {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            let mut slot = self.inner.live.lock().expect("live mutex poisoned");
            let matches = slot.as_ref().is_some_and(|live| {
                self.expected_generation
                    .is_none_or(|expected| live.generation == expected)
            });
            if matches {
                slot.take();
                self.inner.lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    pub struct ProductionInner {
        live: StdMutex<Option<Arc<LiveShared>>>,
        approvals: Arc<StdMutex<ApprovalState>>,
        approval_directory: Arc<Mutex<()>>,
        auth_refresh: Arc<StdMutex<Option<super::AuthRefreshCallback>>>,
        login_store: Mutex<Option<LoginStoreConfig>>,
        pending_login: Mutex<Option<ProductionPendingLogin>>,
        /// Serializes backend login start and poll transitions without taking
        /// the pending-flow mutex across awaits, while still letting
        /// `cancel_login` cancel an in-flight poll through the active token.
        login_op_lock: Mutex<()>,
        active_login_cancel: Arc<Mutex<Option<ActiveLogin>>>,
        inbound_rx: Arc<Mutex<Option<mpsc::Receiver<SyncLoopEvent>>>>,
        inbound_control: Arc<StdMutex<InboundControl>>,
        inbound_wait_lock: Mutex<()>,
        sync_task: Mutex<Option<SyncLoopHandle>>,
        privacy_poisoned: AtomicBool,
        install_lock: Mutex<()>,
        lifecycle_epoch: AtomicU64,
        shutdown_token: CancellationToken,
        next_session_generation: AtomicU64,
        verifications: StdMutex<BTreeMap<String, ActiveProductionVerification>>,
        #[cfg(test)]
        fail_next_install: AtomicBool,
        #[cfg(test)]
        install_failure_cleanups: AtomicU64,
        #[cfg(test)]
        install_refresh_gates: StdMutex<Vec<InstallRefreshGate>>,
        #[cfg(test)]
        skip_next_install_refresh: AtomicBool,
        #[cfg(test)]
        pending_login_logout_calls: Arc<AtomicU64>,
    }

    /// Removes a verification flow from the production map even when the
    /// caller returns early or is cancelled while awaiting the SDK.
    ///
    /// If the guard drops while the flow is still registered (the caller was
    /// cancelled or timed out), it removes the entry and spawns cancellation
    /// for the cloned handle instead of dropping the SDK flow uncancelled.
    struct VerificationFlowGuard<'a, T: VerificationCancelTarget> {
        verifications: &'a StdMutex<BTreeMap<String, ActiveProductionVerification<T>>>,
        verification_id: &'a str,
        handle: Arc<Mutex<T>>,
        armed: bool,
    }

    impl<'a, T: VerificationCancelTarget> VerificationFlowGuard<'a, T> {
        fn new(
            verifications: &'a StdMutex<BTreeMap<String, ActiveProductionVerification<T>>>,
            verification_id: &'a str,
            handle: Arc<Mutex<T>>,
        ) -> Self {
            Self {
                verifications,
                verification_id,
                handle,
                armed: true,
            }
        }

        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl<T: VerificationCancelTarget> Drop for VerificationFlowGuard<'_, T> {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            // Without a runtime we cannot issue the async cancellation; retain
            // the map entry so a later cancel attempt can still find it.
            let Ok(runtime) = tokio::runtime::Handle::try_current() else {
                return;
            };
            self.verifications
                .lock()
                .expect("verifications mutex poisoned")
                .remove(self.verification_id);
            runtime.spawn(cancel_verification_entry(
                self.verification_id.to_owned(),
                self.handle.clone(),
            ));
        }
    }

    async fn mismatch_verification_flow<T>(
        verifications: &StdMutex<BTreeMap<String, ActiveProductionVerification<T>>>,
        verification_id: String,
        device: &str,
        handle: Arc<Mutex<T>>,
    ) -> Result<VerificationSnapshot, EngineError>
    where
        T: VerificationMismatchTarget,
    {
        let mut guard = VerificationFlowGuard::new(verifications, &verification_id, handle.clone());
        let result = {
            let mut verification = handle.lock().await;
            verification.mismatch_verification().await
        };
        match result {
            Ok(matrix_snapshot) => {
                verifications
                    .lock()
                    .expect("verifications mutex poisoned")
                    .remove(&verification_id);
                guard.disarm();
                Ok(map_matrix_verification(device, matrix_snapshot))
            }
            Err(error) => {
                verifications
                    .lock()
                    .expect("verifications mutex poisoned")
                    .remove(&verification_id);
                cancel_verification_entry(verification_id.clone(), handle).await;
                guard.disarm();
                Err(map_verification_error(error))
            }
        }
    }

    impl ProductionInner {
        pub fn new() -> Self {
            Self {
                live: StdMutex::new(None),
                approvals: Arc::new(StdMutex::new(ApprovalState::empty())),
                approval_directory: Arc::new(Mutex::new(())),
                auth_refresh: Arc::new(StdMutex::new(None)),
                login_store: Mutex::new(None),
                pending_login: Mutex::new(None),
                login_op_lock: Mutex::new(()),
                active_login_cancel: Arc::new(Mutex::new(None)),
                inbound_rx: Arc::new(Mutex::new(None)),
                inbound_control: Arc::new(StdMutex::new(InboundControl {
                    cancel: CancellationToken::new(),
                    epoch: 0,
                })),
                inbound_wait_lock: Mutex::new(()),
                sync_task: Mutex::new(None),
                privacy_poisoned: AtomicBool::new(false),
                install_lock: Mutex::new(()),
                lifecycle_epoch: AtomicU64::new(0),
                shutdown_token: CancellationToken::new(),
                next_session_generation: AtomicU64::new(0),
                verifications: StdMutex::new(BTreeMap::new()),
                #[cfg(test)]
                fail_next_install: AtomicBool::new(false),
                #[cfg(test)]
                install_failure_cleanups: AtomicU64::new(0),
                #[cfg(test)]
                install_refresh_gates: StdMutex::new(Vec::new()),
                #[cfg(test)]
                skip_next_install_refresh: AtomicBool::new(false),
                #[cfg(test)]
                pending_login_logout_calls: Arc::new(AtomicU64::new(0)),
            }
        }

        #[cfg(test)]
        fn skip_next_install_refresh(&self) {
            self.skip_next_install_refresh.store(true, Ordering::SeqCst);
        }

        #[cfg(test)]
        fn block_next_install_refresh(&self) -> InstallRefreshGate {
            let gate = InstallRefreshGate::new();
            self.install_refresh_gates
                .lock()
                .expect("install refresh gate mutex poisoned")
                .push(gate.clone());
            gate
        }

        pub fn set_auth_refresh_callback(&self, callback: super::AuthRefreshCallback) {
            *self
                .auth_refresh
                .lock()
                .expect("auth refresh callback mutex poisoned") = Some(callback);
        }

        pub fn set_login_store(&mut self, state_dir: PathBuf, passphrase: String) {
            if let Ok(mut slot) = self.login_store.try_lock() {
                *slot = Some(LoginStoreConfig {
                    state_dir,
                    passphrase,
                });
            }
        }

        fn live_snapshot(&self) -> Option<Arc<LiveShared>> {
            self.live
                .lock()
                .expect("live mutex poisoned")
                .as_ref()
                .cloned()
        }

        fn ensure_live(&self) -> Result<Arc<LiveShared>, EngineError> {
            if self.privacy_poisoned.load(Ordering::SeqCst) {
                return Err(EngineError::BackendUnavailable(
                    "privacy policy violation poisoned the live sync session; logout and login with a fresh store"
                        .into(),
                ));
            }
            let live = self.live_snapshot().ok_or_else(|| {
                EngineError::BackendUnavailable("no live Matrix session is attached".into())
            })?;
            if live.sdk.is_store_poisoned() {
                self.privacy_poisoned.store(true, Ordering::SeqCst);
                return Err(EngineError::BackendUnavailable(
                    "privacy policy violation poisoned the live sync session; logout and login with a fresh store"
                        .into(),
                ));
            }
            Ok(live)
        }

        async fn stop_sync(&self) {
            if let Some(handle) = self.sync_task.lock().await.take() {
                handle.shutdown().await;
            }
            let mut slot = self.inbound_rx.lock().await;
            *slot = None;
            let mut control = self
                .inbound_control
                .lock()
                .expect("inbound control mutex poisoned");
            control.cancel.cancel();
            control.epoch = control.epoch.wrapping_add(1);
            control.cancel = CancellationToken::new();
        }

        async fn checkout_inbound_rx(&self) -> Result<InboundReceiverGuard, EngineError> {
            let mut slot = self.inbound_rx.lock().await;
            let Some(rx) = slot.take() else {
                return Err(EngineError::BackendUnavailable(
                    "no live Matrix session is attached".into(),
                ));
            };
            let control = self
                .inbound_control
                .lock()
                .expect("inbound control mutex poisoned");
            let cancel = control.cancel.clone();
            let epoch = control.epoch;
            drop(control);
            drop(slot);
            Ok(InboundReceiverGuard {
                inbound_rx: self.inbound_rx.clone(),
                inbound_control: self.inbound_control.clone(),
                rx: Some(rx),
                cancel,
                epoch,
            })
        }

        fn take_verifications(
            &self,
            generation: Option<super::SessionGeneration>,
        ) -> Vec<(String, Arc<Mutex<SdkVerification>>)> {
            let mut map = self
                .verifications
                .lock()
                .expect("verifications mutex poisoned");
            let ids: Vec<String> = map
                .iter()
                .filter(|(_, entry)| generation.is_none_or(|value| entry.generation == value))
                .map(|(id, _)| id.clone())
                .collect();
            ids.into_iter()
                .filter_map(|id| map.remove(&id).map(|entry| (id, entry.handle)))
                .collect()
        }

        async fn cancel_verifications(&self, generation: Option<super::SessionGeneration>) {
            cancel_verification_entries(self.take_verifications(generation)).await;
        }

        async fn discard_pending_login(&self, pending: ProductionPendingLogin) {
            #[cfg(test)]
            let logout_calls = self.pending_login_logout_calls.clone();
            let cleanup = tokio::spawn(async move {
                cleanup_pending_login(pending).await;
                #[cfg(test)]
                logout_calls.fetch_add(1, Ordering::SeqCst);
            });
            // Await the detached cleanup normally; dropping this caller future
            // detaches the spawned task, so caller cancellation cannot suppress
            // the task abort or authenticated SDK logout.
            let _ = cleanup.await;
        }

        async fn cancel_pending_login(&self) {
            let (active, pending) = {
                let mut active_guard = self.active_login_cancel.lock().await;
                let mut pending_guard = self.pending_login.lock().await;
                (active_guard.take(), pending_guard.take())
            };
            // A poll that already took the pending flow out of the slot still
            // owns its cancel token here, so cancellation during rename or
            // install reaches it too.
            if let Some(active) = active {
                active.cancel.cancel();
            }
            if let Some(pending) = pending {
                self.discard_pending_login(pending).await;
            }
        }

        async fn install_live(
            &self,
            sdk: Arc<SdkMatrix>,
            own_user: UserId,
            own_device: MatrixDeviceId,
        ) -> Result<super::InstalledSession, EngineError> {
            self.install_live_with_previous(sdk, own_user, own_device)
                .await
                .map(|(session, _)| session)
        }

        async fn install_live_with_previous(
            &self,
            sdk: Arc<SdkMatrix>,
            own_user: UserId,
            own_device: MatrixDeviceId,
        ) -> Result<(super::InstalledSession, Option<Arc<LiveShared>>), EngineError> {
            self.install_live_guarded(sdk, own_user, own_device, None)
                .await
        }

        async fn install_live_if_previous(
            &self,
            sdk: Arc<SdkMatrix>,
            own_user: UserId,
            own_device: MatrixDeviceId,
            expected_previous: Option<super::SessionGeneration>,
        ) -> Result<super::InstalledSession, EngineError> {
            self.install_live_guarded(sdk, own_user, own_device, Some(expected_previous))
                .await
                .map(|(session, _)| session)
        }

        async fn install_live_guarded(
            &self,
            sdk: Arc<SdkMatrix>,
            own_user: UserId,
            own_device: MatrixDeviceId,
            expected_previous: Option<Option<super::SessionGeneration>>,
        ) -> Result<(super::InstalledSession, Option<Arc<LiveShared>>), EngineError> {
            if self.shutdown_token.is_cancelled() {
                return Err(EngineError::BackendUnavailable(
                    "matrix backend is shutting down".into(),
                ));
            }
            let (generation, live, lifecycle_epoch) = {
                let _guard = self.install_lock.lock().await;
                if self.shutdown_token.is_cancelled() {
                    return Err(EngineError::BackendUnavailable(
                        "matrix backend is shutting down".into(),
                    ));
                }
                if let Some(expected) = expected_previous {
                    let current = self
                        .live
                        .lock()
                        .expect("live mutex poisoned")
                        .as_ref()
                        .map(|live| live.generation);
                    // Compare Option values directly so a logout that removed the
                    // previous session (current == None) conflicts with an
                    // expected installed generation instead of being accepted.
                    if previous_generation_conflicts(expected, current) {
                        return Err(EngineError::Busy(
                            "Matrix session changed during restore; retry".into(),
                        ));
                    }
                }
                if sdk.is_store_poisoned() {
                    return Err(EngineError::BackendUnavailable(
                        "privacy policy violation poisoned the SDK store; discard the profile state and log in with a fresh store"
                            .into(),
                    ));
                }
                #[cfg(test)]
                if self.fail_next_install.swap(false, Ordering::SeqCst) {
                    return Err(EngineError::Backend("injected install_live failure".into()));
                }
                let generation = self
                    .next_session_generation
                    .fetch_add(1, Ordering::SeqCst)
                    .wrapping_add(1)
                    .max(1);
                let live = Arc::new(LiveShared::new(
                    sdk,
                    own_user.clone(),
                    own_device.clone(),
                    generation,
                ));
                let lifecycle_epoch = self.lifecycle_epoch.load(Ordering::SeqCst);
                (generation, live, lifecycle_epoch)
            };
            // Refresh the new directory before stopping or replacing an
            // existing live session so an install failure leaves the prior
            // session and its sync loop intact. The network fetch runs outside
            // install_lock so shutdown/logout never wait on homeserver I/O,
            // and shutdown cancellation aborts the fetch.
            #[cfg(test)]
            let refresh_gate = self
                .install_refresh_gates
                .lock()
                .expect("install refresh gate mutex poisoned")
                .pop();
            let refresh = async {
                #[cfg(test)]
                if let Some(gate) = refresh_gate.as_ref() {
                    gate.block().await;
                }
                #[cfg(test)]
                if self.skip_next_install_refresh.swap(false, Ordering::SeqCst) {
                    return Ok::<_, SdkError>((Vec::new(), Vec::new()));
                }
                live.refresh_directory().await
            };
            let (_, _missing) = tokio::select! {
                biased;
                () = self.shutdown_token.cancelled() => {
                    return Err(EngineError::BackendUnavailable(
                        "matrix backend is shutting down".into(),
                    ));
                }
                result = refresh => result
                    .map_err(|error| EngineError::Backend(error.to_string()))?,
            };
            let own_key = live.own_key.lock().expect("own key mutex poisoned").clone();
            let identity = OwnIdentity {
                user_id: own_user.as_str().to_owned(),
                device_id: own_device.as_str().to_owned(),
                device_key: own_key.as_ref().map(|key| key.as_str().to_owned()),
            };
            let _guard = self.install_lock.lock().await;
            if self.shutdown_token.is_cancelled() {
                return Err(EngineError::BackendUnavailable(
                    "matrix backend is shutting down".into(),
                ));
            }
            if let Some(expected) = expected_previous {
                let current = self
                    .live
                    .lock()
                    .expect("live mutex poisoned")
                    .as_ref()
                    .map(|live| live.generation);
                if previous_generation_conflicts(expected, current) {
                    return Err(EngineError::Busy(
                        "Matrix session changed during restore; retry".into(),
                    ));
                }
            }
            if self.lifecycle_epoch.load(Ordering::SeqCst) != lifecycle_epoch {
                return Err(EngineError::Busy(
                    "Matrix session changed during install; retry".into(),
                ));
            }
            let previous_live = self
                .live
                .lock()
                .expect("live mutex poisoned")
                .as_ref()
                .cloned();
            let previous_generation = previous_live.as_ref().map(|current| current.generation);
            // From the moment teardown of the previous sync owner starts,
            // cancellation before publication must leave no published live
            // session behind. The guard clears the previous live generation
            // and advances the epoch fail-closed if this future is dropped.
            let mut rollback = InstallRollback::new(self, previous_generation);
            self.stop_sync().await;
            self.cancel_verifications(None).await;
            let (tx, rx) = mpsc::channel(64);
            // Acquire every publication lock before mutating live state so the
            // only cancellation points happen before or during rollback-safe
            // setup; once published there is no await left that could drop an
            // install halfway through replacing the live session and sync loop.
            let _approval_guard = self.approval_directory.lock().await;
            let mut inbound_rx_guard = self.inbound_rx.lock().await;
            let mut sync_task_guard = self.sync_task.lock().await;
            if self.shutdown_token.is_cancelled() {
                return Err(EngineError::BackendUnavailable(
                    "matrix backend is shutting down".into(),
                ));
            }
            // Hold the common approval/directory serialization across
            // snapshotting approvals, applying them to the new directory,
            // publishing the live session and replacing the sync owner so a
            // concurrent sync_approvals cannot target the old session and leave
            // the new directory with an older approval snapshot.
            let approvals = self
                .approvals
                .lock()
                .expect("approvals mutex poisoned")
                .clone();
            live.apply_approvals(&approvals);
            let source: Arc<dyn FilteredSyncSource> = Arc::new(ProductionSyncSource {
                live: live.clone(),
                approvals: self.approvals.clone(),
                approval_directory: self.approval_directory.clone(),
                auth_refresh: self.auth_refresh.clone(),
            });
            let handle =
                spawn_filtered_sync(source, tx, CancellationToken::new(), SyncTiming::default());
            self.privacy_poisoned.store(false, Ordering::SeqCst);
            *self.live.lock().expect("live mutex poisoned") = Some(live.clone());
            self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
            *inbound_rx_guard = Some(rx);
            *sync_task_guard = Some(handle);
            rollback.disarm();
            let stale_verifications = previous_generation
                .map(|generation| self.take_verifications(Some(generation)))
                .unwrap_or_default();
            drop(sync_task_guard);
            drop(inbound_rx_guard);
            drop(_approval_guard);
            if !stale_verifications.is_empty() {
                // Cancel any verification that raced the install while still
                // bound to the previous live generation; never touch flows
                // started on the newly published generation. The map removal
                // above is synchronous, so the detached cleanup cannot race
                // publication or block the install after it became visible.
                tokio::spawn(cancel_verification_entries(stale_verifications));
            }
            Ok((
                super::InstalledSession {
                    identity,
                    generation,
                },
                previous_live,
            ))
        }

        /// Re-publish the live session replaced by a rejected login candidate
        /// after post-install cancellation. The exact previous installation
        /// (generation and identity) is restored with a fresh sync owner so
        /// engine credentials and binding stay coherent. Returns false without
        /// touching live state if a newer installation/logout already replaced
        /// the candidate.
        async fn restore_prior_live_after_cancelled_install(
            &self,
            candidate: &super::InstalledSession,
            previous: Arc<LiveShared>,
        ) -> bool {
            let candidate_live = {
                let _guard = self.install_lock.lock().await;
                let matches_candidate = |live: &LiveShared| {
                    live.generation == candidate.generation
                        && live.own_user.as_str() == candidate.identity.user_id
                        && live.own_device.as_str() == candidate.identity.device_id
                };
                let matches_now = self
                    .live
                    .lock()
                    .expect("live mutex poisoned")
                    .as_ref()
                    .is_some_and(|live| matches_candidate(live));
                if !matches_now {
                    return false;
                }
                self.stop_sync().await;
                self.cancel_verifications(Some(candidate.generation)).await;
                let _approval_guard = self.approval_directory.lock().await;
                let mut inbound_rx_guard = self.inbound_rx.lock().await;
                let mut sync_task_guard = self.sync_task.lock().await;
                let removed = {
                    let mut slot = self.live.lock().expect("live mutex poisoned");
                    if slot.as_ref().is_some_and(|live| matches_candidate(live)) {
                        slot.take()
                    } else {
                        None
                    }
                };
                let Some(removed) = removed else {
                    return false;
                };
                if !self.shutdown_token.is_cancelled() {
                    let approvals = self
                        .approvals
                        .lock()
                        .expect("approvals mutex poisoned")
                        .clone();
                    previous.apply_approvals(&approvals);
                    let source: Arc<dyn FilteredSyncSource> = Arc::new(ProductionSyncSource {
                        live: previous.clone(),
                        approvals: self.approvals.clone(),
                        approval_directory: self.approval_directory.clone(),
                        auth_refresh: self.auth_refresh.clone(),
                    });
                    let (tx, rx) = mpsc::channel(64);
                    let handle = spawn_filtered_sync(
                        source,
                        tx,
                        CancellationToken::new(),
                        SyncTiming::default(),
                    );
                    *self.live.lock().expect("live mutex poisoned") = Some(previous);
                    self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
                    *inbound_rx_guard = Some(rx);
                    *sync_task_guard = Some(handle);
                } else {
                    self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
                }
                removed
            };
            let _ = candidate_live.sdk.logout().await;
            true
        }

        pub async fn connect_sdk(
            config: SdkConfig,
            own_user: UserId,
            own_device: MatrixDeviceId,
        ) -> Result<Self, EngineError> {
            let sdk = SdkMatrix::connect(&config)
                .await
                .map_err(Self::map_connect_error)?;
            sdk.confirm_identity(Some(&own_user), Some(&own_device))
                .await
                .map_err(|err| EngineError::Backend(err.to_string()))?;
            let inner = Self::new();
            inner
                .install_live(Arc::new(sdk), own_user, own_device)
                .await?;
            Ok(inner)
        }

        fn map_connect_error(error: SdkError) -> EngineError {
            match error {
                SdkError::PrivacyPoisonedStore => EngineError::BackendUnavailable(
                    "privacy policy violation poisoned the SDK store; discard the profile state and log in with a fresh store"
                        .into(),
                ),
                SdkError::Privacy(violation) => {
                    EngineError::LoginDenied(format!("privacy violation: {violation}"))
                }
                other => EngineError::Backend(other.to_string()),
            }
        }

        fn map_login_error(error: SdkError) -> EngineError {
            match error {
                SdkError::LoginUnsupported(message) | SdkError::UnsupportedLogin(message) => {
                    EngineError::LoginUnsupported(message)
                }
                SdkError::BrowserPkceUnsupported => EngineError::LoginUnsupported(
                    "browser PKCE login is unavailable in the linked Matrix SDK build".into(),
                ),
                SdkError::LoginDenied => {
                    EngineError::LoginDenied("authorization was denied".into())
                }
                SdkError::LoginExpired => EngineError::LoginExpired("login expired".into()),
                SdkError::AccountMismatch => EngineError::LoginAccountMismatch(
                    "the account did not match the request".into(),
                ),
                SdkError::Privacy(violation) => {
                    EngineError::LoginDenied(format!("privacy violation: {violation}"))
                }
                other => EngineError::Backend(other.to_string()),
            }
        }

        pub fn start_login<'a>(
            &'a self,
            request: LoginStartRequest,
        ) -> BackendFuture<'a, LoginStart> {
            Box::pin(async move {
                let _login_op = self.login_op_lock.lock().await;
                let user_id = UserId::parse(&request.user)
                    .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
                let (_, server) = user_id
                    .as_str()
                    .split_once(':')
                    .ok_or_else(|| EngineError::InvalidRequest("invalid Matrix user id".into()))?;
                let server_name = mxcat_matrix::identity::ServerName::parse(server)
                    .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
                let explicit = match &request.homeserver {
                    Some(raw) => Some(super::validate_homeserver_override(&server_name, raw)?),
                    None => None,
                };
                let (state_dir, passphrase) = {
                    let guard = self.login_store.lock().await;
                    match (&request.state_dir, &request.passphrase, guard.as_ref()) {
                        (Some(dir), Some(pass), _) => (dir.clone(), pass.expose().to_owned()),
                        (_, _, Some(config)) => {
                            (config.state_dir.clone(), config.passphrase.clone())
                        }
                        _ => {
                            return Err(EngineError::BackendUnavailable(
                                "live login requires a configured secure store passphrase".into(),
                            ));
                        }
                    }
                };
                let device_name = match request.device_name.as_ref() {
                    Some(name) => Some(
                        DeviceDisplayName::parse(name.as_str())
                            .map_err(|err| EngineError::InvalidRequest(err.to_string()))?,
                    ),
                    None => None,
                };
                let mut config = SdkConfig::new(server_name, state_dir, &passphrase)
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                if let Some(raw) = &request.homeserver {
                    config = config.with_homeserver_override(raw).map_err(|err| {
                        EngineError::InvalidRequest(format!("invalid homeserver URL: {err}"))
                    })?;
                }
                let sdk = SdkMatrix::connect(&config)
                    .await
                    .map_err(Self::map_connect_error)?;
                if let Some(expected) = &explicit
                    && (sdk.homeserver().base_url() != expected.base_url()
                        || sdk.homeserver().authority() != expected.authority())
                {
                    return Err(EngineError::BackendUnavailable(
                        "effective homeserver differs from the validated explicit override".into(),
                    ));
                }
                tracing::debug!(
                    homeserver = sdk.homeserver().base_url(),
                    authority = sdk.homeserver().authority(),
                    "resolved Matrix homeserver for login"
                );
                let metadata = sdk.auth_metadata().await.map_err(|error| match error {
                    SdkError::HttpApi(404) => EngineError::LoginUnsupported(
                        "homeserver does not expose Matrix auth_metadata; cannot select a supported login method"
                            .into(),
                    ),
                    other => Self::map_login_error(other),
                })?;
                let homeserver = sdk.homeserver().base_url().to_owned();
                match choose_startup_login(&metadata) {
                    StartupLoginChoice::DeviceCode => {
                        let pending = sdk
                            .start_device_code_login(Some(user_id.clone()))
                            .await
                            .map_err(Self::map_login_error)?;
                        let verification_uri = pending.verification_uri();
                        let verification_uri_complete = pending.verification_uri_complete();
                        let user_code = pending.user_code();
                        let expires_in_ms = pending.expires_in_ms();
                        let device_id = pending.device_id();
                        let expected_device = MatrixDeviceId::parse(&device_id).map_err(|err| {
                            EngineError::Backend(format!(
                                "device-code login returned an invalid device id: {err}"
                            ))
                        })?;
                        let (tx, rx) = oneshot::channel();
                        let cancel = CancellationToken::new();
                        let task_cancel = cancel.clone();
                        let task = tokio::spawn(async move {
                            let result = tokio::select! {
                                biased;
                                () = task_cancel.cancelled() => Err(SdkError::LoginFailed),
                                result = pending.finish() => result,
                            };
                            let _ = tx.send(result);
                        });
                        let sdk = Arc::new(sdk);
                        // matrix-sdk 0.21.0 `DeviceCodeLogin` exposes `expires_in()` but
                        // no public poll-interval accessor; the SDK's `finish()` task owns
                        // the RFC 8628 polling loop and slow_down handling. This outer
                        // interval is only the daemon/IPC poll cadence.
                        let interval_ms = 5_000;
                        let active_cancel = cancel.clone();
                        let mut active_guard = self.active_login_cancel.lock().await;
                        let old_pending = {
                            let mut guard = self.pending_login.lock().await;
                            let old = guard.replace(ProductionPendingLogin {
                                flow_id: request.flow_id.clone(),
                                sdk,
                                expected_user: user_id,
                                expected_device: Some(expected_device),
                                device_name: device_name.clone(),
                                receiver: rx,
                                task,
                                cancel,
                                expires_at_ms: request.now_ms.saturating_add(expires_in_ms),
                                homeserver: homeserver.clone(),
                            });
                            *active_guard = Some(ActiveLogin {
                                cancel: active_cancel,
                            });
                            old
                        };
                        drop(active_guard);
                        if let Some(old) = old_pending {
                            self.discard_pending_login(old).await;
                        }
                        Ok(LoginStart {
                            state: "device_code_pending".to_owned(),
                            method: "device_code".to_owned(),
                            credentials: None,
                            verification_uri: Some(verification_uri),
                            verification_uri_complete,
                            user_code: Some(user_code),
                            interval_ms: Some(interval_ms),
                            expires_in_ms: Some(expires_in_ms),
                            expected_device: Some(device_id),
                            homeserver: Some(homeserver),
                        })
                    }
                    StartupLoginChoice::BrowserPkce => {
                        let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|_| {
                            EngineError::LoginUnsupported(
                                "browser PKCE login requires a loopback callback listener, which could not be bound in this headless session"
                                    .into(),
                            )
                        })?;
                        let addr = listener.local_addr().map_err(|_| {
                            EngineError::LoginUnsupported(
                                "browser PKCE loopback callback listener has no local address"
                                    .into(),
                            )
                        })?;
                        let redirect_uri = format!("http://127.0.0.1:{}/callback", addr.port());
                        let pending = sdk
                            .start_browser_pkce_login(&redirect_uri, Some(user_id.clone()), None)
                            .await
                            .map_err(Self::map_login_error)?;
                        let url = pending.url().to_owned();
                        if !url.starts_with("https://")
                            || url.contains('@')
                            || url.chars().any(|character| {
                                character.is_whitespace() || character.is_control()
                            })
                        {
                            pending.abort().await;
                            return Err(EngineError::LoginUnsupported(
                                "homeserver returned an unsafe browser authorization URL".into(),
                            ));
                        }
                        let (tx, rx) = oneshot::channel();
                        let cancel = CancellationToken::new();
                        let task_cancel = cancel.clone();
                        let task = tokio::spawn(async move {
                            let result = run_browser_pkce_login(
                                listener,
                                redirect_uri,
                                pending,
                                task_cancel,
                            )
                            .await;
                            let _ = tx.send(result);
                        });
                        let sdk = Arc::new(sdk);
                        let active_cancel = cancel.clone();
                        let mut active_guard = self.active_login_cancel.lock().await;
                        let old_pending = {
                            let mut guard = self.pending_login.lock().await;
                            let old = guard.replace(ProductionPendingLogin {
                                flow_id: request.flow_id.clone(),
                                sdk,
                                expected_user: user_id,
                                expected_device: None,
                                device_name,
                                receiver: rx,
                                task,
                                cancel,
                                expires_at_ms: request
                                    .now_ms
                                    .saturating_add(BROWSER_PKCE_EXPIRY_MS),
                                homeserver: homeserver.clone(),
                            });
                            *active_guard = Some(ActiveLogin {
                                cancel: active_cancel,
                            });
                            old
                        };
                        drop(active_guard);
                        if let Some(old) = old_pending {
                            self.discard_pending_login(old).await;
                        }
                        Ok(LoginStart {
                            state: "browser_pkce_pending".to_owned(),
                            method: "browser_pkce".to_owned(),
                            credentials: None,
                            verification_uri: Some(url),
                            verification_uri_complete: None,
                            user_code: None,
                            interval_ms: Some(BROWSER_PKCE_POLL_MS),
                            expires_in_ms: Some(BROWSER_PKCE_EXPIRY_MS),
                            expected_device: None,
                            homeserver: Some(homeserver),
                        })
                    }
                    StartupLoginChoice::Unsupported(diagnostic) => {
                        Err(EngineError::LoginUnsupported(diagnostic))
                    }
                }
            })
        }

        #[cfg_attr(not(test), allow(dead_code))]
        pub fn poll_login<'a>(&'a self, now_ms: u64) -> BackendFuture<'a, LoginPollOutcome> {
            self.poll_login_bound(now_ms, None)
        }

        pub fn poll_login_for<'a>(
            &'a self,
            now_ms: u64,
            flow_id: &'a str,
        ) -> BackendFuture<'a, LoginPollOutcome> {
            self.poll_login_bound(now_ms, Some(flow_id))
        }

        fn poll_login_bound<'a>(
            &'a self,
            now_ms: u64,
            expected_flow_id: Option<&'a str>,
        ) -> BackendFuture<'a, LoginPollOutcome> {
            Box::pin(async move {
                let _login_op = self.login_op_lock.lock().await;
                let outcome = self.poll_login_locked(now_ms, expected_flow_id).await;
                let pending_finished = self.pending_login.lock().await.is_none();
                if !matches!(
                    outcome,
                    Ok(LoginPollOutcome::Pending | LoginPollOutcome::SlowDown)
                ) && pending_finished
                {
                    self.active_login_cancel.lock().await.take();
                }
                outcome
            })
        }

        pub fn cancel_login<'a>(&'a self) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                self.cancel_pending_login().await;
                Ok(())
            })
        }

        async fn poll_login_locked(
            &self,
            now_ms: u64,
            expected_flow_id: Option<&str>,
        ) -> Result<LoginPollOutcome, EngineError> {
            let mut guard = self.pending_login.lock().await;
            let Some(pending) = guard.as_mut() else {
                return Ok(LoginPollOutcome::Failed("no pending login".into()));
            };
            if let Some(expected) = expected_flow_id
                && pending.flow_id != expected
            {
                return Ok(LoginPollOutcome::Failed(
                    "login flow was replaced; stale poll ignored".into(),
                ));
            }
            let cancelled = pending.cancel.is_cancelled();
            let expired = now_ms >= pending.expires_at_ms;
            if cancelled || expired {
                let old = guard.take();
                drop(guard);
                if let Some(old) = old {
                    self.discard_pending_login(old).await;
                }
                return Ok(if cancelled {
                    LoginPollOutcome::Failed("login was cancelled".into())
                } else {
                    LoginPollOutcome::ExpiredToken
                });
            }
            match pending.receiver.try_recv() {
                Ok(Ok(info)) => {
                    let pending = guard.take().expect("pending login present");
                    drop(guard);
                    let mut pending = PendingLoginCleanupGuard::new(self, pending);
                    let cancel = pending.pending().cancel.clone();
                    let _ = (&mut pending.pending_mut().task).await;
                    if cancel.is_cancelled() {
                        let old = pending.disarm();
                        self.discard_pending_login(old).await;
                        return Ok(LoginPollOutcome::Failed("login was cancelled".into()));
                    }
                    let own_user = info.whoami.user_id.clone();
                    let Some(own_device) = info.whoami.device_id.clone() else {
                        let old = pending.disarm();
                        self.discard_pending_login(old).await;
                        return Ok(LoginPollOutcome::AccountMismatch);
                    };
                    let matches = own_user == pending.pending().expected_user
                        && !info.whoami.is_guest
                        && pending
                            .pending()
                            .expected_device
                            .as_ref()
                            .is_none_or(|expected| *expected == own_device);
                    if !matches {
                        let old = pending.disarm();
                        self.discard_pending_login(old).await;
                        return Ok(LoginPollOutcome::AccountMismatch);
                    }
                    if let Some(device_name) = pending.pending().device_name.clone() {
                        match pending
                            .pending()
                            .sdk
                            .set_own_device_display_name(&own_device, &device_name)
                            .await
                        {
                            Ok(()) => {
                                tracing::debug!(
                                    device = %own_device,
                                    "set Matrix device display name"
                                );
                            }
                            Err(error) => {
                                // A cosmetic device label must not discard a
                                // confirmed login; surface a redacted warning
                                // and keep the server-assigned name.
                                tracing::warn!(
                                    device = %own_device,
                                    error = %error,
                                    "could not set Matrix device display name; login continues with the server-assigned name"
                                );
                            }
                        }
                    }
                    if cancel.is_cancelled() {
                        let old = pending.disarm();
                        self.discard_pending_login(old).await;
                        return Ok(LoginPollOutcome::Failed("login was cancelled".into()));
                    }
                    let credentials =
                        match stored_from_sdk_session(&info, now_ms, &pending.pending().homeserver)
                        {
                            Ok(credentials) => credentials,
                            Err(error) => {
                                let old = pending.disarm();
                                self.discard_pending_login(old).await;
                                return Err(error);
                            }
                        };
                    let confirmation = LoginConfirmation {
                        user_id: own_user.as_str().to_owned(),
                        device_id: own_device.as_str().to_owned(),
                        is_guest: info.whoami.is_guest,
                    };
                    let (session, previous_live) = match self
                        .install_live_with_previous(
                            pending.pending().sdk.clone(),
                            own_user,
                            own_device,
                        )
                        .await
                    {
                        Ok(installed) => installed,
                        Err(error) => {
                            // The SDK authenticated on the server but failed
                            // before becoming the live session: revoke and
                            // release it rather than leaking an orphan session.
                            #[cfg(test)]
                            self.install_failure_cleanups.fetch_add(1, Ordering::SeqCst);
                            let old = pending.disarm();
                            self.discard_pending_login(old).await;
                            return Err(error);
                        }
                    };
                    if cancel.is_cancelled() {
                        let restored_prior = match previous_live {
                            Some(previous) => {
                                self.restore_prior_live_after_cancelled_install(&session, previous)
                                    .await
                            }
                            None => false,
                        };
                        if !restored_prior {
                            let _ = self.logout_session(&session).await;
                        }
                        let _ = pending.disarm();
                        return Ok(LoginPollOutcome::Failed("login was cancelled".into()));
                    }
                    let _ = pending.disarm();
                    Ok(LoginPollOutcome::Success {
                        confirmation,
                        credentials,
                        session,
                    })
                }
                Ok(Err(err)) => {
                    let old = guard.take();
                    drop(guard);
                    if let Some(old) = old {
                        self.discard_pending_login(old).await;
                    }
                    Ok(match err {
                        SdkError::LoginDenied => LoginPollOutcome::AccessDenied,
                        SdkError::LoginExpired => LoginPollOutcome::ExpiredToken,
                        SdkError::AccountMismatch => LoginPollOutcome::AccountMismatch,
                        SdkError::PrivacyRoomContentInStore => LoginPollOutcome::Failed(
                            "stored session contains room content; login cancelled".into(),
                        ),
                        SdkError::PrivacyPoisonedStore => LoginPollOutcome::Failed(
                            "privacy policy violation poisoned the SDK store; discard the profile state and use a fresh store"
                                .into(),
                        ),
                        other => LoginPollOutcome::Failed(other.to_string()),
                    })
                }
                Err(oneshot::error::TryRecvError::Empty) => {
                    if pending.cancel.is_cancelled() {
                        let old = guard.take();
                        drop(guard);
                        if let Some(old) = old {
                            self.discard_pending_login(old).await;
                        }
                        return Ok(LoginPollOutcome::Failed("login was cancelled".into()));
                    }
                    Ok(LoginPollOutcome::Pending)
                }
                Err(oneshot::error::TryRecvError::Closed) => {
                    let old = guard.take();
                    drop(guard);
                    if let Some(old) = old {
                        self.discard_pending_login(old).await;
                    }
                    Ok(LoginPollOutcome::Failed(
                        "login task ended without a result".into(),
                    ))
                }
            }
        }

        pub fn restore_session<'a>(&'a self, request: RestoreSessionRequest) -> RestoreFuture<'a> {
            Box::pin(async move {
                let previous_generation = self
                    .live
                    .lock()
                    .expect("live mutex poisoned")
                    .as_ref()
                    .map(|live| live.generation);
                let (state_dir, passphrase) = {
                    let guard = self.login_store.lock().await;
                    match (&request.state_dir, &request.passphrase, guard.as_ref()) {
                        (Some(state_dir), Some(passphrase), _) => {
                            (state_dir.clone(), passphrase.expose().to_owned())
                        }
                        (_, _, Some(config)) => {
                            (config.state_dir.clone(), config.passphrase.clone())
                        }
                        _ => {
                            return Err(RestoreFailure::from(EngineError::BackendUnavailable(
                                "session restore requires a configured secure store passphrase"
                                    .into(),
                            )));
                        }
                    }
                };
                let stored = request.credentials;
                let matrix_credentials = sdk_credentials_from_stored(&stored)?;
                let (_, server) = stored
                    .user_id
                    .split_once(':')
                    .ok_or_else(|| EngineError::InvalidRequest("invalid Matrix user id".into()))?;
                let server_name = mxcat_matrix::identity::ServerName::parse(server)
                    .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
                let mut config = SdkConfig::new(server_name, &state_dir, &passphrase)
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                if let Ok(with_stored_override) =
                    config.clone().with_homeserver_override(&stored.homeserver)
                {
                    config = with_stored_override;
                }
                let sdk = SdkMatrix::connect(&config)
                    .await
                    .map_err(Self::map_connect_error)?;
                if !homeserver_urls_equal(sdk.homeserver().base_url(), &stored.homeserver) {
                    return Err(RestoreFailure::from(EngineError::LoginRequired(
                        "stored Matrix homeserver does not match the resolved homeserver; run mxcat login"
                            .into(),
                    )));
                }
                let restore_error =
                    |sdk_error: SdkError, rotated: Option<MatrixCredentials>| -> RestoreFailure {
                        restore_failure_from_sdk_error(sdk_error, rotated, &stored, request.now_ms)
                    };
                let mut refreshed_credentials = None;
                let refreshed = match sdk
                    .restore_oauth_session(&matrix_credentials, request.now_ms)
                    .await
                {
                    Ok(refreshed) => refreshed,
                    Err(error) => {
                        let (sdk_error, rotated) = error.into_restore_parts();
                        return Err(restore_error(sdk_error, rotated));
                    }
                };
                if let Some(refreshed) = refreshed {
                    let Some(refreshed_stored) =
                        validated_refreshed_stored(&stored, refreshed, request.now_ms)
                    else {
                        let _ = sdk.logout().await;
                        return Err(restore_error(SdkError::AccountMismatch, None));
                    };
                    refreshed_credentials = Some(refreshed_stored);
                }
                let expected_user = UserId::parse(&stored.user_id)
                    .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
                let expected_device = MatrixDeviceId::parse(&stored.device_id)
                    .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
                if let Err(error) = sdk
                    .confirm_identity(Some(&expected_user), Some(&expected_device))
                    .await
                {
                    // Reuse restore-error classification so a second identity
                    // authentication failure is LoginRequired instead of a
                    // generic backend error, while preserving any rotated
                    // credentials captured and validated before this step.
                    return Err(RestoreFailure {
                        error: classify_restore_sdk_error(error),
                        refreshed_credentials: refreshed_credentials.take(),
                    });
                }
                let session = match self
                    .install_live_if_previous(
                        Arc::new(sdk),
                        expected_user,
                        expected_device,
                        previous_generation,
                    )
                    .await
                {
                    Ok(session) => session,
                    Err(error) => {
                        return Err(RestoreFailure {
                            error,
                            refreshed_credentials,
                        });
                    }
                };
                Ok(RestoreOutcome {
                    session: Some(session),
                    refreshed_credentials,
                })
            })
        }

        pub fn refresh_session<'a>(&'a self, now_ms: u64) -> BackendFuture<'a, RefreshOutcome> {
            Box::pin(async move {
                let live = self.ensure_live()?;
                let refresh = match live.sdk.refresh_oauth_session_async(now_ms).await {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        let (source, rotated) = error.into_restore_parts();
                        let Some(rotated) = rotated else {
                            return Err(EngineError::Backend(source.to_string()));
                        };
                        let stored = stored_from_matrix_credentials(rotated, now_ms)?;
                        if stored.user_id != live.own_user.as_str()
                            || stored.device_id != live.own_device.as_str()
                        {
                            let _ = live.sdk.logout().await;
                            return Ok(RefreshOutcome::Terminal {
                                message:
                                    "session refresh changed account or device; login required"
                                        .into(),
                            });
                        }
                        return Ok(RefreshOutcome::RotatedUnconfirmed {
                            credentials: stored,
                            message: source.to_string(),
                        });
                    }
                };
                match refresh {
                    Ok(refreshed) => {
                        let confirmation = LoginConfirmation {
                            user_id: refreshed.whoami.user_id.as_str().to_owned(),
                            device_id: refreshed
                                .whoami
                                .device_id
                                .as_ref()
                                .map(|device| device.as_str().to_owned())
                                .unwrap_or_default(),
                            is_guest: refreshed.whoami.is_guest,
                        };
                        let stored = stored_from_matrix_credentials(refreshed.credentials, now_ms)?;
                        Ok(RefreshOutcome::Refreshed {
                            confirmation,
                            credentials: stored,
                        })
                    }
                    Err(RefreshClass::Terminal(reason)) => {
                        let removed = {
                            let _guard = self.install_lock.lock().await;
                            let current_matches = self
                                .live
                                .lock()
                                .expect("live mutex poisoned")
                                .as_ref()
                                .is_some_and(|current| current.generation == live.generation);
                            if current_matches {
                                self.stop_sync().await;
                                let removed = {
                                    let mut slot = self.live.lock().expect("live mutex poisoned");
                                    if slot.as_ref().is_some_and(|current| {
                                        current.generation == live.generation
                                    }) {
                                        let removed = slot.take();
                                        if removed.is_some() {
                                            self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
                                        }
                                        removed
                                    } else {
                                        None
                                    }
                                };
                                self.cancel_verifications(Some(live.generation)).await;
                                removed
                            } else {
                                None
                            }
                        };
                        if let Some(live) = removed {
                            let _ = live.sdk.logout().await;
                        }
                        Ok(RefreshOutcome::Terminal { message: reason })
                    }
                    Err(RefreshClass::Transient(reason)) => {
                        Ok(RefreshOutcome::Transient { message: reason })
                    }
                }
            })
        }

        pub fn list_devices<'a>(&'a self) -> BackendFuture<'a, Vec<DirectoryDevice>> {
            Box::pin(async move {
                let live = self.ensure_live()?;
                let _ = match live.refresh_directory().await {
                    Ok(result) => result,
                    Err(SdkError::AuthenticationRequired) => {
                        refresh_live_credentials(
                            &live,
                            &self.auth_refresh,
                            crate::engine::proto::now_ms(),
                        )
                        .await?;
                        live.refresh_directory()
                            .await
                            .map_err(|err| EngineError::Backend(err.to_string()))?
                    }
                    Err(err) => return Err(EngineError::Backend(err.to_string())),
                };
                {
                    let _approval_guard = self.approval_directory.lock().await;
                    let approvals = self
                        .approvals
                        .lock()
                        .expect("approvals mutex poisoned")
                        .clone();
                    live.apply_approvals(&approvals);
                }
                let directory = live.directory_snapshot();
                let mut devices = Vec::new();
                for summary in directory.list() {
                    let record = directory.get(&summary.device_id);
                    let key = record.and_then(|record| record.key.clone());
                    let verified = record.is_some_and(|record| {
                        record.verification == VerificationState::Verified
                            && !record.session_revoked
                    });
                    let cross_signed_by_owner = record.is_some_and(|record| {
                        record.cross_signed_by_owner && !record.session_revoked
                    });
                    devices.push(DirectoryDevice {
                        device_id: summary.device_id.as_str().to_owned(),
                        label: summary.label,
                        key: key.map(|key| key.as_str().to_owned()),
                        verified,
                        cross_signed_by_owner,
                    });
                }
                Ok(devices)
            })
        }

        pub fn logout<'a>(&'a self) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                let live = {
                    let _guard = self.install_lock.lock().await;
                    self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
                    self.stop_sync().await;
                    let live = self.live.lock().expect("live mutex poisoned").take();
                    self.cancel_verifications(None).await;
                    live
                };
                let Some(live) = live else {
                    return Err(EngineError::BackendUnavailable(
                        "no live Matrix session is attached".into(),
                    ));
                };
                live.sdk
                    .logout()
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))
            })
        }

        pub fn logout_session<'a>(
            &'a self,
            expected: &'a super::InstalledSession,
        ) -> BackendFuture<'a, bool> {
            Box::pin(async move {
                let live = {
                    let _guard = self.install_lock.lock().await;
                    let matches = self
                        .live
                        .lock()
                        .expect("live mutex poisoned")
                        .as_ref()
                        .is_some_and(|live| {
                            live.generation == expected.generation
                                && live.own_user.as_str() == expected.identity.user_id
                                && live.own_device.as_str() == expected.identity.device_id
                        });
                    if !matches {
                        return Ok(false);
                    }
                    self.stop_sync().await;
                    let live = self.live.lock().expect("live mutex poisoned").take();
                    if live.is_some() {
                        self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
                    }
                    self.cancel_verifications(Some(expected.generation)).await;
                    live
                };
                let Some(live) = live else {
                    return Ok(false);
                };
                live.sdk
                    .logout()
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                Ok(true)
            })
        }

        pub fn send_protocol<'a>(
            &'a self,
            recipient: &'a str,
            message: Message,
        ) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                let kind = message.kind.as_str();
                let session = message.session.as_ref().map(|value| value.as_str());
                let attempt = message.attempt.as_ref().map(|value| value.as_str());
                tracing::debug!(
                    kind,
                    recipient_device = %recipient,
                    session = ?session,
                    attempt = ?attempt,
                    "sending protocol message"
                );
                let result: Result<(), EngineError> = async {
                    let live = self.ensure_live()?;
                    let recipient_device = MatrixDeviceId::parse(recipient).map_err(|_| {
                        EngineError::InvalidRequest("invalid recipient device".into())
                    })?;
                    if message.to.as_str() != recipient_device.as_str() {
                        return Err(EngineError::InvalidRequest(
                            "protocol recipient does not match message target".into(),
                        ));
                    }
                    let bytes = message
                        .to_json_bytes()
                        .map_err(|err| EngineError::Protocol(err.to_string()))?;
                    let directory = live.directory_snapshot();
                    let request = {
                        let signaling = live.signaling.lock().expect("signaling mutex poisoned");
                        signaling
                            .prepare_send(
                                &directory,
                                &recipient_device,
                                EventFamily::Protocol,
                                &bytes,
                            )
                            .map_err(|err| EngineError::AuthDenied(err.to_string()))?
                    };
                    let failures = live
                        .sdk
                        .send_encrypted_custom(
                            &request.event_type,
                            &request.recipient_user,
                            &request.recipient_device,
                            &request.payload,
                        )
                        .await
                        .map_err(|err| EngineError::Backend(err.to_string()))?;
                    SignalingService::interpret_send_result(failures)
                        .map_err(|err| EngineError::Backend(err.to_string()))?;
                    Ok(())
                }
                .await;
                match &result {
                    Ok(()) => tracing::debug!(
                        kind,
                        recipient_device = %recipient,
                        session = ?session,
                        attempt = ?attempt,
                        "protocol message sent"
                    ),
                    Err(error) => tracing::debug!(
                        kind,
                        recipient_device = %recipient,
                        session = ?session,
                        attempt = ?attempt,
                        %error,
                        "protocol message send failed"
                    ),
                }
                result
            })
        }

        fn validate_enrollment_send_for_live(
            live: &LiveShared,
            directory: &DeviceDirectory,
            recipient_device: &MatrixDeviceId,
            message: &EnrollmentMessage,
        ) -> Result<(), EngineError> {
            super::validate_enrollment_send(
                live.own_device.as_str(),
                recipient_device.as_str(),
                message,
            )?;
            let approver_is_own = message.approver.as_ref().map(|device| device.as_str())
                == Some(live.own_device.as_str());
            if message.kind == EnrollmentKind::EnrollmentDenial && !approver_is_own {
                super::validate_relayed_denial_requester(
                    directory,
                    recipient_device.as_str(),
                    message,
                )?;
            }
            Ok(())
        }

        pub fn send_enrollment<'a>(
            &'a self,
            recipient: &'a str,
            message: EnrollmentMessage,
        ) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                let live = self.ensure_live()?;
                let recipient_device = MatrixDeviceId::parse(recipient)
                    .map_err(|_| EngineError::InvalidRequest("invalid recipient device".into()))?;
                let directory = live.directory_snapshot();
                Self::validate_enrollment_send_for_live(
                    &live,
                    &directory,
                    &recipient_device,
                    &message,
                )?;
                let bytes = message
                    .to_json_bytes()
                    .map_err(|err| EngineError::Protocol(err.to_string()))?;
                let request = {
                    let signaling = live.signaling.lock().expect("signaling mutex poisoned");
                    signaling
                        .prepare_send(
                            &directory,
                            &recipient_device,
                            EventFamily::Enrollment,
                            &bytes,
                        )
                        .map_err(|err| EngineError::AuthDenied(err.to_string()))?
                };
                let failures = live
                    .sdk
                    .send_encrypted_custom(
                        &request.event_type,
                        &request.recipient_user,
                        &request.recipient_device,
                        &request.payload,
                    )
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                SignalingService::interpret_send_result(failures).map_err(|err| match err {
                    SignalingError::RecipientFailed(failures) => {
                        let summary = failures
                            .iter()
                            .map(|(user, devices)| format!("{user}: {}", devices.join(",")))
                            .collect::<Vec<_>>()
                            .join("; ");
                        EngineError::Backend(format!(
                            "enrollment delivery failed for recipients: {summary}"
                        ))
                    }
                    other => EngineError::Backend(other.to_string()),
                })?;
                Ok(())
            })
        }

        async fn deliver_control_event(
            &self,
            control: super::super::sync::SyncControl,
        ) -> Result<InboundEvent, EngineError> {
            if matches!(control, super::super::sync::SyncControl::PrivacyPoisoned(_)) {
                self.privacy_poisoned.store(true, Ordering::SeqCst);
                if let Some(live) = self.live_snapshot()
                    && let Err(error) = live.sdk.mark_store_poisoned()
                {
                    tracing::error!(
                        %error,
                        "failed to persist privacy poison marker; failing closed"
                    );
                    return Err(EngineError::PoisonPersistence(error.to_string()));
                }
            }
            Ok(InboundEvent::Sync(control))
        }

        pub fn next_inbound<'a>(&'a self) -> BackendFuture<'a, Option<InboundEvent>> {
            Box::pin(async move {
                let _inbound_wait = self.inbound_wait_lock.lock().await;
                let poisoned = self.privacy_poisoned.load(Ordering::SeqCst)
                    || self
                        .live_snapshot()
                        .is_some_and(|live| live.sdk.is_store_poisoned());
                if poisoned {
                    self.privacy_poisoned.store(true, Ordering::SeqCst);
                    // A concurrent operation can set the poison flag after the
                    // sync loop queued its typed control event. Drain queued
                    // control events (dropping any queued inbound payloads)
                    // before returning the suppressed BackendUnavailable so the
                    // actor still observes PrivacyPoisoned and stops admissions.
                    let queued_control = {
                        let mut rx_guard = self.inbound_rx.lock().await;
                        let mut found = None;
                        if let Some(rx) = rx_guard.as_mut() {
                            loop {
                                match rx.try_recv() {
                                    Ok(SyncLoopEvent::Control(control)) => {
                                        if matches!(
                                            &control,
                                            super::super::sync::SyncControl::PrivacyPoisoned(_)
                                        ) {
                                            found = Some(control);
                                            break;
                                        }
                                    }
                                    Ok(SyncLoopEvent::Inbound(_)) => continue,
                                    Err(mpsc::error::TryRecvError::Empty)
                                    | Err(mpsc::error::TryRecvError::Disconnected) => break,
                                }
                            }
                        }
                        found
                    };
                    if let Some(control) = queued_control {
                        return self.deliver_control_event(control).await.map(Some);
                    }
                    return Err(EngineError::BackendUnavailable(
                        "privacy policy violation poisoned the live sync session; logout and login with a fresh store"
                            .into(),
                    ));
                }
                let mut inbound = self.checkout_inbound_rx().await?;
                let cancel = inbound.cancel.clone();
                let outcome = self.next_inbound_event(inbound.receiver(), &cancel).await;
                inbound.restore().await;
                outcome
            })
        }

        async fn next_inbound_event(
            &self,
            rx: &mut mpsc::Receiver<SyncLoopEvent>,
            cancel: &CancellationToken,
        ) -> Result<Option<InboundEvent>, EngineError> {
            loop {
                let loop_event = tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(EngineError::BackendUnavailable(
                            "no live Matrix session is attached".into(),
                        ));
                    }
                    event = rx.recv() => match event {
                        Some(event) => event,
                        None => return Ok(None),
                    },
                };
                match loop_event {
                    SyncLoopEvent::Control(control) => {
                        return self.deliver_control_event(control).await.map(Some);
                    }
                    SyncLoopEvent::Inbound(event) => {
                        let event_type = event.event_type.clone();
                        let sender_device = event
                            .encryption
                            .as_ref()
                            .map(|metadata| metadata.sender_device_id.as_str().to_owned());
                        tracing::debug!(
                            event_type = %event_type,
                            sender_device = ?sender_device,
                            "received encrypted to-device event"
                        );
                        let live = self.live_snapshot().ok_or_else(|| {
                            EngineError::BackendUnavailable(
                                "no live Matrix session is attached".into(),
                            )
                        })?;
                        let directory = live.directory_snapshot();
                        let now = crate::engine::proto::now_ms();
                        if event.event_type == EVENT_TYPE_ENROLLMENT {
                            let decoded = {
                                let mut signaling =
                                    live.signaling.lock().expect("signaling mutex poisoned");
                                match signaling.receive_enrollment(&directory, event, now) {
                                    Ok(decoded) => {
                                        tracing::debug!(
                                            sender_device = %decoded.sender.device_id().as_str(),
                                            kind = decoded.envelope.kind.as_str(),
                                            approved = decoded.sender.approved(),
                                            "received enrollment message"
                                        );
                                        decoded
                                    }
                                    Err(reason) => {
                                        tracing::debug!(
                                            %reason,
                                            event_type = %event_type,
                                            sender_device = ?sender_device,
                                            "rejected inbound enrollment event"
                                        );
                                        continue;
                                    }
                                }
                            };
                            let sender = decoded.sender;
                            let sender_device = sender.device_id().as_str().to_owned();
                            let sender_key = sender.key().as_str().to_owned();
                            let sender_key_fingerprint = sender.key_sha256();
                            return Ok(Some(InboundEvent::Enrollment(InboundEnrollment {
                                sender_device,
                                sender_key,
                                sender_key_fingerprint,
                                verified: true,
                                message: decoded.envelope,
                            })));
                        }
                        if event.event_type != EVENT_TYPE_SIGNAL {
                            tracing::debug!(
                                event_type = %event_type,
                                sender_device = ?sender_device,
                                "ignoring inbound event outside signal and enrollment families"
                            );
                            continue;
                        }
                        let decoded = {
                            let mut signaling =
                                live.signaling.lock().expect("signaling mutex poisoned");
                            match signaling.receive_protocol(&directory, event, now) {
                                Ok(decoded) => decoded,
                                Err(reason) => {
                                    tracing::debug!(
                                        %reason,
                                        event_type = %event_type,
                                        sender_device = ?sender_device,
                                        "rejected inbound protocol event"
                                    );
                                    continue;
                                }
                            }
                        };
                        let kind = decoded.envelope.kind;
                        let message = match envelope_to_message(decoded.envelope) {
                            Ok(message) => message,
                            Err(error) => {
                                tracing::debug!(
                                    sender_device = %decoded.sender.device_id().as_str(),
                                    kind = kind_name(kind),
                                    %error,
                                    "rejected inbound protocol envelope"
                                );
                                continue;
                            }
                        };
                        let sender = decoded.sender;
                        tracing::debug!(
                            sender_device = %sender.device_id().as_str(),
                            kind = message.kind.as_str(),
                            approved = sender.approved(),
                            "received protocol message"
                        );
                        let key = sender.key();
                        return Ok(Some(InboundEvent::Protocol(InboundProtocol {
                            sender_device: sender.device_id().as_str().to_owned(),
                            sender_key: key.as_str().to_owned(),
                            sender_key_fingerprint: sender.key_sha256(),
                            verified: true,
                            approved: sender.approved(),
                            message,
                        })));
                    }
                }
            }
        }

        async fn fetch_turn_wire_with_refresh(
            &self,
            live: &Arc<LiveShared>,
        ) -> Result<mxcat_matrix::turn::TurnServerWire, EngineError> {
            match live.sdk.fetch_turn_server().await {
                Ok(wire) => Ok(wire),
                Err(TurnError::AuthenticationRequired) => {
                    refresh_live_credentials(
                        live,
                        &self.auth_refresh,
                        crate::engine::proto::now_ms(),
                    )
                    .await?;
                    live.sdk
                        .fetch_turn_server()
                        .await
                        .map_err(|error| match error {
                            TurnError::AuthenticationRequired => EngineError::LoginRequired(
                                "Matrix authentication is required to fetch TURN credentials"
                                    .into(),
                            ),
                            other => EngineError::Backend(other.to_string()),
                        })
                }
                Err(error) => Err(EngineError::Backend(error.to_string())),
            }
        }

        pub fn turn_credentials<'a>(&'a self) -> BackendFuture<'a, mxcat_rtc::TurnCredentials> {
            Box::pin(async move {
                let live = self.ensure_live()?;
                let wire = self.fetch_turn_wire_with_refresh(&live).await?;
                let credentials = MatrixTurnCredentials::from_wire(wire)
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                let uris: Vec<String> = credentials
                    .uris()
                    .iter()
                    .map(|uri| uri.as_str().to_owned())
                    .collect();
                Ok(mxcat_rtc::TurnCredentials::new(
                    uris,
                    credentials.username(),
                    credentials.password(),
                    Duration::from_millis(credentials.ttl_ms()),
                ))
            })
        }

        pub fn turn_lease<'a>(&'a self, now_ms: u64) -> BackendFuture<'a, TurnCredentialsLease> {
            Box::pin(async move {
                let live = self.ensure_live()?;
                let wire = self.fetch_turn_wire_with_refresh(&live).await?;
                let lease = mxcat_matrix::turn::TurnLease::from_wire(wire, now_ms)
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                let credentials = lease.credentials();
                let uris: Vec<String> = credentials
                    .uris()
                    .iter()
                    .map(|uri| uri.as_str().to_owned())
                    .collect();
                let rtc_credentials = mxcat_rtc::TurnCredentials::new(
                    uris,
                    credentials.username(),
                    credentials.password(),
                    Duration::from_millis(credentials.ttl_ms()),
                );
                Ok(TurnCredentialsLease::from_deadlines(
                    rtc_credentials,
                    lease.issued_at_ms(),
                    lease.expires_at_ms(),
                    lease.refresh_at_ms(),
                ))
            })
        }

        pub fn sync_approvals<'a>(&'a self, approvals: &'a ApprovalState) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                // Hold the common approval/directory serialization across the
                // approval snapshot update and directory application so a
                // trust refresh cannot apply an older snapshot afterward.
                let _approval_guard = self.approval_directory.lock().await;
                *self.approvals.lock().expect("approvals mutex poisoned") = approvals.clone();
                if let Some(live) = self.live_snapshot() {
                    live.apply_approvals(approvals);
                }
                Ok(())
            })
        }

        pub fn own_identity(&self) -> Option<OwnIdentity> {
            self.live_session().map(|session| session.identity)
        }

        pub fn live_session(&self) -> Option<super::InstalledSession> {
            let live = self.live.lock().ok()?.clone()?;
            let key = live.own_key.lock().ok()?.clone();
            Some(super::InstalledSession {
                identity: OwnIdentity {
                    user_id: live.own_user.as_str().to_owned(),
                    device_id: live.own_device.as_str().to_owned(),
                    device_key: key.as_ref().map(|key| key.as_str().to_owned()),
                },
                generation: live.generation,
            })
        }

        fn verification_entry(
            &self,
            verification_id: &str,
        ) -> Result<ActiveProductionVerification, EngineError> {
            let map = self
                .verifications
                .lock()
                .expect("verifications mutex poisoned");
            map.get(verification_id)
                .map(|entry| ActiveProductionVerification {
                    device: entry.device.clone(),
                    key_fingerprint: entry.key_fingerprint.clone(),
                    generation: entry.generation,
                    handle: entry.handle.clone(),
                })
                .ok_or_else(|| EngineError::NotFound("verification flow is not active".into()))
        }

        fn remove_verification(&self, verification_id: &str) {
            self.verifications
                .lock()
                .expect("verifications mutex poisoned")
                .remove(verification_id);
        }

        async fn remove_and_cancel_verification(
            &self,
            verification_id: &str,
            fallback_handle: Option<&Arc<Mutex<SdkVerification>>>,
        ) {
            let entry = self
                .verifications
                .lock()
                .expect("verifications mutex poisoned")
                .remove(verification_id);
            let handle = entry
                .map(|entry| entry.handle)
                .or_else(|| fallback_handle.cloned());
            if let Some(handle) = handle {
                cancel_verification_entry(verification_id.to_owned(), handle).await;
            }
        }

        fn validate_verification_binding(
            &self,
            entry: &ActiveProductionVerification,
        ) -> Result<(), EngineError> {
            let live = self.live_snapshot();
            let directory = live.as_ref().map(|live| live.directory_snapshot());
            validate_verification_binding_fields(
                entry.generation,
                live.as_ref().map(|live| live.generation),
                directory.as_ref(),
                &entry.device,
                entry.key_fingerprint.as_deref(),
            )
        }

        pub fn verification_start<'a>(
            &'a self,
            device: String,
        ) -> BackendFuture<'a, VerificationSnapshot> {
            Box::pin(async move {
                let live = self.ensure_live()?;
                let device_id = MatrixDeviceId::parse(&device).map_err(|err| {
                    EngineError::InvalidRequest(format!("invalid device id: {err}"))
                })?;
                let key_fingerprint = live
                    .directory_snapshot()
                    .get(&device_id)
                    .and_then(|record| record.key.as_ref().map(DeviceKey::full_fingerprint));
                let mut verification = live
                    .sdk
                    .start_device_sas_verification(&live.own_user, &device_id)
                    .await
                    .map_err(map_verification_error)?;
                let flow_id = verification.flow_id();
                let snapshot = map_matrix_verification(&device, verification.snapshot());
                let entry = ActiveProductionVerification {
                    device,
                    key_fingerprint,
                    generation: live.generation,
                    handle: Arc::new(Mutex::new(verification)),
                };
                let live_is_current = |inner: &ProductionInner| {
                    inner
                        .live
                        .lock()
                        .expect("live mutex poisoned")
                        .as_ref()
                        .is_some_and(|current| current.generation == live.generation)
                };
                if !live_is_current(self) {
                    cancel_verification_entry(flow_id.clone(), entry.handle.clone()).await;
                    return Err(EngineError::LoginRequired(
                        "Matrix session changed while SAS verification was starting; verify again"
                            .into(),
                    ));
                }
                self.verifications
                    .lock()
                    .expect("verifications mutex poisoned")
                    .insert(flow_id.clone(), entry);
                if !live_is_current(self) {
                    self.remove_and_cancel_verification(&flow_id, None).await;
                    return Err(EngineError::LoginRequired(
                        "Matrix session changed while SAS verification was starting; verify again"
                            .into(),
                    ));
                }
                Ok(snapshot)
            })
        }

        pub fn verification_poll<'a>(
            &'a self,
            verification_id: String,
        ) -> BackendFuture<'a, VerificationSnapshot> {
            Box::pin(async move {
                let entry = self.verification_entry(&verification_id)?;
                if let Err(error) = self.validate_verification_binding(&entry) {
                    self.remove_and_cancel_verification(&verification_id, Some(&entry.handle))
                        .await;
                    return Err(error);
                }
                let poll_result = {
                    let mut verification = entry.handle.lock().await;
                    verification.poll().await
                };
                let matrix_snapshot = match poll_result {
                    Ok(snapshot) => snapshot,
                    Err(error) => {
                        self.remove_and_cancel_verification(&verification_id, Some(&entry.handle))
                            .await;
                        return Err(map_verification_error(error));
                    }
                };
                if let Err(error) = self.validate_verification_binding(&entry) {
                    self.remove_and_cancel_verification(&verification_id, Some(&entry.handle))
                        .await;
                    return Err(error);
                }
                let terminal = matrix_snapshot.is_terminal();
                let cancelled = matches!(
                    matrix_snapshot.phase,
                    mxcat_matrix::verification::VerificationPhase::Cancelled
                );
                let snapshot = map_matrix_verification(&entry.device, matrix_snapshot);
                if cancelled {
                    self.remove_and_cancel_verification(&verification_id, Some(&entry.handle))
                        .await;
                } else if terminal {
                    self.remove_verification(&verification_id);
                }
                Ok(snapshot)
            })
        }

        pub fn verification_confirm<'a>(
            &'a self,
            verification_id: String,
        ) -> BackendFuture<'a, VerificationSnapshot> {
            Box::pin(async move {
                let entry = self.verification_entry(&verification_id)?;
                if let Err(error) = self.validate_verification_binding(&entry) {
                    self.remove_and_cancel_verification(&verification_id, Some(&entry.handle))
                        .await;
                    return Err(error);
                }
                let confirm_result = {
                    let mut verification = entry.handle.lock().await;
                    verification.confirm().await
                };
                let matrix_snapshot = match confirm_result {
                    Ok(snapshot) => snapshot,
                    Err(error) => {
                        self.remove_and_cancel_verification(&verification_id, Some(&entry.handle))
                            .await;
                        return Err(map_verification_error(error));
                    }
                };
                if let Err(error) = self.validate_verification_binding(&entry) {
                    self.remove_and_cancel_verification(&verification_id, Some(&entry.handle))
                        .await;
                    return Err(error);
                }
                let terminal = matrix_snapshot.is_terminal();
                let cancelled = matches!(
                    matrix_snapshot.phase,
                    mxcat_matrix::verification::VerificationPhase::Cancelled
                );
                let snapshot = map_matrix_verification(&entry.device, matrix_snapshot);
                if cancelled {
                    self.remove_and_cancel_verification(&verification_id, Some(&entry.handle))
                        .await;
                } else if terminal {
                    self.remove_verification(&verification_id);
                }
                Ok(snapshot)
            })
        }

        pub fn verification_mismatch<'a>(
            &'a self,
            verification_id: String,
        ) -> BackendFuture<'a, VerificationSnapshot> {
            Box::pin(async move {
                let entry = self.verification_entry(&verification_id)?;
                if let Err(error) = self.validate_verification_binding(&entry) {
                    self.remove_and_cancel_verification(&verification_id, Some(&entry.handle))
                        .await;
                    return Err(error);
                }
                mismatch_verification_flow(
                    &self.verifications,
                    verification_id,
                    &entry.device,
                    entry.handle,
                )
                .await
            })
        }

        pub fn verification_cancel<'a>(&'a self, verification_id: String) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                self.remove_and_cancel_verification(&verification_id, None)
                    .await;
                Ok(())
            })
        }

        pub fn mark_device_verified<'a>(
            &'a self,
            device: String,
            expected_key_fingerprint: String,
        ) -> BackendFuture<'a, DeviceVerificationMark> {
            Box::pin(async move {
                let device_id = MatrixDeviceId::parse(&device).map_err(|err| {
                    EngineError::InvalidRequest(format!("invalid device id: {err}"))
                })?;
                let live = self.ensure_live()?;
                let mut directory = live.directory.lock().expect("directory mutex poisoned");
                let record = directory
                    .get(&device_id)
                    .cloned()
                    .ok_or_else(|| EngineError::NotFound("target device is not known".into()))?;
                if record.session_revoked {
                    return Err(EngineError::TrustRequired(
                        "device session was revoked; verification cannot restore trust".into(),
                    ));
                }
                let key = record.key.ok_or_else(|| {
                    EngineError::TrustRequired("device has no key to verify".into())
                })?;
                if key.full_fingerprint() != expected_key_fingerprint {
                    return Err(EngineError::TrustRequired(
                        "device key changed during verification; verification cannot restore trust"
                            .into(),
                    ));
                }
                let mark = match record.verification {
                    VerificationState::Verified => DeviceVerificationMark::AlreadyVerified,
                    VerificationState::Unverified => DeviceVerificationMark::Changed {
                        previous: DeviceVerificationState::Unverified,
                    },
                    VerificationState::Reset => DeviceVerificationMark::Changed {
                        previous: DeviceVerificationState::Reset,
                    },
                };
                let result = directory
                    .mark_verified(&device_id, &key, true)
                    .map_err(|err| EngineError::TrustRequired(err.to_string()));
                if result.is_ok() {
                    live.mark_local_mutation(&device_id);
                }
                drop(directory);
                result?;
                Ok(mark)
            })
        }

        pub fn restore_device_verification<'a>(
            &'a self,
            device: String,
            previous: DeviceVerificationState,
            expected_key_fingerprint: String,
            session: Option<super::InstalledSession>,
        ) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                let Some(expected) = session else {
                    return Ok(());
                };
                let _guard = self.install_lock.lock().await;
                let Some(current) = self.live_session() else {
                    return Ok(());
                };
                if !current.matches(&expected) {
                    return Ok(());
                }
                let device_id = MatrixDeviceId::parse(&device).map_err(|err| {
                    EngineError::InvalidRequest(format!("invalid device id: {err}"))
                })?;
                let live = self.ensure_live()?;
                let mut directory = live.directory.lock().expect("directory mutex poisoned");
                let Some(record) = directory.get(&device_id).cloned() else {
                    return Ok(());
                };
                if record.session_revoked || record.verification != VerificationState::Verified {
                    return Ok(());
                }
                let Some(key) = record.key else {
                    return Ok(());
                };
                if key.full_fingerprint() != expected_key_fingerprint {
                    return Ok(());
                }
                let previous = match previous {
                    DeviceVerificationState::Unverified => VerificationState::Unverified,
                    DeviceVerificationState::Verified => VerificationState::Verified,
                    DeviceVerificationState::Reset => VerificationState::Reset,
                };
                if previous == VerificationState::Verified {
                    return Ok(());
                }
                directory
                    .restore_verification(&device_id, previous)
                    .map_err(|err| EngineError::TrustRequired(err.to_string()))?;
                live.mark_local_mutation(&device_id);
                drop(directory);
                Ok(())
            })
        }

        pub fn reset_device_verification<'a>(
            &'a self,
            device: String,
            session: Option<super::InstalledSession>,
        ) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                let Some(expected) = session else {
                    return Ok(());
                };
                let _guard = self.install_lock.lock().await;
                let Some(current) = self.live_session() else {
                    return Ok(());
                };
                if !current.matches(&expected) {
                    return Ok(());
                }
                let device_id = MatrixDeviceId::parse(&device).map_err(|err| {
                    EngineError::InvalidRequest(format!("invalid device id: {err}"))
                })?;
                let live = self.ensure_live()?;
                let mut directory = live.directory.lock().expect("directory mutex poisoned");
                directory
                    .reset_verification(&device_id)
                    .map_err(|err| EngineError::TrustRequired(err.to_string()))?;
                live.mark_local_mutation(&device_id);
                drop(directory);
                Ok(())
            })
        }

        pub fn probe_network<'a>(&'a self) -> BackendFuture<'a, String> {
            Box::pin(async move {
                let live = self.ensure_live()?;
                live.sdk
                    .whoami()
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                Ok("homeserver authentication reachable".to_owned())
            })
        }

        pub fn discard_session<'a>(
            &'a self,
            session: &'a super::InstalledSession,
        ) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                let _guard = self.install_lock.lock().await;
                let matches = self
                    .live
                    .lock()
                    .expect("live mutex poisoned")
                    .as_ref()
                    .is_some_and(|live| {
                        live.generation == session.generation
                            && live.own_user.as_str() == session.identity.user_id
                            && live.own_device.as_str() == session.identity.device_id
                    });
                if !matches {
                    return Ok(());
                }
                self.stop_sync().await;
                {
                    let mut live = self.live.lock().expect("live mutex poisoned");
                    if live.as_ref().is_some_and(|live| {
                        live.generation == session.generation
                            && live.own_user.as_str() == session.identity.user_id
                            && live.own_device.as_str() == session.identity.device_id
                    }) && live.take().is_some()
                    {
                        self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
                    }
                }
                self.cancel_verifications(Some(session.generation)).await;
                Ok(())
            })
        }

        pub fn shutdown<'a>(&'a self) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                self.shutdown_token.cancel();
                let _guard = self.install_lock.lock().await;
                self.stop_sync().await;
                self.cancel_pending_login().await;
                self.lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
                self.live.lock().expect("live mutex poisoned").take();
                self.cancel_verifications(None).await;
                Ok(())
            })
        }
    }

    fn map_verification_error(error: SdkError) -> EngineError {
        match error {
            SdkError::VerificationOwnDevice => {
                EngineError::InvalidRequest("cannot verify the current device itself".into())
            }
            SdkError::VerificationTargetUnknown => EngineError::NotFound(
                "target device is not known to the current Matrix session".into(),
            ),
            SdkError::VerificationUnsupported(message) => {
                EngineError::VerificationUnsupported(message)
            }
            SdkError::VerificationDenied(message) => EngineError::VerificationDenied(message),
            SdkError::Verification => EngineError::VerificationUnsupported(
                "SAS verification request failed".into(),
            ),
            SdkError::Network | SdkError::Http => {
                EngineError::Network("matrix network operation failed during verification".into())
            }
            SdkError::HttpApi(status) => EngineError::Network(format!(
                "matrix server error during verification (status {status})"
            )),
            SdkError::AuthenticationRequired
            | SdkError::NotLoggedIn
            | SdkError::MalformedSession
            | SdkError::AccountMismatch
            | SdkError::RefreshTerminal => EngineError::LoginRequired(
                "matrix session authentication is required for verification".into(),
            ),
            SdkError::PrivacyPoisonedStore => EngineError::BackendUnavailable(
                "privacy policy violation poisoned the SDK store; discard the profile state and log in with a fresh store"
                    .into(),
            ),
            SdkError::Privacy(violation) => {
                EngineError::VerificationDenied(format!("privacy violation: {violation}"))
            }
            other => EngineError::Backend(other.to_string()),
        }
    }

    fn map_matrix_verification(
        device: &str,
        snapshot: mxcat_matrix::verification::VerificationSnapshot,
    ) -> VerificationSnapshot {
        use mxcat_matrix::verification::{CancelKind, VerificationPhase};
        let status = match snapshot.phase {
            VerificationPhase::Requested => VerificationStatus::Requested,
            VerificationPhase::Accepted => VerificationStatus::Accepted,
            VerificationPhase::Prompt => match snapshot.symbols {
                Some(symbols) if symbols.is_valid() => VerificationStatus::Prompt(SasPrompt {
                    emojis: symbols
                        .emojis
                        .into_iter()
                        .map(|emoji| SasEmojiPrompt {
                            symbol: emoji.symbol,
                            description: emoji.description,
                        })
                        .collect(),
                    decimals: symbols.decimals,
                }),
                _ => VerificationStatus::Accepted,
            },
            VerificationPhase::Confirmed => VerificationStatus::Confirmed,
            VerificationPhase::Done => VerificationStatus::Done,
            VerificationPhase::Cancelled => VerificationStatus::Cancelled {
                kind: match snapshot.cancel_kind.unwrap_or(CancelKind::Other) {
                    CancelKind::User => VerificationCancelKind::User,
                    CancelKind::Timeout => VerificationCancelKind::Timeout,
                    CancelKind::Mismatch => VerificationCancelKind::Mismatch,
                    CancelKind::Unsupported => VerificationCancelKind::Unsupported,
                    CancelKind::Denied => VerificationCancelKind::Denied,
                    CancelKind::Other => VerificationCancelKind::Other,
                },
                reason: snapshot
                    .reason
                    .unwrap_or_else(|| "verification cancelled".into()),
            },
        };
        VerificationSnapshot {
            verification_id: snapshot.flow_id,
            device: device.to_owned(),
            status,
        }
    }

    async fn accept_pkce_callback(
        listener: &TcpListener,
        redirect_uri: &str,
    ) -> Result<String, SdkError> {
        for _ in 0..8 {
            let (mut stream, _) = listener.accept().await.map_err(|_| SdkError::LoginFailed)?;
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                    .await
                    .map_err(|_| SdkError::LoginFailed)?
                    .map_err(|_| SdkError::LoginFailed)?;
                if read == 0 || buffer.len() + read > 8192 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..read]);
                if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&buffer);
            let first_line = text.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let valid_target = method == "GET"
                && target.starts_with("/callback")
                && target.len() <= 4096
                && !target
                    .chars()
                    .any(|character| character.is_whitespace() || character.is_control());
            if !valid_target {
                let response =
                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
                continue;
            }
            let body = "mxcat login callback received. Close this window.\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
            let query = target.strip_prefix("/callback").unwrap_or("");
            return Ok(format!("{redirect_uri}{query}"));
        }
        Err(SdkError::LoginFailed)
    }

    async fn run_browser_pkce_login(
        listener: TcpListener,
        redirect_uri: String,
        login: mxcat_matrix::sdk::SdkBrowserPkceLogin,
        cancel: CancellationToken,
    ) -> Result<SdkSessionInfo, SdkError> {
        let mut login = Some(login);
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                if let Some(login) = login.take() {
                    login.abort().await;
                }
                Err(SdkError::LoginFailed)
            }
            result = accept_pkce_callback(&listener, &redirect_uri) => {
                match result {
                    Ok(redirected) => {
                        let Some(login) = login.take() else {
                            return Err(SdkError::LoginFailed);
                        };
                        login.finish(&redirected).await
                    }
                    Err(error) => {
                        if let Some(login) = login.take() {
                            login.abort().await;
                        }
                        Err(error)
                    }
                }
            }
        }
    }

    impl Drop for ProductionInner {
        fn drop(&mut self) {
            if let Ok(mut slot) = self.sync_task.try_lock()
                && let Some(mut handle) = slot.take()
            {
                handle.abort();
            }
            if let Ok(mut slot) = self.inbound_rx.try_lock() {
                *slot = None;
            }
            if let Ok(mut control) = self.inbound_control.lock() {
                control.cancel.cancel();
                control.epoch = control.epoch.wrapping_add(1);
                control.cancel = CancellationToken::new();
            }
            if let Ok(mut slot) = self.pending_login.try_lock()
                && let Some(pending) = slot.take()
            {
                pending.cancel.cancel();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(cleanup_pending_login(pending));
                } else {
                    pending.task.abort();
                }
            }
            if let Ok(mut verifications) = self.verifications.lock() {
                verifications.clear();
            }
        }
    }

    fn stored_from_sdk_session(
        info: &SdkSessionInfo,
        now_ms: u64,
        homeserver: &str,
    ) -> Result<StoredCredentials, EngineError> {
        let credentials = &info.credentials;
        let stored = StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: credentials.user_id.as_str().to_owned(),
            device_id: credentials.device_id.as_str().to_owned(),
            homeserver: homeserver.to_owned(),
            access_token: SecretText::new(credentials.access_token.clone()),
            refresh_token: credentials
                .refresh_token
                .as_ref()
                .map(|token| SecretText::new(token.clone())),
            oauth_session_json: credentials
                .oauth_session_json
                .as_ref()
                .map(|session| SecretText::new(session.clone())),
            access_token_expires_at_ms: None,
            saved_at_ms: now_ms,
        };
        stored.validate().map_err(EngineError::Storage)?;
        Ok(stored)
    }

    fn stored_from_matrix_credentials(
        credentials: MatrixCredentials,
        now_ms: u64,
    ) -> Result<StoredCredentials, EngineError> {
        let stored = StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: credentials.user_id.as_str().to_owned(),
            device_id: credentials.device_id.as_str().to_owned(),
            homeserver: credentials.homeserver,
            access_token: SecretText::new(credentials.access_token),
            refresh_token: credentials.refresh_token.map(SecretText::new),
            oauth_session_json: credentials.oauth_session_json.map(SecretText::new),
            access_token_expires_at_ms: None,
            saved_at_ms: now_ms,
        };
        stored.validate().map_err(EngineError::Storage)?;
        Ok(stored)
    }

    fn homeserver_urls_equal(left: &str, right: &str) -> bool {
        match (
            mxcat_matrix::identity::normalize_homeserver_base_url(left),
            mxcat_matrix::identity::normalize_homeserver_base_url(right),
        ) {
            (Ok(left), Ok(right)) => left == right,
            _ => false,
        }
    }

    fn classify_restore_sdk_error(sdk_error: SdkError) -> EngineError {
        match sdk_error {
            SdkError::AccountMismatch
            | SdkError::NotLoggedIn
            | SdkError::HomeserverMismatch
            | SdkError::SessionAlreadyRestored
            | SdkError::MalformedSession
            | SdkError::RefreshTerminal => EngineError::LoginRequired(
                "stored Matrix session cannot be restored; run mxcat login".into(),
            ),
            SdkError::PrivacyPoisonedStore => EngineError::BackendUnavailable(
                "privacy policy violation poisoned the SDK store; discard the profile state and log in with a fresh store"
                    .into(),
            ),
            other => EngineError::Backend(other.to_string()),
        }
    }

    fn restore_failure_from_sdk_error(
        sdk_error: SdkError,
        rotated: Option<MatrixCredentials>,
        stored: &StoredCredentials,
        now_ms: u64,
    ) -> RestoreFailure {
        let error = classify_restore_sdk_error(sdk_error);
        let refreshed_credentials =
            rotated.and_then(|credentials| validated_refreshed_stored(stored, credentials, now_ms));
        RestoreFailure {
            error,
            refreshed_credentials,
        }
    }

    fn validated_refreshed_stored(
        original: &StoredCredentials,
        credentials: MatrixCredentials,
        now_ms: u64,
    ) -> Option<StoredCredentials> {
        let stored = stored_from_matrix_credentials(credentials, now_ms).ok()?;
        (stored.user_id == original.user_id
            && stored.device_id == original.device_id
            && homeserver_urls_equal(&stored.homeserver, &original.homeserver)
            && stored.has_oauth_session())
        .then_some(stored)
    }

    fn sdk_credentials_from_stored(
        stored: &StoredCredentials,
    ) -> Result<MatrixCredentials, EngineError> {
        let session = stored.oauth_session_json.as_ref().ok_or_else(|| {
            EngineError::LoginRequired(
                "stored credentials lack an OAuth session; run mxcat login".into(),
            )
        })?;
        Ok(MatrixCredentials {
            user_id: UserId::parse(&stored.user_id)
                .map_err(|err| EngineError::InvalidRequest(err.to_string()))?,
            device_id: MatrixDeviceId::parse(&stored.device_id)
                .map_err(|err| EngineError::InvalidRequest(err.to_string()))?,
            homeserver: stored.homeserver.clone(),
            access_token: stored.access_token.expose().to_owned(),
            refresh_token: stored
                .refresh_token
                .as_ref()
                .map(|token| token.expose().to_owned()),
            oauth_session_json: Some(session.expose().to_owned()),
            saved_at_ms: stored.saved_at_ms,
        })
    }

    fn kind_name(kind: ProtocolKind) -> &'static str {
        match kind {
            ProtocolKind::Discover => "discover",
            ProtocolKind::Offer => "offer",
            ProtocolKind::Reserve => "reserve",
            ProtocolKind::Busy => "busy",
            ProtocolKind::Reject => "reject",
            ProtocolKind::Grant => "grant",
            ProtocolKind::RtcOffer => "rtc_offer",
            ProtocolKind::RtcAnswer => "rtc_answer",
            ProtocolKind::Ice => "ice",
            ProtocolKind::IceDone => "ice_done",
            ProtocolKind::Cancel => "cancel",
            ProtocolKind::Close => "close",
        }
    }

    fn envelope_to_message(envelope: ProtocolEnvelope) -> Result<Message, EngineError> {
        let mut map = Map::new();
        map.insert("v".into(), Value::from(1u16));
        map.insert("kind".into(), Value::from(kind_name(envelope.kind)));
        map.insert("id".into(), Value::from(envelope.id.as_str()));
        map.insert("to".into(), Value::from(envelope.to.as_str()));
        if let Some(service) = &envelope.service {
            map.insert("service".into(), Value::from(service.clone()));
        }
        map.insert("sent_ms".into(), Value::from(envelope.sent_ms));
        map.insert("ttl_ms".into(), Value::from(envelope.ttl_ms));
        if let Some(value) = &envelope.request_id {
            map.insert("request_id".into(), Value::from(value.clone()));
        }
        if let Some(value) = &envelope.instance {
            map.insert("instance".into(), Value::from(value.clone()));
        }
        if let Some(value) = &envelope.attempt {
            map.insert("attempt".into(), Value::from(value.clone()));
        }
        if let Some(value) = &envelope.session {
            map.insert("session".into(), Value::from(value.clone()));
        }
        for (key, value) in envelope.extra {
            if map.contains_key(&key) {
                return Err(EngineError::Protocol("duplicate signaling field".into()));
            }
            map.insert(key, value);
        }
        let bytes = serde_json::to_vec(&Value::Object(map))
            .map_err(|err| EngineError::Protocol(err.to_string()))?;
        Message::from_json_bytes(&bytes).map_err(|err| EngineError::Protocol(err.to_string()))
    }

    #[allow(dead_code)]
    fn _assert_types(_: &StoredCredentials, _: &InboundEnrollment, _: &IncomingTransportEvent) {}

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::engine::sync::{SyncControl, SyncLoopEvent};
        use crate::store::{ApprovedDevice, ApproverRecord, CREDENTIALS_SCHEMA_VERSION};
        use mxcat_matrix::privacy::PrivacyViolation;
        use mxcat_matrix::sdk::{SdkConfig, mark_store_poisoned, store_is_poisoned};

        fn offline_session_info() -> SdkSessionInfo {
            let user_id = UserId::parse("@alice:example.org").unwrap();
            let device_id = MatrixDeviceId::parse("DEV").unwrap();
            SdkSessionInfo {
                whoami: mxcat_matrix::identity::WhoAmI {
                    user_id: user_id.clone(),
                    device_id: Some(device_id.clone()),
                    is_guest: false,
                },
                credentials: MatrixCredentials {
                    user_id,
                    device_id,
                    homeserver: "https://matrix.example.org".to_owned(),
                    access_token: "token".to_owned(),
                    refresh_token: None,
                    oauth_session_json: Some("{}".to_owned()),
                    saved_at_ms: 0,
                },
            }
        }

        async fn offline_production_live(
            device: &str,
            generation: super::super::SessionGeneration,
        ) -> (Arc<ProductionInner>, Arc<LiveShared>, std::path::PathBuf) {
            let base = std::env::temp_dir().join(format!(
                "mxcat-runtime-backend-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let state_dir = base.join("profile");
            let server = mxcat_matrix::identity::ServerName::parse("example.org").unwrap();
            let config = SdkConfig::new(server, &state_dir, "passphrase")
                .unwrap()
                .with_homeserver_override("https://matrix.example.org")
                .unwrap();
            let sdk = Arc::new(
                SdkMatrix::connect(&config)
                    .await
                    .expect("offline sdk connect"),
            );
            let live = Arc::new(LiveShared::new(
                sdk,
                UserId::parse("@alice:example.org").unwrap(),
                MatrixDeviceId::parse(device).unwrap(),
                generation,
            ));
            let inner = Arc::new(ProductionInner::new());
            inner
                .next_session_generation
                .store(generation, Ordering::SeqCst);
            *inner.live.lock().expect("live mutex poisoned") = Some(live.clone());
            (inner, live, base)
        }

        #[tokio::test]
        async fn poll_login_install_failure_cleans_up_sdk_and_pending_flow() {
            let base = std::env::temp_dir().join(format!(
                "mxcat-runtime-install-failure-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let state_dir = base.join("profile");
            let server = mxcat_matrix::identity::ServerName::parse("example.org").unwrap();
            let config = SdkConfig::new(server, &state_dir, "passphrase")
                .unwrap()
                .with_homeserver_override("https://matrix.example.org")
                .unwrap();
            let sdk = SdkMatrix::connect(&config)
                .await
                .expect("offline sdk connect");
            let user_id = UserId::parse("@alice:example.org").unwrap();
            let device_id = MatrixDeviceId::parse("DEV").unwrap();
            let info = SdkSessionInfo {
                whoami: mxcat_matrix::identity::WhoAmI {
                    user_id: user_id.clone(),
                    device_id: Some(device_id.clone()),
                    is_guest: false,
                },
                credentials: MatrixCredentials {
                    user_id: user_id.clone(),
                    device_id: device_id.clone(),
                    homeserver: "https://matrix.example.org".to_owned(),
                    access_token: "token".to_owned(),
                    refresh_token: None,
                    oauth_session_json: Some("{}".to_owned()),
                    saved_at_ms: 0,
                },
            };
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(Ok(info));
            let task = tokio::spawn(async {});
            let inner = ProductionInner::new();
            inner.fail_next_install.store(true, Ordering::SeqCst);
            *inner.pending_login.lock().await = Some(ProductionPendingLogin {
                flow_id: "test-flow".to_owned(),
                sdk: Arc::new(sdk),
                expected_user: user_id,
                expected_device: Some(device_id),
                device_name: None,
                receiver: rx,
                task,
                cancel: CancellationToken::new(),
                expires_at_ms: 10_000,
                homeserver: "https://matrix.example.org".to_owned(),
            });
            let error = inner
                .poll_login(1)
                .await
                .expect_err("injected install failure must surface");
            assert!(matches!(error, EngineError::Backend(_)));
            assert_eq!(inner.install_failure_cleanups.load(Ordering::SeqCst), 1);
            assert!(inner.pending_login.lock().await.is_none());
            assert!(inner.active_login_cancel.lock().await.is_none());
            assert!(inner.live_snapshot().is_none());
            drop(inner);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn cancel_pending_login_discards_sdk_session() {
            let base = std::env::temp_dir().join(format!(
                "mxcat-runtime-discard-login-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let state_dir = base.join("profile");
            let server = mxcat_matrix::identity::ServerName::parse("example.org").unwrap();
            let config = SdkConfig::new(server, &state_dir, "passphrase")
                .unwrap()
                .with_homeserver_override("https://matrix.example.org")
                .unwrap();
            let sdk = Arc::new(
                SdkMatrix::connect(&config)
                    .await
                    .expect("offline sdk connect"),
            );
            let cancel = CancellationToken::new();
            let task_cancel = cancel.clone();
            let task = tokio::spawn(async move {
                task_cancel.cancelled().await;
            });
            let (_tx, rx) = oneshot::channel();
            let inner = ProductionInner::new();
            *inner.pending_login.lock().await = Some(ProductionPendingLogin {
                flow_id: "test-flow".to_owned(),
                sdk,
                expected_user: UserId::parse("@alice:example.org").unwrap(),
                expected_device: Some(MatrixDeviceId::parse("DEV").unwrap()),
                device_name: None,
                receiver: rx,
                task,
                cancel,
                expires_at_ms: 10_000,
                homeserver: "https://matrix.example.org".to_owned(),
            });
            inner.cancel_pending_login().await;
            assert!(inner.pending_login.lock().await.is_none());
            assert_eq!(inner.pending_login_logout_calls.load(Ordering::SeqCst), 1);
            assert!(inner.active_login_cancel.lock().await.is_none());
            drop(inner);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn sync_errors_are_classified_typed_without_payloads() {
            assert_eq!(
                map_sync_sdk_failure(SdkError::Privacy(
                    mxcat_matrix::privacy::PrivacyViolation::RoomContent
                )),
                SyncFailure::Privacy(mxcat_matrix::privacy::PrivacyViolation::RoomContent)
            );
            assert!(matches!(
                map_sync_sdk_failure(SdkError::Network),
                SyncFailure::Transient(_)
            ));
            assert!(matches!(
                map_sync_sdk_failure(SdkError::AuthenticationRequired),
                SyncFailure::Terminal(_)
            ));
            assert!(matches!(
                map_sync_sdk_failure(SdkError::HttpApi(503)),
                SyncFailure::Transient(_)
            ));
            assert!(matches!(
                map_sync_sdk_failure(SdkError::HttpApi(401)),
                SyncFailure::Terminal(_)
            ));
            assert!(matches!(
                ProductionInner::map_login_error(SdkError::LoginUnsupported("no method".into())),
                EngineError::LoginUnsupported(_)
            ));
            assert!(matches!(
                ProductionInner::map_login_error(SdkError::BrowserPkceUnsupported),
                EngineError::LoginUnsupported(_)
            ));
        }

        #[test]
        fn production_device_update_failure_and_poison_are_fail_closed() {
            assert_eq!(
                fail_closed_device_updates(SdkError::Sdk("no olm machine".into())),
                SyncFailure::Terminal("matrix device update stream unavailable".to_owned())
            );
            assert_eq!(
                map_sync_sdk_failure(SdkError::PrivacyPoisonedStore),
                SyncFailure::Privacy(mxcat_matrix::privacy::PrivacyViolation::Poisoned)
            );
            let error = ProductionInner::map_connect_error(SdkError::PrivacyPoisonedStore);
            assert!(matches!(error, EngineError::BackendUnavailable(_)));
            assert!(error.to_string().contains("fresh store"));
        }

        #[tokio::test]
        async fn poisoned_store_blocks_login_and_restore_after_restart_until_fresh_store() {
            let base = std::env::temp_dir().join(format!(
                "mxcat-runtime-poison-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let state_dir = base.join("profile");
            mark_store_poisoned(&state_dir).expect("persist poison marker");
            assert!(store_is_poisoned(&state_dir));

            let stored = StoredCredentials {
                schema_version: CREDENTIALS_SCHEMA_VERSION,
                user_id: "@alice:example.org".to_owned(),
                device_id: "DEV".to_owned(),
                homeserver: "https://matrix.example.org".to_owned(),
                access_token: SecretText::new("token".to_owned()),
                refresh_token: None,
                oauth_session_json: Some(SecretText::new("{\"oauth\":\"x\"}".to_owned())),
                access_token_expires_at_ms: None,
                saved_at_ms: 1,
            };
            let inner = ProductionInner::new();
            let error = inner
                .start_login(LoginStartRequest {
                    user: stored.user_id.clone(),
                    homeserver: Some("https://matrix.example.org".to_owned()),
                    passphrase: Some(SecretText::new("passphrase".to_owned())),
                    state_dir: Some(state_dir.clone()),
                    device_name: None,
                    flow_id: "test-flow".to_owned(),
                    now_ms: 1,
                })
                .await
                .expect_err("poisoned store must refuse login");
            assert!(matches!(error, EngineError::BackendUnavailable(_)));
            assert!(error.to_string().contains("fresh store"));
            assert!(inner.pending_login.lock().await.is_none());

            // A restarted backend with the same profile state still refuses restore.
            let restarted = ProductionInner::new();
            let failure = restarted
                .restore_session(RestoreSessionRequest {
                    credentials: stored.clone(),
                    state_dir: Some(state_dir.clone()),
                    passphrase: Some(SecretText::new("passphrase".to_owned())),
                    now_ms: 2,
                })
                .await
                .expect_err("poisoned store must refuse restore after restart");
            assert!(matches!(failure.error, EngineError::BackendUnavailable(_)));
            assert!(failure.error.to_string().contains("fresh store"));
            assert!(failure.refreshed_credentials.is_none());
            assert!(restarted.live_snapshot().is_none());

            // Explicit fresh-store path: a new empty state directory is unpoisoned
            // and can build an offline SDK client.
            let fresh = base.join("fresh");
            assert!(!store_is_poisoned(&fresh));
            let server = mxcat_matrix::identity::ServerName::parse("example.org").unwrap();
            let config = SdkConfig::new(server, &fresh, "passphrase")
                .unwrap()
                .with_homeserver_override("https://matrix.example.org")
                .unwrap();
            let sdk = SdkMatrix::connect(&config)
                .await
                .expect("fresh store connects");
            assert!(!sdk.is_store_poisoned());
            drop(sdk);
            drop(restarted);
            drop(inner);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn sync_loop_reconciler_enforces_non_transitive_approver_provenance() {
            let admin_key = DeviceKey::parse("curve-key-admin").unwrap();
            let a_key = DeviceKey::parse("curve-key-a").unwrap();
            let b_key = DeviceKey::parse("curve-key-b").unwrap();
            let legit_key = DeviceKey::parse("curve-key-legit").unwrap();
            let missing_key = DeviceKey::parse("curve-key-missing").unwrap();
            let mut directory = DeviceDirectory::new();
            for (id, key) in [
                ("ADMIN", &admin_key),
                ("A", &a_key),
                ("B", &b_key),
                ("LEGIT", &legit_key),
                ("MISSING", &missing_key),
            ] {
                directory.update_device(
                    MatrixDeviceId::parse(id).unwrap(),
                    None,
                    Some(key.clone()),
                    true,
                    false,
                );
            }
            let mut approvals = ApprovalState {
                schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
                approved_devices: vec![
                    ApprovedDevice {
                        device_id: "ADMIN".into(),
                        key_fingerprint: admin_key.full_fingerprint(),
                        delegated_by: None,
                        approved_at_ms: 1,
                    },
                    ApprovedDevice {
                        device_id: "A".into(),
                        key_fingerprint: a_key.full_fingerprint(),
                        delegated_by: Some("ADMIN".into()),
                        approved_at_ms: 1,
                    },
                    ApprovedDevice {
                        device_id: "B".into(),
                        key_fingerprint: b_key.full_fingerprint(),
                        delegated_by: Some("A".into()),
                        approved_at_ms: 1,
                    },
                    ApprovedDevice {
                        device_id: "LEGIT".into(),
                        key_fingerprint: legit_key.full_fingerprint(),
                        delegated_by: Some("ADMIN".into()),
                        approved_at_ms: 1,
                    },
                    ApprovedDevice {
                        device_id: "MISSING".into(),
                        key_fingerprint: missing_key.full_fingerprint(),
                        delegated_by: Some("ABSENT".into()),
                        approved_at_ms: 1,
                    },
                ],
                approvers: vec![
                    ApproverRecord {
                        device_id: "ADMIN".into(),
                        key_fingerprint: admin_key.full_fingerprint(),
                        granted_at_ms: 1,
                    },
                    ApproverRecord {
                        device_id: "A".into(),
                        key_fingerprint: a_key.full_fingerprint(),
                        granted_at_ms: 1,
                    },
                ],
            };
            let (revoked, changed) = reconcile_approvals_with_directory(&mut approvals, &directory);
            let approved: Vec<&str> = approvals
                .approved_devices
                .iter()
                .map(|device| device.device_id.as_str())
                .collect();
            assert_eq!(approved, vec!["ADMIN", "LEGIT"]);
            let approvers: Vec<&str> = approvals
                .approvers
                .iter()
                .map(|approver| approver.device_id.as_str())
                .collect();
            assert_eq!(approvers, vec!["ADMIN"]);
            for removed in ["A", "B", "MISSING"] {
                assert!(changed.contains(removed), "changed missing {removed}");
                assert!(revoked.contains(removed), "revoked missing {removed}");
            }
            assert!(!changed.contains("ADMIN"));
            assert!(!changed.contains("LEGIT"));
            let refresh = trust_refresh_from_revalidation(Vec::new(), Vec::new(), revoked, changed);
            for removed in ["A", "B", "MISSING"] {
                assert!(refresh.revoked_devices.iter().any(|id| id == removed));
                assert!(refresh.changed_devices.iter().any(|id| id == removed));
            }
        }

        #[test]
        fn device_revalidation_detects_missing_key_change_and_unverified_without_stale_approvals() {
            let own = MatrixDeviceId::parse("SELF").unwrap();
            let self_key = DeviceKey::parse("curve-key-self").unwrap();
            let peer = MatrixDeviceId::parse("PEER").unwrap();
            let old_key = DeviceKey::parse("curve-key-old").unwrap();
            let old_fp = old_key.full_fingerprint();
            let new_key = DeviceKey::parse("curve-key-new").unwrap();
            let approval = |fingerprint: &str| ApprovalState {
                schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
                approved_devices: vec![ApprovedDevice {
                    device_id: "PEER".to_owned(),
                    key_fingerprint: fingerprint.to_owned(),
                    delegated_by: None,
                    approved_at_ms: 1,
                }],
                approvers: Vec::new(),
            };
            let self_fetched = FetchedDevice {
                device_id: own.clone(),
                label: Some("self".to_owned()),
                key: Some(self_key.clone()),
                verified: true,
                cross_signed_by_owner: false,
            };

            // Approved device removed from the current SDK directory.
            let mut directory = DeviceDirectory::new();
            directory.update_device(
                peer.clone(),
                Some("peer".to_owned()),
                Some(old_key.clone()),
                true,
                false,
            );
            directory.trust_device(&peer, &old_key, 1).unwrap();
            let mut approvals = approval(&old_fp);
            let (updates, missing, own_key) = revalidate_directory_with_fetch(
                &mut directory,
                &own,
                std::slice::from_ref(&self_fetched),
            );
            assert_eq!(own_key, Some(self_key.clone()));
            assert_eq!(missing, vec![peer.clone()]);
            assert!(directory.get(&peer).unwrap().session_revoked);
            assert!(!directory.get(&peer).unwrap().approval.is_approved());
            assert!(updates.iter().any(|update| {
                update.device_id.as_ref() == Some(&peer)
                    && update.session_revoked
                    && update.approval_removed
            }));
            let (revoked, changed) = reconcile_approvals_with_directory(&mut approvals, &directory);
            assert!(approvals.approved_devices.is_empty());
            let refresh = trust_refresh_from_revalidation(updates, missing, revoked, changed);
            assert!(refresh.revoked_devices.contains(&"PEER".to_owned()));
            assert!(refresh.changed_devices.contains(&"PEER".to_owned()));

            // Persisted approval for a device missing from both directory and
            // server (restart after remote deletion) must not survive.
            let mut empty_directory = DeviceDirectory::new();
            let mut stale = approval(&old_fp);
            let (updates, missing, _) = revalidate_directory_with_fetch(
                &mut empty_directory,
                &own,
                std::slice::from_ref(&self_fetched),
            );
            assert!(
                updates
                    .iter()
                    .all(|update| update.device_id.as_ref() != Some(&peer))
            );
            assert!(missing.is_empty());
            let (revoked, changed) =
                reconcile_approvals_with_directory(&mut stale, &empty_directory);
            assert!(stale.approved_devices.is_empty());
            let refresh = trust_refresh_from_revalidation(updates, missing, revoked, changed);
            assert!(refresh.revoked_devices.contains(&"PEER".to_owned()));

            // Key change resets verification/approval even when the server
            // reports the replacement key as verified.
            let mut key_directory = DeviceDirectory::new();
            key_directory.update_device(
                peer.clone(),
                Some("peer".to_owned()),
                Some(old_key.clone()),
                true,
                false,
            );
            key_directory.trust_device(&peer, &old_key, 1).unwrap();
            let mut key_approvals = approval(&old_fp);
            let changed_fetch = FetchedDevice {
                device_id: peer.clone(),
                label: Some("peer".to_owned()),
                key: Some(new_key.clone()),
                verified: true,
                cross_signed_by_owner: false,
            };
            let (updates, missing, _) = revalidate_directory_with_fetch(
                &mut key_directory,
                &own,
                &[self_fetched.clone(), changed_fetch],
            );
            assert!(missing.is_empty());
            let record = key_directory.get(&peer).unwrap();
            assert_eq!(record.key.as_ref(), Some(&new_key));
            assert_eq!(record.verification, VerificationState::Reset);
            assert!(!record.approval.is_approved());
            assert!(updates.iter().any(|update| {
                update.device_id.as_ref() == Some(&peer)
                    && update.key_changed
                    && update.verification_reset
                    && update.approval_removed
            }));
            let (revoked, changed) =
                reconcile_approvals_with_directory(&mut key_approvals, &key_directory);
            assert!(key_approvals.approved_devices.is_empty());
            let refresh = trust_refresh_from_revalidation(updates, missing, revoked, changed);
            assert!(refresh.revoked_devices.contains(&"PEER".to_owned()));
            assert!(refresh.changed_devices.contains(&"PEER".to_owned()));

            // Unverified device also loses approval and cancels attempts.
            let mut unverified_directory = DeviceDirectory::new();
            unverified_directory.update_device(
                peer.clone(),
                Some("peer".to_owned()),
                Some(old_key.clone()),
                true,
                false,
            );
            unverified_directory
                .trust_device(&peer, &old_key, 1)
                .unwrap();
            let mut unverified_approvals = approval(&old_fp);
            let unverified_fetch = FetchedDevice {
                device_id: peer.clone(),
                label: Some("peer".to_owned()),
                key: Some(old_key.clone()),
                verified: false,
                cross_signed_by_owner: false,
            };
            let (updates, missing, _) = revalidate_directory_with_fetch(
                &mut unverified_directory,
                &own,
                &[self_fetched, unverified_fetch],
            );
            let record = unverified_directory.get(&peer).unwrap();
            assert_eq!(record.verification, VerificationState::Reset);
            assert!(!record.approval.is_approved());
            assert!(updates.iter().any(|update| {
                update.device_id.as_ref() == Some(&peer)
                    && update.verification_reset
                    && update.approval_removed
            }));
            let (revoked, changed) = reconcile_approvals_with_directory(
                &mut unverified_approvals,
                &unverified_directory,
            );
            assert!(unverified_approvals.approved_devices.is_empty());
            let refresh = trust_refresh_from_revalidation(updates, missing, revoked, changed);
            assert!(refresh.revoked_devices.contains(&"PEER".to_owned()));
            assert!(refresh.changed_devices.contains(&"PEER".to_owned()));
        }

        #[tokio::test]
        async fn poison_marker_failure_fails_closed_live_and_restart() {
            let base = std::env::temp_dir().join(format!(
                "mxcat-runtime-poison-failure-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&base).unwrap();
            let state_dir = base.join("profile");
            let server = mxcat_matrix::identity::ServerName::parse("example.org").unwrap();
            let config = SdkConfig::new(server, &state_dir, "passphrase")
                .unwrap()
                .with_homeserver_override("https://matrix.example.org")
                .unwrap();
            let sdk = Arc::new(
                SdkMatrix::connect(&config)
                    .await
                    .expect("clean offline connect"),
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o500))
                    .unwrap();
            }
            let inner = ProductionInner::new();
            let live = Arc::new(LiveShared::new(
                sdk.clone(),
                UserId::parse("@alice:example.org").unwrap(),
                MatrixDeviceId::parse("DEV").unwrap(),
                1,
            ));
            *inner.live.lock().expect("live mutex poisoned") = Some(live);
            let (tx, rx) = mpsc::channel(4);
            tx.send(SyncLoopEvent::Control(
                crate::engine::sync::SyncControl::PrivacyPoisoned(
                    mxcat_matrix::privacy::PrivacyViolation::RoomContent,
                ),
            ))
            .await
            .unwrap();
            *inner.inbound_rx.lock().await = Some(rx);
            let error = inner
                .next_inbound()
                .await
                .expect_err("failed poison marker persistence must return an error");
            assert!(matches!(error, EngineError::PoisonPersistence(_)));
            assert!(inner.privacy_poisoned.load(Ordering::SeqCst));
            assert!(sdk.is_store_poisoned());
            assert!(inner.ensure_live().is_err());
            assert!(matches!(
                SdkMatrix::connect(&config).await,
                Err(SdkError::Store(_)) | Err(SdkError::PrivacyPoisonedStore)
            ));
            assert!(matches!(
                ProductionInner::map_connect_error(SdkError::PrivacyPoisonedStore),
                EngineError::BackendUnavailable(_)
            ));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ =
                    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
            }
            drop(inner);
            drop(sdk);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn approvals_refresh_only_for_matching_verified_keys() {
            let device_id = MatrixDeviceId::parse("PEER").unwrap();
            let key = DeviceKey::parse("curve-key-peer").unwrap();
            let fingerprint = key.full_fingerprint();
            let mut directory = DeviceDirectory::new();
            directory.update_device(device_id.clone(), None, Some(key.clone()), true, false);
            let approvals = ApprovalState {
                schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
                approved_devices: vec![ApprovedDevice {
                    device_id: "PEER".into(),
                    key_fingerprint: fingerprint,
                    delegated_by: None,
                    approved_at_ms: 1,
                }],
                approvers: Vec::new(),
            };
            apply_approvals_to_directory(&mut directory, &approvals);
            assert!(
                directory
                    .get(&device_id)
                    .is_some_and(|record| record.approval.is_approved())
            );

            // A changed key resets verification and must not regain approval.
            directory.update_device(
                device_id.clone(),
                None,
                Some(DeviceKey::parse("curve-key-new").unwrap()),
                false,
                false,
            );
            apply_approvals_to_directory(&mut directory, &approvals);
            assert!(
                !directory
                    .get(&device_id)
                    .is_some_and(|record| record.approval.is_approved())
            );
        }

        #[test]
        fn mismatched_approval_snapshot_revokes_stale_directory_approval() {
            let device_id = MatrixDeviceId::parse("PEER").unwrap();
            let key = DeviceKey::parse("curve-key-peer").unwrap();
            let mut directory = DeviceDirectory::new();
            directory.update_device(device_id.clone(), None, Some(key.clone()), true, false);
            directory
                .trust_device(&device_id, &key, 1)
                .expect("initial trust");
            let mismatched = ApprovalState {
                schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
                approved_devices: vec![ApprovedDevice {
                    device_id: "PEER".into(),
                    key_fingerprint: DeviceKey::parse("curve-key-other")
                        .unwrap()
                        .full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                }],
                approvers: Vec::new(),
            };
            let changed = apply_approvals_to_directory(&mut directory, &mismatched);
            assert!(changed.contains("PEER"));
            assert!(
                !directory
                    .get(&device_id)
                    .is_some_and(|record| record.approval.is_approved())
            );
        }

        #[tokio::test]
        async fn poison_short_circuit_drops_pre_poison_trust_refreshed_control() {
            let (inner, live, base) = offline_production_live("DEV", 1).await;
            let (tx, rx) = mpsc::channel(4);
            tx.send(SyncLoopEvent::Control(SyncControl::TrustRefreshed))
                .await
                .unwrap();
            *inner.inbound_rx.lock().await = Some(rx);
            inner.privacy_poisoned.store(true, Ordering::SeqCst);
            let error = inner
                .next_inbound()
                .await
                .expect_err("pre-poison TrustRefreshed must not be delivered");
            assert!(matches!(error, EngineError::BackendUnavailable(_)));
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn queued_privacy_poison_control_is_delivered_when_flag_already_set() {
            let (inner, live, base) = offline_production_live("DEV", 1).await;
            let (tx, rx) = mpsc::channel(4);
            tx.send(SyncLoopEvent::Control(SyncControl::PrivacyPoisoned(
                PrivacyViolation::RoomContent,
            )))
            .await
            .unwrap();
            *inner.inbound_rx.lock().await = Some(rx);
            inner.privacy_poisoned.store(true, Ordering::SeqCst);
            let event = inner
                .next_inbound()
                .await
                .expect("queued control must not be starved by poison short-circuit")
                .expect("event present");
            assert!(matches!(
                event,
                InboundEvent::Sync(SyncControl::PrivacyPoisoned(PrivacyViolation::RoomContent))
            ));
            assert!(live.sdk.is_store_poisoned());
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn revalidation_revokes_only_devices_known_before_the_fetch() {
            let old = MatrixDeviceId::parse("OLD").unwrap();
            let fresh = MatrixDeviceId::parse("FRESH").unwrap();
            let self_id = MatrixDeviceId::parse("SELF").unwrap();
            let key = DeviceKey::parse("curve-key-old").unwrap();
            let fresh_key = DeviceKey::parse("curve-key-fresh").unwrap();
            let mut directory = DeviceDirectory::new();
            directory.update_device(old.clone(), None, Some(key), true, false);
            directory.update_device(fresh.clone(), None, Some(fresh_key), true, false);
            let (updates, missing, _) = revalidate_directory_with_fetch_known_before(
                &mut directory,
                &self_id,
                std::slice::from_ref(&old),
                &[],
            );
            assert_eq!(missing, vec![old.clone()]);
            assert!(directory.get(&old).unwrap().session_revoked);
            assert!(updates.iter().any(|update| {
                update.device_id.as_ref() == Some(&old) && update.session_revoked
            }));
            assert!(
                !directory.get(&fresh).unwrap().session_revoked,
                "a device added after the fetch snapshot must not be revoked"
            );
            assert!(
                updates
                    .iter()
                    .all(|update| update.device_id.as_ref() != Some(&fresh))
            );
        }

        #[tokio::test]
        async fn concurrent_directory_fetches_discard_stale_result_and_clear_own_key() {
            let (inner, live, base) = offline_production_live("SELF", 1).await;
            let older = live.begin_directory_fetch();
            let newer = live.begin_directory_fetch();
            let new_device = MatrixDeviceId::parse("NEW").unwrap();
            let fetched_new = vec![FetchedDevice {
                device_id: new_device.clone(),
                label: Some("new".into()),
                key: Some(DeviceKey::parse("curve-key-new").unwrap()),
                verified: true,
                cross_signed_by_owner: false,
            }];
            let (updates, _missing) = live
                .finish_directory_fetch(newer, &fetched_new)
                .expect("apply newer fetch");
            assert!(
                updates
                    .iter()
                    .any(|update| { update.device_id.as_ref() == Some(&new_device) })
            );
            // The older fetch is missing NEW and finishes last.
            let (updates, missing) = live
                .finish_directory_fetch(older, &[])
                .expect("stale fetch discarded");
            assert!(updates.is_empty() && missing.is_empty());
            let directory = live.directory_snapshot();
            let record = directory.get(&new_device).expect("newer device remains");
            assert!(!record.session_revoked);
            assert_eq!(record.verification, VerificationState::Verified);

            *live.own_key.lock().unwrap() = Some(DeviceKey::parse("curve-key-self").unwrap());
            let latest = live.begin_directory_fetch();
            live.finish_directory_fetch(latest, &[])
                .expect("empty fetch clears own key");
            assert!(
                live.own_key.lock().unwrap().is_none(),
                "removed own device must clear the cached own key"
            );
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn delayed_directory_fetch_does_not_overwrite_local_verification() {
            let (inner, live, base) = offline_production_live("SELF", 1).await;
            let peer = MatrixDeviceId::parse("PEER").unwrap();
            let key = DeviceKey::parse("curve-key-peer").unwrap();
            let fingerprint = key.full_fingerprint();
            {
                let mut directory = live.directory.lock().expect("directory mutex poisoned");
                directory.update_device(peer.clone(), None, Some(key.clone()), false, false);
            }
            let stale_context = live.begin_directory_fetch();
            inner
                .mark_device_verified("PEER".to_owned(), fingerprint)
                .await
                .expect("local verification");
            let stale_fetch = vec![FetchedDevice {
                device_id: peer.clone(),
                label: None,
                key: Some(key.clone()),
                verified: false,
                cross_signed_by_owner: false,
            }];
            let (updates, missing) = live
                .finish_directory_fetch(stale_context, &stale_fetch)
                .expect("stale fetch preserved local state");
            assert!(missing.is_empty());
            assert!(updates.iter().all(|update| {
                !update.key_changed
                    && !update.verification_reset
                    && !update.approval_removed
                    && !update.session_revoked
            }));
            let directory = live.directory_snapshot();
            assert_eq!(
                directory.get(&peer).unwrap().verification,
                VerificationState::Verified,
                "stale fetch must not reset newer local verification"
            );
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn mark_and_restore_device_verification_rolls_back_only_exact_change() {
            let (inner, live, base) = offline_production_live("SELF", 1).await;
            let peer = MatrixDeviceId::parse("PEER").unwrap();
            let key = DeviceKey::parse("curve-key-peer").unwrap();
            let fingerprint = key.full_fingerprint();
            {
                let mut directory = live.directory.lock().expect("directory mutex poisoned");
                directory.update_device(peer.clone(), None, Some(key.clone()), false, false);
            }
            let mark = inner
                .mark_device_verified("PEER".to_owned(), fingerprint.clone())
                .await
                .expect("mark unverified peer");
            assert_eq!(
                mark,
                DeviceVerificationMark::Changed {
                    previous: DeviceVerificationState::Unverified
                }
            );
            assert_eq!(
                live.directory_snapshot().get(&peer).unwrap().verification,
                VerificationState::Verified
            );
            inner
                .restore_device_verification(
                    "PEER".to_owned(),
                    DeviceVerificationState::Unverified,
                    fingerprint.clone(),
                    inner.live_session(),
                )
                .await
                .expect("restore unverified");
            let record = live.directory_snapshot();
            let record = record.get(&peer).unwrap();
            assert_eq!(record.verification, VerificationState::Unverified);
            assert!(!record.approval.is_approved());
            assert!(record.pinned_key.is_none());

            {
                let mut directory = live.directory.lock().expect("directory mutex poisoned");
                directory
                    .reset_verification(&peer)
                    .expect("reset peer verification");
            }
            let mark = inner
                .mark_device_verified("PEER".to_owned(), fingerprint.clone())
                .await
                .expect("mark reset peer");
            assert_eq!(
                mark,
                DeviceVerificationMark::Changed {
                    previous: DeviceVerificationState::Reset
                }
            );
            let mut wrong_session = inner.live_session().expect("live session");
            wrong_session.generation = wrong_session.generation.wrapping_add(1);
            inner
                .restore_device_verification(
                    "PEER".to_owned(),
                    DeviceVerificationState::Reset,
                    fingerprint.clone(),
                    Some(wrong_session),
                )
                .await
                .expect("mismatched session restore is a no-op");
            assert_eq!(
                live.directory_snapshot().get(&peer).unwrap().verification,
                VerificationState::Verified
            );
            let wrong_fingerprint = DeviceKey::parse("curve-key-other")
                .unwrap()
                .full_fingerprint();
            inner
                .restore_device_verification(
                    "PEER".to_owned(),
                    DeviceVerificationState::Reset,
                    wrong_fingerprint,
                    inner.live_session(),
                )
                .await
                .expect("changed key restore is a no-op");
            assert_eq!(
                live.directory_snapshot().get(&peer).unwrap().verification,
                VerificationState::Verified
            );
            inner
                .restore_device_verification(
                    "PEER".to_owned(),
                    DeviceVerificationState::Reset,
                    fingerprint.clone(),
                    inner.live_session(),
                )
                .await
                .expect("restore reset");
            let snapshot = live.directory_snapshot();
            let record = snapshot.get(&peer).unwrap();
            assert_eq!(record.verification, VerificationState::Reset);
            assert!(!record.approval.is_approved());
            assert!(record.pinned_key.is_none());

            {
                let mut directory = live.directory.lock().expect("directory mutex poisoned");
                directory
                    .restore_verification(&peer, VerificationState::Verified)
                    .expect("restore verified");
                directory
                    .trust_device(&peer, &key, 10)
                    .expect("trust verified peer");
            }
            let before = live
                .directory_snapshot()
                .get(&peer)
                .cloned()
                .expect("approved peer");
            let mark = inner
                .mark_device_verified("PEER".to_owned(), fingerprint)
                .await
                .expect("mark already verified peer");
            assert_eq!(mark, DeviceVerificationMark::AlreadyVerified);
            let after = live
                .directory_snapshot()
                .get(&peer)
                .cloned()
                .expect("approved peer retained");
            assert_eq!(after.verification, VerificationState::Verified);
            assert_eq!(after.approval, before.approval);
            assert_eq!(after.pinned_key, before.pinned_key);
            assert!(after.approval.is_approved());
            assert_eq!(after.pinned_key, Some(key));
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn delayed_directory_fetch_after_approval_only_mutation_resets_verification() {
            let (inner, live, base) = offline_production_live("SELF", 1).await;
            let peer = MatrixDeviceId::parse("PEER").unwrap();
            let key = DeviceKey::parse("curve-key-peer").unwrap();
            let fingerprint = key.full_fingerprint();
            {
                let mut directory = live.directory.lock().expect("directory mutex poisoned");
                directory.update_device(peer.clone(), None, Some(key.clone()), true, false);
            }
            let stale_context = live.begin_directory_fetch();
            let approved = ApprovalState {
                schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
                approved_devices: vec![ApprovedDevice {
                    device_id: "PEER".into(),
                    key_fingerprint: fingerprint,
                    delegated_by: None,
                    approved_at_ms: 1,
                }],
                approvers: Vec::new(),
            };
            inner
                .sync_approvals(&approved)
                .await
                .expect("approval-only local mutation");
            assert!(
                live.directory_snapshot()
                    .get(&peer)
                    .is_some_and(|record| record.is_approved_with_key(&key))
            );
            let stale_fetch = vec![FetchedDevice {
                device_id: peer.clone(),
                label: None,
                key: Some(key.clone()),
                verified: false,
                cross_signed_by_owner: false,
            }];
            let (updates, missing) = live
                .finish_directory_fetch(stale_context, &stale_fetch)
                .expect("stale fetch applied");
            assert!(missing.is_empty());
            assert!(updates.iter().any(|update| {
                update.device_id.as_ref() == Some(&peer)
                    && update.verification_reset
                    && update.approval_removed
            }));
            let directory = live.directory_snapshot();
            let record = directory.get(&peer).unwrap();
            assert_eq!(record.verification, VerificationState::Reset);
            assert!(!record.is_verified_with_key(&key));
            assert!(!record.is_approved_with_key(&key));
            assert!(!record.cross_signed_by_owner);
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[test]
        fn sas_binding_rejects_key_rotation_and_session_replacement() {
            let device = MatrixDeviceId::parse("PEER").unwrap();
            let key = DeviceKey::parse("curve-key-peer").unwrap();
            let fingerprint = key.full_fingerprint();
            let mut directory = DeviceDirectory::new();
            directory.update_device(device.clone(), None, Some(key.clone()), false, false);
            validate_verification_binding_fields(
                1,
                Some(1),
                Some(&directory),
                "PEER",
                Some(&fingerprint),
            )
            .expect("unchanged key and session match");
            directory.update_device(
                device.clone(),
                None,
                Some(DeviceKey::parse("curve-key-rotated").unwrap()),
                false,
                false,
            );
            assert!(matches!(
                validate_verification_binding_fields(
                    1,
                    Some(1),
                    Some(&directory),
                    "PEER",
                    Some(&fingerprint)
                ),
                Err(EngineError::TrustRequired(_))
            ));
            let mut directory = DeviceDirectory::new();
            directory.update_device(device, None, Some(key), false, false);
            assert!(matches!(
                validate_verification_binding_fields(
                    1,
                    Some(2),
                    Some(&directory),
                    "PEER",
                    Some(&fingerprint)
                ),
                Err(EngineError::LoginRequired(_))
            ));
            assert!(matches!(
                validate_verification_binding_fields(1, None, None, "PEER", Some(&fingerprint)),
                Err(EngineError::LoginRequired(_))
            ));
        }

        #[test]
        fn restore_generation_guard_conflicts_when_live_session_was_removed() {
            assert!(previous_generation_conflicts(Some(1), None));
            assert!(previous_generation_conflicts(None, Some(1)));
            assert!(previous_generation_conflicts(Some(1), Some(2)));
            assert!(!previous_generation_conflicts(Some(1), Some(1)));
            assert!(!previous_generation_conflicts(None, None));
        }

        #[test]
        fn restore_identity_mismatch_is_login_required_and_keeps_rotated_credentials() {
            let stored = StoredCredentials {
                schema_version: CREDENTIALS_SCHEMA_VERSION,
                user_id: "@alice:example.org".to_owned(),
                device_id: "LOCAL".to_owned(),
                homeserver: "https://matrix.example.org".to_owned(),
                access_token: SecretText::new("old-access".to_owned()),
                refresh_token: Some(SecretText::new("old-refresh".to_owned())),
                oauth_session_json: Some(SecretText::new("{\"session\":\"old\"}".to_owned())),
                access_token_expires_at_ms: None,
                saved_at_ms: 1,
            };
            let rotated = MatrixCredentials {
                user_id: UserId::parse("@alice:example.org").unwrap(),
                device_id: MatrixDeviceId::parse("LOCAL").unwrap(),
                homeserver: "https://matrix.example.org".to_owned(),
                access_token: "new-access".to_owned(),
                refresh_token: Some("new-refresh".to_owned()),
                oauth_session_json: Some("{\"session\":\"rotated\"}".to_owned()),
                saved_at_ms: 2,
            };
            let failure = restore_failure_from_sdk_error(
                SdkError::AccountMismatch,
                Some(rotated),
                &stored,
                3,
            );
            assert!(matches!(failure.error, EngineError::LoginRequired(_)));
            let refreshed = failure
                .refreshed_credentials
                .expect("rotated credentials preserved on identity mismatch");
            assert_eq!(refreshed.access_token.expose(), "new-access");
            assert_eq!(
                refreshed.refresh_token.as_ref().map(SecretText::expose),
                Some("new-refresh")
            );
        }

        #[tokio::test]
        async fn auth_refresh_callback_runs_and_refresh_errors_map_typed() {
            let (_inner, live, base) = offline_production_live("SELF", 1).await;
            let calls = Arc::new(AtomicU64::new(0));
            let counter = calls.clone();
            let callback: crate::engine::backend::AuthRefreshCallback = Arc::new(move || {
                let counter = counter.clone();
                Box::pin(async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
            });
            let holder = Arc::new(StdMutex::new(Some(callback)));
            refresh_live_credentials(&live, &holder, 1)
                .await
                .expect("callback refresh");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(matches!(
                map_auth_refresh_failure(EngineError::LoginRequired("revoked".into())),
                SyncFailure::Terminal(_)
            ));
            assert!(matches!(
                map_auth_refresh_failure(EngineError::Network("offline".into())),
                SyncFailure::Transient(_)
            ));
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn concurrent_approval_revoke_and_trust_refresh_share_serialization() {
            let (inner, live, base) = offline_production_live("SELF", 1).await;
            let peer = MatrixDeviceId::parse("PEER").unwrap();
            let key = DeviceKey::parse("curve-key-peer").unwrap();
            let fingerprint = key.full_fingerprint();
            {
                let mut directory = live.directory.lock().expect("directory mutex poisoned");
                directory.update_device(peer.clone(), None, Some(key.clone()), true, false);
                directory
                    .mark_verified(&peer, &key, true)
                    .expect("verify peer");
            }
            let approved = ApprovalState {
                schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
                approved_devices: vec![ApprovedDevice {
                    device_id: "PEER".into(),
                    key_fingerprint: fingerprint,
                    delegated_by: None,
                    approved_at_ms: 1,
                }],
                approvers: Vec::new(),
            };
            inner
                .sync_approvals(&approved)
                .await
                .expect("initial approval");
            assert!(
                live.directory_snapshot()
                    .get(&peer)
                    .is_some_and(|record| record.approval.is_approved())
            );
            let source = ProductionSyncSource {
                live: live.clone(),
                approvals: inner.approvals.clone(),
                approval_directory: inner.approval_directory.clone(),
                auth_refresh: inner.auth_refresh.clone(),
            };
            let guard = inner.approval_directory.lock().await;
            let sync_inner = inner.clone();
            let sync_task = tokio::spawn(async move {
                sync_inner
                    .sync_approvals(&ApprovalState::empty())
                    .await
                    .expect("revoke approvals");
            });
            let refresh_task = tokio::spawn(async move {
                source
                    .apply_trust_refresh(Vec::new(), Vec::new())
                    .await
                    .expect("trust refresh applies approvals")
            });
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(
                live.directory_snapshot()
                    .get(&peer)
                    .is_some_and(|record| record.approval.is_approved()),
                "both approval paths must wait for the shared serialization lock"
            );
            drop(guard);
            sync_task.await.expect("sync task join");
            refresh_task.await.expect("refresh task join");
            assert!(
                !live
                    .directory_snapshot()
                    .get(&peer)
                    .is_some_and(|record| record.approval.is_approved()),
                "concurrent trust refresh must not re-approve a revoked device"
            );
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn install_refresh_outside_install_lock_shutdown_is_bounded_and_cleans_up() {
            let (inner, live, base) = offline_production_live("SELF", 1).await;
            let gate = inner.block_next_install_refresh();
            let sdk = live.sdk.clone();
            let task_inner = inner.clone();
            let install = tokio::spawn(async move {
                task_inner
                    .install_live(
                        sdk,
                        UserId::parse("@alice:example.org").unwrap(),
                        MatrixDeviceId::parse("NEXT").unwrap(),
                    )
                    .await
            });
            assert!(
                gate.wait_entered(Duration::from_secs(3)).await,
                "install must pause in the directory refresh"
            );
            let lock = tokio::time::timeout(Duration::from_millis(200), inner.install_lock.lock())
                .await
                .expect("install_lock must not be held across the directory refresh await");
            drop(lock);
            tokio::time::timeout(Duration::from_secs(1), inner.shutdown())
                .await
                .expect("shutdown must be bounded while refresh is pending")
                .expect("shutdown result");
            let error = install
                .await
                .expect("install task join")
                .expect_err("shutdown must abort the in-flight install");
            assert!(matches!(error, EngineError::BackendUnavailable(_)));
            assert!(
                inner.live_snapshot().is_none(),
                "shutdown must clear the live session"
            );
            assert!(
                inner.sync_task.lock().await.is_none(),
                "shutdown must clear the sync task handle"
            );
            gate.release();
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn restore_session_without_store_material_fails_explicitly() {
            let stored = StoredCredentials {
                schema_version: CREDENTIALS_SCHEMA_VERSION,
                user_id: "@alice:example.org".to_owned(),
                device_id: "LOCAL".to_owned(),
                homeserver: "https://matrix.example.org".to_owned(),
                access_token: SecretText::new("access".to_owned()),
                refresh_token: None,
                oauth_session_json: Some(SecretText::new("{\"session\":\"stored\"}".to_owned())),
                access_token_expires_at_ms: None,
                saved_at_ms: 1,
            };
            let inner = ProductionInner::new();
            let failure = inner
                .restore_session(RestoreSessionRequest {
                    credentials: stored,
                    state_dir: None,
                    passphrase: None,
                    now_ms: 1,
                })
                .await
                .expect_err("restore without store material must fail explicitly");
            assert!(matches!(failure.error, EngineError::BackendUnavailable(_)));
            assert!(
                failure
                    .error
                    .to_string()
                    .contains("secure store passphrase")
            );
            assert!(failure.refreshed_credentials.is_none());
            assert!(inner.live_snapshot().is_none());
        }

        #[tokio::test]
        async fn send_protocol_rejects_recipient_target_mismatch() {
            let (inner, live, base) = offline_production_live("SELF", 1).await;
            let request_id =
                mxcat_core::RequestId::new("0123456789abcdef0123456789abcdef").unwrap();
            let message = crate::engine::proto::message_discover(
                "TARGET",
                None,
                &request_id,
                crate::engine::proto::now_ms(),
            )
            .unwrap();
            let error = inner
                .send_protocol("OTHER", message)
                .await
                .expect_err("recipient and message target must match");
            assert!(matches!(error, EngineError::InvalidRequest(_)));
            assert!(error.to_string().contains("does not match message target"));
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn enrollment_send_validation_accepts_relayed_denial_and_rejects_foreign_decision() {
            let request_id = "0123456789abcdef0123456789abcdef";
            let challenge = "fedcba9876543210fedcba9876543210";
            let requester_key_text = "curve-key-NEW-secret";
            let now = crate::engine::proto::now_ms();

            let (inner, live, base) = offline_production_live("WORK", 1).await;
            let requester_id = MatrixDeviceId::parse("NEW").unwrap();
            let requester_key = DeviceKey::parse(requester_key_text).unwrap();
            {
                let mut directory = live.directory.lock().expect("directory mutex poisoned");
                directory.update_device(
                    requester_id.clone(),
                    None,
                    Some(requester_key.clone()),
                    true,
                    false,
                );
                directory
                    .mark_verified(&requester_id, &requester_key, true)
                    .expect("verify requester");
            }
            let relayed = crate::engine::proto::enrollment_decision(
                EnrollmentKind::EnrollmentDenial,
                "NEW",
                request_id,
                7,
                challenge,
                "NEW",
                requester_key_text,
                "ADMIN",
                now,
            )
            .expect("relayed denial message");
            let directory = live.directory_snapshot();
            ProductionInner::validate_enrollment_send_for_live(
                &live,
                &directory,
                &requester_id,
                &relayed,
            )
            .expect("production validation accepts listener-relayed remote denial");
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);

            // A live session without a matching verified requester binding rejects
            // the relayed denial before attempting any network delivery.
            let (inner, live, base) = offline_production_live("WORK", 2).await;
            let error = inner
                .send_enrollment("NEW", relayed)
                .await
                .expect_err("missing verified requester binding must be rejected");
            assert!(matches!(error, EngineError::AuthDenied(_)));
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);

            // An arbitrary non-approver cannot send a decision directly.
            let (inner, live, base) = offline_production_live("SPOOF", 3).await;
            let foreign = crate::engine::proto::enrollment_decision(
                EnrollmentKind::EnrollmentDenial,
                "WORK",
                request_id,
                7,
                challenge,
                "NEW",
                requester_key_text,
                "ADMIN",
                now,
            )
            .expect("foreign decision message");
            let error = inner
                .send_enrollment("WORK", foreign)
                .await
                .expect_err("non-approver direct decision must be rejected");
            assert!(matches!(error, EngineError::AuthDenied(_)));
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn cancel_pending_login_logs_out_discarded_flow() {
            let (inner, live, base) = offline_production_live("DEV", 1).await;
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(Ok(offline_session_info()));
            let task = tokio::spawn(async {});
            *inner.pending_login.lock().await = Some(ProductionPendingLogin {
                flow_id: "test-flow".to_owned(),
                sdk: live.sdk.clone(),
                expected_user: UserId::parse("@alice:example.org").unwrap(),
                expected_device: Some(MatrixDeviceId::parse("DEV").unwrap()),
                device_name: None,
                receiver: rx,
                task,
                cancel: CancellationToken::new(),
                expires_at_ms: 10_000,
                homeserver: "https://matrix.example.org".to_owned(),
            });
            inner.cancel_pending_login().await;
            assert!(inner.pending_login.lock().await.is_none());
            assert!(inner.active_login_cancel.lock().await.is_none());
            assert_eq!(
                inner.pending_login_logout_calls.load(Ordering::SeqCst),
                1,
                "discarded pending login must attempt SDK logout"
            );
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn poll_login_expiry_logs_out_discarded_flow() {
            let (inner, live, base) = offline_production_live("DEV", 1).await;
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(Ok(offline_session_info()));
            let task = tokio::spawn(async {});
            *inner.pending_login.lock().await = Some(ProductionPendingLogin {
                flow_id: "test-flow".to_owned(),
                sdk: live.sdk.clone(),
                expected_user: UserId::parse("@alice:example.org").unwrap(),
                expected_device: Some(MatrixDeviceId::parse("DEV").unwrap()),
                device_name: None,
                receiver: rx,
                task,
                cancel: CancellationToken::new(),
                expires_at_ms: 10,
                homeserver: "https://matrix.example.org".to_owned(),
            });
            let outcome = inner.poll_login(20).await.expect("expiry outcome");
            assert!(matches!(outcome, LoginPollOutcome::ExpiredToken));
            assert!(inner.pending_login.lock().await.is_none());
            assert_eq!(
                inner.pending_login_logout_calls.load(Ordering::SeqCst),
                1,
                "expired pending login must attempt SDK logout"
            );
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn poll_login_cancel_during_install_restores_prior_live_session() {
            let (inner, live, base) = offline_production_live("DEV", 1).await;
            let prior_session = inner.live_session().expect("seeded prior live session");
            inner.skip_next_install_refresh();
            let gate = inner.block_next_install_refresh();
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(Ok(offline_session_info()));
            let task = tokio::spawn(async {});
            let cancel = CancellationToken::new();
            *inner.pending_login.lock().await = Some(ProductionPendingLogin {
                flow_id: "test-flow".to_owned(),
                sdk: live.sdk.clone(),
                expected_user: UserId::parse("@alice:example.org").unwrap(),
                expected_device: Some(MatrixDeviceId::parse("DEV").unwrap()),
                device_name: None,
                receiver: rx,
                task,
                cancel: cancel.clone(),
                expires_at_ms: 10_000,
                homeserver: "https://matrix.example.org".to_owned(),
            });
            *inner.active_login_cancel.lock().await = Some(ActiveLogin { cancel });
            let poll_inner = inner.clone();
            let poll = tokio::spawn(async move { poll_inner.poll_login(1).await });
            assert!(
                gate.wait_entered(Duration::from_secs(3)).await,
                "poll login must pause in install refresh"
            );
            inner.cancel_pending_login().await;
            gate.release();
            let outcome = poll.await.expect("poll join").expect("poll_login result");
            assert!(matches!(outcome, LoginPollOutcome::Failed(_)));
            assert!(inner.pending_login.lock().await.is_none());
            assert!(inner.active_login_cancel.lock().await.is_none());
            let restored = inner.live_session().expect("prior live session restored");
            assert_eq!(
                restored, prior_session,
                "post-install cancellation must restore the exact prior installation"
            );
            assert!(
                inner.sync_task.lock().await.is_some(),
                "restored prior live session must have a sync owner"
            );
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn install_cancellation_before_publication_fails_closed() {
            let (inner, live, base) = offline_production_live("SELF", 1).await;
            let approval = inner.approval_directory.lock().await;
            inner.skip_next_install_refresh();
            let task_inner = inner.clone();
            let sdk = live.sdk.clone();
            let install = tokio::spawn(async move {
                task_inner
                    .install_live(
                        sdk,
                        UserId::parse("@alice:example.org").unwrap(),
                        MatrixDeviceId::parse("NEXT").unwrap(),
                    )
                    .await
            });
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if inner.install_lock.try_lock().is_err() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("install must reach the approval gate");
            drop(approval);
            let inbound = inner.inbound_rx.lock().await;
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            install.abort();
            let _ = install.await;
            drop(inbound);
            // Teardown of the previous sync owner already ran before the
            // approval gate, so cancellation must leave no live session
            // published without its sync owner: clear live and bump the epoch
            // instead of keeping a stale live generation beside empty sync
            // state.
            assert!(
                inner.live_snapshot().is_none(),
                "cancelled install must clear the old live session fail-closed"
            );
            assert_eq!(inner.lifecycle_epoch.load(Ordering::SeqCst), 1);
            assert!(inner.sync_task.lock().await.is_none());
            assert!(inner.inbound_rx.lock().await.is_none());
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn aborting_cancel_login_during_cleanup_still_logs_out_pending_sdk() {
            let (inner, live, base) = offline_production_live("DEV", 1).await;
            let (_tx, rx) = oneshot::channel();
            let task = tokio::spawn(async {
                std::future::pending::<()>().await;
            });
            *inner.pending_login.lock().await = Some(ProductionPendingLogin {
                flow_id: "test-flow".to_owned(),
                sdk: live.sdk.clone(),
                expected_user: UserId::parse("@alice:example.org").unwrap(),
                expected_device: Some(MatrixDeviceId::parse("DEV").unwrap()),
                device_name: None,
                receiver: rx,
                task,
                cancel: CancellationToken::new(),
                expires_at_ms: 10_000,
                homeserver: "https://matrix.example.org".to_owned(),
            });
            let caller_inner = inner.clone();
            let caller = tokio::spawn(async move { caller_inner.cancel_login().await });
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if inner.pending_login.lock().await.is_none() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("cancel_login must take the pending flow");
            // The pending login task never finishes, so cleanup is still
            // waiting on its bounded join timeout here. Aborting the caller
            // must detach, not suppress, the cleanup task and SDK logout.
            caller.abort();
            let _ = caller.await;
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if inner.pending_login_logout_calls.load(Ordering::SeqCst) == 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("detached cleanup must finish SDK logout after caller abort");
            assert_eq!(inner.pending_login_logout_calls.load(Ordering::SeqCst), 1);
            drop(inner);
            drop(live);
            let _ = std::fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn stop_sync_completes_while_next_inbound_waits() {
            let inner = Arc::new(ProductionInner::new());
            let (tx, rx) = mpsc::channel(4);
            *inner.inbound_rx.lock().await = Some(rx);
            let waiter_inner = inner.clone();
            let waiter = tokio::spawn(async move { waiter_inner.next_inbound().await });
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if inner.inbound_rx.lock().await.is_none() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("next_inbound must check out the receiver before waiting");
            tokio::time::timeout(Duration::from_secs(1), inner.stop_sync())
                .await
                .expect("stop_sync must not deadlock against a waiting next_inbound");
            let result = tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("inbound waiter must wake after stop_sync")
                .expect("waiter join");
            assert!(matches!(result, Err(EngineError::BackendUnavailable(_))));
            drop(tx);
            drop(inner);
        }

        #[tokio::test]
        async fn cancelled_next_inbound_returns_receiver_for_following_wait() {
            let inner = Arc::new(ProductionInner::new());
            let (tx, rx) = mpsc::channel(4);
            *inner.inbound_rx.lock().await = Some(rx);
            let waiter_inner = inner.clone();
            let waiter = tokio::spawn(async move { waiter_inner.next_inbound().await });
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if inner.inbound_rx.lock().await.is_none() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("next_inbound must check out the receiver before waiting");
            waiter.abort();
            let _ = waiter.await;
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if inner.inbound_rx.lock().await.is_some() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("aborted next_inbound must restore the checked-out receiver");
            tx.send(SyncLoopEvent::Control(SyncControl::TrustRefreshed))
                .await
                .unwrap();
            let event = inner
                .next_inbound()
                .await
                .expect("restored receiver stays usable")
                .expect("queued control event present");
            assert!(matches!(
                event,
                InboundEvent::Sync(SyncControl::TrustRefreshed)
            ));
            drop(tx);
            drop(inner);
        }

        #[tokio::test]
        async fn aborted_next_inbound_restores_receiver_without_slot_polling() {
            let inner = Arc::new(ProductionInner::new());
            let (tx, rx) = mpsc::channel(4);
            *inner.inbound_rx.lock().await = Some(rx);
            let waiter_inner = inner.clone();
            let waiter = tokio::spawn(async move { waiter_inner.next_inbound().await });
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if inner.inbound_rx.lock().await.is_none() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("next_inbound must check out the receiver before waiting");
            waiter.abort();
            let _ = waiter.await;
            // Do not poll the receiver slot: Drop must synchronously put the
            // receiver back before the next call can check it out.
            tx.send(SyncLoopEvent::Control(SyncControl::TrustRefreshed))
                .await
                .unwrap();
            let event = tokio::time::timeout(Duration::from_secs(1), inner.next_inbound())
                .await
                .expect("next_inbound must not wait for an asynchronous restore task")
                .expect("restored receiver stays usable")
                .expect("queued control event present");
            assert!(matches!(
                event,
                InboundEvent::Sync(SyncControl::TrustRefreshed)
            ));
            drop(tx);
            drop(inner);
        }

        #[tokio::test]
        async fn cancelled_contended_restore_keeps_checked_out_receiver() {
            let inner = Arc::new(ProductionInner::new());
            let (tx, rx) = mpsc::channel(4);
            *inner.inbound_rx.lock().await = Some(rx);
            let waiter_inner = inner.clone();
            let waiter = tokio::spawn(async move { waiter_inner.next_inbound().await });
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if inner.inbound_rx.lock().await.is_none() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("next_inbound must check out the receiver before waiting");
            // Hold the receiver slot so restore() blocks awaiting its lock.
            let slot_hold = inner.inbound_rx.lock().await;
            tx.send(SyncLoopEvent::Control(SyncControl::TrustRefreshed))
                .await
                .unwrap();
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(
                !waiter.is_finished(),
                "waiter must be blocked restoring the receiver under contention"
            );
            waiter.abort();
            let _ = waiter.await;
            // Release contention; Drop's spawned fallback must still own and
            // restore the receiver instead of having dropped it on cancel.
            drop(slot_hold);
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if inner.inbound_rx.lock().await.is_some() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("cancelled contended restore must not drop the checked-out receiver");
            tx.send(SyncLoopEvent::Control(SyncControl::TrustRefreshed))
                .await
                .unwrap();
            let event = inner
                .next_inbound()
                .await
                .expect("restored receiver stays usable")
                .expect("queued control event present");
            assert!(matches!(
                event,
                InboundEvent::Sync(SyncControl::TrustRefreshed)
            ));
            drop(tx);
            drop(inner);
        }

        #[tokio::test]
        async fn poll_login_abort_during_gated_install_cleans_up_pending_sdk() {
            let base = std::env::temp_dir().join(format!(
                "mxcat-runtime-login-gated-install-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let state_dir = base.join("profile");
            let server = mxcat_matrix::identity::ServerName::parse("example.org").unwrap();
            let config = SdkConfig::new(server, &state_dir, "passphrase")
                .unwrap()
                .with_homeserver_override("https://matrix.example.org")
                .unwrap();
            let sdk = Arc::new(
                SdkMatrix::connect(&config)
                    .await
                    .expect("offline sdk connect"),
            );
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(Ok(offline_session_info()));
            let cancel = CancellationToken::new();
            let task = tokio::spawn(async {});
            let inner = Arc::new(ProductionInner::new());
            *inner.pending_login.lock().await = Some(ProductionPendingLogin {
                flow_id: "test-flow".to_owned(),
                sdk,
                expected_user: UserId::parse("@alice:example.org").unwrap(),
                expected_device: Some(MatrixDeviceId::parse("DEV").unwrap()),
                device_name: None,
                receiver: rx,
                task,
                cancel: cancel.clone(),
                expires_at_ms: 10_000,
                homeserver: "https://matrix.example.org".to_owned(),
            });
            *inner.active_login_cancel.lock().await = Some(ActiveLogin { cancel });
            let gate = inner.block_next_install_refresh();
            let poll_inner = inner.clone();
            let poll = tokio::spawn(async move { poll_inner.poll_login(1).await });
            assert!(
                gate.wait_entered(Duration::from_secs(3)).await,
                "poll_login must reach install_live directory refresh"
            );
            poll.abort();
            let _ = poll.await;
            gate.release();
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if inner.pending_login_logout_calls.load(Ordering::SeqCst) == 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("cancelled poll_login must run detached pending cleanup");
            assert_eq!(inner.pending_login_logout_calls.load(Ordering::SeqCst), 1);
            assert!(inner.pending_login.lock().await.is_none());
            assert!(inner.active_login_cancel.lock().await.is_none());
            assert!(inner.live_snapshot().is_none());
            drop(inner);
            let _ = std::fs::remove_dir_all(&base);
        }

        struct SlowCancelVerification {
            cancelled: Arc<AtomicBool>,
        }

        impl VerificationCancelTarget for SlowCancelVerification {
            fn cancel_verification(
                &mut self,
            ) -> impl std::future::Future<Output = Result<(), SdkError>> + Send {
                self.cancelled.store(true, Ordering::SeqCst);
                std::future::ready(Ok(()))
            }
        }

        #[tokio::test(start_paused = true)]
        async fn slow_verification_handle_timeout_retries_cancellation() {
            let cancelled = Arc::new(AtomicBool::new(false));
            let handle = Arc::new(Mutex::new(SlowCancelVerification {
                cancelled: cancelled.clone(),
            }));
            let holder = handle.lock().await;
            let cancel_task =
                tokio::spawn(cancel_verification_entry("FLOW".into(), handle.clone()));
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(VERIFICATION_CANCEL_TIMEOUT + Duration::from_millis(10)).await;
            tokio::time::timeout(Duration::from_secs(1), cancel_task)
                .await
                .expect("timeout path returns within test budget")
                .expect("cancel task join");
            assert!(
                !cancelled.load(Ordering::SeqCst),
                "held handle must block cancellation until timeout"
            );
            drop(holder);
            for _ in 0..64 {
                if cancelled.load(Ordering::SeqCst) {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(
                cancelled.load(Ordering::SeqCst),
                "timed-out cancellation must retry and cancel after slow holder releases"
            );
        }

        struct HangingCancelVerification {
            attempts: Arc<AtomicU64>,
        }

        impl VerificationCancelTarget for HangingCancelVerification {
            fn cancel_verification(
                &mut self,
            ) -> impl std::future::Future<Output = Result<(), SdkError>> + Send {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                std::future::pending()
            }
        }

        struct BlockingMismatchVerification {
            entered: Arc<tokio::sync::Notify>,
            cancelled: Arc<AtomicBool>,
        }

        impl VerificationCancelTarget for BlockingMismatchVerification {
            fn cancel_verification(
                &mut self,
            ) -> impl std::future::Future<Output = Result<(), SdkError>> + Send {
                self.cancelled.store(true, Ordering::SeqCst);
                std::future::ready(Ok(()))
            }
        }

        impl VerificationMismatchTarget for BlockingMismatchVerification {
            fn mismatch_verification(
                &mut self,
            ) -> impl std::future::Future<
                Output = Result<mxcat_matrix::verification::VerificationSnapshot, SdkError>,
            > + Send {
                self.entered.notify_one();
                std::future::pending()
            }
        }

        #[tokio::test]
        async fn cancelled_blocked_mismatch_drop_cancels_handle_and_clears_flow() {
            let entered = Arc::new(tokio::sync::Notify::new());
            let cancelled = Arc::new(AtomicBool::new(false));
            let handle = Arc::new(Mutex::new(BlockingMismatchVerification {
                entered: entered.clone(),
                cancelled: cancelled.clone(),
            }));
            let verifications = StdMutex::new(BTreeMap::from([(
                "FLOW".to_owned(),
                ActiveProductionVerification {
                    device: "ELEMENT1".to_owned(),
                    key_fingerprint: None,
                    generation: 1,
                    handle: handle.clone(),
                },
            )]));
            let cancel = CancellationToken::new();
            let trigger = async {
                entered.notified().await;
                cancel.cancel();
            };
            let local_flow = async {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {}
                    result = mismatch_verification_flow(
                        &verifications,
                        "FLOW".to_owned(),
                        "ELEMENT1",
                        handle.clone(),
                    ) => panic!("blocked mismatch must not complete: {result:?}"),
                }
            };
            tokio::join!(trigger, local_flow);
            tokio::time::timeout(Duration::from_secs(1), async {
                while !cancelled.load(Ordering::SeqCst) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("dropping cancelled mismatch future must cancel the SDK handle");
            assert!(cancelled.load(Ordering::SeqCst));
            assert!(
                verifications
                    .lock()
                    .expect("verifications mutex poisoned")
                    .is_empty(),
                "cancelled mismatch drop must not leak the verification map entry"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn hanging_verification_cancel_timeout_bounds_retry() {
            let attempts = Arc::new(AtomicU64::new(0));
            let handle = Arc::new(Mutex::new(HangingCancelVerification {
                attempts: attempts.clone(),
            }));
            let cancel_task =
                tokio::spawn(cancel_verification_entry("FLOW".into(), handle.clone()));
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
            tokio::time::advance(VERIFICATION_CANCEL_TIMEOUT + Duration::from_millis(10)).await;
            tokio::time::timeout(Duration::from_secs(1), cancel_task)
                .await
                .expect("timeout path returns within test budget")
                .expect("cancel task join");
            for _ in 0..16 {
                if attempts.load(Ordering::SeqCst) == 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(
                attempts.load(Ordering::SeqCst),
                2,
                "timed-out cancellation must retry exactly once"
            );
            tokio::time::advance(VERIFICATION_CANCEL_TIMEOUT + Duration::from_millis(10)).await;
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert!(
                handle.try_lock().is_ok(),
                "bounded retry must release the verification handle after its timeout"
            );
            tokio::time::advance(VERIFICATION_CANCEL_TIMEOUT * 3).await;
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                attempts.load(Ordering::SeqCst),
                2,
                "bounded retry must not spawn another untracked attempt"
            );
        }
    }
}

#[cfg(test)]
mod enrollment_send_validation_tests {
    use super::*;
    use mxcat_matrix::identity::{DeviceDirectory, DeviceId, DeviceKey};

    const REQUEST_ID: &str = "0123456789abcdef0123456789abcdef";
    const CHALLENGE: &str = "fedcba9876543210fedcba9876543210";
    const REQUESTER_KEY: &str = "curve-key-NEW-secret";

    fn decision(
        kind: EnrollmentKind,
        to: &str,
        requester: &str,
        requester_key: &str,
        approver: &str,
    ) -> EnrollmentMessage {
        crate::engine::proto::enrollment_decision(
            kind,
            to,
            REQUEST_ID,
            7,
            CHALLENGE,
            requester,
            requester_key,
            approver,
            1_000,
        )
        .expect("valid enrollment decision")
    }

    fn denial(to: &str, requester: &str, approver: &str) -> EnrollmentMessage {
        decision(
            EnrollmentKind::EnrollmentDenial,
            to,
            requester,
            REQUESTER_KEY,
            approver,
        )
    }

    fn approval(to: &str, requester: &str, approver: &str) -> EnrollmentMessage {
        decision(
            EnrollmentKind::EnrollmentApproval,
            to,
            requester,
            REQUESTER_KEY,
            approver,
        )
    }

    fn directory_with_requester(key_text: &str, verified: bool) -> DeviceDirectory {
        let mut directory = DeviceDirectory::new();
        let device = DeviceId::parse("NEW").expect("device id");
        let key = DeviceKey::parse(key_text).expect("device key");
        directory.update_device(device.clone(), None, Some(key.clone()), verified, false);
        if verified {
            directory
                .mark_verified(&device, &key, true)
                .expect("verified requester");
        }
        directory
    }

    #[test]
    fn listener_relayed_remote_approver_denial_is_accepted_to_named_requester() {
        let message = denial("NEW", "NEW", "ADMIN");
        validate_enrollment_send("WORK", "NEW", &message)
            .expect("listener may relay remote approver denial to named requester");
        let directory = directory_with_requester(REQUESTER_KEY, true);
        validate_relayed_denial_requester(&directory, "NEW", &message)
            .expect("relayed denial requester key matches verified directory entry");
    }

    #[test]
    fn relayed_denial_requires_matching_verified_requester_key_and_target() {
        let message = denial("NEW", "NEW", "ADMIN");
        let wrong_key_directory = directory_with_requester("curve-key-OTHER-secret", true);
        assert!(matches!(
            validate_relayed_denial_requester(&wrong_key_directory, "NEW", &message),
            Err(EngineError::AuthDenied(_))
        ));
        let unverified_directory = directory_with_requester(REQUESTER_KEY, false);
        assert!(matches!(
            validate_relayed_denial_requester(&unverified_directory, "NEW", &message),
            Err(EngineError::AuthDenied(_))
        ));
        let valid_directory = directory_with_requester(REQUESTER_KEY, true);
        assert!(matches!(
            validate_relayed_denial_requester(&valid_directory, "OTHER", &message),
            Err(EngineError::AuthDenied(_))
        ));
    }

    #[test]
    fn foreign_approver_decisions_are_rejected_while_direct_and_relayed_denials_are_allowed() {
        let spoof_denial = denial("WORK", "NEW", "ADMIN");
        assert!(matches!(
            validate_enrollment_send("SPOOF", "WORK", &spoof_denial),
            Err(EngineError::AuthDenied(_))
        ));
        let spoof_approval = approval("WORK", "NEW", "ADMIN");
        assert!(matches!(
            validate_enrollment_send("SPOOF", "WORK", &spoof_approval),
            Err(EngineError::AuthDenied(_))
        ));
        let relayed_approval = approval("NEW", "NEW", "ADMIN");
        assert!(matches!(
            validate_enrollment_send("WORK", "NEW", &relayed_approval),
            Err(EngineError::AuthDenied(_))
        ));

        let direct_denial = denial("WORK", "NEW", "ADMIN");
        validate_enrollment_send("ADMIN", "WORK", &direct_denial)
            .expect("named approver may send direct denial");
        let direct_approval = approval("WORK", "NEW", "ADMIN");
        validate_enrollment_send("ADMIN", "WORK", &direct_approval)
            .expect("named approver may send direct approval");
        let relayed_denial = denial("NEW", "NEW", "ADMIN");
        validate_enrollment_send("WORK", "NEW", &relayed_denial)
            .expect("listener may relay denial addressed to named requester");
    }
}
