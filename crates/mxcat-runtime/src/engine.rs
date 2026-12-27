// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Concrete runtime engine composing the deterministic core machine, TCP
//! sessions, Matrix signaling boundary and RTC transport boundary.
//!
//! Production construction uses the pinned `mxcat-matrix` SDK and `mxcat-rtc`
//! WebRTC features by default. Tests inject in-memory loopback backends through
//! [`RuntimeEngine::with_backends`]; no loopback or fake backend is selectable
//! from the CLI or a release build.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mxcat_core::{CoreError, ExitStatus};
use mxcat_tcp::{DaemonQueueBudget, StreamConfig, TcpError};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::clock::{self, SuspendAwareClock};
use crate::daemon::{
    EngineCommand, EngineContext, EngineFuture, EngineHandler, JobContext, JobEventSender, JobSpec,
};
use crate::ipc::{IpcError, IpcResult};
use crate::store::{
    AccountBinding, EnrollmentReplayState, ProfilePaths, RestoredState, SecretText, StateStore,
    StoreError, StoredCredentials,
};

pub mod actor;
mod approval;
pub mod auth_refresh;
pub mod backend;
pub mod commands;
pub mod control;
pub mod login;
pub mod proto;
pub mod rtc;
pub mod state;
pub mod sync;
pub mod verify;

pub use auth_refresh::{
    AuthRefreshPolicy, AuthRefreshStatus, AuthRefreshTimer, DEFAULT_OAUTH_ACCESS_TOKEN_LIFETIME_MS,
    DEFAULT_OAUTH_REFRESH_MARGIN_MS, DEFAULT_OAUTH_REFRESH_RETRY_MS, MAX_OAUTH_REFRESH_RETRY_MS,
    MAX_OAUTH_REFRESH_WAIT_MS, TokioAuthRefreshTimer,
};
pub use backend::{
    AuthRefreshCallback, AuthRefreshFuture, BackendFuture, DeviceVerificationMark,
    DeviceVerificationState, DirectoryDevice, InboundEnrollment, InboundEvent, InboundProtocol,
    InstalledSession, LoginConfirmation, LoginPollOutcome, LoginStart, LoginStartRequest,
    MatrixBackend, OwnIdentity, ProductionMatrixBackend, RefreshOutcome, RestoreFailure,
    RestoreFuture, RestoreOutcome, RestoreSessionRequest, SasEmojiPrompt, SasPrompt,
    SessionGeneration, SharedBackend, TurnCredentialsLease, VerificationCancelKind,
    VerificationFailure, VerificationFailureKind, VerificationOutcome, VerificationSnapshot,
    VerificationStatus,
};
pub use control::{ControlError, ControlMessage};
pub use rtc::{
    ManagedTurnProvider, RtcBackend, RtcChannel, RtcFuture, RtcPeer, RtcRole, RtcSessionRequest,
    RtcStreamTransport, SelectedPathEvidence, SharedRtcBackend, StreamByteStats,
    UnavailableRtcBackend, WebrtcBackend,
};
pub use sync::{
    DeviceUpdateStream, EventStream, FilteredSyncSource, SyncControl, SyncFailure, SyncFuture,
    SyncLoopEvent, SyncLoopHandle, SyncSubscriptions, SyncTiming, TrustRefresh,
    spawn_filtered_sync,
};

use state::AuthState;

/// Canonical strict-isolation refusal message shared by the daemon and engine.
pub(crate) const STRICT_ISOLATION_REFUSED_MESSAGE: &str = "strict server-enforced isolation was requested, but mxcat can only obtain broad Matrix Client-Server login tokens (for example urn:matrix:client:api:*) and cannot verify server-side to-device-only enforcement; use a dedicated Matrix account without personal rooms for account-level isolation";

/// Build the exact fail-closed strict-isolation refusal IPC error.
pub(crate) fn strict_isolation_refusal() -> IpcError {
    EngineError::StrictIsolationRefused(STRICT_ISOLATION_REFUSED_MESSAGE.to_owned()).to_ipc_error()
}

/// Engine failure carrying a stable IPC code and exit status mapping.
#[derive(Debug, Clone, thiserror::Error)]
pub enum EngineError {
    /// Core reducer/model error.
    #[error(transparent)]
    Core(#[from] CoreError),
    /// TCP endpoint, bind or dial error.
    #[error(transparent)]
    Tcp(#[from] TcpError),
    /// Profile storage error.
    #[error(transparent)]
    Storage(#[from] StoreError),
    /// Protocol encoding/validation error.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// Matrix login is required.
    #[error("login required: {0}")]
    LoginRequired(String),
    /// Encrypted profile store is locked and needs a passphrase.
    #[error("profile store locked: {0}")]
    StoreLocked(String),
    /// No supported headless Matrix login method is available.
    #[error("login method unsupported: {0}")]
    LoginUnsupported(String),
    /// Strict server-enforced isolation was requested; broad-scope login tokens are refused.
    #[error("strict isolation refused: {0}")]
    StrictIsolationRefused(String),
    /// Device-code authorization was denied.
    #[error("login denied: {0}")]
    LoginDenied(String),
    /// Device code expired before authorization.
    #[error("login expired: {0}")]
    LoginExpired(String),
    /// Interactive login was cancelled.
    #[error("login cancelled: {0}")]
    LoginCancelled(String),
    /// Authorization returned a different account or device.
    #[error("login account mismatch: {0}")]
    LoginAccountMismatch(String),
    /// Explicit peer trust is required.
    #[error("trust required: {0}")]
    TrustRequired(String),
    /// Invalid request value or unsupported combination.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// Profile is already bound to a different Matrix account.
    #[error("account mismatch: {0}")]
    AccountMismatch(String),
    /// Requested object was not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// Ambiguous selection.
    #[error("ambiguous selection: {0}")]
    Ambiguous(String),
    /// Busy or bounded deadline elapsed.
    #[error("busy: {0}")]
    Busy(String),
    /// No live response arrived.
    #[error("no response: {0}")]
    NoResponse(String),
    /// WebRTC/control negotiation failure.
    #[error("negotiation failed: {0}")]
    Negotiation(String),
    /// Matrix/network failure.
    #[error("network failure: {0}")]
    Network(String),
    /// No usable ICE path or relay-only property lost.
    #[error("no permitted ICE path: {0}")]
    NoIcePath(String),
    /// STUN/TURN gathering requires explicit pre-gathering disclosure consent.
    #[error("STUN/TURN network disclosure confirmation is required: {0}")]
    NetworkDisclosureRequired(String),
    /// Local socket failure.
    #[error("local socket failure: {0}")]
    LocalSocket(String),
    /// Local signaling policy cannot be enforced or is unsupported.
    #[error("local policy unsupported: {0}")]
    LocalPolicyUnsupported(String),
    /// Local signaling feature is not compiled into this build.
    #[error("local signaling unsupported: {0}")]
    LocalSignalingUnsupported(String),
    /// Local end-to-end session requires an ICE interface selector.
    #[error("ICE interface required: {0}")]
    IceInterfaceRequired(String),
    /// Strict local RTC selected-pair policy was violated.
    #[error("local policy violation: {0}")]
    LocalPolicyViolation(String),
    /// Authorization denied.
    #[error("authorization denied: {0}")]
    AuthDenied(String),
    /// Authorization method unsupported by this build (including feature-off or reserved TOTP).
    #[error("authorization unsupported: {0}")]
    AuthUnsupported(String),
    /// Live Matrix backend is not attached or configured.
    #[error("Matrix backend unavailable: {0}")]
    BackendUnavailable(String),
    /// A privacy violation could not be persisted as a poison marker.
    #[error("privacy poison marker could not be persisted; failing closed: {0}")]
    PoisonPersistence(String),
    /// Live Matrix backend operation failed.
    #[error("Matrix backend failure: {0}")]
    Backend(String),
    /// SAS verification was denied or rejected by the peer or local policy.
    #[error("verification denied: {0}")]
    VerificationDenied(String),
    /// SAS verification is unsupported for this target or backend.
    #[error("verification unsupported: {0}")]
    VerificationUnsupported(String),
    /// SAS symbols did not match and verification was cancelled.
    #[error("verification mismatch: {0}")]
    VerificationMismatch(String),
    /// SAS verification was cancelled.
    #[error("verification cancelled: {0}")]
    VerificationCancelled(String),
    /// SAS verification deadline elapsed without completion.
    #[error("verification timed out: {0}")]
    VerificationTimeout(String),
    /// Runtime TOTP storage, policy or verification failure.
    #[error(transparent)]
    Totp(crate::totp::TotpRuntimeError),
    /// Internal daemon/engine failure.
    #[error("daemon failure: {0}")]
    Daemon(String),
}

impl EngineError {
    /// Convert into a stable IPC error preserving code and exit status.
    pub fn to_ipc_error(&self) -> IpcError {
        match self {
            Self::Core(error) => IpcError::from_core(error),
            Self::Tcp(error) => IpcError::from_tcp(error),
            Self::Storage(error) => IpcError::from_store(error),
            Self::Protocol(message) => ipc(
                "PROTOCOL_ERROR",
                message,
                ExitStatus::InvalidInput,
                false,
                "Inspect the peer event and retry.",
            ),
            Self::LoginRequired(message) => ipc(
                "LOGIN_REQUIRED",
                message,
                ExitStatus::LoginOrTrustRequired,
                false,
                "Run `mxcat login` and complete device verification.",
            ),
            Self::StoreLocked(message) => ipc(
                "STORE_LOCKED",
                message,
                ExitStatus::LoginOrTrustRequired,
                false,
                "Run `mxcat login` or unlock the profile with its passphrase.",
            ),
            Self::LoginUnsupported(message) => ipc(
                "LOGIN_UNSUPPORTED",
                message,
                ExitStatus::LoginOrTrustRequired,
                false,
                "Use a homeserver that supports OAuth device-code or browser PKCE login; mxcat never scrapes passwords or copies another client's token.",
            ),
            Self::StrictIsolationRefused(message) => ipc(
                "STRICT_ISOLATION_REFUSED",
                message,
                ExitStatus::AuthorizationDenied,
                false,
                "Use a dedicated Matrix account without personal rooms for account-level isolation; mxcat only obtains broad Client-Server login tokens and cannot claim server-enforced to-device-only isolation.",
            ),
            Self::LoginDenied(message) => ipc(
                "LOGIN_DENIED",
                message,
                ExitStatus::AuthorizationDenied,
                false,
                "The authorization request was denied and no session was stored; run `mxcat login` again.",
            ),
            Self::LoginExpired(message) => ipc(
                "LOGIN_EXPIRED",
                message,
                ExitStatus::LoginOrTrustRequired,
                false,
                "The device code expired; run `mxcat login` again.",
            ),
            Self::LoginCancelled(message) => ipc(
                "LOGIN_CANCELLED",
                message,
                ExitStatus::Interrupted,
                false,
                "The login was cancelled; run `mxcat login` again when ready.",
            ),
            Self::LoginAccountMismatch(message) => ipc(
                "LOGIN_ACCOUNT_MISMATCH",
                message,
                ExitStatus::AuthorizationDenied,
                false,
                "The authorization returned a different account or device and no session was stored; run `mxcat login` for the intended account.",
            ),
            Self::TrustRequired(message) => ipc(
                "TRUST_REQUIRED",
                message,
                ExitStatus::LoginOrTrustRequired,
                false,
                "Verify and approve the peer with `mxcat trust --device ID`.",
            ),
            Self::InvalidRequest(message) => ipc(
                "INVALID_REQUEST",
                message,
                ExitStatus::InvalidInput,
                false,
                "Correct the request and retry.",
            ),
            Self::AccountMismatch(message) => ipc(
                "ACCOUNT_MISMATCH",
                message,
                ExitStatus::InvalidInput,
                false,
                "Use the account already bound to this profile or select a different profile.",
            ),
            Self::NotFound(message) => ipc(
                "NOT_FOUND",
                message,
                ExitStatus::InvalidInput,
                false,
                "Check the selected identifier and retry.",
            ),
            Self::Ambiguous(message) => ipc(
                "AMBIGUOUS",
                message,
                ExitStatus::Ambiguous,
                false,
                "Select exactly one owner or request id and retry.",
            ),
            Self::Busy(message) => ipc(
                "BUSY",
                message,
                ExitStatus::Busy,
                true,
                "Wait for the current session or request slot to release.",
            ),
            Self::NoResponse(message) => ipc(
                "NO_RESPONSE",
                message,
                ExitStatus::NoResponse,
                true,
                "Check that the peer is online, trusted and reachable.",
            ),
            Self::Negotiation(message) => ipc(
                "NEGOTIATION_FAILED",
                message,
                ExitStatus::NegotiationOrNetwork,
                true,
                "Retry the connection and inspect network diagnostics.",
            ),
            Self::Network(message) => ipc(
                "NETWORK_FAILURE",
                message,
                ExitStatus::NegotiationOrNetwork,
                true,
                "Check network connectivity and retry.",
            ),
            Self::NoIcePath(message) => ipc(
                "NO_ICE_PATH",
                message,
                ExitStatus::NegotiationOrNetwork,
                true,
                "Configure a reachable STUN or Matrix TURN path and retry.",
            ),
            Self::NetworkDisclosureRequired(message) => ipc(
                "NETWORK_DISCLOSURE_REQUIRED",
                message,
                ExitStatus::InvalidInput,
                false,
                "Review and confirm the STUN/TURN disclosure on a controlling terminal, or use `--no-stun --turn off` for host candidates only.",
            ),
            Self::LocalSocket(message) => ipc(
                "LOCAL_SOCKET_FAILURE",
                message,
                ExitStatus::LocalSocket,
                false,
                "Choose an available local address and port, then retry.",
            ),
            Self::LocalPolicyUnsupported(message) => ipc(
                "LOCAL_POLICY_UNSUPPORTED",
                message,
                ExitStatus::AuthorizationDenied,
                false,
                "Use a supported local policy; local modes reject STUN/TURN, relay-only, Matrix trust substitution and unsupported authorization policies.",
            ),
            Self::LocalSignalingUnsupported(message) => ipc(
                crate::local_signaling::LOCAL_SIGNALING_UNSUPPORTED_CODE,
                message,
                ExitStatus::AuthorizationDenied,
                false,
                "Rebuild mxcat with the `local-signaling` Cargo feature to use direct or mdns mode.",
            ),
            Self::IceInterfaceRequired(message) => ipc(
                "ICE_INTERFACE_REQUIRED",
                message,
                ExitStatus::InvalidInput,
                false,
                "Pass --ice-interface IFNAME for a local end-to-end session.",
            ),
            Self::LocalPolicyViolation(message) => ipc(
                "LOCAL_POLICY_VIOLATION",
                message,
                ExitStatus::AuthorizationDenied,
                false,
                "Use one selected private interface, host-only candidates and a permitted remote subnet; no raw TCP bridge fallback exists.",
            ),
            Self::AuthDenied(message) => ipc(
                "AUTH_DENIED",
                message,
                ExitStatus::AuthorizationDenied,
                false,
                "Review peer approval and listener policy; do not retry.",
            ),
            Self::AuthUnsupported(message) => ipc(
                "AUTH_UNSUPPORTED",
                message,
                ExitStatus::AuthorizationDenied,
                false,
                "Rebuild mxcat with the `totp-v1` Cargo feature for TOTP, or use Matrix signaling; local signaling only supports `local-mtls-v1` and never weakens required TOTP.",
            ),
            Self::BackendUnavailable(message) => ipc(
                "MATRIX_BACKEND_UNAVAILABLE",
                message,
                ExitStatus::NegotiationOrNetwork,
                false,
                "Attach a live Matrix session or run login before this operation.",
            ),
            Self::PoisonPersistence(message) => ipc(
                "STORAGE_FAILURE",
                message,
                ExitStatus::DaemonOrStorage,
                false,
                "Discard the profile state and log in with a fresh store; do not reuse the poisoned state.",
            ),
            Self::Backend(message) => ipc(
                "MATRIX_BACKEND_FAILURE",
                message,
                ExitStatus::NegotiationOrNetwork,
                true,
                "Check homeserver connectivity and retry.",
            ),
            Self::VerificationDenied(message) => ipc(
                "VERIFICATION_DENIED",
                message,
                ExitStatus::AuthorizationDenied,
                false,
                "Compare the SAS symbols with the existing verified device and retry `mxcat verify --device DEVICE_ID`; never approve an unexpected request.",
            ),
            Self::VerificationUnsupported(message) => ipc(
                "VERIFICATION_UNSUPPORTED",
                message,
                ExitStatus::AuthorizationDenied,
                false,
                "Use an existing same-account device that supports Matrix SAS (emoji/decimal) verification.",
            ),
            Self::VerificationMismatch(message) => ipc(
                "VERIFICATION_MISMATCH",
                message,
                ExitStatus::AuthorizationDenied,
                false,
                "The SAS symbols did not match; run `mxcat verify --device DEVICE_ID` again only when both devices are under your control.",
            ),
            Self::VerificationCancelled(message) => ipc(
                "VERIFICATION_CANCELLED",
                message,
                ExitStatus::AuthorizationDenied,
                false,
                "Run `mxcat verify --device DEVICE_ID` again and complete the prompt on both devices.",
            ),
            Self::VerificationTimeout(message) => ipc(
                "VERIFICATION_TIMEOUT",
                message,
                ExitStatus::NegotiationOrNetwork,
                true,
                "Check that the other device is online and retry `mxcat verify --device DEVICE_ID`.",
            ),
            Self::Totp(error) => error.to_ipc_error(),
            Self::Daemon(message) => ipc(
                "DAEMON_FAILURE",
                message,
                ExitStatus::DaemonOrStorage,
                true,
                "Restart the mxcat daemon and retry.",
            ),
        }
    }
}

fn ipc(code: &str, message: &str, status: ExitStatus, retryable: bool, recovery: &str) -> IpcError {
    let mut error = IpcError::new(code, message, status, retryable);
    error.recovery = Some(recovery.to_owned());
    error
}

/// Convert a core `ErrorCode` effect into a stable IPC error.
pub fn ipc_error_from_core_code(
    code: mxcat_core::ErrorCode,
    detail: &str,
    devices: &[mxcat_core::DeviceId],
) -> IpcError {
    let message = if devices.is_empty() {
        detail.to_owned()
    } else {
        format!(
            "{detail} ({})",
            devices
                .iter()
                .map(|device| device.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let status = code.exit_status();
    let recovery = code.default_recovery();
    let mut error = IpcError::new(code.as_str(), message, status, recovery.retryable);
    error.recovery = Some(recovery.action.to_owned());
    error
}

/// Credential serialization lock with bounded waiter observability for
/// deterministic concurrency tests.
pub(crate) struct CredentialLock {
    mutex: tokio::sync::Mutex<()>,
    waiters: AtomicUsize,
    notify: tokio::sync::Notify,
}

impl CredentialLock {
    fn new() -> Self {
        Self {
            mutex: tokio::sync::Mutex::new(()),
            waiters: AtomicUsize::new(0),
            notify: tokio::sync::Notify::new(),
        }
    }

    async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        struct WaitRegistration<'a>(&'a CredentialLock);
        impl Drop for WaitRegistration<'_> {
            fn drop(&mut self) {
                self.0.waiters.fetch_sub(1, Ordering::SeqCst);
            }
        }
        self.waiters.fetch_add(1, Ordering::SeqCst);
        self.notify.notify_waiters();
        let _waiting = WaitRegistration(self);
        self.mutex.lock().await
    }

    /// Non-blocking acquisition for cancellation/drop cleanup paths. Normal
    /// async paths use `lock` so they register as observable waiters.
    fn try_lock(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        self.mutex.try_lock().ok()
    }

    fn waiters(&self) -> usize {
        self.waiters.load(Ordering::SeqCst)
    }

    async fn wait_until_waiting(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.waiters() > 0 {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.waiters() > 0;
            }
        }
    }
}

const TOTP_CLOCK_JUMP_THRESHOLD_MS: u64 = 5_000;
const TOTP_CLOCK_JUMP_WARNING: &str =
    "local wall-clock jump detected; the TOTP verification window was not widened";

/// Tracks wall-clock versus suspend-aware monotonic clock deltas for TOTP
/// step calculation and records a local warning when they diverge.
#[derive(Default)]
pub(crate) struct TotpClockMonitor {
    last: Mutex<Option<(u64, u64)>>,
    warning: Mutex<Option<String>>,
}

impl TotpClockMonitor {
    pub(crate) fn observe(&self, wall_ms: u64, mono_ms: u64) {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((previous_wall, previous_mono)) = *last {
            let wall_delta = i128::from(wall_ms) - i128::from(previous_wall);
            let mono_delta = i128::from(mono_ms) - i128::from(previous_mono);
            if (wall_delta - mono_delta).unsigned_abs() > u128::from(TOTP_CLOCK_JUMP_THRESHOLD_MS) {
                tracing::warn!("{}", TOTP_CLOCK_JUMP_WARNING);
                let mut warning = self
                    .warning
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *warning = Some(TOTP_CLOCK_JUMP_WARNING.to_owned());
            }
        }
        *last = Some((wall_ms, mono_ms));
    }

    pub(crate) fn warning(&self) -> Option<String> {
        self.warning
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

/// RAII registration of an active local signaling job name.
pub(crate) struct LocalJobRegistration {
    active: Arc<Mutex<std::collections::BTreeMap<String, usize>>>,
    service: String,
}

impl Drop for LocalJobRegistration {
    fn drop(&mut self) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = active.get_mut(&self.service) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                active.remove(&self.service);
            }
        }
    }
}

/// Shared engine internals used by commands and the actor.
pub struct EngineInner {
    pub(crate) backend: SharedBackend,
    pub(crate) rtc: SharedRtcBackend,
    pub(crate) auth: Arc<Mutex<AuthState>>,
    pub(crate) approval_gate: Arc<approval::ApprovalGate>,
    pub(crate) login: tokio::sync::Mutex<Option<login::PendingLogin>>,
    /// Serializes login start's old-flow cancel, backend start and runtime
    /// pending installation so concurrent starts cannot pair runtime and
    /// backend flows from different requests.
    pub(crate) login_start_lock: tokio::sync::Mutex<()>,
    /// Serializes Lock against every command that requires an unlocked store.
    /// Such commands hold a shared read guard for their full operation; Lock
    /// takes the exclusive write guard before lifecycle/login cleanup and
    /// store locking. Lock order: operation_lock -> lifecycle_lock ->
    /// login_start_lock -> refresh_gate -> session_restore_lock ->
    /// credential_lock -> totp_policy_lock -> ProfileStateStore operation
    /// lock / TOTP inner locks. Commands allowed while locked do not take this
    /// guard and use their existing narrower serialization.
    pub(crate) operation_lock: tokio::sync::RwLock<()>,
    pub(crate) shutdown_token: CancellationToken,
    actor_tx: Mutex<Option<mpsc::Sender<actor::ActorMsg>>>,
    actor_task: Mutex<Option<JoinHandle<()>>>,
    start_lock: tokio::sync::Mutex<()>,
    /// Serializes binding/policy/lifecycle changes (bind, unbind, implicit
    /// listener binding, listener start, Lock cleanup) so an active service
    /// cannot be rebound or unbound while a listener is starting or running.
    /// Lock order: operation_lock -> lifecycle_lock -> login_start_lock ->
    /// refresh_gate -> session_restore_lock -> credential_lock ->
    /// totp_policy_lock -> ProfileStateStore operation lock / TOTP inner
    /// locks; session_restore_lock -> credential_lock -> approval_gate.
    /// Unlock key-store changes take credential_lock (not lifecycle_lock or
    /// login_start_lock) and its restore section takes session_restore_lock ->
    /// credential_lock. Login holds login_start_lock -> refresh_gate ->
    /// credential_lock around its store.unlock. Lock takes refresh_gate
    /// (exclusive) then session_restore_lock -> credential_lock ->
    /// totp_policy_lock around store.lock and TOTP lock, and temporary
    /// unlock/relock paths hold the refresh_gate writer from before
    /// store.unlock through store.lock so refresh cannot rotate credentials
    /// across a relock; never acquire these locks in reverse. The
    /// ProfileStateStore operation lock is a leaf: never acquire engine locks
    /// while holding it.
    pub(crate) lifecycle_lock: tokio::sync::Mutex<()>,
    /// Active local listener/connector job names registered under the
    /// lifecycle lock so bind/unbind active checks include local jobs.
    active_local_jobs: Arc<Mutex<std::collections::BTreeMap<String, usize>>>,
    /// Synchronous serialization between TOTP authorization verify/recheck/
    /// grant and rotation/revoke/lock administrative mutations. Always acquire
    /// before the TOTP service/auth/store locks and never across awaits.
    pub(crate) totp_policy_lock: Arc<Mutex<()>>,
    refresh_coordinator: Mutex<auth_refresh::RefreshCoordinator>,
    refresh_notice: tokio::sync::watch::Sender<Option<auth_refresh::RefreshNotice>>,
    refresh_waiter_notify: tokio::sync::Notify,
    refresh_timer: Arc<dyn auth_refresh::AuthRefreshTimer>,
    refresh_policy: auth_refresh::AuthRefreshPolicy,
    auth_refresh_status: tokio::sync::watch::Sender<auth_refresh::AuthRefreshStatus>,
    auth_refresh_task: Mutex<Option<JoinHandle<()>>>,
    clock: Arc<dyn mxcat_matrix::Clock>,
    monotonic_clock: Arc<dyn SuspendAwareClock>,
    pub(crate) store: Arc<Mutex<Option<Arc<dyn crate::store::StateStore>>>>,
    /// Serializes credential installation, clearing, deletion and revocation
    /// marker writes so logout/fail-closed cleanup cannot delete a newer
    /// login and unlock/restore cannot install stale credentials. Callers may
    /// acquire `approval_gate` after this lock (never the reverse).
    pub(crate) credential_lock: CredentialLock,
    /// Serializes speculative restore attempts through backend installation,
    /// acceptance and rejection cleanup so a stale restore cannot overwrite a
    /// newer accepted session, and serializes live refresh persistence with
    /// restore installation so a refresh result cannot install credentials
    /// against a session generation that a restore is replacing. Order this
    /// lock before `credential_lock` when both are held (never the reverse).
    pub(crate) session_restore_lock: CredentialLock,
    /// Serializes automatic refresh persistence (shared) with Lock's store key
    /// drop and temporary unlock/relock sections (exclusive). Refresh holds
    /// the reader across the backend call and persistence; Lock and the
    /// login/unlock relock guards hold the writer so an in-flight refresh
    /// finishes and persists its rotated credentials before the key is
    /// dropped, and no refresh starts while a temporary unlock will relock.
    /// Acquire after operation_lock/lifecycle_lock/login_start_lock when
    /// those are held and before session_restore_lock/credential_lock (never
    /// while holding either).
    pub(crate) refresh_gate: Arc<tokio::sync::RwLock<()>>,
    /// Number of Unlock commands currently past refresh-gate acquisition.
    /// Login failure/cancellation relock waits for these to finish before
    /// deciding whether to lock the key store, so an in-flight unlock cannot
    /// have its snapshot invalidated by a concurrent relock.
    unlock_active: AtomicUsize,
    unlock_idle: tokio::sync::Notify,
    pub(crate) refresh_wakeup: tokio::sync::Notify,
    pub(crate) verification_timeout_ms: u64,
    /// Serializes backend verification commits and their local trust
    /// persistence order without holding `approval_gate` across the backend
    /// await.
    verification_commit_lock: tokio::sync::Mutex<()>,
    pub(crate) totp: Arc<Mutex<Option<Arc<crate::totp::TotpService>>>>,
    pub(crate) totp_clock_monitor: Arc<TotpClockMonitor>,
    totp_purge_task: Mutex<Option<JoinHandle<()>>>,
    enrollment_decision_fetches: Arc<AtomicU64>,
    enrollment_decision_processed: Arc<AtomicU64>,
    enrollment_events_processed: Arc<AtomicU64>,
    sync_controls_processed: Arc<AtomicU64>,
    protocol_events_processed: Arc<AtomicU64>,
    heartbeat_pongs_processed: Arc<AtomicU64>,
    /// Daemon-wide application queue budget shared by every TCP session.
    pub(crate) daemon_queue_budget: Arc<DaemonQueueBudget>,
    /// Number of connection-close cleanup callbacks processed by the engine.
    connection_closed_count: AtomicU64,
}

/// How credential deletion treats a runtime-locked profile store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LockedDeletionPolicy {
    /// Explicit logout or terminal revocation may unlink credentials.enc.
    Delete,
    /// Lock-racing cleanup preserves credentials.enc for Unlock/restart.
    Preserve,
}

/// Credential/trust generation captured before an await that may attach a
/// backend session. Revalidated under `credential_lock` before installing
/// credentials or identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CredentialStateSnapshot {
    credentials_epoch: u64,
    trust_epoch: u64,
    auth_credentials: Option<auth_refresh::CredentialFingerprint>,
    own_identity: Option<backend::OwnIdentity>,
    own_session_generation: Option<backend::SessionGeneration>,
    store_credentials: Option<auth_refresh::CredentialFingerprint>,
}

pub(crate) fn credential_snapshot_locked(
    auth: &AuthState,
    store_credentials: Option<&StoredCredentials>,
) -> CredentialStateSnapshot {
    CredentialStateSnapshot {
        credentials_epoch: auth.credentials_epoch,
        trust_epoch: auth.trust_epoch,
        auth_credentials: auth
            .credentials
            .as_ref()
            .map(auth_refresh::credential_fingerprint),
        own_identity: auth.own_identity.clone(),
        own_session_generation: auth.own_session_generation,
        store_credentials: store_credentials.map(auth_refresh::credential_fingerprint),
    }
}

pub(crate) fn credential_snapshot_unchanged(
    auth: &AuthState,
    store: Option<&dyn StateStore>,
    snapshot: &CredentialStateSnapshot,
) -> bool {
    if auth.credentials_epoch != snapshot.credentials_epoch
        || auth.trust_epoch != snapshot.trust_epoch
        || auth
            .credentials
            .as_ref()
            .map(auth_refresh::credential_fingerprint)
            != snapshot.auth_credentials
        || auth.own_identity != snapshot.own_identity
        || auth.own_session_generation != snapshot.own_session_generation
    {
        return false;
    }
    match store {
        Some(store) => match store.load_credentials() {
            Ok(current) => {
                current.as_ref().map(auth_refresh::credential_fingerprint)
                    == snapshot.store_credentials
            }
            // A fresh passphrase login may unlock a store whose stale
            // credentials carry a revocation marker; the login deliberately
            // captured no restorable credentials snapshot. Keeping this
            // unchanged lets failure/cancellation relock key material.
            Err(crate::store::StoreError::CredentialsRevoked(_)) => {
                snapshot.store_credentials.is_none()
            }
            Err(_) => false,
        },
        None => true,
    }
}

/// Validate credentials rotated by a restore-time OAuth refresh against the
/// original stored account/device/homeserver and required OAuth session.
pub(crate) fn validate_refreshed_restore_credentials(
    inner: &EngineInner,
    original: &StoredCredentials,
    mut refreshed: StoredCredentials,
    now_ms: u64,
) -> Result<StoredCredentials, EngineError> {
    if refreshed.user_id != original.user_id
        || refreshed.device_id != original.device_id
        || !homeserver_urls_equal(&refreshed.homeserver, &original.homeserver)
        || !refreshed.has_oauth_session()
    {
        return Err(EngineError::LoginAccountMismatch(
            "restored session refresh changed account, device or homeserver; login required".into(),
        ));
    }
    inner.stamp_credentials_expiry(&mut refreshed, now_ms);
    refreshed.validate().map_err(EngineError::Storage)?;
    Ok(refreshed)
}

/// Validate credentials rotated by a restore-time OAuth refresh before they
/// are persisted and installed under the credential lock.
pub(crate) fn prepare_refreshed_restore_credentials(
    inner: &EngineInner,
    original: &StoredCredentials,
    refreshed: StoredCredentials,
    session: Option<&backend::InstalledSession>,
    now_ms: u64,
) -> Result<StoredCredentials, EngineError> {
    let Some(session) = session else {
        return Err(EngineError::LoginRequired(
            "restored session refresh had no installed backend session; login required".into(),
        ));
    };
    let refreshed = validate_refreshed_restore_credentials(inner, original, refreshed, now_ms)?;
    if session.identity.user_id != refreshed.user_id
        || session.identity.device_id != refreshed.device_id
    {
        return Err(EngineError::LoginAccountMismatch(
            "restored session refresh does not match the installed backend session".into(),
        ));
    }
    Ok(refreshed)
}

/// Persist credentials rotated by a refresh that succeeded before a later
/// restore step failed. The rotated refresh token is single-use, so dropping it
/// would force a permanent re-login even though the session is still valid.
pub(crate) async fn persist_refreshed_restore_on_failure(
    inner: &Arc<EngineInner>,
    store: Option<&dyn StateStore>,
    snapshot: &CredentialStateSnapshot,
    original: &StoredCredentials,
    refreshed: StoredCredentials,
    now_ms: u64,
) -> Result<CredentialStateSnapshot, EngineError> {
    let refreshed = validate_refreshed_restore_credentials(inner, original, refreshed, now_ms)?;
    let Some(store) = store else {
        return Err(EngineError::Storage(StoreError::InvalidMetadata(
            "profile store unavailable",
        )));
    };
    let _credential = inner.credential_lock.lock().await;
    let _operation = inner.approval_gate.lock_raw().await;
    let mut auth = inner.auth.lock().expect("auth mutex poisoned");
    if !credential_snapshot_unchanged(&auth, Some(store), snapshot) {
        return Err(EngineError::Busy(
            "session state changed during restore; retry".into(),
        ));
    }
    store
        .save_credentials(&refreshed)
        .map_err(EngineError::Storage)?;
    auth.credentials = Some(refreshed);
    auth.bump_credentials_epoch();
    inner.revoke_refresh_owner();
    inner.reset_refresh_status_after_credentials_installed();
    Ok(credential_snapshot_locked(&auth, auth.credentials.as_ref()))
}

pub(crate) fn homeserver_urls_equal(left: &str, right: &str) -> bool {
    match (
        mxcat_matrix::identity::normalize_homeserver_base_url(left),
        mxcat_matrix::identity::normalize_homeserver_base_url(right),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

impl EngineInner {
    pub(crate) fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    pub(crate) fn begin_unlock_activity(&self) {
        self.unlock_active.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn end_unlock_activity(&self) {
        if self.unlock_active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.unlock_idle.notify_waiters();
        }
    }

    pub(crate) fn has_active_unlock(&self) -> bool {
        self.unlock_active.load(Ordering::SeqCst) > 0
    }

    pub(crate) async fn wait_for_unlocks_idle(&self) {
        loop {
            let notified = self.unlock_idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.has_active_unlock() {
                return;
            }
            notified.await;
        }
    }

    pub(crate) fn totp_now_mono_ms(&self) -> u64 {
        self.monotonic_clock.now_millis()
    }

    pub(crate) fn totp_now_rate_secs(&self) -> u64 {
        self.monotonic_clock.now_millis() / 1000
    }

    pub(crate) fn totp_observe_clock(&self) -> u64 {
        let wall_ms = self.clock.now_ms();
        let mono_ms = self.monotonic_clock.now_millis();
        self.totp_clock_monitor.observe(wall_ms, mono_ms);
        wall_ms
    }

    pub(crate) fn totp_clock_jump_warning(&self) -> Option<String> {
        self.totp_clock_monitor.warning()
    }

    pub(crate) fn totp_now_unix_secs(&self) -> Result<u64, EngineError> {
        let secs = self.totp_observe_clock() / 1000;
        crate::totp::validate_wall_time(secs)
            .map(|()| secs)
            .map_err(EngineError::Totp)
    }

    pub(crate) fn ensure_totp(&self, paths: &ProfilePaths) -> Arc<crate::totp::TotpService> {
        let mut slot = self.totp.lock().expect("totp slot mutex poisoned");
        if let Some(service) = slot.as_ref() {
            return Arc::clone(service);
        }
        let service = Arc::new(crate::totp::TotpService::new(paths.clone()));
        *slot = Some(Arc::clone(&service));
        service
    }

    pub(crate) fn totp_service(&self) -> Option<Arc<crate::totp::TotpService>> {
        self.totp
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(Arc::clone))
    }

    fn register_local_job(&self, service: &str) -> LocalJobRegistration {
        *self
            .active_local_jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(service.to_owned())
            .or_insert(0) += 1;
        LocalJobRegistration {
            active: Arc::clone(&self.active_local_jobs),
            service: service.to_owned(),
        }
    }

    pub(crate) fn local_job_active(&self, service: &str) -> bool {
        self.active_local_jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(service)
            .is_some_and(|count| *count > 0)
    }

    /// Test/diagnostic hook: number of pending enrollment seeds currently held.
    #[doc(hidden)]
    pub fn pending_totp_enrollments(&self) -> usize {
        self.totp_service()
            .map(|service| service.pending_count())
            .unwrap_or(0)
    }

    pub(crate) fn install_store(&self, store: Arc<dyn crate::store::StateStore>) {
        *self.store.lock().expect("store slot mutex poisoned") = Some(store);
    }

    /// Drive the same actor cleanup as logout after a fail-closed session
    /// clear so active listeners, attempts, sessions, jobs and core admissions
    /// cannot outlive cleared credentials.
    pub(crate) async fn cleanup_actor_after_session_clear(&self) {
        let tx = self.actor_tx.lock().expect("actor tx mutex").clone();
        let Some(tx) = tx else {
            return;
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        if tx
            .send(actor::ActorMsg::Logout { reply: reply_tx })
            .await
            .is_ok()
        {
            let _ = reply_rx.await;
        }
    }

    pub(crate) fn stop_admissions_for_approval_failure(&self, detail: String) {
        if let Ok(guard) = self.actor_tx.lock()
            && let Some(tx) = guard.as_ref()
        {
            let message = actor::ActorMsg::ApprovalPersistenceFailed { detail };
            match tx.try_send(message) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(message)) => {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        let tx = tx.clone();
                        handle.spawn(async move {
                            let _ = tx.send(message).await;
                        });
                    } else {
                        tracing::error!(
                            "actor queue full and no runtime available; approval failure admission stop dropped"
                        );
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
    }

    /// Under the credential operation lock, clear the session only if the
    /// captured credential/trust state is still current and delete only that
    /// credential generation. Used to abort a restore whose await raced with
    /// logout, fail-closed handling or a fresh login.
    pub(crate) async fn clear_session_if_unchanged(
        &self,
        store: &dyn StateStore,
        snapshot: &CredentialStateSnapshot,
    ) -> Result<bool, EngineError> {
        let _credential = self.credential_lock.lock().await;
        let _operation = self.approval_gate.lock_raw().await;
        if store.is_locked() {
            return Ok(false);
        }
        let expected_fingerprint = {
            let mut auth = self.auth.lock().expect("auth mutex poisoned");
            if !credential_snapshot_unchanged(&auth, Some(store), snapshot) {
                return Ok(false);
            }
            let fingerprint = auth
                .credentials
                .as_ref()
                .map(auth_refresh::credential_fingerprint);
            auth.clear_session();
            fingerprint
        };
        self.revoke_refresh_owner();
        self.delete_credentials_fail_closed(
            store,
            expected_fingerprint,
            LockedDeletionPolicy::Preserve,
        )?;
        Ok(true)
    }

    /// Delete stored credentials, writing the durable revocation marker on
    /// failure and poisoning approvals if the marker cannot be persisted.
    ///
    /// The caller holds `credential_lock`. When `expected` names the cleared
    /// credential generation, deletion and marker writes are skipped if the
    /// store already contains a different (newer) credential generation.
    /// `Preserve` leaves locked credentials untouched for a later Unlock or
    /// restart; `Delete` is reserved for explicit logout and terminal
    /// fail-closed revocation.
    pub(crate) fn delete_credentials_fail_closed(
        &self,
        store: &dyn StateStore,
        expected: Option<auth_refresh::CredentialFingerprint>,
        locked_policy: LockedDeletionPolicy,
    ) -> Result<bool, EngineError> {
        let locked = store.is_locked();
        if locked && locked_policy == LockedDeletionPolicy::Preserve {
            return Ok(false);
        }
        if let Some(expected) = expected
            && !locked
        {
            match store.load_credentials() {
                Ok(Some(current)) if auth_refresh::credential_fingerprint(&current) != expected => {
                    return Ok(false);
                }
                Ok(None) => return Ok(false),
                Ok(Some(_)) | Err(_) => {}
            }
        }
        let deletion = match locked_policy {
            LockedDeletionPolicy::Preserve => store.delete_credentials_if_unlocked(),
            LockedDeletionPolicy::Delete => store.delete_credentials_while_locked().map(|()| true),
        };
        match deletion {
            Ok(deleted) => Ok(deleted),
            Err(error) => {
                if let Some(expected) = expected
                    && !locked
                    && let Ok(Some(current)) = store.load_credentials()
                    && auth_refresh::credential_fingerprint(&current) != expected
                {
                    return Ok(false);
                }
                let reason = format!("credential deletion failed during session clear: {error}");
                tracing::debug!(%error, "failed to delete stored credentials during session clear");
                if let Err(marker_error) = store.mark_credentials_revoked(&reason) {
                    tracing::error!(
                        %marker_error,
                        "failed to persist durable credential revocation marker"
                    );
                    // Last-resort durable fail-closed marker; never report a
                    // clean clear when stale credentials might still restore.
                    let _ = self.approval_gate.fail(reason.clone(), Some(store));
                }
                Err(EngineError::Storage(StoreError::CredentialsRevoked(reason)))
            }
        }
    }

    /// Clear the current session for logout and capture the exact backend
    /// session binding that was cleared. The status reset happens under
    /// `credential_lock` so a concurrent newer credential install cannot be
    /// overwritten by a stale reset.
    pub(crate) async fn clear_session_for_logout(
        &self,
        store: &dyn StateStore,
        _credential: tokio::sync::MutexGuard<'_, ()>,
    ) -> ClearedSessionOutcome {
        let _operation = self.approval_gate.lock_raw().await;
        let (had_credentials, session, expected_fingerprint) = {
            let mut auth = self.auth.lock().expect("auth mutex poisoned");
            let had_credentials = auth.credentials.is_some();
            let session = match (&auth.own_identity, auth.own_session_generation) {
                (Some(identity), Some(generation)) => Some(backend::InstalledSession {
                    identity: identity.clone(),
                    generation,
                }),
                _ => None,
            };
            let fingerprint = auth
                .credentials
                .as_ref()
                .map(auth_refresh::credential_fingerprint);
            auth.clear_session();
            (had_credentials, session, fingerprint)
        };
        self.revoke_refresh_owner();
        let had_state = had_credentials || session.is_some();
        let result = self
            .delete_credentials_fail_closed(
                store,
                expected_fingerprint,
                LockedDeletionPolicy::Delete,
            )
            .map(|_| true);
        // Preserve logout's Idle status while still serialized with credential
        // installation and terminal fail-closed updates.
        self.set_auth_refresh_status(auth_refresh::AuthRefreshStatus::Idle);
        ClearedSessionOutcome {
            result,
            session,
            had_state,
        }
    }
}

/// Result of clearing a session for logout while holding `credential_lock`.
pub(crate) struct ClearedSessionOutcome {
    pub(crate) result: Result<bool, EngineError>,
    pub(crate) session: Option<backend::InstalledSession>,
    pub(crate) had_state: bool,
}

impl EngineInner {
    async fn ensure_started(
        self: &Arc<Self>,
    ) -> Result<mpsc::Sender<actor::ActorMsg>, EngineError> {
        let _guard = self.start_lock.lock().await;
        if let Some(tx) = self.actor_tx.lock().expect("actor tx mutex").clone() {
            return Ok(tx);
        }
        let (tx, rx) = mpsc::channel(256);
        let namespace = proto::random_request_namespace()?;
        let listener_generation = proto::random_listener_generation()?;
        let actor = actor::Actor::new(
            self.backend.clone(),
            self.rtc.clone(),
            self.auth.clone(),
            self.approval_gate.clone(),
            self.shutdown_token.clone(),
            tx.clone(),
            self.clock.clone(),
            self.monotonic_clock.clone(),
            self.store.clone(),
            mxcat_core::SessionMachine::with_seeds(namespace, listener_generation),
            self.enrollment_decision_fetches.clone(),
            self.enrollment_decision_processed.clone(),
            self.enrollment_events_processed.clone(),
            self.sync_controls_processed.clone(),
            self.protocol_events_processed.clone(),
            self.heartbeat_pongs_processed.clone(),
            self.totp.clone(),
            self.totp_clock_monitor.clone(),
            self.totp_policy_lock.clone(),
            self.daemon_queue_budget.clone(),
        );
        let handle = tokio::spawn(async move {
            actor.run(rx).await;
        });
        *self.actor_tx.lock().expect("actor tx mutex") = Some(tx.clone());
        *self.actor_task.lock().expect("actor task mutex") = Some(handle);
        let mut refresh_task = self
            .auth_refresh_task
            .lock()
            .expect("auth refresh task mutex poisoned");
        if refresh_task.is_none() {
            let inner = self.clone();
            let timer = self.refresh_timer.clone();
            let cancel = self.shutdown_token.clone();
            let handle = tokio::spawn(async move {
                auth_refresh::run_auth_refresh_scheduler(inner, timer, cancel).await;
            });
            *refresh_task = Some(handle);
        }
        let mut purge_task = self
            .totp_purge_task
            .lock()
            .expect("totp purge task mutex poisoned");
        if purge_task.is_none() {
            let inner = self.clone();
            let cancel = self.shutdown_token.clone();
            let handle = tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(500));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        () = cancel.cancelled() => break,
                        _ = interval.tick() => {
                            let now = inner.monotonic_clock.now_millis();
                            if let Some(service) = inner.totp_service() {
                                service.purge_expired(now);
                            }
                        }
                    }
                }
            });
            *purge_task = Some(handle);
        }
        Ok(tx)
    }

    fn abort_actor(&self) {
        if let Some(handle) = self.actor_task.lock().expect("actor task mutex").take() {
            handle.abort();
        }
    }
}

/// Wall clock used by engine scheduling and login expiry.
#[derive(Debug, Default)]
pub struct SystemClock;

impl mxcat_matrix::Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0)
    }
}

/// Concrete runtime `EngineHandler` implementation.
pub struct RuntimeEngine {
    inner: Arc<EngineInner>,
}

impl std::fmt::Debug for RuntimeEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeEngine").finish_non_exhaustive()
    }
}

impl Default for RuntimeEngine {
    fn default() -> Self {
        Self::production()
    }
}

impl RuntimeEngine {
    /// Production engine with Matrix SDK and WebRTC backends.
    pub fn production() -> Self {
        Self::with_backends(
            Arc::new(ProductionMatrixBackend::new()),
            Arc::new(WebrtcBackend::new()),
        )
    }

    /// Production constructor alias.
    pub fn new() -> Self {
        Self::production()
    }

    /// Compose an engine with explicit backend implementations.
    ///
    /// This is intended for embedding and for test-only loopback backends.
    /// Release CLI paths construct [`Self::production`] only.
    pub fn with_backends(backend: SharedBackend, rtc: SharedRtcBackend) -> Self {
        Self::with_backends_and_clock(backend, rtc, Arc::new(SystemClock))
    }

    /// Compose an engine with explicit backends and an injected wall clock for
    /// deterministic login scheduling tests.
    pub fn with_backends_and_clock(
        backend: SharedBackend,
        rtc: SharedRtcBackend,
        clock: Arc<dyn mxcat_matrix::Clock>,
    ) -> Self {
        Self::with_backends_and_clocks(backend, rtc, clock, Arc::new(clock::SystemSuspendClock))
    }

    /// Compose an engine with explicit backends and injected wall and
    /// suspend-aware monotonic clocks for deterministic timer tests.
    pub fn with_backends_and_clocks(
        backend: SharedBackend,
        rtc: SharedRtcBackend,
        clock: Arc<dyn mxcat_matrix::Clock>,
        monotonic_clock: Arc<dyn SuspendAwareClock>,
    ) -> Self {
        Self::with_backends_clocks_and_verification_timeout(
            backend,
            rtc,
            clock,
            monotonic_clock,
            Duration::from_millis(verify::DEFAULT_VERIFICATION_TIMEOUT_MS),
        )
    }

    /// Compose a test engine with explicit backend, RTC adapter, wall clock and
    /// bounded SAS verification timeout using the system suspend-aware clock.
    pub fn with_backends_clock_and_verification_timeout(
        backend: SharedBackend,
        rtc: SharedRtcBackend,
        clock: Arc<dyn mxcat_matrix::Clock>,
        verification_timeout: Duration,
    ) -> Self {
        Self::with_backends_clocks_and_verification_timeout(
            backend,
            rtc,
            clock,
            Arc::new(clock::SystemSuspendClock),
            verification_timeout,
        )
    }

    /// Compose a test engine with explicit backend, RTC adapter, wall and
    /// suspend-aware monotonic clocks and bounded SAS verification timeout.
    pub fn with_backends_clocks_and_verification_timeout(
        backend: SharedBackend,
        rtc: SharedRtcBackend,
        clock: Arc<dyn mxcat_matrix::Clock>,
        monotonic_clock: Arc<dyn SuspendAwareClock>,
        verification_timeout: Duration,
    ) -> Self {
        Self::with_backends_clocks_verification_timer_policy(
            backend,
            rtc,
            clock,
            monotonic_clock,
            verification_timeout,
            Arc::new(auth_refresh::TokioAuthRefreshTimer),
            auth_refresh::AuthRefreshPolicy::default(),
        )
    }

    /// Compose an engine with explicit backends, clock, refresh timer and
    /// automatic refresh policy for deterministic scheduler tests.
    pub fn with_backends_clock_and_auth_refresh(
        backend: SharedBackend,
        rtc: SharedRtcBackend,
        clock: Arc<dyn mxcat_matrix::Clock>,
        timer: Arc<dyn auth_refresh::AuthRefreshTimer>,
        policy: auth_refresh::AuthRefreshPolicy,
    ) -> Self {
        Self::with_backends_clocks_verification_timer_policy(
            backend,
            rtc,
            clock,
            Arc::new(clock::SystemSuspendClock),
            Duration::from_millis(verify::DEFAULT_VERIFICATION_TIMEOUT_MS),
            timer,
            policy,
        )
    }

    fn with_backends_clocks_verification_timer_policy(
        backend: SharedBackend,
        rtc: SharedRtcBackend,
        clock: Arc<dyn mxcat_matrix::Clock>,
        monotonic_clock: Arc<dyn SuspendAwareClock>,
        verification_timeout: Duration,
        timer: Arc<dyn auth_refresh::AuthRefreshTimer>,
        policy: auth_refresh::AuthRefreshPolicy,
    ) -> Self {
        let callback_backend = Arc::clone(&backend);
        let inner = Arc::new(EngineInner {
            backend,
            rtc,
            auth: Arc::new(Mutex::new(AuthState::new())),
            approval_gate: Arc::new(approval::ApprovalGate::new()),
            login: tokio::sync::Mutex::new(None),
            login_start_lock: tokio::sync::Mutex::new(()),
            operation_lock: tokio::sync::RwLock::new(()),
            shutdown_token: CancellationToken::new(),
            actor_tx: Mutex::new(None),
            actor_task: Mutex::new(None),
            start_lock: tokio::sync::Mutex::new(()),
            lifecycle_lock: tokio::sync::Mutex::new(()),
            active_local_jobs: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
            totp_policy_lock: Arc::new(Mutex::new(())),
            refresh_coordinator: Mutex::new(auth_refresh::RefreshCoordinator::default()),
            refresh_notice: tokio::sync::watch::channel(None).0,
            refresh_waiter_notify: tokio::sync::Notify::new(),
            refresh_timer: timer,
            refresh_policy: policy,
            auth_refresh_status: tokio::sync::watch::channel(auth_refresh::AuthRefreshStatus::Idle)
                .0,
            auth_refresh_task: Mutex::new(None),
            clock,
            monotonic_clock,
            store: Arc::new(Mutex::new(None)),
            credential_lock: CredentialLock::new(),
            session_restore_lock: CredentialLock::new(),
            refresh_gate: Arc::new(tokio::sync::RwLock::new(())),
            unlock_active: AtomicUsize::new(0),
            unlock_idle: tokio::sync::Notify::new(),
            refresh_wakeup: tokio::sync::Notify::new(),
            verification_timeout_ms: u64::try_from(verification_timeout.as_millis())
                .unwrap_or(u64::MAX)
                .max(1),
            verification_commit_lock: tokio::sync::Mutex::new(()),
            totp: Arc::new(Mutex::new(None)),
            totp_clock_monitor: Arc::new(TotpClockMonitor::default()),
            totp_purge_task: Mutex::new(None),
            enrollment_decision_fetches: Arc::new(AtomicU64::new(0)),
            enrollment_decision_processed: Arc::new(AtomicU64::new(0)),
            enrollment_events_processed: Arc::new(AtomicU64::new(0)),
            sync_controls_processed: Arc::new(AtomicU64::new(0)),
            protocol_events_processed: Arc::new(AtomicU64::new(0)),
            heartbeat_pongs_processed: Arc::new(AtomicU64::new(0)),
            daemon_queue_budget: DaemonQueueBudget::new(&StreamConfig::default())
                .expect("default daemon queue budget configuration is valid"),
            connection_closed_count: AtomicU64::new(0),
        });
        // Weak callback avoids a backend <-> engine reference cycle. The
        // callback invokes the engine's single-owner OAuth refresh and
        // persistence path when the production SDK sees auth rejection.
        let weak = Arc::downgrade(&inner);
        callback_backend.set_auth_refresh_callback(Arc::new(
            move || -> backend::AuthRefreshFuture {
                let weak = weak.clone();
                Box::pin(async move {
                    let Some(inner) = weak.upgrade() else {
                        return Err(EngineError::BackendUnavailable(
                            "engine stopped before credential refresh".into(),
                        ));
                    };
                    let store = inner
                        .store
                        .lock()
                        .expect("store slot mutex poisoned")
                        .clone()
                        .ok_or(EngineError::Storage(StoreError::InvalidMetadata(
                            "profile store unavailable",
                        )))?;
                    inner.refresh_session_with_store(&store).await.map(|_| ())
                })
            },
        ));
        Self { inner }
    }

    /// Compose a test engine with explicit backend, RTC adapter and bounded
    /// SAS verification timeout using the system clock.
    pub fn with_backends_verification_timeout(
        backend: SharedBackend,
        rtc: SharedRtcBackend,
        verification_timeout: Duration,
    ) -> Self {
        Self::with_backends_clock_and_verification_timeout(
            backend,
            rtc,
            Arc::new(SystemClock),
            verification_timeout,
        )
    }

    /// Compose an engine with explicit backends and keep a shared handle for
    /// embedding control.
    pub fn from_inner(inner: Arc<EngineInner>) -> Self {
        Self { inner }
    }

    /// Test/diagnostic hook: number of pending TOTP enrollment seeds.
    #[doc(hidden)]
    pub fn pending_totp_enrollments(&self) -> usize {
        self.inner.pending_totp_enrollments()
    }

    /// Test hook: number of operations currently queued on the approval gate.
    #[doc(hidden)]
    pub fn approval_gate_waiters(&self) -> usize {
        self.inner.approval_gate.waiting_count()
    }

    /// Test hook: wait until an operation is queued on the approval gate.
    #[doc(hidden)]
    pub async fn wait_for_approval_gate_waiter(&self, timeout: Duration) -> bool {
        self.inner.approval_gate.wait_until_waiting(timeout).await
    }

    /// Test hook: number of operations currently queued on credential_lock.
    #[doc(hidden)]
    pub fn credential_lock_waiters(&self) -> usize {
        self.inner.credential_lock.waiters()
    }

    /// Test hook: wait until an operation is queued on credential_lock.
    #[doc(hidden)]
    pub async fn wait_for_credential_lock_waiter(&self, timeout: Duration) -> bool {
        self.inner.credential_lock.wait_until_waiting(timeout).await
    }

    /// Test hook: number of connection-close cleanup callbacks processed.
    #[doc(hidden)]
    pub fn connection_closed_count(&self) -> u64 {
        self.inner.connection_closed_count.load(Ordering::SeqCst)
    }

    /// Test hook: backend live-session generation currently bound in auth.
    #[doc(hidden)]
    pub fn own_session_generation(&self) -> Option<u64> {
        self.inner
            .auth
            .lock()
            .expect("auth mutex poisoned")
            .own_session_generation
    }

    /// Test hook: number of callers registered as waiters on an in-flight
    /// automatic refresh owner.
    #[doc(hidden)]
    pub fn auth_refresh_waiters(&self) -> usize {
        self.inner.refresh_waiters()
    }

    /// Test hook: wait until at least `minimum` callers are registered as
    /// waiters on an in-flight automatic refresh owner.
    #[doc(hidden)]
    pub async fn wait_for_auth_refresh_waiters(&self, minimum: usize, timeout: Duration) -> bool {
        self.inner
            .wait_until_refresh_waiters(minimum, timeout)
            .await
    }

    /// Test hook: number of operations queued on session_restore_lock.
    #[doc(hidden)]
    pub fn session_restore_lock_waiters(&self) -> usize {
        self.inner.session_restore_lock.waiters()
    }

    /// Test hook: wait until an operation is queued on session_restore_lock.
    #[doc(hidden)]
    pub async fn wait_for_session_restore_lock_waiter(&self, timeout: Duration) -> bool {
        self.inner
            .session_restore_lock
            .wait_until_waiting(timeout)
            .await
    }

    /// Test hook: number of scheduled enrollment decision fetches.
    #[doc(hidden)]
    pub fn enrollment_decision_fetches(&self) -> u64 {
        self.inner
            .enrollment_decision_fetches
            .load(Ordering::SeqCst)
    }

    /// Test hook: number of processed enrollment decision fetches.
    #[doc(hidden)]
    pub fn enrollment_decisions_processed(&self) -> u64 {
        self.inner
            .enrollment_decision_processed
            .load(Ordering::SeqCst)
    }

    /// Test hook: number of inbound enrollment events handled by the actor,
    /// including rejected, invalid, stale and replayed messages.
    #[doc(hidden)]
    pub fn enrollment_events_processed(&self) -> u64 {
        self.inner
            .enrollment_events_processed
            .load(Ordering::SeqCst)
    }

    /// Test hook: number of sync control events processed by the actor.
    #[doc(hidden)]
    pub fn sync_controls_processed(&self) -> u64 {
        self.inner.sync_controls_processed.load(Ordering::SeqCst)
    }

    /// Test hook: number of inbound protocol events processed by the actor.
    #[doc(hidden)]
    pub fn protocol_events_processed(&self) -> u64 {
        self.inner.protocol_events_processed.load(Ordering::SeqCst)
    }

    /// Test hook: number of heartbeat PONG events processed by the actor.
    #[doc(hidden)]
    pub fn heartbeat_pongs_processed(&self) -> u64 {
        self.inner.heartbeat_pongs_processed.load(Ordering::SeqCst)
    }

    /// Access the shared inner handle for embedding/T9b wiring.
    pub fn inner(&self) -> Arc<EngineInner> {
        self.inner.clone()
    }

    /// Wait for engine shutdown cancellation up to `timeout`.
    pub async fn wait_idle_timeout(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, self.inner.shutdown_token.cancelled())
            .await
            .is_ok()
    }

    /// Refresh the live session once under a single owner.
    ///
    /// Concurrent callers that observed the same credential generation make
    /// only one backend refresh call. Terminal revocation deletes stored
    /// credentials and requires a fresh login.
    pub async fn refresh_session(
        &self,
        ctx: &EngineContext,
    ) -> Result<StoredCredentials, EngineError> {
        self.inner.refresh_session_with_store(&ctx.store).await
    }

    /// Current safe automatic OAuth refresh state.
    #[must_use]
    pub fn auth_refresh_status(&self) -> auth_refresh::AuthRefreshStatus {
        self.inner.auth_refresh_status()
    }

    /// Subscribe to automatic OAuth refresh state transitions.
    #[must_use]
    pub fn subscribe_auth_refresh_status(
        &self,
    ) -> tokio::sync::watch::Receiver<auth_refresh::AuthRefreshStatus> {
        self.inner.subscribe_auth_refresh_status()
    }
}

impl Drop for RuntimeEngine {
    fn drop(&mut self) {
        self.inner.shutdown_token.cancel();
        self.inner.abort_actor();
        if let Some(handle) = self
            .inner
            .auth_refresh_task
            .lock()
            .expect("auth refresh task mutex poisoned")
            .take()
        {
            handle.abort();
        }
        if let Some(handle) = self
            .inner
            .totp_purge_task
            .lock()
            .expect("totp purge task mutex poisoned")
            .take()
        {
            handle.abort();
        }
    }
}

async fn shutdown_engine(inner: &Arc<EngineInner>, deadline: tokio::time::Instant) -> bool {
    let mut completed = true;

    if tokio::time::timeout_at(deadline, inner.backend.shutdown())
        .await
        .is_err()
    {
        completed = false;
    }

    if tokio::time::Instant::now() < deadline {
        let tx = inner.actor_tx.lock().expect("actor tx mutex").clone();
        if let Some(tx) = tx {
            let (reply_tx, reply_rx) = oneshot::channel();
            let shutdown_actor = async {
                if tx
                    .send(actor::ActorMsg::Shutdown { reply: reply_tx })
                    .await
                    .is_ok()
                {
                    let _ = reply_rx.await;
                }
            };
            if tokio::time::timeout_at(deadline, shutdown_actor)
                .await
                .is_err()
            {
                completed = false;
            }
        }
    } else {
        completed = false;
    }

    inner.shutdown_token.cancel();

    let actor_task = inner.actor_task.lock().expect("actor task mutex").take();
    if let Some(mut handle) = actor_task {
        if tokio::time::Instant::now() < deadline {
            if tokio::time::timeout_at(deadline, &mut handle)
                .await
                .is_err()
            {
                completed = false;
                handle.abort();
            }
        } else {
            completed = false;
            handle.abort();
        }
    }

    let refresh_task = inner
        .auth_refresh_task
        .lock()
        .expect("auth refresh task mutex poisoned")
        .take();
    if let Some(mut handle) = refresh_task {
        let finished = tokio::time::Instant::now() < deadline
            && tokio::time::timeout_at(deadline, &mut handle).await.is_ok();
        if !finished {
            completed = false;
            handle.abort();
        }
    }

    let purge_task = inner
        .totp_purge_task
        .lock()
        .expect("totp purge task mutex poisoned")
        .take();
    if let Some(mut handle) = purge_task {
        let finished = tokio::time::Instant::now() < deadline
            && tokio::time::timeout_at(deadline, &mut handle).await.is_ok();
        if !finished {
            completed = false;
            handle.abort();
        }
    }

    completed
}

impl EngineHandler for RuntimeEngine {
    fn attach_store(&self, store: Arc<dyn crate::store::StateStore>) {
        self.inner.install_store(store);
    }

    fn restore<'a>(&'a self, state: RestoredState) -> EngineFuture<'a, Result<(), IpcError>> {
        Box::pin(async move {
            let store = self
                .inner
                .store
                .lock()
                .expect("store slot mutex poisoned")
                .clone();
            let missing_binding_user = if state.account_binding.is_none() {
                state
                    .credentials
                    .as_ref()
                    .map(|credentials| credentials.user_id.clone())
            } else {
                None
            };
            let (approvals, approvals_changed, credentials, snapshot, operation) = {
                let _credential = self.inner.credential_lock.lock().await;
                let operation = self
                    .inner
                    .approval_gate
                    .lock()
                    .await
                    .map_err(|err| err.to_ipc_error())?;
                let approvals_before = state.approvals.clone();
                let replay = match store.as_deref() {
                    Some(store) => store
                        .load_enrollment_replay()
                        .map_err(|err| EngineError::Storage(err).to_ipc_error())?,
                    None => EnrollmentReplayState::empty(),
                };
                let mut auth = self.inner.auth.lock().expect("auth mutex poisoned");
                auth.restore(state).map_err(|err| err.to_ipc_error())?;
                let replay_changed = auth
                    .install_enrollment_replay(replay, proto::now_ms())
                    .map_err(|err| err.to_ipc_error())?;
                if replay_changed && let Some(store) = store.as_deref() {
                    approval::persist_enrollment_replay(
                        &self.inner.approval_gate,
                        Some(store),
                        &auth.enrollment_replay_snapshot(),
                    )
                    .map_err(|err| err.to_ipc_error())?;
                }
                if let Some(user_id) = missing_binding_user
                    && let Some(store) = store.as_deref()
                {
                    store
                        .save_account_binding(&AccountBinding::new(user_id))
                        .map_err(|err| EngineError::Storage(err).to_ipc_error())?;
                }
                self.inner.revoke_refresh_owner();
                let credentials = auth.credentials.clone();
                let store_credentials = if credentials.is_some() {
                    match store.as_deref() {
                        Some(store) => store.load_credentials().ok().flatten(),
                        None => credentials.clone(),
                    }
                } else {
                    None
                };
                let snapshot = credential_snapshot_locked(&auth, store_credentials.as_ref());
                if credentials.is_some() {
                    // Reset while holding credential_lock so a concurrent
                    // terminal fail-closed update cannot be overwritten by a
                    // stale post-lock reset.
                    self.inner
                        .reset_refresh_status_after_credentials_installed();
                }
                (
                    auth.approvals.clone(),
                    auth.approvals != approvals_before,
                    credentials,
                    snapshot,
                    operation,
                )
            };
            if approvals_changed
                && let Err(error) = approval::persist_approvals(
                    &self.inner.approval_gate,
                    store.as_deref(),
                    &approvals,
                )
            {
                drop(operation);
                return Err(error.to_ipc_error());
            }
            if let Err(error) = approval::sync_approvals(
                &self.inner.approval_gate,
                &self.inner.backend,
                store.as_deref(),
                &approvals,
            )
            .await
            {
                drop(operation);
                return Err(error.to_ipc_error());
            }
            drop(operation);
            if let Some(credentials) = credentials {
                let _restore = self.inner.session_restore_lock.lock().await;
                {
                    let _credential = self.inner.credential_lock.lock().await;
                    let _operation = self.inner.approval_gate.lock_raw().await;
                    let auth = self.inner.auth.lock().expect("auth mutex poisoned");
                    if !credential_snapshot_unchanged(&auth, store.as_deref(), &snapshot) {
                        let has_credentials = auth.credentials.is_some();
                        drop(auth);
                        drop(_operation);
                        drop(_credential);
                        let error = if has_credentials {
                            EngineError::Busy("session state changed during restore; retry".into())
                        } else {
                            EngineError::LoginRequired(
                                "session state changed during restore; login required".into(),
                            )
                        };
                        return Err(error.to_ipc_error());
                    }
                }
                let original_credentials = credentials.clone();
                let now = self.inner.now_ms();
                let request = RestoreSessionRequest {
                    credentials,
                    state_dir: None,
                    passphrase: None,
                    now_ms: now,
                };
                let restored = match self.inner.backend.restore_session(request).await {
                    Ok(restored) => restored,
                    Err(RestoreFailure {
                        error,
                        refreshed_credentials,
                    }) => {
                        if let Some(refreshed) = refreshed_credentials
                            && let Err(persist_error) = persist_refreshed_restore_on_failure(
                                &self.inner,
                                store.as_deref(),
                                &snapshot,
                                &original_credentials,
                                refreshed,
                                now,
                            )
                            .await
                            .map(|_| ())
                        {
                            if let Some(store_ref) = store.as_deref() {
                                let _ = self
                                    .inner
                                    .clear_session_if_unchanged(store_ref, &snapshot)
                                    .await;
                            }
                            return Err(persist_error.to_ipc_error());
                        }
                        tracing::debug!(%error, "stored Matrix session not attached during restore");
                        RestoreOutcome::empty()
                    }
                };
                let RestoreOutcome {
                    session: restored_session,
                    refreshed_credentials,
                } = restored;
                if let Some(session) = restored_session {
                    let mut persistence_error: Option<EngineError> = None;
                    let (accepted, has_credentials) = {
                        let _credential = self.inner.credential_lock.lock().await;
                        let _operation = self.inner.approval_gate.lock_raw().await;
                        let mut auth = self.inner.auth.lock().expect("auth mutex poisoned");
                        let live_matches = self
                            .inner
                            .backend
                            .live_session()
                            .is_some_and(|live| live.matches(&session));
                        if credential_snapshot_unchanged(&auth, store.as_deref(), &snapshot)
                            && live_matches
                        {
                            if let Some(refreshed) = refreshed_credentials {
                                match prepare_refreshed_restore_credentials(
                                    &self.inner,
                                    &original_credentials,
                                    refreshed,
                                    Some(&session),
                                    now,
                                ) {
                                    Ok(prepared) => {
                                        if let Some(store_ref) = store.as_deref() {
                                            if let Err(error) =
                                                store_ref.save_credentials(&prepared)
                                            {
                                                persistence_error =
                                                    Some(EngineError::Storage(error));
                                            } else {
                                                auth.credentials = Some(prepared);
                                            }
                                        } else {
                                            persistence_error = Some(EngineError::Storage(
                                                StoreError::InvalidMetadata(
                                                    "profile store unavailable",
                                                ),
                                            ));
                                        }
                                    }
                                    Err(error) => persistence_error = Some(error),
                                }
                            }
                            if persistence_error.is_none() {
                                auth.own_identity = Some(session.identity.clone());
                                auth.own_session_generation = Some(session.generation);
                                // Accepting the restored install advances the
                                // credential epoch so a refresh that started
                                // before this restore cannot persist credentials
                                // obtained from the replaced session generation.
                                auth.bump_credentials_epoch();
                                (true, auth.credentials.is_some())
                            } else {
                                (false, auth.credentials.is_some())
                            }
                        } else {
                            if auth.credentials.is_none() {
                                self.inner.revoke_refresh_owner();
                            }
                            (false, auth.credentials.is_some())
                        }
                    };
                    if let Some(error) = persistence_error {
                        let _ = self.inner.backend.logout_session(&session).await;
                        if let Some(store_ref) = store.as_deref() {
                            let _ = self
                                .inner
                                .clear_session_if_unchanged(store_ref, &snapshot)
                                .await;
                        }
                        return Err(error.to_ipc_error());
                    }
                    if !accepted {
                        let _ = self.inner.backend.discard_session(&session).await;
                        let error = if has_credentials {
                            EngineError::Busy("session state changed during restore; retry".into())
                        } else {
                            EngineError::LoginRequired(
                                "session state changed during restore; login required".into(),
                            )
                        };
                        return Err(error.to_ipc_error());
                    }
                }
            }
            self.inner
                .ensure_started()
                .await
                .map_err(|err| err.to_ipc_error())?;
            Ok(())
        })
    }

    fn totp_enrollment_qr<'a>(
        &'a self,
        ctx: &'a EngineContext,
        enrollment_id: String,
        nonce: String,
    ) -> EngineFuture<'a, Result<SecretText, IpcError>> {
        Box::pin(async move {
            if !crate::totp::enabled() {
                return Err(crate::totp::TotpRuntimeError::Unsupported.to_ipc_error());
            }
            let service = self.inner.ensure_totp(&ctx.paths);
            service
                .enrollment_qr(
                    &enrollment_id,
                    &nonce,
                    ctx.connection_id,
                    self.inner.totp_now_mono_ms(),
                )
                .map_err(|error| EngineError::Totp(error).to_ipc_error())
        })
    }

    fn handle_command<'a>(
        &'a self,
        ctx: &'a EngineContext,
        command: EngineCommand,
    ) -> EngineFuture<'a, Result<IpcResult, IpcError>> {
        Box::pin(async move {
            self.inner.install_store(ctx.store.clone());
            let _ = self.inner.ensure_totp(&ctx.paths);
            let tx = self
                .inner
                .ensure_started()
                .await
                .map_err(|err| err.to_ipc_error())?;
            commands::handle_command(&self.inner, &tx, ctx, command)
                .await
                .map_err(|err| err.to_ipc_error())
        })
    }

    fn start_job<'a>(
        &'a self,
        ctx: &'a EngineContext,
        job: JobContext,
        spec: JobSpec,
        cancel: CancellationToken,
        events: JobEventSender,
    ) -> EngineFuture<'a, Result<(), IpcError>> {
        Box::pin(async move {
            self.inner.install_store(ctx.store.clone());
            let _ = self.inner.ensure_totp(&ctx.paths);
            let tx = self
                .inner
                .ensure_started()
                .await
                .map_err(|err| err.to_ipc_error())?;
            let (reply_tx, reply_rx) = oneshot::channel();
            let (start_tx, start_rx) = oneshot::channel();
            // Hold the lifecycle lock only through start resolution (listener
            // inserted or rejected), then release before the job lifetime
            // reply so bind/unbind serialize with startup without blocking
            // concurrent jobs for the listener lifetime.
            let lifecycle = self.inner.lifecycle_lock.lock().await;
            tx.send(actor::ActorMsg::StartJob {
                ctx: ctx.clone(),
                job,
                spec,
                cancel,
                events,
                reply: reply_tx,
                start_ack: start_tx,
            })
            .await
            .map_err(|_| IpcError::daemon_failure("engine actor stopped"))?;
            let _ = start_rx.await;
            drop(lifecycle);
            match reply_rx.await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(error),
                Err(_) => Ok(()),
            }
        })
    }

    fn shutdown<'a>(&'a self) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let deadline = tokio::time::Instant::now() + crate::shutdown::DEFAULT_SHUTDOWN_TIMEOUT;
            let _ = shutdown_engine(&self.inner, deadline).await;
        })
    }

    fn shutdown_with_deadline<'a>(
        &'a self,
        deadline: tokio::time::Instant,
    ) -> EngineFuture<'a, bool> {
        Box::pin(async move { shutdown_engine(&self.inner, deadline).await })
    }

    fn login_started_delivered<'a>(&'a self, login_id: &'a str) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let mut guard = self.inner.login.lock().await;
            if let Some(pending) = guard.as_mut()
                && pending.id == login_id
            {
                pending.owner_connection_id = None;
            }
        })
    }

    fn connection_closed<'a>(&'a self, connection_id: u64) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            commands::cancel_login_for_connection(&self.inner, connection_id).await;
            if let Some(service) = self.inner.totp_service() {
                service.purge_connection(connection_id);
            }
            self.inner
                .connection_closed_count
                .fetch_add(1, Ordering::SeqCst);
            let tx = self.inner.actor_tx.lock().expect("actor tx mutex").clone();
            if let Some(tx) = tx {
                let _ = tx
                    .send(actor::ActorMsg::ConnectionClosed { connection_id })
                    .await;
            }
        })
    }

    fn stop_job<'a>(&'a self, job_id: &'a str) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            // Serialize Stop with start/bind resolution so StopJobWait cannot
            // overtake a StartJob still waiting on the lifecycle lock.
            let _lifecycle = self.inner.lifecycle_lock.lock().await;
            let tx = self.inner.actor_tx.lock().expect("actor tx mutex").clone();
            let Some(tx) = tx else {
                return;
            };
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx
                .send(actor::ActorMsg::StopJobWait {
                    daemon_job_id: job_id.to_owned(),
                    reply: reply_tx,
                })
                .await
                .is_ok()
            {
                let _ = reply_rx.await;
            }
        })
    }

    fn local_signaling_available(&self) -> bool {
        cfg!(feature = "local-signaling")
    }

    fn handle_local_request<'a>(
        &'a self,
        ctx: &'a EngineContext,
        request: crate::local_signaling::LocalEngineRequest,
    ) -> EngineFuture<'a, Result<IpcResult, IpcError>> {
        Box::pin(async move { crate::local_signaling::handle_local_discover(ctx, request).await })
    }

    fn start_local_job<'a>(
        &'a self,
        ctx: &'a EngineContext,
        job: JobContext,
        spec: crate::local_signaling::LocalJobSpec,
        cancel: CancellationToken,
        events: JobEventSender,
    ) -> EngineFuture<'a, Result<(), IpcError>> {
        Box::pin(async move {
            let service = spec.name().to_owned();
            // Local admission and active-service registration are the local
            // listener-start ack under the same lifecycle lock used by TOTP
            // bind/unbind and Matrix listener start.
            let registration = {
                let _lifecycle = self.inner.lifecycle_lock.lock().await;
                crate::local_signaling::validate_local_job_admission(ctx, &spec)
                    .map_err(|error| error.to_ipc_error())?;
                self.inner.register_local_job(&service)
            };
            let result = crate::local_signaling::run_local_job(
                ctx,
                job,
                spec,
                cancel,
                events,
                self.inner.daemon_queue_budget.clone(),
            )
            .await;
            drop(registration);
            result
        })
    }
}

// Keep pin import used by aliases in generated documentation.
#[allow(dead_code)]
type _EngineBoxedFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn credential_lock_wait_until_waiting_reports_queued_waiter() {
        let lock = Arc::new(CredentialLock::new());
        let guard = lock.lock().await;
        let waiter_lock = Arc::clone(&lock);
        let waiter = tokio::spawn(async move {
            let _guard = waiter_lock.lock().await;
        });
        assert!(lock.wait_until_waiting(Duration::from_secs(1)).await);
        assert_eq!(lock.waiters(), 1);
        drop(guard);
        waiter.await.expect("waiter join");
        assert_eq!(lock.waiters(), 0);
    }
}
