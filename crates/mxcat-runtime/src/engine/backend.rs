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

use mxcat_matrix::identity::{ResolvedHomeserver, ServerName};
use mxcat_protocol::{EnrollmentMessage, Message};

use super::EngineError;
use crate::store::{ApprovalState, SecretText, StoredCredentials};

/// Boxed backend future.
pub type BackendFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, EngineError>> + Send + 'a>>;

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
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

/// Result of starting a login flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginStart {
    /// Safe state label for IPC output.
    pub state: String,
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

/// Outcome of a token refresh attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// Refreshed and still bound to the same account and device.
    Refreshed {
        /// Confirmed account and device.
        confirmation: LoginConfirmation,
        /// Refreshed credentials to persist atomically.
        credentials: StoredCredentials,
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
#[derive(Clone, Debug)]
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

/// Authenticated inbound protocol event.
#[derive(Debug, Clone)]
pub struct InboundProtocol {
    /// Authenticated sender device id.
    pub sender_device: String,
    /// Authenticated sender key token.
    pub sender_key: String,
    /// Short sender key fingerprint.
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
    /// Short sender key fingerprint.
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
}

/// Matrix identity, device, approval, signaling and TURN boundary.
pub trait MatrixBackend: Send + Sync {
    /// Start a device-code login flow for one Matrix user.
    fn start_login<'a>(&'a self, request: LoginStartRequest) -> BackendFuture<'a, LoginStart>;

    /// Poll the pending device-code flow once.
    fn poll_login<'a>(&'a self, _now_ms: u64) -> BackendFuture<'a, LoginPollOutcome> {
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
    fn restore_session<'a>(
        &'a self,
        request: RestoreSessionRequest,
    ) -> BackendFuture<'a, Option<OwnIdentity>> {
        Box::pin(async move {
            Ok(Some(OwnIdentity {
                user_id: request.credentials.user_id,
                device_id: request.credentials.device_id,
                device_key: None,
            }))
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

    /// Attempt remote Matrix logout.
    fn logout<'a>(&'a self) -> BackendFuture<'a, ()>;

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

    /// Configure login state storage for a live device-code login attempt.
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

    fn poll_login<'a>(&'a self, now_ms: u64) -> BackendFuture<'a, LoginPollOutcome> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.poll_login(now_ms)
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

    fn restore_session<'a>(
        &'a self,
        request: RestoreSessionRequest,
    ) -> BackendFuture<'a, Option<OwnIdentity>> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.restore_session(request)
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
}

/// Shared engine backend handle.
pub type SharedBackend = Arc<dyn MatrixBackend>;

#[cfg(feature = "matrix-sdk")]
mod production {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use futures_util::StreamExt;
    use mxcat_matrix::adapter::MatrixAdapter;
    use mxcat_matrix::identity::{
        Credentials as MatrixCredentials, DeviceDirectory, DeviceId as MatrixDeviceId, DeviceKey,
        UserId, VerificationState,
    };
    use mxcat_matrix::privacy::PrivacyGuard;
    use mxcat_matrix::sdk::{
        RefreshClass, SdkConfig, SdkError, SdkMatrix, SdkSessionInfo, map_to_device_message,
    };
    use mxcat_matrix::signaling::{
        EVENT_TYPE_ENROLLMENT, EVENT_TYPE_SIGNAL, EventFamily, IncomingTransportEvent,
        ProtocolEnvelope, ProtocolKind, SignalingService,
    };
    use mxcat_matrix::turn::TurnCredentials as MatrixTurnCredentials;
    use mxcat_protocol::{EnrollmentMessage, Message};
    use serde_json::{Map, Value};
    use tokio::sync::{Mutex, mpsc, oneshot};

    use super::{
        BackendFuture, DirectoryDevice, InboundEnrollment, InboundEvent, InboundProtocol,
        LoginConfirmation, LoginPollOutcome, LoginStart, LoginStartRequest, OwnIdentity,
        RefreshOutcome, RestoreSessionRequest, TurnCredentialsLease,
    };
    use crate::engine::EngineError;
    use crate::store::{ApprovalState, CREDENTIALS_SCHEMA_VERSION, SecretText, StoredCredentials};

    struct LiveState {
        sdk: Arc<SdkMatrix>,
        own_user: UserId,
        own_device: MatrixDeviceId,
        own_key: Option<DeviceKey>,
        signaling: SignalingService,
        directory: DeviceDirectory,
        adapter: MatrixAdapter,
        guard: PrivacyGuard,
    }

    struct LoginStoreConfig {
        state_dir: PathBuf,
        passphrase: String,
    }

    struct ProductionPendingLogin {
        sdk: Arc<SdkMatrix>,
        expected_user: UserId,
        expected_device: Option<MatrixDeviceId>,
        receiver: oneshot::Receiver<Result<SdkSessionInfo, SdkError>>,
        task: tokio::task::JoinHandle<()>,
        expires_at_ms: u64,
        homeserver: String,
    }

    pub struct ProductionInner {
        state: Mutex<Option<LiveState>>,
        login_store: Mutex<Option<LoginStoreConfig>>,
        pending_login: Mutex<Option<ProductionPendingLogin>>,
        inbound_rx: Mutex<Option<mpsc::Receiver<IncomingTransportEvent>>>,
        inbound_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
        refresh_lock: tokio::sync::Mutex<()>,
    }

    impl ProductionInner {
        pub fn new() -> Self {
            Self {
                state: Mutex::new(None),
                login_store: Mutex::new(None),
                pending_login: Mutex::new(None),
                inbound_rx: Mutex::new(None),
                inbound_task: Mutex::new(None),
                refresh_lock: tokio::sync::Mutex::new(()),
            }
        }

        pub fn set_login_store(&mut self, state_dir: PathBuf, passphrase: String) {
            if let Ok(mut slot) = self.login_store.try_lock() {
                *slot = Some(LoginStoreConfig {
                    state_dir,
                    passphrase,
                });
            }
        }

        async fn install_live(
            &self,
            sdk: Arc<SdkMatrix>,
            own_user: UserId,
            own_device: MatrixDeviceId,
        ) -> Result<OwnIdentity, EngineError> {
            if let Some(task) = self.inbound_task.lock().await.take() {
                task.abort();
            }
            let mut directory = DeviceDirectory::new();
            sdk.refresh_device_directory(&own_user, &mut directory)
                .await
                .map_err(|err| EngineError::Backend(err.to_string()))?;
            let own_key = directory
                .get(&own_device)
                .and_then(|record| record.key.clone());
            let stream = sdk.subscribe_signaling();
            let (tx, rx) = mpsc::channel(64);
            let device_for_task = own_device.clone();
            let handle = tokio::spawn(async move {
                let mut stream = stream;
                while let Some(message) = stream.next().await {
                    match map_to_device_message(message, &device_for_task) {
                        Ok(event) => {
                            if tx.send(event).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => {
                            tracing::debug!("rejected malformed encrypted to-device event");
                        }
                    }
                }
            });
            let signaling = SignalingService::new(own_user.clone(), own_device.clone());
            let adapter = MatrixAdapter::with_os_random(own_user.clone(), own_device.clone(), 1);
            let identity = OwnIdentity {
                user_id: own_user.as_str().to_owned(),
                device_id: own_device.as_str().to_owned(),
                device_key: own_key.as_ref().map(|key| key.as_str().to_owned()),
            };
            *self.inbound_rx.lock().await = Some(rx);
            *self.inbound_task.lock().await = Some(handle);
            *self.state.lock().await = Some(LiveState {
                sdk,
                own_user,
                own_device,
                own_key,
                signaling,
                directory,
                adapter,
                guard: PrivacyGuard::new(),
            });
            Ok(identity)
        }

        pub async fn connect_sdk(
            config: SdkConfig,
            own_user: UserId,
            own_device: MatrixDeviceId,
        ) -> Result<Self, EngineError> {
            let sdk = SdkMatrix::connect(&config)
                .await
                .map_err(|err| EngineError::Backend(err.to_string()))?;
            sdk.confirm_identity(Some(&own_user), Some(&own_device))
                .await
                .map_err(|err| EngineError::Backend(err.to_string()))?;
            let inner = Self::new();
            inner
                .install_live(Arc::new(sdk), own_user, own_device)
                .await?;
            Ok(inner)
        }

        pub fn start_login<'a>(
            &'a self,
            request: LoginStartRequest,
        ) -> BackendFuture<'a, LoginStart> {
            Box::pin(async move {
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
                let mut config = SdkConfig::new(server_name, state_dir, &passphrase)
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                if let Some(raw) = &request.homeserver {
                    config = config.with_homeserver_override(raw).map_err(|err| {
                        EngineError::InvalidRequest(format!("invalid homeserver URL: {err}"))
                    })?;
                }
                let sdk = SdkMatrix::connect(&config)
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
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
                let pending = sdk
                    .start_device_code_login(Some(user_id.clone()))
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                let verification_uri = pending.verification_uri();
                let verification_uri_complete = pending.verification_uri_complete();
                let user_code = pending.user_code();
                let expires_in_ms = pending.expires_in_ms();
                let device_id = pending.device_id();
                let expected_device = MatrixDeviceId::parse(&device_id).ok();
                let (tx, rx) = oneshot::channel();
                let task = tokio::spawn(async move {
                    let result = pending.finish().await;
                    let _ = tx.send(result);
                });
                let sdk = Arc::new(sdk);
                let homeserver = sdk.homeserver().base_url().to_owned();
                // matrix-sdk 0.21.0 `DeviceCodeLogin` exposes `expires_in()` but
                // no public poll-interval accessor; the SDK's `finish()` task owns
                // the RFC 8628 polling loop and slow_down handling. This outer
                // interval is only the daemon/IPC poll cadence.
                let interval_ms = 5_000;
                if let Some(old) = self.pending_login.lock().await.take() {
                    old.task.abort();
                }
                *self.pending_login.lock().await = Some(ProductionPendingLogin {
                    sdk,
                    expected_user: user_id,
                    expected_device,
                    receiver: rx,
                    task,
                    expires_at_ms: request.now_ms.saturating_add(expires_in_ms),
                    homeserver: homeserver.clone(),
                });
                Ok(LoginStart {
                    state: "device_code_pending".to_owned(),
                    credentials: None,
                    verification_uri: Some(verification_uri),
                    verification_uri_complete,
                    user_code: Some(user_code),
                    interval_ms: Some(interval_ms),
                    expires_in_ms: Some(expires_in_ms),
                    expected_device: Some(device_id),
                    homeserver: Some(homeserver),
                })
            })
        }

        pub fn poll_login<'a>(&'a self, now_ms: u64) -> BackendFuture<'a, LoginPollOutcome> {
            Box::pin(async move {
                let mut guard = self.pending_login.lock().await;
                let Some(pending) = guard.as_mut() else {
                    return Ok(LoginPollOutcome::Failed("no pending login".into()));
                };
                if now_ms >= pending.expires_at_ms {
                    if let Some(old) = guard.take() {
                        old.task.abort();
                    }
                    return Ok(LoginPollOutcome::ExpiredToken);
                }
                match pending.receiver.try_recv() {
                    Ok(Ok(info)) => {
                        let pending = guard.take().expect("pending login present");
                        drop(guard);
                        let _ = pending.task.await;
                        let own_user = info.whoami.user_id.clone();
                        let Some(own_device) = info.whoami.device_id.clone() else {
                            let _ = pending.sdk.logout().await;
                            return Ok(LoginPollOutcome::AccountMismatch);
                        };
                        let matches = own_user == pending.expected_user
                            && !info.whoami.is_guest
                            && pending
                                .expected_device
                                .as_ref()
                                .is_none_or(|expected| *expected == own_device);
                        if !matches {
                            let _ = pending.sdk.logout().await;
                            return Ok(LoginPollOutcome::AccountMismatch);
                        }
                        let credentials =
                            stored_from_sdk_session(&info, now_ms, &pending.homeserver)?;
                        let confirmation = LoginConfirmation {
                            user_id: own_user.as_str().to_owned(),
                            device_id: own_device.as_str().to_owned(),
                            is_guest: info.whoami.is_guest,
                        };
                        self.install_live(pending.sdk.clone(), own_user, own_device)
                            .await?;
                        Ok(LoginPollOutcome::Success {
                            confirmation,
                            credentials,
                        })
                    }
                    Ok(Err(err)) => {
                        if let Some(pending) = guard.take() {
                            pending.task.abort();
                        }
                        Ok(match err {
                            SdkError::LoginDenied => LoginPollOutcome::AccessDenied,
                            SdkError::LoginExpired => LoginPollOutcome::ExpiredToken,
                            SdkError::AccountMismatch => LoginPollOutcome::AccountMismatch,
                            SdkError::PrivacyRoomContentInStore => LoginPollOutcome::Failed(
                                "stored session contains room content; login cancelled".into(),
                            ),
                            other => LoginPollOutcome::Failed(other.to_string()),
                        })
                    }
                    Err(oneshot::error::TryRecvError::Empty) => Ok(LoginPollOutcome::Pending),
                    Err(oneshot::error::TryRecvError::Closed) => {
                        if let Some(pending) = guard.take() {
                            pending.task.abort();
                        }
                        Ok(LoginPollOutcome::Failed(
                            "login task ended without a result".into(),
                        ))
                    }
                }
            })
        }

        pub fn cancel_login<'a>(&'a self) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                if let Some(pending) = self.pending_login.lock().await.take() {
                    pending.task.abort();
                    let _ = pending.task.await;
                }
                Ok(())
            })
        }

        pub fn restore_session<'a>(
            &'a self,
            request: RestoreSessionRequest,
        ) -> BackendFuture<'a, Option<OwnIdentity>> {
            Box::pin(async move {
                let Some(state_dir) = request.state_dir.clone() else {
                    return Ok(None);
                };
                let Some(passphrase) = request.passphrase.clone() else {
                    return Ok(None);
                };
                let stored = request.credentials;
                let matrix_credentials = sdk_credentials_from_stored(&stored)?;
                let (_, server) = stored
                    .user_id
                    .split_once(':')
                    .ok_or_else(|| EngineError::InvalidRequest("invalid Matrix user id".into()))?;
                let server_name = mxcat_matrix::identity::ServerName::parse(server)
                    .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
                let mut config = SdkConfig::new(server_name, state_dir, passphrase.expose())
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                if let Ok(with_stored_override) =
                    config.clone().with_homeserver_override(&stored.homeserver)
                {
                    config = with_stored_override;
                }
                let sdk = SdkMatrix::connect(&config)
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                if sdk.homeserver().base_url() != stored.homeserver.trim_end_matches('/') {
                    return Err(EngineError::LoginRequired(
                        "stored Matrix homeserver does not match the resolved homeserver; run mxcat login"
                            .into(),
                    ));
                }
                sdk.restore_oauth_session(&matrix_credentials)
                    .await
                    .map_err(|err| match err {
                        SdkError::AccountMismatch
                        | SdkError::NotLoggedIn
                        | SdkError::MalformedSession => EngineError::LoginRequired(
                            "stored Matrix session cannot be restored; run mxcat login".into(),
                        ),
                        other => EngineError::Backend(other.to_string()),
                    })?;
                let expected_user = UserId::parse(&stored.user_id)
                    .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
                let expected_device = MatrixDeviceId::parse(&stored.device_id)
                    .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
                sdk.confirm_identity(Some(&expected_user), Some(&expected_device))
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                let identity = self
                    .install_live(Arc::new(sdk), expected_user, expected_device)
                    .await?;
                Ok(Some(identity))
            })
        }

        pub fn refresh_session<'a>(&'a self, now_ms: u64) -> BackendFuture<'a, RefreshOutcome> {
            Box::pin(async move {
                let _guard = self.refresh_lock.lock().await;
                let sdk = {
                    let guard = self.state.lock().await;
                    guard.as_ref().map(|live| live.sdk.clone())
                };
                let Some(sdk) = sdk else {
                    return Err(EngineError::BackendUnavailable(
                        "no live Matrix session is attached".into(),
                    ));
                };
                match sdk
                    .refresh_oauth_session_async(now_ms)
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?
                {
                    Ok(credentials) => {
                        let confirmation = LoginConfirmation {
                            user_id: credentials.user_id.as_str().to_owned(),
                            device_id: credentials.device_id.as_str().to_owned(),
                            is_guest: false,
                        };
                        let stored = stored_from_matrix_credentials(credentials, now_ms)?;
                        Ok(RefreshOutcome::Refreshed {
                            confirmation,
                            credentials: stored,
                        })
                    }
                    Err(RefreshClass::Terminal(reason)) => {
                        if let Some(task) = self.inbound_task.lock().await.take() {
                            task.abort();
                        }
                        *self.inbound_rx.lock().await = None;
                        let live = self.state.lock().await.take();
                        if let Some(live) = live {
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
                let mut guard = self.state.lock().await;
                let Some(live) = guard.as_mut() else {
                    return Err(EngineError::BackendUnavailable(
                        "no live Matrix session is attached".into(),
                    ));
                };
                let _ = live
                    .sdk
                    .refresh_device_directory(&live.own_user, &mut live.directory)
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                let mut devices = Vec::new();
                for summary in live.directory.list() {
                    let record = live.directory.get(&summary.device_id);
                    let key = record.and_then(|record| record.key.clone());
                    let verified = record.is_some_and(|record| {
                        record.verification == VerificationState::Verified
                            && !record.session_revoked
                    });
                    devices.push(DirectoryDevice {
                        device_id: summary.device_id.as_str().to_owned(),
                        label: summary.label,
                        key: key.map(|key| key.as_str().to_owned()),
                        verified,
                    });
                }
                Ok(devices)
            })
        }

        pub fn logout<'a>(&'a self) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                let live = self.state.lock().await.take();
                let Some(live) = live else {
                    return Err(EngineError::BackendUnavailable(
                        "no live Matrix session is attached".into(),
                    ));
                };
                let result = live
                    .sdk
                    .logout()
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()));
                if let Some(task) = self.inbound_task.lock().await.take() {
                    task.abort();
                }
                *self.inbound_rx.lock().await = None;
                result
            })
        }

        pub fn send_protocol<'a>(
            &'a self,
            recipient: &'a str,
            message: Message,
        ) -> BackendFuture<'a, ()> {
            Box::pin(async move {
                let recipient_device = MatrixDeviceId::parse(recipient)
                    .map_err(|_| EngineError::InvalidRequest("invalid recipient device".into()))?;
                let bytes = message
                    .to_json_bytes()
                    .map_err(|err| EngineError::Protocol(err.to_string()))?;
                let mut guard = self.state.lock().await;
                let Some(live) = guard.as_mut() else {
                    return Err(EngineError::BackendUnavailable(
                        "no live Matrix session is attached".into(),
                    ));
                };
                let request = live
                    .signaling
                    .prepare_send(
                        &live.directory,
                        &recipient_device,
                        EventFamily::Protocol,
                        &bytes,
                    )
                    .map_err(|err| EngineError::AuthDenied(err.to_string()))?;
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
            })
        }

        pub fn send_enrollment<'a>(
            &'a self,
            _recipient: &'a str,
            _message: EnrollmentMessage,
        ) -> BackendFuture<'a, ()> {
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "live enrollment transport is not wired between the protocol and \
                     matrix enrollment schemas"
                        .into(),
                ))
            })
        }

        pub fn next_inbound<'a>(&'a self) -> BackendFuture<'a, Option<InboundEvent>> {
            Box::pin(async move {
                loop {
                    let event = {
                        let mut rx_guard = self.inbound_rx.lock().await;
                        let Some(rx) = rx_guard.as_mut() else {
                            return Err(EngineError::BackendUnavailable(
                                "no live Matrix session is attached".into(),
                            ));
                        };
                        match rx.recv().await {
                            Some(event) => event,
                            None => return Ok(None),
                        }
                    };
                    if event.event_type == EVENT_TYPE_ENROLLMENT {
                        tracing::debug!("quarantined live enrollment event without handler");
                        continue;
                    }
                    if event.event_type != EVENT_TYPE_SIGNAL {
                        continue;
                    }
                    let now = crate::engine::proto::now_ms();
                    let mut guard = self.state.lock().await;
                    let Some(live) = guard.as_mut() else {
                        return Err(EngineError::BackendUnavailable(
                            "no live Matrix session is attached".into(),
                        ));
                    };
                    let decoded =
                        match live
                            .signaling
                            .receive_protocol(&live.directory, event.clone(), now)
                        {
                            Ok(decoded) => decoded,
                            Err(reason) => {
                                tracing::debug!(%reason, "rejected inbound protocol event");
                                continue;
                            }
                        };
                    let message = envelope_to_message(decoded.envelope)?;
                    let sender = decoded.sender;
                    let key = sender.key();
                    return Ok(Some(InboundEvent::Protocol(InboundProtocol {
                        sender_device: sender.device_id().as_str().to_owned(),
                        sender_key: key.as_str().to_owned(),
                        sender_key_fingerprint: sender.key_fingerprint().to_owned(),
                        verified: true,
                        approved: sender.approved(),
                        message,
                    })));
                }
            })
        }

        pub fn turn_credentials<'a>(&'a self) -> BackendFuture<'a, mxcat_rtc::TurnCredentials> {
            Box::pin(async move {
                let guard = self.state.lock().await;
                let Some(live) = guard.as_ref() else {
                    return Err(EngineError::BackendUnavailable(
                        "no live Matrix session is attached".into(),
                    ));
                };
                let wire = live
                    .sdk
                    .fetch_turn_server()
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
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
                let guard = self.state.lock().await;
                let Some(live) = guard.as_ref() else {
                    return Err(EngineError::BackendUnavailable(
                        "no live Matrix session is attached".into(),
                    ));
                };
                let wire = live
                    .sdk
                    .fetch_turn_server()
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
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
                let mut guard = self.state.lock().await;
                let Some(live) = guard.as_mut() else {
                    return Ok(());
                };
                let approved_ids: BTreeMap<&str, &str> = approvals
                    .approved_devices
                    .iter()
                    .map(|device| (device.device_id.as_str(), device.key_fingerprint.as_str()))
                    .collect();
                let device_ids: Vec<MatrixDeviceId> = live
                    .directory
                    .list()
                    .into_iter()
                    .map(|summary| summary.device_id)
                    .collect();
                for device_id in device_ids {
                    if approved_ids.contains_key(device_id.as_str()) {
                        let record = live.directory.get(&device_id);
                        let Some(record) = record else { continue };
                        if record.session_revoked
                            || record.verification != VerificationState::Verified
                        {
                            continue;
                        }
                        let Some(key) = record.key.clone() else {
                            continue;
                        };
                        let expected = approved_ids[device_id.as_str()];
                        if key.short_fingerprint() != expected {
                            continue;
                        }
                        if !record.approval.is_approved() {
                            let _ = live.directory.trust_device(
                                &device_id,
                                &key,
                                crate::engine::proto::now_ms(),
                            );
                        }
                    } else if live
                        .directory
                        .get(&device_id)
                        .is_some_and(|record| record.approval.is_approved())
                    {
                        let _ = live.directory.revoke_trust(&device_id);
                    }
                }
                let _ = &live.adapter;
                let _ = &live.guard;
                Ok(())
            })
        }

        pub fn own_identity(&self) -> Option<OwnIdentity> {
            let guard = self.state.try_lock().ok()?;
            let live = guard.as_ref()?;
            Some(OwnIdentity {
                user_id: live.own_user.as_str().to_owned(),
                device_id: live.own_device.as_str().to_owned(),
                device_key: live.own_key.as_ref().map(|key| key.as_str().to_owned()),
            })
        }

        pub fn probe_network<'a>(&'a self) -> BackendFuture<'a, String> {
            Box::pin(async move {
                let guard = self.state.lock().await;
                let Some(live) = guard.as_ref() else {
                    return Err(EngineError::BackendUnavailable(
                        "no live Matrix session is attached".into(),
                    ));
                };
                live.sdk
                    .whoami()
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                Ok("homeserver authentication reachable".to_owned())
            })
        }
    }

    impl Drop for ProductionInner {
        fn drop(&mut self) {
            if let Ok(mut slot) = self.inbound_task.try_lock()
                && let Some(task) = slot.take()
            {
                task.abort();
            }
            if let Ok(mut slot) = self.pending_login.try_lock()
                && let Some(pending) = slot.take()
            {
                pending.task.abort();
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
            saved_at_ms: now_ms,
        };
        stored.validate().map_err(EngineError::Storage)?;
        Ok(stored)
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
}
