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
use std::pin::Pin;
use std::sync::Arc;

use mxcat_protocol::{EnrollmentMessage, Message};

use super::EngineError;
use crate::store::{ApprovalState, StoredCredentials};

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

/// Result of starting a login flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginStart {
    /// Safe state label for IPC output.
    pub state: String,
    /// Credentials if the backend completed login synchronously.
    pub credentials: Option<StoredCredentials>,
    /// User-safe verification URL when the backend has one.
    pub verification_uri: Option<String>,
    /// User-safe verification code when the backend has one.
    pub user_code: Option<String>,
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
    /// Start or complete a login flow for one Matrix user.
    fn start_login<'a>(
        &'a self,
        user: &'a str,
        homeserver: Option<&'a str>,
    ) -> BackendFuture<'a, LoginStart>;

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
    fn start_login<'a>(
        &'a self,
        user: &'a str,
        homeserver: Option<&'a str>,
    ) -> BackendFuture<'a, LoginStart> {
        #[cfg(feature = "matrix-sdk")]
        {
            self.inner.start_login(user, homeserver)
        }
        #[cfg(not(feature = "matrix-sdk"))]
        {
            let _ = (user, homeserver);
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
    use std::time::Duration;

    use futures_util::StreamExt;
    use mxcat_matrix::adapter::MatrixAdapter;
    use mxcat_matrix::identity::{
        DeviceDirectory, DeviceId as MatrixDeviceId, DeviceKey, UserId, VerificationState,
    };
    use mxcat_matrix::privacy::PrivacyGuard;
    use mxcat_matrix::sdk::{SdkConfig, SdkMatrix, map_to_device_message};
    use mxcat_matrix::signaling::{
        EVENT_TYPE_ENROLLMENT, EVENT_TYPE_SIGNAL, EventFamily, IncomingTransportEvent,
        ProtocolEnvelope, ProtocolKind, SignalingService,
    };
    use mxcat_matrix::turn::TurnCredentials as MatrixTurnCredentials;
    use mxcat_protocol::{EnrollmentMessage, Message};
    use serde_json::{Map, Value};
    use tokio::sync::{Mutex, mpsc};

    use super::{
        BackendFuture, DirectoryDevice, InboundEnrollment, InboundEvent, InboundProtocol,
        LoginStart, OwnIdentity,
    };
    use crate::engine::EngineError;
    use crate::store::{ApprovalState, StoredCredentials};

    struct LiveState {
        sdk: SdkMatrix,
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

    pub struct ProductionInner {
        state: Mutex<Option<LiveState>>,
        login_store: Mutex<Option<LoginStoreConfig>>,
        pending_login: Mutex<Option<mxcat_matrix::sdk::SdkDeviceCodeLogin>>,
        inbound_rx: Mutex<Option<mpsc::Receiver<IncomingTransportEvent>>>,
        inbound_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    }

    impl ProductionInner {
        pub fn new() -> Self {
            Self {
                state: Mutex::new(None),
                login_store: Mutex::new(None),
                pending_login: Mutex::new(None),
                inbound_rx: Mutex::new(None),
                inbound_task: Mutex::new(None),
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
            let mut directory = DeviceDirectory::new();
            let _ = sdk
                .refresh_device_directory(&own_user, &mut directory)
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
            Ok(Self {
                state: Mutex::new(Some(LiveState {
                    sdk,
                    own_user,
                    own_device,
                    own_key,
                    signaling,
                    directory,
                    adapter,
                    guard: PrivacyGuard::new(),
                })),
                login_store: Mutex::new(None),
                pending_login: Mutex::new(None),
                inbound_rx: Mutex::new(Some(rx)),
                inbound_task: Mutex::new(Some(handle)),
            })
        }

        pub fn start_login<'a>(
            &'a self,
            user: &'a str,
            homeserver: Option<&'a str>,
        ) -> BackendFuture<'a, LoginStart> {
            Box::pin(async move {
                let user_id = UserId::parse(user)
                    .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
                if homeserver.is_some() {
                    return Err(EngineError::BackendUnavailable(
                        "explicit homeserver URL login is not wired through SdkConfig; \
                         use well-known discovery for the account domain"
                            .into(),
                    ));
                }
                let (_, server) = user_id
                    .as_str()
                    .split_once(':')
                    .ok_or_else(|| EngineError::InvalidRequest("invalid Matrix user id".into()))?;
                let server_name = mxcat_matrix::identity::ServerName::parse(server)
                    .map_err(|err| EngineError::InvalidRequest(err.to_string()))?;
                let (state_dir, passphrase) = {
                    let guard = self.login_store.lock().await;
                    match guard.as_ref() {
                        Some(config) => (config.state_dir.clone(), config.passphrase.clone()),
                        None => {
                            return Err(EngineError::BackendUnavailable(
                                "live login requires a configured secure store passphrase".into(),
                            ));
                        }
                    }
                };
                let config = SdkConfig::new(server_name, state_dir, &passphrase)
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                let sdk = SdkMatrix::connect(&config)
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                let pending = sdk
                    .start_device_code_login(Some(user_id))
                    .await
                    .map_err(|err| EngineError::Backend(err.to_string()))?;
                let verification_uri = Some(pending.verification_uri());
                let user_code = Some(pending.user_code());
                *self.pending_login.lock().await = Some(pending);
                Ok(LoginStart {
                    state: "device_code_pending".to_owned(),
                    credentials: None,
                    verification_uri,
                    user_code,
                })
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
                        // Enrollment protocol/schema live bridging is not wired in
                        // this slice; never downgrade to plaintext or rooms.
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
        }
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

    // Keep the unused imports compile-checked without changing the trait surface.
    #[allow(dead_code)]
    fn _assert_types(_: &StoredCredentials, _: &InboundEnrollment, _: &IncomingTransportEvent) {}
}
