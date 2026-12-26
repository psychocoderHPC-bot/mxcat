// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Per-profile daemon: singleton lock, private socket, job registry and
//! generic engine boundary.
//!
//! One daemon runs per Linux user and validated profile. Startup is serialized
//! by an exclusive file lock; clients may wait for the socket to become ready.
//! Listener jobs are daemon-owned and survive client disconnect. Connect jobs
//! are foreground client-owned and cancel when their owning connection ends.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mxcat_core::{ExitStatus, JobId};
use nix::fcntl::{OFlag, open};
use nix::sys::stat::Mode;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::clock::{MonotonicInstant, SystemSuspendClock};
use crate::ipc::{
    ConnectRequest, ConnectionContext, DEFAULT_SUPPORTED_FEATURES, EventSendOutcome, EventSink,
    HandlerReply, IPC_PROTOCOL_VERSION, IpcClient, IpcConnectionConfig, IpcConnectionHandler,
    IpcError, IpcEvent, IpcRequest, IpcResponse, IpcResult, IpcServer, IpcServerError, JobInfo,
    LinuxPeerUid, ListenRequest, NetworkDisclosureInfo, ObservedCandidateInfo, PeerUidSource,
    PrivateFrame, RequestFrame, StopSelectorWire, serve_connection_with_priority,
};
use crate::local_signaling::{
    FEATURE_LOCAL_SIGNALING_V1, LocalEngineRequest, LocalJobSpec, LocalJobStatus,
    unsupported_ipc_error,
};
use crate::shutdown::{
    DEFAULT_IDLE_EXIT, DEFAULT_SHUTDOWN_TIMEOUT, IdleTimer, Shutdown, exit_code_for_ipc,
    spawn_signal_handler,
};
use crate::store::{
    ProfilePaths, RestoredState, SecretKeyProvider, SecretText, StateStore, StoreError,
    current_uid, ensure_private_dir, validate_private_file,
};
use crate::totp::{FEATURE_AUTHZ_TOTP_V1, TOTP_AUTH_METHOD};

/// Helper text only for an explicit systemd user service; the runtime does not
/// install or write unit files. The daemon remains usable without systemd.
pub const SYSTEMD_USER_UNIT_HINT: &str = "[Unit]\nDescription=mxcat profile daemon\n\n[Service]\nType=simple\nExecStart=/usr/bin/mxcat --profile %i daemon\nRestart=on-failure\n\n[Install]\nWantedBy=default.target";

/// Default job ID prefix for listeners.
const LISTENER_JOB_PREFIX: &str = "l";
/// Default job ID prefix for connectors.
const CONNECTOR_JOB_PREFIX: &str = "c";
/// Bounded graceful cleanup window for a cancelled local job before its
/// future (and drop guards) are released.
const LOCAL_JOB_CANCEL_CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Boxed future used by the generic engine boundary.
pub type EngineFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Job role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobRole {
    /// Persistent listener daemon job.
    Listener,
    /// Foreground connector job owned by one client connection.
    Connect,
}

impl JobRole {
    /// Stable lowercase role label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Listener => "listener",
            Self::Connect => "connect",
        }
    }

    /// Whether this role cancels when its owning connection disappears.
    /// Listeners intentionally never follow client lifetime.
    pub const fn cancels_on_disconnect(self) -> bool {
        matches!(self, Self::Connect)
    }
}

/// Validated job specification passed to the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobSpec {
    /// Persistent listener job.
    Listen(ListenRequest),
    /// Persistent listener job explicitly selecting TOTP (`--2fa`).
    ListenTotp {
        /// Listener specification.
        request: ListenRequest,
        /// Requested factor/profile name.
        factor: Option<String>,
    },
    /// Foreground connector job.
    Connect(ConnectRequest),
    /// Foreground connector job with explicit `--2fa-stdin` policy.
    ConnectTotp {
        /// Connector specification.
        request: ConnectRequest,
        /// Whether the client reads one code from stdin after a challenge.
        stdin: bool,
    },
}

impl JobSpec {
    /// Role of this job.
    pub const fn role(&self) -> JobRole {
        match self {
            Self::Listen(_) | Self::ListenTotp { .. } => JobRole::Listener,
            Self::Connect(_) | Self::ConnectTotp { .. } => JobRole::Connect,
        }
    }

    /// Service name.
    pub fn name(&self) -> &str {
        match self {
            Self::Listen(request) | Self::ListenTotp { request, .. } => &request.name,
            Self::Connect(request) | Self::ConnectTotp { request, .. } => &request.name,
        }
    }

    /// Effective ICE policy carried by the job request.
    pub fn ice(&self) -> &crate::ipc::IcePolicyWire {
        match self {
            Self::Listen(request) | Self::ListenTotp { request, .. } => &request.ice,
            Self::Connect(request) | Self::ConnectTotp { request, .. } => &request.ice,
        }
    }

    /// Compute the pre-gathering network disclosure for this job.
    pub fn network_disclosure(&self) -> Result<NetworkDisclosureInfo, IpcError> {
        crate::engine::proto::network_disclosure_for_wire(self.ice())
            .map_err(|error| error.to_ipc_error())
    }
}

/// Job metadata passed to the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobContext {
    /// Assigned job ID.
    pub job_id: String,
    /// Service name.
    pub name: String,
    /// Job role.
    pub role: JobRole,
    /// Owning connection ID.
    pub owner_connection_id: u64,
}

/// Non-job engine commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineCommand {
    /// Start login/device authorization.
    Login {
        /// Full Matrix identifier.
        user: String,
        /// Optional homeserver URL.
        homeserver: Option<String>,
        /// Optional profile store passphrase from peer-verified local IPC.
        passphrase: Option<SecretText>,
        /// Request strict server-enforced isolation and refuse broad-scope tokens.
        strict_isolation: bool,
        /// Optional Matrix device display name for the new session.
        device_name: Option<String>,
    },
    /// Poll one pending device-code login flow.
    LoginPoll {
        /// Opaque login flow identifier.
        login_id: String,
    },
    /// Cancel one pending device-code login flow.
    LoginCancel {
        /// Opaque login flow identifier.
        login_id: String,
    },
    /// Unlock a locked profile store and restore the stored session.
    Unlock {
        /// Profile store passphrase from peer-verified local IPC.
        passphrase: SecretText,
    },
    /// List own devices.
    Devices,
    /// Approve a verified device.
    Trust {
        /// Device ID.
        device: String,
    },
    /// Revoke device approval.
    Revoke {
        /// Device ID.
        device: String,
    },
    /// Start SAS verification toward an existing same-account device.
    Verify {
        /// Target Matrix device ID.
        device: String,
    },
    /// Poll one active SAS verification flow.
    VerifyPoll {
        /// Target Matrix device ID.
        device: String,
        /// Include SAS symbols for local terminal display.
        include_symbols: bool,
    },
    /// Submit explicit confirmation or mismatch for SAS verification.
    VerifyRespond {
        /// Target Matrix device ID.
        device: String,
        /// True confirms matching symbols; false reports mismatch.
        confirm: bool,
    },
    /// Cancel one active SAS verification flow.
    VerifyCancel {
        /// Target Matrix device ID.
        device: String,
    },
    /// Discover services.
    Discover {
        /// Optional service filter.
        name: Option<String>,
        /// Discovery timeout in milliseconds.
        discovery_timeout_ms: Option<u64>,
    },
    /// Clear and erase the profile session, credentials and remote session.
    ///
    /// Engine contract ([`EngineHandler::handle_command`]): the engine must
    /// serialize credential clearing under its credential lock, clear the
    /// local session and delete encrypted credentials fail-closed (writing the
    /// durable revocation marker and poisoning approvals if deletion or marker
    /// persistence fails), and only then attempt remote logout for the exact
    /// cleared backend session so a concurrent fresh login is never logged
    /// out. The daemon cancels jobs and delegates this command unchanged; it
    /// must not delete credentials itself after the engine returns.
    Logout,
    /// Offline/network doctor checks.
    Doctor {
        /// Explicit network probe flag.
        network: bool,
        /// Optional decoded config path supplied by the client.
        config_path: Option<PathBuf>,
    },
    /// Add delegated approver.
    ApproverAdd {
        /// Approver device ID.
        device: String,
    },
    /// List delegated approvers.
    ApproverList,
    /// Remove delegated approver.
    ApproverRemove {
        /// Approver device ID.
        device: String,
    },
    /// Request access from an approver.
    RequestAccess {
        /// Approver device ID.
        device: String,
    },
    /// List pending approval requests.
    Approvals,
    /// Approve a pending request.
    Approve {
        /// Request ID.
        request: String,
    },
    /// Deny a pending request.
    Deny {
        /// Request ID.
        request: String,
    },
    /// Start a TOTP profile enrollment.
    TotpInit {
        /// Factor/profile name.
        name: String,
        /// Optional issuer label.
        issuer: Option<String>,
        /// Optional account label.
        account: Option<String>,
    },
    /// Cancel a pending enrollment/rotation.
    TotpInitCancel {
        /// Enrollment flow id.
        enrollment_id: String,
        /// Single-flow nonce.
        nonce: String,
    },
    /// Confirm a pending enrollment.
    TotpInitConfirm {
        /// Enrollment flow id.
        enrollment_id: String,
        /// Single-flow nonce.
        nonce: String,
        /// Six-digit code.
        code: SecretText,
    },
    /// List TOTP profiles and bindings.
    TotpList,
    /// Local TOTP verification test.
    TotpVerify {
        /// Factor/profile name.
        name: String,
        /// Six-digit code.
        code: SecretText,
    },
    /// Stage a rotation or explicit recovery.
    TotpRotateBegin {
        /// Factor/profile name.
        name: String,
        /// Optional issuer label.
        issuer: Option<String>,
        /// Optional account label.
        account: Option<String>,
        /// Current authenticator code required for normal rotation.
        current_code: Option<SecretText>,
        /// Explicit recovery flag.
        recovery: bool,
        /// Explicit acknowledgement of the loss-of-authenticator recovery warning.
        confirm_recovery: bool,
        /// Optional vault reauthentication passphrase.
        reauth: Option<SecretText>,
    },
    /// Confirm a staged rotation.
    TotpRotateConfirm {
        /// Enrollment flow id.
        enrollment_id: String,
        /// Single-flow nonce.
        nonce: String,
        /// Six-digit code from the new credential.
        code: SecretText,
    },
    /// Remove an unbound profile.
    TotpRemove {
        /// Factor/profile name.
        name: String,
        /// Current six-digit code.
        code: SecretText,
        /// Explicit local confirmation.
        confirmed: bool,
    },
    /// Explicitly bind a service on a stopped service.
    TotpBind {
        /// Service name.
        service: String,
        /// Factor name.
        factor: String,
        /// Optional reauthentication passphrase (omitted for OS keyring).
        reauth: Option<SecretText>,
    },
    /// Explicitly unbind a service on a stopped service.
    TotpUnbind {
        /// Service name.
        service: String,
        /// Optional reauthentication passphrase (omitted for OS keyring).
        reauth: Option<SecretText>,
        /// Explicit local confirmation.
        confirmed: bool,
    },
    /// Submit one connector prompt code.
    TotpRespond {
        /// Connector job ID.
        job: String,
        /// Prompt nonce.
        nonce: String,
        /// Six-digit code.
        code: SecretText,
    },
    /// Cancel all jobs and drop unlocked vault keys.
    Lock,
}

/// Engine invocation context. The state store capability is shared with the
/// engine so it can persist approvals while policy metadata stays separate.
#[derive(Clone)]
pub struct EngineContext {
    /// Profile name.
    pub profile: String,
    /// Resolved profile paths.
    pub paths: ProfilePaths,
    /// Profile state store.
    pub store: Arc<dyn StateStore>,
    /// Originating connection ID.
    pub connection_id: u64,
    /// Verified peer UID.
    pub peer_uid: u32,
    /// Daemon-configured strict-isolation login policy (authoritative even
    /// when a legacy/raw Login frame omits its request field).
    pub strict_isolation: bool,
    /// Daemon-internal local-signaling test-harness allowance.
    ///
    /// This is daemon configuration and is never accepted from IPC requests.
    pub local_test_harness: bool,
}

impl fmt::Debug for EngineContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineContext")
            .field("profile", &self.profile)
            .field("connection_id", &self.connection_id)
            .field("peer_uid", &self.peer_uid)
            .field("strict_isolation", &self.strict_isolation)
            .field("local_test_harness", &self.local_test_harness)
            .finish()
    }
}

/// Generic engine boundary. T8b supplies the concrete Matrix/RTC/TCP engine;
/// T8a owns registry, lifecycle, store permissions and IPC.
pub trait EngineHandler: Send + Sync + 'static {
    /// Attach the daemon's profile state store so background engine tasks can
    /// persist enrollment decisions and the bounded audit log.
    fn attach_store(&self, _store: Arc<dyn StateStore>) {}

    /// Restore credentials, approvals and policy metadata at daemon startup.
    /// Jobs/sessions are deliberately absent from [`RestoredState`].
    fn restore<'a>(&'a self, _state: RestoredState) -> EngineFuture<'a, Result<(), IpcError>> {
        Box::pin(async { Ok(()) })
    }

    /// Render a pending enrollment QR for private non-JSON delivery on the
    /// requesting connection. Secret payload bytes never enter an IpcResult.
    fn totp_enrollment_qr<'a>(
        &'a self,
        _ctx: &'a EngineContext,
        _enrollment_id: String,
        _nonce: String,
    ) -> EngineFuture<'a, Result<SecretText, IpcError>> {
        Box::pin(async { Err(unsupported_ipc_error()) })
    }

    /// Handle a non-job command.
    ///
    /// Credential/session mutation events are owned by the engine handler:
    /// `EngineCommand::Logout` (and fail-closed credential clears triggered by
    /// login/refresh/unlock) must clear the local session, delete stored
    /// credentials fail-closed, persist a durable revocation marker when
    /// deletion fails, and guard remote logout against concurrent credential
    /// or backend-session replacement. The daemon cancels connection jobs for
    /// `Logout` and then delegates this method without performing its own
    /// credential deletion or marker writes. Custom or test [`EngineHandler`]
    /// implementations must uphold the same fail-closed contract or explicitly
    /// document their test-only behavior; the daemon does not enforce it on
    /// their behalf.
    fn handle_command<'a>(
        &'a self,
        ctx: &'a EngineContext,
        command: EngineCommand,
    ) -> EngineFuture<'a, Result<IpcResult, IpcError>>;

    /// Execute a registered job until completion or cancellation. The engine
    /// reports progress through `events` and must observe `cancel`.
    fn start_job<'a>(
        &'a self,
        ctx: &'a EngineContext,
        job: JobContext,
        spec: JobSpec,
        cancel: CancellationToken,
        events: JobEventSender,
    ) -> EngineFuture<'a, Result<(), IpcError>>;

    /// Stop engine internals during graceful shutdown. Default is a no-op.
    fn shutdown<'a>(&'a self) -> EngineFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Stop engine internals before the shared shutdown `deadline`.
    ///
    /// Returns `true` when shutdown completed before the deadline and `false`
    /// when the deadline forced cancellation/abort. Implementations must still
    /// release locks and abort spawned tasks before returning.
    fn shutdown_with_deadline<'a>(
        &'a self,
        deadline: tokio::time::Instant,
    ) -> EngineFuture<'a, bool> {
        Box::pin(async move {
            tokio::time::timeout_at(deadline, self.shutdown())
                .await
                .is_ok()
        })
    }

    /// Cancel one job already removed from the daemon registry and wait until
    /// the engine actor has torn down its listener/attempt/session state.
    fn stop_job<'a>(&'a self, _job_id: &'a str) -> EngineFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Notify the engine that one client connection closed so connection-owned
    /// interactive work (such as SAS verification) can be cancelled.
    fn connection_closed<'a>(&'a self, _connection_id: u64) -> EngineFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Notify the engine that a login-start response was delivered to the
    /// requesting connection. The pending flow then outlives that connection
    /// and is only cancelled by an explicit LoginCancel or terminal state.
    fn login_started_delivered<'a>(&'a self, _login_id: &'a str) -> EngineFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Whether this engine build implements local signaling.
    fn local_signaling_available(&self) -> bool {
        false
    }

    /// Handle a discovery-only local signaling request without Matrix store access.
    fn handle_local_request<'a>(
        &'a self,
        _ctx: &'a EngineContext,
        _request: LocalEngineRequest,
    ) -> EngineFuture<'a, Result<IpcResult, IpcError>> {
        Box::pin(async { Err(unsupported_ipc_error()) })
    }

    /// Execute one explicit local listener/connector job without Matrix access.
    fn start_local_job<'a>(
        &'a self,
        _ctx: &'a EngineContext,
        _job: JobContext,
        _spec: LocalJobSpec,
        _cancel: CancellationToken,
        _events: JobEventSender,
    ) -> EngineFuture<'a, Result<(), IpcError>> {
        Box::pin(async { Err(unsupported_ipc_error()) })
    }
}

/// Daemon-owned handle for one job used by the engine to publish updates.
#[derive(Clone)]
pub struct JobEventSender {
    registry: Arc<Mutex<JobRegistry>>,
    job_id: String,
}

impl fmt::Debug for JobEventSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobEventSender")
            .field("job_id", &self.job_id)
            .finish()
    }
}

impl JobEventSender {
    /// Job ID this sender publishes for.
    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    /// Publish a state change.
    pub fn state(&self, state: &str) {
        let mut registry = self.registry.lock().unwrap();
        registry.set_state(&self.job_id, state);
    }

    /// Publish readiness with display metadata.
    pub fn ready(&self, local: Option<String>, peer: Option<String>, path: Option<String>) {
        let mut registry = self.registry.lock().unwrap();
        registry.mark_ready(&self.job_id, local, peer, path);
    }

    /// Publish stream/byte counters.
    pub fn stats(&self, streams: u32, bytes_in: u64, bytes_out: u64) {
        let mut registry = self.registry.lock().unwrap();
        registry.update_stats(&self.job_id, streams, bytes_in, bytes_out);
    }

    /// Publish one observed local ICE candidate for status diagnostics.
    pub fn observed_candidate(&self, candidate: ObservedCandidateInfo) {
        let mut registry = self.registry.lock().unwrap();
        registry.update_observed_candidate(&self.job_id, candidate);
    }

    /// Publish a full local-signaling status snapshot.
    pub fn local_status(&self, status: LocalJobStatus) {
        let mut registry = self.registry.lock().unwrap();
        registry.update_local_status(&self.job_id, status);
    }

    /// Send one owner-only TOTP challenge prompt with no secret material.
    pub fn totp_challenge(&self, service: &str, nonce: &str, remaining_ms: u64) {
        let mut registry = self.registry.lock().unwrap();
        registry.totp_challenge(&self.job_id, service, nonce, remaining_ms);
    }

    /// Deliver one owner-only LAN-sharing warning and return a receiver that
    /// resolves after the owning client acknowledges it.
    pub fn lan_warning(
        &self,
        effective_bind: &str,
        warning: &str,
    ) -> Result<oneshot::Receiver<()>, String> {
        let mut registry = self.registry.lock().unwrap();
        registry.prepare_lan_warning(&self.job_id, effective_bind, warning)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobNamespace {
    Matrix,
    Direct,
    Mdns,
}

#[derive(Debug)]
struct JobEntry {
    job_id: String,
    name: String,
    role: JobRole,
    /// A listener stays pending until its JobAccepted response is delivered;
    /// disconnect before delivery cancels the unannounced startup instead of
    /// leaving a hidden persistent listener.
    delivery_pending: bool,
    namespace: JobNamespace,
    owner_connection_id: u64,
    cancel: CancellationToken,
    subscribers: BTreeMap<u64, EventSink>,
    state: String,
    local_port: Option<u16>,
    service_port: Option<u16>,
    peer: Option<String>,
    path: Option<String>,
    started_at: MonotonicInstant,
    streams: u32,
    bytes_in: u64,
    bytes_out: u64,
    observed_candidates: Vec<ObservedCandidateInfo>,
    local: Option<LocalJobStatus>,
    lan_warning_ack: Option<oneshot::Sender<()>>,
    completion: Option<oneshot::Receiver<()>>,
}

impl JobEntry {
    fn to_info(&self, include_candidate_details: bool) -> JobInfo {
        let observed_candidates = if include_candidate_details {
            self.observed_candidates.clone()
        } else {
            self.observed_candidates
                .iter()
                .map(|candidate| ObservedCandidateInfo {
                    candidate_type: candidate.candidate_type.clone(),
                    address: None,
                    port: None,
                    protocol: None,
                })
                .collect()
        };
        let local = self.local.as_ref();
        let owner_only = |value: &Option<String>| {
            if include_candidate_details {
                value.clone()
            } else {
                None
            }
        };
        JobInfo {
            job: self.job_id.clone(),
            name: self.name.clone(),
            role: self.role.as_str().to_owned(),
            state: self.state.clone(),
            local_port: self.local_port,
            service_port: self.service_port,
            peer: self.peer.clone(),
            path: self.path.clone(),
            age_seconds: self
                .started_at
                .saturating_elapsed(&SystemSuspendClock)
                .as_secs(),
            streams: self.streams,
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            observed_candidates,
            backend: local.map(|status| status.backend.clone()),
            principal_kind: local.map(|status| status.principal_kind.clone()),
            signaling_endpoint: local.and_then(|status| owner_only(&status.signaling_endpoint)),
            signaling_port: local.and_then(|status| status.signaling_port),
            signal_interface: local.and_then(|status| status.signal_interface.clone()),
            ice_interfaces: local
                .and_then(|status| status.ice_interface.clone())
                .into_iter()
                .collect(),
            selected_pair_local_type: local
                .and_then(|status| status.selected_pair_local_type.clone()),
            selected_pair_remote_type: local
                .and_then(|status| status.selected_pair_remote_type.clone()),
            selected_pair_local_interface: local
                .and_then(|status| status.selected_pair_local_interface.clone()),
            selected_pair_local_address: local
                .and_then(|status| owner_only(&status.selected_pair_local_address)),
            selected_pair_remote_address: local
                .and_then(|status| owner_only(&status.selected_pair_remote_address)),
            effective_tcp_bind: local.and_then(|status| owner_only(&status.effective_tcp_bind)),
            sessions: local.map(|status| status.sessions),
            accepted: local.map(|status| status.accepted),
            denied: local.map(|status| status.denied),
            open_requests: local.map(|status| status.open_requests),
            target_dials: local.map(|status| status.target_dials),
            last_error_code: local.and_then(|status| status.last_error_code.clone()),
        }
    }
}

/// Result of resolving a stop selector against a job table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopResolution {
    /// Exactly one job matched.
    Unique(String),
    /// No job matched.
    NotFound,
    /// Several jobs matched the name; sorted job IDs are returned.
    Ambiguous(Vec<String>),
}

/// Pure stop-selector resolution hook. Input items are `(job_id, name)`.
pub fn resolve_stop_selector<'a, I>(jobs: I, selector: &StopSelectorWire) -> StopResolution
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    match selector {
        StopSelectorWire::Job { job } => {
            if jobs.into_iter().any(|(id, _)| id == job) {
                StopResolution::Unique(job.clone())
            } else {
                StopResolution::NotFound
            }
        }
        StopSelectorWire::Name { name } => {
            let mut ids: Vec<String> = jobs
                .into_iter()
                .filter(|(_, job_name)| *job_name == name)
                .map(|(id, _)| id.to_owned())
                .collect();
            ids.sort();
            match ids.len() {
                0 => StopResolution::NotFound,
                1 => StopResolution::Unique(ids.remove(0)),
                _ => StopResolution::Ambiguous(ids),
            }
        }
    }
}

/// Multiplexed job registry with ownership and bounded event subscribers.
#[derive(Debug)]
pub struct JobRegistry {
    jobs: BTreeMap<String, JobEntry>,
    next_id: u64,
    allow_duplicate_names: bool,
    closed: bool,
}

impl Default for JobRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl JobRegistry {
    /// Create a registry that rejects duplicate service names.
    pub fn new() -> Self {
        Self {
            jobs: BTreeMap::new(),
            next_id: 1,
            allow_duplicate_names: false,
            closed: false,
        }
    }

    /// Create a registry that permits duplicate names so the stop-selector
    /// ambiguity hook can be exercised directly.
    #[doc(hidden)]
    pub fn new_allow_duplicate_names_for_test() -> Self {
        Self {
            jobs: BTreeMap::new(),
            next_id: 1,
            allow_duplicate_names: true,
            closed: false,
        }
    }

    /// Number of live jobs.
    pub fn len(&self) -> usize {
        self.jobs.len()
    }

    /// Whether no jobs are registered.
    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }

    /// Test hook to register a job without an engine task, used to exercise
    /// duplicate-name stop ambiguity directly.
    #[doc(hidden)]
    pub fn register_for_test(
        &mut self,
        spec: &JobSpec,
        owner_connection_id: u64,
    ) -> Result<String, IpcError> {
        let (job_id, _cancel) = self.insert_job(spec, owner_connection_id, BTreeMap::new())?;
        Ok(job_id)
    }

    fn insert_job(
        &mut self,
        spec: &JobSpec,
        owner_connection_id: u64,
        subscribers: BTreeMap<u64, EventSink>,
    ) -> Result<(String, CancellationToken), IpcError> {
        if self.closed {
            return Err(IpcError::daemon_failure("daemon is shutting down"));
        }
        let name = spec.name().to_owned();
        let namespace = JobNamespace::Matrix;
        if !self.allow_duplicate_names
            && self
                .jobs
                .values()
                .any(|job| job.name == name && job.namespace == namespace)
        {
            return Err(IpcError::invalid_request(format!(
                "duplicate local job name {name}"
            )));
        }
        let role = spec.role();
        let prefix = match role {
            JobRole::Listener => LISTENER_JOB_PREFIX,
            JobRole::Connect => CONNECTOR_JOB_PREFIX,
        };
        let job_id = loop {
            let candidate = format!("{prefix}{}", self.next_id);
            self.next_id = self.next_id.saturating_add(1);
            if JobId::new(&candidate).is_ok() && !self.jobs.contains_key(&candidate) {
                break candidate;
            }
        };
        let cancel = CancellationToken::new();
        let (local_port, service_port, peer) = match spec {
            JobSpec::Listen(request) | JobSpec::ListenTotp { request, .. } => (
                None,
                request
                    .target
                    .rsplit_once(':')
                    .and_then(|(_, port)| port.parse::<u16>().ok()),
                None,
            ),
            JobSpec::Connect(request) | JobSpec::ConnectTotp { request, .. } => {
                (request.port, None, request.device.clone())
            }
        };
        self.jobs.insert(
            job_id.clone(),
            JobEntry {
                job_id: job_id.clone(),
                name,
                role,
                delivery_pending: false,
                namespace,
                owner_connection_id,
                cancel: cancel.clone(),
                subscribers,
                state: "registered".to_owned(),
                local_port,
                service_port,
                peer,
                path: None,
                started_at: MonotonicInstant::now(&SystemSuspendClock),
                streams: 0,
                bytes_in: 0,
                bytes_out: 0,
                observed_candidates: Vec::new(),
                local: None,
                lan_warning_ack: None,
                completion: None,
            },
        );
        Ok((job_id, cancel))
    }

    fn insert_local_job(
        &mut self,
        spec: &LocalJobSpec,
        namespace: JobNamespace,
        owner_connection_id: u64,
        subscribers: BTreeMap<u64, EventSink>,
        initial_status: LocalJobStatus,
    ) -> Result<(String, CancellationToken), IpcError> {
        if self.closed {
            return Err(IpcError::daemon_failure("daemon is shutting down"));
        }
        let name = spec.name().to_owned();
        if !self.allow_duplicate_names
            && self
                .jobs
                .values()
                .any(|job| job.name == name && job.namespace == namespace)
        {
            return Err(IpcError::invalid_request(format!(
                "duplicate local job name {name}"
            )));
        }
        let role = match spec {
            LocalJobSpec::Listen(_) => JobRole::Listener,
            LocalJobSpec::Connect(_) => JobRole::Connect,
        };
        let prefix = match role {
            JobRole::Listener => "ll",
            JobRole::Connect => "lc",
        };
        let job_id = loop {
            let candidate = format!("{prefix}{}", self.next_id);
            self.next_id = self.next_id.saturating_add(1);
            if JobId::new(&candidate).is_ok() && !self.jobs.contains_key(&candidate) {
                break candidate;
            }
        };
        let cancel = CancellationToken::new();
        let (local_port, service_port, peer) = match spec {
            LocalJobSpec::Listen(request) => (
                None,
                request
                    .target
                    .rsplit_once(':')
                    .and_then(|(_, port)| port.parse::<u16>().ok()),
                None,
            ),
            LocalJobSpec::Connect(request) => (request.port, None, None),
        };
        self.jobs.insert(
            job_id.clone(),
            JobEntry {
                job_id: job_id.clone(),
                name,
                role,
                delivery_pending: false,
                namespace,
                owner_connection_id,
                cancel: cancel.clone(),
                subscribers,
                state: "registered".to_owned(),
                local_port,
                service_port,
                peer,
                path: None,
                started_at: MonotonicInstant::now(&SystemSuspendClock),
                streams: 0,
                bytes_in: 0,
                bytes_out: 0,
                observed_candidates: Vec::new(),
                local: Some(initial_status),
                lan_warning_ack: None,
                completion: None,
            },
        );
        Ok((job_id, cancel))
    }

    fn mark_delivery_pending(&mut self, job_id: &str) {
        if let Some(entry) = self.jobs.get_mut(job_id) {
            entry.delivery_pending = true;
        }
    }

    fn mark_delivery_complete(&mut self, job_id: &str) {
        if let Some(entry) = self.jobs.get_mut(job_id) {
            entry.delivery_pending = false;
        }
    }

    fn set_local_completion(&mut self, job_id: &str, completion: oneshot::Receiver<()>) {
        if let Some(entry) = self.jobs.get_mut(job_id) {
            entry.completion = Some(completion);
        }
    }

    fn update_local_status(&mut self, job_id: &str, status: LocalJobStatus) {
        if let Some(entry) = self.jobs.get_mut(job_id) {
            entry.local = Some(status);
        }
    }

    fn broadcast(&mut self, job_id: &str, event: IpcEvent) {
        let Some(entry) = self.jobs.get_mut(job_id) else {
            return;
        };
        let droppable = matches!(event, IpcEvent::Stats { .. });
        entry.subscribers.retain(|_, sink| {
            !matches!(
                sink.offer(event.clone(), droppable),
                EventSendOutcome::Closed
            )
        });
    }

    fn set_state(&mut self, job_id: &str, state: &str) {
        let event = {
            let Some(entry) = self.jobs.get_mut(job_id) else {
                return;
            };
            entry.state = state.to_owned();
            IpcEvent::JobState {
                job: entry.job_id.clone(),
                name: Some(entry.name.clone()),
                role: Some(entry.role.as_str().to_owned()),
                state: state.to_owned(),
            }
        };
        self.broadcast(job_id, event);
    }

    fn mark_ready(
        &mut self,
        job_id: &str,
        local: Option<String>,
        peer: Option<String>,
        path: Option<String>,
    ) {
        let Some(entry) = self.jobs.get_mut(job_id) else {
            return;
        };
        entry.state = "ready".to_owned();
        if let Some(local) = &local {
            entry.local_port = local
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok())
                .or(entry.local_port);
        }
        if let Some(peer) = &peer {
            entry.peer = Some(peer.clone());
        }
        if let Some(path) = &path {
            entry.path = Some(path.clone());
        }
        let owner_connection_id = entry.owner_connection_id;
        entry.subscribers.retain(|connection_id, sink| {
            let event = IpcEvent::Ready {
                job: entry.job_id.clone(),
                name: entry.name.clone(),
                role: entry.role.as_str().to_owned(),
                local: if *connection_id == owner_connection_id {
                    local.clone()
                } else {
                    None
                },
                peer: peer.clone(),
                path: path.clone(),
            };
            !matches!(sink.offer(event, false), EventSendOutcome::Closed)
        });
    }

    fn update_stats(&mut self, job_id: &str, streams: u32, bytes_in: u64, bytes_out: u64) {
        let event = {
            let Some(entry) = self.jobs.get_mut(job_id) else {
                return;
            };
            entry.streams = streams;
            entry.bytes_in = bytes_in;
            entry.bytes_out = bytes_out;
            IpcEvent::Stats {
                job: entry.job_id.clone(),
                streams,
                bytes_in,
                bytes_out,
            }
        };
        self.broadcast(job_id, event);
    }

    fn update_observed_candidate(&mut self, job_id: &str, candidate: ObservedCandidateInfo) {
        let Some(entry) = self.jobs.get_mut(job_id) else {
            return;
        };
        if entry.observed_candidates.len() >= 64
            || entry
                .observed_candidates
                .iter()
                .any(|item| item == &candidate)
        {
            return;
        }
        entry.observed_candidates.push(candidate);
    }

    fn attach(
        &mut self,
        job_id: &str,
        connection_id: u64,
        sink: EventSink,
    ) -> Result<(), IpcError> {
        let entry = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| IpcError::not_found("job not found"))?;
        entry.subscribers.insert(connection_id, sink);
        Ok(())
    }

    fn owner_of(&self, job_id: &str) -> Option<u64> {
        self.jobs.get(job_id).map(|entry| entry.owner_connection_id)
    }

    fn totp_challenge(&mut self, job_id: &str, service: &str, nonce: &str, remaining_ms: u64) {
        let outcome = {
            let Some(entry) = self.jobs.get_mut(job_id) else {
                return;
            };
            let owner = entry.owner_connection_id;
            let event = IpcEvent::TotpChallenge {
                job: entry.job_id.clone(),
                service: service.to_owned(),
                method: TOTP_AUTH_METHOD.to_owned(),
                nonce: nonce.to_owned(),
                remaining_ms,
            };
            match entry.subscribers.get_mut(&owner) {
                Some(sink) => sink.offer(event, false),
                None => EventSendOutcome::Closed,
            }
        };
        if matches!(outcome, EventSendOutcome::Full | EventSendOutcome::Closed) {
            self.remove_job(
                job_id,
                "totp_challenge_undelivered",
                Some(IpcError::ipc_failure(
                    "failed to deliver TOTP challenge to the local client",
                )),
            );
        }
    }

    fn prepare_lan_warning(
        &mut self,
        job_id: &str,
        effective_bind: &str,
        warning: &str,
    ) -> Result<oneshot::Receiver<()>, String> {
        let Some(entry) = self.jobs.get_mut(job_id) else {
            return Err("connector job is no longer active".to_owned());
        };
        let owner = entry.owner_connection_id;
        let event = IpcEvent::LanWarning {
            job: entry.job_id.clone(),
            effective_bind: effective_bind.to_owned(),
            warning: warning.to_owned(),
        };
        let Some(sink) = entry.subscribers.get_mut(&owner) else {
            return Err("connector job owner event stream is unavailable".to_owned());
        };
        if matches!(
            sink.offer(event, false),
            EventSendOutcome::Full | EventSendOutcome::Closed
        ) {
            return Err("failed to deliver LAN-sharing warning to the local client".to_owned());
        }
        let (sender, receiver) = oneshot::channel();
        entry.lan_warning_ack = Some(sender);
        Ok(receiver)
    }

    fn ack_lan_warning(&mut self, job_id: &str, connection_id: u64) -> Result<(), IpcError> {
        let entry = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| IpcError::not_found("job not found"))?;
        if entry.owner_connection_id != connection_id {
            return Err(IpcError::from_core(&mxcat_core::CoreError::auth_denied(
                "LAN warning acknowledgement is not scoped to this job owner",
            )));
        }
        if let Some(sender) = entry.lan_warning_ack.take() {
            let _ = sender.send(());
        }
        Ok(())
    }

    fn detach(&mut self, job_id: &str, connection_id: u64) -> Result<(), IpcError> {
        let entry = self
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| IpcError::not_found("job not found"))?;
        entry.subscribers.remove(&connection_id);
        Ok(())
    }

    fn status(&self, job: Option<&str>, connection_id: u64) -> Result<Vec<JobInfo>, IpcError> {
        if let Some(job_id) = job {
            let entry = self
                .jobs
                .get(job_id)
                .ok_or_else(|| IpcError::not_found("job not found"))?;
            let include_candidate_details = entry.owner_connection_id == connection_id;
            return Ok(vec![entry.to_info(include_candidate_details)]);
        }
        Ok(self
            .jobs
            .values()
            .map(|entry| entry.to_info(entry.owner_connection_id == connection_id))
            .collect())
    }

    fn remove_job(&mut self, job_id: &str, status: &str, error: Option<IpcError>) -> bool {
        self.remove_job_with_completion(job_id, status, error)
            .is_some()
    }

    fn remove_job_with_completion(
        &mut self,
        job_id: &str,
        status: &str,
        error: Option<IpcError>,
    ) -> Option<Option<oneshot::Receiver<()>>> {
        let entry = self.jobs.remove(job_id)?;
        let completion = entry.completion;
        entry.cancel.cancel();
        let event = IpcEvent::JobEnded {
            job: job_id.to_owned(),
            status: status.to_owned(),
            error,
        };
        for (_, sink) in entry.subscribers {
            let _ = sink.offer(event.clone(), false);
        }
        Some(completion)
    }

    /// Resolve and stop exactly one job by name or job ID.
    pub fn stop_by_selector(&mut self, selector: &StopSelectorWire) -> Result<String, IpcError> {
        self.stop_by_selector_with_completion(selector)
            .map(|(job, _)| job)
    }

    /// Resolve and stop exactly one job, returning a local-job teardown
    /// completion receiver when the job has one.
    pub fn stop_by_selector_with_completion(
        &mut self,
        selector: &StopSelectorWire,
    ) -> Result<(String, Option<oneshot::Receiver<()>>), IpcError> {
        let resolution = {
            let pairs: Vec<(&str, &str)> = self
                .jobs
                .values()
                .map(|entry| (entry.job_id.as_str(), entry.name.as_str()))
                .collect();
            resolve_stop_selector(pairs, selector)
        };
        match resolution {
            StopResolution::Unique(job_id) => {
                let completion = self
                    .remove_job_with_completion(&job_id, "stopped", None)
                    .flatten();
                Ok((job_id, completion))
            }
            StopResolution::NotFound => Err(IpcError::not_found("job not found")),
            StopResolution::Ambiguous(ids) => {
                let name = match selector {
                    StopSelectorWire::Name { name } => name.as_str(),
                    StopSelectorWire::Job { .. } => "",
                };
                Err(IpcError::ambiguous_job(name, &ids))
            }
        }
    }

    fn cancel_for_connection(&mut self, connection_id: u64) -> Vec<String> {
        for entry in self.jobs.values_mut() {
            entry.subscribers.remove(&connection_id);
        }
        let ids: Vec<String> = self
            .jobs
            .values()
            .filter(|entry| {
                (entry.role.cancels_on_disconnect() || entry.delivery_pending)
                    && entry.owner_connection_id == connection_id
            })
            .map(|entry| entry.job_id.clone())
            .collect();
        for id in &ids {
            self.remove_job(id, "client_disconnect", None);
        }
        for entry in self.jobs.values_mut() {
            entry.subscribers.remove(&connection_id);
        }
        ids
    }

    fn cancel_all(&mut self, status: &str) -> Vec<String> {
        let ids: Vec<String> = self.jobs.keys().cloned().collect();
        for id in &ids {
            self.remove_job(id, status, None);
        }
        ids
    }

    fn shutdown(&mut self) -> Vec<String> {
        self.closed = true;
        self.cancel_all("shutdown")
    }

    fn finish_job(&mut self, job_id: &str, status: &str, error: Option<IpcError>) {
        self.remove_job(job_id, status, error);
    }
}

/// Daemon startup configuration.
#[derive(Clone)]
pub struct DaemonConfig {
    /// Validated profile paths.
    pub paths: ProfilePaths,
    /// UID allowed to connect to the socket.
    pub expected_uid: u32,
    /// Idle exit timeout with no jobs.
    pub idle_timeout: Duration,
    /// Supported capability features.
    pub supported_features: Vec<String>,
    /// Peer credential source.
    pub peer_uid_source: Arc<dyn PeerUidSource>,
    /// Bounded per-connection event queue.
    pub event_buffer: usize,
    /// Graceful shutdown wait.
    pub shutdown_timeout: Duration,
    /// Install SIGINT/SIGTERM handlers (explicit foreground daemon mode).
    pub install_signal_handlers: bool,
    /// Authoritative daemon policy: refuse broad-scope login tokens whenever
    /// strict isolation is configured, including for raw/legacy IPC frames.
    pub strict_isolation: bool,
    /// Daemon-internal local-signaling test-harness allowance (loopback RTC
    /// policy and ephemeral direct signaling bind). Never set by production CLI
    /// paths and never controlled by IPC clients.
    pub local_test_harness: bool,
}

impl fmt::Debug for DaemonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonConfig")
            .field("paths", &self.paths)
            .field("expected_uid", &self.expected_uid)
            .field("idle_timeout", &self.idle_timeout)
            .field("supported_features", &self.supported_features)
            .field("event_buffer", &self.event_buffer)
            .field("shutdown_timeout", &self.shutdown_timeout)
            .field("install_signal_handlers", &self.install_signal_handlers)
            .field("strict_isolation", &self.strict_isolation)
            .field("local_test_harness", &self.local_test_harness)
            .finish()
    }
}

impl DaemonConfig {
    /// Create a foreground/test configuration with default feature support.
    pub fn new(paths: ProfilePaths) -> Result<Self, DaemonError> {
        let expected_uid = current_uid().map_err(DaemonError::Store)?;
        Ok(Self {
            paths,
            expected_uid,
            idle_timeout: DEFAULT_IDLE_EXIT,
            supported_features: {
                let mut features: Vec<String> = DEFAULT_SUPPORTED_FEATURES
                    .iter()
                    .map(|feature| (*feature).to_owned())
                    .collect();
                if cfg!(feature = "local-signaling") {
                    features.push(FEATURE_LOCAL_SIGNALING_V1.to_owned());
                }
                if cfg!(feature = "totp-v1") {
                    features.push(FEATURE_AUTHZ_TOTP_V1.to_owned());
                }
                features
            },
            peer_uid_source: Arc::new(LinuxPeerUid),
            event_buffer: crate::ipc::CONNECTION_EVENT_BUFFER,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            install_signal_handlers: false,
            strict_isolation: false,
            local_test_harness: false,
        })
    }

    /// Explicit foreground `mxcat daemon` mode with signal handling.
    pub fn foreground(paths: ProfilePaths) -> Result<Self, DaemonError> {
        let mut config = Self::new(paths)?;
        config.install_signal_handlers = true;
        Ok(config)
    }

    /// Override supported features (capability downgrade for tests).
    pub fn with_supported_features(mut self, features: Vec<String>) -> Self {
        self.supported_features = features;
        self
    }

    /// Override peer credential source.
    pub fn with_peer_uid_source(mut self, source: Arc<dyn PeerUidSource>) -> Self {
        self.peer_uid_source = source;
        self
    }

    /// Override idle timeout.
    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Set the authoritative strict-isolation login policy from resolved
    /// profile configuration.
    #[must_use]
    pub fn with_strict_isolation(mut self, strict_isolation: bool) -> Self {
        self.strict_isolation = strict_isolation;
        self
    }

    /// Enable the daemon-internal local-signaling test harness.
    ///
    /// This permits loopback RTC test policy and ephemeral direct signaling
    /// bind for in-process tests. Production CLI daemons leave it disabled;
    /// no IPC request can enable it.
    #[doc(hidden)]
    #[must_use]
    pub fn with_local_test_harness(mut self, enabled: bool) -> Self {
        self.local_test_harness = enabled;
        self
    }
}

/// Daemon error.
#[derive(Debug, Error)]
pub enum DaemonError {
    /// Another daemon already holds this profile lock.
    #[error("daemon already running for this profile")]
    AlreadyRunning,
    /// Path or permission validation failed.
    #[error("daemon path error: {0}")]
    Store(StoreError),
    /// Socket bind failed.
    #[error("socket error: {0}")]
    Socket(#[from] IpcServerError),
    /// Engine restore failed closed.
    #[error("engine restore failed: {0}")]
    Restore(IpcError),
    /// Permanent IPC path or peer-identity failure.
    #[error("daemon IPC error: {0}")]
    Ipc(IpcError),
    /// Generic I/O failure.
    #[error("daemon I/O error: {0}")]
    Io(String),
}

/// Map a daemon error to the CLI exit status contract.
pub fn exit_code_for_daemon_error(error: &DaemonError) -> i32 {
    match error {
        DaemonError::AlreadyRunning => {
            exit_code_for_ipc(&IpcError::daemon_failure("already running"))
        }
        DaemonError::Store(_) | DaemonError::Socket(_) | DaemonError::Io(_) => {
            exit_code_for_ipc(&IpcError::daemon_failure("daemon failure"))
        }
        DaemonError::Restore(err) | DaemonError::Ipc(err) => exit_code_for_ipc(err),
    }
}

/// Map a daemon exit report to the process exit status.
///
/// A clean idle timeout or a clean signal-requested shutdown without an
/// accept-loop failure or shutdown timeout returns success (0). An
/// accept-loop error or shutdown timeout returns a daemon failure (9), so
/// service managers can restart the daemon.
#[must_use]
pub fn exit_code_for_daemon_exit(report: &DaemonExitReport) -> i32 {
    if report.accept_error || report.shutdown_timed_out {
        exit_code_for_ipc(&IpcError::daemon_failure("daemon exit failure"))
    } else {
        0
    }
}

/// Exclusive profile lock guard.
pub struct DaemonLock {
    file: File,
    path: PathBuf,
}

impl fmt::Debug for DaemonLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonLock")
            .field("path", &self.path)
            .finish()
    }
}

impl DaemonLock {
    /// Acquire the exclusive non-blocking lock in a private runtime directory.
    pub fn acquire(path: &Path) -> Result<Self, DaemonError> {
        let parent = path
            .parent()
            .ok_or(DaemonError::Store(StoreError::NotDirectory))?;
        ensure_private_dir(parent).map_err(DaemonError::Store)?;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(DaemonError::Store(StoreError::Symlink));
            }
            validate_private_file(&meta).map_err(DaemonError::Store)?;
        }
        let flags = OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW;
        let fd = open(path, flags, Mode::from_bits_truncate(0o600))
            .map_err(|err| DaemonError::Store(StoreError::Io(err.to_string())))?;
        let file = File::from(fd);
        let meta = file
            .metadata()
            .map_err(|err| DaemonError::Store(err.into()))?;
        validate_private_file(&meta).map_err(DaemonError::Store)?;
        match file.try_lock() {
            Ok(()) => Ok(Self {
                file,
                path: path.to_path_buf(),
            }),
            Err(std::fs::TryLockError::WouldBlock) => Err(DaemonError::AlreadyRunning),
            Err(std::fs::TryLockError::Error(err)) => Err(DaemonError::Io(err.kind().to_string())),
        }
    }

    /// Lock file path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DaemonLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Why the daemon exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonExitReason {
    /// External cancellation or signal.
    ShutdownRequested,
    /// Idle timeout with no jobs.
    IdleTimeout,
}

/// Daemon exit report for cleanup verification and service tooling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonExitReport {
    /// Exit reason.
    pub reason: DaemonExitReason,
    /// Tracked tasks still running when the shutdown wait ended.
    pub remaining_tasks: usize,
    /// Whether the shutdown wait timed out.
    pub shutdown_timed_out: bool,
    /// Whether the socket was removed during cleanup (false when the path was
    /// missing or not a socket).
    pub socket_removed: bool,
    /// Jobs removed/cancelled during shutdown.
    pub stopped_jobs: usize,
    /// Whether the accept loop failed before shutdown.
    pub accept_error: bool,
}

struct DaemonState {
    config: DaemonConfig,
    engine: Arc<dyn EngineHandler>,
    store: Arc<dyn StateStore>,
    registry: Arc<Mutex<JobRegistry>>,
    activity: Arc<IdleTimer>,
    connection_counter: AtomicU64,
    active_connections: AtomicU64,
    idle_gate: Mutex<()>,
    shutdown: Shutdown,
    bound_account: Option<String>,
}

struct ActiveConnectionGuard {
    state: Arc<DaemonState>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        {
            let _gate = self
                .state
                .idle_gate
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.state.active_connections.fetch_sub(1, Ordering::SeqCst);
        }
        self.state.activity.touch();
    }
}

impl DaemonState {
    fn engine_context(&self, ctx: &ConnectionContext) -> EngineContext {
        EngineContext {
            profile: self.config.paths.profile.clone(),
            paths: self.config.paths.clone(),
            store: self.store.clone(),
            connection_id: ctx.connection_id,
            peer_uid: ctx.peer_uid,
            strict_isolation: self.config.strict_isolation,
            local_test_harness: self.config.local_test_harness,
        }
    }

    fn connection_config(&self) -> IpcConnectionConfig {
        IpcConnectionConfig {
            supported_features: self.config.supported_features.clone(),
            event_buffer: self.config.event_buffer,
            local_test_harness: self.config.local_test_harness,
        }
    }

    fn registry(&self) -> std::sync::MutexGuard<'_, JobRegistry> {
        self.registry.lock().unwrap()
    }
}

struct DaemonHandler {
    state: Arc<DaemonState>,
}

impl DaemonHandler {
    fn spawn_job(
        self: &Arc<Self>,
        engine_ctx: EngineContext,
        job_ctx: JobContext,
        spec: JobSpec,
        cancel: CancellationToken,
        events: JobEventSender,
    ) {
        let state = self.state.clone();
        let shutdown = state.shutdown.clone();
        let registry = state.registry.clone();
        let activity = state.activity.clone();
        let job_id = job_ctx.job_id.clone();
        shutdown.spawn(async move {
            let engine = state.engine.clone();
            let mut future = engine.start_job(&engine_ctx, job_ctx, spec, cancel.clone(), events);
            let outcome = tokio::select! {
                _ = cancel.cancelled() => None,
                result = &mut future => Some(result),
            };
            drop(future);
            let (status, error) = match outcome {
                None => ("cancelled".to_owned(), None),
                Some(Ok(())) => ("ended".to_owned(), None),
                Some(Err(error)) => ("failed".to_owned(), Some(error)),
            };
            {
                let mut guard = registry.lock().unwrap();
                guard.finish_job(&job_id, &status, error);
            }
            activity.touch();
        });
    }

    fn spawn_local_job(
        self: &Arc<Self>,
        engine_ctx: EngineContext,
        job_ctx: JobContext,
        spec: LocalJobSpec,
        cancel: CancellationToken,
        events: JobEventSender,
        completion: oneshot::Sender<()>,
    ) {
        let state = self.state.clone();
        let shutdown = state.shutdown.clone();
        let registry = state.registry.clone();
        let activity = state.activity.clone();
        let job_id = job_ctx.job_id.clone();
        shutdown.spawn(async move {
            let engine = state.engine.clone();
            let mut future =
                engine.start_local_job(&engine_ctx, job_ctx, spec, cancel.clone(), events);
            let outcome = tokio::select! {
                _ = cancel.cancelled() => {
                    // Give the local job a bounded window to observe
                    // cancellation and clean up (sessions, listeners, mDNS)
                    // before its future and drop guards are released.
                    let _ = tokio::time::timeout(
                        LOCAL_JOB_CANCEL_CLEANUP_TIMEOUT,
                        &mut future,
                    )
                    .await;
                    None
                }
                result = &mut future => Some(result),
            };
            drop(future);
            let (status, error) = match outcome {
                None => ("cancelled".to_owned(), None),
                Some(Ok(())) => ("ended".to_owned(), None),
                Some(Err(error)) => ("failed".to_owned(), Some(error)),
            };
            {
                let mut guard = registry.lock().unwrap();
                guard.finish_job(&job_id, &status, error);
            }
            activity.touch();
            let _ = completion.send(());
        });
    }

    fn ensure_local_signaling_enabled(&self) -> Result<(), IpcError> {
        if !cfg!(feature = "local-signaling")
            || !self
                .state
                .config
                .supported_features
                .iter()
                .any(|feature| feature == FEATURE_LOCAL_SIGNALING_V1)
            || !self.state.engine.local_signaling_available()
        {
            return Err(unsupported_ipc_error());
        }
        Ok(())
    }

    async fn handle_start_local_job(
        &self,
        ctx: &ConnectionContext,
        engine_ctx: EngineContext,
        spec: LocalJobSpec,
    ) -> Result<IpcResult, IpcError> {
        self.ensure_local_signaling_enabled()?;
        spec.validate_with_test_harness(self.state.config.local_test_harness)?;
        let mode = spec.mode()?;
        let namespace = match mode {
            mxcat_core::SignalingMode::Direct => JobNamespace::Direct,
            mxcat_core::SignalingMode::Mdns => JobNamespace::Mdns,
            mxcat_core::SignalingMode::Matrix => return Err(unsupported_ipc_error()),
        };
        let role = match &spec {
            LocalJobSpec::Listen(_) => JobRole::Listener,
            LocalJobSpec::Connect(_) => JobRole::Connect,
        };
        let name = spec.name().to_owned();
        crate::local_signaling::validate_local_job_admission(&engine_ctx, &spec)
            .map_err(|error| error.to_ipc_error())?;
        let initial_status = LocalJobStatus::new(mode);
        let (completion_tx, completion_rx) = oneshot::channel();
        let (job_id, cancel) = {
            let mut registry = self.state.registry();
            let mut subscribers = BTreeMap::new();
            subscribers.insert(ctx.connection_id, ctx.events.clone());
            let (job_id, cancel) = registry.insert_local_job(
                &spec,
                namespace,
                ctx.connection_id,
                subscribers,
                initial_status,
            )?;
            if role == JobRole::Listener {
                registry.mark_delivery_pending(&job_id);
            }
            registry.set_local_completion(&job_id, completion_rx);
            (job_id, cancel)
        };
        self.state.activity.touch();
        let job_ctx = JobContext {
            job_id: job_id.clone(),
            name: name.clone(),
            role,
            owner_connection_id: ctx.connection_id,
        };
        let events = JobEventSender {
            registry: self.state.registry.clone(),
            job_id: job_id.clone(),
        };
        let handler = Arc::new(Self {
            state: self.state.clone(),
        });
        handler.spawn_local_job(engine_ctx, job_ctx, spec, cancel, events, completion_tx);
        Ok(IpcResult::JobAccepted {
            job: job_id,
            name,
            role: role.as_str().to_owned(),
        })
    }

    async fn handle_logout(
        &self,
        _ctx: &ConnectionContext,
        engine_ctx: EngineContext,
    ) -> Result<IpcResult, IpcError> {
        {
            let mut registry = self.state.registry();
            registry.cancel_all("logout");
        }
        self.state.activity.touch();
        // The engine owns the single fail-closed credential clear/delete and
        // revocation-marker write. The daemon must not delete credentials a
        // second time after awaiting the engine, because a fresh login may
        // have stored newer credentials in the meantime.
        self.state
            .engine
            .handle_command(&engine_ctx, EngineCommand::Logout)
            .await
    }

    async fn handle_start_job(
        &self,
        ctx: &ConnectionContext,
        engine_ctx: EngineContext,
        spec: JobSpec,
    ) -> Result<IpcResult, IpcError> {
        // Pre-network disclosure must happen before any locked-store unlock,
        // Matrix session restore, or sync start triggered by the client.
        // Host-only policies require no consent and keep the lock check first.
        let disclosure = spec.network_disclosure()?;
        if disclosure.requires_confirmation() && !spec.ice().network_consent {
            return Ok(IpcResult::NetworkDisclosureRequired { disclosure });
        }
        if self.state.store.is_locked() {
            return Err(IpcError::from_store(&StoreError::Locked));
        }
        let role = spec.role();
        let name = spec.name().to_owned();
        let (job_id, cancel) = {
            let mut registry = self.state.registry();
            let mut subscribers = BTreeMap::new();
            subscribers.insert(ctx.connection_id, ctx.events.clone());
            let (job_id, cancel) = registry.insert_job(&spec, ctx.connection_id, subscribers)?;
            if role == JobRole::Listener {
                registry.mark_delivery_pending(&job_id);
            }
            (job_id, cancel)
        };
        self.state.activity.touch();
        let job_ctx = JobContext {
            job_id: job_id.clone(),
            name: name.clone(),
            role,
            owner_connection_id: ctx.connection_id,
        };
        let events = JobEventSender {
            registry: self.state.registry.clone(),
            job_id: job_id.clone(),
        };
        let handler = Arc::new(Self {
            state: self.state.clone(),
        });
        // Only used for spawning; reuses the same tracked task machinery.
        handler.spawn_job(engine_ctx, job_ctx, spec, cancel, events);
        Ok(IpcResult::JobAccepted {
            job: job_id,
            name,
            role: role.as_str().to_owned(),
        })
    }
}

impl IpcConnectionHandler for DaemonHandler {
    fn handle_request<'a>(
        &'a self,
        ctx: &'a ConnectionContext,
        frame: RequestFrame,
    ) -> Pin<Box<dyn Future<Output = HandlerReply> + Send + 'a>> {
        Box::pin(async move {
            self.state.activity.touch();
            let engine_ctx = self.state.engine_context(ctx);
            let request_id = frame.id.clone();
            if let IpcRequest::TotpEnrollmentQr {
                enrollment_id,
                nonce,
            } = frame.request
            {
                let reply = match self
                    .state
                    .engine
                    .totp_enrollment_qr(&engine_ctx, enrollment_id.clone(), nonce)
                    .await
                {
                    Ok(qr) => match PrivateFrame::totp_enrollment_qr(
                        request_id,
                        enrollment_id.clone(),
                        qr,
                    ) {
                        Ok(private) => HandlerReply {
                            response: IpcResponse::Ok {
                                result: IpcResult::TotpEnrollmentQr { enrollment_id },
                            },
                            private: Some(private),
                        },
                        Err(error) => HandlerReply::json(IpcResponse::Error { error }),
                    },
                    Err(error) => HandlerReply::json(IpcResponse::Error { error }),
                };
                self.state.activity.touch();
                return reply;
            }
            let result: Result<IpcResult, IpcError> = match frame.request {
                IpcRequest::Ping => Ok(IpcResult::Pong {
                    server_version: env!("CARGO_PKG_VERSION").to_owned(),
                    protocol: IPC_PROTOCOL_VERSION,
                    supported_features: self.state.config.supported_features.clone(),
                }),
                IpcRequest::Status { job } => self
                    .state
                    .registry()
                    .status(job.as_deref(), ctx.connection_id)
                    .map(|jobs| IpcResult::Status { jobs }),
                IpcRequest::Stop { selector } => {
                    let job = self
                        .state
                        .registry()
                        .stop_by_selector_with_completion(&selector);
                    match job {
                        Ok((job, completion)) => {
                            self.state.engine.stop_job(&job).await;
                            if let Some(completion) = completion {
                                let _ = tokio::time::timeout(
                                    LOCAL_JOB_CANCEL_CLEANUP_TIMEOUT + Duration::from_secs(1),
                                    completion,
                                )
                                .await;
                            }
                            Ok(IpcResult::Stopped { job })
                        }
                        Err(error) => Err(error),
                    }
                }
                IpcRequest::Daemon => {
                    let active_jobs = self.state.registry().len();
                    Ok(IpcResult::DaemonInfo {
                        pid: std::process::id(),
                        profile: self.state.config.paths.profile.clone(),
                        protocol: IPC_PROTOCOL_VERSION,
                        supported_features: self.state.config.supported_features.clone(),
                        active_jobs,
                        idle_exit_ms: self.state.config.idle_timeout.as_millis() as u64,
                    })
                }
                IpcRequest::Completions { .. } => Err(IpcError::invalid_request(
                    "completions are generated offline by the CLI",
                )),
                IpcRequest::Logout => self.handle_logout(ctx, engine_ctx).await,
                IpcRequest::Login {
                    user,
                    homeserver,
                    passphrase,
                    strict_isolation,
                    device_name,
                } => {
                    let persisted_binding = self
                        .state
                        .store
                        .load_account_binding()
                        .and_then(|binding| {
                            if let Some(binding) = &binding {
                                binding.validate()?;
                            }
                            Ok(binding.map(|binding| binding.user_id))
                        })
                        .map_err(|err| IpcError::from_store(&err));
                    match persisted_binding {
                        Err(error) => Err(error),
                        Ok(persisted_binding) => {
                            let bound =
                                persisted_binding.or_else(|| self.state.bound_account.clone());
                            if let Some(bound) = bound
                                && bound != user
                            {
                                Err(IpcError::new(
                                    "ACCOUNT_MISMATCH",
                                    "profile is already bound to a different Matrix account",
                                    ExitStatus::InvalidInput,
                                    false,
                                ))
                            } else if strict_isolation || self.state.config.strict_isolation {
                                // Daemon config is authoritative: a legacy/raw
                                // Login frame omitting the field defaults to
                                // false and must still be refused before store
                                // unlock or authorization.
                                Err(crate::engine::strict_isolation_refusal())
                            } else {
                                self.state
                                    .engine
                                    .handle_command(
                                        &engine_ctx,
                                        EngineCommand::Login {
                                            user,
                                            homeserver,
                                            passphrase,
                                            strict_isolation: false,
                                            device_name,
                                        },
                                    )
                                    .await
                            }
                        }
                    }
                }
                IpcRequest::LoginPoll { login_id } => {
                    self.state
                        .engine
                        .handle_command(&engine_ctx, EngineCommand::LoginPoll { login_id })
                        .await
                }
                IpcRequest::LoginCancel { login_id } => {
                    self.state
                        .engine
                        .handle_command(&engine_ctx, EngineCommand::LoginCancel { login_id })
                        .await
                }
                IpcRequest::Unlock { passphrase } => {
                    self.state
                        .engine
                        .handle_command(&engine_ctx, EngineCommand::Unlock { passphrase })
                        .await
                }
                IpcRequest::Listen { job } => {
                    self.handle_start_job(ctx, engine_ctx, JobSpec::Listen(job))
                        .await
                }
                IpcRequest::Connect { job } => {
                    self.handle_start_job(ctx, engine_ctx, JobSpec::Connect(job))
                        .await
                }
                IpcRequest::LocalDiscover { name, signaling } => {
                    if let Err(error) = self.ensure_local_signaling_enabled() {
                        Err(error)
                    } else {
                        self.state
                            .engine
                            .handle_local_request(
                                &engine_ctx,
                                LocalEngineRequest::Discover { name, signaling },
                            )
                            .await
                    }
                }
                IpcRequest::LocalListen { job } => {
                    self.handle_start_local_job(ctx, engine_ctx, LocalJobSpec::Listen(job))
                        .await
                }
                IpcRequest::LocalConnect { job } => {
                    self.handle_start_local_job(ctx, engine_ctx, LocalJobSpec::Connect(job))
                        .await
                }
                IpcRequest::ListenTotp { job, factor } => {
                    self.handle_start_job(
                        ctx,
                        engine_ctx,
                        JobSpec::ListenTotp {
                            request: job,
                            factor,
                        },
                    )
                    .await
                }
                IpcRequest::ConnectTotp { job, stdin } => {
                    self.handle_start_job(
                        ctx,
                        engine_ctx,
                        JobSpec::ConnectTotp {
                            request: job,
                            stdin,
                        },
                    )
                    .await
                }
                IpcRequest::TotpList => {
                    self.state
                        .engine
                        .handle_command(&engine_ctx, EngineCommand::TotpList)
                        .await
                }
                IpcRequest::TotpInit {
                    name,
                    issuer,
                    account,
                } => {
                    self.state
                        .engine
                        .handle_command(
                            &engine_ctx,
                            EngineCommand::TotpInit {
                                name,
                                issuer,
                                account,
                            },
                        )
                        .await
                }
                IpcRequest::TotpInitCancel {
                    enrollment_id,
                    nonce,
                } => {
                    self.state
                        .engine
                        .handle_command(
                            &engine_ctx,
                            EngineCommand::TotpInitCancel {
                                enrollment_id,
                                nonce,
                            },
                        )
                        .await
                }
                IpcRequest::TotpInitConfirm {
                    enrollment_id,
                    nonce,
                    code,
                } => {
                    self.state
                        .engine
                        .handle_command(
                            &engine_ctx,
                            EngineCommand::TotpInitConfirm {
                                enrollment_id,
                                nonce,
                                code,
                            },
                        )
                        .await
                }
                IpcRequest::TotpVerify { name, code } => {
                    self.state
                        .engine
                        .handle_command(&engine_ctx, EngineCommand::TotpVerify { name, code })
                        .await
                }
                IpcRequest::TotpRotateBegin {
                    name,
                    issuer,
                    account,
                    current_code,
                    recovery,
                    confirm_recovery,
                    reauth,
                } => {
                    self.state
                        .engine
                        .handle_command(
                            &engine_ctx,
                            EngineCommand::TotpRotateBegin {
                                name,
                                issuer,
                                account,
                                current_code,
                                recovery,
                                confirm_recovery,
                                reauth,
                            },
                        )
                        .await
                }
                IpcRequest::TotpRotateConfirm {
                    enrollment_id,
                    nonce,
                    code,
                } => {
                    self.state
                        .engine
                        .handle_command(
                            &engine_ctx,
                            EngineCommand::TotpRotateConfirm {
                                enrollment_id,
                                nonce,
                                code,
                            },
                        )
                        .await
                }
                IpcRequest::TotpRemove {
                    name,
                    code,
                    confirmed,
                } => {
                    self.state
                        .engine
                        .handle_command(
                            &engine_ctx,
                            EngineCommand::TotpRemove {
                                name,
                                code,
                                confirmed,
                            },
                        )
                        .await
                }
                IpcRequest::TotpBind {
                    service,
                    factor,
                    reauth,
                } => {
                    self.state
                        .engine
                        .handle_command(
                            &engine_ctx,
                            EngineCommand::TotpBind {
                                service,
                                factor,
                                reauth,
                            },
                        )
                        .await
                }
                IpcRequest::TotpUnbind {
                    service,
                    reauth,
                    confirmed,
                } => {
                    self.state
                        .engine
                        .handle_command(
                            &engine_ctx,
                            EngineCommand::TotpUnbind {
                                service,
                                reauth,
                                confirmed,
                            },
                        )
                        .await
                }
                IpcRequest::TotpRespond { job, nonce, code } => {
                    if self.state.registry().owner_of(&job) != Some(ctx.connection_id) {
                        Err(IpcError::from_core(&mxcat_core::CoreError::auth_denied(
                            "TOTP prompt response is not scoped to this job owner",
                        )))
                    } else {
                        self.state
                            .engine
                            .handle_command(
                                &engine_ctx,
                                EngineCommand::TotpRespond { job, nonce, code },
                            )
                            .await
                    }
                }
                IpcRequest::LanWarningAck { job } => self
                    .state
                    .registry()
                    .ack_lan_warning(&job, ctx.connection_id)
                    .map(|()| IpcResult::LanWarningAcked { job }),
                IpcRequest::Lock => {
                    self.state.registry().cancel_all("lock");
                    self.state.activity.touch();
                    self.state
                        .engine
                        .handle_command(&engine_ctx, EngineCommand::Lock)
                        .await
                }
                IpcRequest::Attach { job } => {
                    let result = self
                        .state
                        .registry()
                        .attach(&job, ctx.connection_id, ctx.events.clone())
                        .map(|()| IpcResult::Attached { job });
                    self.state.activity.touch();
                    result
                }
                IpcRequest::Detach { job } => {
                    let result = self
                        .state
                        .registry()
                        .detach(&job, ctx.connection_id)
                        .map(|()| IpcResult::Detached { job });
                    self.state.activity.touch();
                    result
                }
                request => {
                    let command = match request {
                        IpcRequest::Devices => EngineCommand::Devices,
                        IpcRequest::Trust { device } => EngineCommand::Trust { device },
                        IpcRequest::Revoke { device } => EngineCommand::Revoke { device },
                        IpcRequest::Verify { device } => EngineCommand::Verify { device },
                        IpcRequest::VerifyPoll {
                            device,
                            include_symbols,
                        } => EngineCommand::VerifyPoll {
                            device,
                            include_symbols,
                        },
                        IpcRequest::VerifyRespond { device, confirm } => {
                            EngineCommand::VerifyRespond { device, confirm }
                        }
                        IpcRequest::VerifyCancel { device } => {
                            EngineCommand::VerifyCancel { device }
                        }
                        IpcRequest::Discover {
                            name,
                            discovery_timeout_ms,
                        } => EngineCommand::Discover {
                            name,
                            discovery_timeout_ms,
                        },
                        IpcRequest::Doctor {
                            network,
                            config_path,
                        } => {
                            let config_path = match config_path {
                                Some(path) => match path.to_path_buf() {
                                    Ok(path) if path.is_absolute() => Some(path),
                                    Ok(_) => {
                                        return HandlerReply::json(IpcResponse::Error {
                                            error: IpcError::invalid_request(
                                                "doctor config_path must be absolute",
                                            ),
                                        });
                                    }
                                    Err(error) => {
                                        return HandlerReply::json(IpcResponse::Error { error });
                                    }
                                },
                                None => None,
                            };
                            EngineCommand::Doctor {
                                network,
                                config_path,
                            }
                        }
                        IpcRequest::ApproverAdd { device } => EngineCommand::ApproverAdd { device },
                        IpcRequest::ApproverList => EngineCommand::ApproverList,
                        IpcRequest::ApproverRemove { device } => {
                            EngineCommand::ApproverRemove { device }
                        }
                        IpcRequest::RequestAccess { device } => {
                            EngineCommand::RequestAccess { device }
                        }
                        IpcRequest::Approvals => EngineCommand::Approvals,
                        IpcRequest::Approve { request } => EngineCommand::Approve { request },
                        IpcRequest::Deny { request } => EngineCommand::Deny { request },
                        _ => unreachable!("handled above"),
                    };
                    self.state.engine.handle_command(&engine_ctx, command).await
                }
            };
            self.state.activity.touch();
            HandlerReply::json(match result {
                Ok(result) => IpcResponse::Ok { result },
                Err(error) => IpcResponse::Error { error },
            })
        })
    }

    fn response_delivered<'a>(
        &'a self,
        _ctx: &'a ConnectionContext,
        response: &'a IpcResponse,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if let IpcResponse::Ok {
                result:
                    IpcResult::LoginStarted {
                        login_id: Some(login_id),
                        ..
                    },
            } = response
            {
                self.state.engine.login_started_delivered(login_id).await;
            }
            if let IpcResponse::Ok {
                result: IpcResult::JobAccepted { job, role, .. },
            } = response
                && role == JobRole::Listener.as_str()
            {
                self.state.registry().mark_delivery_complete(job);
            }
        })
    }

    fn on_disconnect<'a>(
        &'a self,
        ctx: &'a ConnectionContext,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            self.state.activity.touch();
            let cancelled = {
                let mut registry = self.state.registry();
                registry.cancel_for_connection(ctx.connection_id)
            };
            if !cancelled.is_empty() {
                tracing::info!(
                    jobs = cancelled.len(),
                    "cancelled client-owned jobs on disconnect"
                );
            }
            self.state.engine.connection_closed(ctx.connection_id).await;
        })
    }
}

/// The daemon runtime owner.
pub struct Daemon {
    config: DaemonConfig,
    engine: Arc<dyn EngineHandler>,
    store: Arc<dyn StateStore>,
}

impl fmt::Debug for Daemon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Daemon")
            .field("config", &self.config)
            .finish()
    }
}

impl Daemon {
    /// Compose a daemon with a generic engine and state store.
    pub fn new(
        config: DaemonConfig,
        engine: Arc<dyn EngineHandler>,
        store: Arc<dyn StateStore>,
    ) -> Self {
        Self {
            config,
            engine,
            store,
        }
    }

    async fn shutdown_engine_after_failed_start(&self) {
        let deadline = tokio::time::Instant::now() + self.config.shutdown_timeout;
        let _ = self.engine.shutdown_with_deadline(deadline).await;
    }

    /// Run until cancelled, idle for the configured timeout, or a signal.
    pub async fn run(self) -> Result<DaemonExitReport, DaemonError> {
        self.run_until(CancellationToken::new()).await
    }

    /// Run with an externally owned cancellation token (tests or embedding).
    pub async fn run_until(
        self,
        external: CancellationToken,
    ) -> Result<DaemonExitReport, DaemonError> {
        let paths = self.config.paths.clone();
        paths.prepare_runtime().map_err(DaemonError::Store)?;
        let _lock = DaemonLock::acquire(&paths.lock_path)?;
        paths.prepare_state().map_err(DaemonError::Store)?;

        let restored = self.store.load_restored().map_err(DaemonError::Store)?;
        let bound_account = restored
            .account_binding
            .as_ref()
            .map(|binding| binding.user_id.clone())
            .or_else(|| {
                restored
                    .credentials
                    .as_ref()
                    .map(|credentials| credentials.user_id.clone())
            });
        self.engine.attach_store(self.store.clone());
        if let Err(error) = self.engine.restore(restored).await {
            self.shutdown_engine_after_failed_start().await;
            return Err(DaemonError::Restore(error));
        }

        let server = match IpcServer::bind(
            &paths.socket_path,
            self.config.expected_uid,
            self.config.peer_uid_source.clone(),
        )
        .await
        {
            Ok(server) => server,
            Err(error) => {
                self.shutdown_engine_after_failed_start().await;
                return Err(DaemonError::Socket(error));
            }
        };

        let shutdown = Shutdown::new();
        let token = shutdown.token();
        // Connections observe a separate token that is cancelled only after
        // the job registry snapshot, so on_disconnect cannot race shutdown's
        // cancel_all and make stopped_jobs nondeterministic.
        let connection_shutdown = CancellationToken::new();
        let exit_reason = Arc::new(AtomicU8::new(0));
        let state = Arc::new(DaemonState {
            config: self.config.clone(),
            engine: self.engine.clone(),
            store: self.store.clone(),
            registry: Arc::new(Mutex::new(JobRegistry::new())),
            activity: Arc::new(IdleTimer::new(self.config.idle_timeout)),
            connection_counter: AtomicU64::new(1),
            active_connections: AtomicU64::new(0),
            idle_gate: Mutex::new(()),
            shutdown: shutdown.clone(),
            bound_account,
        });

        {
            let token = shutdown.token();
            let external = external.clone();
            shutdown.spawn(async move {
                tokio::select! {
                    _ = external.cancelled() => token.cancel(),
                    _ = token.cancelled() => {}
                }
            });
        }
        if self.config.install_signal_handlers {
            spawn_signal_handler(&shutdown);
        }

        {
            let idle_state = state.clone();
            let token = shutdown.token();
            let reason = exit_reason.clone();
            shutdown.spawn(async move {
                let is_idle = {
                    let idle_state = idle_state.clone();
                    move || {
                        idle_state.registry.lock().unwrap().is_empty()
                            && idle_state.active_connections.load(Ordering::SeqCst) == 0
                    }
                };
                let cancelled = token.cancelled();
                tokio::pin!(cancelled);
                let fired = tokio::select! {
                    _ = &mut cancelled => false,
                    fired = async {
                        loop {
                            let wait_idle = is_idle.clone();
                            if !idle_state.activity.wait_until_idle(wait_idle, &token).await {
                                return false;
                            }
                            // Let a connection already queued on the listener be
                            // accepted before committing idle shutdown.
                            tokio::task::yield_now().await;
                            let committed = {
                                let _gate = idle_state
                                    .idle_gate
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                if token.is_cancelled() {
                                    false
                                } else if is_idle() {
                                    reason.store(1, Ordering::SeqCst);
                                    token.cancel();
                                    true
                                } else {
                                    false
                                }
                            };
                            if committed {
                                return true;
                            }
                        }
                    } => fired,
                };
                if fired {
                    reason.store(1, Ordering::SeqCst);
                    token.cancel();
                }
            });
        }

        let handler = Arc::new(DaemonHandler {
            state: state.clone(),
        });
        let connection_config = state.connection_config();
        let mut accept_error: Option<io::Error> = None;
        loop {
            tokio::select! {
                biased;
                _ = token.cancelled() => { break; }
                accepted = server.accept_verified_cancellable(&token) => match accepted {
                    Ok(Some(stream)) => {
                        let active = {
                            let _gate = state
                                .idle_gate
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            if token.is_cancelled() {
                                None
                            } else {
                                state.active_connections.fetch_add(1, Ordering::SeqCst);
                                state.activity.touch();
                                Some(ActiveConnectionGuard {
                                    state: state.clone(),
                                })
                            }
                        };
                        let Some(active) = active else {
                            drop(stream);
                            continue;
                        };
                        let connection_id = state.connection_counter.fetch_add(1, Ordering::Relaxed);
                        let (event_tx, event_rx) = mpsc::channel(self.config.event_buffer);
                        let (critical_tx, critical_rx) = mpsc::channel(self.config.event_buffer);
                        let ctx = ConnectionContext {
                            connection_id,
                            peer_uid: self.config.expected_uid,
                            profile: paths.profile.clone(),
                            events: EventSink::new_with_critical(event_tx, critical_tx),
                            disconnect: CancellationToken::new(),
                        };
                        let handler = handler.clone();
                        let config = connection_config.clone();
                        let connection_token = connection_shutdown.clone();
                        shutdown.spawn(async move {
                            let _active = active;
                            serve_connection_with_priority(
                                stream,
                                ctx,
                                event_rx,
                                critical_rx,
                                handler,
                                config,
                                connection_token,
                            )
                            .await;
                        });
                    }
                    Ok(None) => { break; }
                    Err(error) => {
                        accept_error = Some(error);
                        break;
                    }
                },
            }
        }

        let shutdown_deadline = tokio::time::Instant::now() + self.config.shutdown_timeout;
        let stopped_jobs = {
            let mut registry = state.registry();
            registry.shutdown().len()
        };
        connection_shutdown.cancel();
        shutdown.cancel();
        let engine_completed = tokio::time::timeout_at(
            shutdown_deadline,
            self.engine.shutdown_with_deadline(shutdown_deadline),
        )
        .await
        .unwrap_or(false);
        let remaining = shutdown_deadline.saturating_duration_since(tokio::time::Instant::now());
        let wait_report = shutdown.shutdown(remaining).await;
        #[cfg(unix)]
        use std::os::unix::fs::FileTypeExt;
        let socket_removed = match std::fs::symlink_metadata(&paths.socket_path) {
            Ok(meta) if meta.file_type().is_socket() => {
                std::fs::remove_file(&paths.socket_path).is_ok()
            }
            _ => false,
        };
        if let Some(error) = &accept_error {
            tracing::error!(kind = ?error.kind(), "daemon accept loop failed");
        }
        let reason = if exit_reason.load(Ordering::SeqCst) == 1 {
            DaemonExitReason::IdleTimeout
        } else {
            DaemonExitReason::ShutdownRequested
        };
        Ok(DaemonExitReport {
            reason,
            remaining_tasks: wait_report.remaining_tasks,
            shutdown_timed_out: !engine_completed || wait_report.timed_out,
            socket_removed,
            stopped_jobs,
            accept_error: accept_error.is_some(),
        })
    }
}

/// Attempt one connection to an already-running daemon.
pub async fn try_connect(paths: &ProfilePaths) -> Result<IpcClient, IpcError> {
    IpcClient::connect(&paths.socket_path).await
}

/// Poll for daemon readiness until timeout.
pub async fn wait_for_ready(
    paths: &ProfilePaths,
    timeout: Duration,
) -> Result<IpcClient, DaemonError> {
    let deadline = MonotonicInstant::after(&SystemSuspendClock, timeout);
    loop {
        match IpcClient::connect(&paths.socket_path).await {
            Ok(client) => return Ok(client),
            Err(error) if error.retryable => {}
            Err(error) => return Err(DaemonError::Ipc(error)),
        }
        if deadline.is_expired(&SystemSuspendClock) {
            return Err(DaemonError::Io(
                "timed out waiting for the profile daemon to become ready".into(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Connect to the profile daemon, invoking `start` when it is not yet ready.
/// The daemon's file lock serializes concurrent startup; a loser observing
/// [`DaemonError::AlreadyRunning`] still waits for the winner's socket.
pub async fn connect_or_start<F, Fut>(
    paths: &ProfilePaths,
    timeout: Duration,
    start: F,
) -> Result<IpcClient, DaemonError>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<(), DaemonError>>,
{
    match IpcClient::connect(&paths.socket_path).await {
        Ok(client) => return Ok(client),
        Err(error) if error.retryable => {}
        Err(error) => return Err(DaemonError::Ipc(error)),
    }
    match start().await {
        Ok(()) | Err(DaemonError::AlreadyRunning) => {}
        Err(err) => return Err(err),
    }
    wait_for_ready(paths, timeout).await
}

/// Convenience helper for tests and embedders that already hold an engine.
pub fn default_store_for(
    paths: &ProfilePaths,
    key_provider: Arc<dyn SecretKeyProvider>,
) -> Result<Arc<dyn StateStore>, StoreError> {
    let store = crate::store::ProfileStateStore::open(paths, key_provider)?;
    Ok(Arc::new(store))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_signaling::{LocalConnectRequest, LocalListenRequest, LocalSignalingSpecWire};

    fn minimal_local_listen(name: &str) -> LocalListenRequest {
        LocalListenRequest {
            name: name.to_owned(),
            target: "127.0.0.1:18080".into(),
            mode: crate::ipc::ListenerModeWire::Exclusive,
            max_clients: None,
            heartbeat_ms: 20_000,
            timeout_ms: 120_000,
            handshake_timeout_ms: 30_000,
            ice: crate::ipc::IcePolicyWire {
                no_stun: true,
                turn: crate::ipc::TurnModeWire::Off,
                relay_only: false,
                ..crate::ipc::IcePolicyWire::default()
            },
            signaling: LocalSignalingSpecWire::Matrix,
            authorization_method: None,
        }
    }

    fn minimal_local_connect(name: &str, port: Option<u16>) -> LocalConnectRequest {
        LocalConnectRequest {
            name: name.to_owned(),
            bind: None,
            interface: None,
            port,
            allow_from: Vec::new(),
            device: None,
            wait_ms: 0,
            discovery_timeout_ms: 1_000,
            ice: crate::ipc::IcePolicyWire {
                no_stun: true,
                turn: crate::ipc::TurnModeWire::Off,
                relay_only: false,
                ..crate::ipc::IcePolicyWire::default()
            },
            signaling: LocalSignalingSpecWire::Matrix,
            authorization_method: None,
        }
    }

    #[test]
    fn local_connect_port_selector_sets_local_port_not_service_port() {
        let mut registry = JobRegistry::new();
        let connect_spec = LocalJobSpec::Connect(minimal_local_connect("connect", Some(28080)));
        let (connect_id, _connect_cancel) = registry
            .insert_local_job(
                &connect_spec,
                JobNamespace::Direct,
                7,
                BTreeMap::new(),
                LocalJobStatus::new(mxcat_core::SignalingMode::Direct),
            )
            .expect("insert local connect");
        let connect = registry
            .status(Some(&connect_id), 7)
            .expect("connect status")
            .remove(0);
        assert_eq!(connect.local_port, Some(28080));
        assert_eq!(connect.service_port, None);
        assert_eq!(connect.peer, None);

        let listen_spec = LocalJobSpec::Listen(minimal_local_listen("listen"));
        let (listen_id, _listen_cancel) = registry
            .insert_local_job(
                &listen_spec,
                JobNamespace::Direct,
                7,
                BTreeMap::new(),
                LocalJobStatus::new(mxcat_core::SignalingMode::Direct),
            )
            .expect("insert local listen");
        let listen = registry
            .status(Some(&listen_id), 7)
            .expect("listen status")
            .remove(0);
        assert_eq!(listen.local_port, None);
        assert_eq!(listen.service_port, Some(18080));
    }

    fn minimal_listen(name: &str) -> ListenRequest {
        ListenRequest {
            name: name.to_owned(),
            target: "127.0.0.1:18080".into(),
            mode: crate::ipc::ListenerModeWire::Exclusive,
            max_clients: None,
            heartbeat_ms: 20_000,
            timeout_ms: 120_000,
            handshake_timeout_ms: 30_000,
            ice: crate::ipc::IcePolicyWire {
                no_stun: true,
                turn: crate::ipc::TurnModeWire::Off,
                relay_only: false,
                ..crate::ipc::IcePolicyWire::default()
            },
        }
    }

    fn test_profile_paths(tag: &str) -> ProfilePaths {
        let base = std::env::temp_dir().join(format!(
            "mxcat-daemon-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        ProfilePaths {
            profile: "test".to_owned(),
            config_path: base.join("config.toml"),
            state_root: base.join("state"),
            profile_state_dir: base.join("state/test"),
            runtime_base: base.join("runtime"),
            runtime_root: base.join("runtime/mxcat"),
            runtime_dir: base.join("runtime/mxcat/test"),
            socket_path: base.join("runtime/mxcat/test/daemon.sock"),
            lock_path: base.join("runtime/mxcat/test/daemon.lock"),
        }
    }

    fn test_daemon_state(tag: &str, engine: Arc<dyn EngineHandler>) -> Arc<DaemonState> {
        let paths = test_profile_paths(tag);
        Arc::new(DaemonState {
            config: DaemonConfig::new(paths).expect("config"),
            engine,
            store: Arc::new(EmptyTestStore),
            registry: Arc::new(Mutex::new(JobRegistry::new())),
            activity: Arc::new(IdleTimer::new(Duration::from_secs(60))),
            connection_counter: AtomicU64::new(1),
            active_connections: AtomicU64::new(0),
            idle_gate: Mutex::new(()),
            shutdown: Shutdown::new(),
            bound_account: None,
        })
    }

    struct EmptyTestStore;

    impl StateStore for EmptyTestStore {
        fn load_credentials(&self) -> Result<Option<crate::store::StoredCredentials>, StoreError> {
            Ok(None)
        }

        fn save_credentials(
            &self,
            _credentials: &crate::store::StoredCredentials,
        ) -> Result<(), StoreError> {
            Ok(())
        }

        fn delete_credentials(&self) -> Result<(), StoreError> {
            Ok(())
        }

        fn load_approvals(&self) -> Result<crate::store::ApprovalState, StoreError> {
            Ok(crate::store::ApprovalState::empty())
        }

        fn save_approvals(
            &self,
            _approvals: &crate::store::ApprovalState,
        ) -> Result<(), StoreError> {
            Ok(())
        }

        fn load_service_policies(&self) -> Result<crate::store::ServicePolicyState, StoreError> {
            Ok(crate::store::ServicePolicyState::empty())
        }

        fn save_service_policy(
            &self,
            _record: &crate::store::ServicePolicyRecord,
        ) -> Result<(), StoreError> {
            Ok(())
        }
    }

    struct StopTestEngine;

    impl EngineHandler for StopTestEngine {
        fn handle_command<'a>(
            &'a self,
            _ctx: &'a EngineContext,
            _command: EngineCommand,
        ) -> EngineFuture<'a, Result<IpcResult, IpcError>> {
            Box::pin(async { Err(IpcError::invalid_request("unused")) })
        }

        fn start_job<'a>(
            &'a self,
            _ctx: &'a EngineContext,
            _job: JobContext,
            _spec: JobSpec,
            _cancel: CancellationToken,
            _events: JobEventSender,
        ) -> EngineFuture<'a, Result<(), IpcError>> {
            Box::pin(async { Ok(()) })
        }
    }

    struct PendingTestEngine;

    impl EngineHandler for PendingTestEngine {
        fn handle_command<'a>(
            &'a self,
            _ctx: &'a EngineContext,
            _command: EngineCommand,
        ) -> EngineFuture<'a, Result<IpcResult, IpcError>> {
            Box::pin(async { Err(IpcError::invalid_request("unused")) })
        }

        fn start_job<'a>(
            &'a self,
            _ctx: &'a EngineContext,
            _job: JobContext,
            _spec: JobSpec,
            cancel: CancellationToken,
            _events: JobEventSender,
        ) -> EngineFuture<'a, Result<(), IpcError>> {
            Box::pin(async move {
                cancel.cancelled().await;
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn undelivered_listener_start_is_cancelled_on_connection_disconnect() {
        let state = test_daemon_state("undelivered-listener", Arc::new(PendingTestEngine));
        let handler = DaemonHandler {
            state: state.clone(),
        };
        let (event_tx, _event_rx) = mpsc::channel(4);
        let ctx = ConnectionContext {
            connection_id: 7,
            peer_uid: state.config.expected_uid,
            profile: "test".to_owned(),
            events: EventSink::new(event_tx),
            disconnect: CancellationToken::new(),
        };
        let frame = RequestFrame::new(
            crate::ipc::RequestId::generate(),
            IpcRequest::Listen {
                job: minimal_listen("pending"),
            },
        );
        let reply = handler.handle_request(&ctx, frame).await;
        assert!(matches!(
            reply.response,
            IpcResponse::Ok {
                result: IpcResult::JobAccepted { .. }
            }
        ));
        assert_eq!(state.registry().len(), 1);
        handler.on_disconnect(&ctx).await;
        assert!(
            state.registry().is_empty(),
            "listener must be cancelled when the client disconnects before JobAccepted delivery"
        );
    }

    #[tokio::test]
    async fn delivered_listener_survives_owner_disconnect() {
        let state = test_daemon_state("delivered-listener", Arc::new(PendingTestEngine));
        let handler = DaemonHandler {
            state: state.clone(),
        };
        let (event_tx, _event_rx) = mpsc::channel(4);
        let ctx = ConnectionContext {
            connection_id: 7,
            peer_uid: state.config.expected_uid,
            profile: "test".to_owned(),
            events: EventSink::new(event_tx),
            disconnect: CancellationToken::new(),
        };
        let frame = RequestFrame::new(
            crate::ipc::RequestId::generate(),
            IpcRequest::Listen {
                job: minimal_listen("delivered"),
            },
        );
        let reply = handler.handle_request(&ctx, frame).await;
        let response = reply.response;
        let job = match &response {
            IpcResponse::Ok {
                result: IpcResult::JobAccepted { job, .. },
            } => job.clone(),
            other => panic!("unexpected Listen reply: {other:?}"),
        };
        handler.response_delivered(&ctx, &response).await;
        handler.on_disconnect(&ctx).await;
        assert!(
            state.registry().status(Some(&job), 8).is_ok(),
            "delivered listener must remain active after owner disconnect"
        );
    }

    #[tokio::test]
    async fn daemon_stop_waits_for_local_job_completion_receiver() {
        let base = std::env::temp_dir().join(format!(
            "mxcat-daemon-stop-completion-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let paths = crate::store::ProfilePaths {
            profile: "test".to_owned(),
            config_path: base.join("config.toml"),
            state_root: base.join("state"),
            profile_state_dir: base.join("state/test"),
            runtime_base: base.join("runtime"),
            runtime_root: base.join("runtime/mxcat"),
            runtime_dir: base.join("runtime/mxcat/test"),
            socket_path: base.join("runtime/mxcat/test/daemon.sock"),
            lock_path: base.join("runtime/mxcat/test/daemon.lock"),
        };
        let engine: Arc<dyn EngineHandler> = Arc::new(StopTestEngine);
        let store: Arc<dyn StateStore> = Arc::new(EmptyTestStore);
        let state = Arc::new(DaemonState {
            config: DaemonConfig::new(paths).expect("config"),
            engine,
            store,
            registry: Arc::new(Mutex::new(JobRegistry::new())),
            activity: Arc::new(IdleTimer::new(Duration::from_secs(60))),
            connection_counter: AtomicU64::new(1),
            active_connections: AtomicU64::new(0),
            idle_gate: Mutex::new(()),
            shutdown: Shutdown::new(),
            bound_account: None,
        });
        let spec = LocalJobSpec::Listen(minimal_local_listen("foo"));
        let (job_id, _cancel) = state
            .registry()
            .insert_local_job(
                &spec,
                JobNamespace::Direct,
                7,
                BTreeMap::new(),
                LocalJobStatus::new(mxcat_core::SignalingMode::Direct),
            )
            .expect("insert local job");
        let (completion_tx, completion_rx) = oneshot::channel();
        state
            .registry()
            .set_local_completion(&job_id, completion_rx);
        let completion = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let _ = completion_tx.send(());
        });
        let handler = DaemonHandler {
            state: state.clone(),
        };
        let (event_tx, _event_rx) = mpsc::channel(4);
        let ctx = ConnectionContext {
            connection_id: 7,
            peer_uid: state.config.expected_uid,
            profile: "test".to_owned(),
            events: EventSink::new(event_tx),
            disconnect: CancellationToken::new(),
        };
        let frame = RequestFrame::new(
            crate::ipc::RequestId::generate(),
            IpcRequest::Stop {
                selector: StopSelectorWire::Job {
                    job: job_id.clone(),
                },
            },
        );
        let started = std::time::Instant::now();
        let reply = handler.handle_request(&ctx, frame).await;
        assert!(
            started.elapsed() >= Duration::from_millis(70),
            "Stop must wait for local job teardown completion"
        );
        assert!(completion.await.is_ok());
        match reply.response {
            IpcResponse::Ok {
                result: IpcResult::Stopped { job },
            } => assert_eq!(job, job_id),
            other => panic!("unexpected stop response: {other:?}"),
        }
    }

    #[test]
    fn ready_event_redacts_owner_local_bind_for_observer_subscribers() {
        let mut registry = JobRegistry::new();
        let (owner_tx, mut owner_rx) = mpsc::channel(4);
        let (observer_tx, mut observer_rx) = mpsc::channel(4);
        let mut subscribers = BTreeMap::new();
        subscribers.insert(7, EventSink::new(owner_tx));
        subscribers.insert(8, EventSink::new(observer_tx));
        let spec = LocalJobSpec::Listen(minimal_local_listen("foo"));
        let (job_id, _cancel) = registry
            .insert_local_job(
                &spec,
                JobNamespace::Direct,
                7,
                subscribers,
                LocalJobStatus::new(mxcat_core::SignalingMode::Direct),
            )
            .expect("insert local job");
        registry.mark_ready(
            &job_id,
            Some("127.0.0.1:4444".into()),
            Some("peer".into()),
            Some("direct".into()),
        );
        match owner_rx.try_recv().expect("owner ready event") {
            IpcEvent::Ready { local, .. } => {
                assert_eq!(local.as_deref(), Some("127.0.0.1:4444"));
            }
            other => panic!("unexpected owner event: {other:?}"),
        }
        match observer_rx.try_recv().expect("observer ready event") {
            IpcEvent::Ready { local, peer, .. } => {
                assert_eq!(local, None);
                assert_eq!(peer.as_deref(), Some("peer"));
            }
            other => panic!("unexpected observer event: {other:?}"),
        }
    }

    #[test]
    fn observer_status_hides_address_bearing_fields_only() {
        let mut registry = JobRegistry::new();
        let mut status = LocalJobStatus::new(mxcat_core::SignalingMode::Direct);
        status.signaling_endpoint = Some("127.0.0.1:19000".into());
        status.signaling_port = Some(19000);
        status.signal_interface = Some("eth0".into());
        status.ice_interface = Some("eth1".into());
        status.selected_pair_local_type = Some("host".into());
        status.selected_pair_remote_type = Some("host".into());
        status.selected_pair_local_interface = Some("eth1".into());
        status.selected_pair_local_address = Some("10.0.0.1:5000".into());
        status.selected_pair_remote_address = Some("10.0.0.2:6000".into());
        status.effective_tcp_bind = Some("127.0.0.1:8080".into());
        status.sessions = 2;
        status.accepted = 3;
        status.denied = 1;
        status.open_requests = 4;
        status.target_dials = 5;
        status.last_error_code = Some("NO_RESPONSE".into());
        let spec = LocalJobSpec::Listen(minimal_local_listen("foo"));
        let (job_id, _cancel) = registry
            .insert_local_job(&spec, JobNamespace::Direct, 7, BTreeMap::new(), status)
            .expect("insert local job");
        registry.update_observed_candidate(
            &job_id,
            ObservedCandidateInfo {
                candidate_type: "host".into(),
                address: Some("10.0.0.1".into()),
                port: Some(5000),
                protocol: Some("udp".into()),
            },
        );
        let owner = registry.status(None, 7).expect("owner status").remove(0);
        let observer = registry.status(None, 8).expect("observer status").remove(0);

        assert_eq!(owner.signaling_endpoint.as_deref(), Some("127.0.0.1:19000"));
        assert_eq!(
            owner.selected_pair_local_address.as_deref(),
            Some("10.0.0.1:5000")
        );
        assert_eq!(
            owner.selected_pair_remote_address.as_deref(),
            Some("10.0.0.2:6000")
        );
        assert_eq!(owner.effective_tcp_bind.as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(
            owner.observed_candidates[0].address.as_deref(),
            Some("10.0.0.1")
        );

        assert_eq!(observer.signaling_endpoint, None);
        assert_eq!(observer.selected_pair_local_address, None);
        assert_eq!(observer.selected_pair_remote_address, None);
        assert_eq!(observer.effective_tcp_bind, None);
        assert_eq!(observer.observed_candidates.len(), 1);
        assert_eq!(observer.observed_candidates[0].candidate_type, "host");
        assert_eq!(observer.observed_candidates[0].address, None);
        assert_eq!(observer.observed_candidates[0].port, None);
        assert_eq!(observer.observed_candidates[0].protocol, None);

        assert_eq!(observer.backend.as_deref(), Some("direct"));
        assert_eq!(observer.principal_kind.as_deref(), Some("local"));
        assert_eq!(observer.signaling_port, Some(19000));
        assert_eq!(observer.signal_interface.as_deref(), Some("eth0"));
        assert_eq!(observer.ice_interfaces, vec!["eth1".to_owned()]);
        assert_eq!(observer.selected_pair_local_type.as_deref(), Some("host"));
        assert_eq!(observer.selected_pair_remote_type.as_deref(), Some("host"));
        assert_eq!(
            observer.selected_pair_local_interface.as_deref(),
            Some("eth1")
        );
        assert_eq!(observer.sessions, Some(2));
        assert_eq!(observer.accepted, Some(3));
        assert_eq!(observer.denied, Some(1));
        assert_eq!(observer.open_requests, Some(4));
        assert_eq!(observer.target_dials, Some(5));
        assert_eq!(observer.last_error_code.as_deref(), Some("NO_RESPONSE"));
    }

    #[test]
    fn lan_warning_is_owner_only_and_requires_owner_ack() {
        let mut registry = JobRegistry::new();
        let (owner_tx, mut owner_rx) = mpsc::channel(4);
        let (observer_tx, mut observer_rx) = mpsc::channel(4);
        let mut subscribers = BTreeMap::new();
        subscribers.insert(7, EventSink::new(owner_tx));
        subscribers.insert(8, EventSink::new(observer_tx));
        let spec = JobSpec::Connect(ConnectRequest {
            name: "lan".into(),
            bind: Some("192.168.50.10:8080".into()),
            interface: None,
            port: None,
            allow_from: vec!["192.168.50.21/32".into()],
            device: None,
            wait_ms: 0,
            discovery_timeout_ms: 300,
            ice: crate::ipc::IcePolicyWire {
                no_stun: true,
                turn: crate::ipc::TurnModeWire::Off,
                relay_only: false,
                ..crate::ipc::IcePolicyWire::default()
            },
        });
        let (job_id, _cancel) = registry
            .insert_job(&spec, 7, subscribers)
            .expect("insert connect job");
        let mut ack = registry
            .prepare_lan_warning(
                &job_id,
                "192.168.50.10:8080 (allowed sources: 192.168.50.21/32)",
                "LAN sharing warning: test effective bind 192.168.50.10:8080",
            )
            .expect("prepare warning");
        match owner_rx.try_recv().expect("owner warning event") {
            IpcEvent::LanWarning {
                job,
                effective_bind,
                warning,
            } => {
                assert_eq!(job, job_id);
                assert!(effective_bind.contains("192.168.50.10:8080"));
                assert!(warning.contains("LAN sharing warning"));
            }
            other => panic!("unexpected owner event: {other:?}"),
        }
        assert!(
            observer_rx.try_recv().is_err(),
            "observer connection must not receive the owner-only LAN warning"
        );
        assert!(
            registry.ack_lan_warning(&job_id, 8).is_err(),
            "non-owner acknowledgement must be rejected"
        );
        assert!(
            matches!(
                ack.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ),
            "warning must stay pending until owner acknowledgement"
        );
        registry
            .ack_lan_warning(&job_id, 7)
            .expect("owner acknowledgement");
        assert!(ack.try_recv().is_ok(), "owner acknowledgement must resolve");
    }

    #[test]
    fn subscriber_survives_stats_backpressure_and_receives_later_events() {
        let mut registry = JobRegistry::new();
        let (owner_tx, mut owner_rx) = mpsc::channel(4);
        let mut subscribers = BTreeMap::new();
        subscribers.insert(7, EventSink::new(owner_tx));
        let spec = LocalJobSpec::Listen(minimal_local_listen("backpressure"));
        let (job_id, _cancel) = registry
            .insert_local_job(
                &spec,
                JobNamespace::Direct,
                7,
                subscribers,
                LocalJobStatus::new(mxcat_core::SignalingMode::Direct),
            )
            .expect("insert local job");
        for count in 0..16 {
            registry.update_stats(&job_id, count, u64::from(count), u64::from(count));
        }
        for _ in 0..4 {
            assert!(matches!(
                owner_rx.try_recv().unwrap(),
                IpcEvent::Stats { .. }
            ));
        }
        assert!(
            owner_rx.try_recv().is_err(),
            "backpressure stats are dropped"
        );
        registry.set_state(&job_id, "active");
        assert!(registry.remove_job(&job_id, "done", None));
        assert!(matches!(
            owner_rx.try_recv().unwrap(),
            IpcEvent::JobState { state, .. } if state == "active"
        ));
        assert!(matches!(
            owner_rx.try_recv().unwrap(),
            IpcEvent::JobEnded { status, .. } if status == "done"
        ));
    }

    fn minimal_connect(name: &str) -> JobSpec {
        JobSpec::Connect(ConnectRequest {
            name: name.into(),
            bind: None,
            interface: None,
            port: None,
            allow_from: Vec::new(),
            device: None,
            wait_ms: 0,
            discovery_timeout_ms: 0,
            ice: crate::ipc::IcePolicyWire {
                no_stun: true,
                turn: crate::ipc::TurnModeWire::Off,
                relay_only: false,
                ..crate::ipc::IcePolicyWire::default()
            },
        })
    }

    #[test]
    fn shutdown_closes_admission_and_cancels_existing_jobs() {
        let mut registry = JobRegistry::new();
        let (job_id, cancel) = registry
            .insert_job(&minimal_connect("existing"), 7, BTreeMap::new())
            .expect("insert existing job");
        let stopped = registry.shutdown();
        assert_eq!(stopped, vec![job_id]);
        assert!(cancel.is_cancelled());
        assert!(registry.is_empty());

        let error = registry
            .insert_job(&minimal_connect("late"), 8, BTreeMap::new())
            .expect_err("closed registry must reject inserts");
        assert_eq!(error.code, "DAEMON_FAILURE");
        let spec = LocalJobSpec::Listen(minimal_local_listen("late-local"));
        let error = registry
            .insert_local_job(
                &spec,
                JobNamespace::Direct,
                8,
                BTreeMap::new(),
                LocalJobStatus::new(mxcat_core::SignalingMode::Direct),
            )
            .expect_err("closed registry must reject local inserts");
        assert_eq!(error.code, "DAEMON_FAILURE");
        assert!(registry.is_empty());
    }

    #[test]
    fn disconnect_cleans_subscribers_across_jobs_without_removing_listeners() {
        let mut registry = JobRegistry::new();
        let (owner_tx, _owner_rx) = mpsc::channel(4);
        let (observer_tx, _observer_rx) = mpsc::channel(4);
        let mut subscribers = BTreeMap::new();
        subscribers.insert(7, EventSink::new(owner_tx));
        let listener_spec = LocalJobSpec::Listen(minimal_local_listen("survivor"));
        let (listener_id, _listener_cancel) = registry
            .insert_local_job(
                &listener_spec,
                JobNamespace::Direct,
                7,
                subscribers,
                LocalJobStatus::new(mxcat_core::SignalingMode::Direct),
            )
            .expect("insert listener");
        registry
            .attach(&listener_id, 8, EventSink::new(observer_tx))
            .expect("attach observer");

        let (connect_tx, _connect_rx) = mpsc::channel(4);
        let mut connect_subscribers = BTreeMap::new();
        connect_subscribers.insert(8, EventSink::new(connect_tx));
        let (connect_id, connect_cancel) = registry
            .insert_job(&minimal_connect("connect"), 8, connect_subscribers)
            .expect("insert connect job");

        let cancelled = registry.cancel_for_connection(8);
        assert_eq!(cancelled, vec![connect_id.clone()]);
        assert!(connect_cancel.is_cancelled());
        assert!(!registry.jobs.contains_key(&connect_id));
        assert!(registry.jobs.contains_key(&listener_id));
        assert!(!registry.jobs[&listener_id].subscribers.contains_key(&8));
        assert!(registry.jobs[&listener_id].subscribers.contains_key(&7));

        let cancelled = registry.cancel_for_connection(7);
        assert!(cancelled.is_empty());
        assert!(registry.jobs.contains_key(&listener_id));
        assert!(registry.jobs[&listener_id].subscribers.is_empty());
    }

    #[test]
    fn critical_events_use_priority_and_fail_when_undeliverable() {
        let mut registry = JobRegistry::new();
        let (owner_tx, _owner_rx) = mpsc::channel(1);
        let (critical_tx, mut critical_rx) = mpsc::channel(4);
        let mut subscribers = BTreeMap::new();
        subscribers.insert(7, EventSink::new_with_critical(owner_tx, critical_tx));
        let spec = LocalJobSpec::Listen(minimal_local_listen("critical"));
        let (job_id, _cancel) = registry
            .insert_local_job(
                &spec,
                JobNamespace::Direct,
                7,
                subscribers,
                LocalJobStatus::new(mxcat_core::SignalingMode::Direct),
            )
            .expect("insert local job");
        registry.update_stats(&job_id, 1, 1, 1);
        registry.totp_challenge(&job_id, "svc", "nonce", 1_000);
        assert!(matches!(
            critical_rx.try_recv().unwrap(),
            IpcEvent::TotpChallenge { nonce, .. } if nonce == "nonce"
        ));
        assert!(registry.remove_job(&job_id, "done", None));
        assert!(matches!(
            critical_rx.try_recv().unwrap(),
            IpcEvent::JobEnded { status, .. } if status == "done"
        ));

        let mut registry = JobRegistry::new();
        let (owner_tx, _owner_rx) = mpsc::channel(1);
        let mut subscribers = BTreeMap::new();
        subscribers.insert(7, EventSink::new(owner_tx));
        let spec = LocalJobSpec::Listen(minimal_local_listen("fail-challenge"));
        let (job_id, cancel) = registry
            .insert_local_job(
                &spec,
                JobNamespace::Direct,
                7,
                subscribers,
                LocalJobStatus::new(mxcat_core::SignalingMode::Direct),
            )
            .expect("insert local job");
        registry.update_stats(&job_id, 1, 1, 1);
        registry.totp_challenge(&job_id, "svc", "nonce", 1_000);
        assert!(!registry.jobs.contains_key(&job_id));
        assert!(cancel.is_cancelled());
    }

    #[test]
    fn disconnect_prunes_subscribers_from_surviving_listener_jobs() {
        let mut registry = JobRegistry::new();
        let (tx7, _rx7) = mpsc::channel(4);
        let (tx8, _rx8) = mpsc::channel(4);
        let mut first_subscribers = BTreeMap::new();
        first_subscribers.insert(7, EventSink::new(tx7.clone()));
        first_subscribers.insert(8, EventSink::new(tx8.clone()));
        let first_spec = LocalJobSpec::Listen(minimal_local_listen("owned"));
        let (first_id, _first_cancel) = registry
            .insert_local_job(
                &first_spec,
                JobNamespace::Direct,
                7,
                first_subscribers,
                LocalJobStatus::new(mxcat_core::SignalingMode::Direct),
            )
            .expect("insert owned listener");
        let mut second_subscribers = BTreeMap::new();
        second_subscribers.insert(8, EventSink::new(tx8));
        second_subscribers.insert(7, EventSink::new(tx7));
        let second_spec = LocalJobSpec::Listen(minimal_local_listen("observed"));
        let (second_id, _second_cancel) = registry
            .insert_local_job(
                &second_spec,
                JobNamespace::Direct,
                8,
                second_subscribers,
                LocalJobStatus::new(mxcat_core::SignalingMode::Direct),
            )
            .expect("insert observed listener");

        assert!(registry.cancel_for_connection(7).is_empty());
        assert!(registry.jobs.contains_key(&first_id));
        assert!(registry.jobs.contains_key(&second_id));
        assert!(!registry.jobs[&first_id].subscribers.contains_key(&7));
        assert!(registry.jobs[&first_id].subscribers.contains_key(&8));
        assert!(!registry.jobs[&second_id].subscribers.contains_key(&7));
        assert!(registry.jobs[&second_id].subscribers.contains_key(&8));
    }
}
