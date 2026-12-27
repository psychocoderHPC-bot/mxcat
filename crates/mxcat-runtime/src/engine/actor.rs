// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Engine actor: owns the deterministic core `SessionMachine`, job bindings,
//! session drivers and signaling event dispatch.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mxcat_core::{
    self as core, AuthorizedSession, BindSpec, CancelReason, ChallengeHandle, ChallengeId,
    Command as CoreMachineCommand, Completion, CompletionPayload, ConnectSpec, Effect,
    Event as CoreEvent, Generation as CoreGeneration, Input, JobId as CoreJobId, ListenSpec,
    Mode as CoreMode, SessionId as CoreSessionId, SessionMachine, StopTarget, Tick, TimerTick,
    TotpCode, TotpConnectionId, TotpConsumedStep, TotpRecheckFailure, TotpRecheckOutcome,
    TotpResponse, TotpResponseOutcome,
};
use mxcat_protocol::sdp::SdpReassembler;
use mxcat_protocol::{
    EnrollmentKind, EnrollmentMessage, IceBatchState, Message, MessageKind, PeerRole, TimestampMs,
};
use mxcat_tcp::{
    ConnectorListener, ConnectorOptions, ConnectorSession, DaemonQueueBudget, EffectiveBind,
    ListenerSession, ListenerTargetPin, OsInterfaceLookup, OsTargetResolver, PinnedTarget,
    SessionConfig, StreamConfig, bind_tcp_listener, prepare_bind,
};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::approval::{self, ApprovalGate};
use super::backend::{
    DirectoryDevice, InboundEnrollment, InboundEvent, InboundProtocol, SharedBackend,
    TurnCredentialsLease,
};
use super::backend::{
    VerificationCancelKind, VerificationFailureKind, VerificationOutcome, VerificationSnapshot,
    VerificationStatus,
};
use super::control::{ControlMessage, validate_binding};
use super::rtc::{
    ManagedTurnProvider, RTC_MAX_DATA_PAYLOAD_BYTES, RtcPeer, RtcRole, RtcSessionRequest,
    RtcStreamTransport, SharedRtcBackend, StreamByteStats,
};
use super::state::{
    AuthState, EnrollmentReplayCheckResult, PendingApproval, VerificationTrustSnapshot,
};
use super::verify::{VerificationDecision, run_verification_driver};
use super::{EngineError, TotpClockMonitor, ipc_error_from_core_code, proto};
use crate::clock::{MonotonicInstant, SuspendAwareClock, sleep_until_monotonic};
use crate::daemon::{EngineContext, JobContext, JobEventSender, JobRole, JobSpec};
use crate::ipc::{
    DiscoveryOffer as IpcDiscoveryOffer, IpcError, IpcResult, MAX_DISCOVERY_TIMEOUT_MS,
    MAX_PENDING_DISCOVERIES, ObservedCandidateInfo,
};
use crate::store::{
    ApprovalState, AuditDecision, AuditLog, DeviceTrustRecord, SecretText, StateStore,
};
use crate::totp::{
    self, FactorVerification, ListenerTotpResolution, TOTP_AUTH_METHOD, TotpRuntimeError,
};

/// Core commands delivered from non-job engine commands.
#[derive(Debug, Clone)]
pub enum CoreCommand {
    /// Tear down all sessions and attempts for a revoked peer device.
    Revoke(core::DeviceId),
}

/// Maximum attempts to obtain a fresh directory snapshot for one inbound
/// enrollment decision when trust state changes during the fetch.
const MAX_ENROLLMENT_DECISION_FETCH_ATTEMPTS: u8 = 3;

/// Maximum retained verification generation entries. Active entries are never
/// evicted; retired entries are pruned whenever the flow ends.
const MAX_VERIFICATION_GENERATIONS: usize = 1024;

/// Maximum retained tombstones for verification generations that already
/// triggered a trust revocation.
const MAX_REVOKED_VERIFICATION_TOMBSTONES: usize = 1024;

/// Maximum retained retirement records used to fail closed on late terminal
/// verification failures after cancellation, finish or connection close.
const MAX_RETIRED_VERIFICATIONS: usize = 1024;

/// Messages delivered to the engine actor.
pub enum ActorMsg {
    StartJob {
        ctx: EngineContext,
        job: JobContext,
        spec: JobSpec,
        cancel: CancellationToken,
        events: JobEventSender,
        reply: oneshot::Sender<Result<(), IpcError>>,
        /// Signalled when start resolution completes (listener inserted or
        /// start rejected/failed), independent of the job lifetime reply.
        start_ack: oneshot::Sender<()>,
    },
    JobCancelled {
        daemon_job_id: String,
    },
    /// Stop a job and acknowledge only after the actor has torn down its
    /// listener/attempt/session state.
    StopJobWait {
        daemon_job_id: String,
        reply: oneshot::Sender<()>,
    },
    CoreCommand {
        command: CoreCommand,
        reply: oneshot::Sender<Result<(), EngineError>>,
    },
    Logout {
        reply: oneshot::Sender<()>,
    },
    Discover {
        connection_id: u64,
        service: Option<String>,
        timeout_ms: u64,
        reply: oneshot::Sender<Result<IpcResult, EngineError>>,
    },
    Inbound(InboundEvent),
    InboundFailed(String),
    /// A backend that previously exposed a live session has disappeared.
    BackendLost(String),
    ApprovalPersistenceFailed {
        detail: String,
    },
    EnrollmentDecision {
        inbound: InboundEnrollment,
        devices: Result<Vec<DirectoryDevice>, String>,
        trust_epoch: u64,
        attempts: u8,
    },
    Session(SessionMsg),
    GrantSendFailed {
        session_id: CoreSessionId,
        generation: CoreGeneration,
    },
    ReserveSendFailed {
        attempt_id: core::AttemptId,
        detail: String,
    },
    VerificationStarted {
        connection_id: u64,
        device: String,
        expected_key_fingerprint: String,
        trust_snapshot: VerificationTrustSnapshot,
        snapshot: VerificationSnapshot,
        cancel: CancellationToken,
        decisions_tx: mpsc::UnboundedSender<VerificationDecision>,
        decisions_rx: mpsc::UnboundedReceiver<VerificationDecision>,
        timeout_ms: u64,
        reply: oneshot::Sender<Result<(), EngineError>>,
    },
    VerificationUpdate {
        connection_id: u64,
        generation: u64,
        device: String,
        outcome: VerificationOutcome,
    },
    VerificationQuery {
        connection_id: u64,
        device: String,
        reply: oneshot::Sender<Result<VerificationView, EngineError>>,
    },
    VerificationRespond {
        connection_id: u64,
        device: String,
        confirm: bool,
        reply: oneshot::Sender<Result<VerificationView, EngineError>>,
    },
    VerificationCancel {
        connection_id: u64,
        device: String,
        reply: oneshot::Sender<Result<(), EngineError>>,
    },
    VerificationFinish {
        connection_id: u64,
    },
    VerificationRevoke {
        connection_id: u64,
        device: String,
        reply: oneshot::Sender<Result<(), EngineError>>,
    },
    ConnectionClosed {
        connection_id: u64,
    },
    TotpRespond {
        connection_id: u64,
        job: String,
        nonce: String,
        code: SecretText,
        reply: oneshot::Sender<Result<(), EngineError>>,
    },
    TotpPolicyChanged {
        services: Vec<core::ServiceName>,
        reply: oneshot::Sender<()>,
    },
    ConnectorPrepareFailed {
        session_id: CoreSessionId,
        error: IpcError,
    },
    ServiceActive {
        service: core::ServiceName,
        reply: oneshot::Sender<bool>,
    },
    Tick,
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// Session driver events delivered back to the actor.
pub enum SessionMsg {
    NegotiationFailed {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        detail: String,
    },
    NoIcePath {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        detail: String,
    },
    Connected {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        path: String,
        dtls_bound: bool,
    },
    Hello {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        method: String,
        dtls_bound: bool,
    },
    Ready {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        path: String,
    },
    Ping {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        nonce: String,
    },
    Pong {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        nonce: String,
    },
    AuthResponse {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        challenge: String,
        code: TotpCode,
    },
    TotpChallenge {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        challenge: String,
        remaining_ms: u64,
    },
    AuthDenied {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        challenge: String,
    },
    ControlClosed {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        explicit: bool,
    },
    TcpStarted {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        local_addr: Option<std::net::SocketAddr>,
    },
    TcpStopped {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        reason: String,
    },
    Stats {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        streams: u32,
        bytes_in: u64,
        bytes_out: u64,
    },
    /// Initial Matrix TURN lease deadlines for refresh scheduling.
    TurnScheduled {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        refresh_at_ms: u64,
        expires_at_ms: u64,
    },
    /// Result of a TURN refresh; `None` deadlines stop further scheduling.
    TurnRefreshed {
        session_id: CoreSessionId,
        generation: CoreGeneration,
        refresh_at_ms: Option<u64>,
        expires_at_ms: Option<u64>,
    },
}

/// Commands delivered from the actor to one session driver.
pub enum SessionCmd {
    ListenerReady {
        max_streams: u32,
        initial_receive_credit: u32,
        auth: AuthorizedSession,
        bind: EffectiveBind,
        pin: PinnedTarget,
        peer_ip: IpAddr,
        config: SessionConfig,
        expiry: Option<Arc<dyn mxcat_tcp::SessionExpiry>>,
        daemon_budget: Arc<DaemonQueueBudget>,
    },
    SendPing {
        nonce: String,
    },
    SendPong {
        nonce: String,
    },
    RemoteAnswer {
        sdp: String,
        expected_fingerprint: mxcat_rtc::DtlsFingerprint,
    },
    RemoteCandidates {
        candidates: Vec<mxcat_rtc::RemoteCandidate>,
    },
    ConnectorReady {
        auth: AuthorizedSession,
        listener: ConnectorListener,
        config: SessionConfig,
        daemon_budget: Arc<DaemonQueueBudget>,
    },
    /// Send one TOTP AUTH_CHALLENGE over the control channel.
    TotpChallenge {
        challenge: String,
        remaining_ms: u64,
    },
    /// Send one TOTP AUTH_RESPONSE over the control channel.
    TotpResponse {
        challenge: String,
        code: TotpCode,
    },
    /// Send one generic AUTH_DENIED over the control channel.
    TotpDenied {
        challenge: String,
    },
    /// Refresh Matrix TURN credentials before future allocations.
    RefreshTurn {
        now_ms: u64,
    },
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionRoleKind {
    Listener,
    Connector,
}

enum JobSpecParse {
    Listen(ListenSpec),
    Connect(ConnectSpec),
}

#[derive(Clone)]
struct TotpPendingRuntime {
    service: core::ServiceName,
    challenge_id: ChallengeId,
    connection_id: TotpConnectionId,
    deadline_ms: u64,
}

struct ConnectorPrompt {
    connection_id: u64,
    job_id: String,
    session_id: CoreSessionId,
    generation: CoreGeneration,
    challenge: String,
    expires_ms: u64,
}

enum SendFailure {
    Grant {
        session_id: CoreSessionId,
        generation: CoreGeneration,
    },
    Reserve(core::AttemptId),
}

struct JobEntry {
    name: String,
    role: JobRole,
    events: JobEventSender,
    cancel: CancellationToken,
    completion: Option<oneshot::Sender<Result<(), IpcError>>>,
    core_job_id: Option<CoreJobId>,
    cancel_requested: bool,
    network_consent: bool,
    owner_connection_id: u64,
    totp_stdin: bool,
}

struct ListenerService {
    daemon_job_id: String,
    generation: CoreGeneration,
    spec: ListenSpec,
    pin: ListenerTargetPin,
    bind: EffectiveBind,
    network_consent: bool,
}

struct AttemptInfo {
    request_id: core::RequestId,
    daemon_job_id: String,
    service: core::ServiceName,
    selected_device: Option<core::DeviceId>,
    spec: ConnectSpec,
    network_consent: bool,
    totp_stdin: bool,
}

struct GrantParams {
    handshake_timeout: Duration,
    heartbeat: Duration,
    lease_timeout: Duration,
    authorization_method: core::AuthorizationMethod,
}

struct SessionEntry {
    generation: CoreGeneration,
    cancel: CancellationToken,
    pending_totp_denial: Arc<Mutex<Option<String>>>,
    service: core::ServiceName,
    peer: core::DeviceId,
    peer_fingerprint: String,
    daemon_job_id: String,
    role: SessionRoleKind,
    totp_protected: bool,
    attempt_id: Option<core::AttemptId>,
    cmd_tx: Option<mpsc::Sender<SessionCmd>>,
    bind: Option<EffectiveBind>,
    pin: Option<PinnedTarget>,
    handshake_timeout: Duration,
    connect_bind: Option<BindSpec>,
    allowed_sources: Vec<core::SourcePrefix>,
    offered_port: Option<u16>,
    path: Option<String>,
    tcp_started: bool,
    stats: (u32, u64, u64),
    reassembler: Option<SdpReassembler>,
    ice_batch: Option<IceBatchState>,
    pending_remote_candidates: Vec<mxcat_rtc::RemoteCandidate>,
    turn_refresh_at_ms: Option<u64>,
    turn_expires_at_ms: Option<u64>,
    turn_refresh_pending: bool,
    lease_expiry: Option<Arc<LeaseDeadlineGuard>>,
}

impl SessionEntry {
    /// Cancel the session driver and ask it to close through its command
    /// channel when there is room. The token is the non-dropping signal used
    /// by drivers so teardown works even when the bounded command queue is
    /// full.
    fn cancel_driver(&self) {
        self.cancel.cancel();
        if let Some(tx) = &self.cmd_tx {
            let _ = tx.try_send(SessionCmd::Close);
        }
    }
}

struct PendingDiscovery {
    connection_id: u64,
    service: Option<core::ServiceName>,
    offers: BTreeMap<(String, String), IpcDiscoveryOffer>,
    reply: oneshot::Sender<Result<IpcResult, EngineError>>,
    deadline: Tick,
}

struct ConnectorInit {
    session_id: CoreSessionId,
    generation: CoreGeneration,
    service: core::ServiceName,
    attempt_id: core::AttemptId,
    ice: core::IcePolicy,
    network_consent: bool,
    events: JobEventSender,
    handshake_timeout: Duration,
    heartbeat: Duration,
    lease_timeout: Duration,
    peer_device: String,
    authorization_method: core::AuthorizationMethod,
}

struct ListenerInit {
    session_id: CoreSessionId,
    generation: CoreGeneration,
    service: core::ServiceName,
    peer: String,
    attempt_id: core::AttemptId,
    offer_sdp: String,
    expected_fingerprint: mxcat_rtc::DtlsFingerprint,
    handshake_timeout: Duration,
    ice: core::IcePolicy,
    network_consent: bool,
    events: JobEventSender,
    pending_totp_denial: Arc<Mutex<Option<String>>>,
}

fn record_pending_totp_denial(slot: &Mutex<Option<String>>, challenge: &str) {
    *slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(challenge.to_owned());
}

fn take_pending_totp_denial(slot: &Mutex<Option<String>>) -> Option<String> {
    slot.lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
}

/// Lock-free suspend-aware deadline guard shared with TCP session tasks.
struct LeaseDeadlineGuard {
    clock: Arc<dyn SuspendAwareClock>,
    deadline_ms: AtomicU64,
}

impl LeaseDeadlineGuard {
    fn new(clock: Arc<dyn SuspendAwareClock>, deadline_ms: u64) -> Self {
        Self {
            clock,
            deadline_ms: AtomicU64::new(deadline_ms),
        }
    }

    fn refresh(&self, deadline_ms: u64) {
        self.deadline_ms.fetch_max(deadline_ms, Ordering::AcqRel);
    }
}

impl mxcat_tcp::SessionExpiry for LeaseDeadlineGuard {
    fn is_expired(&self) -> bool {
        self.clock.now_millis() >= self.deadline_ms.load(Ordering::Acquire)
    }
}

fn duration_millis_saturating(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Queryable state of one active verification flow.
#[derive(Debug, Clone)]
pub struct VerificationView {
    /// Current observed outcome.
    pub outcome: VerificationOutcome,
    /// Target key fingerprint captured when the flow started.
    pub expected_key_fingerprint: String,
    /// Trust/reset baseline captured when the flow started.
    pub trust_snapshot: VerificationTrustSnapshot,
}

fn verification_outcome_revokes(outcome: &VerificationOutcome) -> bool {
    match outcome {
        VerificationOutcome::Failed(failure) => matches!(
            failure.kind,
            VerificationFailureKind::Mismatch | VerificationFailureKind::Denied
        ),
        VerificationOutcome::Snapshot(snapshot) => matches!(
            &snapshot.status,
            VerificationStatus::Cancelled {
                kind: VerificationCancelKind::Mismatch | VerificationCancelKind::Denied,
                ..
            }
        ),
    }
}

fn verification_outcome_terminal(outcome: &VerificationOutcome) -> bool {
    match outcome {
        VerificationOutcome::Failed(_) => true,
        VerificationOutcome::Snapshot(snapshot) => matches!(
            &snapshot.status,
            VerificationStatus::Done
                | VerificationStatus::Cancelled { .. }
                | VerificationStatus::TimedOut
        ),
    }
}

/// Engine actor owning mutable core/job/session state.
struct ActiveVerification {
    device: String,
    generation: u64,
    expected_key_fingerprint: String,
    trust_snapshot: VerificationTrustSnapshot,
    revocation_triggered: bool,
    revocation_error: Option<EngineError>,
    outcome: VerificationOutcome,
    decisions: mpsc::UnboundedSender<VerificationDecision>,
    cancel: CancellationToken,
    driver: tokio::task::JoinHandle<()>,
}

/// Terminal update still owed by a driver whose client connection closed.
struct PendingVerificationTerminal {
    generation: u64,
    device: String,
    revocation_triggered: bool,
}

/// Retained metadata for a verification flow that ended before its driver's
/// terminal update was processed. A late terminal failure still revokes trust
/// unless the device was re-approved or trust changed after retirement.
#[derive(Clone)]
struct RetiredVerification {
    device: String,
    trust_epoch: u64,
    trust: Option<DeviceTrustRecord>,
    approved: bool,
    inserted_seq: u64,
}

/// Tombstone for a verification generation that already triggered revocation.
#[derive(Clone)]
struct RevokedVerification {
    device: String,
    inserted_seq: u64,
}

pub struct Actor {
    backend: SharedBackend,
    rtc: SharedRtcBackend,
    auth: Arc<Mutex<AuthState>>,
    approval_gate: Arc<ApprovalGate>,
    shutdown: CancellationToken,
    tx: mpsc::Sender<ActorMsg>,
    clock: Arc<dyn mxcat_matrix::Clock>,
    monotonic_clock: Arc<dyn SuspendAwareClock>,
    monotonic_origin_ms: u64,
    store: Arc<Mutex<Option<Arc<dyn StateStore>>>>,
    enrollment_decision_fetches: Arc<AtomicU64>,
    enrollment_decision_processed: Arc<AtomicU64>,
    enrollment_events_processed: Arc<AtomicU64>,
    sync_controls_processed: Arc<AtomicU64>,
    protocol_events_processed: Arc<AtomicU64>,
    heartbeat_pongs_processed: Arc<AtomicU64>,
    last_tick_ms: u64,
    machine: SessionMachine,
    jobs: BTreeMap<String, JobEntry>,
    job_by_name: BTreeMap<String, String>,
    listeners: BTreeMap<core::ServiceName, ListenerService>,
    attempts: BTreeMap<core::AttemptId, AttemptInfo>,
    attempt_failures: BTreeMap<core::AttemptId, EngineError>,
    sessions: BTreeMap<CoreSessionId, SessionEntry>,
    reserve_info: BTreeMap<String, (core::Port, CoreMode)>,
    grant_params: BTreeMap<CoreSessionId, GrantParams>,
    pending_discoveries: BTreeMap<String, PendingDiscovery>,
    job_stop_waiters: BTreeMap<String, Vec<oneshot::Sender<()>>>,
    verifications: BTreeMap<u64, ActiveVerification>,
    verification_generations: BTreeMap<u64, u64>,
    pending_verification_terminals: BTreeMap<u64, PendingVerificationTerminal>,
    retired_verifications: BTreeMap<(u64, u64), RetiredVerification>,
    revoked_verification_generations: BTreeMap<(u64, u64), RevokedVerification>,
    verification_tombstone_seq: u64,
    next_verification_generation: u64,
    totp: Arc<Mutex<Option<Arc<totp::TotpService>>>>,
    totp_authorizers: BTreeMap<core::ServiceName, core::TotpAuthorizer>,
    totp_pending: BTreeMap<CoreSessionId, TotpPendingRuntime>,
    connector_prompts: BTreeMap<String, ConnectorPrompt>,
    connector_prompt_by_session: BTreeMap<CoreSessionId, String>,
    totp_connector_responded: BTreeSet<CoreSessionId>,
    totp_clock_monitor: Arc<TotpClockMonitor>,
    totp_policy_lock: Arc<Mutex<()>>,
    daemon_queue_budget: Arc<DaemonQueueBudget>,
}

fn totp_policy_record(service: &str) -> crate::store::ServicePolicyRecord {
    crate::store::ServicePolicyRecord {
        schema_version: crate::store::STATE_SCHEMA_VERSION,
        service: service.to_owned(),
        required_method: TOTP_AUTH_METHOD.to_owned(),
        require_verified_device: true,
    }
}

fn session_config() -> SessionConfig {
    SessionConfig {
        stream: StreamConfig {
            max_data_payload: RTC_MAX_DATA_PAYLOAD_BYTES,
            ..StreamConfig::default()
        },
        open_deadline: Duration::from_secs(5),
        monitor_interval: Duration::from_millis(20),
    }
}

fn log_inbound_protocol_drop(message: &Message, peer_device: &str, reason: &str) {
    tracing::debug!(
        kind = message.kind.as_str(),
        peer_device = %peer_device,
        service = ?message.service.as_ref().map(|value| value.as_str()),
        session = ?message.session.as_ref().map(|value| value.as_str()),
        attempt = ?message.attempt.as_ref().map(|value| value.as_str()),
        instance = ?message.instance.as_ref().map(|value| value.as_str()),
        reason = %reason,
        "dropped inbound protocol message"
    );
}

fn log_inbound_protocol_outcome(message: &Message, peer_device: &str, outcome: &str) {
    tracing::debug!(
        kind = message.kind.as_str(),
        peer_device = %peer_device,
        service = ?message.service.as_ref().map(|value| value.as_str()),
        session = ?message.session.as_ref().map(|value| value.as_str()),
        attempt = ?message.attempt.as_ref().map(|value| value.as_str()),
        instance = ?message.instance.as_ref().map(|value| value.as_str()),
        outcome = %outcome,
        "inbound protocol message"
    );
}

struct DriverLifecycle {
    session_id: CoreSessionId,
    generation: CoreGeneration,
    role: &'static str,
}

impl Drop for DriverLifecycle {
    fn drop(&mut self) {
        tracing::debug!(
            session_id = %self.session_id,
            generation = self.generation.get(),
            role = self.role,
            "session driver closed"
        );
    }
}

impl Actor {
    /// Create an actor from engine backend handles.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        backend: SharedBackend,
        rtc: SharedRtcBackend,
        auth: Arc<Mutex<AuthState>>,
        approval_gate: Arc<ApprovalGate>,
        shutdown: CancellationToken,
        tx: mpsc::Sender<ActorMsg>,
        clock: Arc<dyn mxcat_matrix::Clock>,
        monotonic_clock: Arc<dyn SuspendAwareClock>,
        store: Arc<Mutex<Option<Arc<dyn StateStore>>>>,
        machine: SessionMachine,
        enrollment_decision_fetches: Arc<AtomicU64>,
        enrollment_decision_processed: Arc<AtomicU64>,
        enrollment_events_processed: Arc<AtomicU64>,
        sync_controls_processed: Arc<AtomicU64>,
        protocol_events_processed: Arc<AtomicU64>,
        heartbeat_pongs_processed: Arc<AtomicU64>,
        totp: Arc<Mutex<Option<Arc<totp::TotpService>>>>,
        totp_clock_monitor: Arc<TotpClockMonitor>,
        totp_policy_lock: Arc<Mutex<()>>,
        daemon_queue_budget: Arc<DaemonQueueBudget>,
    ) -> Self {
        let monotonic_origin_ms = monotonic_clock.now_millis();
        Self {
            backend,
            rtc,
            auth,
            approval_gate,
            shutdown,
            tx,
            clock,
            monotonic_clock,
            monotonic_origin_ms,
            store,
            enrollment_decision_fetches,
            enrollment_decision_processed,
            enrollment_events_processed,
            sync_controls_processed,
            protocol_events_processed,
            heartbeat_pongs_processed,
            last_tick_ms: 0,
            machine,
            jobs: BTreeMap::new(),
            job_by_name: BTreeMap::new(),
            listeners: BTreeMap::new(),
            attempts: BTreeMap::new(),
            attempt_failures: BTreeMap::new(),
            sessions: BTreeMap::new(),
            reserve_info: BTreeMap::new(),
            grant_params: BTreeMap::new(),
            pending_discoveries: BTreeMap::new(),
            job_stop_waiters: BTreeMap::new(),
            verifications: BTreeMap::new(),
            verification_generations: BTreeMap::new(),
            pending_verification_terminals: BTreeMap::new(),
            retired_verifications: BTreeMap::new(),
            revoked_verification_generations: BTreeMap::new(),
            verification_tombstone_seq: 0,
            next_verification_generation: 0,
            totp,
            totp_authorizers: BTreeMap::new(),
            totp_pending: BTreeMap::new(),
            connector_prompts: BTreeMap::new(),
            connector_prompt_by_session: BTreeMap::new(),
            totp_connector_responded: BTreeSet::new(),
            totp_clock_monitor,
            totp_policy_lock,
            daemon_queue_budget,
        }
    }

    fn now_tick(&mut self) -> Tick {
        let millis = self
            .monotonic_clock
            .now_millis()
            .saturating_sub(self.monotonic_origin_ms);
        let monotonic = millis.max(self.last_tick_ms);
        self.last_tick_ms = monotonic;
        Tick::from_millis(monotonic)
    }

    /// Run until shutdown.
    pub async fn run(mut self, mut rx: mpsc::Receiver<ActorMsg>) {
        let driver =
            spawn_inbound_driver(self.backend.clone(), self.shutdown.clone(), self.tx.clone());
        let mut interval = tokio::time::interval(Duration::from_millis(20));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = self.shutdown.cancelled() => {
                    self.cleanup_all();
                    break;
                }
                _ = interval.tick() => {
                    self.on_tick();
                }
                message = rx.recv() => {
                    let Some(message) = message else { break; };
                    if let ActorMsg::Shutdown { reply } = message {
                        self.cleanup_all();
                        let _ = reply.send(());
                        self.shutdown.cancel();
                        break;
                    }
                    self.handle_message(message).await;
                }
            }
        }
        self.shutdown.cancel();
        if !driver.is_finished() {
            let _ = tokio::time::timeout(Duration::from_secs(1), driver).await;
        }
    }

    async fn handle_message(&mut self, message: ActorMsg) {
        if !matches!(&message, ActorMsg::Tick | ActorMsg::Shutdown { .. }) {
            self.expire_overdue_before_dispatch();
        }
        match message {
            ActorMsg::StartJob {
                ctx,
                job,
                spec,
                cancel,
                events,
                reply,
                start_ack,
            } => {
                self.handle_start_job(ctx, job, spec, cancel, events, reply);
                let _ = start_ack.send(());
            }
            ActorMsg::JobCancelled { daemon_job_id } => self.handle_job_cancelled(&daemon_job_id),
            ActorMsg::StopJobWait {
                daemon_job_id,
                reply,
            } => {
                self.handle_job_cancelled(&daemon_job_id);
                if self.jobs.contains_key(&daemon_job_id) {
                    self.job_stop_waiters
                        .entry(daemon_job_id)
                        .or_default()
                        .push(reply);
                } else {
                    let _ = reply.send(());
                }
            }
            ActorMsg::CoreCommand { command, reply } => {
                let result = self.handle_core_command(command);
                let _ = reply.send(result);
            }
            ActorMsg::Logout { reply } => {
                self.cleanup_all();
                let _ = reply.send(());
            }
            ActorMsg::Discover {
                connection_id,
                service,
                timeout_ms,
                reply,
            } => self.handle_discover(connection_id, service, timeout_ms, reply),
            ActorMsg::Inbound(event) => match event {
                InboundEvent::Protocol(event) => {
                    self.handle_inbound_protocol(event);
                    self.protocol_events_processed
                        .fetch_add(1, Ordering::SeqCst);
                }
                InboundEvent::Enrollment(event) => {
                    self.handle_inbound_enrollment(event).await;
                    self.enrollment_events_processed
                        .fetch_add(1, Ordering::SeqCst);
                }
                InboundEvent::Sync(control) => {
                    self.handle_sync_control(control).await;
                    self.sync_controls_processed.fetch_add(1, Ordering::SeqCst);
                }
            },
            ActorMsg::InboundFailed(detail) => {
                tracing::debug!(%detail, "signaling transport failed");
                self.apply_input(Input::Event(CoreEvent::SyncFailed), None);
            }
            ActorMsg::BackendLost(detail) => {
                tracing::debug!(%detail, "backend session lost; cleaning up active work");
                self.cleanup_all();
            }
            ActorMsg::ApprovalPersistenceFailed { detail } => {
                tracing::error!(%detail, "approval persistence failed; stopping admissions");
                self.apply_input(Input::Event(CoreEvent::SyncFailed), None);
            }
            ActorMsg::EnrollmentDecision {
                inbound,
                devices,
                trust_epoch,
                attempts,
            } => {
                self.handle_inbound_enrollment_decision(inbound, devices, trust_epoch, attempts)
                    .await;
                self.enrollment_decision_processed
                    .fetch_add(1, Ordering::SeqCst);
            }
            ActorMsg::Session(message) => self.handle_session_message(message),
            ActorMsg::GrantSendFailed {
                session_id,
                generation,
            } => {
                self.apply_input(
                    Input::Event(CoreEvent::NegotiationFailed {
                        session_id,
                        generation,
                    }),
                    None,
                );
            }
            ActorMsg::ReserveSendFailed { attempt_id, detail } => {
                self.fail_attempt(attempt_id, EngineError::Network(detail));
            }
            ActorMsg::VerificationStarted {
                connection_id,
                device,
                expected_key_fingerprint,
                trust_snapshot,
                snapshot,
                cancel,
                decisions_tx,
                decisions_rx,
                timeout_ms,
                reply,
            } => self.handle_verification_started(
                connection_id,
                device,
                expected_key_fingerprint,
                trust_snapshot,
                snapshot,
                cancel,
                decisions_tx,
                decisions_rx,
                timeout_ms,
                reply,
            ),
            ActorMsg::VerificationUpdate {
                connection_id,
                generation,
                device,
                outcome,
            } => {
                self.handle_verification_update(connection_id, generation, device, outcome)
                    .await;
            }
            ActorMsg::VerificationQuery {
                connection_id,
                device,
                reply,
            } => {
                let result = match self.verifications.get(&connection_id) {
                    None => Err(EngineError::NotFound(
                        "no active verification request for this connection".into(),
                    )),
                    Some(entry) if entry.device != device => Err(EngineError::InvalidRequest(
                        "device does not match the active verification request".into(),
                    )),
                    Some(entry) => Ok(VerificationView {
                        outcome: entry.outcome.clone(),
                        expected_key_fingerprint: entry.expected_key_fingerprint.clone(),
                        trust_snapshot: entry.trust_snapshot,
                    }),
                };
                let _ = reply.send(result);
            }
            ActorMsg::VerificationRespond {
                connection_id,
                device,
                confirm,
                reply,
            } => self.handle_verification_respond(connection_id, device, confirm, reply),
            ActorMsg::VerificationCancel {
                connection_id,
                device,
                reply,
            } => {
                let result = self.handle_verification_cancel(connection_id, device);
                let _ = reply.send(result);
            }
            ActorMsg::VerificationFinish { connection_id } => {
                self.handle_verification_finish(connection_id);
            }
            ActorMsg::VerificationRevoke {
                connection_id,
                device,
                reply,
            } => {
                let result = self
                    .handle_verification_revoke(connection_id, &device)
                    .await;
                let _ = reply.send(result);
            }
            ActorMsg::ConnectionClosed { connection_id } => {
                let pending_discoveries: Vec<String> = self
                    .pending_discoveries
                    .iter()
                    .filter(|(_, pending)| pending.connection_id == connection_id)
                    .map(|(request_id, _)| request_id.clone())
                    .collect();
                for request_id in pending_discoveries {
                    if let Some(pending) = self.pending_discoveries.remove(&request_id) {
                        let _ = pending.reply.send(Err(EngineError::Daemon(
                            "client connection closed while discovery was pending".into(),
                        )));
                    }
                }
                self.handle_connection_closed_verification(connection_id);
                let stale: Vec<String> = self
                    .connector_prompts
                    .iter()
                    .filter(|(_, prompt)| prompt.connection_id == connection_id)
                    .map(|(nonce, _)| nonce.clone())
                    .collect();
                for nonce in stale {
                    if let Some(prompt) = self.connector_prompts.remove(&nonce) {
                        self.remove_connector_prompt_index(&prompt.session_id, &nonce);
                        self.fail_connector_session(
                            prompt.session_id,
                            prompt.generation,
                            EngineError::AuthDenied("TOTP prompt input connection closed".into()),
                        );
                    }
                }
            }
            ActorMsg::TotpRespond {
                connection_id,
                job,
                nonce,
                code,
                reply,
            } => self.handle_totp_respond(connection_id, &job, &nonce, &code, reply),
            ActorMsg::TotpPolicyChanged { services, reply } => {
                self.handle_totp_policy_changed(services);
                let _ = reply.send(());
            }
            ActorMsg::ConnectorPrepareFailed { session_id, error } => {
                if let Some(entry) = self.sessions.remove(&session_id) {
                    entry.cancel_driver();
                    self.finish_job(&entry.daemon_job_id, Err(error));
                }
            }
            ActorMsg::ServiceActive { service, reply } => {
                let active = self.listeners.contains_key(&service)
                    || self.sessions.values().any(|entry| entry.service == service);
                let _ = reply.send(active);
            }
            ActorMsg::Tick => self.on_tick(),
            ActorMsg::Shutdown { .. } => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_verification_started(
        &mut self,
        connection_id: u64,
        device: String,
        expected_key_fingerprint: String,
        trust_snapshot: VerificationTrustSnapshot,
        snapshot: VerificationSnapshot,
        cancel: CancellationToken,
        decisions_tx: mpsc::UnboundedSender<VerificationDecision>,
        decisions_rx: mpsc::UnboundedReceiver<VerificationDecision>,
        timeout_ms: u64,
        reply: oneshot::Sender<Result<(), EngineError>>,
    ) {
        self.next_verification_generation = self.next_verification_generation.wrapping_add(1);
        if self.next_verification_generation == 0 {
            self.next_verification_generation = 1;
        }
        let generation = self.next_verification_generation;
        // A newer verification for this device supersedes any terminal update
        // still owed by a closed earlier verification connection; a delayed
        // stale mismatch/denial must not revoke the fresh verification.
        self.pending_verification_terminals
            .retain(|_, pending| pending.device != device);
        self.pending_verification_terminals.remove(&connection_id);
        // Likewise, a fresh verification supersedes stale retirement records
        // for this device or connection.
        self.retired_verifications
            .retain(|(id, _), retired| *id != connection_id && retired.device != device);
        // Replacing an active flow intentionally supersedes its generation
        // without retaining retirement metadata: stale updates for the old
        // flow must remain ignored (#197).
        if let Some(old) = self.take_connection_verification(connection_id) {
            self.retire_verification(old);
        }
        let backend = self.backend.clone();
        let tx = self.tx.clone();
        let driver = tokio::spawn(run_verification_driver(
            backend,
            tx,
            connection_id,
            generation,
            snapshot.clone(),
            decisions_rx,
            cancel.clone(),
            timeout_ms,
            self.monotonic_clock.clone(),
        ));
        let entry = ActiveVerification {
            device,
            generation,
            expected_key_fingerprint,
            trust_snapshot,
            revocation_triggered: false,
            revocation_error: None,
            outcome: VerificationOutcome::Snapshot(snapshot),
            decisions: decisions_tx,
            cancel,
            driver,
        };
        self.verifications.insert(connection_id, entry);
        self.verification_generations
            .insert(connection_id, generation);
        while self.verification_generations.len() > MAX_VERIFICATION_GENERATIONS {
            let Some(oldest_retired) = self
                .verification_generations
                .keys()
                .find(|id| !self.verifications.contains_key(id))
                .copied()
            else {
                break;
            };
            self.verification_generations.remove(&oldest_retired);
        }
        let _ = reply.send(Ok(()));
    }

    fn take_connection_verification(&mut self, connection_id: u64) -> Option<ActiveVerification> {
        self.verification_generations.remove(&connection_id);
        self.verifications.remove(&connection_id)
    }

    fn retire_connection_verification(&mut self, connection_id: u64) {
        if let Some(entry) = self.take_connection_verification(connection_id) {
            self.remember_retired_verification(connection_id, &entry);
            self.retire_verification(entry);
        }
    }

    fn next_verification_tombstone_seq(&mut self) -> u64 {
        self.verification_tombstone_seq = self.verification_tombstone_seq.wrapping_add(1);
        if self.verification_tombstone_seq == 0 {
            self.verification_tombstone_seq = 1;
        }
        self.verification_tombstone_seq
    }

    fn remember_retired_verification(&mut self, connection_id: u64, entry: &ActiveVerification) {
        let (trust_epoch, trust, approved) = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            (
                auth.trust_epoch,
                auth.device_trust.get(&entry.device).cloned(),
                auth.approvals
                    .approved_devices
                    .iter()
                    .any(|device| device.device_id == entry.device),
            )
        };
        let inserted_seq = self.next_verification_tombstone_seq();
        self.retired_verifications.insert(
            (connection_id, entry.generation),
            RetiredVerification {
                device: entry.device.clone(),
                trust_epoch,
                trust,
                approved,
                inserted_seq,
            },
        );
        while self.retired_verifications.len() > MAX_RETIRED_VERIFICATIONS {
            let Some(oldest) = self
                .retired_verifications
                .iter()
                .min_by_key(|(_, retired)| retired.inserted_seq)
                .map(|(key, _)| *key)
            else {
                break;
            };
            self.retired_verifications.remove(&oldest);
        }
    }

    fn retired_verification_trust_unchanged(&self, retired: &RetiredVerification) -> bool {
        let auth = self.auth.lock().expect("auth mutex poisoned");
        auth.trust_epoch == retired.trust_epoch
            && auth.device_trust.get(&retired.device) == retired.trust.as_ref()
            && auth
                .approvals
                .approved_devices
                .iter()
                .any(|device| device.device_id == retired.device)
                == retired.approved
    }

    fn record_revoked_verification_generation(
        &mut self,
        connection_id: u64,
        generation: u64,
        device: &str,
    ) {
        let key = (connection_id, generation);
        if self
            .revoked_verification_generations
            .get(&key)
            .map(|tombstone| tombstone.device.as_str())
            != Some(device)
        {
            let inserted_seq = self.next_verification_tombstone_seq();
            self.revoked_verification_generations.insert(
                key,
                RevokedVerification {
                    device: device.to_owned(),
                    inserted_seq,
                },
            );
        }
        while self.revoked_verification_generations.len() > MAX_REVOKED_VERIFICATION_TOMBSTONES {
            let Some(oldest) = self
                .revoked_verification_generations
                .iter()
                .min_by_key(|(_, tombstone)| tombstone.inserted_seq)
                .map(|(key, _)| *key)
            else {
                break;
            };
            self.revoked_verification_generations.remove(&oldest);
        }
    }

    fn retire_verification(&self, entry: ActiveVerification) {
        let ActiveVerification { cancel, driver, .. } = entry;
        cancel.cancel();
        tokio::spawn(async move {
            let _ = driver.await;
        });
    }

    fn handle_verification_finish(&mut self, connection_id: u64) {
        if let Some(entry) = self.take_connection_verification(connection_id) {
            self.retire_verification(entry);
        }
        self.verification_generations.remove(&connection_id);
    }

    fn handle_verification_cancel(
        &mut self,
        connection_id: u64,
        device: String,
    ) -> Result<(), EngineError> {
        let cancel_action = match self.verifications.get(&connection_id) {
            None => 0u8,
            Some(entry) if entry.device != device => 1,
            Some(_) => 2,
        };
        match cancel_action {
            0 => {
                self.verification_generations.remove(&connection_id);
                Ok(())
            }
            1 => Err(EngineError::InvalidRequest(
                "device does not match the active verification request".into(),
            )),
            _ => {
                self.retire_connection_verification(connection_id);
                Ok(())
            }
        }
    }

    fn handle_connection_closed_verification(&mut self, connection_id: u64) {
        if let Some(entry) = self.take_connection_verification(connection_id) {
            self.pending_verification_terminals.insert(
                connection_id,
                PendingVerificationTerminal {
                    generation: entry.generation,
                    device: entry.device.clone(),
                    revocation_triggered: entry.revocation_triggered,
                },
            );
            self.remember_retired_verification(connection_id, &entry);
            self.retire_verification(entry);
        }
        self.verification_generations.remove(&connection_id);
        while self.pending_verification_terminals.len() > 1024 {
            let Some(oldest) = self.pending_verification_terminals.keys().next().copied() else {
                break;
            };
            self.pending_verification_terminals.remove(&oldest);
        }
    }

    async fn handle_retired_verification_update(&mut self, connection_id: u64, generation: u64) {
        let Some(retired) = self
            .retired_verifications
            .get(&(connection_id, generation))
            .cloned()
        else {
            return;
        };
        if !self.retired_verification_trust_unchanged(&retired) {
            return;
        }
        if self
            .revoked_verification_generations
            .contains_key(&(connection_id, generation))
        {
            return;
        }
        let target_device = retired.device;
        self.record_revoked_verification_generation(connection_id, generation, &target_device);
        if let Err(error) = self.revoke_after_failed_verification(&target_device).await {
            tracing::error!(
                %error,
                device = %target_device,
                "failed to revoke after retired terminal SAS verification failure"
            );
        }
    }

    async fn handle_verification_update(
        &mut self,
        connection_id: u64,
        generation: u64,
        device: String,
        outcome: VerificationOutcome,
    ) {
        let revokes = verification_outcome_revokes(&outcome);
        let terminal = verification_outcome_terminal(&outcome);
        let map_matches =
            self.verification_generations.get(&connection_id).copied() == Some(generation);
        let active_matches = self
            .verifications
            .get(&connection_id)
            .is_some_and(|entry| entry.generation == generation);
        if !map_matches && !active_matches {
            let already_revoked;
            let target_device =
                if let Some(pending) = self.pending_verification_terminals.get(&connection_id) {
                    if pending.generation != generation || pending.device != device || !terminal {
                        return;
                    }
                    already_revoked = pending.revocation_triggered;
                    let target = pending.device.clone();
                    self.pending_verification_terminals.remove(&connection_id);
                    target
                } else {
                    if !revokes
                        || !self
                            .retired_verifications
                            .get(&(connection_id, generation))
                            .is_some_and(|retired| retired.device == device)
                    {
                        return;
                    }
                    self.handle_retired_verification_update(connection_id, generation)
                        .await;
                    return;
                };
            if !revokes || already_revoked {
                return;
            }
            if let Some(retired) = self.retired_verifications.get(&(connection_id, generation)) {
                if !self.retired_verification_trust_unchanged(retired) {
                    return;
                }
                if self
                    .revoked_verification_generations
                    .contains_key(&(connection_id, generation))
                {
                    return;
                }
                self.record_revoked_verification_generation(
                    connection_id,
                    generation,
                    &target_device,
                );
            }
            let result = self.revoke_after_failed_verification(&target_device).await;
            if let Err(error) = result {
                tracing::error!(
                    %error,
                    device = %target_device,
                    "failed to revoke after terminal SAS verification failure"
                );
            }
            return;
        }
        let mut already_revoked = self
            .revoked_verification_generations
            .contains_key(&(connection_id, generation));
        let target_device = if let Some(entry) = self.verifications.get_mut(&connection_id) {
            if entry.generation != generation || entry.device != device {
                return;
            }
            entry.outcome = outcome;
            if revokes {
                already_revoked |= entry.revocation_triggered;
                entry.revocation_triggered = true;
            }
            entry.device.clone()
        } else {
            if !self
                .retired_verifications
                .get(&(connection_id, generation))
                .is_none_or(|retired| retired.device == device)
            {
                return;
            }
            device
        };
        if revokes && !already_revoked {
            self.record_revoked_verification_generation(connection_id, generation, &target_device);
            let result = self.revoke_after_failed_verification(&target_device).await;
            match result {
                Ok(()) => {}
                Err(error) => {
                    tracing::error!(
                        %error,
                        device = %target_device,
                        "failed to revoke after terminal SAS verification failure"
                    );
                    if let Some(entry) = self.verifications.get_mut(&connection_id)
                        && entry.generation == generation
                    {
                        entry.revocation_error = Some(error);
                    }
                }
            }
        }
    }

    async fn handle_verification_revoke(
        &mut self,
        connection_id: u64,
        device: &str,
    ) -> Result<(), EngineError> {
        let entry_matches = self
            .verifications
            .get(&connection_id)
            .is_some_and(|entry| entry.device == device);
        if entry_matches {
            let (already_revoked, stored_error, generation) = {
                let entry = self
                    .verifications
                    .get(&connection_id)
                    .expect("matching verification entry disappeared");
                (
                    entry.revocation_triggered,
                    entry.revocation_error.clone(),
                    entry.generation,
                )
            };
            self.record_revoked_verification_generation(connection_id, generation, device);
            if already_revoked {
                return match stored_error {
                    Some(error) => Err(error),
                    None => Ok(()),
                };
            }
            if let Some(entry) = self.verifications.get_mut(&connection_id) {
                entry.revocation_triggered = true;
            }
            let result = self.revoke_after_failed_verification(device).await;
            if let Err(error) = &result
                && let Some(entry) = self.verifications.get_mut(&connection_id)
            {
                entry.revocation_error = Some(error.clone());
            }
            return result;
        }
        self.revoke_after_failed_verification(device).await
    }

    /// Remove local trust, persist the Reset, stop admissions on persistence
    /// failure, and always revoke core sessions for every affected device.
    async fn revoke_after_failed_verification(&mut self, device: &str) -> Result<(), EngineError> {
        let now = proto::now_ms();
        let operation = self.approval_gate.lock_raw().await;
        let (approvals, audit, trust_update, outcome) = {
            let mut auth = self.auth.lock().expect("auth mutex poisoned");
            let affected = BTreeSet::from([device.to_owned()]);
            let outcome = auth.apply_trust_change(&affected, now);
            let trust_update = if auth.take_device_trust_dirty() {
                Some(auth.device_trust_snapshot())
            } else {
                None
            };
            (
                auth.approvals.clone(),
                auth.audit_log.clone(),
                trust_update,
                outcome,
            )
        };
        let store = self.store_handle();
        let mut failure: Option<EngineError> = None;
        if outcome.approvals_changed
            && let Err(error) =
                approval::persist_approvals(&self.approval_gate, store.as_deref(), &approvals)
            && failure.is_none()
        {
            failure = Some(error);
        }
        if outcome.audit_changed
            && let Err(error) =
                approval::persist_audit(&self.approval_gate, store.as_deref(), &audit)
            && failure.is_none()
        {
            failure = Some(error);
        }
        if let Some(trust) = &trust_update
            && let Err(error) =
                approval::persist_device_trust(&self.approval_gate, store.as_deref(), trust)
            && failure.is_none()
        {
            failure = Some(error);
        }
        if let Err(error) = approval::sync_approvals(
            &self.approval_gate,
            &self.backend,
            store.as_deref(),
            &approvals,
        )
        .await
            && failure.is_none()
        {
            failure = Some(error);
        }
        drop(operation);
        for revoked in outcome.revoked_devices {
            if let Ok(core_device) = core::DeviceId::new(&revoked)
                && let Err(error) = self.handle_core_command(CoreCommand::Revoke(core_device))
            {
                tracing::error!(%error, device = %revoked, "failed to revoke core sessions");
            }
        }
        if let Some(error) = failure {
            self.stop_admissions_for_approval_failure(&error);
            Err(error)
        } else {
            Ok(())
        }
    }

    fn handle_verification_respond(
        &mut self,
        connection_id: u64,
        device: String,
        confirm: bool,
        reply: oneshot::Sender<Result<VerificationView, EngineError>>,
    ) {
        let Some(entry) = self.verifications.get(&connection_id) else {
            let _ = reply.send(Err(EngineError::NotFound(
                "no active verification request for this connection".into(),
            )));
            return;
        };
        if entry.device != device {
            let _ = reply.send(Err(EngineError::InvalidRequest(
                "device does not match the active verification request".into(),
            )));
            return;
        }
        if confirm
            && !matches!(
                &entry.outcome,
                VerificationOutcome::Snapshot(VerificationSnapshot {
                    status: VerificationStatus::Prompt(_),
                    ..
                })
            )
        {
            let _ = reply.send(Err(EngineError::VerificationUnsupported(
                "SAS symbols are not ready for confirmation".into(),
            )));
            return;
        }
        let expected_key_fingerprint = entry.expected_key_fingerprint.clone();
        let trust_snapshot = entry.trust_snapshot;
        let (ack_tx, ack_rx) = oneshot::channel();
        if entry
            .decisions
            .send(VerificationDecision {
                confirm,
                ack: ack_tx,
            })
            .is_err()
        {
            let _ = reply.send(Err(EngineError::Daemon(
                "verification task is no longer running".into(),
            )));
            return;
        }
        tokio::spawn(async move {
            let outcome = ack_rx.await.unwrap_or_else(|_| {
                Err(EngineError::Daemon(
                    "verification task stopped before replying".into(),
                ))
            });
            let result = outcome.map(|outcome| VerificationView {
                outcome,
                expected_key_fingerprint,
                trust_snapshot,
            });
            let _ = reply.send(result);
        });
    }

    fn remove_connector_prompt_index(&mut self, session_id: &CoreSessionId, nonce: &str) {
        if self
            .connector_prompt_by_session
            .get(session_id)
            .is_some_and(|stored| stored == nonce)
        {
            self.connector_prompt_by_session.remove(session_id);
        }
    }

    fn remove_connector_prompt(&mut self, nonce: &str) {
        if let Some(prompt) = self.connector_prompts.remove(nonce) {
            self.remove_connector_prompt_index(&prompt.session_id, nonce);
        }
    }

    fn clear_connector_prompts_for_session(&mut self, session_id: &CoreSessionId) {
        if let Some(nonce) = self.connector_prompt_by_session.remove(session_id) {
            self.connector_prompts.remove(&nonce);
        }
        let stale: Vec<String> = self
            .connector_prompts
            .iter()
            .filter(|(_, prompt)| &prompt.session_id == session_id)
            .map(|(nonce, _)| nonce.clone())
            .collect();
        for nonce in stale {
            self.connector_prompts.remove(&nonce);
        }
    }

    fn teardown_session(
        &mut self,
        session_id: &CoreSessionId,
        send_close: bool,
    ) -> Option<SessionEntry> {
        self.clear_connector_prompts_for_session(session_id);
        self.totp_pending.remove(session_id);
        self.totp_connector_responded.remove(session_id);
        let entry = self.sessions.remove(session_id)?;
        if send_close {
            entry.cancel_driver();
        }
        if entry.totp_protected
            && let Some(authorizer) = self.totp_authorizers.get_mut(&entry.service)
        {
            authorizer.cancel(session_id);
        }
        if entry.role == SessionRoleKind::Listener {
            self.update_listener_stats_after_remove(&entry.daemon_job_id);
        }
        Some(entry)
    }

    fn fail_connector_session(
        &mut self,
        session_id: CoreSessionId,
        generation: CoreGeneration,
        error: EngineError,
    ) {
        self.clear_connector_prompts_for_session(&session_id);
        self.totp_pending.remove(&session_id);
        self.totp_connector_responded.remove(&session_id);
        let daemon_job_id = self
            .sessions
            .get(&session_id)
            .map(|entry| entry.daemon_job_id.clone());
        let state = self.machine.admission_state(&session_id);
        let event = if state == Some(core::AdmissionState::Active) {
            CoreEvent::TerminalFailure {
                session_id: session_id.clone(),
                generation,
            }
        } else {
            CoreEvent::NegotiationFailed {
                session_id: session_id.clone(),
                generation,
            }
        };
        self.apply_input(Input::Event(event), None);
        let _ = self.teardown_session(&session_id, true);
        if let Some(job_id) = daemon_job_id {
            self.finish_job(&job_id, Err(error.to_ipc_error()));
        }
    }

    fn deny_totp_session(
        &mut self,
        session_id: &CoreSessionId,
        generation: CoreGeneration,
        response_challenge: Option<String>,
        code: core::DenialCode,
        cancel_authorizer: bool,
    ) {
        let pending = self.totp_pending.remove(session_id);
        let service = pending
            .as_ref()
            .map(|pending| pending.service.clone())
            .or_else(|| {
                self.sessions
                    .get(session_id)
                    .map(|entry| entry.service.clone())
            });
        let core_challenge = self.machine.admission(session_id).and_then(|admission| {
            admission
                .challenge()
                .map(|handle| handle.challenge_id().clone())
        });
        let challenge_for_msg = response_challenge
            .or_else(|| {
                pending
                    .as_ref()
                    .map(|pending| pending.challenge_id.as_str().to_owned())
            })
            .or_else(|| {
                core_challenge
                    .as_ref()
                    .map(|challenge| challenge.as_str().to_owned())
            });
        if cancel_authorizer
            && let Some(service) = &service
            && let Some(authorizer) = self.totp_authorizers.get_mut(service)
        {
            authorizer.cancel(session_id);
        }
        if let Some(challenge) = challenge_for_msg
            && let Some(entry) = self.sessions.get(session_id)
        {
            // Keep the denial out-of-band as well: the bounded command queue
            // may be full (for example with ICE candidates), and the driver
            // must still send AUTH_DENIED before closing the peer after the
            // cancellation token fires.
            record_pending_totp_denial(&entry.pending_totp_denial, &challenge);
            if let Some(tx) = &entry.cmd_tx {
                let _ = tx.try_send(SessionCmd::TotpDenied { challenge });
            }
        }
        match self.machine.admission_state(session_id) {
            Some(core::AdmissionState::Authorizing) => {
                if let Some(challenge_id) = core_challenge {
                    self.apply_input(
                        Input::Completion(Completion::new(
                            session_id.clone(),
                            generation,
                            CompletionPayload::AuthorizationDecided {
                                challenge_id: Some(challenge_id),
                                decision: core::AuthorizerDecision::Denied(code),
                            },
                        )),
                        None,
                    );
                } else {
                    self.apply_input(
                        Input::Event(CoreEvent::NegotiationFailed {
                            session_id: session_id.clone(),
                            generation,
                        }),
                        None,
                    );
                }
            }
            Some(_) => {
                self.apply_input(
                    Input::Event(CoreEvent::TerminalFailure {
                        session_id: session_id.clone(),
                        generation,
                    }),
                    None,
                );
            }
            None => {}
        }
        self.clear_connector_prompts_for_session(session_id);
    }

    fn handle_totp_respond(
        &mut self,
        connection_id: u64,
        job: &str,
        nonce: &str,
        code: &SecretText,
        reply: oneshot::Sender<Result<(), EngineError>>,
    ) {
        if !totp::enabled() {
            let _ = reply.send(Err(EngineError::Totp(TotpRuntimeError::Unsupported)));
            return;
        }
        let Some(job_entry) = self.jobs.get(job) else {
            let _ = reply.send(Err(EngineError::NotFound("job not found".into())));
            return;
        };
        if job_entry.owner_connection_id != connection_id {
            let _ = reply.send(Err(EngineError::AuthDenied(
                "TOTP prompt response is not scoped to this job owner".into(),
            )));
            return;
        }
        let Some(prompt) = self.connector_prompts.get(nonce) else {
            let _ = reply.send(Err(EngineError::AuthDenied(
                "TOTP prompt is no longer pending".into(),
            )));
            return;
        };
        let prompt_job = prompt.job_id.clone();
        let session_id = prompt.session_id.clone();
        let generation = prompt.generation;
        let challenge = prompt.challenge.clone();
        let expires_ms = prompt.expires_ms;
        if prompt_job != job {
            let _ = reply.send(Err(EngineError::AuthDenied(
                "TOTP prompt does not belong to this job".into(),
            )));
            return;
        }
        let parsed = match TotpCode::parse(code.expose()) {
            Ok(code) => code,
            Err(_) => {
                let _ = reply.send(Err(EngineError::InvalidRequest("invalid TOTP code".into())));
                return;
            }
        };
        if self.monotonic_clock.now_millis() >= expires_ms {
            self.remove_connector_prompt(nonce);
            self.fail_connector_session(
                session_id,
                generation,
                EngineError::AuthDenied("TOTP authorization timed out".into()),
            );
            let _ = reply.send(Err(EngineError::AuthDenied("TOTP prompt expired".into())));
            return;
        }
        self.remove_connector_prompt(nonce);
        let sent = self
            .sessions
            .get(&session_id)
            .and_then(|entry| entry.cmd_tx.as_ref())
            .is_some_and(|tx| {
                tx.try_send(SessionCmd::TotpResponse {
                    challenge,
                    code: parsed,
                })
                .is_ok()
            });
        if !sent {
            self.fail_connector_session(
                session_id,
                generation,
                EngineError::AuthDenied("connector session is unavailable".into()),
            );
            let _ = reply.send(Err(EngineError::Daemon(
                "connector session is unavailable".into(),
            )));
            return;
        }
        self.totp_connector_responded.insert(session_id);
        let _ = reply.send(Ok(()));
    }

    fn listener_matches_totp_policy(&self, service: &core::ServiceName) -> bool {
        let Some(listener) = self.listeners.get(service) else {
            return true;
        };
        let required = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            auth.listener_required_method(service.as_str())
        };
        let Ok(required) = required else {
            return false;
        };
        match listener.spec.authorization_method() {
            core::AuthorizationMethod::DeviceV1 => required.as_deref() != Some(TOTP_AUTH_METHOD),
            core::AuthorizationMethod::TotpV1 => required.as_deref() == Some(TOTP_AUTH_METHOD),
            core::AuthorizationMethod::Unsupported(_) => false,
        }
    }

    fn stop_listener_for_policy_change(&mut self, service: &core::ServiceName) {
        let listener_job = self
            .listeners
            .remove(service)
            .map(|listener| listener.daemon_job_id);
        // Stop the core service so listener admissions and sessions close even
        // though the daemon-side listener entry is already gone.
        self.apply_input(
            Input::Command(CoreMachineCommand::Stop(StopTarget::Name(service.clone()))),
            None,
        );
        if let Some(job_id) = listener_job {
            self.finish_job(
                &job_id,
                Err(
                    EngineError::AuthDenied("TOTP policy changed; reconnect required".into())
                        .to_ipc_error(),
                ),
            );
        }
    }

    fn handle_totp_policy_changed(&mut self, services: Vec<core::ServiceName>) {
        let mut affected = Vec::new();
        for service in &services {
            if let Some(mut authorizer) = self.totp_authorizers.remove(service) {
                authorizer.invalidate_all();
            }
            if !self.listener_matches_totp_policy(service) {
                self.stop_listener_for_policy_change(service);
            }
            let sessions: Vec<(CoreSessionId, CoreGeneration, SessionRoleKind)> = self
                .sessions
                .iter()
                .filter(|(_, entry)| &entry.service == service)
                .map(|(session_id, entry)| (session_id.clone(), entry.generation, entry.role))
                .collect();
            for (session_id, generation, role) in sessions {
                affected.push((session_id, generation, role));
            }
        }
        for (session_id, generation, role) in affected {
            match role {
                SessionRoleKind::Connector => {
                    self.fail_connector_session(
                        session_id,
                        generation,
                        EngineError::AuthDenied("TOTP policy changed; reconnect required".into()),
                    );
                }
                SessionRoleKind::Listener => {
                    if self.machine.admission_state(&session_id)
                        == Some(core::AdmissionState::Authorizing)
                    {
                        let response_challenge = self
                            .totp_pending
                            .get(&session_id)
                            .map(|pending| pending.challenge_id.as_str().to_owned());
                        self.deny_totp_session(
                            &session_id,
                            generation,
                            response_challenge,
                            core::DenialCode::PolicyDenied,
                            true,
                        );
                    } else {
                        self.clear_connector_prompts_for_session(&session_id);
                        self.totp_pending.remove(&session_id);
                        self.apply_input(
                            Input::Event(CoreEvent::TerminalFailure {
                                session_id: session_id.clone(),
                                generation,
                            }),
                            None,
                        );
                        if let Some(entry) = self.sessions.remove(&session_id) {
                            entry.cancel_driver();
                            if entry.totp_protected
                                && let Some(authorizer) =
                                    self.totp_authorizers.get_mut(&entry.service)
                            {
                                authorizer.cancel(&session_id);
                            }
                        }
                    }
                }
            }
        }
    }

    fn handle_totp_auth_response(
        &mut self,
        session_id: CoreSessionId,
        generation: CoreGeneration,
        challenge: String,
        code: TotpCode,
    ) {
        // Serialize consume/recheck/grant against rotation, revoke, lock and
        // binding policy mutation. No await occurs while this lock is held.
        let policy_lock = self.totp_policy_lock.clone();
        let _policy_guard = policy_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = self.sessions.get(&session_id) else {
            return;
        };
        if entry.role != SessionRoleKind::Listener || entry.generation != generation {
            self.deny_totp_session(
                &session_id,
                generation,
                Some(challenge),
                core::DenialCode::PolicyDenied,
                false,
            );
            return;
        }
        if !totp::enabled() {
            self.deny_totp_session(
                &session_id,
                generation,
                Some(challenge),
                core::DenialCode::UnsupportedMethod,
                false,
            );
            return;
        }
        let Some(pending) = self.totp_pending.get(&session_id).cloned() else {
            self.deny_totp_session(
                &session_id,
                generation,
                Some(challenge),
                core::DenialCode::PolicyDenied,
                false,
            );
            return;
        };
        let Ok(challenge_id) = ChallengeId::new(&challenge) else {
            self.deny_totp_session(
                &session_id,
                generation,
                Some(challenge),
                core::DenialCode::PolicyDenied,
                true,
            );
            return;
        };
        let response = match TotpResponse::new(session_id.clone(), challenge_id.clone(), code) {
            Ok(response) => response,
            Err(_) => {
                self.deny_totp_session(
                    &session_id,
                    generation,
                    Some(challenge),
                    core::DenialCode::PolicyDenied,
                    true,
                );
                return;
            }
        };
        let Some(totp_service) = self.totp_service() else {
            self.deny_totp_session(
                &session_id,
                generation,
                Some(challenge),
                core::DenialCode::PolicyDenied,
                true,
            );
            return;
        };
        let session_ok = self
            .machine
            .admission(&session_id)
            .is_some_and(|admission| {
                admission.generation() == generation
                    && admission.service() == &pending.service
                    && admission.state() == core::AdmissionState::Authorizing
                    && admission
                        .challenge()
                        .is_some_and(|handle| handle.challenge_id() == &pending.challenge_id)
            });
        let connection_ok = self
            .sessions
            .get(&session_id)
            .is_some_and(|entry| entry.cmd_tx.is_some());
        let generation_ok = self
            .listeners
            .get(&pending.service)
            .is_some_and(|listener| listener.generation == generation);
        if !session_ok || !connection_ok || !generation_ok {
            self.deny_totp_session(
                &session_id,
                generation,
                Some(challenge),
                core::DenialCode::PolicyDenied,
                true,
            );
            return;
        }
        let wall_ms = self.clock.now_ms();
        let now_mono_ms = self.monotonic_clock.now_millis();
        self.totp_clock_monitor.observe(wall_ms, now_mono_ms);
        let now_unix_secs = wall_ms / 1000;
        let now_rate_secs = now_mono_ms / 1000;
        let now_tick = self.now_tick();
        let mono_now = core::lease::MonotonicMs::from_millis(now_tick.as_millis());
        let store = self.store.lock().ok().and_then(|slot| slot.clone());
        let mut verifier = RuntimeTotpVerifier {
            service: Arc::clone(&totp_service),
            now_unix_secs,
            now_rate_secs,
            now_mono_ms,
        };
        let mut recheck = RuntimeTotpRecheck {
            auth: Arc::clone(&self.auth),
            store,
            service: pending.service.clone(),
            totp: Arc::clone(&totp_service),
            session_ok,
            connection_ok,
            generation_ok,
            expected_generation: generation,
            now_mono_ms,
        };
        let outcome = match self.totp_authorizers.get_mut(&pending.service) {
            Some(authorizer) => {
                authorizer.respond(&response, mono_now, &mut verifier, &mut recheck)
            }
            None => {
                self.deny_totp_session(
                    &session_id,
                    generation,
                    Some(challenge),
                    core::DenialCode::PolicyDenied,
                    true,
                );
                return;
            }
        };
        match outcome {
            TotpResponseOutcome::Approved {
                challenge_id,
                consumed: _,
                capability,
            } => {
                self.totp_pending.remove(&session_id);
                self.apply_input(
                    Input::Completion(Completion::new(
                        session_id.clone(),
                        generation,
                        CompletionPayload::AuthorizationDecided {
                            challenge_id: Some(challenge_id),
                            decision: core::AuthorizerDecision::Granted(capability),
                        },
                    )),
                    None,
                );
                tracing::debug!(
                    session_id = %session_id,
                    service = %pending.service,
                    "TOTP authorization approved"
                );
            }
            TotpResponseOutcome::Retry {
                challenge_id: consumed,
                attempts_remaining,
                ..
            } => {
                let Ok(new_hex) = proto::random_hex_16() else {
                    self.deny_totp_session(
                        &session_id,
                        generation,
                        Some(challenge),
                        core::DenialCode::PolicyDenied,
                        true,
                    );
                    return;
                };
                let Ok(new_challenge) = ChallengeId::new(&new_hex) else {
                    self.deny_totp_session(
                        &session_id,
                        generation,
                        Some(challenge),
                        core::DenialCode::PolicyDenied,
                        true,
                    );
                    return;
                };
                let now_tick = self.now_tick();
                let mono_now = core::lease::MonotonicMs::from_millis(now_tick.as_millis());
                let prompt =
                    match self
                        .totp_authorizers
                        .get_mut(&pending.service)
                        .map(|authorizer| {
                            authorizer.issue_next_challenge(
                                &session_id,
                                new_challenge.clone(),
                                mono_now,
                            )
                        }) {
                        Some(Ok(prompt)) => prompt,
                        _ => {
                            self.deny_totp_session(
                                &session_id,
                                generation,
                                Some(challenge),
                                core::DenialCode::PolicyDenied,
                                true,
                            );
                            return;
                        }
                    };
                let remaining = prompt.remaining_ms();
                let handle = match ChallengeHandle::new(
                    new_challenge.clone(),
                    session_id.clone(),
                    generation,
                    remaining,
                ) {
                    Ok(handle) => handle,
                    Err(_) => {
                        self.deny_totp_session(
                            &session_id,
                            generation,
                            Some(challenge),
                            core::DenialCode::PolicyDenied,
                            true,
                        );
                        return;
                    }
                };
                self.apply_input(
                    Input::Completion(Completion::new(
                        session_id.clone(),
                        generation,
                        CompletionPayload::AuthorizationDecided {
                            challenge_id: Some(consumed),
                            decision: core::AuthorizerDecision::Pending(handle),
                        },
                    )),
                    None,
                );
                let sent = self
                    .sessions
                    .get(&session_id)
                    .and_then(|entry| entry.cmd_tx.as_ref())
                    .is_some_and(|tx| {
                        tx.try_send(SessionCmd::TotpChallenge {
                            challenge: new_challenge.as_str().to_owned(),
                            remaining_ms: remaining.as_millis(),
                        })
                        .is_ok()
                    });
                if !sent {
                    self.deny_totp_session(
                        &session_id,
                        generation,
                        Some(new_challenge.as_str().to_owned()),
                        core::DenialCode::PolicyDenied,
                        true,
                    );
                    return;
                }
                self.totp_pending.insert(
                    session_id.clone(),
                    TotpPendingRuntime {
                        service: pending.service.clone(),
                        challenge_id: new_challenge,
                        connection_id: pending.connection_id.clone(),
                        deadline_ms: self
                            .monotonic_clock
                            .now_millis()
                            .saturating_add(remaining.as_millis()),
                    },
                );
                tracing::debug!(
                    session_id = %session_id,
                    service = %pending.service,
                    attempts_remaining,
                    "TOTP response rejected; fresh challenge issued"
                );
            }
            TotpResponseOutcome::Denied { cause, .. } => {
                tracing::debug!(
                    session_id = %session_id,
                    service = %pending.service,
                    ?cause,
                    "TOTP authorization denied"
                );
                self.deny_totp_session(
                    &session_id,
                    generation,
                    None,
                    core::DenialCode::PolicyDenied,
                    true,
                );
            }
            TotpResponseOutcome::Rejected(rejection) => {
                tracing::debug!(
                    session_id = %session_id,
                    service = %pending.service,
                    ?rejection,
                    "TOTP response rejected"
                );
                self.deny_totp_session(
                    &session_id,
                    generation,
                    Some(challenge),
                    core::DenialCode::PolicyDenied,
                    true,
                );
            }
        }
    }

    fn handle_totp_connector_challenge(
        &mut self,
        session_id: CoreSessionId,
        generation: CoreGeneration,
        challenge: String,
        remaining_ms: u64,
    ) {
        if !totp::enabled() {
            self.fail_connector_session(
                session_id,
                generation,
                EngineError::Totp(TotpRuntimeError::Unsupported),
            );
            return;
        }
        let Some(entry) = self.sessions.get(&session_id) else {
            return;
        };
        if entry.role != SessionRoleKind::Connector
            || entry.generation != generation
            || !entry.totp_protected
        {
            self.fail_connector_session(
                session_id,
                generation,
                EngineError::AuthDenied("unexpected TOTP challenge for session".into()),
            );
            return;
        }
        let daemon_job_id = entry.daemon_job_id.clone();
        let service = entry.service.as_str().to_owned();
        let Some(job) = self.jobs.get(&daemon_job_id) else {
            return;
        };
        let owner_connection_id = job.owner_connection_id;
        let events = job.events.clone();
        self.clear_connector_prompts_for_session(&session_id);
        self.totp_connector_responded.remove(&session_id);
        let Ok(nonce) = proto::random_hex_16() else {
            self.fail_connector_session(
                session_id,
                generation,
                EngineError::Daemon("randomness source failed".into()),
            );
            return;
        };
        let expires_ms = self
            .monotonic_clock
            .now_millis()
            .saturating_add(remaining_ms);
        self.connector_prompt_by_session
            .insert(session_id.clone(), nonce.clone());
        self.connector_prompts.insert(
            nonce.clone(),
            ConnectorPrompt {
                connection_id: owner_connection_id,
                job_id: daemon_job_id,
                session_id: session_id.clone(),
                generation,
                challenge,
                expires_ms,
            },
        );
        events.totp_challenge(&service, &nonce, remaining_ms);
        events.state("awaiting_totp");
        tracing::debug!(
            session_id = %session_id,
            service = %service,
            "TOTP connector prompt issued"
        );
    }

    fn handle_totp_auth_denied(
        &mut self,
        session_id: CoreSessionId,
        generation: CoreGeneration,
        challenge: String,
    ) {
        tracing::debug!(
            session_id = %session_id,
            challenge = %challenge,
            "TOTP authorization denied by peer"
        );
        self.fail_connector_session(
            session_id,
            generation,
            EngineError::AuthDenied("TOTP authentication denied".into()),
        );
    }

    fn expire_totp_deadlines(&mut self, now: Tick) {
        let now_ms = self.monotonic_clock.now_millis();
        let expired: Vec<CoreSessionId> = self
            .totp_pending
            .iter()
            .filter(|(_, pending)| now_ms >= pending.deadline_ms)
            .map(|(session_id, _)| session_id.clone())
            .collect();
        if expired.is_empty() {
            return;
        }
        let now_mono = core::lease::MonotonicMs::from_millis(now.as_millis());
        for authorizer in self.totp_authorizers.values_mut() {
            let _ = authorizer.expire_due(now_mono);
        }
        for session_id in expired {
            let generation = self
                .sessions
                .get(&session_id)
                .map(|entry| entry.generation)
                .or_else(|| {
                    self.machine
                        .admission(&session_id)
                        .map(|admission| admission.generation())
                });
            if let Some(generation) = generation {
                self.deny_totp_session(
                    &session_id,
                    generation,
                    None,
                    core::DenialCode::ChallengeExpired,
                    true,
                );
            } else {
                self.totp_pending.remove(&session_id);
            }
        }
    }

    fn expire_connector_prompts(&mut self) {
        let now_ms = self.monotonic_clock.now_millis();
        let expired: Vec<String> = self
            .connector_prompts
            .iter()
            .filter(|(_, prompt)| now_ms >= prompt.expires_ms)
            .map(|(nonce, _)| nonce.clone())
            .collect();
        for nonce in expired {
            if let Some(prompt) = self.connector_prompts.remove(&nonce) {
                self.remove_connector_prompt_index(&prompt.session_id, &nonce);
                self.fail_connector_session(
                    prompt.session_id,
                    prompt.generation,
                    EngineError::AuthDenied("TOTP authorization timed out".into()),
                );
            }
        }
    }

    fn cleanup_all(&mut self) {
        for (_, entry) in std::mem::take(&mut self.verifications) {
            self.retire_verification(entry);
        }
        self.verification_generations.clear();
        self.pending_verification_terminals.clear();
        self.retired_verifications.clear();
        self.revoked_verification_generations.clear();
        self.verification_tombstone_seq = 0;
        self.connector_prompts.clear();
        self.connector_prompt_by_session.clear();
        self.totp_connector_responded.clear();
        self.totp_pending.clear();
        for (_, mut authorizer) in std::mem::take(&mut self.totp_authorizers) {
            authorizer.invalidate_all();
        }
        let services: Vec<core::ServiceName> = self.listeners.keys().cloned().collect();
        for service in services {
            self.apply_input(
                Input::Command(CoreMachineCommand::Stop(StopTarget::Name(service))),
                None,
            );
        }
        let attempt_ids: Vec<core::AttemptId> = self.attempts.keys().cloned().collect();
        for attempt_id in attempt_ids {
            self.apply_input(
                Input::Command(CoreMachineCommand::CancelAttempt(attempt_id)),
                None,
            );
        }
        let session_ids: Vec<CoreSessionId> = self.sessions.keys().cloned().collect();
        for session_id in &session_ids {
            if let Some(entry) = self.sessions.get(session_id) {
                let generation = entry.generation;
                self.apply_input(
                    Input::Event(CoreEvent::ExplicitClose {
                        session_id: session_id.clone(),
                        generation,
                    }),
                    None,
                );
            }
        }
        let sessions: Vec<CoreSessionId> = self.sessions.keys().cloned().collect();
        for session_id in sessions {
            if let Some(entry) = self.sessions.remove(&session_id) {
                entry.cancel_driver();
            }
        }
        let job_ids: Vec<String> = self.jobs.keys().cloned().collect();
        for job_id in job_ids {
            if let Some(job) = self.jobs.get(&job_id) {
                job.cancel.cancel();
            }
            self.finish_job(&job_id, Ok(()));
        }
        let discovery_ids: Vec<String> = self.pending_discoveries.keys().cloned().collect();
        for request_id in discovery_ids {
            if let Some(pending) = self.pending_discoveries.remove(&request_id) {
                let _ = pending
                    .reply
                    .send(Err(EngineError::Daemon("engine is shutting down".into())));
            }
        }
        self.listeners.clear();
        self.attempts.clear();
        self.attempt_failures.clear();
        self.reserve_info.clear();
        self.grant_params.clear();
        for (_, waiters) in std::mem::take(&mut self.job_stop_waiters) {
            for waiter in waiters {
                let _ = waiter.send(());
            }
        }
    }

    fn totp_service(&self) -> Option<Arc<totp::TotpService>> {
        self.totp
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(Arc::clone))
    }

    fn resolve_listen_spec(
        &self,
        ctx: &EngineContext,
        request: &crate::ipc::ListenRequest,
        requested_factor: Option<&str>,
        requires_totp: bool,
    ) -> Result<ListenSpec, EngineError> {
        let spec = proto::listen_request_to_spec(request)?;
        let service_name = core::ServiceName::new(&request.name).map_err(EngineError::Core)?;
        // Read and commit listener policy under the same synchronous gate used
        // by TOTP bind/unbind, authorize/recheck and policy-change handling so
        // startup cannot resolve against a stale policy snapshot.
        let policy_lock = self.totp_policy_lock.clone();
        let _policy_guard = policy_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let policies = ctx.store.load_service_policies().map_err(|error| {
            if matches!(error, crate::store::StoreError::UnsupportedPolicy) {
                EngineError::AuthUnsupported(
                    "stored authorization policy uses an unsupported TOTP/unknown method".into(),
                )
            } else {
                EngineError::Storage(error)
            }
        })?;
        let existing = policies
            .policies
            .iter()
            .find(|record| record.service == request.name);
        if let Some(record) = existing {
            record.validate().map_err(|error| {
                if matches!(error, crate::store::StoreError::UnsupportedPolicy) {
                    EngineError::AuthUnsupported(
                        "stored authorization policy uses an unsupported TOTP/unknown method"
                            .into(),
                    )
                } else {
                    EngineError::Storage(error)
                }
            })?;
        }
        let existing_method = existing.map(|record| record.required_method.clone());
        if !totp::enabled() {
            if requires_totp
                || requested_factor.is_some()
                || existing_method.as_deref() == Some(TOTP_AUTH_METHOD)
            {
                return Err(EngineError::Totp(TotpRuntimeError::Unsupported));
            }
            let metadata = totp::guard_listener_metadata(&ctx.paths, &request.name)
                .map_err(EngineError::Totp)?;
            if existing_method.as_deref() != Some(core::AuthorizationMethod::DEVICE_V1_ID) {
                if metadata.initialized {
                    return Err(EngineError::Totp(TotpRuntimeError::Incompatible));
                }
                let record = AuthState::device_v1_policy(&request.name);
                ctx.store
                    .save_service_policy(&record)
                    .map_err(EngineError::Storage)?;
                if let Ok(mut auth) = self.auth.lock() {
                    auth.install_policy_record(record);
                }
            }
            return Ok(spec);
        }
        let totp = self
            .totp_service()
            .ok_or(EngineError::Totp(TotpRuntimeError::Storage))?;
        // Serialize binding/policy resolution with TOTP authorization grants
        // and administrative policy mutation. This is synchronous work only.
        let now_mono = self.monotonic_clock.now_millis();
        let previous_snapshot = if requested_factor.is_some() {
            totp.binding_snapshot(&service_name, now_mono)
                .map_err(EngineError::Totp)?
        } else {
            None
        };
        let resolution = totp
            .resolve_listener(
                &service_name,
                requested_factor,
                existing_method.as_deref(),
                now_mono,
            )
            .map_err(EngineError::Totp)?;
        match resolution {
            ListenerTotpResolution::DeviceOnly => {
                if existing_method.as_deref() != Some(core::AuthorizationMethod::DEVICE_V1_ID) {
                    let record = AuthState::device_v1_policy(&request.name);
                    ctx.store
                        .save_service_policy(&record)
                        .map_err(EngineError::Storage)?;
                    if let Ok(mut auth) = self.auth.lock() {
                        auth.install_policy_record(record);
                    }
                }
                Ok(spec)
            }
            ListenerTotpResolution::UseExisting(binding, _) => {
                if existing_method.as_deref() != Some(TOTP_AUTH_METHOD) {
                    let record = totp_policy_record(&request.name);
                    ctx.store
                        .save_service_policy(&record)
                        .map_err(EngineError::Storage)?;
                    if let Ok(mut auth) = self.auth.lock() {
                        auth.install_policy_record(record);
                    }
                }
                spec.with_totp_binding(binding).map_err(EngineError::Core)
            }
            ListenerTotpResolution::Create(binding, _) => {
                if existing_method.as_deref() != Some(TOTP_AUTH_METHOD) {
                    let record = totp_policy_record(&request.name);
                    if let Err(error) = ctx.store.save_service_policy(&record) {
                        if let Err(rollback) = totp.restore_service_binding(
                            &service_name,
                            previous_snapshot,
                            self.monotonic_clock.now_millis(),
                        ) {
                            tracing::error!(%rollback, "TOTP binding rollback failed");
                            return Err(EngineError::Totp(TotpRuntimeError::Storage));
                        }
                        return Err(EngineError::Storage(error));
                    }
                    if let Ok(mut auth) = self.auth.lock() {
                        auth.install_policy_record(record);
                    }
                }
                spec.with_totp_binding(binding).map_err(EngineError::Core)
            }
        }
    }

    fn handle_start_job(
        &mut self,
        ctx: EngineContext,
        job: JobContext,
        spec: JobSpec,
        cancel: CancellationToken,
        events: JobEventSender,
        reply: oneshot::Sender<Result<(), IpcError>>,
    ) {
        if cancel.is_cancelled() {
            let _ = reply.send(Ok(()));
            return;
        }
        if let Err(error) = self.approval_gate.ensure_available() {
            let _ = reply.send(Err(error.to_ipc_error()));
            return;
        }
        if ctx.store.is_locked() {
            let _ = reply.send(Err(EngineError::StoreLocked(
                "profile store is locked; passphrase required".into(),
            )
            .to_ipc_error()));
            return;
        }
        if let Err(error) = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            auth.credentials().map(|_| ())
        } {
            let _ = reply.send(Err(error.to_ipc_error()));
            return;
        }
        let totp_stdin = matches!(&spec, JobSpec::ConnectTotp { stdin: true, .. });
        let (parsed, network_consent) = match &spec {
            JobSpec::Listen(request) => match ensure_network_disclosure(&request.ice) {
                Ok(consent) => (
                    self.resolve_listen_spec(&ctx, request, None, false)
                        .map(JobSpecParse::Listen),
                    consent,
                ),
                Err(error) => {
                    let _ = reply.send(Err(error.to_ipc_error()));
                    return;
                }
            },
            JobSpec::ListenTotp { request, factor } => {
                match ensure_network_disclosure(&request.ice) {
                    Ok(consent) => (
                        self.resolve_listen_spec(&ctx, request, factor.as_deref(), true)
                            .map(JobSpecParse::Listen),
                        consent,
                    ),
                    Err(error) => {
                        let _ = reply.send(Err(error.to_ipc_error()));
                        return;
                    }
                }
            }
            JobSpec::Connect(request) | JobSpec::ConnectTotp { request, .. } => {
                match ensure_network_disclosure(&request.ice) {
                    Ok(consent) => (
                        proto::connect_request_to_spec(request).map(JobSpecParse::Connect),
                        consent,
                    ),
                    Err(error) => {
                        let _ = reply.send(Err(error.to_ipc_error()));
                        return;
                    }
                }
            }
        };
        let parsed = match parsed {
            Ok(parsed) => parsed,
            Err(error) => {
                let _ = reply.send(Err(error.to_ipc_error()));
                return;
            }
        };
        let daemon_job_id = job.job_id.clone();
        let name = job.name.clone();
        let role = job.role;
        self.job_by_name.insert(name.clone(), daemon_job_id.clone());
        self.jobs.insert(
            daemon_job_id.clone(),
            JobEntry {
                name,
                role,
                events: events.clone(),
                cancel: cancel.clone(),
                completion: Some(reply),
                core_job_id: None,
                cancel_requested: false,
                network_consent,
                owner_connection_id: ctx.connection_id,
                totp_stdin,
            },
        );
        {
            let tx = self.tx.clone();
            let job_id = daemon_job_id.clone();
            tokio::spawn(async move {
                cancel.cancelled().await;
                let _ = tx
                    .send(ActorMsg::JobCancelled {
                        daemon_job_id: job_id,
                    })
                    .await;
            });
        }
        events.state(match role {
            JobRole::Listener => "starting",
            JobRole::Connect => "discovering",
        });
        let command = match parsed {
            JobSpecParse::Listen(spec) => CoreMachineCommand::Listen(spec),
            JobSpecParse::Connect(spec) => CoreMachineCommand::Connect(spec),
        };
        self.apply_input(Input::Command(command), Some(daemon_job_id));
    }

    fn handle_job_cancelled(&mut self, daemon_job_id: &str) {
        let Some(job) = self.jobs.get_mut(daemon_job_id) else {
            return;
        };
        if job.cancel_requested {
            return;
        }
        job.cancel_requested = true;
        let name = job.name.clone();
        let role = job.role;
        match role {
            JobRole::Listener => {
                let service = self
                    .listeners
                    .iter()
                    .find(|(_, listener)| listener.daemon_job_id == daemon_job_id)
                    .map(|(name, _)| name.clone())
                    .or_else(|| core::ServiceName::new(&name).ok());
                if let Some(service) = service {
                    self.apply_input(
                        Input::Command(CoreMachineCommand::Stop(StopTarget::Name(service))),
                        Some(daemon_job_id.to_owned()),
                    );
                } else {
                    self.finish_job(daemon_job_id, Ok(()));
                }
            }
            JobRole::Connect => {
                let attempt_id = self
                    .attempts
                    .iter()
                    .find(|(_, attempt)| attempt.daemon_job_id == daemon_job_id)
                    .map(|(id, _)| id.clone());
                if let Some(attempt_id) = attempt_id {
                    self.apply_input(
                        Input::Command(CoreMachineCommand::CancelAttempt(attempt_id)),
                        Some(daemon_job_id.to_owned()),
                    );
                } else {
                    let sessions: Vec<CoreSessionId> = self
                        .sessions
                        .iter()
                        .filter(|(_, entry)| entry.daemon_job_id == daemon_job_id)
                        .map(|(id, _)| id.clone())
                        .collect();
                    for session_id in sessions {
                        if let Some(entry) = self.sessions.remove(&session_id) {
                            entry.cancel_driver();
                        }
                    }
                    self.finish_job(daemon_job_id, Ok(()));
                }
            }
        }
    }

    fn handle_core_command(&mut self, command: CoreCommand) -> Result<(), EngineError> {
        match command {
            CoreCommand::Revoke(device) => {
                for authorizer in self.totp_authorizers.values_mut() {
                    authorizer.revoke_peer(&device);
                }
                self.apply_input(
                    Input::Command(CoreMachineCommand::Revoke(device.clone())),
                    None,
                );
                self.revoke_peer_sessions(&device);
                Ok(())
            }
        }
    }

    fn revoke_peer_sessions(&mut self, device: &core::DeviceId) {
        self.purge_pending_discovery_device(device);
        let affected: Vec<(CoreSessionId, SessionRoleKind, String)> = self
            .sessions
            .iter()
            .filter(|(_, entry)| entry.peer == *device)
            .map(|(id, entry)| (id.clone(), entry.role, entry.daemon_job_id.clone()))
            .collect();
        for (session_id, role, job_id) in affected {
            if role == SessionRoleKind::Connector {
                if let Some(entry) = self.sessions.remove(&session_id) {
                    entry.cancel_driver();
                }
                self.finish_job(
                    &job_id,
                    Err(EngineError::AuthDenied("peer approval was revoked".into()).to_ipc_error()),
                );
            }
        }
        let attempts: Vec<core::AttemptId> = self
            .attempts
            .iter()
            .filter(|(_, attempt)| attempt.selected_device.as_ref() == Some(device))
            .map(|(id, _)| id.clone())
            .collect();
        for attempt_id in attempts {
            if let Some(attempt) = self.attempts.remove(&attempt_id) {
                if let Some(selected) = attempt.selected_device {
                    self.send_cancel_notice(&selected, &attempt.service, &attempt_id);
                }
                self.finish_job(
                    &attempt.daemon_job_id,
                    Err(EngineError::AuthDenied("peer approval was revoked".into()).to_ipc_error()),
                );
            }
        }
    }

    fn apply_input(&mut self, input: Input, source_job: Option<String>) {
        let mut queue: VecDeque<(Input, Option<String>)> = VecDeque::new();
        queue.push_back((input, source_job));
        while let Some((input, source)) = queue.pop_front() {
            let now = self.now_tick();
            let effects = self.machine.step(now, input);
            let _ = self.machine.drain_effects();
            for effect in effects {
                self.handle_effect(effect, source.as_deref(), &mut queue);
            }
        }
        self.sync_session_deadlines();
    }

    /// Keep TCP expiry guards aligned with core lease release deadlines.
    fn sync_session_deadlines(&self) {
        let origin_ms = self.monotonic_origin_ms;
        for (session_id, entry) in &self.sessions {
            let Some(guard) = entry.lease_expiry.as_ref() else {
                continue;
            };
            if let Some(deadline) = self
                .machine
                .admission(session_id)
                .and_then(|admission| admission.lease_release_deadline())
            {
                guard.refresh(origin_ms.saturating_add(deadline.as_millis()));
            }
        }
    }

    fn handle_effect(
        &mut self,
        effect: Effect,
        source_job: Option<&str>,
        queue: &mut VecDeque<(Input, Option<String>)>,
    ) {
        match effect {
            Effect::StartListener {
                service,
                job_id,
                generation,
                spec,
            } => self.effect_start_listener(service, job_id, generation, spec, queue),
            Effect::StopListener { service, .. } => self.effect_stop_listener(&service),
            Effect::SendOffer {
                service,
                request_id,
                generation,
                peer,
                port,
                mode,
                available,
            } => {
                let now = proto::now_ms();
                match proto::message_offer(
                    peer.as_str(),
                    &service,
                    &request_id,
                    generation,
                    port,
                    mode,
                    available,
                    now,
                ) {
                    Ok(message) => self.spawn_send_protocol(peer.as_str(), message, None),
                    Err(error) => tracing::warn!(%error, "failed to build offer"),
                }
            }
            Effect::SendGrant {
                service,
                request_id,
                generation,
                session_id,
                peer,
                authorization_method,
                handshake_limit,
                heartbeat,
                lease_timeout,
            } => self.effect_send_grant(
                service,
                request_id,
                generation,
                session_id,
                peer,
                authorization_method,
                handshake_limit,
                heartbeat,
                lease_timeout,
            ),
            Effect::SendBusy {
                service,
                request_id,
                generation,
                peer,
                retry_after,
            } => {
                let now = proto::now_ms();
                match proto::message_refusal(
                    peer.as_str(),
                    &service,
                    &request_id,
                    generation,
                    core::ReserveRefusal::Busy,
                    Some(retry_after),
                    now,
                ) {
                    Ok(message) => self.spawn_send_protocol(peer.as_str(), message, None),
                    Err(error) => tracing::warn!(%error, "failed to build busy reply"),
                }
            }
            Effect::StartConnect {
                attempt_id,
                request_id,
                job_id,
                service,
                selected_device,
                spec,
            } => self.effect_start_connect(
                attempt_id,
                request_id,
                job_id,
                service,
                selected_device,
                spec,
            ),
            Effect::CancelConnect {
                attempt_id,
                request_id,
                job_id: _,
                service,
                selected_device,
                reason,
            } => {
                let daemon_job_id = self
                    .attempts
                    .remove(&attempt_id)
                    .map(|attempt| attempt.daemon_job_id)
                    .or_else(|| self.job_by_name.get(service.as_str()).cloned());
                self.reserve_info.remove(request_id.as_str());
                if let Some(device) = selected_device {
                    self.send_cancel_notice(&device, &service, &attempt_id);
                }
                let result = match self.attempt_failures.remove(&attempt_id) {
                    Some(error) => Err(error.to_ipc_error()),
                    None => match reason {
                        CancelReason::PeerRevoked => {
                            Err(EngineError::AuthDenied("peer approval revoked".into())
                                .to_ipc_error())
                        }
                        _ => Ok(()),
                    },
                };
                if let Some(job_id) = daemon_job_id {
                    self.finish_job(&job_id, result);
                }
            }
            Effect::SendDiscover {
                attempt_id,
                request_id,
                job_id: _,
                service,
                selected_device,
            } => {
                if let Some(attempt) = self.attempts.get_mut(&attempt_id) {
                    attempt.request_id = request_id.clone();
                }
                self.send_discover_round(&service, &request_id, selected_device.as_ref());
            }
            Effect::SendReserve {
                attempt_id,
                request_id,
                job_id: _,
                service,
                peer,
                generation,
                port,
                mode,
                available: _,
            } => {
                if let Some(attempt) = self.attempts.get_mut(&attempt_id) {
                    attempt.request_id = request_id.clone();
                    attempt.selected_device = Some(peer.clone());
                }
                self.reserve_info
                    .insert(request_id.as_str().to_owned(), (port, mode));
                let now = proto::now_ms();
                match proto::message_reserve(peer.as_str(), &service, &request_id, generation, now)
                {
                    Ok(message) => self.spawn_send_protocol(
                        peer.as_str(),
                        message,
                        Some(SendFailure::Reserve(attempt_id.clone())),
                    ),
                    Err(error) => self.fail_attempt(attempt_id.clone(), error),
                }
                self.set_job_state_by_attempt(&attempt_id, "reserving");
            }
            Effect::WaitBusy { attempt_id, .. } => {
                self.set_job_state_by_attempt(&attempt_id, "waiting");
            }
            Effect::ConnectGranted {
                attempt_id,
                request_id,
                job_id: _,
                service,
                session_id,
                generation,
                peer,
            } => self.effect_connect_granted(
                attempt_id, request_id, service, session_id, generation, peer,
            ),
            Effect::ConnectFailed {
                attempt_id,
                request_id,
                job_id: _,
                service,
                code,
                detail,
                device_ids,
            } => {
                self.reserve_info.remove(request_id.as_str());
                let daemon_job_id = self
                    .attempts
                    .remove(&attempt_id)
                    .map(|attempt| attempt.daemon_job_id)
                    .or_else(|| self.job_by_name.get(service.as_str()).cloned());
                let ipc_error = ipc_error_from_core_code(code, &detail, &device_ids);
                if let Some(job_id) = daemon_job_id {
                    self.finish_job(&job_id, Err(ipc_error));
                }
            }
            Effect::BeginAuthorization {
                session_id,
                generation,
                service,
                peer,
                method,
                dtls_bound,
                decision_timeout: _,
            } => self.effect_begin_authorization(
                session_id, generation, service, peer, method, dtls_bound,
            ),
            Effect::CancelAuthorization { session_id, .. } => {
                if let Some(pending) = self.totp_pending.remove(&session_id)
                    && let Some(authorizer) = self.totp_authorizers.get_mut(&pending.service)
                {
                    authorizer.cancel(&session_id);
                }
                self.totp_connector_responded.remove(&session_id);
                self.clear_connector_prompts_for_session(&session_id);
            }
            Effect::SendReady {
                session_id,
                generation,
                service,
                peer,
                max_streams,
                initial_receive_credit,
            } => self.effect_send_ready(
                session_id,
                generation,
                service,
                peer,
                max_streams,
                initial_receive_credit,
            ),
            Effect::SendPing {
                session_id,
                generation: _,
                nonce,
            } => {
                if let Some(entry) = self.sessions.get(&session_id)
                    && let Some(tx) = &entry.cmd_tx
                {
                    let _ = tx.try_send(SessionCmd::SendPing {
                        nonce: nonce.to_string(),
                    });
                }
            }
            Effect::SendPong {
                session_id,
                generation: _,
                nonce,
            } => {
                if let Some(entry) = self.sessions.get(&session_id)
                    && let Some(tx) = &entry.cmd_tx
                {
                    let _ = tx.try_send(SessionCmd::SendPong {
                        nonce: nonce.to_string(),
                    });
                }
            }
            Effect::EnableStreams { .. }
            | Effect::AcceptStream { .. }
            | Effect::StreamOpenOk { .. }
            | Effect::CloseStream { .. }
            | Effect::ReleaseSlot { .. } => {}
            Effect::RejectStream {
                session_id,
                stream_id,
                code,
                ..
            } => tracing::debug!(%session_id, stream_id, ?code, "core rejected stream"),
            Effect::CloseSession {
                session_id,
                peer,
                reason,
                ..
            } => tracing::debug!(%session_id, %peer, ?reason, "session closed"),
            Effect::TeardownPeer {
                session_id, peer, ..
            } => {
                self.totp_pending.remove(&session_id);
                self.totp_connector_responded.remove(&session_id);
                self.clear_connector_prompts_for_session(&session_id);
                if let Some(entry) = self.sessions.remove(&session_id) {
                    entry.cancel_driver();
                    if entry.totp_protected
                        && let Some(authorizer) = self.totp_authorizers.get_mut(&entry.service)
                    {
                        authorizer.cancel(&session_id);
                    }
                    if entry.role == SessionRoleKind::Listener {
                        self.update_listener_stats_after_remove(&entry.daemon_job_id);
                    }
                }
                tracing::debug!(%session_id, %peer, "peer teardown");
            }
            Effect::DisposeTransport {
                session_id,
                service: _,
                peer: _,
                generation: _,
            } => {
                self.totp_pending.remove(&session_id);
                self.totp_connector_responded.remove(&session_id);
                self.clear_connector_prompts_for_session(&session_id);
                if let Some(entry) = self.sessions.remove(&session_id) {
                    entry.cancel_driver();
                    if entry.totp_protected
                        && let Some(authorizer) = self.totp_authorizers.get_mut(&entry.service)
                    {
                        authorizer.cancel(&session_id);
                    }
                    if entry.role == SessionRoleKind::Listener {
                        self.update_listener_stats_after_remove(&entry.daemon_job_id);
                    }
                }
            }
            Effect::Error { code, detail } => {
                let ipc_error = ipc_error_from_core_code(code, &detail, &[]);
                if let Some(job_id) = source_job {
                    self.finish_job(job_id, Err(ipc_error));
                } else {
                    tracing::debug!(code = %code.as_str(), "core rejected input");
                }
            }
        }
    }

    fn effect_start_listener(
        &mut self,
        service: core::ServiceName,
        core_job_id: CoreJobId,
        generation: CoreGeneration,
        spec: ListenSpec,
        queue: &mut VecDeque<(Input, Option<String>)>,
    ) {
        let Some(daemon_job_id) = self.job_by_name.get(service.as_str()).cloned() else {
            tracing::warn!("listener start without a registered job");
            return;
        };
        let Some(job) = self.jobs.get_mut(&daemon_job_id) else {
            return;
        };
        job.core_job_id = Some(core_job_id.clone());
        let events = job.events.clone();
        let pin = match ListenerTargetPin::establish(
            spec.target.clone(),
            &OsTargetResolver,
            generation,
            &mxcat_tcp::TargetPinConfig::new(),
        ) {
            Ok(pin) => pin,
            Err(error) => {
                let ipc = IpcError::from_tcp(&error);
                self.finish_job(&daemon_job_id, Err(ipc));
                queue.push_back((
                    Input::Command(CoreMachineCommand::Stop(StopTarget::Name(service))),
                    None,
                ));
                return;
            }
        };
        let bind = match prepare_bind(
            &BindSpec::loopback(None),
            &[],
            Some(spec.target.port()),
            &OsInterfaceLookup,
        ) {
            Ok(bind) => bind,
            Err(error) => {
                let ipc = IpcError::from_tcp(&error);
                self.finish_job(&daemon_job_id, Err(ipc));
                queue.push_back((
                    Input::Command(CoreMachineCommand::Stop(StopTarget::Name(service))),
                    None,
                ));
                return;
            }
        };
        let expected_method = spec.authorization_method().clone();
        {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            let required = match auth.listener_required_method(service.as_str()) {
                Ok(required) => required,
                Err(error) => {
                    let ipc = error.to_ipc_error();
                    drop(auth);
                    self.finish_job(&daemon_job_id, Err(ipc));
                    queue.push_back((
                        Input::Command(CoreMachineCommand::Stop(StopTarget::Name(service))),
                        None,
                    ));
                    return;
                }
            };
            let ok = match expected_method {
                core::AuthorizationMethod::DeviceV1 => {
                    required.as_deref() != Some(TOTP_AUTH_METHOD)
                }
                core::AuthorizationMethod::TotpV1 => required.as_deref() == Some(TOTP_AUTH_METHOD),
                core::AuthorizationMethod::Unsupported(_) => false,
            };
            if !ok {
                let error = EngineError::AuthDenied(
                    "listener authorization method does not match stored policy".into(),
                );
                let ipc = error.to_ipc_error();
                drop(auth);
                self.finish_job(&daemon_job_id, Err(ipc));
                queue.push_back((
                    Input::Command(CoreMachineCommand::Stop(StopTarget::Name(service))),
                    None,
                ));
                return;
            }
        }
        if let Some(binding) = spec.totp_binding() {
            if !totp::enabled() {
                let ipc = EngineError::Totp(TotpRuntimeError::Unsupported).to_ipc_error();
                self.finish_job(&daemon_job_id, Err(ipc));
                queue.push_back((
                    Input::Command(CoreMachineCommand::Stop(StopTarget::Name(service))),
                    None,
                ));
                return;
            }
            let Some(totp) = self.totp_service() else {
                let ipc = EngineError::Totp(TotpRuntimeError::Storage).to_ipc_error();
                self.finish_job(&daemon_job_id, Err(ipc));
                queue.push_back((
                    Input::Command(CoreMachineCommand::Stop(StopTarget::Name(service))),
                    None,
                ));
                return;
            };
            if let Err(error) = totp.check_binding(binding, self.monotonic_clock.now_millis()) {
                let ipc = EngineError::Totp(error).to_ipc_error();
                self.finish_job(&daemon_job_id, Err(ipc));
                queue.push_back((
                    Input::Command(CoreMachineCommand::Stop(StopTarget::Name(service))),
                    None,
                ));
                return;
            }
        }
        let network_consent = self
            .jobs
            .get(&daemon_job_id)
            .map(|job| job.network_consent)
            .unwrap_or(false);
        self.listeners.insert(
            service.clone(),
            ListenerService {
                daemon_job_id,
                generation,
                spec,
                pin,
                bind,
                network_consent,
            },
        );
        events.ready(None, None, None);
        events.state("listening");
    }

    fn effect_stop_listener(&mut self, service: &core::ServiceName) {
        if let Some(mut authorizer) = self.totp_authorizers.remove(service) {
            authorizer.invalidate_all();
        }
        if let Some(listener) = self.listeners.remove(service) {
            self.finish_job(&listener.daemon_job_id, Ok(()));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn effect_send_grant(
        &mut self,
        service: core::ServiceName,
        request_id: core::RequestId,
        generation: CoreGeneration,
        session_id: CoreSessionId,
        peer: core::DeviceId,
        authorization_method: core::AuthorizationMethod,
        handshake_limit: core::DurationMs,
        heartbeat: core::DurationMs,
        lease_timeout: core::DurationMs,
    ) {
        let now = proto::now_ms();
        let message = match proto::message_grant(
            peer.as_str(),
            &service,
            &request_id,
            generation,
            &session_id,
            &authorization_method,
            handshake_limit,
            heartbeat,
            lease_timeout,
            now,
        ) {
            Ok(message) => message,
            Err(error) => {
                tracing::warn!(%error, "failed to build grant");
                return;
            }
        };
        let Some(listener) = self.listeners.get(&service) else {
            tracing::warn!("grant for unknown listener service");
            return;
        };
        let daemon_job_id = listener.daemon_job_id.clone();
        let bind = listener.bind.clone();
        let pin = listener.pin.pinned().clone();
        let handshake_timeout = Duration::from_millis(handshake_limit.as_millis());
        let peer_fingerprint = self.peer_fingerprint(&peer);
        let totp_protected = listener.spec.authorization_method().is_totp_v1();
        // A duplicate RESERVE for an existing admission re-emits its GRANT.
        // Keep the live SessionEntry (including an attached driver cmd_tx and
        // negotiation state) instead of overwriting it with a fresh entry.
        if self.sessions.contains_key(&session_id) {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                service = %service,
                "duplicate reserve for live session; resending grant without replacing state"
            );
        } else {
            let session_cancel = self.shutdown.child_token();
            self.sessions.insert(
                session_id.clone(),
                SessionEntry {
                    generation,
                    cancel: session_cancel,
                    pending_totp_denial: Arc::new(Mutex::new(None)),
                    service,
                    peer: peer.clone(),
                    peer_fingerprint,
                    daemon_job_id,
                    role: SessionRoleKind::Listener,
                    totp_protected,
                    attempt_id: None,
                    cmd_tx: None,
                    bind: Some(bind),
                    pin: Some(pin),
                    handshake_timeout,
                    connect_bind: None,
                    allowed_sources: Vec::new(),
                    offered_port: None,
                    path: None,
                    tcp_started: false,
                    stats: (0, 0, 0),
                    reassembler: None,
                    ice_batch: None,
                    pending_remote_candidates: Vec::new(),
                    turn_refresh_at_ms: None,
                    turn_expires_at_ms: None,
                    turn_refresh_pending: false,
                    lease_expiry: None,
                },
            );
        }
        self.spawn_send_protocol(
            peer.as_str(),
            message,
            Some(SendFailure::Grant {
                session_id,
                generation,
            }),
        );
    }

    fn effect_start_connect(
        &mut self,
        attempt_id: core::AttemptId,
        request_id: core::RequestId,
        core_job_id: CoreJobId,
        service: core::ServiceName,
        selected_device: Option<core::DeviceId>,
        spec: ConnectSpec,
    ) {
        let Some(daemon_job_id) = self.job_by_name.get(service.as_str()).cloned() else {
            tracing::warn!("connect start without a registered job");
            return;
        };
        if let Some(job) = self.jobs.get_mut(&daemon_job_id) {
            job.core_job_id = Some(core_job_id.clone());
        }
        let network_consent = self
            .jobs
            .get(&daemon_job_id)
            .map(|job| job.network_consent)
            .unwrap_or(false);
        let totp_stdin = self
            .jobs
            .get(&daemon_job_id)
            .is_some_and(|job| job.totp_stdin);
        self.attempts.insert(
            attempt_id.clone(),
            AttemptInfo {
                request_id: request_id.clone(),
                daemon_job_id: daemon_job_id.clone(),
                service: service.clone(),
                selected_device: selected_device.clone(),
                spec,
                network_consent,
                totp_stdin,
            },
        );
        self.set_job_state(&daemon_job_id, "discovering");
        self.send_discover_round(&service, &request_id, selected_device.as_ref());
    }

    fn send_discover_round(
        &mut self,
        service: &core::ServiceName,
        request_id: &core::RequestId,
        selected_device: Option<&core::DeviceId>,
    ) {
        let recipients: Vec<String> = match selected_device {
            Some(device) => vec![device.to_string()],
            None => {
                let auth = self.auth.lock().expect("auth mutex poisoned");
                let own = auth.own_device_id();
                auth.approved_peer_ids()
                    .into_iter()
                    .filter(|device| Some(device.as_str()) != own.as_deref())
                    .map(|device| device.to_string())
                    .collect()
            }
        };
        let now = proto::now_ms();
        for recipient in recipients {
            match proto::message_discover(&recipient, Some(service), request_id, now) {
                Ok(message) => self.spawn_send_protocol(&recipient, message, None),
                Err(error) => tracing::warn!(%error, "failed to build discover"),
            }
        }
    }

    fn effect_connect_granted(
        &mut self,
        attempt_id: core::AttemptId,
        request_id: core::RequestId,
        service: core::ServiceName,
        session_id: CoreSessionId,
        generation: CoreGeneration,
        peer: core::DeviceId,
    ) {
        let Some(attempt) = self.attempts.remove(&attempt_id) else {
            tracing::warn!("grant for unknown attempt");
            return;
        };
        let offered_port = self
            .reserve_info
            .remove(request_id.as_str())
            .map(|(port, _mode)| port.get());
        let params = self
            .grant_params
            .remove(&session_id)
            .unwrap_or(GrantParams {
                handshake_timeout: Duration::from_secs(30),
                heartbeat: Duration::from_secs(20),
                lease_timeout: Duration::from_secs(120),
                authorization_method: core::AuthorizationMethod::DeviceV1,
            });
        let totp_protected = params.authorization_method.is_totp_v1();
        let authorization_method = params.authorization_method.clone();
        let (cmd_tx, cmd_rx) = mpsc::channel(16);
        let session_cancel = self.shutdown.child_token();
        self.sessions.insert(
            session_id.clone(),
            SessionEntry {
                generation,
                cancel: session_cancel.clone(),
                pending_totp_denial: Arc::new(Mutex::new(None)),
                service: service.clone(),
                peer: peer.clone(),
                peer_fingerprint: self.peer_fingerprint(&peer),
                daemon_job_id: attempt.daemon_job_id.clone(),
                role: SessionRoleKind::Connector,
                totp_protected,
                attempt_id: Some(attempt_id.clone()),
                cmd_tx: Some(cmd_tx),
                bind: None,
                pin: None,
                handshake_timeout: params.handshake_timeout,
                connect_bind: Some(attempt.spec.bind.clone()),
                allowed_sources: attempt.spec.allowed_sources.clone(),
                offered_port,
                path: None,
                tcp_started: false,
                stats: (0, 0, 0),
                reassembler: None,
                ice_batch: None,
                pending_remote_candidates: Vec::new(),
                turn_refresh_at_ms: None,
                turn_expires_at_ms: None,
                turn_refresh_pending: false,
                lease_expiry: None,
            },
        );
        let events = self
            .jobs
            .get(&attempt.daemon_job_id)
            .map(|job| job.events.clone())
            .expect("connect job remains registered while attempt is active");
        let init = ConnectorInit {
            session_id,
            generation,
            service,
            attempt_id,
            ice: attempt.spec.ice.clone(),
            network_consent: attempt.network_consent,
            events,
            handshake_timeout: params.handshake_timeout,
            heartbeat: params.heartbeat,
            lease_timeout: params.lease_timeout,
            peer_device: peer.to_string(),
            authorization_method,
        };
        spawn_connector_driver(
            self.backend.clone(),
            self.rtc.clone(),
            self.tx.clone(),
            session_cancel,
            self.clock.clone(),
            self.monotonic_clock.clone(),
            init,
            cmd_rx,
        );
        self.set_job_state(&attempt.daemon_job_id, "negotiating");
    }

    fn apply_authorization_denied(
        &mut self,
        session_id: CoreSessionId,
        generation: CoreGeneration,
        code: core::DenialCode,
    ) {
        self.apply_input(
            Input::Completion(Completion::new(
                session_id,
                generation,
                CompletionPayload::AuthorizationDecided {
                    challenge_id: None,
                    decision: core::AuthorizerDecision::Denied(code),
                },
            )),
            None,
        );
    }

    fn effect_begin_totp_authorization(
        &mut self,
        session_id: CoreSessionId,
        generation: CoreGeneration,
        service: core::ServiceName,
        peer: core::VerifiedPeer,
        dtls_bound: bool,
    ) {
        if !totp::enabled() {
            self.apply_authorization_denied(
                session_id,
                generation,
                core::DenialCode::UnsupportedMethod,
            );
            return;
        }
        let policy_ok = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            matches!(
                auth.listener_required_method(service.as_str()),
                Ok(Some(method)) if method == TOTP_AUTH_METHOD
            )
        };
        if !policy_ok {
            self.apply_authorization_denied(session_id, generation, core::DenialCode::PolicyDenied);
            return;
        }
        let Some(totp) = self.totp_service() else {
            self.apply_authorization_denied(session_id, generation, core::DenialCode::PolicyDenied);
            return;
        };
        let peers: Vec<(core::DeviceId, String)> = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            auth.approved_peer_bindings()
        };
        let challenge_hex = match proto::random_hex_16() {
            Ok(value) => value,
            Err(_) => {
                self.apply_authorization_denied(
                    session_id,
                    generation,
                    core::DenialCode::PolicyDenied,
                );
                return;
            }
        };
        let Ok(challenge_id) = ChallengeId::new(&challenge_hex) else {
            self.apply_authorization_denied(session_id, generation, core::DenialCode::PolicyDenied);
            return;
        };
        let connection_hex = match proto::random_hex_16() {
            Ok(value) => value,
            Err(_) => {
                self.apply_authorization_denied(
                    session_id,
                    generation,
                    core::DenialCode::PolicyDenied,
                );
                return;
            }
        };
        let Ok(connection_id) = TotpConnectionId::new(&connection_hex) else {
            self.apply_authorization_denied(session_id, generation, core::DenialCode::PolicyDenied);
            return;
        };
        let now_tick = self.now_tick();
        let mono_now = core::lease::MonotonicMs::from_millis(now_tick.as_millis());
        let context = match core::VerifiedSessionContext::new(
            session_id.clone(),
            generation,
            peer,
            dtls_bound,
            core::AuthorizationMethod::TotpV1,
        ) {
            Ok(context) => context,
            Err(_) => {
                self.apply_authorization_denied(
                    session_id,
                    generation,
                    core::DenialCode::PolicyDenied,
                );
                return;
            }
        };
        let mut authorizer_slot = self.totp_authorizers.remove(&service);
        if let Err(error) = totp.authorizer_for_existing(
            &service,
            &mut authorizer_slot,
            peers,
            self.monotonic_clock.now_millis(),
        ) {
            tracing::debug!(%error, "TOTP authorizer setup denied");
            if let Some(existing) = authorizer_slot {
                self.totp_authorizers.insert(service.clone(), existing);
            }
            self.apply_authorization_denied(session_id, generation, core::DenialCode::PolicyDenied);
            return;
        }
        let prompt_result = authorizer_slot.as_mut().map(|authorizer| {
            authorizer.begin(
                context,
                service.clone(),
                connection_id.clone(),
                challenge_id.clone(),
                mono_now,
            )
        });
        let prompt = match prompt_result {
            Some(Ok(prompt)) => prompt,
            Some(Err(error)) => {
                tracing::debug!(%error, "TOTP authorization begin denied");
                if let Some(existing) = authorizer_slot {
                    self.totp_authorizers.insert(service.clone(), existing);
                }
                self.apply_authorization_denied(
                    session_id,
                    generation,
                    core::DenialCode::PolicyDenied,
                );
                return;
            }
            None => {
                self.apply_authorization_denied(
                    session_id,
                    generation,
                    core::DenialCode::PolicyDenied,
                );
                return;
            }
        };
        let remaining = prompt.remaining_ms();
        let handle = match ChallengeHandle::new(
            challenge_id.clone(),
            session_id.clone(),
            generation,
            remaining,
        ) {
            Ok(handle) => handle,
            Err(_) => {
                if let Some(existing) = authorizer_slot {
                    self.totp_authorizers.insert(service.clone(), existing);
                }
                self.apply_authorization_denied(
                    session_id,
                    generation,
                    core::DenialCode::PolicyDenied,
                );
                return;
            }
        };
        let Some(authorizer) = authorizer_slot else {
            self.apply_authorization_denied(session_id, generation, core::DenialCode::PolicyDenied);
            return;
        };
        self.totp_authorizers.insert(service.clone(), authorizer);
        self.apply_input(
            Input::Completion(Completion::new(
                session_id.clone(),
                generation,
                CompletionPayload::AuthorizationDecided {
                    challenge_id: None,
                    decision: core::AuthorizerDecision::Pending(handle),
                },
            )),
            None,
        );
        let deadline_ms = self
            .monotonic_clock
            .now_millis()
            .saturating_add(remaining.as_millis());
        let sent = self
            .sessions
            .get(&session_id)
            .and_then(|entry| entry.cmd_tx.as_ref())
            .is_some_and(|tx| {
                tx.try_send(SessionCmd::TotpChallenge {
                    challenge: challenge_id.as_str().to_owned(),
                    remaining_ms: remaining.as_millis(),
                })
                .is_ok()
            });
        if !sent {
            if let Some(authorizer) = self.totp_authorizers.get_mut(&service) {
                authorizer.cancel(&session_id);
            }
            self.totp_pending.remove(&session_id);
            self.apply_input(
                Input::Completion(Completion::new(
                    session_id,
                    generation,
                    CompletionPayload::AuthorizationDecided {
                        challenge_id: Some(challenge_id),
                        decision: core::AuthorizerDecision::Denied(core::DenialCode::PolicyDenied),
                    },
                )),
                None,
            );
            return;
        }
        self.totp_pending.insert(
            session_id.clone(),
            TotpPendingRuntime {
                service: service.clone(),
                challenge_id,
                connection_id,
                deadline_ms,
            },
        );
        tracing::debug!(
            session_id = %session_id,
            service = %service,
            "TOTP challenge issued"
        );
    }

    fn effect_begin_authorization(
        &mut self,
        session_id: CoreSessionId,
        generation: CoreGeneration,
        service: core::ServiceName,
        peer: core::VerifiedPeer,
        method: core::AuthorizationMethod,
        dtls_bound: bool,
    ) {
        if method == core::AuthorizationMethod::TotpV1 {
            self.effect_begin_totp_authorization(session_id, generation, service, peer, dtls_bound);
            return;
        }
        let policy = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            auth.listener_policy(service.as_str())
        };
        let decision = match policy {
            Ok(policy) => match core::DeviceV1Authorizer::new(policy) {
                Ok(mut authorizer) => match core::VerifiedSessionContext::new(
                    session_id.clone(),
                    generation,
                    peer,
                    dtls_bound,
                    method,
                ) {
                    Ok(context) => {
                        let admission = core::SessionAuthorizer::begin(&mut authorizer, context);
                        core::AuthorizerDecision::from_admission(admission)
                    }
                    Err(_) => core::AuthorizerDecision::Denied(core::DenialCode::InvalidContext),
                },
                Err(_) => core::AuthorizerDecision::Denied(core::DenialCode::UnsupportedMethod),
            },
            Err(_) => core::AuthorizerDecision::Denied(core::DenialCode::UnsupportedMethod),
        };
        self.apply_input(
            Input::Completion(Completion::new(
                session_id,
                generation,
                CompletionPayload::AuthorizationDecided {
                    challenge_id: None,
                    decision,
                },
            )),
            None,
        );
    }

    fn effect_send_ready(
        &mut self,
        session_id: CoreSessionId,
        generation: CoreGeneration,
        service: core::ServiceName,
        peer: core::DeviceId,
        max_streams: usize,
        initial_receive_credit: u32,
    ) {
        let _ = (service, peer);
        let auth = match self
            .machine
            .admission(&session_id)
            .and_then(|admission| admission.authorized_session().cloned())
        {
            Some(auth) => auth,
            None => return,
        };
        let Some(release_deadline) = self
            .machine
            .admission(&session_id)
            .and_then(|admission| admission.lease_release_deadline())
        else {
            return;
        };
        let expiry = Arc::new(LeaseDeadlineGuard::new(
            self.monotonic_clock.clone(),
            self.monotonic_origin_ms
                .saturating_add(release_deadline.as_millis()),
        ));
        let ready = match self.sessions.get_mut(&session_id) {
            Some(entry) => {
                let cmd_tx = entry.cmd_tx.clone();
                let bind = entry.bind.clone();
                let pin = entry.pin.clone();
                entry.lease_expiry = Some(Arc::clone(&expiry));
                match (cmd_tx, bind, pin) {
                    (Some(cmd_tx), Some(bind), Some(pin)) => Some((cmd_tx, bind, pin)),
                    _ => None,
                }
            }
            None => None,
        };
        let Some((cmd_tx, bind, pin)) = ready else {
            self.report_session_failure(
                session_id,
                generation,
                "listener session driver or bind state is unavailable".into(),
            );
            return;
        };
        let _ = self.deliver_session_cmd(
            session_id,
            generation,
            cmd_tx,
            SessionCmd::ListenerReady {
                max_streams: max_streams as u32,
                initial_receive_credit,
                auth,
                bind,
                pin,
                peer_ip: "127.0.0.1".parse().expect("loopback ip"),
                config: session_config(),
                expiry: Some(expiry),
                daemon_budget: Arc::clone(&self.daemon_queue_budget),
            },
            "listener session driver is unavailable",
        );
    }

    fn peer_fingerprint(&self, peer: &core::DeviceId) -> String {
        let auth = self.auth.lock().expect("auth mutex poisoned");
        if let Some(fingerprint) = auth.approved_key_fingerprint(peer.as_str()) {
            return fingerprint.to_owned();
        }
        auth.devices
            .get(peer.as_str())
            .and_then(|device| device.key.as_deref())
            .and_then(|key| mxcat_matrix::identity::DeviceKey::parse(key).ok())
            .map(|key| key.full_fingerprint())
            .unwrap_or_else(|| "verified-peer".to_owned())
    }

    fn spawn_send_protocol(&self, recipient: &str, message: Message, failure: Option<SendFailure>) {
        let backend = self.backend.clone();
        let tx = self.tx.clone();
        let recipient = recipient.to_owned();
        tokio::spawn(async move {
            if let Err(error) = backend.send_protocol(&recipient, message).await {
                tracing::debug!(%error, "protocol send failed");
                if let Some(failure) = failure {
                    match failure {
                        SendFailure::Grant {
                            session_id,
                            generation,
                        } => {
                            let _ = tx
                                .send(ActorMsg::GrantSendFailed {
                                    session_id,
                                    generation,
                                })
                                .await;
                        }
                        SendFailure::Reserve(attempt_id) => {
                            let _ = tx
                                .send(ActorMsg::ReserveSendFailed {
                                    attempt_id,
                                    detail: error.to_string(),
                                })
                                .await;
                        }
                    }
                }
            }
        });
    }

    fn report_session_failure(
        &self,
        session_id: CoreSessionId,
        generation: CoreGeneration,
        detail: String,
    ) {
        let actor_tx = self.tx.clone();
        tokio::spawn(async move {
            let _ = actor_tx
                .send(ActorMsg::Session(SessionMsg::NegotiationFailed {
                    session_id,
                    generation,
                    detail,
                }))
                .await;
        });
    }

    /// Deliver a critical session setup/control command without silently
    /// dropping it when the bounded driver channel is full. A closed driver
    /// channel reports a session failure back to the actor.
    fn deliver_session_cmd(
        &self,
        session_id: CoreSessionId,
        generation: CoreGeneration,
        tx: mpsc::Sender<SessionCmd>,
        command: SessionCmd,
        detail: &'static str,
    ) -> bool {
        match tx.try_send(command) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(command)) => {
                let actor_tx = self.tx.clone();
                let detail = detail.to_owned();
                tokio::spawn(async move {
                    let sent = tokio::time::timeout(Duration::from_secs(5), tx.send(command))
                        .await
                        .is_ok_and(|result| result.is_ok());
                    if !sent {
                        let _ = actor_tx
                            .send(ActorMsg::Session(SessionMsg::NegotiationFailed {
                                session_id,
                                generation,
                                detail,
                            }))
                            .await;
                    }
                });
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.report_session_failure(session_id, generation, detail.to_owned());
                false
            }
        }
    }

    fn purge_pending_discovery_device(&mut self, device: &core::DeviceId) {
        for pending in self.pending_discoveries.values_mut() {
            pending
                .offers
                .retain(|(_, offer_device), _| offer_device != device.as_str());
        }
    }

    fn send_cancel_notice(
        &self,
        device: &core::DeviceId,
        service: &core::ServiceName,
        attempt_id: &core::AttemptId,
    ) {
        let now = proto::now_ms();
        if let Ok(message) = proto::message_cancel(device.as_str(), service, attempt_id, now) {
            self.spawn_send_protocol(device.as_str(), message, None);
        }
    }

    fn set_job_state(&self, daemon_job_id: &str, state: &str) {
        if let Some(job) = self.jobs.get(daemon_job_id) {
            job.events.state(state);
        }
    }

    fn set_job_state_by_attempt(&self, attempt_id: &core::AttemptId, state: &str) {
        if let Some(attempt) = self.attempts.get(attempt_id) {
            self.set_job_state(&attempt.daemon_job_id, state);
        }
    }

    fn finish_job(&mut self, daemon_job_id: &str, result: Result<(), IpcError>) {
        let stale: Vec<String> = self
            .connector_prompts
            .iter()
            .filter(|(_, prompt)| prompt.job_id == daemon_job_id)
            .map(|(nonce, _)| nonce.clone())
            .collect();
        for nonce in stale {
            self.remove_connector_prompt(&nonce);
        }
        // Every job exit tears down any sessions/listener driver still bound
        // to the job, so policy/authorization failures cannot leak a live
        // session, driver task, TOTP response flag or ServiceActive identity.
        let session_ids: Vec<CoreSessionId> = self
            .sessions
            .iter()
            .filter(|(_, entry)| entry.daemon_job_id == daemon_job_id)
            .map(|(session_id, _)| session_id.clone())
            .collect();
        for session_id in session_ids {
            let _ = self.teardown_session(&session_id, true);
        }
        self.totp_connector_responded
            .retain(|session_id| self.sessions.contains_key(session_id));
        if let Some(mut job) = self.jobs.remove(daemon_job_id) {
            if self.job_by_name.get(&job.name).map(String::as_str) == Some(daemon_job_id) {
                self.job_by_name.remove(&job.name);
            }
            if let Some(reply) = job.completion.take() {
                let _ = reply.send(result);
            }
        }
        if let Some(waiters) = self.job_stop_waiters.remove(daemon_job_id) {
            for waiter in waiters {
                let _ = waiter.send(());
            }
        }
    }

    fn fail_attempt(&mut self, attempt_id: core::AttemptId, error: EngineError) {
        let Some(request_id) = self
            .attempts
            .get(&attempt_id)
            .map(|attempt| attempt.request_id.clone())
        else {
            return;
        };
        self.attempt_failures.insert(attempt_id.clone(), error);
        self.apply_input(
            Input::Command(CoreMachineCommand::CancelRequest(request_id)),
            None,
        );
        if let Some(error) = self.attempt_failures.remove(&attempt_id)
            && let Some(attempt) = self.attempts.remove(&attempt_id)
        {
            self.reserve_info.remove(attempt.request_id.as_str());
            self.finish_job(&attempt.daemon_job_id, Err(error.to_ipc_error()));
        }
    }

    fn update_listener_stats_after_remove(&self, daemon_job_id: &str) {
        if let Some(job) = self.jobs.get(daemon_job_id) {
            let mut streams = 0;
            let mut bytes_in = 0;
            let mut bytes_out = 0;
            for entry in self
                .sessions
                .values()
                .filter(|entry| entry.daemon_job_id == daemon_job_id)
            {
                streams += entry.stats.0;
                bytes_in += entry.stats.1;
                bytes_out += entry.stats.2;
            }
            job.events.stats(streams, bytes_in, bytes_out);
        }
    }

    fn on_tick(&mut self) {
        let now = self.now_tick();
        self.run_timers(now);
    }

    /// Check overdue sessions and timers before dispatching or admitting work.
    ///
    /// A suspend/resume jump advances the suspend-aware clock without waking
    /// tokio timers. Running the timer tick synchronously first ensures an
    /// expired lease frees capacity and closes streams before a new
    /// reservation, discovery offer, or other work is handled.
    fn expire_overdue_before_dispatch(&mut self) {
        let now = self.now_tick();
        let discovery_overdue = self
            .pending_discoveries
            .values()
            .any(|pending| pending.deadline <= now);
        let now_ms = self.monotonic_clock.now_millis();
        let totp_overdue = self
            .totp_pending
            .values()
            .any(|pending| now_ms >= pending.deadline_ms)
            || self
                .connector_prompts
                .values()
                .any(|prompt| now_ms >= prompt.expires_ms);
        if discovery_overdue || totp_overdue || self.machine.has_overdue_timers(now) {
            self.run_timers(now);
        }
    }

    fn run_timers(&mut self, now: Tick) {
        self.expire_pending_discoveries(now);
        self.expire_totp_deadlines(now);
        self.expire_connector_prompts();
        self.schedule_turn_refreshes();
        self.apply_input(Input::Timer(TimerTick::Tick), None);
    }

    fn expire_pending_discoveries(&mut self, now: Tick) {
        let expired: Vec<String> = self
            .pending_discoveries
            .iter()
            .filter(|(_, pending)| now >= pending.deadline)
            .map(|(id, _)| id.clone())
            .collect();
        for request_id in expired {
            if let Some(pending) = self.pending_discoveries.remove(&request_id) {
                let services = {
                    let auth = self.auth.lock().expect("auth mutex poisoned");
                    pending
                        .offers
                        .into_values()
                        .filter(|offer| auth.is_approved(&offer.device))
                        .collect()
                };
                let _ = pending.reply.send(Ok(IpcResult::Discovered { services }));
            }
        }
    }

    fn schedule_turn_refreshes(&mut self) {
        let now_ms = self.clock.now_ms();
        let due: Vec<CoreSessionId> = self
            .sessions
            .iter()
            .filter(|(_, entry)| {
                !entry.turn_refresh_pending
                    && match (entry.turn_refresh_at_ms, entry.turn_expires_at_ms) {
                        (Some(refresh_at_ms), _) => now_ms >= refresh_at_ms,
                        (None, Some(expires_at_ms)) => now_ms >= expires_at_ms,
                        (None, None) => false,
                    }
            })
            .map(|(id, _)| id.clone())
            .collect();
        for session_id in due {
            let Some(entry) = self.sessions.get_mut(&session_id) else {
                continue;
            };
            let Some(tx) = &entry.cmd_tx else {
                continue;
            };
            if tx.try_send(SessionCmd::RefreshTurn { now_ms }).is_ok() {
                entry.turn_refresh_pending = true;
            }
        }
    }

    fn handle_discover(
        &mut self,
        connection_id: u64,
        service: Option<String>,
        timeout_ms: u64,
        reply: oneshot::Sender<Result<IpcResult, EngineError>>,
    ) {
        if timeout_ms == 0 || timeout_ms > MAX_DISCOVERY_TIMEOUT_MS {
            let _ = reply.send(Err(EngineError::InvalidRequest(format!(
                "discovery timeout must be between 1 and {MAX_DISCOVERY_TIMEOUT_MS} ms"
            ))));
            return;
        }
        if self.pending_discoveries.len() >= MAX_PENDING_DISCOVERIES {
            let _ = reply.send(Err(EngineError::Busy(
                "too many pending discovery requests; retry".into(),
            )));
            return;
        }
        if self.store_handle().is_some_and(|store| store.is_locked()) {
            let _ = reply.send(Err(EngineError::StoreLocked(
                "profile store is locked; passphrase required".into(),
            )));
            return;
        }
        let auth = self.auth.lock().expect("auth mutex poisoned");
        if let Err(error) = auth.credentials() {
            let _ = reply.send(Err(error));
            return;
        }
        let request_hex = match proto::random_hex_16() {
            Ok(hex) => hex,
            Err(error) => {
                let _ = reply.send(Err(error));
                return;
            }
        };
        let request_id = match core::RequestId::new(&request_hex) {
            Ok(id) => id,
            Err(error) => {
                let _ = reply.send(Err(EngineError::Core(error)));
                return;
            }
        };
        let service_core = match service.as_deref() {
            Some(name) => match core::ServiceName::new(name) {
                Ok(name) => Some(name),
                Err(error) => {
                    let _ = reply.send(Err(EngineError::Core(error)));
                    return;
                }
            },
            None => None,
        };
        let own = auth.own_device_id();
        let recipients: Vec<String> = auth
            .approved_peer_ids()
            .into_iter()
            .filter(|device| Some(device.as_str()) != own.as_deref())
            .map(|device| device.to_string())
            .collect();
        drop(auth);
        let now = proto::now_ms();
        for recipient in recipients {
            if let Ok(message) =
                proto::message_discover(&recipient, service_core.as_ref(), &request_id, now)
            {
                self.spawn_send_protocol(&recipient, message, None);
            }
        }
        let deadline = Tick::from_millis(self.now_tick().as_millis().saturating_add(timeout_ms));
        self.pending_discoveries.insert(
            request_id.as_str().to_owned(),
            PendingDiscovery {
                connection_id,
                service: service_core,
                offers: BTreeMap::new(),
                reply,
                deadline,
            },
        );
    }

    fn handle_session_message(&mut self, message: SessionMsg) {
        match message {
            SessionMsg::NegotiationFailed {
                session_id,
                generation,
                detail,
            } => {
                let state = self.machine.admission_state(&session_id);
                let event = if state == Some(core::AdmissionState::Active) {
                    CoreEvent::TerminalFailure {
                        session_id: session_id.clone(),
                        generation,
                    }
                } else {
                    CoreEvent::NegotiationFailed {
                        session_id: session_id.clone(),
                        generation,
                    }
                };
                self.apply_input(Input::Event(event), None);
                if let Some(entry) = self.sessions.remove(&session_id)
                    && entry.role == SessionRoleKind::Connector
                {
                    self.finish_job(
                        &entry.daemon_job_id,
                        Err(EngineError::Negotiation(detail).to_ipc_error()),
                    );
                }
            }
            SessionMsg::NoIcePath {
                session_id,
                generation,
                detail,
            } => {
                let state = self.machine.admission_state(&session_id);
                let event = if state == Some(core::AdmissionState::Active) {
                    CoreEvent::TerminalFailure {
                        session_id: session_id.clone(),
                        generation,
                    }
                } else {
                    CoreEvent::NegotiationFailed {
                        session_id: session_id.clone(),
                        generation,
                    }
                };
                self.apply_input(Input::Event(event), None);
                if let Some(entry) = self.sessions.remove(&session_id)
                    && entry.role == SessionRoleKind::Connector
                {
                    self.finish_job(
                        &entry.daemon_job_id,
                        Err(EngineError::NoIcePath(detail).to_ipc_error()),
                    );
                }
            }
            SessionMsg::Connected {
                session_id,
                generation: _,
                path,
                dtls_bound: _,
            } => {
                if let Some(entry) = self.sessions.get_mut(&session_id) {
                    entry.path = Some(path);
                }
            }
            SessionMsg::Hello {
                session_id,
                generation,
                method,
                dtls_bound,
            } => {
                let Some(entry) = self.sessions.get(&session_id) else {
                    return;
                };
                let peer_device = entry.peer.clone();
                let fingerprint = entry.peer_fingerprint.clone();
                let peer = match self.verified_peer_for(&peer_device, &fingerprint) {
                    Some(peer) => peer,
                    None => return,
                };
                let method = core::AuthorizationMethod::from_identifier(&method);
                self.apply_input(
                    Input::Event(CoreEvent::ControlConfirmed {
                        session_id,
                        generation,
                        peer,
                        method,
                        dtls_bound,
                    }),
                    None,
                );
            }
            SessionMsg::Ready {
                session_id,
                generation,
                path,
            } => self.handle_connector_ready(session_id, generation, path),
            SessionMsg::AuthResponse {
                session_id,
                generation,
                challenge,
                code,
            } => self.handle_totp_auth_response(session_id, generation, challenge, code),
            SessionMsg::TotpChallenge {
                session_id,
                generation,
                challenge,
                remaining_ms,
            } => self.handle_totp_connector_challenge(
                session_id,
                generation,
                challenge,
                remaining_ms,
            ),
            SessionMsg::AuthDenied {
                session_id,
                generation,
                challenge,
            } => self.handle_totp_auth_denied(session_id, generation, challenge),
            SessionMsg::Ping {
                session_id,
                generation,
                nonce,
            } => {
                if let Ok(nonce) = core::PingNonce::parse(&nonce) {
                    self.apply_input(
                        Input::Event(CoreEvent::Ping {
                            session_id,
                            generation,
                            nonce,
                        }),
                        None,
                    );
                }
            }
            SessionMsg::Pong {
                session_id,
                generation,
                nonce,
            } => {
                if let Ok(nonce) = core::PingNonce::parse(&nonce) {
                    self.apply_input(
                        Input::Event(CoreEvent::Pong {
                            session_id,
                            generation,
                            nonce,
                        }),
                        None,
                    );
                    self.heartbeat_pongs_processed
                        .fetch_add(1, Ordering::SeqCst);
                }
            }
            SessionMsg::ControlClosed {
                session_id,
                generation,
                explicit,
            } => {
                let state = self.machine.admission_state(&session_id);
                let entry_info = self
                    .sessions
                    .get(&session_id)
                    .map(|entry| (entry.role, entry.daemon_job_id.clone()));
                match entry_info {
                    Some((SessionRoleKind::Connector, job_id)) => {
                        self.sessions.remove(&session_id);
                        let detail = if explicit {
                            "session closed by peer"
                        } else {
                            "session transport closed"
                        };
                        self.finish_job(
                            &job_id,
                            Err(EngineError::Negotiation(detail.into()).to_ipc_error()),
                        );
                    }
                    Some((SessionRoleKind::Listener, _)) | None => {
                        if explicit {
                            self.apply_input(
                                Input::Event(CoreEvent::ExplicitClose {
                                    session_id: session_id.clone(),
                                    generation,
                                }),
                                None,
                            );
                        } else if state.is_some() {
                            let event = if state == Some(core::AdmissionState::Active) {
                                CoreEvent::TerminalFailure {
                                    session_id: session_id.clone(),
                                    generation,
                                }
                            } else {
                                CoreEvent::NegotiationFailed {
                                    session_id: session_id.clone(),
                                    generation,
                                }
                            };
                            self.apply_input(Input::Event(event), None);
                        } else {
                            self.sessions.remove(&session_id);
                        }
                    }
                }
            }
            SessionMsg::TcpStarted {
                session_id,
                generation: _,
                local_addr,
            } => self.handle_tcp_started(session_id, local_addr),
            SessionMsg::TcpStopped {
                session_id,
                generation,
                reason,
            } => {
                let role = self.sessions.get(&session_id).map(|entry| entry.role);
                match role {
                    Some(SessionRoleKind::Listener) => {
                        if self.machine.admission(&session_id).is_some() {
                            self.apply_input(
                                Input::Event(CoreEvent::TerminalFailure {
                                    session_id: session_id.clone(),
                                    generation,
                                }),
                                None,
                            );
                        }
                    }
                    Some(SessionRoleKind::Connector) => {
                        if let Some(entry) = self.sessions.remove(&session_id) {
                            self.finish_job(
                                &entry.daemon_job_id,
                                Err(EngineError::Negotiation(reason).to_ipc_error()),
                            );
                        }
                    }
                    None => {}
                }
            }
            SessionMsg::Stats {
                session_id,
                generation: _,
                streams,
                bytes_in,
                bytes_out,
            } => {
                let mut daemon_job_id = None;
                let mut role = None;
                if let Some(entry) = self.sessions.get_mut(&session_id) {
                    entry.stats = (streams, bytes_in, bytes_out);
                    daemon_job_id = Some(entry.daemon_job_id.clone());
                    role = Some(entry.role);
                }
                if let Some(job_id) = daemon_job_id {
                    match role {
                        Some(SessionRoleKind::Connector) => {
                            if let Some(job) = self.jobs.get(&job_id) {
                                job.events.stats(streams, bytes_in, bytes_out);
                            }
                        }
                        _ => self.update_listener_stats_after_remove(&job_id),
                    }
                }
            }
            SessionMsg::TurnScheduled {
                session_id,
                generation: _,
                refresh_at_ms,
                expires_at_ms,
            } => {
                if let Some(entry) = self.sessions.get_mut(&session_id) {
                    entry.turn_refresh_at_ms = Some(refresh_at_ms);
                    entry.turn_expires_at_ms = Some(expires_at_ms);
                    entry.turn_refresh_pending = false;
                }
            }
            SessionMsg::TurnRefreshed {
                session_id,
                generation: _,
                refresh_at_ms,
                expires_at_ms,
            } => {
                if let Some(entry) = self.sessions.get_mut(&session_id) {
                    entry.turn_refresh_at_ms = refresh_at_ms;
                    entry.turn_expires_at_ms = expires_at_ms;
                    entry.turn_refresh_pending = false;
                }
            }
        }
    }

    fn verified_peer_for(
        &self,
        device: &core::DeviceId,
        fingerprint: &str,
    ) -> Option<core::VerifiedPeer> {
        let approved = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            auth.is_approved_with_fingerprint(device.as_str(), fingerprint)
        };
        let approval = if approved {
            core::model::PeerApproval::Approved
        } else {
            core::model::PeerApproval::Unapproved
        };
        core::VerifiedPeer::from_adapter(
            device.clone(),
            fingerprint,
            core::model::PeerVerification::Verified,
            approval,
        )
        .ok()
    }

    fn handle_connector_ready(
        &mut self,
        session_id: CoreSessionId,
        generation: CoreGeneration,
        path: String,
    ) {
        self.clear_connector_prompts_for_session(&session_id);
        self.totp_pending.remove(&session_id);
        let Some(entry) = self.sessions.get(&session_id) else {
            return;
        };
        if entry.totp_protected && !self.totp_connector_responded.contains(&session_id) {
            self.fail_connector_session(
                session_id,
                generation,
                EngineError::AuthDenied("TOTP authorization response was not sent".into()),
            );
            return;
        }
        self.totp_connector_responded.remove(&session_id);
        let peer = entry.peer.clone();
        let fingerprint = entry.peer_fingerprint.clone();
        let service_name = entry.service.as_str().to_owned();
        let daemon_job_id = entry.daemon_job_id.clone();
        let totp_protected = entry.totp_protected;
        let connect_bind = entry
            .connect_bind
            .clone()
            .unwrap_or_else(|| BindSpec::loopback(None));
        let allowed_sources = entry.allowed_sources.clone();
        let offered_port = entry.offered_port;
        if let Some(entry) = self.sessions.get_mut(&session_id) {
            entry.path = Some(path);
        }
        let Some(peer_verified) = self.verified_peer_for(&peer, &fingerprint) else {
            if let Some(entry) = self.sessions.remove(&session_id) {
                entry.cancel_driver();
            }
            self.finish_job(
                &daemon_job_id,
                Err(EngineError::AuthDenied("peer is not approved".into()).to_ipc_error()),
            );
            return;
        };
        if !peer_verified.is_approved() {
            if let Some(entry) = self.sessions.remove(&session_id) {
                entry.cancel_driver();
            }
            self.finish_job(
                &daemon_job_id,
                Err(EngineError::AuthDenied("peer is not approved".into()).to_ipc_error()),
            );
            return;
        }
        let stored_policy = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            auth.validate_connector_policy(&service_name, totp_protected)
        };
        if let Err(error) = stored_policy {
            self.finish_job(&daemon_job_id, Err(error.to_ipc_error()));
            return;
        }
        let method = if totp_protected {
            core::AuthorizationMethod::TotpV1
        } else {
            core::AuthorizationMethod::DeviceV1
        };
        let auth_capability = match core::VerifiedSessionContext::new(
            session_id.clone(),
            generation,
            peer_verified,
            true,
            method.clone(),
        ) {
            Ok(context) => match core::auth::authorize_connector_peer(
                method,
                [(peer.clone(), fingerprint.clone())],
                context,
            ) {
                core::Admission::Granted(capability) => capability,
                _ => {
                    self.finish_job(
                        &daemon_job_id,
                        Err(EngineError::AuthDenied(
                            "local connector policy denied session".into(),
                        )
                        .to_ipc_error()),
                    );
                    return;
                }
            },
            Err(_) => {
                self.finish_job(
                    &daemon_job_id,
                    Err(
                        EngineError::AuthDenied("invalid connector session context".into())
                            .to_ipc_error(),
                    ),
                );
                return;
            }
        };
        let offered = offered_port.and_then(|port| core::Port::new(port).ok());
        let effective =
            match prepare_bind(&connect_bind, &allowed_sources, offered, &OsInterfaceLookup) {
                Ok(effective) => effective,
                Err(error) => {
                    if let Some(entry) = self.sessions.remove(&session_id) {
                        entry.cancel_driver();
                    }
                    self.finish_job(&daemon_job_id, Err(IpcError::from_tcp(&error)));
                    return;
                }
            };
        if let Some(warning) = effective.lan_sharing_warning() {
            let Some(events) = self.jobs.get(&daemon_job_id).map(|job| job.events.clone()) else {
                if let Some(entry) = self.sessions.remove(&session_id) {
                    entry.cancel_driver();
                }
                return;
            };
            let cancel = self
                .jobs
                .get(&daemon_job_id)
                .map(|job| job.cancel.clone())
                .unwrap_or_default();
            let handshake_timeout = self
                .sessions
                .get(&session_id)
                .map(|entry| entry.handshake_timeout)
                .unwrap_or(Duration::from_secs(30));
            let cmd_tx = self
                .sessions
                .get(&session_id)
                .and_then(|entry| entry.cmd_tx.clone());
            let session_cancel = self
                .sessions
                .get(&session_id)
                .map(|entry| entry.cancel.clone())
                .unwrap_or_default();
            let warning_rx =
                match events.lan_warning(&effective.effective_bind_description(), &warning) {
                    Ok(receiver) => receiver,
                    Err(detail) => {
                        if let Some(entry) = self.sessions.remove(&session_id) {
                            entry.cancel_driver();
                        }
                        self.finish_job(
                            &daemon_job_id,
                            Err(EngineError::Negotiation(detail).to_ipc_error()),
                        );
                        return;
                    }
                };
            let actor_tx = self.tx.clone();
            let daemon_queue_budget = Arc::clone(&self.daemon_queue_budget);
            tokio::spawn(async move {
                let acknowledged = tokio::select! {
                    biased;
                    () = session_cancel.cancelled() => return,
                    () = cancel.cancelled() => return,
                    result = tokio::time::timeout(handshake_timeout, warning_rx) => {
                        result.is_ok_and(|result| result.is_ok())
                    }
                };
                if !acknowledged {
                    let _ = actor_tx
                        .send(ActorMsg::ConnectorPrepareFailed {
                            session_id,
                            error: EngineError::Negotiation(
                                "LAN-sharing warning was not acknowledged before local bind".into(),
                            )
                            .to_ipc_error(),
                        })
                        .await;
                    return;
                }
                if session_cancel.is_cancelled() {
                    return;
                }
                let bound = match bind_tcp_listener(&effective) {
                    Ok(bound) => bound,
                    Err(error) => {
                        let _ = actor_tx
                            .send(ActorMsg::ConnectorPrepareFailed {
                                session_id,
                                error: IpcError::from_tcp(&error),
                            })
                            .await;
                        return;
                    }
                };
                let listener = match ConnectorListener::from_bound(bound) {
                    Ok(listener) => listener,
                    Err(error) => {
                        let _ = actor_tx
                            .send(ActorMsg::ConnectorPrepareFailed {
                                session_id,
                                error: IpcError::from_tcp(&error),
                            })
                            .await;
                        return;
                    }
                };
                if session_cancel.is_cancelled() {
                    return;
                }
                let Some(cmd_tx) = cmd_tx else {
                    let _ = actor_tx
                        .send(ActorMsg::ConnectorPrepareFailed {
                            session_id,
                            error: EngineError::Daemon(
                                "connector session driver is unavailable".into(),
                            )
                            .to_ipc_error(),
                        })
                        .await;
                    return;
                };
                let sent = tokio::select! {
                    biased;
                    () = session_cancel.cancelled() => return,
                    sent = tokio::time::timeout(
                        Duration::from_secs(5),
                        cmd_tx.send(SessionCmd::ConnectorReady {
                            auth: auth_capability,
                            listener,
                            config: session_config(),
                            daemon_budget: Arc::clone(&daemon_queue_budget),
                        }),
                    ) => sent,
                };
                if !sent.is_ok_and(|result| result.is_ok()) {
                    let _ = actor_tx
                        .send(ActorMsg::ConnectorPrepareFailed {
                            session_id,
                            error: EngineError::Daemon(
                                "connector session driver is unavailable".into(),
                            )
                            .to_ipc_error(),
                        })
                        .await;
                }
            });
            return;
        }
        let bound = match bind_tcp_listener(&effective) {
            Ok(bound) => bound,
            Err(error) => {
                if let Some(entry) = self.sessions.remove(&session_id) {
                    entry.cancel_driver();
                }
                self.finish_job(&daemon_job_id, Err(IpcError::from_tcp(&error)));
                return;
            }
        };
        let listener = match ConnectorListener::from_bound(bound) {
            Ok(listener) => listener,
            Err(error) => {
                if let Some(entry) = self.sessions.remove(&session_id) {
                    entry.cancel_driver();
                }
                self.finish_job(&daemon_job_id, Err(IpcError::from_tcp(&error)));
                return;
            }
        };
        let ready = self
            .sessions
            .get(&session_id)
            .and_then(|entry| entry.cmd_tx.clone());
        match ready {
            Some(tx) => {
                let _ = self.deliver_session_cmd(
                    session_id,
                    generation,
                    tx,
                    SessionCmd::ConnectorReady {
                        auth: auth_capability,
                        listener,
                        config: session_config(),
                        daemon_budget: Arc::clone(&self.daemon_queue_budget),
                    },
                    "connector session driver is unavailable",
                );
            }
            None => self.report_session_failure(
                session_id,
                generation,
                "connector session driver is unavailable".into(),
            ),
        }
    }

    fn handle_tcp_started(
        &mut self,
        session_id: CoreSessionId,
        local_addr: Option<std::net::SocketAddr>,
    ) {
        let Some(entry) = self.sessions.get_mut(&session_id) else {
            return;
        };
        entry.tcp_started = true;
        let role = entry.role;
        let daemon_job_id = entry.daemon_job_id.clone();
        let peer = entry.peer.to_string();
        let path = entry.path.clone();
        if let Some(job) = self.jobs.get(&daemon_job_id) {
            match role {
                SessionRoleKind::Listener => {
                    job.events.ready(None, Some(peer), path);
                    job.events.state("active");
                }
                SessionRoleKind::Connector => {
                    let local = local_addr.map(|addr| addr.to_string());
                    job.events.ready(local, Some(peer), path);
                    job.events.state("active");
                }
            }
        }
    }

    fn handle_inbound_protocol(&mut self, inbound: InboundProtocol) {
        let now = proto::now_ms();
        let kind = inbound.message.kind.as_str();
        let peer_device = inbound.sender_device.as_str();
        tracing::debug!(
            kind,
            peer_device = %peer_device,
            service = ?inbound.message.service.as_ref().map(|value| value.as_str()),
            session = ?inbound.message.session.as_ref().map(|value| value.as_str()),
            attempt = ?inbound.message.attempt.as_ref().map(|value| value.as_str()),
            instance = ?inbound.message.instance.as_ref().map(|value| value.as_str()),
            "received inbound protocol message"
        );
        if let Err(error) = inbound
            .message
            .validate_freshness(TimestampMs::from_millis(now))
        {
            tracing::debug!(
                kind,
                peer_device = %peer_device,
                service = ?inbound.message.service.as_ref().map(|value| value.as_str()),
                session = ?inbound.message.session.as_ref().map(|value| value.as_str()),
                attempt = ?inbound.message.attempt.as_ref().map(|value| value.as_str()),
                instance = ?inbound.message.instance.as_ref().map(|value| value.as_str()),
                %error,
                reason = "invalid_or_stale",
                "dropped inbound protocol message"
            );
            return;
        }
        let expected_role = match inbound.message.kind {
            MessageKind::Offer
            | MessageKind::Busy
            | MessageKind::Reject
            | MessageKind::Grant
            | MessageKind::RtcAnswer => Some(PeerRole::Listener),
            MessageKind::Discover | MessageKind::Reserve | MessageKind::RtcOffer => {
                Some(PeerRole::Connector)
            }
            MessageKind::Ice | MessageKind::IceDone | MessageKind::Cancel | MessageKind::Close => {
                None
            }
        };
        if let Some(expected_role) = expected_role
            && let Err(error) = inbound.message.validate_for_role(expected_role)
        {
            tracing::debug!(
                kind,
                peer_device = %peer_device,
                service = ?inbound.message.service.as_ref().map(|value| value.as_str()),
                session = ?inbound.message.session.as_ref().map(|value| value.as_str()),
                attempt = ?inbound.message.attempt.as_ref().map(|value| value.as_str()),
                instance = ?inbound.message.instance.as_ref().map(|value| value.as_str()),
                expected_role = ?expected_role,
                %error,
                reason = "wrong_role",
                "dropped inbound protocol message"
            );
            return;
        }
        let sender_device = inbound.sender_device.clone();
        let Some(sender_key) = mxcat_matrix::identity::DeviceKey::parse(&inbound.sender_key).ok()
        else {
            log_inbound_protocol_drop(&inbound.message, &sender_device, "invalid_sender_key");
            return;
        };
        let sender_key_fingerprint = sender_key.full_fingerprint();
        if sender_device.is_empty() || inbound.sender_key_fingerprint != sender_key_fingerprint {
            log_inbound_protocol_drop(&inbound.message, &sender_device, "sender_key_mismatch");
            return;
        }
        let local_approved = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            auth.is_approved_with_fingerprint(&sender_device, &sender_key_fingerprint)
        };
        let Ok(device) = core::DeviceId::new(&sender_device) else {
            log_inbound_protocol_drop(&inbound.message, &sender_device, "invalid_sender_device");
            return;
        };
        let verification = if inbound.verified {
            core::model::PeerVerification::Verified
        } else {
            core::model::PeerVerification::Unverified
        };
        let approval = if inbound.approved && local_approved {
            core::model::PeerApproval::Approved
        } else {
            core::model::PeerApproval::Unapproved
        };
        let Ok(peer) = core::VerifiedPeer::from_adapter(
            device,
            sender_key_fingerprint,
            verification,
            approval,
        ) else {
            log_inbound_protocol_drop(&inbound.message, &sender_device, "invalid_peer_identity");
            return;
        };
        let message = inbound.message;
        match message.kind {
            MessageKind::Discover => self.inbound_discover(&message, &peer),
            MessageKind::Offer => self.inbound_offer(&message, &peer),
            MessageKind::Reserve => self.inbound_reserve(&message, &peer),
            MessageKind::Busy | MessageKind::Reject => self.inbound_refusal(&message, &peer),
            MessageKind::Grant => self.inbound_grant(&message, &peer),
            MessageKind::RtcOffer => self.inbound_rtc_offer(&message, &peer),
            MessageKind::RtcAnswer => self.inbound_rtc_answer(&message, &peer),
            MessageKind::Ice | MessageKind::IceDone => self.inbound_ice(&message, &peer),
            MessageKind::Cancel => {
                log_inbound_protocol_outcome(&message, peer.device_id().as_str(), "ignored_cancel");
            }
            MessageKind::Close => self.inbound_close(&message, &peer),
        }
    }

    fn inbound_discover(&mut self, message: &Message, peer: &core::VerifiedPeer) {
        let peer_device = peer.device_id().as_str();
        if !peer.is_verified() || !peer.is_approved() {
            log_inbound_protocol_drop(message, peer_device, "unverified_or_unapproved_peer");
            return;
        }
        let Ok(request_id) = proto::core_request_id_from_message(&message.id) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_request_id");
            return;
        };
        match &message.service {
            Some(service_proto) => {
                let Ok(service) = core::ServiceName::new(service_proto.as_str()) else {
                    log_inbound_protocol_drop(message, peer_device, "invalid_service");
                    return;
                };
                let Some(listener) = self.listeners.get(&service) else {
                    log_inbound_protocol_drop(message, peer_device, "unknown_listener");
                    return;
                };
                let generation = listener.generation;
                self.apply_input(
                    Input::Event(CoreEvent::Offer {
                        service,
                        request_id,
                        generation,
                        peer: peer.clone(),
                    }),
                    None,
                );
                log_inbound_protocol_outcome(message, peer_device, "dispatched_offer");
            }
            None => {
                self.apply_input(
                    Input::Event(CoreEvent::ListServices {
                        request_id,
                        peer: peer.clone(),
                    }),
                    None,
                );
                log_inbound_protocol_outcome(message, peer_device, "dispatched_list_services");
            }
        }
    }

    fn inbound_offer(&mut self, message: &Message, peer: &core::VerifiedPeer) {
        let peer_device = peer.device_id().as_str();
        if !peer.is_verified() || !peer.is_approved() {
            log_inbound_protocol_drop(message, peer_device, "unverified_or_unapproved_peer");
            return;
        }
        let Some(service_proto) = &message.service else {
            log_inbound_protocol_drop(message, peer_device, "missing_service");
            return;
        };
        let Ok(service) = core::ServiceName::new(service_proto.as_str()) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_service");
            return;
        };
        let Some(request_id_proto) = &message.request_id else {
            log_inbound_protocol_drop(message, peer_device, "missing_request_id");
            return;
        };
        let Ok(request_id) = proto::core_request_id(request_id_proto) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_request_id");
            return;
        };
        let Some(instance) = &message.instance else {
            log_inbound_protocol_drop(message, peer_device, "missing_instance");
            return;
        };
        let Ok(generation) = proto::instance_generation(instance) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_instance");
            return;
        };
        let Some(port_proto) = message.port else {
            log_inbound_protocol_drop(message, peer_device, "missing_port");
            return;
        };
        let Ok(port) = core::Port::new(port_proto.get()) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_port");
            return;
        };
        let Some(mode_proto) = message.mode else {
            log_inbound_protocol_drop(message, peer_device, "missing_mode");
            return;
        };
        let mode = proto::core_mode(mode_proto);
        let available = matches!(
            message.availability,
            Some(mxcat_protocol::Availability::Available)
        );
        let offer = core::DiscoveryOffer::new(
            service,
            request_id.clone(),
            generation,
            peer.clone(),
            port,
            mode,
            available,
        );
        if offer.validate().is_err() {
            log_inbound_protocol_drop(message, peer_device, "invalid_discovery_offer");
            return;
        }
        if let Some(pending) = self.pending_discoveries.get_mut(request_id.as_str()) {
            if pending
                .service
                .as_ref()
                .is_some_and(|wanted| wanted != offer.service())
            {
                log_inbound_protocol_drop(message, peer_device, "discovery_service_mismatch");
                return;
            }
            let mode_text = match mode {
                CoreMode::Exclusive => "exclusive",
                CoreMode::Multi { .. } => "multi",
            };
            let availability = if available { "available" } else { "busy" };
            let key = (
                offer.service().as_str().to_owned(),
                peer.device_id().to_string(),
            );
            if pending.offers.contains_key(&key)
                || pending.offers.len() < mxcat_core::MAX_DISCOVERY_OFFERS
            {
                pending.offers.insert(
                    key,
                    IpcDiscoveryOffer {
                        service: offer.service().as_str().to_owned(),
                        device: peer.device_id().to_string(),
                        principal_kind: None,
                        principal_fingerprint: None,
                        port: port.get(),
                        mode: mode_text.to_owned(),
                        availability: availability.to_owned(),
                    },
                );
            }
        }
        self.apply_input(Input::Event(CoreEvent::DiscoveryOffer { offer }), None);
        log_inbound_protocol_outcome(message, peer_device, "dispatched_offer_reply");
    }

    fn inbound_reserve(&mut self, message: &Message, peer: &core::VerifiedPeer) {
        let peer_device = peer.device_id().as_str();
        if !peer.is_verified() || !peer.is_approved() {
            log_inbound_protocol_drop(message, peer_device, "unverified_or_unapproved_peer");
            return;
        }
        let Some(service_proto) = &message.service else {
            log_inbound_protocol_drop(message, peer_device, "missing_service");
            return;
        };
        let Ok(service) = core::ServiceName::new(service_proto.as_str()) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_service");
            return;
        };
        let Some(request_id_proto) = &message.request_id else {
            log_inbound_protocol_drop(message, peer_device, "missing_request_id");
            return;
        };
        let Ok(request_id) = proto::core_request_id(request_id_proto) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_request_id");
            return;
        };
        let Some(instance) = &message.instance else {
            log_inbound_protocol_drop(message, peer_device, "missing_instance");
            return;
        };
        let Ok(generation) = proto::instance_generation(instance) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_instance");
            return;
        };
        let now = proto::now_ms();
        match self.listeners.get(&service) {
            None => {
                if let Ok(reply) = proto::message_refusal(
                    peer_device,
                    &service,
                    &request_id,
                    generation,
                    core::ReserveRefusal::NoSuchService,
                    None,
                    now,
                ) {
                    self.spawn_send_protocol(peer_device, reply, None);
                    log_inbound_protocol_outcome(
                        message,
                        peer_device,
                        "sent_no_such_service_refusal",
                    );
                } else {
                    log_inbound_protocol_drop(message, peer_device, "refusal_build_failed");
                }
                return;
            }
            Some(listener) if listener.generation != generation => {
                if let Ok(reply) = proto::message_refusal(
                    peer_device,
                    &service,
                    &request_id,
                    generation,
                    core::ReserveRefusal::StaleInstance,
                    None,
                    now,
                ) {
                    self.spawn_send_protocol(peer_device, reply, None);
                    log_inbound_protocol_outcome(
                        message,
                        peer_device,
                        "sent_stale_instance_refusal",
                    );
                } else {
                    log_inbound_protocol_drop(message, peer_device, "refusal_build_failed");
                }
                return;
            }
            Some(_) => {}
        }
        self.apply_input(
            Input::Event(CoreEvent::Reserve {
                service,
                request_id,
                generation,
                peer: peer.clone(),
            }),
            None,
        );
        log_inbound_protocol_outcome(message, peer_device, "dispatched_reserve");
    }

    fn inbound_refusal(&mut self, message: &Message, peer: &core::VerifiedPeer) {
        let peer_device = peer.device_id().as_str();
        let Some(service_proto) = &message.service else {
            log_inbound_protocol_drop(message, peer_device, "missing_service");
            return;
        };
        let Ok(service) = core::ServiceName::new(service_proto.as_str()) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_service");
            return;
        };
        let Some(request_id_proto) = &message.request_id else {
            log_inbound_protocol_drop(message, peer_device, "missing_request_id");
            return;
        };
        let Ok(request_id) = proto::core_request_id(request_id_proto) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_request_id");
            return;
        };
        let Some(instance) = &message.instance else {
            log_inbound_protocol_drop(message, peer_device, "missing_instance");
            return;
        };
        let Ok(generation) = proto::instance_generation(instance) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_instance");
            return;
        };
        let Some(reason) = message.reason else {
            log_inbound_protocol_drop(message, peer_device, "missing_reason");
            return;
        };
        let retry_after = message
            .retry_after_ms
            .map(|value| core::DurationMs::from_millis(value.as_millis()));
        self.apply_input(
            Input::Event(CoreEvent::ReserveRefused {
                service,
                request_id,
                generation,
                peer: peer.clone(),
                reason: proto::core_refusal(reason),
                retry_after,
            }),
            None,
        );
        log_inbound_protocol_outcome(message, peer_device, "dispatched_refusal");
    }

    fn inbound_grant(&mut self, message: &Message, peer: &core::VerifiedPeer) {
        let peer_device = peer.device_id().as_str();
        if !peer.is_verified() || !peer.is_approved() {
            log_inbound_protocol_drop(message, peer_device, "unverified_or_unapproved_peer");
            return;
        }
        let Some(service_proto) = &message.service else {
            log_inbound_protocol_drop(message, peer_device, "missing_service");
            return;
        };
        let Ok(service) = core::ServiceName::new(service_proto.as_str()) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_service");
            return;
        };
        let Some(request_id_proto) = &message.request_id else {
            log_inbound_protocol_drop(message, peer_device, "missing_request_id");
            return;
        };
        let Ok(request_id) = proto::core_request_id(request_id_proto) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_request_id");
            return;
        };
        let Some(instance) = &message.instance else {
            log_inbound_protocol_drop(message, peer_device, "missing_instance");
            return;
        };
        let Ok(generation) = proto::instance_generation(instance) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_instance");
            return;
        };
        let Some(session_proto) = &message.session else {
            log_inbound_protocol_drop(message, peer_device, "missing_session");
            return;
        };
        let Ok(session_id) = proto::core_session_id(session_proto) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_session");
            return;
        };
        let handshake = message
            .handshake_limit_ms
            .map(|value| Duration::from_millis(value.as_millis()))
            .unwrap_or(Duration::from_secs(30));
        let heartbeat = message
            .heartbeat_ms
            .map(|value| Duration::from_millis(value.as_millis()))
            .unwrap_or(Duration::from_secs(20));
        let lease_timeout = message
            .lease_timeout_ms
            .map(|value| Duration::from_millis(value.as_millis()))
            .unwrap_or(Duration::from_secs(120));
        let authorization_method = message
            .authorization_method
            .map(|method| core::AuthorizationMethod::from_identifier(&method.to_string()))
            .unwrap_or(core::AuthorizationMethod::DeviceV1);
        let attempt_matches = |attempt: &AttemptInfo| {
            attempt.request_id == request_id
                && attempt.service == service
                && attempt.selected_device.as_ref() == Some(peer.device_id())
        };
        let matched_attempt = self
            .attempts
            .iter()
            .find(|(_, attempt)| attempt_matches(attempt))
            .map(|(id, attempt)| (id.clone(), attempt.totp_stdin));
        if !authorization_method.is_supported()
            || (authorization_method.is_totp_v1() && !totp::enabled())
        {
            if let Some((attempt_id, _)) = matched_attempt {
                self.fail_attempt(attempt_id, EngineError::Totp(TotpRuntimeError::Unsupported));
            }
            log_inbound_protocol_drop(message, peer_device, "unsupported_grant_method");
            return;
        }
        if authorization_method.is_device_v1()
            && matched_attempt
                .as_ref()
                .is_some_and(|(_, totp_stdin)| *totp_stdin)
        {
            if let Some((attempt_id, _)) = matched_attempt {
                self.fail_attempt(
                    attempt_id,
                    EngineError::InvalidRequest(
                        "listener does not require TOTP; input was not consumed".into(),
                    ),
                );
            }
            log_inbound_protocol_drop(message, peer_device, "totp_input_not_required");
            return;
        }
        if matched_attempt.is_none() {
            log_inbound_protocol_drop(message, peer_device, "unknown_or_mismatched_attempt");
            return;
        }
        if self.sessions.contains_key(&session_id)
            || self.machine.admission(&session_id).is_some()
            || self.grant_params.contains_key(&session_id)
        {
            log_inbound_protocol_drop(message, peer_device, "duplicate_session_id");
            return;
        }
        self.grant_params.insert(
            session_id.clone(),
            GrantParams {
                handshake_timeout: handshake,
                heartbeat,
                lease_timeout,
                authorization_method,
            },
        );
        self.apply_input(
            Input::Event(CoreEvent::ReserveGranted {
                service,
                request_id,
                generation,
                session_id: session_id.clone(),
                peer: peer.clone(),
            }),
            None,
        );
        if self.grant_params.remove(&session_id).is_some() {
            log_inbound_protocol_drop(message, peer_device, "grant_rejected_cleaned");
        } else {
            log_inbound_protocol_outcome(message, peer_device, "dispatched_grant");
        }
    }

    fn extract_inbound_sdp(
        &mut self,
        message: &Message,
        session_id: &CoreSessionId,
    ) -> Option<String> {
        if let Some(sdp) = &message.sdp {
            return Some(sdp.as_str().to_owned());
        }
        let fragment = message.sdp_fragment.as_ref()?;
        let now = proto::now_ms();
        let entry = self.sessions.get_mut(session_id)?;
        if entry.reassembler.is_none() {
            let proto_session = proto::proto_session_id(session_id).ok()?;
            let deadline = now.saturating_add(entry.handshake_timeout.as_millis() as u64);
            entry.reassembler = Some(SdpReassembler::new(
                proto_session,
                TimestampMs::from_millis(deadline),
            ));
        }
        let reassembler = entry.reassembler.as_mut()?;
        match reassembler.accept_fragment(TimestampMs::from_millis(now), fragment) {
            Ok(Some(sdp)) => Some(sdp.as_str().to_owned()),
            Ok(None) => None,
            Err(error) => {
                tracing::debug!(%error, "rejected SDP fragment");
                None
            }
        }
    }

    fn first_fingerprint(message: &Message) -> Option<mxcat_rtc::DtlsFingerprint> {
        let fingerprints = message.dtls_fingerprints.as_ref()?;
        let first = fingerprints.first()?;
        proto::rtc_fingerprint(first).ok()
    }

    fn inbound_rtc_offer(&mut self, message: &Message, peer: &core::VerifiedPeer) {
        let peer_device = peer.device_id().as_str();
        if !peer.is_verified() || !peer.is_approved() {
            log_inbound_protocol_drop(message, peer_device, "unverified_or_unapproved_peer");
            return;
        }
        let Some(session_proto) = &message.session else {
            log_inbound_protocol_drop(message, peer_device, "missing_session");
            return;
        };
        let Ok(session_id) = proto::core_session_id(session_proto) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_session");
            return;
        };
        let Some(attempt_proto) = &message.attempt else {
            log_inbound_protocol_drop(message, peer_device, "missing_attempt");
            return;
        };
        let Ok(attempt_id) = core::AttemptId::new(attempt_proto.as_str()) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_attempt");
            return;
        };
        let Some(expected_fingerprint) = Self::first_fingerprint(message) else {
            log_inbound_protocol_drop(message, peer_device, "missing_fingerprint");
            return;
        };
        let Some(entry) = self.sessions.get(&session_id) else {
            log_inbound_protocol_drop(message, peer_device, "unknown_session");
            return;
        };
        if entry.role != SessionRoleKind::Listener || entry.peer != *peer.device_id() {
            log_inbound_protocol_drop(message, peer_device, "session_role_or_peer_mismatch");
            return;
        }
        if entry.cmd_tx.is_some() {
            log_inbound_protocol_drop(message, peer_device, "session_driver_already_active");
            return;
        }
        let generation = entry.generation;
        let service = entry.service.clone();
        let peer_text = entry.peer.to_string();
        let handshake_timeout = entry.handshake_timeout;
        let Some(offer_sdp) = self.extract_inbound_sdp(message, &session_id) else {
            log_inbound_protocol_drop(
                message,
                peer_device,
                "missing_or_incomplete_offer_description",
            );
            return;
        };
        if let Some(entry) = self.sessions.get_mut(&session_id) {
            entry.attempt_id = Some(attempt_id.clone());
        }
        self.apply_input(
            Input::Event(CoreEvent::NegotiationStarted {
                session_id: session_id.clone(),
                generation,
            }),
            None,
        );
        let Some((ice, network_consent, events)) = self.listeners.get(&service).map(|listener| {
            let events = self
                .jobs
                .get(&listener.daemon_job_id)
                .map(|job| job.events.clone())
                .expect("listener job remains registered while listener is active");
            (listener.spec.ice.clone(), listener.network_consent, events)
        }) else {
            log_inbound_protocol_drop(message, peer_device, "listener_service_missing");
            return;
        };
        let (cmd_tx, cmd_rx) = mpsc::channel(16);
        let (pending_candidates, session_cancel, pending_totp_denial) =
            if let Some(entry) = self.sessions.get_mut(&session_id) {
                entry.cmd_tx = Some(cmd_tx.clone());
                (
                    std::mem::take(&mut entry.pending_remote_candidates),
                    entry.cancel.clone(),
                    Arc::clone(&entry.pending_totp_denial),
                )
            } else {
                (
                    Vec::new(),
                    self.shutdown.child_token(),
                    Arc::new(Mutex::new(None)),
                )
            };
        if !pending_candidates.is_empty() {
            let candidate_count = pending_candidates.len();
            match cmd_tx.try_send(SessionCmd::RemoteCandidates {
                candidates: pending_candidates,
            }) {
                Ok(()) => tracing::debug!(
                    session_id = %session_id,
                    generation = generation.get(),
                    peer_device = %peer_device,
                    candidate_count,
                    "forwarded pending remote ICE candidates to listener driver"
                ),
                Err(_) => tracing::debug!(
                    session_id = %session_id,
                    generation = generation.get(),
                    peer_device = %peer_device,
                    candidate_count,
                    "dropping pending remote ICE candidates; listener driver channel unavailable"
                ),
            }
        }
        let init = ListenerInit {
            session_id,
            generation,
            service,
            peer: peer_text,
            attempt_id,
            offer_sdp,
            expected_fingerprint,
            handshake_timeout,
            ice,
            network_consent,
            events,
            pending_totp_denial,
        };
        spawn_listener_driver(
            self.backend.clone(),
            self.rtc.clone(),
            self.tx.clone(),
            session_cancel,
            self.clock.clone(),
            self.monotonic_clock.clone(),
            init,
            cmd_rx,
        );
        log_inbound_protocol_outcome(message, peer_device, "spawned_listener_driver");
    }

    fn inbound_rtc_answer(&mut self, message: &Message, peer: &core::VerifiedPeer) {
        let peer_device = peer.device_id().as_str();
        if !peer.is_verified() || !peer.is_approved() {
            log_inbound_protocol_drop(message, peer_device, "unverified_or_unapproved_peer");
            return;
        }
        let Some(session_proto) = &message.session else {
            log_inbound_protocol_drop(message, peer_device, "missing_session");
            return;
        };
        let Ok(session_id) = proto::core_session_id(session_proto) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_session");
            return;
        };
        let Some(expected_fingerprint) = Self::first_fingerprint(message) else {
            log_inbound_protocol_drop(message, peer_device, "missing_fingerprint");
            return;
        };
        let Some(entry) = self.sessions.get(&session_id) else {
            log_inbound_protocol_drop(message, peer_device, "unknown_session");
            return;
        };
        if entry.role != SessionRoleKind::Connector || entry.peer != *peer.device_id() {
            log_inbound_protocol_drop(message, peer_device, "session_role_or_peer_mismatch");
            return;
        }
        let generation = entry.generation;
        let Some(sdp) = self.extract_inbound_sdp(message, &session_id) else {
            log_inbound_protocol_drop(
                message,
                peer_device,
                "missing_or_incomplete_answer_description",
            );
            return;
        };
        let cmd_tx = self
            .sessions
            .get(&session_id)
            .and_then(|entry| entry.cmd_tx.clone());
        match cmd_tx {
            Some(tx) => {
                let delivered = self.deliver_session_cmd(
                    session_id.clone(),
                    generation,
                    tx,
                    SessionCmd::RemoteAnswer {
                        sdp,
                        expected_fingerprint,
                    },
                    "session driver closed while delivering remote RTC answer",
                );
                if delivered {
                    log_inbound_protocol_outcome(message, peer_device, "forwarded_remote_answer");
                } else {
                    log_inbound_protocol_drop(message, peer_device, "driver_channel_closed");
                }
            }
            None => {
                log_inbound_protocol_drop(message, peer_device, "no_active_session_driver");
            }
        }
    }

    fn inbound_ice(&mut self, message: &Message, peer: &core::VerifiedPeer) {
        let peer_device = peer.device_id().as_str();
        if !peer.is_verified() || !peer.is_approved() {
            log_inbound_protocol_drop(message, peer_device, "unverified_or_unapproved_peer");
            return;
        }
        let Some(session_proto) = &message.session else {
            log_inbound_protocol_drop(message, peer_device, "missing_session");
            return;
        };
        let Ok(session_id) = proto::core_session_id(session_proto) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_session");
            return;
        };
        let Some(attempt_proto) = &message.attempt else {
            log_inbound_protocol_drop(message, peer_device, "missing_attempt");
            return;
        };
        let Some(entry) = self.sessions.get(&session_id) else {
            log_inbound_protocol_drop(message, peer_device, "unknown_session");
            return;
        };
        if entry.peer != *peer.device_id() {
            log_inbound_protocol_drop(message, peer_device, "peer_mismatch");
            return;
        }
        let role = entry.role;
        if entry.ice_batch.is_none()
            && let Some(entry) = self.sessions.get_mut(&session_id)
        {
            entry.ice_batch = Some(IceBatchState::new(
                session_proto.clone(),
                attempt_proto.clone(),
            ));
        }
        let valid = self
            .sessions
            .get_mut(&session_id)
            .and_then(|entry| entry.ice_batch.as_mut())
            .map(|batch| batch.accept(message).is_ok())
            .unwrap_or(false);
        if !valid {
            log_inbound_protocol_drop(message, peer_device, "invalid_ice_batch");
            return;
        }
        if message.kind != MessageKind::Ice {
            log_inbound_protocol_outcome(message, peer_device, "accepted_ice_done");
            return;
        }
        let Some(candidates) = &message.candidates else {
            log_inbound_protocol_drop(message, peer_device, "missing_ice_candidates");
            return;
        };
        let Some(entry) = self.sessions.get(&session_id) else {
            log_inbound_protocol_drop(message, peer_device, "unknown_session");
            return;
        };
        let rtc_generation = mxcat_rtc::Generation::new(entry.generation.get());
        let remote: Vec<mxcat_rtc::RemoteCandidate> = candidates
            .iter()
            .map(|candidate| mxcat_rtc::RemoteCandidate {
                version: mxcat_rtc::SIGNAL_VERSION,
                generation: rtc_generation,
                candidate: mxcat_rtc::CandidateInit {
                    candidate: candidate.as_str().to_owned(),
                    ..mxcat_rtc::CandidateInit::default()
                },
            })
            .collect();
        let cmd_tx = self
            .sessions
            .get(&session_id)
            .and_then(|entry| entry.cmd_tx.clone());
        match cmd_tx {
            Some(tx) => {
                if tx
                    .try_send(SessionCmd::RemoteCandidates { candidates: remote })
                    .is_ok()
                {
                    log_inbound_protocol_outcome(
                        message,
                        peer_device,
                        "forwarded_remote_candidates",
                    );
                } else {
                    log_inbound_protocol_drop(
                        message,
                        peer_device,
                        "driver_channel_full_or_closed",
                    );
                }
            }
            None if role == SessionRoleKind::Listener => {
                if let Some(entry) = self.sessions.get_mut(&session_id) {
                    entry.pending_remote_candidates.extend(remote);
                }
                log_inbound_protocol_outcome(
                    message,
                    peer_device,
                    "queued_early_remote_candidates",
                );
            }
            None => {
                log_inbound_protocol_drop(message, peer_device, "no_active_session_driver");
            }
        }
    }

    fn inbound_close(&mut self, message: &Message, peer: &core::VerifiedPeer) {
        let peer_device = peer.device_id().as_str();
        if !peer.is_verified() || !peer.is_approved() {
            log_inbound_protocol_drop(message, peer_device, "unverified_or_unapproved_peer");
            return;
        }
        let Some(session_proto) = &message.session else {
            log_inbound_protocol_drop(message, peer_device, "missing_session");
            return;
        };
        let Ok(session_id) = proto::core_session_id(session_proto) else {
            log_inbound_protocol_drop(message, peer_device, "invalid_session");
            return;
        };
        let Some(entry) = self.sessions.get(&session_id) else {
            log_inbound_protocol_drop(message, peer_device, "unknown_session");
            return;
        };
        if entry.peer != *peer.device_id() {
            log_inbound_protocol_drop(message, peer_device, "peer_mismatch");
            return;
        }
        let generation = entry.generation;
        match entry.role {
            SessionRoleKind::Listener => {
                self.apply_input(
                    Input::Event(CoreEvent::ExplicitClose {
                        session_id,
                        generation,
                    }),
                    None,
                );
                log_inbound_protocol_outcome(message, peer_device, "forwarded_explicit_close");
            }
            SessionRoleKind::Connector => {
                if let Some(entry) = self.sessions.remove(&session_id) {
                    entry.cancel_driver();
                    self.finish_job(
                        &entry.daemon_job_id,
                        Err(EngineError::Negotiation("session closed by peer".into())
                            .to_ipc_error()),
                    );
                    log_inbound_protocol_outcome(message, peer_device, "closed_connector_session");
                } else {
                    log_inbound_protocol_drop(message, peer_device, "unknown_session");
                }
            }
        }
    }

    async fn handle_sync_control(&mut self, control: super::sync::SyncControl) {
        match control {
            super::sync::SyncControl::Failed { reason } => {
                tracing::debug!(%reason, "Matrix sync failed; stopping new admissions");
                self.apply_input(Input::Event(CoreEvent::SyncFailed), None);
            }
            super::sync::SyncControl::Restored => {
                if let Err(error) = self.approval_gate.ensure_available() {
                    tracing::error!(%error, "approval state poisoned; refusing to reopen admissions");
                    self.apply_input(Input::Event(CoreEvent::SyncFailed), None);
                    return;
                }
                tracing::debug!("Matrix sync restored; trust refresh required");
                self.apply_input(Input::Event(CoreEvent::SyncRestored), None);
            }
            super::sync::SyncControl::TrustRefreshed => {
                if let Err(error) = self.approval_gate.ensure_available() {
                    tracing::error!(%error, "approval state poisoned; refusing to reopen admissions");
                    self.apply_input(Input::Event(CoreEvent::SyncFailed), None);
                    return;
                }
                tracing::debug!("Matrix trust refresh completed; admissions may reopen");
                self.apply_input(Input::Event(CoreEvent::TrustRefreshed), None);
            }
            super::sync::SyncControl::TrustChanged {
                revoked_devices,
                changed_devices,
            } => {
                let mut affected = std::collections::BTreeSet::new();
                affected.extend(revoked_devices);
                affected.extend(changed_devices);
                if affected.is_empty() {
                    return;
                }
                let operation = self.approval_gate.lock_raw().await;
                let mut gate_error = None;
                let gate_available = match self.approval_gate.ensure_available() {
                    Ok(()) => true,
                    Err(error) => {
                        gate_error = Some(error);
                        false
                    }
                };
                let now = proto::now_ms();
                let (approvals, audit, trust_update, outcome) = {
                    let mut auth = self.auth.lock().expect("auth mutex poisoned");
                    let outcome = auth.apply_trust_change(&affected, now);
                    let trust_update = if auth.take_device_trust_dirty() {
                        Some(auth.device_trust_snapshot())
                    } else {
                        None
                    };
                    (
                        auth.approvals.clone(),
                        auth.audit_log.clone(),
                        trust_update,
                        outcome,
                    )
                };
                tracing::debug!(
                    approvals_changed = outcome.approvals_changed,
                    audit_changed = outcome.audit_changed,
                    revoked = outcome.revoked_devices.len(),
                    "applied Matrix trust change"
                );
                let mut failure = None;
                if gate_available {
                    let store = self.store_handle();
                    if let Err(error) = approval::persist_approvals(
                        &self.approval_gate,
                        store.as_deref(),
                        &approvals,
                    ) {
                        failure = Some(error);
                    }
                    if failure.is_none()
                        && outcome.audit_changed
                        && let Err(error) =
                            approval::persist_audit(&self.approval_gate, store.as_deref(), &audit)
                    {
                        failure = Some(error);
                    }
                    if failure.is_none()
                        && let Some(trust) = &trust_update
                        && let Err(error) = approval::persist_device_trust(
                            &self.approval_gate,
                            store.as_deref(),
                            trust,
                        )
                    {
                        failure = Some(error);
                    }
                    if failure.is_none()
                        && let Err(error) = approval::sync_approvals(
                            &self.approval_gate,
                            &self.backend,
                            store.as_deref(),
                            &approvals,
                        )
                        .await
                    {
                        failure = Some(error);
                    }
                }
                drop(operation);
                if let Some(error) = gate_error {
                    self.stop_admissions_for_approval_failure(&error);
                }
                if let Some(error) = failure {
                    self.stop_admissions_for_approval_failure(&error);
                }
                // Revocation is fail-closed even when admissions were already
                // stopped because the approval gate was poisoned: apply the
                // in-memory trust reset and tear down matching peer state.
                for device in outcome.revoked_devices {
                    if let Ok(core_device) = core::DeviceId::new(&device) {
                        self.apply_input(
                            Input::Command(CoreMachineCommand::Revoke(core_device.clone())),
                            None,
                        );
                        self.revoke_peer_sessions(&core_device);
                    }
                }
            }
            super::sync::SyncControl::PrivacyPoisoned(violation) => {
                tracing::warn!(
                    %violation,
                    "privacy policy violation poisoned live sync; stopping admissions"
                );
                self.apply_input(Input::Event(CoreEvent::SyncFailed), None);
            }
        }
    }

    fn local_key_fingerprint(&self) -> Option<String> {
        let from_auth = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            auth.own_key_fingerprint()
        };
        if from_auth.is_some() {
            return from_auth;
        }
        let key = self.backend.own_identity()?.device_key?;
        mxcat_matrix::identity::DeviceKey::parse(&key)
            .ok()
            .map(|key| key.full_fingerprint())
    }

    fn store_handle(&self) -> Option<Arc<dyn StateStore>> {
        self.store.lock().ok().and_then(|guard| guard.clone())
    }

    fn stop_admissions_for_approval_failure(&mut self, error: &EngineError) {
        tracing::error!(%error, "approval persistence failed; stopping admissions");
        self.apply_input(Input::Event(CoreEvent::SyncFailed), None);
    }

    async fn handle_inbound_enrollment(&mut self, inbound: InboundEnrollment) {
        if !inbound.verified {
            return;
        }
        let now = proto::now_ms();
        if inbound
            .message
            .validate_freshness(TimestampMs::from_millis(now))
            .is_err()
        {
            tracing::debug!("rejected stale or invalid enrollment message");
            return;
        }
        if inbound.sender_device.is_empty() || inbound.sender_key_fingerprint.is_empty() {
            return;
        }
        let Ok(sender_key) = mxcat_matrix::identity::DeviceKey::parse(&inbound.sender_key) else {
            return;
        };
        if sender_key.full_fingerprint() != inbound.sender_key_fingerprint {
            return;
        }
        let own_device = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            auth.own_device_id()
        };
        let Some(own_device) = own_device else {
            return;
        };
        if inbound.message.to.as_str() != own_device {
            return;
        }
        let operation = self.approval_gate.lock_raw().await;
        if let Err(error) = self.approval_gate.ensure_available() {
            drop(operation);
            self.stop_admissions_for_approval_failure(&error);
            return;
        }
        let replay_snapshot = {
            let mut auth = self.auth.lock().expect("auth mutex poisoned");
            match auth.check_enrollment_replay_state(
                &inbound.sender_device,
                &inbound.sender_key_fingerprint,
                inbound.message.id.as_str(),
                now,
            ) {
                EnrollmentReplayCheckResult::Replay => {
                    tracing::debug!("rejected replayed enrollment message");
                    return;
                }
                EnrollmentReplayCheckResult::CapacityExceeded => {
                    tracing::debug!("enrollment replay cache full; rejecting message");
                    return;
                }
                EnrollmentReplayCheckResult::Accepted(snapshot) => snapshot,
            }
        };
        let persist_result = approval::persist_enrollment_replay(
            &self.approval_gate,
            self.store_handle().as_deref(),
            &replay_snapshot,
        );
        drop(operation);
        if let Err(error) = persist_result {
            self.stop_admissions_for_approval_failure(&error);
            return;
        }
        match inbound.message.kind {
            EnrollmentKind::EnrollmentRequest => {
                self.handle_enrollment_request(inbound, &own_device, now)
                    .await;
            }
            EnrollmentKind::EnrollmentChallenge => {
                self.handle_enrollment_challenge(inbound, &own_device, now);
            }
            EnrollmentKind::EnrollmentApproval | EnrollmentKind::EnrollmentDenial => {
                self.spawn_enrollment_decision_fetch(inbound, 0);
            }
            EnrollmentKind::EnrollmentConfirmed => {
                self.handle_enrollment_confirmed(inbound, &own_device, now)
                    .await;
            }
            EnrollmentKind::ApproverAdd | EnrollmentKind::ApproverRemove => {
                tracing::debug!(
                    "ignoring remote approver authority message; approver changes are local only"
                );
            }
        }
    }

    async fn handle_enrollment_request(
        &mut self,
        inbound: InboundEnrollment,
        own_device: &str,
        now: u64,
    ) {
        let message = inbound.message;
        let enrollment_request_id = message.id.as_str().to_owned();
        if enrollment_request_id.len() != 32
            || !enrollment_request_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return;
        }
        let Some(requester_device) = message.requester_device.as_ref() else {
            return;
        };
        let Some(requester_key) = message.requester_key.as_ref() else {
            return;
        };
        let Some(approver) = message.approver.as_ref() else {
            return;
        };
        if message.single_use != Some(true) {
            return;
        }
        if requester_device.as_str() != inbound.sender_device {
            return;
        }
        if requester_device.as_str() == own_device {
            return;
        }
        let Ok(requester_key_parsed) =
            mxcat_matrix::identity::DeviceKey::parse(requester_key.as_str())
        else {
            return;
        };
        let requester_fp = requester_key_parsed.full_fingerprint();
        if requester_fp != inbound.sender_key_fingerprint {
            return;
        }
        let Ok(sender_key) = mxcat_matrix::identity::DeviceKey::parse(&inbound.sender_key) else {
            return;
        };
        if sender_key != requester_key_parsed
            || sender_key.full_fingerprint() != inbound.sender_key_fingerprint
        {
            return;
        }
        let own_key_fp = self.local_key_fingerprint();
        let operation = self.approval_gate.lock_raw().await;
        if let Err(error) = self.approval_gate.ensure_available() {
            drop(operation);
            self.stop_admissions_for_approval_failure(&error);
            return;
        }
        let (request_id, pending, audit) = {
            let mut auth = self.auth.lock().expect("auth mutex poisoned");
            if auth.credentials().is_err() {
                return;
            }
            let requested = approver.as_str();
            let (approver_device, approver_key_fingerprint) = if requested != own_device {
                let Some(fp) = auth.approver_key_fingerprint(requested).map(str::to_owned) else {
                    tracing::debug!("rejected enrollment request naming unauthorized approver");
                    return;
                };
                if !auth.is_active_approver_with_fingerprint(requested, &fp) {
                    return;
                }
                (requested.to_owned(), fp)
            } else if let Some(record) = auth
                .approvals
                .approvers
                .iter()
                .min_by(|left, right| left.device_id.cmp(&right.device_id))
            {
                let fingerprint = record.key_fingerprint.clone();
                if !auth.is_active_approver_with_fingerprint(&record.device_id, &fingerprint) {
                    return;
                }
                (record.device_id.clone(), fingerprint)
            } else {
                let Some(fingerprint) = own_key_fp.clone() else {
                    return;
                };
                (own_device.to_owned(), fingerprint)
            };
            if approver_device == requester_device.as_str() {
                return;
            }
            if auth
                .admit_enrollment_request(requester_device.as_str(), now)
                .is_err()
            {
                return;
            }
            let pending = PendingApproval {
                request_id: String::new(),
                requester_device: requester_device.as_str().to_owned(),
                requester_key: requester_key.as_str().to_owned(),
                requester_key_fingerprint: requester_fp,
                approver_device,
                approver_key_fingerprint,
                listener_device: own_device.to_owned(),
                challenge: String::new(),
                confirmation_phrase: String::new(),
                boot_generation: auth.boot_generation,
                created_at_ms: now,
                expires_at_ms: now,
            };
            let request_id =
                match auth.insert_pending_request_with_id(pending, enrollment_request_id, now) {
                    Ok(id) => id,
                    Err(_) => return,
                };
            let Some(stored) = auth.pending_requests.get(&request_id).cloned() else {
                return;
            };
            let audit = auth.record_audit(stored.audit_record(
                now,
                requester_device.as_str(),
                AuditDecision::Requested,
            ));
            (request_id, stored, audit)
        };
        let requester_challenge = proto::enrollment_challenge(
            &pending.requester_device,
            &request_id,
            pending.boot_generation,
            &pending.challenge,
            &pending.requester_device,
            &pending.requester_key,
            &pending.approver_device,
            &pending.confirmation_phrase,
            now,
        );
        let approver_challenge = if pending.approver_device != own_device {
            proto::enrollment_challenge(
                &pending.approver_device,
                &request_id,
                pending.boot_generation,
                &pending.challenge,
                &pending.requester_device,
                &pending.requester_key,
                &pending.approver_device,
                &pending.confirmation_phrase,
                now,
            )
            .ok()
        } else {
            None
        };
        let Ok(requester_challenge) = requester_challenge else {
            let mut auth = self.auth.lock().expect("auth mutex poisoned");
            auth.pending_requests.remove(&request_id);
            auth.mark_closed(&request_id, "cancelled");
            return;
        };
        let persist_result =
            approval::persist_audit(&self.approval_gate, self.store_handle().as_deref(), &audit);
        drop(operation);
        if let Err(error) = persist_result {
            self.stop_admissions_for_approval_failure(&error);
            return;
        }
        self.spawn_send_enrollment(&pending.requester_device, requester_challenge);
        if let Some(approver_challenge) = approver_challenge {
            self.spawn_send_enrollment(&pending.approver_device, approver_challenge);
        }
    }

    fn handle_enrollment_challenge(
        &mut self,
        inbound: InboundEnrollment,
        own_device: &str,
        now: u64,
    ) {
        let message = inbound.message;
        if message.single_use != Some(true) {
            return;
        }
        let Some(request_id) = message.request_id.as_ref() else {
            return;
        };
        let Some(instance) = message.instance.as_ref() else {
            return;
        };
        let Some(challenge) = message.challenge.as_ref() else {
            return;
        };
        let Some(requester_device) = message.requester_device.as_ref() else {
            return;
        };
        let Some(requester_key) = message.requester_key.as_ref() else {
            return;
        };
        let Some(approver) = message.approver.as_ref() else {
            return;
        };
        let Some(phrase) = message.confirmation_phrase.as_ref() else {
            return;
        };
        {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            if !auth.is_approved_with_fingerprint(
                &inbound.sender_device,
                &inbound.sender_key_fingerprint,
            ) {
                tracing::debug!("rejected enrollment challenge from unapproved listener");
                return;
            }
        }
        let Ok(boot_generation) = proto::boot_generation_from_instance(instance) else {
            return;
        };
        let Ok(requester_key_parsed) =
            mxcat_matrix::identity::DeviceKey::parse(requester_key.as_str())
        else {
            return;
        };
        let requester_fp = requester_key_parsed.full_fingerprint();
        let Some(own_key_fp) = self.local_key_fingerprint() else {
            return;
        };
        let expires_at_ms = message
            .sent_ms
            .as_millis()
            .saturating_add(message.ttl_ms.as_millis());
        let is_requester = requester_device.as_str() == own_device;
        let is_approver = approver.as_str() == own_device;
        if is_requester {
            if requester_fp != own_key_fp || approver.as_str() == own_device {
                return;
            }
            let mut auth = self.auth.lock().expect("auth mutex poisoned");
            if auth
                .outgoing_requests
                .get(request_id.as_str())
                .is_none_or(|target| target != &inbound.sender_device)
            {
                tracing::debug!("ignoring unsolicited or mismatched enrollment challenge");
                return;
            }
            let prompt = PendingApproval {
                request_id: request_id.as_str().to_owned(),
                requester_device: requester_device.as_str().to_owned(),
                requester_key: requester_key.as_str().to_owned(),
                requester_key_fingerprint: own_key_fp,
                approver_device: approver.as_str().to_owned(),
                approver_key_fingerprint: String::new(),
                listener_device: inbound.sender_device.clone(),
                challenge: challenge.as_str().to_owned(),
                confirmation_phrase: phrase.as_str().to_owned(),
                boot_generation,
                created_at_ms: now,
                expires_at_ms,
            };
            let _ = auth.insert_received_prompt(prompt, true);
        } else if is_approver {
            if requester_device.as_str() == own_device {
                return;
            }
            let mut auth = self.auth.lock().expect("auth mutex poisoned");
            let prompt = PendingApproval {
                request_id: request_id.as_str().to_owned(),
                requester_device: requester_device.as_str().to_owned(),
                requester_key: requester_key.as_str().to_owned(),
                requester_key_fingerprint: requester_fp,
                approver_device: own_device.to_owned(),
                approver_key_fingerprint: own_key_fp,
                listener_device: inbound.sender_device.clone(),
                challenge: challenge.as_str().to_owned(),
                confirmation_phrase: phrase.as_str().to_owned(),
                boot_generation,
                created_at_ms: now,
                expires_at_ms,
            };
            let _ = auth.insert_received_prompt(prompt, false);
        } else {
            tracing::debug!("ignoring enrollment challenge for an unrelated role");
        }
    }

    async fn handle_enrollment_confirmed(
        &mut self,
        inbound: InboundEnrollment,
        own_device: &str,
        now: u64,
    ) {
        let message = inbound.message;
        if message.single_use != Some(true) {
            return;
        }
        let Some(request_id) = message.request_id.as_ref() else {
            return;
        };
        let Some(instance) = message.instance.as_ref() else {
            return;
        };
        let Some(challenge) = message.challenge.as_ref() else {
            return;
        };
        let Some(approver) = message.approver.as_ref() else {
            return;
        };
        let Ok(boot_generation) = proto::boot_generation_from_instance(instance) else {
            return;
        };
        let operation = self.approval_gate.lock_raw().await;
        if let Err(error) = self.approval_gate.ensure_available() {
            drop(operation);
            self.stop_admissions_for_approval_failure(&error);
            return;
        }
        let audit = {
            let mut auth = self.auth.lock().expect("auth mutex poisoned");
            if !auth.is_approved_with_fingerprint(
                &inbound.sender_device,
                &inbound.sender_key_fingerprint,
            ) {
                return;
            }
            let Some(prompt) = auth.requester_prompts.get(request_id.as_str()).cloned() else {
                return;
            };
            if prompt.requester_device != own_device
                || prompt.listener_device != inbound.sender_device
                || prompt.challenge != challenge.as_str()
                || prompt.boot_generation != boot_generation
                || prompt.approver_device != approver.as_str()
            {
                return;
            }
            auth.requester_prompts.remove(request_id.as_str());
            auth.mark_closed(request_id.as_str(), "confirmed");
            auth.outgoing_requests.remove(request_id.as_str());
            auth.record_audit(prompt.audit_record(
                now,
                &inbound.sender_device,
                AuditDecision::Confirmed,
            ))
        };
        let persist_result =
            approval::persist_audit(&self.approval_gate, self.store_handle().as_deref(), &audit);
        drop(operation);
        if let Err(error) = persist_result {
            self.stop_admissions_for_approval_failure(&error);
        }
    }

    async fn handle_inbound_enrollment_decision(
        &mut self,
        inbound: InboundEnrollment,
        devices: Result<Vec<DirectoryDevice>, String>,
        trust_epoch: u64,
        attempts: u8,
    ) {
        let Ok(devices) = devices else {
            tracing::debug!("failed to refresh device keys for enrollment decision");
            self.retry_enrollment_decision_fetch(inbound, attempts, "device refresh failed");
            return;
        };
        let message = inbound.message.clone();
        if message.single_use != Some(true) {
            return;
        }
        let Some(request_id) = message.request_id.as_ref().map(|id| id.as_str().to_owned()) else {
            return;
        };
        let Some(instance) = message.instance.as_ref() else {
            return;
        };
        let Ok(boot_generation) = proto::boot_generation_from_instance(instance) else {
            return;
        };
        let own_device = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            auth.own_device_id()
        };
        let Some(own_device) = own_device else {
            return;
        };
        let operation = self.approval_gate.lock_raw().await;
        if let Err(error) = self.approval_gate.ensure_available() {
            drop(operation);
            self.stop_admissions_for_approval_failure(&error);
            return;
        }
        // Expiry is evaluated inside the approval-gate critical section so a
        // decision queued behind the gate cannot act on a pre-wait timestamp.
        let now = proto::now_ms();
        let (credentials_ok, stale_snapshot) = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            (auth.credentials().is_ok(), auth.trust_epoch != trust_epoch)
        };
        if !credentials_ok {
            tracing::debug!("dropping enrollment decision after logout or missing credentials");
            drop(operation);
            return;
        }
        if stale_snapshot {
            drop(operation);
            self.retry_enrollment_decision_fetch(inbound, attempts, "trust state changed");
            return;
        }
        let requester_pending = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            !auth.pending_requests.contains_key(&request_id)
                && auth.requester_prompts.contains_key(&request_id)
        };
        if requester_pending {
            if message.kind != EnrollmentKind::EnrollmentDenial {
                return;
            }
            let audit = {
                let mut auth = self.auth.lock().expect("auth mutex poisoned");
                if !auth.is_approved_with_fingerprint(
                    &inbound.sender_device,
                    &inbound.sender_key_fingerprint,
                ) {
                    return;
                }
                let Some(prompt) = auth.requester_prompts.get(&request_id).cloned() else {
                    return;
                };
                if prompt.listener_device != inbound.sender_device
                    || prompt.challenge
                        != message.challenge.as_ref().map(|c| c.as_str()).unwrap_or("")
                    || prompt.boot_generation != boot_generation
                    || message.approver.as_ref().map(|a| a.as_str())
                        != Some(prompt.approver_device.as_str())
                {
                    return;
                }
                auth.requester_prompts.remove(&request_id);
                auth.mark_closed(&request_id, "denied");
                auth.outgoing_requests.remove(&request_id);
                auth.record_audit(prompt.audit_record(
                    now,
                    &prompt.approver_device,
                    AuditDecision::Denied,
                ))
            };
            let persist_result = approval::persist_audit(
                &self.approval_gate,
                self.store_handle().as_deref(),
                &audit,
            );
            drop(operation);
            if let Err(error) = persist_result {
                self.stop_admissions_for_approval_failure(&error);
            }
            return;
        }
        let pending = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            auth.pending_requests.get(&request_id).cloned()
        };
        let Some(pending) = pending else {
            return;
        };
        let binding_ok = message
            .challenge
            .as_ref()
            .is_some_and(|challenge| challenge.as_str() == pending.challenge)
            && message
                .requester_device
                .as_ref()
                .is_some_and(|device| device.as_str() == pending.requester_device)
            && message
                .requester_key
                .as_ref()
                .is_some_and(|key| key.as_str() == pending.requester_key)
            && message
                .approver
                .as_ref()
                .is_some_and(|approver| approver.as_str() == pending.approver_device)
            && pending.boot_generation == boot_generation
            && pending.approver_device == inbound.sender_device
            && !pending.approver_key_fingerprint.is_empty()
            && pending.approver_key_fingerprint == inbound.sender_key_fingerprint
            && pending.listener_device == own_device;
        if !binding_ok {
            tracing::debug!("rejected enrollment decision with mismatched binding");
            return;
        }
        if let Ok(sender_key) = mxcat_matrix::identity::DeviceKey::parse(&inbound.sender_key)
            && sender_key.full_fingerprint() != inbound.sender_key_fingerprint
        {
            return;
        }
        if now >= pending.expires_at_ms {
            let audit = {
                let mut auth = self.auth.lock().expect("auth mutex poisoned");
                auth.pending_requests.remove(&request_id);
                auth.mark_closed(&request_id, "expired");
                auth.record_audit(pending.audit_record(
                    now,
                    &pending.approver_device,
                    AuditDecision::Expired,
                ))
            };
            let persist_result = approval::persist_audit(
                &self.approval_gate,
                self.store_handle().as_deref(),
                &audit,
            );
            drop(operation);
            if let Err(error) = persist_result {
                self.stop_admissions_for_approval_failure(&error);
            }
            return;
        }
        enum DecisionSend {
            Approval(PendingApproval),
            Denial(PendingApproval),
            None,
        }
        let mut trust_update = None;
        let mut approvals_snapshot: Option<ApprovalState> = None;
        let mut audit_snapshot: Option<AuditLog> = None;
        let revoked_devices;
        let mut decision = DecisionSend::None;
        {
            let mut auth = self.auth.lock().expect("auth mutex poisoned");
            let mut sync_outcome = match auth.sync_devices_with_outcome(&devices, now) {
                Ok(outcome) => outcome,
                Err(error) => {
                    tracing::debug!(%error, "failed to sync device snapshot for enrollment decision");
                    return;
                }
            };
            revoked_devices = std::mem::take(&mut sync_outcome.revoked_devices);
            if auth.take_device_trust_dirty() {
                trust_update = Some(auth.device_trust_snapshot());
            }
            if sync_outcome.approvals_changed {
                approvals_snapshot = Some(auth.approvals.clone());
            }
            if sync_outcome.audit_changed {
                audit_snapshot = Some(auth.audit_log.clone());
            }
            let requester_ok = auth
                .devices
                .get(&pending.requester_device)
                .is_some_and(|device| {
                    device.verified
                        && device
                            .key
                            .as_deref()
                            .and_then(|key| mxcat_matrix::identity::DeviceKey::parse(key).ok())
                            .is_some_and(|key| {
                                key.full_fingerprint() == pending.requester_key_fingerprint
                            })
                });
            if !auth.pending_requests.contains_key(&request_id) {
                // Sync reconciliation already cancelled and audited this request.
            } else if !requester_ok {
                auth.pending_requests.remove(&request_id);
                auth.mark_closed(&request_id, "cancelled");
                audit_snapshot = Some(auth.record_audit(pending.audit_record(
                    now,
                    &pending.approver_device,
                    AuditDecision::Cancelled,
                )));
            } else {
                let approver_pinned = auth
                    .approver_key_fingerprint(&pending.approver_device)
                    .map(str::to_owned);
                let approver_ok = approver_pinned.as_deref()
                    == Some(pending.approver_key_fingerprint.as_str())
                    && auth.is_active_approver_with_fingerprint(
                        &pending.approver_device,
                        &pending.approver_key_fingerprint,
                    )
                    && auth
                        .devices
                        .get(&pending.approver_device)
                        .is_some_and(|device| {
                            device.verified
                                && device
                                    .key
                                    .as_deref()
                                    .and_then(|key| {
                                        mxcat_matrix::identity::DeviceKey::parse(key).ok()
                                    })
                                    .is_some_and(|key| {
                                        key.full_fingerprint() == pending.approver_key_fingerprint
                                    })
                        });
                if !approver_ok {
                    auth.pending_requests.remove(&request_id);
                    auth.mark_closed(&request_id, "cancelled");
                    audit_snapshot = Some(auth.record_audit(pending.audit_record(
                        now,
                        &pending.approver_device,
                        AuditDecision::Cancelled,
                    )));
                } else {
                    match message.kind {
                        EnrollmentKind::EnrollmentApproval => {
                            match auth.approve_pending(&request_id, now) {
                                Ok((approved, _)) => {
                                    approvals_snapshot = Some(auth.approvals.clone());
                                    audit_snapshot =
                                        Some(auth.record_audit(approved.audit_record(
                                            now,
                                            &approved.approver_device,
                                            AuditDecision::Approved,
                                        )));
                                    decision = DecisionSend::Approval(approved);
                                }
                                Err(error) => {
                                    tracing::debug!(
                                        %error,
                                        "failed to approve pending enrollment request"
                                    );
                                }
                            }
                        }
                        EnrollmentKind::EnrollmentDenial => {
                            auth.pending_requests.remove(&request_id);
                            auth.mark_closed(&request_id, "denied");
                            audit_snapshot = Some(auth.record_audit(pending.audit_record(
                                now,
                                &pending.approver_device,
                                AuditDecision::Denied,
                            )));
                            decision = DecisionSend::Denial(pending);
                        }
                        _ => {}
                    }
                }
            }
        }
        let persist_result = self
            .persist_enrollment_state(
                trust_update.as_ref(),
                approvals_snapshot.as_ref(),
                audit_snapshot.as_ref(),
            )
            .await;
        drop(operation);
        for revoked in revoked_devices {
            if let Ok(core_device) = core::DeviceId::new(&revoked)
                && let Err(error) = self.handle_core_command(CoreCommand::Revoke(core_device))
            {
                tracing::error!(%error, device = %revoked, "failed to revoke core sessions");
            }
        }
        if let Err(error) = persist_result {
            self.stop_admissions_for_approval_failure(&error);
            return;
        }
        match decision {
            DecisionSend::Approval(approved) => {
                if let Ok(confirmation) = proto::enrollment_confirmed(
                    &approved.requester_device,
                    &approved.request_id,
                    approved.boot_generation,
                    &approved.challenge,
                    &approved.approver_device,
                    now,
                ) {
                    self.spawn_send_enrollment(&approved.requester_device, confirmation);
                }
            }
            DecisionSend::Denial(pending) => {
                if let Ok(denial) = proto::enrollment_decision(
                    EnrollmentKind::EnrollmentDenial,
                    &pending.requester_device,
                    &pending.request_id,
                    pending.boot_generation,
                    &pending.challenge,
                    &pending.requester_device,
                    &pending.requester_key,
                    &pending.approver_device,
                    now,
                ) {
                    self.spawn_send_enrollment(&pending.requester_device, denial);
                }
            }
            DecisionSend::None => {}
        }
    }

    async fn persist_enrollment_state(
        &self,
        trust: Option<&crate::store::DeviceTrustState>,
        approvals: Option<&ApprovalState>,
        audit: Option<&AuditLog>,
    ) -> Result<(), EngineError> {
        let store = self.store_handle();
        if let Some(trust) = trust {
            approval::persist_device_trust(&self.approval_gate, store.as_deref(), trust)?;
        }
        if let Some(approvals) = approvals {
            approval::persist_approvals(&self.approval_gate, store.as_deref(), approvals)?;
        }
        if let Some(audit) = audit {
            approval::persist_audit(&self.approval_gate, store.as_deref(), audit)?;
        }
        if let Some(approvals) = approvals {
            approval::sync_approvals(
                &self.approval_gate,
                &self.backend,
                store.as_deref(),
                approvals,
            )
            .await?;
        }
        Ok(())
    }

    fn retry_enrollment_decision_fetch(
        &self,
        inbound: InboundEnrollment,
        attempts: u8,
        reason: &'static str,
    ) {
        if attempts + 1 < MAX_ENROLLMENT_DECISION_FETCH_ATTEMPTS {
            self.spawn_enrollment_decision_fetch(inbound, attempts + 1);
        } else {
            tracing::warn!(
                attempts = attempts + 1,
                reason,
                "dropping enrollment decision after bounded retries"
            );
        }
    }

    fn spawn_enrollment_decision_fetch(&self, inbound: InboundEnrollment, attempts: u8) {
        self.enrollment_decision_fetches
            .fetch_add(1, Ordering::SeqCst);
        let backend = self.backend.clone();
        let tx = self.tx.clone();
        let trust_epoch = {
            let auth = self.auth.lock().expect("auth mutex poisoned");
            auth.trust_epoch
        };
        tokio::spawn(async move {
            let devices = backend.list_devices().await.map_err(|err| err.to_string());
            let _ = tx
                .send(ActorMsg::EnrollmentDecision {
                    inbound,
                    devices,
                    trust_epoch,
                    attempts,
                })
                .await;
        });
    }

    fn spawn_send_enrollment(&self, recipient: &str, message: EnrollmentMessage) {
        let backend = self.backend.clone();
        let recipient = recipient.to_owned();
        let kind = message.kind.as_str();
        tokio::spawn(async move {
            if let Err(error) = backend.send_enrollment(&recipient, message).await {
                tracing::warn!(%error, %recipient, kind, "enrollment send failed for recipient");
            }
        });
    }
}

fn spawn_inbound_driver(
    backend: SharedBackend,
    shutdown: CancellationToken,
    tx: mpsc::Sender<ActorMsg>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut previous_error = false;
        let mut lost_reported = false;
        loop {
            let live_before = backend.live_session().is_some();
            if live_before {
                lost_reported = false;
            }
            let result = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                result = backend.next_inbound() => result,
            };
            match result {
                Ok(Some(event)) => {
                    previous_error = false;
                    if tx.send(ActorMsg::Inbound(event)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    tokio::select! {
                        () = shutdown.cancelled() => break,
                        () = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                }
                Err(error) => {
                    let unavailable = matches!(error, EngineError::BackendUnavailable(_));
                    let session_lost = unavailable
                        && live_before
                        && !lost_reported
                        && backend.live_session().is_none();
                    if session_lost {
                        if tx
                            .send(ActorMsg::BackendLost(error.to_string()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                        lost_reported = true;
                    } else if !unavailable
                        && !previous_error
                        && tx
                            .send(ActorMsg::InboundFailed(error.to_string()))
                            .await
                            .is_err()
                    {
                        break;
                    }
                    previous_error = true;
                    let delay = if unavailable { 250 } else { 50 };
                    tokio::select! {
                        () = shutdown.cancelled() => break,
                        () = tokio::time::sleep(Duration::from_millis(delay)) => {}
                    }
                }
            }
        }
    })
}

/// Retry cadence for ordinary Matrix TURN refresh after a transient failure.
const TURN_REFRESH_RETRY_MS: u64 = 30_000;

struct TurnSessionState {
    provider: Arc<ManagedTurnProvider>,
    lease: TurnCredentialsLease,
    relay_only: bool,
}

struct CreatedRtcPeer {
    peer: Arc<dyn RtcPeer>,
    turn: Option<TurnSessionState>,
}

enum TurnRefreshOutcome {
    Refreshed(TurnCredentialsLease),
    Warning { retry_at_ms: u64 },
    FailedClosed(String),
}

fn ensure_network_disclosure(ice: &crate::ipc::IcePolicyWire) -> Result<bool, EngineError> {
    let disclosure = proto::network_disclosure_for_wire(ice)?;
    if disclosure.requires_confirmation() && !ice.network_consent {
        return Err(EngineError::NetworkDisclosureRequired(format!(
            "configured STUN/TURN hosts require confirmation before gathering: {}",
            disclosure.stun_hosts.join(", ")
        )));
    }
    Ok(ice.network_consent)
}

#[allow(clippy::too_many_arguments)]
async fn create_rtc_peer(
    backend: &SharedBackend,
    rtc: &SharedRtcBackend,
    role: RtcRole,
    session_id: &CoreSessionId,
    generation: CoreGeneration,
    ice: &core::IcePolicy,
    network_consent: bool,
    clock: &Arc<dyn mxcat_matrix::Clock>,
) -> Result<CreatedRtcPeer, EngineError> {
    let network_policy = proto::rtc_network_policy(ice)?;
    let disclosure = network_policy.disclosure();
    if disclosure.requires_confirmation() && !network_consent {
        return Err(EngineError::NetworkDisclosureRequired(
            "configured STUN/TURN hosts require confirmation before gathering".into(),
        ));
    }
    let relay_only = ice.is_relay_only();
    let mut turn = None;
    if ice.turn() == core::TurnMode::Matrix {
        let now_ms = clock.now_ms();
        match backend.turn_lease(now_ms).await {
            Ok(lease) if lease.is_expired(now_ms) => {
                let detail = "Matrix TURN credentials expired before allocation";
                if relay_only {
                    return Err(EngineError::NoIcePath(detail.into()));
                }
                tracing::warn!("{detail}; continuing with configured local candidates");
            }
            Ok(lease) => {
                let provider = Arc::new(ManagedTurnProvider::new(clock.clone(), lease.clone()));
                turn = Some(TurnSessionState {
                    provider,
                    lease,
                    relay_only,
                });
            }
            Err(error) => {
                if relay_only {
                    return Err(EngineError::NoIcePath(format!(
                        "relay-only Matrix TURN unavailable before allocation: {error}"
                    )));
                }
                tracing::warn!(%error, "Matrix TURN unavailable; continuing without relay");
            }
        }
    }
    let request = RtcSessionRequest {
        role,
        session_id: session_id.to_string(),
        generation,
        network_policy,
        network_consent,
        limits: mxcat_rtc::SessionLimits::default(),
        turn_credentials: turn.as_ref().map(|turn| turn.lease.credentials.clone()),
        turn_provider: turn
            .as_ref()
            .map(|turn| turn.provider.clone() as Arc<dyn mxcat_rtc::TurnCredentialProvider>),
    };
    let peer = rtc.create_session(request).await?;
    Ok(CreatedRtcPeer { peer, turn })
}

async fn refresh_turn_session(
    backend: &SharedBackend,
    peer: &Arc<dyn RtcPeer>,
    turn: &TurnSessionState,
    now_ms: u64,
) -> TurnRefreshOutcome {
    match backend.turn_lease(now_ms).await {
        Ok(lease) if !lease.is_expired(now_ms) => {
            turn.provider.update(lease.clone());
            match peer.refresh_turn_credentials().await {
                Ok(()) => TurnRefreshOutcome::Refreshed(lease),
                Err(error) => {
                    let reason = format!("TURN refresh failed: {error}");
                    turn.provider.invalidate(reason.clone());
                    if turn.relay_only {
                        let _ = peer.close().await;
                        TurnRefreshOutcome::FailedClosed(format!("relay-only {reason}"))
                    } else if matches!(error, EngineError::NoIcePath(_)) {
                        let _ = peer.close().await;
                        TurnRefreshOutcome::FailedClosed(reason)
                    } else {
                        tracing::warn!(
                            %error,
                            "Matrix TURN refresh failed; continuing with configured local candidates"
                        );
                        TurnRefreshOutcome::Warning {
                            retry_at_ms: now_ms.saturating_add(TURN_REFRESH_RETRY_MS),
                        }
                    }
                }
            }
        }
        Ok(_) => {
            let reason = "Matrix TURN credentials expired".to_owned();
            turn.provider.invalidate(reason.clone());
            handle_turn_refresh_failure(peer, turn, reason, now_ms).await
        }
        Err(error) => {
            let reason = format!("Matrix TURN refresh failed: {error}");
            // A transient fetch failure must not invalidate a still-valid
            // provider lease or push an empty credential set into the active
            // RTC session. Keep the old lease usable and schedule a bounded
            // retry; invalidate only after expiry or in relay-only mode.
            if !turn.relay_only && !turn.lease.is_expired(now_ms) {
                let retry_at_ms = now_ms
                    .saturating_add(TURN_REFRESH_RETRY_MS)
                    .min(turn.lease.expires_at_ms);
                tracing::warn!(
                    reason = %reason,
                    retry_at_ms,
                    "Matrix TURN refresh failed while the current lease is still valid; keeping the lease and scheduling retry"
                );
                return TurnRefreshOutcome::Warning { retry_at_ms };
            }
            turn.provider.invalidate(reason.clone());
            handle_turn_refresh_failure(peer, turn, reason, now_ms).await
        }
    }
}

async fn handle_turn_refresh_failure(
    peer: &Arc<dyn RtcPeer>,
    turn: &TurnSessionState,
    reason: String,
    now_ms: u64,
) -> TurnRefreshOutcome {
    let rtc_result = peer.refresh_turn_credentials().await;
    if turn.relay_only {
        let _ = peer.close().await;
        let detail = match rtc_result {
            Ok(()) => reason,
            Err(error) => format!("{reason} ({error})"),
        };
        return TurnRefreshOutcome::FailedClosed(format!("relay-only {detail}"));
    }
    if let Err(error) = rtc_result {
        if matches!(error, EngineError::NoIcePath(_)) {
            let _ = peer.close().await;
            return TurnRefreshOutcome::FailedClosed(format!("{reason} ({error})"));
        }
        tracing::warn!(%error, "Matrix TURN refresh fallback warning");
    }
    tracing::warn!("{reason}; continuing with configured local candidates");
    TurnRefreshOutcome::Warning {
        retry_at_ms: now_ms.saturating_add(TURN_REFRESH_RETRY_MS),
    }
}

async fn handle_refresh_turn_command(
    backend: &SharedBackend,
    peer: &Arc<dyn RtcPeer>,
    turn_state: &mut Option<TurnSessionState>,
    session_id: &CoreSessionId,
    generation: CoreGeneration,
    now_ms: u64,
    tx: &SessionSender,
) -> Option<String> {
    let Some(turn) = turn_state.as_mut() else {
        let _ = tx
            .send(SessionMsg::TurnRefreshed {
                session_id: session_id.clone(),
                generation,
                refresh_at_ms: None,
                expires_at_ms: None,
            })
            .await;
        return None;
    };
    match refresh_turn_session(backend, peer, turn, now_ms).await {
        TurnRefreshOutcome::Refreshed(lease) => {
            turn.lease = lease.clone();
            let _ = tx
                .send(SessionMsg::TurnRefreshed {
                    session_id: session_id.clone(),
                    generation,
                    refresh_at_ms: Some(lease.refresh_at_ms),
                    expires_at_ms: Some(lease.expires_at_ms),
                })
                .await;
            None
        }
        TurnRefreshOutcome::Warning { retry_at_ms } => {
            let _ = tx
                .send(SessionMsg::TurnRefreshed {
                    session_id: session_id.clone(),
                    generation,
                    refresh_at_ms: Some(retry_at_ms),
                    expires_at_ms: Some(turn.lease.expires_at_ms),
                })
                .await;
            None
        }
        TurnRefreshOutcome::FailedClosed(detail) => Some(detail),
    }
}

async fn send_control(
    channel: &Arc<dyn super::rtc::RtcChannel>,
    message: &ControlMessage,
) -> Result<(), EngineError> {
    let bytes = message
        .encode()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    channel.send(bytes).await
}

#[derive(Clone)]
struct SessionSender(mpsc::Sender<ActorMsg>);

impl SessionSender {
    async fn send(&self, msg: SessionMsg) -> Result<(), ()> {
        self.0.send(ActorMsg::Session(msg)).await.map_err(|_| ())
    }
}

async fn send_session_failure(
    tx: &SessionSender,
    session_id: CoreSessionId,
    generation: CoreGeneration,
    error: EngineError,
) {
    match error {
        EngineError::NoIcePath(detail) => {
            let _ = tx
                .send(SessionMsg::NoIcePath {
                    session_id,
                    generation,
                    detail,
                })
                .await;
        }
        other => {
            let _ = tx
                .send(SessionMsg::NegotiationFailed {
                    session_id,
                    generation,
                    detail: other.to_string(),
                })
                .await;
        }
    }
}

fn observed_candidate_info(event: &mxcat_rtc::LocalCandidateEvent) -> ObservedCandidateInfo {
    let candidate_type = match event.candidate_type {
        mxcat_rtc::CandidateKind::Host => "host",
        mxcat_rtc::CandidateKind::ServerReflexive => "srflx",
        mxcat_rtc::CandidateKind::PeerReflexive => "prflx",
        mxcat_rtc::CandidateKind::Relay => "relay",
        mxcat_rtc::CandidateKind::Unknown => "unknown",
    };
    ObservedCandidateInfo {
        candidate_type: candidate_type.to_owned(),
        address: event.observed_address(),
        port: event.observed_port(),
        protocol: event.observed_protocol(),
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_candidate_pump(
    peer: Arc<dyn RtcPeer>,
    backend: SharedBackend,
    tx: SessionSender,
    cancel: CancellationToken,
    to: String,
    service: core::ServiceName,
    session_id: CoreSessionId,
    generation: CoreGeneration,
    attempt_id: core::AttemptId,
    events: JobEventSender,
) {
    tokio::spawn(async move {
        let mut sent_candidates: u64 = 0;
        tracing::debug!(
            session_id = %session_id,
            generation = generation.get(),
            peer_device = %to,
            service = %service,
            attempt_id = %attempt_id,
            "candidate pump started"
        );
        loop {
            let event = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                event = peer.next_signaling_event() => event,
            };
            let event = match event {
                Ok(event) => event,
                Err(error) => {
                    tracing::debug!(
                        session_id = %session_id,
                        generation = generation.get(),
                        peer_device = %to,
                        %error,
                        "candidate pump signaling error"
                    );
                    if !cancel.is_cancelled() {
                        send_session_failure(&tx, session_id.clone(), generation, error).await;
                    }
                    break;
                }
            };
            let now = proto::now_ms();
            match event {
                mxcat_rtc::SignalingEvent::LocalCandidate(candidate) => {
                    if candidate.candidate.candidate.is_empty() {
                        continue;
                    }
                    events.observed_candidate(observed_candidate_info(&candidate));
                    let message = proto::message_ice(
                        &to,
                        &service,
                        &session_id,
                        &attempt_id,
                        candidate.generation.get(),
                        &candidate.candidate.candidate,
                        now,
                    );
                    match message {
                        Ok(message) => {
                            if let Err(error) = backend.send_protocol(&to, message).await {
                                tracing::debug!(
                                    session_id = %session_id,
                                    generation = generation.get(),
                                    peer_device = %to,
                                    candidate_count = sent_candidates,
                                    %error,
                                    "failed to send local ICE candidate"
                                );
                                send_session_failure(&tx, session_id.clone(), generation, error)
                                    .await;
                                break;
                            }
                            sent_candidates = sent_candidates.saturating_add(1);
                            tracing::debug!(
                                session_id = %session_id,
                                generation = generation.get(),
                                peer_device = %to,
                                candidate_count = sent_candidates,
                                candidate_type = ?candidate.candidate_type,
                                "sent local ICE candidate"
                            );
                        }
                        Err(error) => {
                            tracing::debug!(
                                session_id = %session_id,
                                generation = generation.get(),
                                peer_device = %to,
                                %error,
                                "dropping invalid local ICE candidate"
                            );
                        }
                    }
                }
                mxcat_rtc::SignalingEvent::IceGatheringComplete {
                    generation: rtc_generation,
                } => {
                    tracing::debug!(
                        session_id = %session_id,
                        generation = generation.get(),
                        peer_device = %to,
                        rtc_generation = rtc_generation.get(),
                        candidate_count = sent_candidates,
                        "ICE gathering complete"
                    );
                    if let Ok(message) = proto::message_ice_done(
                        &to,
                        &service,
                        &session_id,
                        &attempt_id,
                        rtc_generation.get(),
                        now,
                    ) && let Err(error) = backend.send_protocol(&to, message).await
                    {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            peer_device = %to,
                            %error,
                            "failed to send ICE gathering complete"
                        );
                    }
                    break;
                }
                mxcat_rtc::SignalingEvent::IceCandidateError { error_text, .. } => {
                    tracing::debug!(
                        session_id = %session_id,
                        generation = generation.get(),
                        peer_device = %to,
                        has_error_text = !error_text.is_empty(),
                        "ICE candidate gathering error"
                    );
                    let _ = tx
                        .send(SessionMsg::NegotiationFailed {
                            session_id: session_id.clone(),
                            generation,
                            detail: format!("ICE candidate error: {error_text}"),
                        })
                        .await;
                    break;
                }
            }
        }
        tracing::debug!(
            session_id = %session_id,
            generation = generation.get(),
            peer_device = %to,
            candidate_count = sent_candidates,
            "candidate pump stopped"
        );
    });
}

fn candidate_error_closes_transport(error: &EngineError) -> bool {
    // The production adapter maps `RtcError::Closed` to this negotiation detail.
    matches!(error, EngineError::Negotiation(detail) if detail == "remote transport closed")
}

async fn apply_remote_candidates(
    peer: &Arc<dyn RtcPeer>,
    session_id: &CoreSessionId,
    generation: CoreGeneration,
    peer_device: &str,
    candidates: Vec<mxcat_rtc::RemoteCandidate>,
) -> Result<(), EngineError> {
    let received = candidates.len();
    let mut applied: usize = 0;
    let mut queued: usize = 0;
    let mut stale_dropped: usize = 0;
    let mut policy_dropped: usize = 0;
    let mut rejected: usize = 0;
    for candidate in &candidates {
        match peer.add_remote_candidate(candidate).await {
            Ok(mxcat_rtc::CandidateOutcome::Applied) => applied += 1,
            Ok(mxcat_rtc::CandidateOutcome::Queued) => queued += 1,
            Ok(mxcat_rtc::CandidateOutcome::DroppedStaleGeneration) => stale_dropped += 1,
            Ok(mxcat_rtc::CandidateOutcome::DroppedPolicy) => policy_dropped += 1,
            Err(error) if candidate_error_closes_transport(&error) => {
                tracing::debug!(
                    session_id = %session_id,
                    generation = generation.get(),
                    peer_device = %peer_device,
                    received,
                    applied,
                    queued,
                    outcome = "transport_closed",
                    "remote ICE candidates aborted"
                );
                return Err(error);
            }
            Err(_) => {
                rejected += 1;
                tracing::debug!(
                    session_id = %session_id,
                    generation = generation.get(),
                    peer_device = %peer_device,
                    outcome = "dropped_invalid",
                    "remote ICE candidate"
                );
            }
        }
    }
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %peer_device,
        received,
        applied,
        queued,
        stale_dropped,
        policy_dropped,
        rejected,
        "processed remote ICE candidates"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
struct RuntimeTotpVerifier {
    service: Arc<totp::TotpService>,
    now_unix_secs: u64,
    now_rate_secs: u64,
    now_mono_ms: u64,
}

impl core::TotpVerifier for RuntimeTotpVerifier {
    fn verify_and_consume(
        &mut self,
        request: &core::TotpVerificationRequest<'_>,
    ) -> core::TotpVerificationOutcome {
        let binding = request.policy_binding();
        let outcome = self.service.verify_and_consume(
            binding.factor().as_str(),
            binding.factor_generation().get(),
            request.binding().peer_device().as_str(),
            request.code().expose(),
            self.now_unix_secs,
            self.now_rate_secs,
            self.now_mono_ms,
        );
        match outcome {
            FactorVerification::Approved { step } => core::TotpVerificationOutcome::Approved {
                consumed: TotpConsumedStep::new(step),
            },
            FactorVerification::Rejected => core::TotpVerificationOutcome::Rejected,
            FactorVerification::RateLimited => core::TotpVerificationOutcome::RateLimited,
            FactorVerification::Unavailable => core::TotpVerificationOutcome::Unavailable,
        }
    }
}

struct RuntimeTotpRecheck {
    auth: Arc<Mutex<AuthState>>,
    store: Option<Arc<dyn StateStore>>,
    service: core::ServiceName,
    totp: Arc<totp::TotpService>,
    session_ok: bool,
    connection_ok: bool,
    generation_ok: bool,
    expected_generation: CoreGeneration,
    now_mono_ms: u64,
}

impl core::TotpAdmissionRecheck for RuntimeTotpRecheck {
    fn recheck(&mut self, request: &core::TotpRecheckRequest<'_>) -> core::TotpRecheckOutcome {
        let binding = request.binding();
        if !self.session_ok {
            return TotpRecheckOutcome::Rejected(TotpRecheckFailure::OwnershipLost);
        }
        if !self.connection_ok {
            return TotpRecheckOutcome::Rejected(TotpRecheckFailure::ConnectionLost);
        }
        if !self.generation_ok
            || binding.service_instance() != self.expected_generation
            || binding.service() != &self.service
        {
            return TotpRecheckOutcome::Rejected(TotpRecheckFailure::GenerationChanged);
        }
        {
            let auth = self
                .auth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let peer_device = binding.peer_device().as_str();
            let peer_fingerprint = binding.peer_key_fingerprint();
            if !auth.is_approved_with_fingerprint(peer_device, peer_fingerprint) {
                return TotpRecheckOutcome::Rejected(TotpRecheckFailure::PeerUntrusted);
            }
            if let Some(record) = auth.device_trust.get(peer_device) {
                if record.verification_reset || !record.verified {
                    return TotpRecheckOutcome::Rejected(TotpRecheckFailure::PeerUntrusted);
                }
                if let Some(key) = &record.key {
                    let matches = mxcat_matrix::identity::DeviceKey::parse(key)
                        .ok()
                        .is_some_and(|key| key.full_fingerprint() == peer_fingerprint);
                    if !matches {
                        return TotpRecheckOutcome::Rejected(TotpRecheckFailure::PeerUntrusted);
                    }
                }
            }
            match auth.listener_required_method(self.service.as_str()) {
                Ok(Some(method)) if method == TOTP_AUTH_METHOD => {}
                _ => {
                    return TotpRecheckOutcome::Rejected(TotpRecheckFailure::PolicyChanged);
                }
            }
        }
        let Some(store) = &self.store else {
            return TotpRecheckOutcome::Rejected(TotpRecheckFailure::PolicyChanged);
        };
        match store.load_service_policies() {
            Ok(policies) => {
                let Some(record) = policies
                    .policies
                    .iter()
                    .find(|record| record.service == self.service.as_str())
                else {
                    return TotpRecheckOutcome::Rejected(TotpRecheckFailure::PolicyChanged);
                };
                if !record.is_totp() {
                    return TotpRecheckOutcome::Rejected(TotpRecheckFailure::PolicyChanged);
                }
            }
            Err(_) => {
                return TotpRecheckOutcome::Rejected(TotpRecheckFailure::PolicyChanged);
            }
        }
        match self
            .totp
            .check_binding(request.policy_binding(), self.now_mono_ms)
        {
            Ok(()) => {}
            Err(TotpRuntimeError::SecretMissing) => {
                return TotpRecheckOutcome::Rejected(TotpRecheckFailure::FactorRotated);
            }
            Err(_) => {
                return TotpRecheckOutcome::Rejected(TotpRecheckFailure::PolicyChanged);
            }
        }
        TotpRecheckOutcome::Valid
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_connector_driver(
    backend: SharedBackend,
    rtc: SharedRtcBackend,
    tx: mpsc::Sender<ActorMsg>,
    shutdown: CancellationToken,
    clock: Arc<dyn mxcat_matrix::Clock>,
    monotonic_clock: Arc<dyn SuspendAwareClock>,
    init: ConnectorInit,
    cmd_rx: mpsc::Receiver<SessionCmd>,
) {
    tokio::spawn(async move {
        run_connector_driver(
            backend,
            rtc,
            tx,
            shutdown,
            clock,
            monotonic_clock,
            init,
            cmd_rx,
        )
        .await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_connector_driver(
    backend: SharedBackend,
    rtc: SharedRtcBackend,
    tx: mpsc::Sender<ActorMsg>,
    shutdown: CancellationToken,
    clock: Arc<dyn mxcat_matrix::Clock>,
    monotonic_clock: Arc<dyn SuspendAwareClock>,
    init: ConnectorInit,
    mut cmd_rx: mpsc::Receiver<SessionCmd>,
) {
    let tx = SessionSender(tx);
    let cancel = shutdown.child_token();
    let session_id = init.session_id.clone();
    let generation = init.generation;
    let _lifecycle = DriverLifecycle {
        session_id: session_id.clone(),
        generation,
        role: "connector",
    };
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer_device,
        service = %init.service,
        attempt_id = %init.attempt_id,
        role = "connector",
        "session driver started"
    );
    let fail = |tx: &SessionSender, session_id: CoreSessionId, detail: String| {
        let tx = tx.clone();
        async move {
            let _ = tx
                .send(SessionMsg::NegotiationFailed {
                    session_id,
                    generation,
                    detail,
                })
                .await;
        }
    };
    let created = match create_rtc_peer(
        &backend,
        &rtc,
        RtcRole::Connector,
        &session_id,
        generation,
        &init.ice,
        init.network_consent,
        &clock,
    )
    .await
    {
        Ok(created) => created,
        Err(error) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer_device,
                %error,
                "connector RTC peer creation failed"
            );
            send_session_failure(&tx, session_id.clone(), generation, error).await;
            return;
        }
    };
    let peer = created.peer;
    let mut turn_state = created.turn;
    let offer = match peer.create_offer().await {
        Ok(offer) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer_device,
                "RTC offer created"
            );
            offer
        }
        Err(error) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer_device,
                %error,
                "RTC offer creation failed"
            );
            send_session_failure(&tx, session_id.clone(), generation, error).await;
            let _ = peer.close().await;
            return;
        }
    };
    let now = proto::now_ms();
    let messages = match proto::messages_rtc_description(
        &init.peer_device,
        MessageKind::RtcOffer,
        &init.service,
        &init.session_id,
        &init.attempt_id,
        &offer,
        now,
    ) {
        Ok(messages) => messages,
        Err(error) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer_device,
                %error,
                "RTC offer encoding failed"
            );
            send_session_failure(&tx, session_id.clone(), generation, error).await;
            let _ = peer.close().await;
            return;
        }
    };
    let offer_message_count = messages.len();
    for message in messages {
        if let Err(error) = backend.send_protocol(&init.peer_device, message).await {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer_device,
                %error,
                "RTC offer send failed"
            );
            send_session_failure(&tx, session_id.clone(), generation, error).await;
            let _ = peer.close().await;
            return;
        }
    }
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer_device,
        message_count = offer_message_count,
        "RTC offer sent"
    );
    spawn_candidate_pump(
        peer.clone(),
        backend.clone(),
        tx.clone(),
        cancel.clone(),
        init.peer_device.clone(),
        init.service.clone(),
        init.session_id.clone(),
        generation,
        init.attempt_id.clone(),
        init.events.clone(),
    );
    let deadline = MonotonicInstant::after(monotonic_clock.as_ref(), init.handshake_timeout);
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer_device,
        handshake_timeout = ?init.handshake_timeout,
        "waiting for remote RTC answer"
    );
    let answer = loop {
        tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            "session cancelled while waiting for remote RTC answer"
                        );
                        let _ = peer.close().await;
                        return;
                    }
                    command = cmd_rx.recv() => match command {
                        Some(SessionCmd::RemoteAnswer { sdp, expected_fingerprint }) => {
                            tracing::debug!(
                                session_id = %session_id,
                                generation = generation.get(),
                                peer_device = %init.peer_device,
                                "remote RTC answer received"
                            );
                            break (sdp, expected_fingerprint);
                        }
                        Some(SessionCmd::Close) | None => {
                            tracing::debug!(
                                session_id = %session_id,
                                generation = generation.get(),
                                "session closed before remote RTC answer"
                            );
                            let _ = peer.close().await;
                            return;
                        }
                        Some(SessionCmd::RemoteCandidates { candidates }) => {
                            if let Err(error) = apply_remote_candidates(
                                &peer,
                                &session_id,
                                generation,
                                &init.peer_device,
                                candidates,
                            )
                            .await
                            {
                                send_session_failure(&tx, session_id.clone(), generation, error).await;
                                let _ = peer.close().await;
                                return;
                            }
                        }
                        Some(SessionCmd::ListenerReady { .. })
                        | Some(SessionCmd::ConnectorReady { .. })
                        | Some(SessionCmd::SendPing { .. })
                        | Some(SessionCmd::SendPong { .. })
                        | Some(SessionCmd::RefreshTurn { .. }) => {}
                                    Some(_) => {}
        },
                    _ = sleep_until_monotonic(monotonic_clock.clone(), deadline) => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            peer_device = %init.peer_device,
                            "handshake deadline reached waiting for remote RTC answer"
                        );
                        fail(&tx, session_id.clone(), "timed out waiting for RTC answer".into()).await;
                        let _ = peer.close().await;
                        return;
                    }
                }
    };
    let remote = mxcat_rtc::RemoteDescription {
        version: mxcat_rtc::SIGNAL_VERSION,
        generation: mxcat_rtc::Generation::new(generation.get()),
        sdp_type: mxcat_rtc::SdpType::Answer,
        sdp: answer.0,
    };
    if let Err(error) = peer.accept_remote_description(&remote, &answer.1).await {
        tracing::debug!(
            session_id = %session_id,
            generation = generation.get(),
            peer_device = %init.peer_device,
            %error,
            "remote RTC answer rejected"
        );
        send_session_failure(&tx, session_id.clone(), generation, error).await;
        let _ = peer.close().await;
        return;
    }
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer_device,
        "remote RTC answer accepted"
    );
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer_device,
        "wait_connected started"
    );
    let connected = loop {
        tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            "session cancelled while waiting for RTC transport connection"
                        );
                        break Err(EngineError::Negotiation("session cancelled".into()));
                    }
                    command = cmd_rx.recv() => match command {
                        Some(SessionCmd::RemoteCandidates { candidates }) => {
                            if let Err(error) = apply_remote_candidates(
                                &peer,
                                &session_id,
                                generation,
                                &init.peer_device,
                                candidates,
                            )
                            .await
                            {
                                break Err(error);
                            }
                        }
                        Some(SessionCmd::Close) | None => {
                            tracing::debug!(
                                session_id = %session_id,
                                generation = generation.get(),
                                "session closed while waiting for RTC transport connection"
                            );
                            let _ = peer.close().await;
                            return;
                        }
                        Some(SessionCmd::RemoteAnswer { .. })
                        | Some(SessionCmd::ConnectorReady { .. })
                        | Some(SessionCmd::ListenerReady { .. })
                        | Some(SessionCmd::SendPing { .. })
                        | Some(SessionCmd::SendPong { .. })
                        | Some(SessionCmd::RefreshTurn { .. }) => {}
                                    Some(_) => {}
        },
                    result = peer.wait_connected() => break result,
                    _ = sleep_until_monotonic(monotonic_clock.clone(), deadline) => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            peer_device = %init.peer_device,
                            "handshake deadline reached waiting for RTC transport connection"
                        );
                        break Err(EngineError::Negotiation("handshake timed out".into()));
                    },
                }
    };
    match &connected {
        Ok(()) => tracing::debug!(
            session_id = %session_id,
            generation = generation.get(),
            peer_device = %init.peer_device,
            connected = true,
            "wait_connected finished"
        ),
        Err(error) => tracing::debug!(
            session_id = %session_id,
            generation = generation.get(),
            peer_device = %init.peer_device,
            connected = false,
            %error,
            "wait_connected finished"
        ),
    }
    if let Err(error) = connected {
        send_session_failure(&tx, session_id.clone(), generation, error).await;
        let _ = peer.close().await;
        return;
    }
    if !peer.fingerprint_verified() {
        tracing::debug!(
            session_id = %session_id,
            generation = generation.get(),
            peer_device = %init.peer_device,
            verified = false,
            "remote DTLS fingerprint not verified"
        );
        fail(
            &tx,
            session_id.clone(),
            "remote DTLS fingerprint is not verified".into(),
        )
        .await;
        let _ = peer.close().await;
        return;
    }
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer_device,
        verified = true,
        "remote DTLS fingerprint verified"
    );
    let path = match peer.path_kind().await {
        Ok(path) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer_device,
                path_kind = %path,
                "RTC path classified"
            );
            path
        }
        Err(error) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer_device,
                %error,
                "RTC path classification failed"
            );
            let _ = peer.close().await;
            match error {
                EngineError::NoIcePath(detail) => {
                    let _ = tx
                        .send(SessionMsg::NoIcePath {
                            session_id: session_id.clone(),
                            generation,
                            detail,
                        })
                        .await;
                }
                other => send_session_failure(&tx, session_id.clone(), generation, other).await,
            }
            return;
        }
    };
    let _ = tx
        .send(SessionMsg::Connected {
            session_id: session_id.clone(),
            generation,
            path: path.clone(),
            dtls_bound: true,
        })
        .await;
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer_device,
        "waiting for control channel"
    );
    let control = loop {
        tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            "session cancelled while waiting for control channel"
                        );
                        let _ = peer.close().await;
                        return;
                    }
                    command = cmd_rx.recv() => match command {
                        Some(SessionCmd::RemoteCandidates { candidates }) => {
                            if let Err(error) = apply_remote_candidates(
                                &peer,
                                &session_id,
                                generation,
                                &init.peer_device,
                                candidates,
                            )
                            .await
                            {
                                break Err(error);
                            }
                        }
                        Some(SessionCmd::Close) | None => {
                            tracing::debug!(
                                session_id = %session_id,
                                generation = generation.get(),
                                "session closed while waiting for control channel"
                            );
                            let _ = peer.close().await;
                            return;
                        }
                        Some(SessionCmd::RemoteAnswer { .. })
                        | Some(SessionCmd::ConnectorReady { .. })
                        | Some(SessionCmd::ListenerReady { .. })
                        | Some(SessionCmd::SendPing { .. })
                        | Some(SessionCmd::SendPong { .. })
                        | Some(SessionCmd::RefreshTurn { .. }) => {}
                                    Some(_) => {}
        },
                    result = peer.control_channel() => break result,
                    _ = sleep_until_monotonic(monotonic_clock.clone(), deadline) => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            peer_device = %init.peer_device,
                            "handshake deadline reached waiting for control channel"
                        );
                        break Err(EngineError::Negotiation("control channel timed out".into()));
                    },
                }
    };
    let control = match control {
        Ok(control) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer_device,
                "control channel opened"
            );
            control
        }
        Err(error) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer_device,
                %error,
                "control channel open failed"
            );
            send_session_failure(&tx, session_id.clone(), generation, error).await;
            let _ = peer.close().await;
            return;
        }
    };
    let hello = match ControlMessage::hello(
        &init.session_id,
        generation,
        init.authorization_method.as_str(),
        mxcat_core::MAX_STREAMS_PER_SESSION as u32,
        mxcat_core::INITIAL_RECEIVE_CREDIT_BYTES,
    ) {
        Ok(hello) => hello,
        Err(error) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer_device,
                %error,
                "HELLO encoding failed"
            );
            fail(&tx, session_id.clone(), error.to_string()).await;
            let _ = peer.close().await;
            return;
        }
    };
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer_device,
        "sending HELLO"
    );
    if let Err(error) = send_control(&control, &hello).await {
        tracing::debug!(
            session_id = %session_id,
            generation = generation.get(),
            peer_device = %init.peer_device,
            %error,
            "HELLO send failed"
        );
        send_session_failure(&tx, session_id.clone(), generation, error).await;
        let _ = peer.close().await;
        return;
    }
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer_device,
        "HELLO sent"
    );
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer_device,
        "waiting for READY"
    );
    let mut ready_deadline = if init.authorization_method.is_totp_v1() {
        MonotonicInstant::after(
            monotonic_clock.as_ref(),
            Duration::from_millis(core::TOTP_AUTHORIZATION_TIMEOUT_MS),
        )
    } else {
        deadline
    };
    let mut totp_challenge: Option<String> = None;
    let mut totp_response_sent = false;
    let mut totp_seen_challenges = BTreeSet::new();
    let ready = loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                tracing::debug!(
                    session_id = %session_id,
                    generation = generation.get(),
                    "session cancelled while waiting for READY"
                );
                let _ = peer.close().await;
                return;
            }
            command = cmd_rx.recv() => match command {
                Some(SessionCmd::Close) | None => {
                    tracing::debug!(
                        session_id = %session_id,
                        generation = generation.get(),
                        "session closed while waiting for READY"
                    );
                    let _ = peer.close().await;
                    return;
                }
                Some(SessionCmd::SendPong { .. }) => {
                    // No heartbeat lease exists before READY.
                }
                Some(SessionCmd::TotpResponse { challenge, code }) => {
                    if !init.authorization_method.is_totp_v1()
                        || totp_response_sent
                        || totp_challenge.as_deref() != Some(challenge.as_str())
                    {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            reason = "out_of_order_totp_response",
                            "rejected connector TOTP response"
                        );
                        fail(
                            &tx,
                            session_id.clone(),
                            "out-of-order TOTP response before challenge".into(),
                        )
                        .await;
                        let _ = peer.close().await;
                        return;
                    }
                    let response = match ControlMessage::auth_response(
                        &session_id,
                        &challenge,
                        code.expose(),
                    ) {
                        Ok(response) => response,
                        Err(error) => {
                            fail(&tx, session_id.clone(), error.to_string()).await;
                            let _ = peer.close().await;
                            return;
                        }
                    };
                    if let Err(error) = send_control(&control, &response).await {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            %error,
                            "AUTH_RESPONSE send failed"
                        );
                        fail(&tx, session_id.clone(), "AUTH_RESPONSE send failed".into()).await;
                        let _ = peer.close().await;
                        return;
                    }
                    totp_response_sent = true;
                }
                Some(SessionCmd::RemoteCandidates { candidates }) => {
                    if let Err(error) = apply_remote_candidates(
                        &peer,
                        &session_id,
                        generation,
                        &init.peer_device,
                        candidates,
                    )
                    .await
                    {
                        send_session_failure(&tx, session_id.clone(), generation, error).await;
                        let _ = peer.close().await;
                        return;
                    }
                }
                Some(SessionCmd::RemoteAnswer { .. })
                | Some(SessionCmd::ConnectorReady { .. })
                | Some(SessionCmd::ListenerReady { .. })
                | Some(SessionCmd::TotpChallenge { .. })
                | Some(SessionCmd::TotpDenied { .. })
                | Some(SessionCmd::SendPing { .. })
                | Some(SessionCmd::RefreshTurn { .. }) => {}
            },
            received = control.recv() => match received {
                Ok(Some(bytes)) => match ControlMessage::decode(&bytes) {
                    Ok(message) => {
                        if validate_binding(&message, &session_id, generation).is_err() {
                            tracing::debug!(
                                session_id = %session_id,
                                generation = generation.get(),
                                peer_device = %init.peer_device,
                                reason = "control_message_binding_mismatch",
                                "rejected control message before READY"
                            );
                            fail(&tx, session_id.clone(), "control message binding mismatch".into()).await;
                            let _ = peer.close().await;
                            return;
                        }
                        match message {
                            ControlMessage::Ready { .. } => {
                                if init.authorization_method.is_totp_v1()
                                    && (!totp_response_sent || totp_challenge.is_none())
                                {
                                    tracing::debug!(
                                        session_id = %session_id,
                                        generation = generation.get(),
                                        peer_device = %init.peer_device,
                                        reason = "ready_before_totp_response",
                                        "rejected forged or out-of-order READY"
                                    );
                                    fail(
                                        &tx,
                                        session_id.clone(),
                                        "READY received before completed TOTP authorization".into(),
                                    )
                                    .await;
                                    let _ = peer.close().await;
                                    return;
                                }
                                tracing::debug!(
                                    session_id = %session_id,
                                    generation = generation.get(),
                                    peer_device = %init.peer_device,
                                    "READY received"
                                );
                                break message;
                            }
                            ControlMessage::Ping { .. } => {
                                // No heartbeat lease before READY; ignore without replying.
                            }
                            ControlMessage::AuthChallenge {
                                challenge,
                                remaining_ms,
                                ..
                            } => {
                                if !init.authorization_method.is_totp_v1() {
                                    fail(&tx, session_id.clone(), "unexpected TOTP challenge".into()).await;
                                    let _ = peer.close().await;
                                    return;
                                }
                                if (totp_challenge.is_some() && !totp_response_sent)
                                    || !totp_seen_challenges.insert(challenge.clone())
                                {
                                    tracing::debug!(
                                        session_id = %session_id,
                                        generation = generation.get(),
                                        peer_device = %init.peer_device,
                                        reason = "out_of_order_or_duplicate_totp_challenge",
                                        "rejected out-of-order TOTP challenge"
                                    );
                                    fail(
                                        &tx,
                                        session_id.clone(),
                                        "out-of-order or duplicate TOTP challenge".into(),
                                    )
                                    .await;
                                    let _ = peer.close().await;
                                    return;
                                }
                                totp_challenge = Some(challenge.clone());
                                totp_response_sent = false;
                                let now_ms = monotonic_clock.now_millis();
                                let cap = now_ms.saturating_add(remaining_ms);
                                if cap < ready_deadline.as_millis() {
                                    ready_deadline = MonotonicInstant::from_millis(cap);
                                }
                                let _ = tx
                                    .send(SessionMsg::TotpChallenge {
                                        session_id: session_id.clone(),
                                        generation,
                                        challenge,
                                        remaining_ms,
                                    })
                                    .await;
                            }
                            ControlMessage::AuthDenied { challenge, .. } => {
                                let _ = tx
                                    .send(SessionMsg::AuthDenied {
                                        session_id: session_id.clone(),
                                        generation,
                                        challenge,
                                    })
                                    .await;
                                let _ = peer.close().await;
                                return;
                            }
                            _ => {
                                tracing::debug!(
                                    session_id = %session_id,
                                    generation = generation.get(),
                                    peer_device = %init.peer_device,
                                    reason = "unexpected_control_message",
                                    "rejected control message before READY"
                                );
                                fail(&tx, session_id.clone(), "unexpected control message before READY".into()).await;
                                let _ = peer.close().await;
                                return;
                            }
                        }
                    }
                    Err(error) => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            peer_device = %init.peer_device,
                            %error,
                            reason = "control_message_decode_failed",
                            "rejected control message before READY"
                        );
                        fail(&tx, session_id.clone(), error.to_string()).await;
                        let _ = peer.close().await;
                        return;
                    }
                },
                Ok(None) => {
                    tracing::debug!(
                        session_id = %session_id,
                        generation = generation.get(),
                        "control channel closed while waiting for READY"
                    );
                    let _ = tx.send(SessionMsg::ControlClosed { session_id: session_id.clone(), generation, explicit: false }).await;
                    let _ = peer.close().await;
                    return;
                }
                Err(error) => {
                    tracing::debug!(
                        session_id = %session_id,
                        generation = generation.get(),
                        %error,
                        "control receive failed while waiting for READY"
                    );
                    send_session_failure(&tx, session_id.clone(), generation, error).await;
                    let _ = peer.close().await;
                    return;
                }
            },
            _ = sleep_until_monotonic(monotonic_clock.clone(), ready_deadline) => {
                tracing::debug!(
                    session_id = %session_id,
                    generation = generation.get(),
                    peer_device = %init.peer_device,
                    "authorization or handshake deadline reached waiting for READY"
                );
                fail(&tx, session_id.clone(), "timed out waiting for READY".into()).await;
                let _ = peer.close().await;
                return;
            }
        }
    };
    let _ = ready;
    if cancel.is_cancelled() {
        let _ = peer.close().await;
        return;
    }
    let lease_timeout_ms = duration_millis_saturating(init.lease_timeout);
    let expiry = Arc::new(LeaseDeadlineGuard::new(
        monotonic_clock.clone(),
        monotonic_clock
            .now_millis()
            .saturating_add(lease_timeout_ms),
    ));
    let _ = tx
        .send(SessionMsg::Ready {
            session_id: session_id.clone(),
            generation,
            path: path.clone(),
        })
        .await;
    if let Err(error) = peer.admit_streams().await {
        tracing::debug!(
            session_id = %session_id,
            generation = generation.get(),
            peer_device = %init.peer_device,
            %error,
            "stream admission failed"
        );
        send_session_failure(&tx, session_id.clone(), generation, error).await;
        let _ = peer.close().await;
        return;
    }
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer_device,
        "session ready"
    );
    if let Some(turn) = &turn_state {
        let _ = tx
            .send(SessionMsg::TurnScheduled {
                session_id: session_id.clone(),
                generation,
                refresh_at_ms: turn.lease.refresh_at_ms,
                expires_at_ms: turn.lease.expires_at_ms,
            })
            .await;
    }
    let stats = Arc::new(StreamByteStats::default());
    let mut tcp_session: Option<Arc<ConnectorSession>> = None;
    let mut session_watcher: Option<tokio::task::JoinHandle<()>> = None;
    let heartbeat_every = init.heartbeat.max(Duration::from_millis(10));
    let mut heartbeat_interval = tokio::time::interval(heartbeat_every);
    let _ = heartbeat_interval.tick().await;
    let mut stats_interval = tokio::time::interval(Duration::from_millis(40));
    stats_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    command = cmd_rx.recv() => match command {
                        Some(SessionCmd::ConnectorReady { auth, listener, config, daemon_budget }) => {
                            if cancel.is_cancelled() {
                                tracing::debug!(
                                    session_id = %session_id,
                                    generation = generation.get(),
                                    "ignoring queued ConnectorReady after session cancellation"
                                );
                                break;
                            }
                            let transport: Arc<dyn mxcat_tcp::StreamTransport> =
                                Arc::new(RtcStreamTransport::new(peer.clone(), stats.clone()));
                            let options = ConnectorOptions::new(config)
                                .with_expiry_guard(
                                    Arc::clone(&expiry) as Arc<dyn mxcat_tcp::SessionExpiry>,
                                )
                                .with_daemon_budget(daemon_budget);
                            match ConnectorSession::new(
                                transport,
                                listener,
                                auth,
                                generation,
                                options,
                            ) {
                                Ok(session) => {
                                    if cancel.is_cancelled() {
                                        session.shutdown().await;
                                        tracing::debug!(
                                            session_id = %session_id,
                                            generation = generation.get(),
                                            "discarding connector session after cancellation"
                                        );
                                        break;
                                    }
                                    let local_addr = session.local_addr();
                                    let session = Arc::new(session);
                                    tcp_session = Some(session.clone());
                                    let _ = tx
                                        .send(SessionMsg::TcpStarted {
                                            session_id: session_id.clone(),
                                            generation,
                                            local_addr: Some(local_addr),
                                        })
                                        .await;
                                    let watcher_tx = tx.clone();
                                    let watcher_session_id = session_id.clone();
                                    session_watcher = Some(tokio::spawn(async move {
                                        let reason = session.wait_stopped().await;
                                        let _ = watcher_tx
                                            .send(SessionMsg::TcpStopped {
                                                session_id: watcher_session_id,
                                                generation,
                                                reason: format!("{reason:?}"),
                                            })
                                            .await;
                                    }));
                                }
                                Err(error) => {
                                    tracing::debug!(
                                        session_id = %session_id,
                                        generation = generation.get(),
                                        %error,
                                        "connector TCP session setup failed"
                                    );
                                    fail(&tx, session_id.clone(), error.to_string()).await;
                                    break;
                                }
                            }
                        }
                        Some(SessionCmd::Close) | None => break,
                        Some(SessionCmd::SendPong { nonce }) => {
                            if let Ok(message) = ControlMessage::heartbeat(true, &session_id, generation, &nonce) {
                                let _ = send_control(&control, &message).await;
                            }
                        }
                        Some(SessionCmd::RefreshTurn { now_ms }) => {
                            if let Some(detail) = handle_refresh_turn_command(
                                &backend,
                                &peer,
                                &mut turn_state,
                                &session_id,
                                generation,
                                now_ms,
                                &tx,
                            )
                            .await
                            {
                                fail(&tx, session_id.clone(), detail).await;
                                break;
                            }
                        }
                        Some(SessionCmd::RemoteCandidates { candidates }) => {
                            if let Err(error) = apply_remote_candidates(
                                &peer,
                                &session_id,
                                generation,
                                &init.peer_device,
                                candidates,
                            )
                            .await
                            {
                                send_session_failure(&tx, session_id.clone(), generation, error).await;
                                break;
                            }
                        }
                        Some(SessionCmd::RemoteAnswer { .. })
                        | Some(SessionCmd::ListenerReady { .. })
                        | Some(SessionCmd::SendPing { .. }) => {}
                                    Some(_) => {}
        },
                    received = control.recv() => match received {
                        Ok(Some(bytes)) => match ControlMessage::decode(&bytes) {
                            Ok(message) => {
                                if validate_binding(&message, &session_id, generation).is_err() {
                                    tracing::debug!(
                                        session_id = %session_id,
                                        generation = generation.get(),
                                        reason = "control_message_binding_mismatch",
                                        "rejected control message"
                                    );
                                    fail(&tx, session_id.clone(), "control message binding mismatch".into()).await;
                                    break;
                                }
                                match message {
                                    ControlMessage::Ping { nonce, .. } => {
                                        expiry.refresh(
                                            monotonic_clock
                                                .now_millis()
                                                .saturating_add(lease_timeout_ms),
                                        );
                                        if let Ok(reply) = ControlMessage::heartbeat(true, &session_id, generation, &nonce) {
                                            let _ = send_control(&control, &reply).await;
                                        }
                                    }
                                    ControlMessage::Pong { .. } => {
                                        expiry.refresh(
                                            monotonic_clock
                                                .now_millis()
                                                .saturating_add(lease_timeout_ms),
                                        );
                                    }
                                    ControlMessage::Close { .. } => {
                                        tracing::debug!(
                                            session_id = %session_id,
                                            generation = generation.get(),
                                            "control close received"
                                        );
                                        let _ = tx.send(SessionMsg::ControlClosed { session_id: session_id.clone(), generation, explicit: true }).await;
                                        break;
                                    }
                                    _ => {
                                        tracing::debug!(
                                            session_id = %session_id,
                                            generation = generation.get(),
                                            reason = "unexpected_control_message",
                                            "rejected control message"
                                        );
                                        fail(&tx, session_id.clone(), "unexpected control message".into()).await;
                                        break;
                                    }
                                }
                            }
                            Err(error) => {
                                tracing::debug!(
                                    session_id = %session_id,
                                    generation = generation.get(),
                                    %error,
                                    reason = "control_message_decode_failed",
                                    "rejected control message"
                                );
                                fail(&tx, session_id.clone(), error.to_string()).await;
                                break;
                            }
                        },
                        Ok(None) => {
                            let _ = tx.send(SessionMsg::ControlClosed { session_id: session_id.clone(), generation, explicit: false }).await;
                            break;
                        }
                        Err(error) => {
                            send_session_failure(&tx, session_id.clone(), generation, error).await;
                            break;
                        }
                    },
                    _ = heartbeat_interval.tick() => {
                        if tcp_session.is_some() {
                            let nonce = match proto::random_hex_16() {
                                Ok(nonce) => nonce,
                                Err(_) => continue,
                            };
                            if let Ok(message) = ControlMessage::heartbeat(false, &session_id, generation, &nonce)
                                && let Err(error) = send_control(&control, &message).await
                            {
                                tracing::debug!(%error, "connector heartbeat send failed");
                                break;
                            }
                        }
                    }
                    _ = stats_interval.tick() => {
                        if let Some(session) = &tcp_session {
                            let _ = tx
                                .send(SessionMsg::Stats {
                                    session_id: session_id.clone(),
                                    generation,
                                    streams: session.active_streams() as u32,
                                    bytes_in: stats.bytes_in(),
                                    bytes_out: stats.bytes_out(),
                                })
                                .await;
                        }
                    }
                }
    }
    if let Some(session) = tcp_session {
        session.shutdown().await;
    }
    if let Some(watcher) = session_watcher {
        watcher.abort();
    }
    let _ = send_control(
        &control,
        &ControlMessage::close(&session_id, generation).unwrap_or(ControlMessage::Close {
            v: 1,
            session: session_id.to_string(),
            instance: proto::generation_instance(generation).to_string(),
        }),
    )
    .await;
    let _ = control.close().await;
    let _ = peer.close().await;
    cancel.cancel();
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        role = "connector",
        "session closed"
    );
}

#[allow(clippy::too_many_arguments)]
fn spawn_listener_driver(
    backend: SharedBackend,
    rtc: SharedRtcBackend,
    tx: mpsc::Sender<ActorMsg>,
    shutdown: CancellationToken,
    clock: Arc<dyn mxcat_matrix::Clock>,
    monotonic_clock: Arc<dyn SuspendAwareClock>,
    init: ListenerInit,
    cmd_rx: mpsc::Receiver<SessionCmd>,
) {
    tokio::spawn(async move {
        run_listener_driver(
            backend,
            rtc,
            tx,
            shutdown,
            clock,
            monotonic_clock,
            init,
            cmd_rx,
        )
        .await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn send_totp_denial(
    control: &Arc<dyn super::rtc::RtcChannel>,
    session_id: &CoreSessionId,
    challenge: &str,
) {
    let sent = match ControlMessage::auth_denied(session_id, challenge) {
        Ok(message) => send_control(control, &message).await.is_ok(),
        Err(_) => false,
    };
    if sent {
        // Keep the transport open until the connector closes it after
        // observing AUTH_DENIED, so a close cannot race ahead of the denial
        // and surface as a generic negotiation failure. Bound the wait for
        // stuck peers.
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            while let Ok(Some(_)) = control.recv().await {}
        })
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_listener_driver(
    backend: SharedBackend,
    rtc: SharedRtcBackend,
    tx: mpsc::Sender<ActorMsg>,
    shutdown: CancellationToken,
    clock: Arc<dyn mxcat_matrix::Clock>,
    monotonic_clock: Arc<dyn SuspendAwareClock>,
    init: ListenerInit,
    mut cmd_rx: mpsc::Receiver<SessionCmd>,
) {
    let tx = SessionSender(tx);
    let cancel = shutdown.child_token();
    let session_id = init.session_id.clone();
    let generation = init.generation;
    let pending_totp_denial = Arc::clone(&init.pending_totp_denial);
    let _lifecycle = DriverLifecycle {
        session_id: session_id.clone(),
        generation,
        role: "listener",
    };
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer,
        service = %init.service,
        attempt_id = %init.attempt_id,
        role = "listener",
        "session driver started"
    );
    let fail = |tx: &SessionSender, session_id: CoreSessionId, detail: String| {
        let tx = tx.clone();
        async move {
            let _ = tx
                .send(SessionMsg::NegotiationFailed {
                    session_id,
                    generation,
                    detail,
                })
                .await;
        }
    };
    let created = match create_rtc_peer(
        &backend,
        &rtc,
        RtcRole::Listener,
        &session_id,
        generation,
        &init.ice,
        init.network_consent,
        &clock,
    )
    .await
    {
        Ok(created) => created,
        Err(error) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer,
                %error,
                "listener RTC peer creation failed"
            );
            send_session_failure(&tx, session_id.clone(), generation, error).await;
            return;
        }
    };
    let peer = created.peer;
    let mut turn_state = created.turn;
    let remote = mxcat_rtc::RemoteDescription {
        version: mxcat_rtc::SIGNAL_VERSION,
        generation: mxcat_rtc::Generation::new(generation.get()),
        sdp_type: mxcat_rtc::SdpType::Offer,
        sdp: init.offer_sdp.clone(),
    };
    let answer = match peer
        .accept_remote_description(&remote, &init.expected_fingerprint)
        .await
    {
        Ok(Some(answer)) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer,
                "RTC answer created"
            );
            answer
        }
        Ok(None) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer,
                reason = "no_answer_produced",
                "RTC answer creation failed"
            );
            fail(
                &tx,
                session_id.clone(),
                "listener RTC produced no answer".into(),
            )
            .await;
            let _ = peer.close().await;
            return;
        }
        Err(error) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer,
                %error,
                "RTC offer rejected"
            );
            send_session_failure(&tx, session_id.clone(), generation, error).await;
            let _ = peer.close().await;
            return;
        }
    };
    let now = proto::now_ms();
    let messages = match proto::messages_rtc_description(
        &init.peer,
        MessageKind::RtcAnswer,
        &init.service,
        &init.session_id,
        &init.attempt_id,
        &answer,
        now,
    ) {
        Ok(messages) => messages,
        Err(error) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer,
                %error,
                "RTC answer encoding failed"
            );
            send_session_failure(&tx, session_id.clone(), generation, error).await;
            let _ = peer.close().await;
            return;
        }
    };
    let answer_message_count = messages.len();
    for message in messages {
        if let Err(error) = backend.send_protocol(&init.peer, message).await {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer,
                %error,
                "RTC answer send failed"
            );
            send_session_failure(&tx, session_id.clone(), generation, error).await;
            let _ = peer.close().await;
            return;
        }
    }
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer,
        message_count = answer_message_count,
        "RTC answer sent"
    );
    spawn_candidate_pump(
        peer.clone(),
        backend.clone(),
        tx.clone(),
        cancel.clone(),
        init.peer.clone(),
        init.service.clone(),
        init.session_id.clone(),
        generation,
        init.attempt_id.clone(),
        init.events.clone(),
    );
    let deadline = MonotonicInstant::after(monotonic_clock.as_ref(), init.handshake_timeout);
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer,
        handshake_timeout = ?init.handshake_timeout,
        "wait_connected started"
    );
    let connected = loop {
        tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            "session cancelled while waiting for RTC transport connection"
                        );
                        break Err(EngineError::Negotiation("session cancelled".into()));
                    }
                    command = cmd_rx.recv() => match command {
                        Some(SessionCmd::RemoteCandidates { candidates }) => {
                            if let Err(error) = apply_remote_candidates(
                                &peer,
                                &session_id,
                                generation,
                                &init.peer,
                                candidates,
                            )
                            .await
                            {
                                break Err(error);
                            }
                        }
                        Some(SessionCmd::Close) | None => {
                            tracing::debug!(
                                session_id = %session_id,
                                generation = generation.get(),
                                "session closed while waiting for RTC transport connection"
                            );
                            let _ = peer.close().await;
                            return;
                        }
                        Some(SessionCmd::RemoteAnswer { .. })
                        | Some(SessionCmd::ConnectorReady { .. })
                        | Some(SessionCmd::ListenerReady { .. })
                        | Some(SessionCmd::SendPing { .. })
                        | Some(SessionCmd::SendPong { .. })
                        | Some(SessionCmd::RefreshTurn { .. }) => {}
                                    Some(_) => {}
        },
                    result = peer.wait_connected() => break result,
                    _ = sleep_until_monotonic(monotonic_clock.clone(), deadline) => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            peer_device = %init.peer,
                            "handshake deadline reached waiting for RTC transport connection"
                        );
                        break Err(EngineError::Negotiation("handshake timed out".into()));
                    },
                }
    };
    match &connected {
        Ok(()) => tracing::debug!(
            session_id = %session_id,
            generation = generation.get(),
            peer_device = %init.peer,
            connected = true,
            "wait_connected finished"
        ),
        Err(error) => tracing::debug!(
            session_id = %session_id,
            generation = generation.get(),
            peer_device = %init.peer,
            connected = false,
            %error,
            "wait_connected finished"
        ),
    }
    if let Err(error) = connected {
        send_session_failure(&tx, session_id.clone(), generation, error).await;
        let _ = peer.close().await;
        return;
    }
    if !peer.fingerprint_verified() {
        tracing::debug!(
            session_id = %session_id,
            generation = generation.get(),
            peer_device = %init.peer,
            verified = false,
            "remote DTLS fingerprint not verified"
        );
        fail(
            &tx,
            session_id.clone(),
            "remote DTLS fingerprint is not verified".into(),
        )
        .await;
        let _ = peer.close().await;
        return;
    }
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer,
        verified = true,
        "remote DTLS fingerprint verified"
    );
    let path = match peer.path_kind().await {
        Ok(path) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer,
                path_kind = %path,
                "RTC path classified"
            );
            path
        }
        Err(error) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer,
                %error,
                "RTC path classification failed"
            );
            let _ = peer.close().await;
            match error {
                EngineError::NoIcePath(detail) => {
                    let _ = tx
                        .send(SessionMsg::NoIcePath {
                            session_id: session_id.clone(),
                            generation,
                            detail,
                        })
                        .await;
                }
                other => send_session_failure(&tx, session_id.clone(), generation, other).await,
            }
            return;
        }
    };
    let _ = tx
        .send(SessionMsg::Connected {
            session_id: session_id.clone(),
            generation,
            path,
            dtls_bound: true,
        })
        .await;
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer,
        "waiting for control channel"
    );
    let control = loop {
        tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            "session cancelled while waiting for control channel"
                        );
                        let _ = peer.close().await;
                        return;
                    }
                    command = cmd_rx.recv() => match command {
                        Some(SessionCmd::RemoteCandidates { candidates }) => {
                            if let Err(error) = apply_remote_candidates(
                                &peer,
                                &session_id,
                                generation,
                                &init.peer,
                                candidates,
                            )
                            .await
                            {
                                break Err(error);
                            }
                        }
                        Some(SessionCmd::Close) | None => {
                            tracing::debug!(
                                session_id = %session_id,
                                generation = generation.get(),
                                "session closed while waiting for control channel"
                            );
                            let _ = peer.close().await;
                            return;
                        }
                        Some(SessionCmd::RemoteAnswer { .. })
                        | Some(SessionCmd::ConnectorReady { .. })
                        | Some(SessionCmd::ListenerReady { .. })
                        | Some(SessionCmd::SendPing { .. })
                        | Some(SessionCmd::SendPong { .. })
                        | Some(SessionCmd::RefreshTurn { .. }) => {}
                                    Some(_) => {}
        },
                    result = peer.control_channel() => break result,
                    _ = sleep_until_monotonic(monotonic_clock.clone(), deadline) => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            peer_device = %init.peer,
                            "handshake deadline reached waiting for control channel"
                        );
                        break Err(EngineError::Negotiation("control channel timed out".into()));
                    },
                }
    };
    let control = match control {
        Ok(control) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer,
                "control channel opened"
            );
            control
        }
        Err(error) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                peer_device = %init.peer,
                %error,
                "control channel open failed"
            );
            send_session_failure(&tx, session_id.clone(), generation, error).await;
            let _ = peer.close().await;
            return;
        }
    };
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer,
        "waiting for HELLO"
    );
    let hello = loop {
        tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            "session cancelled while waiting for HELLO"
                        );
                        let _ = peer.close().await;
                        return;
                    }
                    command = cmd_rx.recv() => match command {
                        Some(SessionCmd::Close) | None => {
                            tracing::debug!(
                                session_id = %session_id,
                                generation = generation.get(),
                                "session closed while waiting for HELLO"
                            );
                            let _ = peer.close().await;
                            return;
                        }
                        Some(SessionCmd::RemoteCandidates { candidates }) => {
                            if let Err(error) = apply_remote_candidates(
                                &peer,
                                &session_id,
                                generation,
                                &init.peer,
                                candidates,
                            )
                            .await
                            {
                                send_session_failure(&tx, session_id.clone(), generation, error).await;
                                let _ = peer.close().await;
                                return;
                            }
                        }
                        Some(SessionCmd::RemoteAnswer { .. })
                        | Some(SessionCmd::ConnectorReady { .. })
                        | Some(SessionCmd::ListenerReady { .. })
                        | Some(SessionCmd::SendPing { .. })
                        | Some(SessionCmd::SendPong { .. })
                        | Some(SessionCmd::RefreshTurn { .. }) => {}
                                    Some(_) => {}
        },
                    received = control.recv() => match received {
                        Ok(Some(bytes)) => match ControlMessage::decode(&bytes) {
                            Ok(message) => {
                                if validate_binding(&message, &session_id, generation).is_err() {
                                    tracing::debug!(
                                        session_id = %session_id,
                                        generation = generation.get(),
                                        peer_device = %init.peer,
                                        reason = "control_message_binding_mismatch",
                                        "rejected control message while waiting for HELLO"
                                    );
                                    fail(&tx, session_id.clone(), "control message binding mismatch".into()).await;
                                    let _ = peer.close().await;
                                    return;
                                }
                                match message {
                                    ControlMessage::Hello { method, max_streams, initial_receive_credit, .. } => {
                                        tracing::debug!(
                                            session_id = %session_id,
                                            generation = generation.get(),
                                            peer_device = %init.peer,
                                            method = %method,
                                            "HELLO received"
                                        );
                                        break (method, max_streams, initial_receive_credit);
                                    }
                                    ControlMessage::Close { .. } => {
                                        tracing::debug!(
                                            session_id = %session_id,
                                            generation = generation.get(),
                                            peer_device = %init.peer,
                                            reason = "control_close_before_hello",
                                            "rejected control message while waiting for HELLO"
                                        );
                                        let _ = tx.send(SessionMsg::ControlClosed { session_id: session_id.clone(), generation, explicit: true }).await;
                                        let _ = peer.close().await;
                                        return;
                                    }
                                    _ => {
                                        tracing::debug!(
                                            session_id = %session_id,
                                            generation = generation.get(),
                                            peer_device = %init.peer,
                                            reason = "expected_hello",
                                            "rejected control message while waiting for HELLO"
                                        );
                                        fail(&tx, session_id.clone(), "expected HELLO on control channel".into()).await;
                                        let _ = peer.close().await;
                                        return;
                                    }
                                }
                            }
                            Err(error) => {
                                tracing::debug!(
                                    session_id = %session_id,
                                    generation = generation.get(),
                                    peer_device = %init.peer,
                                    %error,
                                    reason = "control_message_decode_failed",
                                    "rejected control message while waiting for HELLO"
                                );
                                fail(&tx, session_id.clone(), error.to_string()).await;
                                let _ = peer.close().await;
                                return;
                            }
                        },
                        Ok(None) => {
                            tracing::debug!(
                                session_id = %session_id,
                                generation = generation.get(),
                                "control channel closed while waiting for HELLO"
                            );
                            let _ = tx.send(SessionMsg::ControlClosed { session_id: session_id.clone(), generation, explicit: false }).await;
                            let _ = peer.close().await;
                            return;
                        }
                        Err(error) => {
                            tracing::debug!(
                                session_id = %session_id,
                                generation = generation.get(),
                                %error,
                                "control receive failed while waiting for HELLO"
                            );
                            send_session_failure(&tx, session_id.clone(), generation, error).await;
                            let _ = peer.close().await;
                            return;
                        }
                    },
                    _ = sleep_until_monotonic(monotonic_clock.clone(), deadline) => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            peer_device = %init.peer,
                            "handshake deadline reached waiting for HELLO"
                        );
                        fail(&tx, session_id.clone(), "timed out waiting for HELLO".into()).await;
                        let _ = peer.close().await;
                        return;
                    }
                }
    };
    let _ = (hello.1, hello.2);
    let dtls_bound = peer.fingerprint_verified();
    let _ = tx
        .send(SessionMsg::Hello {
            session_id: session_id.clone(),
            generation,
            method: hello.0,
            dtls_bound,
        })
        .await;
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer,
        dtls_bound,
        "HELLO accepted"
    );
    let listener_ready = loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                tracing::debug!(
                    session_id = %session_id,
                    generation = generation.get(),
                    "session cancelled while waiting for listener authorization"
                );
                let denial = take_pending_totp_denial(&pending_totp_denial).or_else(|| {
                    while let Ok(command) = cmd_rx.try_recv() {
                        if let SessionCmd::TotpDenied { challenge } = command {
                            return Some(challenge);
                        }
                    }
                    None
                });
                if let Some(challenge) = denial {
                    send_totp_denial(&control, &session_id, &challenge).await;
                }
                let _ = peer.close().await;
                return;
            }
            command = cmd_rx.recv() => match command {
                Some(SessionCmd::ListenerReady {
                    max_streams,
                    initial_receive_credit,
                    auth,
                    bind,
                    pin,
                    peer_ip,
                    config,
                    expiry,
                    daemon_budget,
                }) => {
                    if cancel.is_cancelled() {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            "ignoring queued ListenerReady after session cancellation"
                        );
                        let _ = peer.close().await;
                        return;
                    }
                    tracing::debug!(
                        session_id = %session_id,
                        generation = generation.get(),
                        peer_device = %init.peer,
                        "listener authorization accepted"
                    );
                    break (
                        max_streams,
                        initial_receive_credit,
                        auth,
                        bind,
                        pin,
                        peer_ip,
                        config,
                        expiry,
                        daemon_budget,
                    );
                }
                Some(SessionCmd::Close) | None => {
                    tracing::debug!(
                        session_id = %session_id,
                        generation = generation.get(),
                        "session closed while waiting for listener authorization"
                    );
                    let _ = peer.close().await;
                    return;
                }
                Some(SessionCmd::TotpChallenge {
                    challenge,
                    remaining_ms,
                }) => {
                    let message = match ControlMessage::auth_challenge(
                        &session_id,
                        &challenge,
                        remaining_ms,
                    ) {
                        Ok(message) => message,
                        Err(error) => {
                            fail(&tx, session_id.clone(), error.to_string()).await;
                            let _ = peer.close().await;
                            return;
                        }
                    };
                    if let Err(error) = send_control(&control, &message).await {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            %error,
                            "AUTH_CHALLENGE send failed"
                        );
                        fail(&tx, session_id.clone(), "AUTH_CHALLENGE send failed".into()).await;
                        let _ = peer.close().await;
                        return;
                    }
                }
                Some(SessionCmd::TotpDenied { challenge }) => {
                    let challenge = take_pending_totp_denial(&pending_totp_denial)
                        .unwrap_or(challenge);
                    send_totp_denial(&control, &session_id, &challenge).await;
                    let _ = peer.close().await;
                    return;
                }
                Some(SessionCmd::TotpResponse { .. }) => {}
                Some(SessionCmd::SendPing { nonce }) => {
                    if let Ok(message) = ControlMessage::heartbeat(false, &session_id, generation, &nonce) {
                        let _ = send_control(&control, &message).await;
                    }
                }
                Some(SessionCmd::SendPong { nonce }) => {
                    if let Ok(message) = ControlMessage::heartbeat(true, &session_id, generation, &nonce) {
                        let _ = send_control(&control, &message).await;
                    }
                }
                Some(SessionCmd::RemoteCandidates { candidates }) => {
                    if let Err(error) = apply_remote_candidates(
                        &peer,
                        &session_id,
                        generation,
                        &init.peer,
                        candidates,
                    )
                    .await
                    {
                        send_session_failure(&tx, session_id.clone(), generation, error).await;
                        let _ = peer.close().await;
                        return;
                    }
                }
                Some(SessionCmd::RemoteAnswer { .. })
                | Some(SessionCmd::ConnectorReady { .. })
                | Some(SessionCmd::RefreshTurn { .. }) => {}
            },
            received = control.recv() => match received {
                Ok(Some(bytes)) => match ControlMessage::decode(&bytes) {
                    Ok(message) => {
                        if validate_binding(&message, &session_id, generation).is_err() {
                            tracing::debug!(
                                session_id = %session_id,
                                generation = generation.get(),
                                peer_device = %init.peer,
                                reason = "control_message_binding_mismatch",
                                "rejected control message before READY"
                            );
                            fail(&tx, session_id.clone(), "control message binding mismatch".into()).await;
                            let _ = peer.close().await;
                            return;
                        }
                        match message {
                            ControlMessage::Close { .. } => {
                                tracing::debug!(
                                    session_id = %session_id,
                                    generation = generation.get(),
                                    peer_device = %init.peer,
                                    reason = "control_close_before_ready",
                                    "rejected control message before READY"
                                );
                                let _ = tx.send(SessionMsg::ControlClosed { session_id: session_id.clone(), generation, explicit: true }).await;
                                let _ = peer.close().await;
                                return;
                            }
                            ControlMessage::AuthResponse {
                                challenge,
                                code,
                                ..
                            } => {
                                let parsed = match TotpCode::parse(code.expose()) {
                                    Ok(code) => code,
                                    Err(_) => {
                                        fail(&tx, session_id.clone(), "invalid AUTH_RESPONSE code".into()).await;
                                        let _ = peer.close().await;
                                        return;
                                    }
                                };
                                let _ = tx
                                    .send(SessionMsg::AuthResponse {
                                        session_id: session_id.clone(),
                                        generation,
                                        challenge,
                                        code: parsed,
                                    })
                                    .await;
                            }
                            _ => {
                                tracing::debug!(
                                    session_id = %session_id,
                                    generation = generation.get(),
                                    peer_device = %init.peer,
                                    reason = "unexpected_control_message",
                                    "rejected control message before READY"
                                );
                                fail(&tx, session_id.clone(), "control message before authorization".into()).await;
                                let _ = peer.close().await;
                                return;
                            }
                        }
                    }
                    Err(error) => {
                        tracing::debug!(
                            session_id = %session_id,
                            generation = generation.get(),
                            peer_device = %init.peer,
                            %error,
                            reason = "control_message_decode_failed",
                            "rejected control message before READY"
                        );
                        fail(&tx, session_id.clone(), error.to_string()).await;
                        let _ = peer.close().await;
                        return;
                    }
                },
                Ok(None) => {
                    tracing::debug!(
                        session_id = %session_id,
                        generation = generation.get(),
                        "control channel closed before READY"
                    );
                    let _ = tx.send(SessionMsg::ControlClosed { session_id: session_id.clone(), generation, explicit: false }).await;
                    let _ = peer.close().await;
                    return;
                }
                Err(error) => {
                    tracing::debug!(
                        session_id = %session_id,
                        generation = generation.get(),
                        %error,
                        "control receive failed before READY"
                    );
                    send_session_failure(&tx, session_id.clone(), generation, error).await;
                    let _ = peer.close().await;
                    return;
                }
            },
        }
    };
    let (
        max_streams,
        initial_receive_credit,
        auth,
        bind,
        pin,
        peer_ip,
        config,
        expiry,
        daemon_budget,
    ) = listener_ready;
    if cancel.is_cancelled() {
        let _ = peer.close().await;
        return;
    }
    let ready =
        match ControlMessage::ready(&session_id, generation, max_streams, initial_receive_credit) {
            Ok(ready) => ready,
            Err(error) => {
                tracing::debug!(
                    session_id = %session_id,
                    generation = generation.get(),
                    peer_device = %init.peer,
                    %error,
                    "READY encoding failed"
                );
                fail(&tx, session_id.clone(), error.to_string()).await;
                let _ = peer.close().await;
                return;
            }
        };
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer,
        "sending READY"
    );
    if let Err(error) = send_control(&control, &ready).await {
        tracing::debug!(
            session_id = %session_id,
            generation = generation.get(),
            peer_device = %init.peer,
            %error,
            "READY send failed"
        );
        send_session_failure(&tx, session_id.clone(), generation, error).await;
        let _ = peer.close().await;
        return;
    }
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer,
        "READY sent"
    );
    if let Err(error) = peer.admit_streams().await {
        tracing::debug!(
            session_id = %session_id,
            generation = generation.get(),
            peer_device = %init.peer,
            %error,
            "stream admission failed"
        );
        send_session_failure(&tx, session_id.clone(), generation, error).await;
        let _ = peer.close().await;
        return;
    }
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        peer_device = %init.peer,
        "session ready"
    );
    if let Some(turn) = &turn_state {
        let _ = tx
            .send(SessionMsg::TurnScheduled {
                session_id: session_id.clone(),
                generation,
                refresh_at_ms: turn.lease.refresh_at_ms,
                expires_at_ms: turn.lease.expires_at_ms,
            })
            .await;
    }
    if cancel.is_cancelled() {
        let _ = peer.close().await;
        return;
    }
    let stats = Arc::new(StreamByteStats::default());
    let transport: Arc<dyn mxcat_tcp::StreamTransport> =
        Arc::new(RtcStreamTransport::new(peer.clone(), stats.clone()));
    let session = match ListenerSession::new_with_expiry_and_daemon_budget(
        transport,
        auth,
        generation,
        bind,
        pin,
        peer_ip,
        config,
        expiry,
        Some(daemon_budget),
    ) {
        Ok(session) => Arc::new(session),
        Err(error) => {
            tracing::debug!(
                session_id = %session_id,
                generation = generation.get(),
                %error,
                "listener TCP session setup failed"
            );
            fail(&tx, session_id.clone(), error.to_string()).await;
            let _ = peer.close().await;
            return;
        }
    };
    let _ = tx
        .send(SessionMsg::TcpStarted {
            session_id: session_id.clone(),
            generation,
            local_addr: None,
        })
        .await;
    let watcher_tx = tx.clone();
    let watcher_session_id = session_id.clone();
    let watcher_session = session.clone();
    let session_watcher = tokio::spawn(async move {
        let reason = watcher_session.wait_stopped().await;
        let _ = watcher_tx
            .send(SessionMsg::TcpStopped {
                session_id: watcher_session_id,
                generation,
                reason: format!("{reason:?}"),
            })
            .await;
    });
    let mut stats_interval = tokio::time::interval(Duration::from_millis(40));
    stats_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    command = cmd_rx.recv() => match command {
                        Some(SessionCmd::SendPing { nonce }) => {
                            if let Ok(message) = ControlMessage::heartbeat(false, &session_id, generation, &nonce) {
                                let _ = send_control(&control, &message).await;
                            }
                        }
                        Some(SessionCmd::SendPong { nonce }) => {
                            if let Ok(message) = ControlMessage::heartbeat(true, &session_id, generation, &nonce) {
                                let _ = send_control(&control, &message).await;
                            }
                        }
                        Some(SessionCmd::Close) | None => break,
                        Some(SessionCmd::RefreshTurn { now_ms }) => {
                            if let Some(detail) = handle_refresh_turn_command(
                                &backend,
                                &peer,
                                &mut turn_state,
                                &session_id,
                                generation,
                                now_ms,
                                &tx,
                            )
                            .await
                            {
                                fail(&tx, session_id.clone(), detail).await;
                                break;
                            }
                        }
                        Some(SessionCmd::RemoteCandidates { candidates }) => {
                            if let Err(error) = apply_remote_candidates(
                                &peer,
                                &session_id,
                                generation,
                                &init.peer,
                                candidates,
                            )
                            .await
                            {
                                send_session_failure(&tx, session_id.clone(), generation, error).await;
                                break;
                            }
                        }
                        Some(SessionCmd::RemoteAnswer { .. })
                        | Some(SessionCmd::ConnectorReady { .. })
                        | Some(SessionCmd::ListenerReady { .. }) => {}
                                    Some(_) => {}
        },
                    received = control.recv() => match received {
                        Ok(Some(bytes)) => match ControlMessage::decode(&bytes) {
                            Ok(message) => {
                                if validate_binding(&message, &session_id, generation).is_err() {
                                    tracing::debug!(
                                        session_id = %session_id,
                                        generation = generation.get(),
                                        reason = "control_message_binding_mismatch",
                                        "rejected control message"
                                    );
                                    fail(&tx, session_id.clone(), "control message binding mismatch".into()).await;
                                    break;
                                }
                                match message {
                                    ControlMessage::Ping { nonce, .. } => {
                                        let _ = tx
                                            .send(SessionMsg::Ping {
                                                session_id: session_id.clone(),
                                                generation,
                                                nonce,
                                            })
                                            .await;
                                    }
                                    ControlMessage::Pong { nonce, .. } => {
                                        let _ = tx
                                            .send(SessionMsg::Pong {
                                                session_id: session_id.clone(),
                                                generation,
                                                nonce,
                                            })
                                            .await;
                                    }
                                    ControlMessage::Close { .. } => {
                                        tracing::debug!(
                                            session_id = %session_id,
                                            generation = generation.get(),
                                            "control close received"
                                        );
                                        let _ = tx
                                            .send(SessionMsg::ControlClosed {
                                                session_id: session_id.clone(),
                                                generation,
                                                explicit: true,
                                            })
                                            .await;
                                        break;
                                    }
                                    _ => {
                                        tracing::debug!(
                                            session_id = %session_id,
                                            generation = generation.get(),
                                            reason = "unexpected_control_message",
                                            "rejected control message"
                                        );
                                        fail(&tx, session_id.clone(), "unexpected control message after READY".into()).await;
                                        break;
                                    }
                                }
                            }
                            Err(error) => {
                                tracing::debug!(
                                    session_id = %session_id,
                                    generation = generation.get(),
                                    %error,
                                    reason = "control_message_decode_failed",
                                    "rejected control message"
                                );
                                fail(&tx, session_id.clone(), error.to_string()).await;
                                break;
                            }
                        },
                        Ok(None) => {
                            let _ = tx
                                .send(SessionMsg::ControlClosed {
                                    session_id: session_id.clone(),
                                    generation,
                                    explicit: false,
                                })
                                .await;
                            break;
                        }
                        Err(error) => {
                            send_session_failure(&tx, session_id.clone(), generation, error).await;
                            break;
                        }
                    },
                    _ = stats_interval.tick() => {
                        let _ = tx
                            .send(SessionMsg::Stats {
                                session_id: session_id.clone(),
                                generation,
                                streams: session.active_streams() as u32,
                                bytes_in: stats.bytes_in(),
                                bytes_out: stats.bytes_out(),
                            })
                            .await;
                    }
                }
    }
    session.shutdown().await;
    session_watcher.abort();
    let _ = send_control(
        &control,
        &ControlMessage::close(&session_id, generation).unwrap_or(ControlMessage::Close {
            v: 1,
            session: session_id.to_string(),
            instance: proto::generation_instance(generation).to_string(),
        }),
    )
    .await;
    let _ = control.close().await;
    let _ = peer.close().await;
    cancel.cancel();
    tracing::debug!(
        session_id = %session_id,
        generation = generation.get(),
        role = "listener",
        "session closed"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "totp-v1")]
    use mxcat_core::TotpDenialCause;

    #[test]
    fn apply_input_drains_pending_core_effects() {
        let (tx, _rx) = mpsc::channel(8);
        let auth = Arc::new(Mutex::new(AuthState::new()));
        let mut actor = verification_test_actor(auth, tx);
        let service = core::ServiceName::new("drain-test").expect("service");
        let spec = core::ListenSpec::new(
            service.clone(),
            core::TargetEndpoint::parse("127.0.0.1:8080").expect("target"),
        )
        .expect("listen spec");
        actor.apply_input(Input::Command(core::Command::Listen(spec)), None);
        assert!(actor.machine.pending_effects().is_empty());
        assert!(actor.machine.service(&service).is_some());
    }

    #[test]
    fn inbound_grant_early_rejections_require_matching_attempt_peer() {
        let auth = Arc::new(Mutex::new(AuthState::new()));
        let (tx, _rx) = mpsc::channel(8);
        let mut actor = verification_test_actor(auth, tx);
        let service = core::ServiceName::new("foo").expect("service");
        let selected = core::DeviceId::new("PEER1").expect("selected device");
        let wrong_peer =
            core::VerifiedPeer::trusted(core::DeviceId::new("PEER2").expect("wrong peer"), "fp2")
                .expect("verified wrong peer");
        let request_id = core::RequestId::from_bytes([0x11; 16]);
        let totp_attempt = core::AttemptId::from_bytes([0x22; 16]);
        actor.attempts.insert(
            totp_attempt.clone(),
            AttemptInfo {
                request_id: request_id.clone(),
                daemon_job_id: "c-totp".into(),
                service: service.clone(),
                selected_device: Some(selected.clone()),
                spec: core::ConnectSpec::new(service.clone(), core::BindSpec::default())
                    .expect("connect spec"),
                network_consent: false,
                totp_stdin: true,
            },
        );
        let wrong_device_grant = proto::message_grant(
            "CONNECTOR1",
            &service,
            &request_id,
            core::Generation::new(1).expect("generation"),
            &core::SessionId::from_bytes([0x33; 16]),
            &core::AuthorizationMethod::DeviceV1,
            core::DurationMs::from_millis(30_000),
            core::DurationMs::from_millis(20_000),
            core::DurationMs::from_millis(120_000),
            proto::now_ms(),
        )
        .expect("grant");
        actor.inbound_grant(&wrong_device_grant, &wrong_peer);
        assert!(
            actor.attempts.contains_key(&totp_attempt),
            "wrong approved peer device-v1 grant must not fail a totp_stdin attempt"
        );

        #[cfg(not(feature = "totp-v1"))]
        {
            let unsupported_attempt = core::AttemptId::from_bytes([0x44; 16]);
            let unsupported_request = core::RequestId::from_bytes([0x55; 16]);
            actor.attempts.insert(
                unsupported_attempt.clone(),
                AttemptInfo {
                    request_id: unsupported_request.clone(),
                    daemon_job_id: "c-unsupported".into(),
                    service: service.clone(),
                    selected_device: Some(selected),
                    spec: core::ConnectSpec::new(service.clone(), core::BindSpec::default())
                        .expect("connect spec"),
                    network_consent: false,
                    totp_stdin: false,
                },
            );
            let wrong_totp_grant = proto::message_grant(
                "CONNECTOR1",
                &service,
                &unsupported_request,
                core::Generation::new(1).expect("generation"),
                &core::SessionId::from_bytes([0x66; 16]),
                &core::AuthorizationMethod::TotpV1,
                core::DurationMs::from_millis(30_000),
                core::DurationMs::from_millis(20_000),
                core::DurationMs::from_millis(120_000),
                proto::now_ms(),
            )
            .expect("grant");
            actor.inbound_grant(&wrong_totp_grant, &wrong_peer);
            assert!(
                actor.attempts.contains_key(&unsupported_attempt),
                "wrong approved peer unsupported grant must not fail another peer's attempt"
            );
        }
    }

    #[test]
    fn session_config_fits_data_chunks_in_rtc_raw_frame_limit() {
        let config = session_config();
        assert_eq!(config.stream.max_data_payload, RTC_MAX_DATA_PAYLOAD_BYTES);
        assert_eq!(
            config.stream.max_data_payload + 1,
            mxcat_rtc::DEFAULT_MAX_FRAME_BYTES
        );
        assert_eq!(
            SessionConfig::default().stream.max_data_payload,
            mxcat_tcp::MAX_DATA_PAYLOAD
        );
    }

    #[cfg(feature = "totp-v1")]
    struct ApprovingTestVerifier;

    #[cfg(feature = "totp-v1")]
    impl core::TotpVerifier for ApprovingTestVerifier {
        fn verify_and_consume(
            &mut self,
            _request: &core::TotpVerificationRequest<'_>,
        ) -> core::TotpVerificationOutcome {
            core::TotpVerificationOutcome::Approved {
                consumed: TotpConsumedStep::new(1),
            }
        }
    }

    #[cfg(feature = "totp-v1")]
    fn dummy_totp_service() -> Arc<totp::TotpService> {
        let base = std::path::PathBuf::from("/tmp/mxcat-recheck-test");
        let paths = crate::store::ProfilePaths {
            profile: "test".to_owned(),
            config_path: base.join("config.toml"),
            state_root: base.join("state"),
            profile_state_dir: base.join("state/test"),
            runtime_base: base.join("runtime"),
            runtime_root: base.join("runtime/mxcat"),
            runtime_dir: base.join("runtime/mxcat/test"),
            socket_path: base.join("runtime/mxcat/test/socket"),
            lock_path: base.join("runtime/mxcat/test/lock"),
        };
        Arc::new(totp::TotpService::new(paths))
    }

    #[cfg(feature = "totp-v1")]
    fn begin_recheck_case(
        approval_fingerprint: &str,
        trust_record: Option<crate::store::DeviceTrustRecord>,
        totp_policy: bool,
        store: Option<Arc<dyn StateStore>>,
    ) -> (
        core::TotpAuthorizer,
        RuntimeTotpRecheck,
        CoreSessionId,
        ChallengeId,
    ) {
        let service = core::ServiceName::new("opencode").unwrap();
        let factor = core::TotpFactorName::new("work").unwrap();
        let installation = core::TotpInstallationId::new("laptop-profile").unwrap();
        let binding = core::TotpBinding::new(
            service.clone(),
            factor,
            installation,
            core::FactorGeneration::new(1).unwrap(),
            core::PolicyGeneration::new(1).unwrap(),
        )
        .unwrap();
        let device = core::DeviceId::new("PEER1").unwrap();
        let policy = core::TotpListenerPolicy::new(binding)
            .unwrap()
            .with_approved_peers([(device.clone(), "old-fingerprint")]);
        let mut authorizer = core::TotpAuthorizer::new(policy).unwrap();
        let session = CoreSessionId::from_bytes([0x11; 16]);
        let challenge = ChallengeId::from_bytes([0x22; 16]);
        let generation = CoreGeneration::new(1).unwrap();
        let peer = core::VerifiedPeer::trusted(device, "old-fingerprint").unwrap();
        let context = core::VerifiedSessionContext::new(
            session.clone(),
            generation,
            peer,
            true,
            core::AuthorizationMethod::TotpV1,
        )
        .unwrap();
        authorizer
            .begin(
                context,
                service.clone(),
                TotpConnectionId::from_bytes([0x33; 16]),
                challenge.clone(),
                core::lease::MonotonicMs::from_millis(0),
            )
            .unwrap();
        let mut auth = AuthState::new();
        auth.approvals
            .approved_devices
            .push(crate::store::ApprovedDevice {
                device_id: "PEER1".to_owned(),
                key_fingerprint: approval_fingerprint.to_owned(),
                delegated_by: None,
                approved_at_ms: 1,
            });
        if let Some(record) = trust_record {
            auth.device_trust.upsert(record);
        }
        if totp_policy {
            auth.install_policy_record(crate::store::ServicePolicyRecord {
                schema_version: crate::store::STATE_SCHEMA_VERSION,
                service: "opencode".to_owned(),
                required_method: crate::totp::TOTP_AUTH_METHOD.to_owned(),
                require_verified_device: true,
            });
        }
        let recheck = RuntimeTotpRecheck {
            auth: Arc::new(Mutex::new(auth)),
            store,
            service,
            totp: dummy_totp_service(),
            session_ok: true,
            connection_ok: true,
            generation_ok: true,
            expected_generation: generation,
            now_mono_ms: 0,
        };
        (authorizer, recheck, session, challenge)
    }

    #[cfg(feature = "totp-v1")]
    fn respond_with_recheck(
        authorizer: &mut core::TotpAuthorizer,
        recheck: &mut RuntimeTotpRecheck,
        session: CoreSessionId,
        challenge: ChallengeId,
    ) -> core::TotpResponseOutcome {
        let response =
            core::TotpResponse::new(session, challenge, TotpCode::parse("123456").unwrap())
                .unwrap();
        let mut verifier = ApprovingTestVerifier;
        authorizer.respond(
            &response,
            core::lease::MonotonicMs::from_millis(1_000),
            &mut verifier,
            recheck,
        )
    }

    #[test]
    #[cfg(feature = "totp-v1")]
    fn totp_begin_setup_error_preserves_existing_pending_authorizer() {
        let service = core::ServiceName::new("opencode").unwrap();
        let factor = core::TotpFactorName::new("work").unwrap();
        let installation = core::TotpInstallationId::new("laptop-profile").unwrap();
        let binding = core::TotpBinding::new(
            service.clone(),
            factor,
            installation,
            core::FactorGeneration::new(1).unwrap(),
            core::PolicyGeneration::new(1).unwrap(),
        )
        .unwrap();
        let peer_id = core::DeviceId::new("PEER1").unwrap();
        let policy = core::TotpListenerPolicy::new(binding)
            .unwrap()
            .with_approved_peers([(peer_id.clone(), "peer-fp")]);
        let mut authorizer = core::TotpAuthorizer::new(policy).unwrap();
        let generation = CoreGeneration::new(1).unwrap();
        let peer = core::VerifiedPeer::trusted(peer_id.clone(), "peer-fp").unwrap();
        let context = core::VerifiedSessionContext::new(
            CoreSessionId::from_bytes([0x11; 16]),
            generation,
            peer.clone(),
            true,
            core::AuthorizationMethod::TotpV1,
        )
        .unwrap();
        authorizer
            .begin(
                context,
                service.clone(),
                TotpConnectionId::from_bytes([0x22; 16]),
                ChallengeId::from_bytes([0x33; 16]),
                core::lease::MonotonicMs::from_millis(0),
            )
            .unwrap();
        let auth = Arc::new(Mutex::new(AuthState::new()));
        {
            let mut state = auth.lock().unwrap();
            state.own_identity = Some(crate::OwnIdentity {
                user_id: "@alice:example.org".to_owned(),
                device_id: "WORK".to_owned(),
                device_key: Some("curve-key-WORK".to_owned()),
            });
            state.approvals = ApprovalState {
                schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
                approved_devices: vec![crate::store::ApprovedDevice {
                    device_id: "PEER1".into(),
                    key_fingerprint: "peer-fp".into(),
                    delegated_by: None,
                    approved_at_ms: 1,
                }],
                approvers: Vec::new(),
            };
            state.install_policy_record(crate::store::ServicePolicyRecord {
                schema_version: crate::store::STATE_SCHEMA_VERSION,
                service: "opencode".to_owned(),
                required_method: TOTP_AUTH_METHOD.to_owned(),
                require_verified_device: true,
            });
        }
        let (tx, _rx) = mpsc::channel(8);
        let mut actor = verification_test_actor(auth, tx);
        *actor.totp.lock().unwrap() = Some(dummy_totp_service());
        actor.totp_authorizers.insert(service.clone(), authorizer);
        actor.effect_begin_totp_authorization(
            CoreSessionId::from_bytes([0x44; 16]),
            generation,
            service.clone(),
            peer,
            true,
        );
        let retained = actor
            .totp_authorizers
            .get(&service)
            .expect("existing authorizer must be preserved on setup failure");
        assert_eq!(retained.pending_count(), 1);
    }

    #[test]
    #[cfg(feature = "totp-v1")]
    fn runtime_totp_recheck_rejects_changed_approval_fingerprint() {
        let (mut authorizer, mut recheck, session, challenge) =
            begin_recheck_case("new-fingerprint", None, false, None);
        let outcome = respond_with_recheck(&mut authorizer, &mut recheck, session, challenge);
        match outcome {
            core::TotpResponseOutcome::Denied { cause, .. } => assert_eq!(
                cause,
                TotpDenialCause::RecheckRejected(TotpRecheckFailure::PeerUntrusted)
            ),
            other => panic!("expected PeerUntrusted denial, got {other:?}"),
        }
        assert_eq!(authorizer.pending_count(), 0);
        assert_eq!(authorizer.live_session_count(), 0);
    }

    #[test]
    #[cfg(feature = "totp-v1")]
    fn runtime_totp_recheck_rejects_mismatched_trust_record_fingerprint() {
        let record = crate::store::DeviceTrustRecord {
            device_id: "PEER1".to_owned(),
            key: Some("curve-key-CONNECTOR1-rotated".to_owned()),
            verified: true,
            verification_reset: false,
        };
        let (mut authorizer, mut recheck, session, challenge) =
            begin_recheck_case("old-fingerprint", Some(record), false, None);
        let outcome = respond_with_recheck(&mut authorizer, &mut recheck, session, challenge);
        match outcome {
            core::TotpResponseOutcome::Denied { cause, .. } => assert_eq!(
                cause,
                TotpDenialCause::RecheckRejected(TotpRecheckFailure::PeerUntrusted)
            ),
            other => panic!("expected PeerUntrusted denial, got {other:?}"),
        }
    }

    #[test]
    #[cfg(feature = "totp-v1")]
    fn runtime_totp_recheck_reports_policy_changed_when_binding_check_fails() {
        let store = crate::store::MemoryStateStore::new();
        let record = crate::store::ServicePolicyRecord {
            schema_version: crate::store::STATE_SCHEMA_VERSION,
            service: "opencode".to_owned(),
            required_method: crate::totp::TOTP_AUTH_METHOD.to_owned(),
            require_verified_device: true,
        };
        crate::store::StateStore::save_service_policy(&store, &record).expect("save policy");
        let store: Arc<dyn StateStore> = Arc::new(store);
        let (mut authorizer, mut recheck, session, challenge) =
            begin_recheck_case("old-fingerprint", None, true, Some(store));
        let outcome = respond_with_recheck(&mut authorizer, &mut recheck, session, challenge);
        match outcome {
            core::TotpResponseOutcome::Denied { cause, .. } => assert_eq!(
                cause,
                TotpDenialCause::RecheckRejected(TotpRecheckFailure::PolicyChanged)
            ),
            other => panic!("expected PolicyChanged denial, got {other:?}"),
        }
        assert_eq!(authorizer.live_session_count(), 0);
    }

    fn policy_change_test_spec(service: &core::ServiceName, totp: bool) -> ListenSpec {
        let target = core::TargetEndpoint::parse("127.0.0.1:18080").expect("target");
        let spec = ListenSpec::new(service.clone(), target).expect("listen spec");
        if !totp {
            return spec;
        }
        let binding = core::TotpBinding::new(
            service.clone(),
            core::TotpFactorName::new("work").expect("factor"),
            core::TotpInstallationId::new("laptop-profile").expect("installation"),
            core::FactorGeneration::new(1).expect("factor generation"),
            core::PolicyGeneration::new(1).expect("policy generation"),
        )
        .expect("totp binding");
        spec.with_totp_binding(binding).expect("totp spec")
    }

    fn install_policy_change_listener(
        actor: &mut Actor,
        spec: ListenSpec,
    ) -> (CoreSessionId, mpsc::Receiver<SessionCmd>) {
        let service = spec.name.clone();
        let totp_protected = spec.authorization_method().is_totp_v1();
        actor.apply_input(Input::Command(core::Command::Listen(spec.clone())), None);
        let generation = actor
            .machine
            .service(&service)
            .expect("registered test service")
            .generation();
        let pin = ListenerTargetPin::establish(
            spec.target.clone(),
            &OsTargetResolver,
            generation,
            &mxcat_tcp::TargetPinConfig::new(),
        )
        .expect("target pin");
        let bind = prepare_bind(
            &BindSpec::loopback(None),
            &[],
            Some(spec.target.port()),
            &OsInterfaceLookup,
        )
        .expect("bind");
        actor.listeners.insert(
            service.clone(),
            ListenerService {
                daemon_job_id: "listener-job".into(),
                generation,
                spec,
                pin,
                bind,
                network_consent: false,
            },
        );
        let session_id = CoreSessionId::from_bytes([0x41; 16]);
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        actor.sessions.insert(
            session_id.clone(),
            SessionEntry {
                generation,
                cancel: tokio_util::sync::CancellationToken::new(),
                pending_totp_denial: Arc::new(Mutex::new(None)),
                service,
                peer: core::DeviceId::new("PEER1").expect("peer"),
                peer_fingerprint: "fp".into(),
                daemon_job_id: "listener-job".into(),
                role: SessionRoleKind::Listener,
                totp_protected,
                attempt_id: None,
                cmd_tx: Some(cmd_tx),
                bind: None,
                pin: None,
                handshake_timeout: Duration::from_secs(30),
                connect_bind: None,
                allowed_sources: Vec::new(),
                offered_port: None,
                path: None,
                tcp_started: false,
                stats: (0, 0, 0),
                reassembler: None,
                ice_batch: None,
                pending_remote_candidates: Vec::new(),
                turn_refresh_at_ms: None,
                turn_expires_at_ms: None,
                turn_refresh_pending: false,
                lease_expiry: None,
            },
        );
        (session_id, cmd_rx)
    }

    #[test]
    fn totp_policy_changed_stops_device_v1_listener_after_bind_race() {
        let auth = Arc::new(Mutex::new(AuthState::new()));
        auth.lock()
            .unwrap()
            .install_policy_record(crate::store::ServicePolicyRecord {
                schema_version: crate::store::STATE_SCHEMA_VERSION,
                service: "opencode".into(),
                required_method: TOTP_AUTH_METHOD.to_owned(),
                require_verified_device: true,
            });
        let (tx, _rx) = mpsc::channel(8);
        let mut actor = verification_test_actor(auth, tx);
        let service = core::ServiceName::new("opencode").expect("service");
        let spec = policy_change_test_spec(&service, false);
        let (session_id, mut cmd_rx) = install_policy_change_listener(&mut actor, spec);
        actor.handle_totp_policy_changed(vec![service.clone()]);
        assert!(!actor.listeners.contains_key(&service));
        assert!(actor.machine.service(&service).is_none());
        assert!(!actor.sessions.contains_key(&session_id));
        assert!(matches!(cmd_rx.try_recv(), Ok(SessionCmd::Close)));
    }

    #[test]
    fn totp_policy_changed_stops_stale_totp_listener_after_unbind() {
        let auth = Arc::new(Mutex::new(AuthState::new()));
        auth.lock()
            .unwrap()
            .install_policy_record(AuthState::device_v1_policy("opencode"));
        let (tx, _rx) = mpsc::channel(8);
        let mut actor = verification_test_actor(auth, tx);
        let service = core::ServiceName::new("opencode").expect("service");
        let spec = policy_change_test_spec(&service, true);
        let (session_id, mut cmd_rx) = install_policy_change_listener(&mut actor, spec);
        actor.handle_totp_policy_changed(vec![service.clone()]);
        assert!(!actor.listeners.contains_key(&service));
        assert!(actor.machine.service(&service).is_none());
        assert!(!actor.sessions.contains_key(&session_id));
        assert!(matches!(cmd_rx.try_recv(), Ok(SessionCmd::Close)));
    }

    #[cfg(feature = "totp-v1")]
    #[test]
    fn totp_policy_changed_keeps_matching_totp_listener_on_rotation_and_closes_sessions() {
        let auth = Arc::new(Mutex::new(AuthState::new()));
        auth.lock()
            .unwrap()
            .install_policy_record(crate::store::ServicePolicyRecord {
                schema_version: crate::store::STATE_SCHEMA_VERSION,
                service: "opencode".into(),
                required_method: TOTP_AUTH_METHOD.to_owned(),
                require_verified_device: true,
            });
        let (tx, _rx) = mpsc::channel(8);
        let mut actor = verification_test_actor(auth, tx);
        let service = core::ServiceName::new("opencode").expect("service");
        let spec = policy_change_test_spec(&service, true);
        let (session_id, mut cmd_rx) = install_policy_change_listener(&mut actor, spec);
        actor.handle_totp_policy_changed(vec![service.clone()]);
        assert!(actor.listeners.contains_key(&service));
        assert!(actor.machine.service(&service).is_some());
        assert!(!actor.sessions.contains_key(&session_id));
        assert!(matches!(cmd_rx.try_recv(), Ok(SessionCmd::Close)));
    }

    struct StubVerificationBackend;

    impl crate::engine::backend::MatrixBackend for StubVerificationBackend {
        fn start_login<'a>(
            &'a self,
            _request: crate::engine::backend::LoginStartRequest,
        ) -> crate::engine::backend::BackendFuture<'a, crate::engine::backend::LoginStart> {
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "stub backend login unavailable".into(),
                ))
            })
        }

        fn list_devices<'a>(
            &'a self,
        ) -> crate::engine::backend::BackendFuture<'a, Vec<DirectoryDevice>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn logout<'a>(&'a self) -> crate::engine::backend::BackendFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn send_protocol<'a>(
            &'a self,
            _recipient: &'a str,
            _message: Message,
        ) -> crate::engine::backend::BackendFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn send_enrollment<'a>(
            &'a self,
            _recipient: &'a str,
            _message: EnrollmentMessage,
        ) -> crate::engine::backend::BackendFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn next_inbound<'a>(
            &'a self,
        ) -> crate::engine::backend::BackendFuture<'a, Option<InboundEvent>> {
            Box::pin(async { Ok(None) })
        }

        fn turn_credentials<'a>(
            &'a self,
        ) -> crate::engine::backend::BackendFuture<'a, mxcat_rtc::TurnCredentials> {
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "stub backend has no TURN credentials".into(),
                ))
            })
        }

        fn own_identity(&self) -> Option<crate::engine::backend::OwnIdentity> {
            None
        }
    }

    fn verification_test_actor(auth: Arc<Mutex<AuthState>>, tx: mpsc::Sender<ActorMsg>) -> Actor {
        verification_test_actor_with_backend(auth, tx, Arc::new(StubVerificationBackend))
    }

    fn verification_test_actor_with_backend(
        auth: Arc<Mutex<AuthState>>,
        tx: mpsc::Sender<ActorMsg>,
        backend: SharedBackend,
    ) -> Actor {
        Actor::new(
            backend,
            Arc::new(crate::engine::rtc::UnavailableRtcBackend),
            auth,
            Arc::new(ApprovalGate::new()),
            CancellationToken::new(),
            tx,
            Arc::new(crate::engine::SystemClock),
            Arc::new(crate::clock::SystemSuspendClock),
            Arc::new(Mutex::new(None)),
            mxcat_core::SessionMachine::with_seeds(
                [0u8; 16],
                mxcat_core::Generation::new(1).unwrap(),
            ),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(Mutex::new(None)),
            Arc::new(TotpClockMonitor::default()),
            Arc::new(Mutex::new(())),
            mxcat_tcp::DaemonQueueBudget::new(&StreamConfig::default())
                .expect("default daemon budget"),
        )
    }

    fn directory_device_for_test(device_id: &str, key: &str) -> DirectoryDevice {
        DirectoryDevice {
            device_id: device_id.to_owned(),
            label: None,
            key: Some(key.to_owned()),
            verified: true,
            cross_signed_by_owner: true,
        }
    }

    struct FailOnceListDevicesBackend {
        calls: std::sync::atomic::AtomicUsize,
        devices: Vec<DirectoryDevice>,
    }

    impl crate::engine::backend::MatrixBackend for FailOnceListDevicesBackend {
        fn start_login<'a>(
            &'a self,
            _request: crate::engine::backend::LoginStartRequest,
        ) -> crate::engine::backend::BackendFuture<'a, crate::engine::backend::LoginStart> {
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "stub backend login unavailable".into(),
                ))
            })
        }

        fn list_devices<'a>(
            &'a self,
        ) -> crate::engine::backend::BackendFuture<'a, Vec<DirectoryDevice>> {
            if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                Box::pin(async {
                    Err(EngineError::BackendUnavailable(
                        "transient list_devices failure".into(),
                    ))
                })
            } else {
                let devices = self.devices.clone();
                Box::pin(async move { Ok(devices) })
            }
        }

        fn logout<'a>(&'a self) -> crate::engine::backend::BackendFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn send_protocol<'a>(
            &'a self,
            _recipient: &'a str,
            _message: Message,
        ) -> crate::engine::backend::BackendFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn send_enrollment<'a>(
            &'a self,
            _recipient: &'a str,
            _message: EnrollmentMessage,
        ) -> crate::engine::backend::BackendFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn next_inbound<'a>(
            &'a self,
        ) -> crate::engine::backend::BackendFuture<'a, Option<InboundEvent>> {
            Box::pin(async { Ok(None) })
        }

        fn turn_credentials<'a>(
            &'a self,
        ) -> crate::engine::backend::BackendFuture<'a, mxcat_rtc::TurnCredentials> {
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "stub backend has no TURN credentials".into(),
                ))
            })
        }

        fn own_identity(&self) -> Option<crate::engine::backend::OwnIdentity> {
            None
        }
    }

    struct SessionLossBackend {
        calls: AtomicU64,
        live: std::sync::atomic::AtomicBool,
        unavailable_from_start: bool,
    }

    impl SessionLossBackend {
        fn new(live: bool, unavailable_from_start: bool) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicU64::new(0),
                live: std::sync::atomic::AtomicBool::new(live),
                unavailable_from_start,
            })
        }
    }

    impl crate::engine::backend::MatrixBackend for SessionLossBackend {
        fn start_login<'a>(
            &'a self,
            _request: crate::engine::backend::LoginStartRequest,
        ) -> crate::engine::backend::BackendFuture<'a, crate::engine::backend::LoginStart> {
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "session loss test backend login unavailable".into(),
                ))
            })
        }

        fn list_devices<'a>(
            &'a self,
        ) -> crate::engine::backend::BackendFuture<'a, Vec<DirectoryDevice>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn logout<'a>(&'a self) -> crate::engine::backend::BackendFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn send_protocol<'a>(
            &'a self,
            _recipient: &'a str,
            _message: Message,
        ) -> crate::engine::backend::BackendFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn send_enrollment<'a>(
            &'a self,
            _recipient: &'a str,
            _message: EnrollmentMessage,
        ) -> crate::engine::backend::BackendFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn next_inbound<'a>(
            &'a self,
        ) -> crate::engine::backend::BackendFuture<'a, Option<InboundEvent>> {
            let calls = self.calls.fetch_add(1, Ordering::SeqCst);
            if self.unavailable_from_start || calls > 0 {
                self.live.store(false, Ordering::SeqCst);
                Box::pin(async {
                    Err(EngineError::BackendUnavailable(
                        "no live Matrix session is attached".into(),
                    ))
                })
            } else {
                Box::pin(async { Ok(None) })
            }
        }

        fn turn_credentials<'a>(
            &'a self,
        ) -> crate::engine::backend::BackendFuture<'a, mxcat_rtc::TurnCredentials> {
            Box::pin(async {
                Err(EngineError::BackendUnavailable(
                    "session loss test backend has no TURN credentials".into(),
                ))
            })
        }

        fn own_identity(&self) -> Option<crate::engine::backend::OwnIdentity> {
            self.live
                .load(Ordering::SeqCst)
                .then(|| crate::engine::backend::OwnIdentity {
                    user_id: "@alice:example.org".into(),
                    device_id: "DEV1".into(),
                    device_key: Some("curve-key-DEV1".into()),
                })
        }
    }

    #[tokio::test]
    async fn inbound_driver_reports_backend_loss_after_live_session() {
        let backend: SharedBackend = SessionLossBackend::new(true, false);
        let (tx, mut rx) = mpsc::channel(8);
        let shutdown = CancellationToken::new();
        let driver = spawn_inbound_driver(backend, shutdown.clone(), tx);
        let msg = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("backend loss timeout")
            .expect("actor channel closed");
        match msg {
            ActorMsg::BackendLost(detail) => {
                assert!(detail.contains("no live Matrix session"), "{detail}");
            }
            _ => panic!("expected BackendLost after a live session disappeared"),
        }
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), driver)
            .await
            .expect("driver shutdown timeout")
            .expect("driver join");
    }

    #[tokio::test]
    async fn inbound_driver_suppresses_unavailable_without_prior_live_session() {
        let backend: SharedBackend = SessionLossBackend::new(false, true);
        let (tx, mut rx) = mpsc::channel(8);
        let shutdown = CancellationToken::new();
        let driver = spawn_inbound_driver(backend, shutdown.clone(), tx);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), rx.recv())
                .await
                .is_err(),
            "BackendUnavailable without a prior live session must stay suppressed"
        );
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), driver)
            .await
            .expect("driver shutdown timeout")
            .expect("driver join");
    }

    fn requester_prompt_test_auth(
        request_id: &str,
        challenge: &str,
        now: u64,
    ) -> (Arc<Mutex<AuthState>>, String, String) {
        let listener_key = mxcat_matrix::identity::DeviceKey::parse("curve-key-LISTENER").unwrap();
        let requester_key =
            mxcat_matrix::identity::DeviceKey::parse("curve-key-NEW-secret").unwrap();
        let approver_key =
            mxcat_matrix::identity::DeviceKey::parse("curve-key-ADMIN-secret").unwrap();
        let listener_fp = listener_key.full_fingerprint();
        let requester_fp = requester_key.full_fingerprint();
        let approver_fp = approver_key.full_fingerprint();
        let mut state = AuthState::new();
        state.own_identity = Some(crate::OwnIdentity {
            user_id: "@alice:example.org".to_owned(),
            device_id: "NEW".to_owned(),
            device_key: Some(requester_key.as_str().to_owned()),
        });
        state.credentials = Some(crate::store::StoredCredentials {
            schema_version: 1,
            user_id: "@alice:example.org".to_owned(),
            device_id: "NEW".to_owned(),
            homeserver: "https://matrix.example.org".to_owned(),
            access_token: SecretText::new("token"),
            refresh_token: None,
            oauth_session_json: None,
            access_token_expires_at_ms: None,
            saved_at_ms: 1,
        });
        state.boot_generation = 7;
        state.approvals = ApprovalState {
            schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
            approved_devices: vec![crate::store::ApprovedDevice {
                device_id: "LISTENER".into(),
                key_fingerprint: listener_fp.clone(),
                delegated_by: None,
                approved_at_ms: 1,
            }],
            approvers: vec![crate::store::ApproverRecord {
                device_id: "ADMIN".into(),
                key_fingerprint: approver_fp.clone(),
                granted_at_ms: 1,
            }],
        };
        state.requester_prompts.insert(
            request_id.to_owned(),
            PendingApproval {
                request_id: request_id.to_owned(),
                requester_device: "NEW".into(),
                requester_key: requester_key.as_str().to_owned(),
                requester_key_fingerprint: requester_fp,
                approver_device: "ADMIN".into(),
                approver_key_fingerprint: approver_fp,
                listener_device: "LISTENER".into(),
                challenge: challenge.to_owned(),
                confirmation_phrase: "ABCD-EF01-2345-6789".into(),
                boot_generation: 7,
                created_at_ms: now,
                expires_at_ms: now.saturating_add(120_000),
            },
        );
        state
            .outgoing_requests
            .insert(request_id.to_owned(), "LISTENER".into());
        state
            .outgoing_requests
            .insert("11111111111111111111111111111111".into(), "LISTENER".into());
        (
            Arc::new(Mutex::new(state)),
            listener_key.as_str().to_owned(),
            listener_fp,
        )
    }

    fn stub_verification_snapshot(device: &str, verification_id: &str) -> VerificationSnapshot {
        VerificationSnapshot {
            verification_id: verification_id.to_owned(),
            device: device.to_owned(),
            status: VerificationStatus::Requested,
        }
    }

    #[tokio::test]
    async fn enrollment_decision_expires_after_approval_gate_delay() {
        use crate::store::{CREDENTIALS_SCHEMA_VERSION, MemoryStateStore, StoredCredentials};

        let request_id = "0123456789abcdef0123456789abcdef";
        let challenge = "fedcba9876543210fedcba9876543210";
        let requester_key = mxcat_matrix::identity::DeviceKey::parse("curve-key-NEW").unwrap();
        let approver_key = mxcat_matrix::identity::DeviceKey::parse("curve-key-ADMIN").unwrap();
        let approver_fp = approver_key.full_fingerprint();
        let start = proto::now_ms();
        let expires_at_ms = start.saturating_add(100);
        let auth = Arc::new(Mutex::new(AuthState::new()));
        let trust_epoch = {
            let mut state = auth.lock().unwrap();
            state.own_identity = Some(crate::OwnIdentity {
                user_id: "@alice:example.org".to_owned(),
                device_id: "WORK".to_owned(),
                device_key: Some("curve-key-WORK".to_owned()),
            });
            state.boot_generation = 7;
            state.credentials = Some(StoredCredentials {
                schema_version: CREDENTIALS_SCHEMA_VERSION,
                user_id: "@alice:example.org".to_owned(),
                device_id: "WORK".to_owned(),
                homeserver: "https://matrix.example.org".to_owned(),
                access_token: SecretText::new("ACCESS-TOKEN"),
                refresh_token: None,
                oauth_session_json: None,
                access_token_expires_at_ms: None,
                saved_at_ms: 1,
            });
            state.pending_requests.insert(
                request_id.to_owned(),
                PendingApproval {
                    request_id: request_id.to_owned(),
                    requester_device: "NEW".to_owned(),
                    requester_key: requester_key.as_str().to_owned(),
                    requester_key_fingerprint: requester_key.full_fingerprint(),
                    approver_device: "ADMIN".to_owned(),
                    approver_key_fingerprint: approver_fp.clone(),
                    listener_device: "WORK".to_owned(),
                    challenge: challenge.to_owned(),
                    confirmation_phrase: "ABCD-EF01-2345-6789".to_owned(),
                    boot_generation: 7,
                    created_at_ms: start,
                    expires_at_ms,
                },
            );
            state.trust_epoch
        };
        let message = proto::enrollment_decision(
            EnrollmentKind::EnrollmentApproval,
            "WORK",
            request_id,
            7,
            challenge,
            "NEW",
            requester_key.as_str(),
            "ADMIN",
            start,
        )
        .expect("enrollment decision");
        let inbound = InboundEnrollment {
            sender_device: "ADMIN".to_owned(),
            sender_key: approver_key.as_str().to_owned(),
            sender_key_fingerprint: approver_fp,
            verified: true,
            message,
        };
        let store: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new());
        let (tx, _rx) = mpsc::channel(8);
        let mut actor = verification_test_actor(auth.clone(), tx);
        *actor.store.lock().unwrap() = Some(store.clone());
        let gate = actor.approval_gate.clone();
        let mut guard = Some(gate.lock_raw().await);
        let decision =
            actor.handle_inbound_enrollment_decision(inbound, Ok(Vec::new()), trust_epoch, 0);
        let release = async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            drop(guard.take());
        };
        tokio::join!(release, decision);
        let audit = store.load_audit_log().expect("persisted audit");
        let expired = audit
            .records
            .iter()
            .find(|record| {
                record.request_id.as_deref() == Some(request_id)
                    && record.decision == AuditDecision::Expired
            })
            .expect("expired audit record");
        assert!(expired.timestamp_ms >= expires_at_ms);
        let state = auth.lock().unwrap();
        assert!(!state.pending_requests.contains_key(request_id));
        assert_eq!(state.closed_state(request_id), Some("expired"));
        assert!(state.approvals.approved_devices.is_empty());
    }

    #[tokio::test]
    async fn enrollment_challenge_requires_matching_outgoing_request_and_sender() {
        let auth = Arc::new(Mutex::new(AuthState::new()));
        let listener_key = mxcat_matrix::identity::DeviceKey::parse("curve-key-LISTENER").unwrap();
        let listener_fp = listener_key.full_fingerprint();
        {
            let mut state = auth.lock().unwrap();
            state.own_identity = Some(crate::OwnIdentity {
                user_id: "@alice:example.org".to_owned(),
                device_id: "WORK".to_owned(),
                device_key: Some("curve-key-WORK".to_owned()),
            });
            state.boot_generation = 7;
            state.approvals = ApprovalState {
                schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
                approved_devices: vec![crate::store::ApprovedDevice {
                    device_id: "LISTENER".into(),
                    key_fingerprint: listener_fp.clone(),
                    delegated_by: None,
                    approved_at_ms: 1,
                }],
                approvers: Vec::new(),
            };
        }
        let (tx, _rx) = mpsc::channel(8);
        let mut actor = verification_test_actor(auth.clone(), tx);
        let now = proto::now_ms();
        let request_id = "0123456789abcdef0123456789abcdef";
        let message = proto::enrollment_challenge(
            "WORK",
            request_id,
            7,
            "fedcba9876543210fedcba9876543210",
            "WORK",
            "curve-key-WORK",
            "ADMIN",
            "ABCD-EF01-2345-6789",
            now,
        )
        .expect("challenge message");
        let inbound = InboundEnrollment {
            sender_device: "LISTENER".into(),
            sender_key: "curve-key-LISTENER".into(),
            sender_key_fingerprint: listener_fp,
            verified: true,
            message,
        };
        actor.handle_enrollment_challenge(inbound.clone(), "WORK", now);
        assert!(
            !auth
                .lock()
                .unwrap()
                .requester_prompts
                .contains_key(request_id)
        );

        auth.lock()
            .unwrap()
            .outgoing_requests
            .insert("11111111111111111111111111111111".into(), "LISTENER".into());
        actor.handle_enrollment_challenge(inbound.clone(), "WORK", now);
        assert!(
            !auth
                .lock()
                .unwrap()
                .requester_prompts
                .contains_key(request_id),
            "challenge must match the exact outgoing request id"
        );

        auth.lock()
            .unwrap()
            .outgoing_requests
            .insert(request_id.into(), "OTHER".into());
        actor.handle_enrollment_challenge(inbound.clone(), "WORK", now);
        assert!(
            !auth
                .lock()
                .unwrap()
                .requester_prompts
                .contains_key(request_id),
            "challenge sender must match the recorded target"
        );

        auth.lock()
            .unwrap()
            .outgoing_requests
            .insert(request_id.into(), "LISTENER".into());
        actor.handle_enrollment_challenge(inbound, "WORK", now);
        assert!(
            auth.lock()
                .unwrap()
                .requester_prompts
                .contains_key(request_id),
            "matching request id and sender must create the requester prompt"
        );
    }

    #[tokio::test]
    async fn stale_verification_updates_are_ignored_and_terminal_failure_revokes() {
        use crate::engine::backend::VerificationFailure;
        let auth = Arc::new(Mutex::new(AuthState::new()));
        let old_key = mxcat_matrix::identity::DeviceKey::parse("curve-key-OLD1").unwrap();
        let new_key = mxcat_matrix::identity::DeviceKey::parse("curve-key-NEW1").unwrap();
        {
            let mut state = auth.lock().unwrap();
            state
                .approvals
                .approved_devices
                .push(crate::store::ApprovedDevice {
                    device_id: "OLD1".into(),
                    key_fingerprint: old_key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                });
            state
                .approvals
                .approved_devices
                .push(crate::store::ApprovedDevice {
                    device_id: "NEW1".into(),
                    key_fingerprint: new_key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 2,
                });
            state.device_trust.upsert(crate::store::DeviceTrustRecord {
                device_id: "OLD1".into(),
                key: Some(old_key.as_str().to_owned()),
                verified: true,
                verification_reset: false,
            });
            state.device_trust.upsert(crate::store::DeviceTrustRecord {
                device_id: "NEW1".into(),
                key: Some(new_key.as_str().to_owned()),
                verified: true,
                verification_reset: false,
            });
        }
        let (tx, _rx) = mpsc::channel(64);
        let mut actor = verification_test_actor(auth.clone(), tx);

        let (old_tx, old_rx) = mpsc::unbounded_channel();
        let (old_reply_tx, old_reply_rx) = oneshot::channel();
        actor.handle_verification_started(
            1,
            "OLD1".into(),
            old_key.full_fingerprint(),
            VerificationTrustSnapshot {
                started_reset: false,
                generation: 0,
            },
            stub_verification_snapshot("OLD1", "flow-old"),
            CancellationToken::new(),
            old_tx,
            old_rx,
            5_000,
            old_reply_tx,
        );
        assert!(old_reply_rx.await.unwrap().is_ok());
        let old_generation = actor.verifications.get(&1).unwrap().generation;

        let (new_tx, new_rx) = mpsc::unbounded_channel();
        let (new_reply_tx, new_reply_rx) = oneshot::channel();
        actor.handle_verification_started(
            1,
            "NEW1".into(),
            new_key.full_fingerprint(),
            VerificationTrustSnapshot {
                started_reset: false,
                generation: 0,
            },
            stub_verification_snapshot("NEW1", "flow-new"),
            CancellationToken::new(),
            new_tx,
            new_rx,
            5_000,
            new_reply_tx,
        );
        assert!(new_reply_rx.await.unwrap().is_ok());
        let new_generation = actor.verifications.get(&1).unwrap().generation;
        assert_ne!(old_generation, new_generation);

        actor
            .handle_verification_update(
                1,
                old_generation,
                "OLD1".into(),
                VerificationOutcome::Failed(VerificationFailure {
                    kind: VerificationFailureKind::Mismatch,
                    message: "stale mismatch".into(),
                }),
            )
            .await;
        actor
            .handle_verification_update(
                1,
                old_generation,
                "OLD1".into(),
                VerificationOutcome::Failed(VerificationFailure {
                    kind: VerificationFailureKind::Cancelled,
                    message: "stale cancel".into(),
                }),
            )
            .await;
        {
            let entry = actor.verifications.get(&1).unwrap();
            assert_eq!(entry.generation, new_generation);
            assert!(matches!(
                &entry.outcome,
                VerificationOutcome::Snapshot(snapshot) if snapshot.device == "NEW1"
            ));
        }
        {
            let state = auth.lock().unwrap();
            assert!(
                state
                    .approvals
                    .approved_devices
                    .iter()
                    .any(|device| device.device_id == "NEW1")
            );
            assert!(
                state
                    .approvals
                    .approved_devices
                    .iter()
                    .any(|device| device.device_id == "OLD1")
            );
            assert!(!state.device_trust.is_reset("NEW1"));
            assert!(!state.device_trust.is_reset("OLD1"));
        }

        actor
            .handle_verification_update(
                1,
                new_generation,
                "NEW1".into(),
                VerificationOutcome::Failed(VerificationFailure {
                    kind: VerificationFailureKind::Denied,
                    message: "current denied".into(),
                }),
            )
            .await;
        let state = auth.lock().unwrap();
        assert!(
            state
                .approvals
                .approved_devices
                .iter()
                .all(|device| device.device_id != "NEW1"),
            "terminal denial must remove the target approval without client polling"
        );
        assert!(
            state
                .approvals
                .approved_devices
                .iter()
                .any(|device| device.device_id == "OLD1"),
            "only the current flow target may be revoked"
        );
        assert!(state.device_trust.is_reset("NEW1"));
        assert!(!state.device_trust.is_reset("OLD1"));
    }

    #[tokio::test]
    async fn delayed_stale_mismatch_after_finish_does_not_revoke_reverified_device() {
        use crate::engine::backend::VerificationFailure;
        let auth = Arc::new(Mutex::new(AuthState::new()));
        let key = mxcat_matrix::identity::DeviceKey::parse("curve-key-DEV1").unwrap();
        {
            let mut state = auth.lock().unwrap();
            state
                .approvals
                .approved_devices
                .push(crate::store::ApprovedDevice {
                    device_id: "DEV1".into(),
                    key_fingerprint: key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                });
            state.device_trust.upsert(crate::store::DeviceTrustRecord {
                device_id: "DEV1".into(),
                key: Some(key.as_str().to_owned()),
                verified: true,
                verification_reset: false,
            });
        }
        let (tx, _rx) = mpsc::channel(64);
        let mut actor = verification_test_actor(auth.clone(), tx);

        let (old_tx, old_rx) = mpsc::unbounded_channel();
        let (old_reply_tx, old_reply_rx) = oneshot::channel();
        actor.handle_verification_started(
            1,
            "DEV1".into(),
            key.full_fingerprint(),
            VerificationTrustSnapshot {
                started_reset: false,
                generation: 0,
            },
            stub_verification_snapshot("DEV1", "flow-old"),
            CancellationToken::new(),
            old_tx,
            old_rx,
            5_000,
            old_reply_tx,
        );
        assert!(old_reply_rx.await.unwrap().is_ok());
        let old_generation = actor.verifications.get(&1).unwrap().generation;

        actor.handle_verification_finish(1);
        assert!(!actor.verifications.contains_key(&1));
        assert!(!actor.verification_generations.contains_key(&1));

        let stale_mismatch = || {
            VerificationOutcome::Failed(VerificationFailure {
                kind: VerificationFailureKind::Mismatch,
                message: "delayed stale mismatch".into(),
            })
        };
        actor
            .handle_verification_update(1, old_generation, "DEV1".into(), stale_mismatch())
            .await;
        {
            let state = auth.lock().unwrap();
            assert!(
                state
                    .approvals
                    .approved_devices
                    .iter()
                    .any(|device| device.device_id == "DEV1")
            );
            assert!(
                state
                    .device_trust
                    .get("DEV1")
                    .is_some_and(|record| record.verified)
            );
            assert!(!state.device_trust.is_reset("DEV1"));
        }

        let (new_tx, new_rx) = mpsc::unbounded_channel();
        let (new_reply_tx, new_reply_rx) = oneshot::channel();
        actor.handle_verification_started(
            2,
            "DEV1".into(),
            key.full_fingerprint(),
            VerificationTrustSnapshot {
                started_reset: false,
                generation: 0,
            },
            stub_verification_snapshot("DEV1", "flow-new"),
            CancellationToken::new(),
            new_tx,
            new_rx,
            5_000,
            new_reply_tx,
        );
        assert!(new_reply_rx.await.unwrap().is_ok());
        let new_generation = actor.verifications.get(&2).unwrap().generation;
        actor
            .handle_verification_update(
                2,
                new_generation,
                "DEV1".into(),
                VerificationOutcome::Snapshot(VerificationSnapshot {
                    verification_id: "flow-new".into(),
                    device: "DEV1".into(),
                    status: VerificationStatus::Done,
                }),
            )
            .await;
        actor.handle_verification_finish(2);

        actor
            .handle_verification_update(1, old_generation, "DEV1".into(), stale_mismatch())
            .await;
        let state = auth.lock().unwrap();
        assert!(
            state
                .approvals
                .approved_devices
                .iter()
                .any(|device| device.device_id == "DEV1"),
            "stale mismatch must not remove approval after finish"
        );
        assert!(
            state
                .device_trust
                .get("DEV1")
                .is_some_and(|record| record.verified)
        );
        assert!(!state.device_trust.is_reset("DEV1"));
    }

    #[tokio::test]
    async fn disconnected_stale_mismatch_after_reverify_does_not_revoke_device() {
        use crate::engine::backend::VerificationFailure;
        let auth = Arc::new(Mutex::new(AuthState::new()));
        let key = mxcat_matrix::identity::DeviceKey::parse("curve-key-DEV3").unwrap();
        {
            let mut state = auth.lock().unwrap();
            state
                .approvals
                .approved_devices
                .push(crate::store::ApprovedDevice {
                    device_id: "DEV3".into(),
                    key_fingerprint: key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                });
            state.device_trust.upsert(crate::store::DeviceTrustRecord {
                device_id: "DEV3".into(),
                key: Some(key.as_str().to_owned()),
                verified: true,
                verification_reset: false,
            });
        }
        let (tx, _rx) = mpsc::channel(64);
        let mut actor = verification_test_actor(auth.clone(), tx);

        let (old_tx, old_rx) = mpsc::unbounded_channel();
        let (old_reply_tx, old_reply_rx) = oneshot::channel();
        actor.handle_verification_started(
            1,
            "DEV3".into(),
            key.full_fingerprint(),
            VerificationTrustSnapshot {
                started_reset: false,
                generation: 0,
            },
            stub_verification_snapshot("DEV3", "flow-old"),
            CancellationToken::new(),
            old_tx,
            old_rx,
            5_000,
            old_reply_tx,
        );
        assert!(old_reply_rx.await.unwrap().is_ok());
        let old_generation = actor.verifications.get(&1).unwrap().generation;
        actor.handle_connection_closed_verification(1);
        assert!(actor.pending_verification_terminals.contains_key(&1));

        let (new_tx, new_rx) = mpsc::unbounded_channel();
        let (new_reply_tx, new_reply_rx) = oneshot::channel();
        actor.handle_verification_started(
            2,
            "DEV3".into(),
            key.full_fingerprint(),
            VerificationTrustSnapshot {
                started_reset: false,
                generation: 0,
            },
            stub_verification_snapshot("DEV3", "flow-new"),
            CancellationToken::new(),
            new_tx,
            new_rx,
            5_000,
            new_reply_tx,
        );
        assert!(new_reply_rx.await.unwrap().is_ok());
        assert!(
            !actor.pending_verification_terminals.contains_key(&1),
            "starting a newer verification must invalidate the closed connection's pending terminal"
        );
        let new_generation = actor.verifications.get(&2).unwrap().generation;
        actor
            .handle_verification_update(
                2,
                new_generation,
                "DEV3".into(),
                VerificationOutcome::Snapshot(VerificationSnapshot {
                    verification_id: "flow-new".into(),
                    device: "DEV3".into(),
                    status: VerificationStatus::Done,
                }),
            )
            .await;
        actor.handle_verification_finish(2);

        actor
            .handle_verification_update(
                1,
                old_generation,
                "DEV3".into(),
                VerificationOutcome::Failed(VerificationFailure {
                    kind: VerificationFailureKind::Mismatch,
                    message: "delayed stale mismatch".into(),
                }),
            )
            .await;
        let state = auth.lock().unwrap();
        assert!(
            state
                .approvals
                .approved_devices
                .iter()
                .any(|device| device.device_id == "DEV3"),
            "delayed mismatch from closed old connection must not revoke reverified device"
        );
        assert!(
            state
                .device_trust
                .get("DEV3")
                .is_some_and(|record| record.verified)
        );
        assert!(!state.device_trust.is_reset("DEV3"));
    }

    #[tokio::test]
    async fn disconnected_terminal_sas_failure_still_revokes() {
        use crate::engine::backend::VerificationFailure;
        let auth = Arc::new(Mutex::new(AuthState::new()));
        let key = mxcat_matrix::identity::DeviceKey::parse("curve-key-DEV2").unwrap();
        {
            let mut state = auth.lock().unwrap();
            state
                .approvals
                .approved_devices
                .push(crate::store::ApprovedDevice {
                    device_id: "DEV2".into(),
                    key_fingerprint: key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 1,
                });
            state.device_trust.upsert(crate::store::DeviceTrustRecord {
                device_id: "DEV2".into(),
                key: Some(key.as_str().to_owned()),
                verified: true,
                verification_reset: false,
            });
        }
        let (tx, _rx) = mpsc::channel(64);
        let mut actor = verification_test_actor(auth.clone(), tx);

        let (decisions_tx, decisions_rx) = mpsc::unbounded_channel();
        let (reply_tx, reply_rx) = oneshot::channel();
        actor.handle_verification_started(
            3,
            "DEV2".into(),
            key.full_fingerprint(),
            VerificationTrustSnapshot {
                started_reset: false,
                generation: 0,
            },
            stub_verification_snapshot("DEV2", "flow-disconnect"),
            CancellationToken::new(),
            decisions_tx,
            decisions_rx,
            5_000,
            reply_tx,
        );
        assert!(reply_rx.await.unwrap().is_ok());
        let generation = actor.verifications.get(&3).unwrap().generation;
        actor.handle_connection_closed_verification(3);
        assert!(!actor.verifications.contains_key(&3));
        assert!(!actor.verification_generations.contains_key(&3));

        actor
            .handle_verification_update(
                3,
                generation,
                "DEV2".into(),
                VerificationOutcome::Failed(VerificationFailure {
                    kind: VerificationFailureKind::Denied,
                    message: "peer denied before disconnect".into(),
                }),
            )
            .await;
        let state = auth.lock().unwrap();
        assert!(
            state
                .approvals
                .approved_devices
                .iter()
                .all(|device| device.device_id != "DEV2"),
            "disconnected terminal denial must still revoke approval"
        );
        assert!(state.device_trust.is_reset("DEV2"));
        assert!(
            !state
                .device_trust
                .get("DEV2")
                .is_some_and(|record| record.verified)
        );
    }

    #[tokio::test]
    async fn enrollment_decision_retries_transient_list_devices_failure() {
        let now = proto::now_ms();
        let request_id = "0123456789abcdef0123456789abcdef";
        let challenge = "fedcba9876543210fedcba9876543210";
        let new_key = mxcat_matrix::identity::DeviceKey::parse("curve-key-NEW-secret").unwrap();
        let admin_key = mxcat_matrix::identity::DeviceKey::parse("curve-key-ADMIN-secret").unwrap();
        let new_fp = new_key.full_fingerprint();
        let admin_fp = admin_key.full_fingerprint();
        let auth = Arc::new(Mutex::new(AuthState::new()));
        {
            let mut state = auth.lock().unwrap();
            state.own_identity = Some(crate::OwnIdentity {
                user_id: "@alice:example.org".to_owned(),
                device_id: "WORK".to_owned(),
                device_key: Some("curve-key-WORK".to_owned()),
            });
            state.credentials = Some(crate::store::StoredCredentials {
                schema_version: 1,
                user_id: "@alice:example.org".to_owned(),
                device_id: "WORK".to_owned(),
                homeserver: "https://matrix.example.org".to_owned(),
                access_token: SecretText::new("token"),
                refresh_token: None,
                oauth_session_json: None,
                access_token_expires_at_ms: None,
                saved_at_ms: 1,
            });
            state.boot_generation = 7;
            state.approvals = ApprovalState {
                schema_version: crate::store::APPROVALS_SCHEMA_VERSION,
                approved_devices: vec![crate::store::ApprovedDevice {
                    device_id: "ADMIN".into(),
                    key_fingerprint: admin_fp.clone(),
                    delegated_by: None,
                    approved_at_ms: 1,
                }],
                approvers: vec![crate::store::ApproverRecord {
                    device_id: "ADMIN".into(),
                    key_fingerprint: admin_fp.clone(),
                    granted_at_ms: 1,
                }],
            };
            state.pending_requests.insert(
                request_id.to_owned(),
                PendingApproval {
                    request_id: request_id.to_owned(),
                    requester_device: "NEW".into(),
                    requester_key: new_key.as_str().to_owned(),
                    requester_key_fingerprint: new_fp.clone(),
                    approver_device: "ADMIN".into(),
                    approver_key_fingerprint: admin_fp.clone(),
                    listener_device: "WORK".into(),
                    challenge: challenge.to_owned(),
                    confirmation_phrase: "ABCD-EF01-2345-6789".into(),
                    boot_generation: 7,
                    created_at_ms: now,
                    expires_at_ms: now.saturating_add(120_000),
                },
            );
        }
        let backend: SharedBackend = Arc::new(FailOnceListDevicesBackend {
            calls: std::sync::atomic::AtomicUsize::new(0),
            devices: vec![
                directory_device_for_test("NEW", new_key.as_str()),
                directory_device_for_test("ADMIN", admin_key.as_str()),
            ],
        });
        let (tx, mut rx) = mpsc::channel(8);
        let mut actor = verification_test_actor_with_backend(auth.clone(), tx, backend);
        let message = proto::enrollment_decision(
            EnrollmentKind::EnrollmentApproval,
            "WORK",
            request_id,
            7,
            challenge,
            "NEW",
            new_key.as_str(),
            "ADMIN",
            now,
        )
        .expect("approval decision");
        let inbound = InboundEnrollment {
            sender_device: "ADMIN".into(),
            sender_key: admin_key.as_str().to_owned(),
            sender_key_fingerprint: admin_fp.clone(),
            verified: true,
            message,
        };
        actor.handle_inbound_enrollment(inbound).await;
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("first decision fetch")
            .expect("actor message");
        let ActorMsg::EnrollmentDecision {
            inbound,
            devices,
            trust_epoch,
            attempts,
        } = first
        else {
            panic!("expected enrollment decision message");
        };
        assert_eq!(attempts, 0);
        assert!(devices.is_err());
        actor
            .handle_inbound_enrollment_decision(inbound, devices, trust_epoch, attempts)
            .await;
        let retry = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("retry decision fetch must not be stranded")
            .expect("actor message");
        let ActorMsg::EnrollmentDecision {
            inbound,
            devices,
            trust_epoch,
            attempts,
        } = retry
        else {
            panic!("expected retried enrollment decision message");
        };
        assert_eq!(attempts, 1);
        assert!(devices.is_ok());
        actor
            .handle_inbound_enrollment_decision(inbound, devices, trust_epoch, attempts)
            .await;
        let state = auth.lock().unwrap();
        assert!(
            state
                .approvals
                .approved_devices
                .iter()
                .any(|device| device.device_id == "NEW" && device.key_fingerprint == new_fp),
            "retried decision with a fresh device snapshot must apply the approval"
        );
    }

    #[tokio::test]
    async fn confirmed_request_keeps_other_outgoing_requests_to_same_listener() {
        let now = proto::now_ms();
        let request_id = "0123456789abcdef0123456789abcdef";
        let challenge = "fedcba9876543210fedcba9876543210";
        let (auth, listener_key, listener_fp) =
            requester_prompt_test_auth(request_id, challenge, now);
        let (tx, _rx) = mpsc::channel(8);
        let mut actor = verification_test_actor(auth.clone(), tx);
        let message = proto::enrollment_confirmed("NEW", request_id, 7, challenge, "ADMIN", now)
            .expect("confirmation message");
        let inbound = InboundEnrollment {
            sender_device: "LISTENER".into(),
            sender_key: listener_key,
            sender_key_fingerprint: listener_fp,
            verified: true,
            message,
        };
        actor.handle_enrollment_confirmed(inbound, "NEW", now).await;
        let state = auth.lock().unwrap();
        assert!(!state.outgoing_requests.contains_key(request_id));
        assert_eq!(
            state
                .outgoing_requests
                .get("11111111111111111111111111111111")
                .map(String::as_str),
            Some("LISTENER"),
            "a concurrent outgoing request to the same listener must be preserved"
        );
    }

    #[tokio::test]
    async fn denied_request_keeps_other_outgoing_requests_to_same_listener() {
        let now = proto::now_ms();
        let request_id = "0123456789abcdef0123456789abcdef";
        let challenge = "fedcba9876543210fedcba9876543210";
        let (auth, listener_key, listener_fp) =
            requester_prompt_test_auth(request_id, challenge, now);
        let trust_epoch = auth.lock().unwrap().trust_epoch;
        let (tx, _rx) = mpsc::channel(8);
        let mut actor = verification_test_actor(auth.clone(), tx);
        let message = proto::enrollment_decision(
            EnrollmentKind::EnrollmentDenial,
            "NEW",
            request_id,
            7,
            challenge,
            "NEW",
            "curve-key-NEW-secret",
            "ADMIN",
            now,
        )
        .expect("denial message");
        let inbound = InboundEnrollment {
            sender_device: "LISTENER".into(),
            sender_key: listener_key,
            sender_key_fingerprint: listener_fp,
            verified: true,
            message,
        };
        actor
            .handle_inbound_enrollment_decision(inbound, Ok(Vec::new()), trust_epoch, 0)
            .await;
        let state = auth.lock().unwrap();
        assert!(!state.outgoing_requests.contains_key(request_id));
        assert_eq!(
            state
                .outgoing_requests
                .get("11111111111111111111111111111111")
                .map(String::as_str),
            Some("LISTENER"),
            "a concurrent outgoing request to the same listener must be preserved"
        );
    }

    fn seed_single_approved_device(
        auth: &Arc<Mutex<AuthState>>,
        device: &str,
        key: &mxcat_matrix::identity::DeviceKey,
    ) {
        let mut state = auth.lock().unwrap();
        state
            .approvals
            .approved_devices
            .push(crate::store::ApprovedDevice {
                device_id: device.to_owned(),
                key_fingerprint: key.full_fingerprint(),
                delegated_by: None,
                approved_at_ms: 1,
            });
        state.device_trust.upsert(crate::store::DeviceTrustRecord {
            device_id: device.to_owned(),
            key: Some(key.as_str().to_owned()),
            verified: true,
            verification_reset: false,
        });
    }

    #[tokio::test]
    async fn live_verification_generation_survives_cap_and_retired_pruning() {
        use crate::engine::backend::VerificationFailure;
        let auth = Arc::new(Mutex::new(AuthState::new()));
        let key = mxcat_matrix::identity::DeviceKey::parse("curve-key-LIVE1-secret").unwrap();
        seed_single_approved_device(&auth, "LIVE1", &key);
        let (tx, _rx) = mpsc::channel(4096);
        let mut actor = verification_test_actor(auth.clone(), tx);
        let (live_tx, live_rx) = mpsc::unbounded_channel();
        let (live_reply_tx, _live_reply_rx) = oneshot::channel();
        actor.handle_verification_started(
            0,
            "LIVE1".into(),
            key.full_fingerprint(),
            VerificationTrustSnapshot {
                started_reset: false,
                generation: 0,
            },
            stub_verification_snapshot("LIVE1", "flow-live"),
            CancellationToken::new(),
            live_tx,
            live_rx,
            5_000,
            live_reply_tx,
        );
        let live_generation = actor.verifications.get(&0).unwrap().generation;
        for connection_id in 1..=1024u64 {
            let (decisions_tx, decisions_rx) = mpsc::unbounded_channel();
            let (reply_tx, _reply_rx) = oneshot::channel();
            actor.handle_verification_started(
                connection_id,
                "RETIRED".into(),
                "retired-fingerprint".into(),
                VerificationTrustSnapshot {
                    started_reset: false,
                    generation: 0,
                },
                stub_verification_snapshot("RETIRED", "flow-retired"),
                CancellationToken::new(),
                decisions_tx,
                decisions_rx,
                5_000,
                reply_tx,
            );
            actor.retire_connection_verification(connection_id);
        }
        assert_eq!(
            actor.verification_generations.len(),
            1,
            "retired verification generations must be pruned"
        );
        assert_eq!(
            actor.verification_generations.get(&0).copied(),
            Some(live_generation),
            "an active verification generation must not be evicted by the cap"
        );
        actor
            .handle_verification_update(
                0,
                live_generation,
                "LIVE1".into(),
                VerificationOutcome::Failed(VerificationFailure {
                    kind: VerificationFailureKind::Mismatch,
                    message: "live mismatch".into(),
                }),
            )
            .await;
        let state = auth.lock().unwrap();
        assert!(
            state
                .approvals
                .approved_devices
                .iter()
                .all(|device| device.device_id != "LIVE1"),
            "the live flow target must still be revoked after 1024 retired generations"
        );
        assert!(state.device_trust.is_reset("LIVE1"));
    }

    #[tokio::test]
    async fn reapproved_device_survives_stale_terminal_verification_update() {
        use crate::engine::backend::VerificationFailure;
        let auth = Arc::new(Mutex::new(AuthState::new()));
        let key = mxcat_matrix::identity::DeviceKey::parse("curve-key-REAPPROVE-secret").unwrap();
        seed_single_approved_device(&auth, "REAPPROVE", &key);
        let (tx, _rx) = mpsc::channel(64);
        let mut actor = verification_test_actor(auth.clone(), tx);
        let (decisions_tx, decisions_rx) = mpsc::unbounded_channel();
        let (reply_tx, _reply_rx) = oneshot::channel();
        actor.handle_verification_started(
            1,
            "REAPPROVE".into(),
            key.full_fingerprint(),
            VerificationTrustSnapshot {
                started_reset: false,
                generation: 0,
            },
            stub_verification_snapshot("REAPPROVE", "flow-reapprove"),
            CancellationToken::new(),
            decisions_tx,
            decisions_rx,
            5_000,
            reply_tx,
        );
        let generation = actor.verifications.get(&1).unwrap().generation;
        actor
            .handle_verification_update(
                1,
                generation,
                "REAPPROVE".into(),
                VerificationOutcome::Failed(VerificationFailure {
                    kind: VerificationFailureKind::Mismatch,
                    message: "terminal mismatch".into(),
                }),
            )
            .await;
        {
            let state = auth.lock().unwrap();
            assert!(
                state
                    .approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "REAPPROVE")
            );
            assert!(state.device_trust.is_reset("REAPPROVE"));
        }
        actor.retire_connection_verification(1);
        {
            let mut state = auth.lock().unwrap();
            state
                .approvals
                .approved_devices
                .push(crate::store::ApprovedDevice {
                    device_id: "REAPPROVE".into(),
                    key_fingerprint: key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 2,
                });
            state.device_trust.upsert(crate::store::DeviceTrustRecord {
                device_id: "REAPPROVE".into(),
                key: Some(key.as_str().to_owned()),
                verified: true,
                verification_reset: false,
            });
        }
        actor
            .handle_verification_update(
                1,
                generation,
                "REAPPROVE".into(),
                VerificationOutcome::Failed(VerificationFailure {
                    kind: VerificationFailureKind::Mismatch,
                    message: "late terminal mismatch".into(),
                }),
            )
            .await;
        {
            let state = auth.lock().unwrap();
            assert!(
                state
                    .approvals
                    .approved_devices
                    .iter()
                    .any(|device| device.device_id == "REAPPROVE"),
                "stale update after retirement must not revoke a re-approved device"
            );
            assert!(!state.device_trust.is_reset("REAPPROVE"));
        }
        actor.verification_generations.insert(1, generation);
        actor
            .handle_verification_update(
                1,
                generation,
                "REAPPROVE".into(),
                VerificationOutcome::Failed(VerificationFailure {
                    kind: VerificationFailureKind::Mismatch,
                    message: "tombstoned mismatch".into(),
                }),
            )
            .await;
        let state = auth.lock().unwrap();
        assert!(
            state
                .approvals
                .approved_devices
                .iter()
                .any(|device| device.device_id == "REAPPROVE"),
            "revoked generation tombstone must skip duplicate revocation"
        );
        assert!(!state.device_trust.is_reset("REAPPROVE"));
    }

    #[tokio::test]
    async fn cancel_or_connection_close_before_terminal_mismatch_still_revokes_trust() {
        use crate::engine::backend::VerificationFailure;
        for connection_closed in [false, true] {
            let auth = Arc::new(Mutex::new(AuthState::new()));
            let key =
                mxcat_matrix::identity::DeviceKey::parse("curve-key-LATECANCEL-secret").unwrap();
            seed_single_approved_device(&auth, "LATECANCEL", &key);
            let (tx, _rx) = mpsc::channel(64);
            let mut actor = verification_test_actor(auth.clone(), tx);
            let (decisions_tx, decisions_rx) = mpsc::unbounded_channel();
            let (reply_tx, _reply_rx) = oneshot::channel();
            actor.handle_verification_started(
                11,
                "LATECANCEL".into(),
                key.full_fingerprint(),
                VerificationTrustSnapshot {
                    started_reset: false,
                    generation: 0,
                },
                stub_verification_snapshot("LATECANCEL", "flow-late-cancel"),
                CancellationToken::new(),
                decisions_tx,
                decisions_rx,
                5_000,
                reply_tx,
            );
            let generation = actor.verifications.get(&11).unwrap().generation;
            if connection_closed {
                actor
                    .handle_message(ActorMsg::ConnectionClosed { connection_id: 11 })
                    .await;
            } else {
                let (cancel_tx, cancel_rx) = oneshot::channel();
                actor
                    .handle_message(ActorMsg::VerificationCancel {
                        connection_id: 11,
                        device: "LATECANCEL".into(),
                        reply: cancel_tx,
                    })
                    .await;
                cancel_rx.await.unwrap().unwrap();
            }
            assert!(
                !actor.verifications.contains_key(&11),
                "cancel or connection close must retire the active verification"
            );
            actor
                .handle_verification_update(
                    11,
                    generation,
                    "LATECANCEL".into(),
                    VerificationOutcome::Failed(VerificationFailure {
                        kind: VerificationFailureKind::Mismatch,
                        message: "late terminal mismatch".into(),
                    }),
                )
                .await;
            let state = auth.lock().unwrap();
            assert!(
                state
                    .approvals
                    .approved_devices
                    .iter()
                    .all(|device| device.device_id != "LATECANCEL"),
                "late terminal mismatch after cancel/connection close must remove approval"
            );
            assert!(
                state.device_trust.is_reset("LATECANCEL"),
                "late terminal mismatch after cancel/connection close must reset trust"
            );
        }
    }

    #[tokio::test]
    async fn reapproval_after_cancel_ignores_late_terminal_mismatch() {
        use crate::engine::backend::VerificationFailure;
        let auth = Arc::new(Mutex::new(AuthState::new()));
        let key =
            mxcat_matrix::identity::DeviceKey::parse("curve-key-REAPPROVECANCEL-secret").unwrap();
        seed_single_approved_device(&auth, "REAPPROVECANCEL", &key);
        let (tx, _rx) = mpsc::channel(64);
        let mut actor = verification_test_actor(auth.clone(), tx);
        let (decisions_tx, decisions_rx) = mpsc::unbounded_channel();
        let (reply_tx, _reply_rx) = oneshot::channel();
        actor.handle_verification_started(
            12,
            "REAPPROVECANCEL".into(),
            key.full_fingerprint(),
            VerificationTrustSnapshot {
                started_reset: false,
                generation: 0,
            },
            stub_verification_snapshot("REAPPROVECANCEL", "flow-reapprove-cancel"),
            CancellationToken::new(),
            decisions_tx,
            decisions_rx,
            5_000,
            reply_tx,
        );
        let generation = actor.verifications.get(&12).unwrap().generation;
        let (cancel_tx, cancel_rx) = oneshot::channel();
        actor
            .handle_message(ActorMsg::VerificationCancel {
                connection_id: 12,
                device: "REAPPROVECANCEL".into(),
                reply: cancel_tx,
            })
            .await;
        cancel_rx.await.unwrap().unwrap();
        {
            let mut state = auth.lock().unwrap();
            state.device_trust.upsert(crate::store::DeviceTrustRecord {
                device_id: "REAPPROVECANCEL".into(),
                key: Some(key.as_str().to_owned()),
                verified: false,
                verification_reset: true,
            });
            state.bump_trust_epoch();
            state
                .approvals
                .approved_devices
                .retain(|device| device.device_id != "REAPPROVECANCEL");
            state
                .approvals
                .approved_devices
                .push(crate::store::ApprovedDevice {
                    device_id: "REAPPROVECANCEL".into(),
                    key_fingerprint: key.full_fingerprint(),
                    delegated_by: None,
                    approved_at_ms: 2,
                });
            state.device_trust.upsert(crate::store::DeviceTrustRecord {
                device_id: "REAPPROVECANCEL".into(),
                key: Some(key.as_str().to_owned()),
                verified: true,
                verification_reset: false,
            });
            state.bump_trust_epoch();
        }
        actor
            .handle_verification_update(
                12,
                generation,
                "REAPPROVECANCEL".into(),
                VerificationOutcome::Failed(VerificationFailure {
                    kind: VerificationFailureKind::Mismatch,
                    message: "late mismatch after reapproval".into(),
                }),
            )
            .await;
        let state = auth.lock().unwrap();
        assert!(
            state
                .approvals
                .approved_devices
                .iter()
                .any(|device| device.device_id == "REAPPROVECANCEL"),
            "late terminal mismatch must not revoke a device re-approved after cancellation"
        );
        assert!(!state.device_trust.is_reset("REAPPROVECANCEL"));
    }

    #[tokio::test]
    async fn revoked_verification_tombstone_eviction_keeps_newest_insertions() {
        let auth = Arc::new(Mutex::new(AuthState::new()));
        let (tx, _rx) = mpsc::channel(8);
        let mut actor = verification_test_actor(auth, tx);
        for connection_id in 1..=(MAX_REVOKED_VERIFICATION_TOMBSTONES as u64) {
            actor.record_revoked_verification_generation(connection_id, 1, "DEVICE");
        }
        actor.record_revoked_verification_generation(0, 2, "NEWEST");
        assert_eq!(
            actor.revoked_verification_generations.len(),
            MAX_REVOKED_VERIFICATION_TOMBSTONES
        );
        assert!(
            actor.revoked_verification_generations.contains_key(&(0, 2)),
            "a newly inserted tombstone with a lower connection id must not be evicted"
        );
        assert!(
            !actor.revoked_verification_generations.contains_key(&(1, 1)),
            "the oldest inserted tombstone must be evicted at the cap"
        );
    }
}
