// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Deterministic core session machine, admission state machine and registry.
//!
//! Listener registration, generation tracking, serialized reservation and
//! capacity accounting, encrypted control confirmation, authorization
//! handoff, stream admission and teardown are deterministic transitions driven
//! by injected time and events/completions. Async completions are tagged with
//! session and listener generation; stale completions are dropped.

use std::collections::{BTreeMap, BTreeSet};

use crate::auth::{Admission, AuthorizationMethod, AuthorizedSession, DenialCode, StreamPermit};
use crate::discovery::{
    ConnectPhase, DiscoveryOffer, DiscoveryOffers, DiscoveryResolution, MAX_STALE_REDISCOVERIES,
    ReserveRefusal, busy_retry_jitter,
};
use crate::error::{CoreError, ErrorCode};
use crate::lease::{
    ControlPlaneGate, ControlPlaneState, Lease, LeaseCloseReason, LeaseConfig, LeaseState,
    MAX_OUTSTANDING_PINGS, MonotonicMs, PingNonce, Pong, PongOutcome,
};
use crate::model::{
    AttemptId, ChallengeHandle, ChallengeId, ConnectSpec, DEFAULT_PENDING_DECISION_TIMEOUT,
    DeviceId, DurationMs, Generation, JobId, ListenSpec, Mode, Port, RequestId, ServiceName,
    SessionId, VerifiedPeer,
};
use crate::totp::{TOTP_AUTHORIZATION_TIMEOUT, TotpBinding};

/// Retry delay advertised with a BUSY admission response.
pub const BUSY_RETRY_DELAY: DurationMs = DurationMs::from_millis(5_000);
/// Maximum open streams allowed on one authorized session.
pub const MAX_STREAMS_PER_SESSION: usize = 32;
/// Maximum initial receive credit advertised in OPEN and OPEN_OK (64 KiB).
pub const INITIAL_RECEIVE_CREDIT_BYTES: u32 = 64 * 1024;
/// Bound on closed-session tombstones retained for stale-event queries.
const MAX_CLOSED_SESSION_RECORDS: usize = 256;
/// Bound on unique stream identifiers tracked per session (memory guard).
const MAX_TRACKED_STREAM_IDS: usize = 4096;

/// Injected monotonic timestamp in milliseconds for the reducer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Tick(u64);

impl Tick {
    /// Zero monotonic time.
    pub const ZERO: Self = Self(0);

    /// Construct from milliseconds.
    pub const fn from_millis(milliseconds: u64) -> Self {
        Self(milliseconds)
    }

    /// Milliseconds since the monotonic origin.
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Saturating addition of a duration.
    pub const fn saturating_add(self, duration: DurationMs) -> Self {
        Self(self.0.saturating_add(duration.as_millis()))
    }
}

/// Reason a session is closed by the reducer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloseReason {
    /// The owning listener service stopped.
    ServiceStopped,
    /// The attempt or session was cancelled before completion.
    Cancelled,
    /// WebRTC or transport negotiation failed before authorization.
    NegotiationFailed,
    /// The grant handshake deadline elapsed before validated HELLO.
    HandshakeTimeout,
    /// A bounded pending policy decision deadline elapsed.
    AuthorizationTimeout,
    /// Local authorization policy denied the session.
    AuthorizationDenied,
    /// The required authorization method is unknown or unsupported.
    AuthorizationUnsupported,
    /// A stream or control bypass violated the session protocol.
    ProtocolViolation,
    /// The peer or local side explicitly closed the session.
    ExplicitClose,
    /// The peer device approval was revoked.
    PeerRevoked,
    /// The transport failed terminally.
    TerminalFailure,
    /// The active session lease deadline elapsed.
    LeaseExpired,
    /// The bounded control-plane grace period expired.
    ControlGraceExpired,
}

/// Admission lifecycle state from the listener state table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdmissionState {
    /// Listener capacity is free for a reservation.
    Available,
    /// Capacity is claimed and a grant has been issued.
    Reserved,
    /// WebRTC negotiation is underway; no TCP traffic is allowed.
    Negotiating,
    /// Encrypted control channel and HELLO were confirmed; policy is deciding.
    Authorizing,
    /// Authorization succeeded, READY was sent and a lease is active.
    Active,
    /// Terminal state; capacity was released exactly once.
    Closed,
}

/// Stable stream refusal and reset codes from the forwarding contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum StreamError {
    /// Connection or policy refused.
    Refused = 1,
    /// Target connection or handshake timed out.
    Timeout = 2,
    /// Stream, session or credit limit exceeded.
    Limit = 3,
    /// Protocol violation or malformed stream metadata.
    Protocol = 4,
    /// Local socket or I/O failure.
    LocalIo = 5,
}

impl StreamError {
    /// Numeric stable stream code.
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Stable uppercase diagnostic name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Refused => "REFUSED",
            Self::Timeout => "TIMEOUT",
            Self::Limit => "LIMIT",
            Self::Protocol => "PROTOCOL",
            Self::LocalIo => "LOCAL_IO",
        }
    }
}

/// Phase of an accepted stream before or after target connection succeeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamPhase {
    /// Stream was authorized and target connection is pending.
    Connecting,
    /// Target connection succeeded and OPEN_OK was emitted.
    Open,
}

/// Public stream admission and credit metadata for one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamInfo {
    phase: StreamPhase,
    receive_credit: u32,
}

impl StreamInfo {
    const fn new(phase: StreamPhase, receive_credit: u32) -> Self {
        Self {
            phase,
            receive_credit,
        }
    }

    /// Current stream phase.
    pub const fn phase(self) -> StreamPhase {
        self.phase
    }

    /// Advertised receive credit in bytes.
    pub const fn receive_credit(self) -> u32 {
        self.receive_credit
    }
}

/// Result of an asynchronous listener-side target connection attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetConnectOutcome {
    /// Target TCP connection succeeded.
    Connected,
    /// Target TCP connection failed with a stable stream code.
    Failed(StreamError),
}

/// Policy decision delivered back to the reducer.
///
/// The opaque [`AuthorizedSession`] capability can only be minted by the
/// authorization boundary, so `Granted` always carries a real policy result.
#[derive(Debug, Clone)]
pub enum AuthorizerDecision {
    /// Policy granted access with a session-scoped capability.
    Granted(AuthorizedSession),
    /// Policy requires a bounded asynchronous decision.
    Pending(ChallengeHandle),
    /// Policy denied access with a stable reason.
    Denied(DenialCode),
}

impl AuthorizerDecision {
    /// Convert an [`Admission`] returned by a [`crate::auth::SessionAuthorizer`].
    pub fn from_admission(admission: Admission) -> Self {
        match admission {
            Admission::Granted(capability) => Self::Granted(capability),
            Admission::Pending(handle) => Self::Pending(handle),
            Admission::Denied(code) => Self::Denied(code),
        }
    }
}

impl PartialEq for AuthorizerDecision {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Granted(left), Self::Granted(right)) => {
                left.session_id() == right.session_id()
                    && left.generation() == right.generation()
                    && left.is_live() == right.is_live()
            }
            (Self::Pending(left), Self::Pending(right)) => left == right,
            (Self::Denied(left), Self::Denied(right)) => left == right,
            _ => false,
        }
    }
}

impl Eq for AuthorizerDecision {}

/// Inbound session handshake, stream and lifecycle events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Listener responds to a discovery with an offer.
    Offer {
        /// Service name.
        service: ServiceName,
        /// Request identifier.
        request_id: RequestId,
        /// Listener generation.
        generation: Generation,
        /// Verified requesting peer.
        peer: VerifiedPeer,
    },
    /// Listener answers a discover-only list request for all active matches.
    ListServices {
        /// Request identifier.
        request_id: RequestId,
        /// Verified requesting peer.
        peer: VerifiedPeer,
    },
    /// Connector received an adapter-verified offer for its current request.
    DiscoveryOffer {
        /// Verified offer candidate; untrusted or invalid offers are ignored.
        offer: DiscoveryOffer,
    },
    /// Connector received a busy or reject reply for one reservation.
    ReserveRefused {
        /// Service name.
        service: ServiceName,
        /// Correlated reservation request identifier.
        request_id: RequestId,
        /// Listener generation echoed by the reply.
        generation: Generation,
        /// Verified replying peer.
        peer: VerifiedPeer,
        /// Stable refusal reason.
        reason: ReserveRefusal,
        /// Optional advertised retry delay.
        retry_after: Option<DurationMs>,
    },
    /// Connector received a grant for its current reservation.
    ReserveGranted {
        /// Service name.
        service: ServiceName,
        /// Correlated reservation request identifier.
        request_id: RequestId,
        /// Listener generation echoed by the grant.
        generation: Generation,
        /// Granted session identifier.
        session_id: SessionId,
        /// Verified granting peer.
        peer: VerifiedPeer,
    },
    /// Connector reserves one selected offer.
    Reserve {
        /// Service name.
        service: ServiceName,
        /// Request identifier.
        request_id: RequestId,
        /// Listener generation.
        generation: Generation,
        /// Verified requesting peer.
        peer: VerifiedPeer,
    },
    /// Local WebRTC transport negotiation started for a reserved session.
    NegotiationStarted {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
    },
    /// Encrypted control channel confirmed the session, peer, HELLO and DTLS.
    ControlConfirmed {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Authenticated peer observed by the trusted adapter.
        peer: VerifiedPeer,
        /// Authorization method reported in HELLO.
        method: AuthorizationMethod,
        /// Whether the DTLS fingerprints are bound to this control channel.
        dtls_bound: bool,
    },
    /// Peer cancelled a pending reservation or session.
    Cancel {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
    },
    /// Peer sent an explicit close for a session.
    ExplicitClose {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
    },
    /// Negotiation or transport setup failed before authorization.
    NegotiationFailed {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
    },
    /// The transport failed terminally.
    TerminalFailure {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
    },
    /// Valid heartbeat hook for one active session and generation.
    Heartbeat {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
    },
    /// Peer heartbeat PING bound to one session and generation.
    Ping {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Fresh nonce chosen by the peer.
        nonce: PingNonce,
    },
    /// Peer heartbeat PONG replying to one outstanding local PING nonce.
    Pong {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Echoed nonce from a local PING.
        nonce: PingNonce,
    },
    /// Transient ICE or transport disruption; the session becomes suspect.
    TransientDisruption {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
    },
    /// Matrix sync failed; stop new admissions and start control-plane grace.
    SyncFailed,
    /// Matrix sync restored; admissions stay closed until trust refresh.
    SyncRestored,
    /// Trust refresh completed after sync restoration.
    TrustRefreshed,
    /// Connector opened a TCP stream channel and sent OPEN metadata.
    StreamOpen {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Unique stream identifier within the session.
        stream_id: u32,
        /// Positive initial receive credit advertised by OPEN.
        receive_credit: u32,
    },
    /// Peer closed one stream.
    StreamClose {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Stream identifier.
        stream_id: u32,
    },
    /// One stream failed without ending the session lease.
    StreamFailure {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Stream identifier.
        stream_id: u32,
    },
}

/// Reason a pending connect attempt was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CancelReason {
    /// The command or caller cancelled the attempt.
    Cancelled,
    /// The owning service or job stopped.
    ServiceStopped,
    /// The selected peer device was revoked.
    PeerRevoked,
}

/// Side effects returned by [`SessionMachine::step`] for adapters to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Start a listener for the assigned job and generation.
    StartListener {
        /// Service name.
        service: ServiceName,
        /// Assigned local job identifier.
        job_id: JobId,
        /// Assigned listener generation.
        generation: Generation,
        /// Validated listener specification.
        spec: ListenSpec,
    },
    /// Stop the listener for this exact job and generation.
    StopListener {
        /// Service name.
        service: ServiceName,
        /// Assigned local job identifier.
        job_id: JobId,
        /// Stopped listener generation.
        generation: Generation,
    },
    /// Close one active session exactly once.
    CloseSession {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation bound to the session.
        generation: Generation,
        /// Owning listener service.
        service: ServiceName,
        /// Remote peer device.
        peer: DeviceId,
        /// Why the session closed.
        reason: CloseReason,
    },
    /// Tear down transport and state for a revoked peer session.
    TeardownPeer {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation bound to the session.
        generation: Generation,
        /// Owning listener service.
        service: ServiceName,
        /// Revoked peer device.
        peer: DeviceId,
    },
    /// Start discovery or connection work for a pending attempt.
    StartConnect {
        /// Attempt identifier.
        attempt_id: AttemptId,
        /// Request identifier.
        request_id: RequestId,
        /// Assigned local job identifier.
        job_id: JobId,
        /// Service name.
        service: ServiceName,
        /// Selected peer device, or `None` while discovery is pending.
        selected_device: Option<DeviceId>,
        /// Validated connect specification.
        spec: ConnectSpec,
    },
    /// Cancel a pending connect attempt.
    CancelConnect {
        /// Attempt identifier.
        attempt_id: AttemptId,
        /// Request identifier.
        request_id: RequestId,
        /// Assigned local job identifier.
        job_id: JobId,
        /// Service name.
        service: ServiceName,
        /// Selected peer device, or `None` while discovery is pending.
        selected_device: Option<DeviceId>,
        /// Why the attempt was removed.
        reason: CancelReason,
    },
    /// Send a retry or post-restart discover request with a fresh RequestId.
    SendDiscover {
        /// Attempt identifier.
        attempt_id: AttemptId,
        /// Fresh request identifier for this discover round.
        request_id: RequestId,
        /// Assigned local job identifier.
        job_id: JobId,
        /// Service name.
        service: ServiceName,
        /// Pinned device, or `None` for open discovery.
        selected_device: Option<DeviceId>,
    },
    /// Send a reservation for one selected verified offer.
    SendReserve {
        /// Attempt identifier.
        attempt_id: AttemptId,
        /// Fresh reservation request identifier.
        request_id: RequestId,
        /// Assigned local job identifier.
        job_id: JobId,
        /// Service name.
        service: ServiceName,
        /// Selected owner device.
        peer: DeviceId,
        /// Selected listener generation.
        generation: Generation,
        /// Offered target port.
        port: Port,
        /// Offered capacity mode.
        mode: Mode,
        /// Whether the owner advertised available capacity.
        available: bool,
    },
    /// Busy reply received; the connector waits for a fresh reservation.
    WaitBusy {
        /// Attempt identifier.
        attempt_id: AttemptId,
        /// Last reservation request identifier.
        request_id: RequestId,
        /// Assigned local job identifier.
        job_id: JobId,
        /// Service name.
        service: ServiceName,
        /// Selected owner device.
        peer: DeviceId,
        /// Selected listener generation.
        generation: Generation,
        /// Earliest monotonic time for the next fresh reservation.
        retry_at: Tick,
        /// Absolute busy wait budget deadline.
        wait_deadline: Tick,
        /// Busy retries scheduled so far.
        retries: u32,
    },
    /// A grant bound to the current reservation was accepted.
    ConnectGranted {
        /// Attempt identifier.
        attempt_id: AttemptId,
        /// Correlated reservation request identifier.
        request_id: RequestId,
        /// Assigned local job identifier.
        job_id: JobId,
        /// Service name.
        service: ServiceName,
        /// Granted session identifier.
        session_id: SessionId,
        /// Granted listener generation.
        generation: Generation,
        /// Selected owner device.
        peer: DeviceId,
    },
    /// A connect attempt ended with a stable error code.
    ConnectFailed {
        /// Attempt identifier.
        attempt_id: AttemptId,
        /// Last request identifier correlated with the attempt.
        request_id: RequestId,
        /// Assigned local job identifier.
        job_id: JobId,
        /// Service name.
        service: ServiceName,
        /// Stable error code including exit status mapping.
        code: ErrorCode,
        /// Deterministic diagnostic detail.
        detail: String,
        /// Relevant ambiguous or selected device identifiers.
        device_ids: Vec<DeviceId>,
    },
    /// Send an offer response for a live listener generation.
    SendOffer {
        /// Service name.
        service: ServiceName,
        /// Request identifier.
        request_id: RequestId,
        /// Listener generation.
        generation: Generation,
        /// Requesting peer device.
        peer: DeviceId,
        /// Listener target port; never includes the target host.
        port: Port,
        /// Sharing mode.
        mode: Mode,
        /// Whether capacity is currently available.
        available: bool,
    },
    /// Send an admission grant to the selected requester.
    SendGrant {
        /// Service name.
        service: ServiceName,
        /// Request identifier.
        request_id: RequestId,
        /// Listener generation.
        generation: Generation,
        /// Granted session identifier.
        session_id: SessionId,
        /// Granted requester device.
        peer: DeviceId,
        /// Required authorization method.
        authorization_method: AuthorizationMethod,
        /// Handshake reservation deadline from grant through HELLO.
        handshake_limit: DurationMs,
        /// Heartbeat interval advertised to the connector.
        heartbeat: DurationMs,
        /// Lease timeout advertised to the connector.
        lease_timeout: DurationMs,
    },
    /// Return BUSY with a retry delay to an unserved requester.
    SendBusy {
        /// Service name.
        service: ServiceName,
        /// Request identifier.
        request_id: RequestId,
        /// Listener generation.
        generation: Generation,
        /// Requesting peer device.
        peer: DeviceId,
        /// Retry delay for the waiting connector.
        retry_after: DurationMs,
    },
    /// Ask the policy layer to begin authorization for one bound session.
    BeginAuthorization {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Owning service.
        service: ServiceName,
        /// Authenticated peer and trust state.
        peer: VerifiedPeer,
        /// Authorization method reported in HELLO.
        method: AuthorizationMethod,
        /// Whether DTLS fingerprints are bound to the control channel.
        dtls_bound: bool,
        /// Bounded pending policy decision deadline.
        decision_timeout: DurationMs,
    },
    /// Ask the policy layer to cancel pending authorization for a session.
    CancelAuthorization {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
    },
    /// Send READY on the control channel after policy granted access.
    SendReady {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Owning service.
        service: ServiceName,
        /// Remote peer device.
        peer: DeviceId,
        /// Maximum open streams for this session.
        max_streams: usize,
        /// Initial per-stream receive credit in bytes.
        initial_receive_credit: u32,
    },
    /// Send a heartbeat PING with a fresh nonce for this session.
    SendPing {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Fresh nonce for the peer to echo.
        nonce: PingNonce,
    },
    /// Answer an inbound heartbeat PING with a PONG for this session.
    SendPong {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Nonce echoed from the inbound PING.
        nonce: PingNonce,
    },
    /// Allow stream admission for the authorized session.
    EnableStreams {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Maximum open streams for this session.
        max_streams: usize,
        /// Initial per-stream receive credit in bytes.
        initial_receive_credit: u32,
    },
    /// Accept an authorized stream open and permit target connection.
    AcceptStream {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Unique stream identifier within the session.
        stream_id: u32,
        /// Capability minted from the live authorized session.
        permit: StreamPermit,
        /// Advertised receive credit in bytes.
        receive_credit: u32,
    },
    /// Refuse a stream open or report a failed target connection.
    RejectStream {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Stream identifier.
        stream_id: u32,
        /// Stable stream error code.
        code: StreamError,
    },
    /// Send OPEN_OK after the target connection succeeded.
    StreamOpenOk {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Stream identifier.
        stream_id: u32,
        /// Advertised receive credit in bytes.
        receive_credit: u32,
    },
    /// Close one stream without affecting the session lease.
    CloseStream {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Stream identifier.
        stream_id: u32,
    },
    /// Dispose transport resources for a closing session or attempt.
    DisposeTransport {
        /// Session identifier.
        session_id: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Owning service.
        service: ServiceName,
        /// Remote peer device.
        peer: DeviceId,
    },
    /// Release one admission capacity slot exactly once.
    ReleaseSlot {
        /// Service name.
        service: ServiceName,
        /// Listener generation.
        generation: Generation,
        /// Session identifier.
        session_id: SessionId,
        /// Remote peer device.
        peer: DeviceId,
    },
    /// Stable error outcome for a rejected or unknown input.
    Error {
        /// Stable error code.
        code: ErrorCode,
        /// Deterministic diagnostic detail.
        detail: String,
    },
}

/// Public stop selector accepted by [`Command::Stop`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StopTarget {
    /// Stop the active service or attempt with this local name.
    Name(ServiceName),
    /// Stop the active service or attempt with this job identifier.
    Job(JobId),
}

impl From<ServiceName> for StopTarget {
    fn from(value: ServiceName) -> Self {
        Self::Name(value)
    }
}

impl From<JobId> for StopTarget {
    fn from(value: JobId) -> Self {
        Self::Job(value)
    }
}

/// Timer-driven reducer input for handshake, authorization and lease hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimerTick {
    /// Periodic timer evaluation at the supplied [`Tick`].
    Tick,
}

/// Command input for the service registry and connect skeleton.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Register a listener service.
    Listen(ListenSpec),
    /// Register a pending connect attempt.
    Connect(ConnectSpec),
    /// Stop a service or connect attempt by name or job identifier.
    Stop(StopTarget),
    /// Cancel a pending connect attempt by attempt identifier.
    CancelAttempt(AttemptId),
    /// Cancel a pending connect attempt by request identifier.
    CancelRequest(RequestId),
    /// Tear down sessions and attempts matching a revoked device.
    Revoke(DeviceId),
}

/// Generic payload carried by tagged async completions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionPayload {
    /// Register a session for an active listener generation.
    SessionEstablished {
        /// Owning listener service.
        service: ServiceName,
        /// Remote peer device.
        peer: DeviceId,
    },
    /// Record activity for an existing session.
    SessionActivity,
    /// Remove an existing session completed by a peer or adapter.
    SessionClosed,
    /// Async policy decision for one authorizing session and challenge.
    AuthorizationDecided {
        /// Pending challenge identifier when a prior completion was pending.
        challenge_id: Option<ChallengeId>,
        /// Policy decision carrying at most one opaque capability.
        decision: AuthorizerDecision,
    },
    /// Async result of connecting a listener-side target socket.
    TargetConnectResult {
        /// Stream identifier within the session.
        stream_id: u32,
        /// Connection result.
        outcome: TargetConnectOutcome,
    },
}

/// Tagged async completion bound to a session and listener generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completion {
    session_id: SessionId,
    generation: Generation,
    payload: CompletionPayload,
}

impl Completion {
    /// Construct a completion tagged with its session and generation.
    pub const fn new(
        session_id: SessionId,
        generation: Generation,
        payload: CompletionPayload,
    ) -> Self {
        Self {
            session_id,
            generation,
            payload,
        }
    }

    /// Bound session identifier.
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Bound listener generation.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Completion payload.
    pub const fn payload(&self) -> &CompletionPayload {
        &self.payload
    }
}

/// External input accepted by [`SessionMachine::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// Service, connect, stop, cancel or revoke command.
    Command(Command),
    /// Timer tick.
    Timer(TimerTick),
    /// Tagged async operation completion.
    Completion(Completion),
    /// Inbound handshake, stream or lifecycle event.
    Event(Event),
}

/// Registered listener service state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredService {
    spec: ListenSpec,
    job_id: JobId,
    generation: Generation,
    registered_at: Tick,
}

impl RegisteredService {
    /// Registered listener specification.
    pub const fn spec(&self) -> &ListenSpec {
        &self.spec
    }

    /// Assigned local job identifier.
    pub const fn job_id(&self) -> &JobId {
        &self.job_id
    }

    /// Current listener generation.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Time the service was registered.
    pub const fn registered_at(&self) -> Tick {
        self.registered_at
    }
}

/// Active session tracked by the reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSession {
    session_id: SessionId,
    generation: Generation,
    service: ServiceName,
    peer: DeviceId,
    opened_at: Tick,
    last_activity: Tick,
}

impl ActiveSession {
    /// Session identifier.
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Listener generation bound to the session.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Owning listener service name.
    pub const fn service(&self) -> &ServiceName {
        &self.service
    }

    /// Remote peer device.
    pub const fn peer(&self) -> &DeviceId {
        &self.peer
    }

    /// Time the session was established.
    pub const fn opened_at(&self) -> Tick {
        self.opened_at
    }

    /// Last accepted session activity or establishment time.
    pub const fn last_activity(&self) -> Tick {
        self.last_activity
    }
}

#[derive(Debug, Clone)]
struct InboundPingRecord {
    nonce: PingNonce,
    expires_at: MonotonicMs,
}

/// Listener admission record for one reserved or active session.
#[derive(Debug, Clone)]
pub struct SessionAdmission {
    session_id: SessionId,
    generation: Generation,
    service: ServiceName,
    peer: VerifiedPeer,
    request_id: RequestId,
    state: AdmissionState,
    reserved_at: Tick,
    handshake_deadline: Option<Tick>,
    authorizing_started_at: Option<Tick>,
    authorizing_deadline: Option<Tick>,
    challenge: Option<ChallengeHandle>,
    authorization: Option<AuthorizedSession>,
    lease: Option<Lease>,
    required_method: AuthorizationMethod,
    totp_binding: Option<TotpBinding>,
    method: Option<AuthorizationMethod>,
    dtls_bound: bool,
    last_activity: Tick,
    streams: BTreeMap<u32, StreamInfo>,
    used_stream_ids: BTreeSet<u32>,
    inbound_pings: Vec<InboundPingRecord>,
    capacity_held: bool,
}

impl SessionAdmission {
    /// Session identifier.
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Listener generation bound to the session.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Owning listener service.
    pub const fn service(&self) -> &ServiceName {
        &self.service
    }

    /// Remote peer device identifier.
    pub fn peer(&self) -> &DeviceId {
        self.peer.device_id()
    }

    /// Reservation request identifier.
    pub const fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// Current admission state.
    pub const fn state(&self) -> AdmissionState {
        self.state
    }

    /// Time the slot was reserved.
    pub const fn reserved_at(&self) -> Tick {
        self.reserved_at
    }

    /// Grant-to-HELLO handshake deadline while negotiating.
    pub const fn handshake_deadline(&self) -> Option<Tick> {
        self.handshake_deadline
    }

    /// Bounded policy decision deadline while authorizing.
    pub const fn authorizing_deadline(&self) -> Option<Tick> {
        self.authorizing_deadline
    }

    /// Pending authorization challenge handle, if a decision is pending.
    pub const fn challenge(&self) -> Option<&ChallengeHandle> {
        self.challenge.as_ref()
    }

    /// Authorization method confirmed in HELLO.
    pub const fn method(&self) -> Option<&AuthorizationMethod> {
        self.method.as_ref()
    }

    /// Authorization method required by the service grant/policy.
    pub const fn required_method(&self) -> &AuthorizationMethod {
        &self.required_method
    }

    /// Sticky TOTP binding metadata for this service, when required.
    pub const fn totp_binding(&self) -> Option<&TotpBinding> {
        self.totp_binding.as_ref()
    }

    /// Whether DTLS was bound when HELLO was confirmed.
    pub const fn dtls_bound(&self) -> bool {
        self.dtls_bound
    }

    /// Last accepted activity or authorization time.
    pub const fn last_activity(&self) -> Tick {
        self.last_activity
    }

    /// Whether a live capability matches this session and generation.
    pub fn is_authorized(&self) -> bool {
        self.authorization.as_ref().is_some_and(|session| {
            session.is_live()
                && session.session_id() == &self.session_id
                && session.generation() == self.generation
        })
    }

    /// Live authorization capability for this session, if authorized.
    pub fn authorized_session(&self) -> Option<&AuthorizedSession> {
        self.is_authorized()
            .then_some(self.authorization.as_ref())
            .flatten()
    }

    /// Active session lease, if authorization initialized it.
    pub const fn lease(&self) -> Option<&Lease> {
        self.lease.as_ref()
    }

    /// Current lease state, if a lease exists.
    pub fn lease_state(&self) -> Option<LeaseState> {
        self.lease.as_ref().map(Lease::state)
    }

    /// Lease close reason, if the lease has closed.
    pub fn lease_close_reason(&self) -> Option<LeaseCloseReason> {
        self.lease.as_ref().and_then(Lease::close_reason)
    }

    /// Suspect transition deadline derived from the last valid response.
    pub fn lease_suspect_deadline(&self) -> Option<Tick> {
        self.lease
            .as_ref()
            .map(|lease| Tick::from_millis(lease.suspect_deadline().as_millis()))
    }

    /// Release deadline derived from the last valid response.
    pub fn lease_release_deadline(&self) -> Option<Tick> {
        self.lease
            .as_ref()
            .map(|lease| Tick::from_millis(lease.release_deadline().as_millis()))
    }

    /// Next scheduled heartbeat PING time.
    pub fn lease_next_ping_at(&self) -> Option<Tick> {
        self.lease
            .as_ref()
            .map(|lease| Tick::from_millis(lease.next_ping_at().as_millis()))
    }

    /// Number of outstanding local PING nonces.
    pub fn lease_outstanding_ping_count(&self) -> usize {
        self.lease.as_ref().map_or(0, Lease::outstanding_ping_count)
    }

    /// Number of currently open or connecting streams.
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Number of stream identifiers ever used within this session.
    pub fn used_stream_count(&self) -> usize {
        self.used_stream_ids.len()
    }

    /// Stream metadata for one currently open or connecting stream.
    pub fn stream(&self, stream_id: u32) -> Option<StreamInfo> {
        self.streams.get(&stream_id).copied()
    }

    /// Whether this admission currently holds a capacity slot.
    pub const fn capacity_held(&self) -> bool {
        self.capacity_held
    }
}

/// Pending connect attempt tracked across discovery, reservation and busy wait.
///
/// Attempts are in-memory only. Busy retries race without fairness and never
/// preempt an active owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAttempt {
    attempt_id: AttemptId,
    request_id: RequestId,
    job_id: JobId,
    spec: ConnectSpec,
    selected_device: Option<DeviceId>,
    started_at: Tick,
    wait_deadline: Tick,
    attempt_deadline: Tick,
    phase: ConnectPhase,
    busy_retries: u32,
    rediscoveries: u8,
}

impl PendingAttempt {
    /// Attempt identifier.
    pub const fn attempt_id(&self) -> &AttemptId {
        &self.attempt_id
    }

    /// Current or most recent request identifier.
    pub const fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// Assigned local job identifier.
    pub const fn job_id(&self) -> &JobId {
        &self.job_id
    }

    /// Connect specification.
    pub const fn spec(&self) -> &ConnectSpec {
        &self.spec
    }

    /// Selected peer device, or `None` while discovery is pending.
    pub const fn selected_device(&self) -> Option<&DeviceId> {
        self.selected_device.as_ref()
    }

    /// Time the attempt was registered.
    pub const fn started_at(&self) -> Tick {
        self.started_at
    }

    /// Absolute busy wait budget deadline.
    pub const fn wait_deadline(&self) -> Tick {
        self.wait_deadline
    }

    /// Absolute deadline for this attempt's discovery and reservation reply.
    pub const fn attempt_deadline(&self) -> Tick {
        self.attempt_deadline
    }

    /// Current discover, reserve or busy-wait phase.
    pub const fn phase(&self) -> &ConnectPhase {
        &self.phase
    }

    /// Number of busy retries scheduled so far.
    pub const fn busy_retries(&self) -> u32 {
        self.busy_retries
    }

    /// Number of stale-generation rediscovery rounds started.
    pub const fn rediscoveries(&self) -> u8 {
        self.rediscoveries
    }

    /// Selected offer while reserving or waiting busy.
    pub fn selected_offer(&self) -> Option<&DiscoveryOffer> {
        match &self.phase {
            ConnectPhase::Discovering { .. } => None,
            ConnectPhase::Reserving { offer, .. } | ConnectPhase::WaitingBusy { offer, .. } => {
                Some(offer)
            }
        }
    }

    fn service_name(&self) -> &ServiceName {
        &self.spec.name
    }
}

/// Deterministic reducer skeleton for services, sessions and connect attempts.
#[derive(Debug)]
pub struct SessionMachine {
    services: BTreeMap<ServiceName, RegisteredService>,
    listener_generations: BTreeMap<ServiceName, Generation>,
    initial_listener_generation: Generation,
    session_id_prefix: [u8; 7],
    sessions: BTreeMap<SessionId, ActiveSession>,
    admissions: BTreeMap<SessionId, SessionAdmission>,
    closed_admissions: BTreeMap<SessionId, CloseReason>,
    attempts: BTreeMap<AttemptId, PendingAttempt>,
    next_job_seq: u64,
    next_attempt_seq: u64,
    request_namespace: [u8; 16],
    next_request_seq: u64,
    next_session_seq: u64,
    next_nonce_seq: u64,
    control_plane: ControlPlaneGate,
    pending_effects: Vec<Effect>,
}

impl Default for SessionMachine {
    fn default() -> Self {
        Self {
            services: BTreeMap::new(),
            listener_generations: BTreeMap::new(),
            initial_listener_generation: Generation::new(1)
                .expect("default listener generation is nonzero"),
            session_id_prefix: session_id_prefix([0_u8; 16], None),
            sessions: BTreeMap::new(),
            admissions: BTreeMap::new(),
            closed_admissions: BTreeMap::new(),
            attempts: BTreeMap::new(),
            next_job_seq: 0,
            next_attempt_seq: 0,
            request_namespace: [0_u8; 16],
            next_request_seq: 0,
            next_session_seq: 0,
            next_nonce_seq: 0,
            control_plane: ControlPlaneGate::default(),
            pending_effects: Vec::new(),
        }
    }
}

impl SessionMachine {
    /// Create an empty machine.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an empty machine whose locally generated request and session IDs
    /// are derived from an independent 128-bit namespace. Request identifiers
    /// mix the full namespace, a domain tag and a checked sequence counter into
    /// 128 bits. The listener deduplicates live reservations by request ID, so
    /// concurrent connector processes must not use the same namespace, and
    /// separately seeded listener processes must not reuse the same first
    /// session identifier.
    pub fn with_request_namespace(namespace: [u8; 16]) -> Self {
        Self {
            request_namespace: namespace,
            session_id_prefix: session_id_prefix(namespace, None),
            ..Self::default()
        }
    }

    /// Create an empty machine with independent request, session and
    /// listener-instance namespaces. Request identifiers mix the full 128-bit
    /// namespace, and every fresh listener generation starts from
    /// `initial_listener_generation`, so two processes handling the same
    /// service name do not reuse a stale instance identifier after restart or
    /// collide on their first generated session identifier.
    pub fn with_seeds(namespace: [u8; 16], initial_listener_generation: Generation) -> Self {
        Self {
            request_namespace: namespace,
            initial_listener_generation,
            session_id_prefix: session_id_prefix(
                namespace,
                Some(initial_listener_generation.get()),
            ),
            ..Self::default()
        }
    }

    /// Process one input at `now` and return the effects emitted by this step.
    ///
    /// The same effects are also appended to [`Self::pending_effects`] for
    /// adapter or test inspection until drained.
    pub fn step(&mut self, now: Tick, input: Input) -> Vec<Effect> {
        let effects = match input {
            Input::Command(command) => self.handle_command(now, command),
            Input::Timer(TimerTick::Tick) => self.handle_tick(now),
            Input::Completion(completion) => self.handle_completion(now, completion),
            Input::Event(event) => self.handle_event(now, event),
        };
        self.pending_effects.extend(effects.iter().cloned());
        effects
    }

    /// Registered services keyed by unique local name.
    pub const fn services(&self) -> &BTreeMap<ServiceName, RegisteredService> {
        &self.services
    }

    /// Registered service by local name.
    pub fn service(&self, name: &ServiceName) -> Option<&RegisteredService> {
        self.services.get(name)
    }

    /// Active sessions keyed by session identifier.
    pub const fn sessions(&self) -> &BTreeMap<SessionId, ActiveSession> {
        &self.sessions
    }

    /// Active session by identifier.
    pub fn session(&self, session_id: &SessionId) -> Option<&ActiveSession> {
        self.sessions.get(session_id)
    }

    /// Live listener admissions keyed by session identifier.
    pub const fn admissions(&self) -> &BTreeMap<SessionId, SessionAdmission> {
        &self.admissions
    }

    /// Live listener admission by identifier.
    pub fn admission(&self, session_id: &SessionId) -> Option<&SessionAdmission> {
        self.admissions.get(session_id)
    }

    /// Admission state for a live or recently closed session.
    pub fn admission_state(&self, session_id: &SessionId) -> Option<AdmissionState> {
        if let Some(admission) = self.admissions.get(session_id) {
            return Some(admission.state());
        }
        self.closed_admissions
            .contains_key(session_id)
            .then_some(AdmissionState::Closed)
    }

    /// Reason a recently closed session ended.
    pub fn closed_reason(&self, session_id: &SessionId) -> Option<CloseReason> {
        self.closed_admissions.get(session_id).copied()
    }

    /// Listener admission overview: `Available` when capacity remains,
    /// otherwise the most advanced occupancy state.
    pub fn service_state(&self, name: &ServiceName) -> Option<AdmissionState> {
        let record = self.services.get(name)?;
        let occupied = self.occupied_slots(name, record.generation);
        if occupied < record.spec.mode.max_clients() {
            return Some(AdmissionState::Available);
        }
        for state in [
            AdmissionState::Active,
            AdmissionState::Authorizing,
            AdmissionState::Negotiating,
            AdmissionState::Reserved,
        ] {
            if self.admissions.values().any(|admission| {
                admission.service == *name
                    && admission.generation == record.generation
                    && admission.state == state
            }) {
                return Some(state);
            }
        }
        Some(AdmissionState::Active)
    }

    /// Listener-wide control-plane gate.
    pub const fn control_plane(&self) -> &ControlPlaneGate {
        &self.control_plane
    }

    /// Current control-plane state.
    pub const fn control_plane_state(&self) -> ControlPlaneState {
        self.control_plane.state()
    }

    /// Whether new admissions are currently permitted.
    pub const fn admissions_allowed(&self) -> bool {
        self.control_plane.admissions_allowed()
    }

    /// Active control-plane grace deadline, when in `SyncGrace`.
    pub fn control_plane_grace_deadline(&self) -> Option<Tick> {
        self.control_plane
            .grace_deadline()
            .map(|deadline| Tick::from_millis(deadline.as_millis()))
    }

    /// Remaining client slots for one listener service.
    pub fn available_slots(&self, name: &ServiceName) -> Option<u16> {
        let record = self.services.get(name)?;
        let occupied = self.occupied_slots(name, record.generation);
        Some(record.spec.mode.max_clients().saturating_sub(occupied))
    }

    /// Whether any reducer timer is overdue at `now`.
    ///
    /// Adapters use this after a monotonic clock jump, such as suspend/resume,
    /// to run a timer tick before dispatching or admitting new work.
    pub fn has_overdue_timers(&self, now: Tick) -> bool {
        if matches!(self.control_plane.state(), ControlPlaneState::GraceExpired)
            || self
                .control_plane
                .grace_deadline()
                .is_some_and(|deadline| now.as_millis() >= deadline.as_millis())
        {
            return true;
        }
        for admission in self.admissions.values() {
            match admission.state {
                AdmissionState::Reserved | AdmissionState::Negotiating => {
                    if admission
                        .handshake_deadline
                        .is_some_and(|deadline| now >= deadline)
                    {
                        return true;
                    }
                }
                AdmissionState::Authorizing => {
                    if admission
                        .authorizing_deadline
                        .is_some_and(|deadline| now >= deadline)
                    {
                        return true;
                    }
                }
                AdmissionState::Active => {
                    if let Some(lease) = admission.lease.as_ref() {
                        let now_ms = now.as_millis();
                        if now_ms >= lease.release_deadline().as_millis()
                            || (lease.state() == LeaseState::Active
                                && now_ms >= lease.suspect_deadline().as_millis())
                            || now_ms >= lease.next_ping_at().as_millis()
                        {
                            return true;
                        }
                    }
                }
                AdmissionState::Available | AdmissionState::Closed => {}
            }
        }
        for attempt in self.attempts.values() {
            match &attempt.phase {
                ConnectPhase::Discovering { deadline, .. } => {
                    if now >= *deadline {
                        return true;
                    }
                }
                ConnectPhase::WaitingBusy { retry_at, .. } => {
                    if now >= *retry_at || now >= attempt.wait_deadline {
                        return true;
                    }
                }
                ConnectPhase::Reserving { deadline, .. } => {
                    if now >= *deadline {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Pending connect attempts keyed by attempt identifier.
    pub const fn attempts(&self) -> &BTreeMap<AttemptId, PendingAttempt> {
        &self.attempts
    }

    /// Pending connect attempt by identifier.
    pub fn attempt(&self, attempt_id: &AttemptId) -> Option<&PendingAttempt> {
        self.attempts.get(attempt_id)
    }

    /// Pending connect attempt by request identifier.
    pub fn attempt_by_request(&self, request_id: &RequestId) -> Option<&PendingAttempt> {
        self.attempts
            .values()
            .find(|attempt| attempt.request_id == *request_id)
    }

    /// Effects queued by all steps since the last drain.
    pub fn pending_effects(&self) -> &[Effect] {
        &self.pending_effects
    }

    /// Remove and return all queued pending effects.
    pub fn drain_effects(&mut self) -> Vec<Effect> {
        std::mem::take(&mut self.pending_effects)
    }

    fn enforce_pending_deadline(
        &mut self,
        now: Tick,
        session_id: &SessionId,
    ) -> Option<(CloseReason, Vec<Effect>)> {
        let reason =
            self.admissions
                .get(session_id)
                .and_then(|admission| match admission.state {
                    AdmissionState::Reserved | AdmissionState::Negotiating => admission
                        .handshake_deadline
                        .filter(|deadline| now >= *deadline)
                        .map(|_| CloseReason::HandshakeTimeout),
                    AdmissionState::Authorizing => admission
                        .authorizing_deadline
                        .filter(|deadline| now >= *deadline)
                        .map(|_| CloseReason::AuthorizationTimeout),
                    _ => None,
                })?;
        let effects = self.close_admission(session_id, reason, CloseEmission::Normal);
        Some((reason, effects))
    }

    fn enforce_active_lease(
        &mut self,
        now: Tick,
        session_id: &SessionId,
        generation: Generation,
    ) -> Option<Vec<Effect>> {
        let monotonic_now = MonotonicMs::from_millis(now.as_millis());
        let gate_state = self.control_plane.refresh(monotonic_now);
        let closed_reason = match self.admissions.get_mut(session_id) {
            Some(admission)
                if admission.generation == generation
                    && admission.state == AdmissionState::Active =>
            {
                match admission.lease.as_mut() {
                    Some(lease) => {
                        let state = lease.enforce_control_plane(monotonic_now, gate_state);
                        (state == LeaseState::Closed).then(|| {
                            lease
                                .close_reason()
                                .map(close_reason_from_lease)
                                .unwrap_or(CloseReason::LeaseExpired)
                        })
                    }
                    None => None,
                }
            }
            _ => None,
        };
        closed_reason.map(|reason| self.close_admission(session_id, reason, CloseEmission::Normal))
    }

    fn close_grace_expired_admissions(&mut self, now: Tick) -> Vec<Effect> {
        let mut effects = Vec::new();
        let session_ids: Vec<SessionId> = self.admissions.keys().cloned().collect();
        for session_id in session_ids {
            effects.extend(self.close_admission(
                &session_id,
                CloseReason::ControlGraceExpired,
                CloseEmission::Normal,
            ));
        }
        let _ = self
            .control_plane
            .acknowledge_grace_expired(MonotonicMs::from_millis(now.as_millis()));
        effects
    }

    fn handle_command(&mut self, now: Tick, command: Command) -> Vec<Effect> {
        match command {
            Command::Listen(spec) => self.register_listen(now, spec),
            Command::Connect(spec) => self.register_connect(now, spec),
            Command::Stop(target) => self.stop_target(&target),
            Command::CancelAttempt(attempt_id) => {
                self.cancel_attempt(&attempt_id, CancelReason::Cancelled)
            }
            Command::CancelRequest(request_id) => self.cancel_request(&request_id),
            Command::Revoke(device) => self.revoke_device(&device),
        }
    }

    fn register_listen(&mut self, now: Tick, spec: ListenSpec) -> Vec<Effect> {
        if let Err(error) = spec.validate() {
            return error_effect(&error);
        }
        let name = spec.name.clone();
        if self.name_in_use(&name) {
            return error_effect_detail(
                ErrorCode::InvalidSpec,
                format!("service name already in use: {name}"),
            );
        }
        let generation = match self.listener_generations.get(&name) {
            Some(last) => match last.next() {
                Ok(generation) => generation,
                Err(error) => return error_effect(&error),
            },
            None => self.initial_listener_generation,
        };
        let job_id = match self.next_job_id() {
            Ok(job_id) => job_id,
            Err(error) => return error_effect(&error),
        };
        self.listener_generations.insert(name.clone(), generation);
        self.services.insert(
            name.clone(),
            RegisteredService {
                spec: spec.clone(),
                job_id: job_id.clone(),
                generation,
                registered_at: now,
            },
        );
        vec![Effect::StartListener {
            service: name,
            job_id,
            generation,
            spec,
        }]
    }

    fn register_connect(&mut self, now: Tick, spec: ConnectSpec) -> Vec<Effect> {
        if let Err(error) = spec.validate() {
            return error_effect(&error);
        }
        let name = spec.name.clone();
        if self.name_in_use(&name) {
            return error_effect_detail(
                ErrorCode::InvalidSpec,
                format!("service name already in use: {name}"),
            );
        }
        let attempt_id = match self.next_attempt_id() {
            Ok(attempt_id) => attempt_id,
            Err(error) => return error_effect(&error),
        };
        let request_id = match self.next_request_id() {
            Ok(request_id) => request_id,
            Err(error) => return error_effect(&error),
        };
        let job_id = match self.next_job_id() {
            Ok(job_id) => job_id,
            Err(error) => return error_effect(&error),
        };
        let selected_device = spec.peer.clone();
        let wait_deadline = now.saturating_add(spec.wait);
        let attempt_deadline = if spec.wait.is_zero() {
            now.saturating_add(spec.discovery_timeout)
                .saturating_add(spec.discovery_timeout)
        } else {
            wait_deadline
        };
        let discovery_deadline = now
            .saturating_add(spec.discovery_timeout)
            .min(attempt_deadline);
        self.attempts.insert(
            attempt_id.clone(),
            PendingAttempt {
                attempt_id: attempt_id.clone(),
                request_id: request_id.clone(),
                job_id: job_id.clone(),
                spec: spec.clone(),
                selected_device: selected_device.clone(),
                started_at: now,
                wait_deadline,
                attempt_deadline,
                phase: ConnectPhase::Discovering {
                    request_id: request_id.clone(),
                    deadline: discovery_deadline,
                    retry_used: false,
                    offers: DiscoveryOffers::new(),
                },
                busy_retries: 0,
                rediscoveries: 0,
            },
        );
        vec![Effect::StartConnect {
            attempt_id,
            request_id,
            job_id,
            service: name,
            selected_device,
            spec,
        }]
    }

    fn stop_target(&mut self, target: &StopTarget) -> Vec<Effect> {
        match target {
            StopTarget::Name(name) => {
                if self.services.contains_key(name) {
                    return self.stop_service(name);
                }
                let attempt_id = self
                    .attempts
                    .values()
                    .find(|attempt| attempt.service_name() == name)
                    .map(|attempt| attempt.attempt_id.clone());
                match attempt_id {
                    Some(attempt_id) => {
                        self.cancel_attempt(&attempt_id, CancelReason::ServiceStopped)
                    }
                    None => self.unknown_stop(target),
                }
            }
            StopTarget::Job(job_id) => {
                let service_name = self
                    .services
                    .values()
                    .find(|service| service.job_id == *job_id)
                    .map(|service| service.spec.name.clone());
                if let Some(service_name) = service_name {
                    return self.stop_service(&service_name);
                }
                let attempt_id = self
                    .attempts
                    .values()
                    .find(|attempt| attempt.job_id == *job_id)
                    .map(|attempt| attempt.attempt_id.clone());
                match attempt_id {
                    Some(attempt_id) => {
                        self.cancel_attempt(&attempt_id, CancelReason::ServiceStopped)
                    }
                    None => self.unknown_stop(target),
                }
            }
        }
    }

    fn stop_service(&mut self, name: &ServiceName) -> Vec<Effect> {
        let Some(service) = self.services.remove(name) else {
            return error_effect_detail(ErrorCode::InvalidSpec, format!("unknown service: {name}"));
        };
        let mut effects = vec![Effect::StopListener {
            service: name.clone(),
            job_id: service.job_id,
            generation: service.generation,
        }];
        let session_ids: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, session)| {
                session.service == *name && session.generation == service.generation
            })
            .map(|(session_id, _)| session_id.clone())
            .collect();
        for session_id in session_ids {
            if self.admissions.contains_key(&session_id) {
                effects.extend(self.close_admission(
                    &session_id,
                    CloseReason::ServiceStopped,
                    CloseEmission::Normal,
                ));
            } else if let Some(session) = self.sessions.remove(&session_id) {
                effects.push(Effect::CloseSession {
                    session_id: session.session_id,
                    generation: session.generation,
                    service: session.service,
                    peer: session.peer,
                    reason: CloseReason::ServiceStopped,
                });
            }
        }
        let pending_ids: Vec<SessionId> = self
            .admissions
            .iter()
            .filter(|(_, admission)| {
                admission.service == *name && admission.generation == service.generation
            })
            .map(|(session_id, _)| session_id.clone())
            .collect();
        for session_id in pending_ids {
            effects.extend(self.close_admission(
                &session_id,
                CloseReason::ServiceStopped,
                CloseEmission::Normal,
            ));
        }
        effects
    }

    fn cancel_request(&mut self, request_id: &RequestId) -> Vec<Effect> {
        let attempt_id = self
            .attempts
            .values()
            .find(|attempt| attempt.request_id == *request_id)
            .map(|attempt| attempt.attempt_id.clone());
        match attempt_id {
            Some(attempt_id) => self.cancel_attempt(&attempt_id, CancelReason::Cancelled),
            None => error_effect_detail(
                ErrorCode::InvalidSpec,
                format!("unknown connect request: {request_id}"),
            ),
        }
    }

    fn cancel_attempt(&mut self, attempt_id: &AttemptId, reason: CancelReason) -> Vec<Effect> {
        let Some(attempt) = self.attempts.remove(attempt_id) else {
            return error_effect_detail(
                ErrorCode::InvalidSpec,
                format!("unknown connect attempt: {attempt_id}"),
            );
        };
        let service = attempt.spec.name;
        vec![Effect::CancelConnect {
            attempt_id: attempt.attempt_id,
            request_id: attempt.request_id,
            job_id: attempt.job_id,
            service,
            selected_device: attempt.selected_device,
            reason,
        }]
    }

    fn revoke_device(&mut self, device: &DeviceId) -> Vec<Effect> {
        let mut effects = Vec::new();
        let session_ids: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.peer == *device)
            .map(|(session_id, _)| session_id.clone())
            .collect();
        for session_id in session_ids {
            if self.admissions.contains_key(&session_id) {
                effects.extend(self.close_admission(
                    &session_id,
                    CloseReason::PeerRevoked,
                    CloseEmission::Teardown,
                ));
            } else if let Some(session) = self.sessions.remove(&session_id) {
                effects.push(Effect::TeardownPeer {
                    session_id: session.session_id,
                    generation: session.generation,
                    service: session.service,
                    peer: session.peer,
                });
            }
        }
        let pending_ids: Vec<SessionId> = self
            .admissions
            .values()
            .filter(|admission| admission.peer.device_id() == device)
            .map(|admission| admission.session_id.clone())
            .collect();
        for session_id in pending_ids {
            effects.extend(self.close_admission(
                &session_id,
                CloseReason::PeerRevoked,
                CloseEmission::Teardown,
            ));
        }
        let attempt_ids: Vec<AttemptId> = self
            .attempts
            .values()
            .filter(|attempt| attempt.selected_device.as_ref() == Some(device))
            .map(|attempt| attempt.attempt_id.clone())
            .collect();
        for attempt_id in attempt_ids {
            effects.extend(self.cancel_attempt(&attempt_id, CancelReason::PeerRevoked));
        }
        for attempt in self.attempts.values_mut() {
            if let ConnectPhase::Discovering { offers, .. } = &mut attempt.phase {
                offers.remove_device(device);
            }
        }
        effects
    }

    fn handle_completion(&mut self, now: Tick, completion: Completion) -> Vec<Effect> {
        match completion.payload {
            CompletionPayload::SessionEstablished { service, peer } => {
                let Some(record) = self.services.get(&service) else {
                    return Vec::new();
                };
                if record.generation != completion.generation {
                    return Vec::new();
                }
                let Some(admission) = self.admissions.get(&completion.session_id) else {
                    return Vec::new();
                };
                if admission.service != service
                    || admission.generation != completion.generation
                    || admission.peer.device_id() != &peer
                    || !matches!(
                        admission.state,
                        AdmissionState::Reserved
                            | AdmissionState::Negotiating
                            | AdmissionState::Authorizing
                            | AdmissionState::Active
                    )
                {
                    return Vec::new();
                }
                if self.sessions.contains_key(&completion.session_id) {
                    return Vec::new();
                }
                self.sessions.insert(
                    completion.session_id.clone(),
                    ActiveSession {
                        session_id: completion.session_id,
                        generation: completion.generation,
                        service,
                        peer,
                        opened_at: now,
                        last_activity: now,
                    },
                );
                Vec::new()
            }
            CompletionPayload::SessionActivity => {
                let Some(session) = self.sessions.get(&completion.session_id) else {
                    return Vec::new();
                };
                if session.generation != completion.generation {
                    return Vec::new();
                }
                let service = session.service.clone();
                let Some(record) = self.services.get(&service) else {
                    return Vec::new();
                };
                if record.generation != completion.generation {
                    return Vec::new();
                }
                let active_authorization =
                    self.admissions
                        .get(&completion.session_id)
                        .and_then(|admission| {
                            (admission.generation == completion.generation
                                && admission.state == AdmissionState::Active)
                                .then_some(admission.is_authorized())
                        });
                if active_authorization == Some(false) {
                    return self.close_admission(
                        &completion.session_id,
                        CloseReason::AuthorizationDenied,
                        CloseEmission::Normal,
                    );
                }
                if active_authorization == Some(true)
                    && let Some(effects) = self.enforce_active_lease(
                        now,
                        &completion.session_id,
                        completion.generation,
                    )
                {
                    return effects;
                }
                if let Some(session) = self.sessions.get_mut(&completion.session_id) {
                    session.last_activity = now;
                }
                if let Some(admission) = self.admissions.get_mut(&completion.session_id)
                    && admission.generation == completion.generation
                {
                    admission.last_activity = now;
                }
                Vec::new()
            }
            CompletionPayload::SessionClosed => {
                if let Some(admission) = self.admissions.get(&completion.session_id) {
                    if admission.generation != completion.generation {
                        return Vec::new();
                    }
                    return self.close_admission(
                        &completion.session_id,
                        CloseReason::ExplicitClose,
                        CloseEmission::Normal,
                    );
                }
                let Some(session) = self.sessions.get(&completion.session_id) else {
                    return Vec::new();
                };
                if session.generation != completion.generation {
                    return Vec::new();
                }
                let service = session.service.clone();
                let Some(record) = self.services.get(&service) else {
                    return Vec::new();
                };
                if record.generation != completion.generation {
                    return Vec::new();
                }
                self.sessions.remove(&completion.session_id);
                Vec::new()
            }
            CompletionPayload::AuthorizationDecided {
                challenge_id,
                decision,
            } => self.handle_authorization_decision(
                now,
                completion.session_id,
                completion.generation,
                challenge_id,
                decision,
            ),
            CompletionPayload::TargetConnectResult { stream_id, outcome } => self
                .handle_target_connect_result(
                    now,
                    completion.session_id,
                    completion.generation,
                    stream_id,
                    outcome,
                ),
        }
    }

    fn handle_tick(&mut self, now: Tick) -> Vec<Effect> {
        let mut effects = Vec::new();
        let monotonic_now = MonotonicMs::from_millis(now.as_millis());
        let gate_state = self.control_plane.refresh(monotonic_now);
        let live_ids: Vec<SessionId> = self.admissions.keys().cloned().collect();
        for session_id in live_ids {
            if let Some((reason, mut close_effects)) =
                self.enforce_pending_deadline(now, &session_id)
            {
                effects.append(&mut close_effects);
                if reason == CloseReason::AuthorizationTimeout {
                    effects.extend(error_effect_detail(
                        ErrorCode::AuthDenied,
                        "pending authorization decision deadline elapsed",
                    ));
                }
                continue;
            }
            if gate_state == ControlPlaneState::GraceExpired {
                effects.extend(self.close_admission(
                    &session_id,
                    CloseReason::ControlGraceExpired,
                    CloseEmission::Normal,
                ));
                continue;
            }
            let unauthorized_active = self.admissions.get(&session_id).is_some_and(|admission| {
                admission.state == AdmissionState::Active && !admission.is_authorized()
            });
            if unauthorized_active {
                effects.extend(self.close_admission(
                    &session_id,
                    CloseReason::AuthorizationDenied,
                    CloseEmission::Normal,
                ));
                continue;
            }
            let lease_action = match self.admissions.get_mut(&session_id) {
                Some(admission) if admission.state == AdmissionState::Active => {
                    match admission.lease.as_mut() {
                        Some(lease) => {
                            let poll = lease.poll(monotonic_now);
                            if poll.state == LeaseState::Closed {
                                LeaseTickAction::Close(
                                    lease
                                        .close_reason()
                                        .map(close_reason_from_lease)
                                        .unwrap_or(CloseReason::LeaseExpired),
                                )
                            } else if poll.ping_due {
                                let lateness = monotonic_now
                                    .as_millis()
                                    .saturating_sub(lease.next_ping_at().as_millis());
                                // After a timer stall that skipped more than one
                                // heartbeat while already suspect and with no
                                // outstanding probe, do not emit a lone catch-up PING
                                // unless deferring would leave no probe before lease expiry.
                                let deferred_ping_at =
                                    monotonic_now.saturating_add(lease.config().heartbeat());
                                let catch_up_suppressed = poll.state == LeaseState::Suspect
                                    && lease.outstanding_ping_count() == 0
                                    && lateness >= lease.config().heartbeat().as_millis()
                                    && deferred_ping_at < lease.release_deadline();
                                if catch_up_suppressed {
                                    lease.defer_next_ping(monotonic_now);
                                    LeaseTickAction::None
                                } else {
                                    LeaseTickAction::PingDue
                                }
                            } else {
                                LeaseTickAction::None
                            }
                        }
                        None => LeaseTickAction::None,
                    }
                }
                _ => LeaseTickAction::None,
            };
            match lease_action {
                LeaseTickAction::Close(reason) => {
                    effects.extend(self.close_admission(
                        &session_id,
                        reason,
                        CloseEmission::Normal,
                    ));
                }
                LeaseTickAction::PingDue => {
                    let nonce = match self.next_ping_nonce() {
                        Ok(nonce) => nonce,
                        Err(error) => {
                            effects.extend(error_effect(&error));
                            continue;
                        }
                    };
                    let Some(generation) = self
                        .admissions
                        .get(&session_id)
                        .map(SessionAdmission::generation)
                    else {
                        continue;
                    };
                    let issued = match self
                        .admissions
                        .get_mut(&session_id)
                        .and_then(|admission| admission.lease.as_mut())
                    {
                        Some(lease) => lease.issue_ping(monotonic_now, nonce.clone()),
                        None => Ok(None),
                    };
                    match issued {
                        Ok(Some(_)) => effects.push(Effect::SendPing {
                            session_id,
                            generation,
                            nonce,
                        }),
                        Ok(None) => {}
                        Err(error) => effects.extend(error_effect(&error)),
                    }
                }
                LeaseTickAction::None => {}
            }
        }
        if self.control_plane.state() == ControlPlaneState::GraceExpired {
            let _ = self.control_plane.acknowledge_grace_expired(monotonic_now);
        }
        effects.extend(self.handle_attempt_ticks(now));
        effects
    }

    fn handle_event(&mut self, now: Tick, event: Event) -> Vec<Effect> {
        match event {
            Event::Offer {
                service,
                request_id,
                generation,
                peer,
            } => self.handle_offer(now, service, request_id, generation, peer),
            Event::ListServices { request_id, peer } => {
                self.handle_list_services(now, request_id, &peer)
            }
            Event::DiscoveryOffer { offer } => self.handle_discovery_offer(now, offer),
            Event::ReserveRefused {
                service,
                request_id,
                generation,
                peer,
                reason,
                retry_after,
            } => self.handle_reserve_refused(
                now,
                service,
                request_id,
                generation,
                peer,
                reason,
                retry_after,
            ),
            Event::ReserveGranted {
                service,
                request_id,
                generation,
                session_id,
                peer,
            } => {
                self.handle_reserve_granted(now, service, request_id, generation, session_id, &peer)
            }
            Event::Reserve {
                service,
                request_id,
                generation,
                peer,
            } => self.handle_reserve(now, service, request_id, generation, peer),
            Event::NegotiationStarted {
                session_id,
                generation,
            } => self.handle_negotiation_started(now, &session_id, generation),
            Event::ControlConfirmed {
                session_id,
                generation,
                peer,
                method,
                dtls_bound,
            } => self.handle_control_confirmed(
                now,
                &session_id,
                generation,
                peer,
                method,
                dtls_bound,
            ),
            Event::Cancel {
                session_id,
                generation,
            } => self.handle_cancel(&session_id, generation),
            Event::ExplicitClose {
                session_id,
                generation,
            } => self.handle_explicit_close(&session_id, generation),
            Event::NegotiationFailed {
                session_id,
                generation,
            } => self.handle_negotiation_failed(&session_id, generation),
            Event::TerminalFailure {
                session_id,
                generation,
            } => self.handle_terminal_failure(&session_id, generation),
            Event::Heartbeat {
                session_id,
                generation,
            } => self.handle_heartbeat(now, &session_id, generation),
            Event::Ping {
                session_id,
                generation,
                nonce,
            } => self.handle_ping(now, session_id, generation, nonce),
            Event::Pong {
                session_id,
                generation,
                nonce,
            } => self.handle_pong(now, session_id, generation, nonce),
            Event::TransientDisruption {
                session_id,
                generation,
            } => self.handle_transient_disruption(now, &session_id, generation),
            Event::SyncFailed => self.handle_sync_failed(now),
            Event::SyncRestored => self.handle_sync_restored(now),
            Event::TrustRefreshed => self.handle_trust_refreshed(now),
            Event::StreamOpen {
                session_id,
                generation,
                stream_id,
                receive_credit,
            } => self.handle_stream_open(now, &session_id, generation, stream_id, receive_credit),
            Event::StreamClose {
                session_id,
                generation,
                stream_id,
            } => self.handle_stream_close(now, &session_id, generation, stream_id),
            Event::StreamFailure {
                session_id,
                generation,
                stream_id,
            } => self.handle_stream_failure(now, &session_id, generation, stream_id),
        }
    }

    fn handle_offer(
        &mut self,
        now: Tick,
        service: ServiceName,
        request_id: RequestId,
        generation: Generation,
        peer: VerifiedPeer,
    ) -> Vec<Effect> {
        self.control_plane
            .refresh(MonotonicMs::from_millis(now.as_millis()));
        let Some(record) = self.services.get(&service) else {
            return error_effect_detail(
                ErrorCode::InvalidSpec,
                format!("unknown service: {service}"),
            );
        };
        if record.generation != generation {
            return error_effect_detail(ErrorCode::InvalidSpec, "stale listener generation");
        }
        if !peer.is_verified() || !peer.is_approved() {
            return error_effect_detail(
                ErrorCode::AuthDenied,
                "offer requires a verified and explicitly approved peer",
            );
        }
        let available = self.control_plane.admissions_allowed()
            && self.occupied_slots(&service, generation) < record.spec.mode.max_clients();
        vec![Effect::SendOffer {
            service: record.spec.name.clone(),
            request_id,
            generation,
            peer: peer.device_id().clone(),
            port: record.spec.target.port(),
            mode: record.spec.mode,
            available,
        }]
    }

    fn handle_list_services(
        &mut self,
        now: Tick,
        request_id: RequestId,
        peer: &VerifiedPeer,
    ) -> Vec<Effect> {
        self.control_plane
            .refresh(MonotonicMs::from_millis(now.as_millis()));
        if !peer.is_verified() || !peer.is_approved() {
            return error_effect_detail(
                ErrorCode::AuthDenied,
                "list discovery requires a verified and explicitly approved peer",
            );
        }
        let mut effects = Vec::new();
        for record in self.services.values() {
            let available = self.control_plane.admissions_allowed()
                && self.occupied_slots(&record.spec.name, record.generation)
                    < record.spec.mode.max_clients();
            effects.push(Effect::SendOffer {
                service: record.spec.name.clone(),
                request_id: request_id.clone(),
                generation: record.generation,
                peer: peer.device_id().clone(),
                port: record.spec.target.port(),
                mode: record.spec.mode,
                available,
            });
        }
        effects
    }

    fn handle_discovery_offer(&mut self, now: Tick, offer: DiscoveryOffer) -> Vec<Effect> {
        if offer.validate().is_err() {
            return Vec::new();
        }
        let Some(attempt) = self.attempts.values_mut().find(|attempt| {
            if attempt.spec.name.as_str() != offer.service().as_str() {
                return false;
            }
            if attempt
                .selected_device
                .as_ref()
                .is_some_and(|pinned| pinned != offer.device_id())
            {
                return false;
            }
            matches!(
                &attempt.phase,
                ConnectPhase::Discovering { request_id, deadline, .. }
                    if request_id == offer.request_id() && now < *deadline
            )
        }) else {
            return Vec::new();
        };
        if let ConnectPhase::Discovering { offers, .. } = &mut attempt.phase {
            offers.insert(offer);
        }
        Vec::new()
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_reserve_refused(
        &mut self,
        now: Tick,
        service: ServiceName,
        request_id: RequestId,
        generation: Generation,
        peer: VerifiedPeer,
        reason: ReserveRefusal,
        retry_after: Option<DurationMs>,
    ) -> Vec<Effect> {
        if !peer.is_verified() || !peer.is_approved() {
            return Vec::new();
        }
        let Some(attempt_id) = self
            .attempts
            .values()
            .find(|attempt| {
                attempt.spec.name.as_str() == service.as_str()
                    && attempt.selected_device.as_ref() == Some(peer.device_id())
                    && matches!(
                        &attempt.phase,
                        ConnectPhase::Reserving {
                            request_id: current,
                            offer,
                            deadline,
                            ..
                        } if *current == request_id
                            && now < *deadline
                            && (reason == ReserveRefusal::StaleInstance
                                || offer.generation() == generation)
                            && offer.peer().device_id() == peer.device_id()
                            && offer.peer().key_fingerprint() == peer.key_fingerprint()
                    )
            })
            .map(|attempt| attempt.attempt_id.clone())
        else {
            return Vec::new();
        };
        let Some(snapshot) = self.attempts.get(&attempt_id).cloned() else {
            return Vec::new();
        };
        let Some(selected_offer) = snapshot.selected_offer().cloned() else {
            return Vec::new();
        };
        if reason.is_busy() {
            let wait_disabled = snapshot.spec.wait.is_zero() || now >= snapshot.wait_deadline;
            if wait_disabled {
                self.attempts.remove(&attempt_id);
                return vec![connect_failed_effect(
                    &snapshot,
                    snapshot.request_id.clone(),
                    ErrorCode::Busy,
                    "exclusive service is busy",
                    vec![peer.device_id().clone()],
                )];
            }
            let base = retry_after
                .filter(|delay| !delay.is_zero())
                .map_or(BUSY_RETRY_DELAY, |delay| delay.max(BUSY_RETRY_DELAY));
            let jitter = busy_retry_jitter(&snapshot.attempt_id, snapshot.busy_retries);
            let delay =
                DurationMs::from_millis(base.as_millis().saturating_add(jitter.as_millis()));
            let retry_at = now.saturating_add(delay);
            let retries = snapshot.busy_retries.saturating_add(1);
            if let Some(attempt) = self.attempts.get_mut(&attempt_id) {
                attempt.busy_retries = retries;
                attempt.phase = ConnectPhase::WaitingBusy {
                    request_id: snapshot.request_id.clone(),
                    offer: selected_offer,
                    retry_at,
                    retries,
                };
            }
            return vec![Effect::WaitBusy {
                attempt_id,
                request_id: snapshot.request_id.clone(),
                job_id: snapshot.job_id.clone(),
                service: snapshot.spec.name.clone(),
                peer: peer.device_id().clone(),
                generation,
                retry_at,
                wait_deadline: snapshot.wait_deadline,
                retries,
            }];
        }
        if reason == ReserveRefusal::StaleInstance {
            if snapshot.spec.wait.is_zero() || now >= snapshot.wait_deadline {
                self.attempts.remove(&attempt_id);
                return vec![connect_failed_effect(
                    &snapshot,
                    snapshot.request_id.clone(),
                    ErrorCode::NegotiationFailed,
                    "listener generation changed and wait budget does not permit rediscovery",
                    vec![peer.device_id().clone()],
                )];
            }
            let next_rediscoveries = snapshot.rediscoveries.saturating_add(1);
            if next_rediscoveries > MAX_STALE_REDISCOVERIES {
                self.attempts.remove(&attempt_id);
                return vec![connect_failed_effect(
                    &snapshot,
                    snapshot.request_id.clone(),
                    ErrorCode::NegotiationFailed,
                    "listener generation changed too many times",
                    vec![peer.device_id().clone()],
                )];
            }
            let fresh_request = match self.next_request_id() {
                Ok(id) => id,
                Err(error) => {
                    self.attempts.remove(&attempt_id);
                    return vec![connect_failed_effect(
                        &snapshot,
                        snapshot.request_id.clone(),
                        error.code(),
                        error_detail(&error),
                        vec![peer.device_id().clone()],
                    )];
                }
            };
            let deadline = now
                .saturating_add(snapshot.spec.discovery_timeout)
                .min(snapshot.attempt_deadline);
            if let Some(attempt) = self.attempts.get_mut(&attempt_id) {
                attempt.request_id = fresh_request.clone();
                attempt.selected_device = Some(peer.device_id().clone());
                attempt.rediscoveries = next_rediscoveries;
                attempt.phase = ConnectPhase::Discovering {
                    request_id: fresh_request.clone(),
                    deadline,
                    retry_used: false,
                    offers: DiscoveryOffers::new(),
                };
            }
            return vec![Effect::SendDiscover {
                attempt_id,
                request_id: fresh_request,
                job_id: snapshot.job_id.clone(),
                service: snapshot.spec.name.clone(),
                selected_device: Some(peer.device_id().clone()),
            }];
        }
        let (code, detail) = match reason {
            ReserveRefusal::Denied => (ErrorCode::AuthDenied, "reservation denied"),
            ReserveRefusal::Unsupported => (ErrorCode::AuthUnsupported, "reservation unsupported"),
            ReserveRefusal::NoSuchService | ReserveRefusal::Unavailable => {
                (ErrorCode::NoResponse, "service unavailable")
            }
            ReserveRefusal::Protocol | ReserveRefusal::Cancelled => {
                (ErrorCode::NegotiationFailed, "reservation rejected")
            }
            ReserveRefusal::Busy | ReserveRefusal::Capacity | ReserveRefusal::StaleInstance => {
                return Vec::new();
            }
        };
        self.attempts.remove(&attempt_id);
        vec![connect_failed_effect(
            &snapshot,
            snapshot.request_id.clone(),
            code,
            detail,
            vec![peer.device_id().clone()],
        )]
    }

    fn handle_reserve_granted(
        &mut self,
        now: Tick,
        service: ServiceName,
        request_id: RequestId,
        generation: Generation,
        session_id: SessionId,
        peer: &VerifiedPeer,
    ) -> Vec<Effect> {
        if !peer.is_verified() || !peer.is_approved() {
            return Vec::new();
        }
        let Some(attempt_id) = self
            .attempts
            .values()
            .find(|attempt| {
                attempt.spec.name.as_str() == service.as_str()
                    && attempt.selected_device.as_ref() == Some(peer.device_id())
                    && matches!(
                        &attempt.phase,
                        ConnectPhase::Reserving {
                            request_id: current,
                            offer,
                            deadline,
                        } if *current == request_id
                                && now < *deadline
                                && offer.generation() == generation
                                && offer.peer().device_id() == peer.device_id()
                                && offer.peer().key_fingerprint() == peer.key_fingerprint()
                    )
            })
            .map(|attempt| attempt.attempt_id.clone())
        else {
            return Vec::new();
        };
        let Some(snapshot) = self.attempts.remove(&attempt_id) else {
            return Vec::new();
        };
        vec![Effect::ConnectGranted {
            attempt_id,
            request_id,
            job_id: snapshot.job_id.clone(),
            service: snapshot.spec.name.clone(),
            session_id,
            generation,
            peer: peer.device_id().clone(),
        }]
    }

    fn handle_reserve(
        &mut self,
        now: Tick,
        service: ServiceName,
        request_id: RequestId,
        generation: Generation,
        peer: VerifiedPeer,
    ) -> Vec<Effect> {
        let (handshake_limit, heartbeat, lease_timeout, max_clients, required_method, totp_binding) =
            match self.services.get(&service) {
                Some(record) => {
                    if record.generation != generation {
                        return error_effect_detail(
                            ErrorCode::InvalidSpec,
                            "stale listener generation",
                        );
                    }
                    (
                        record.spec.handshake_timeout,
                        record.spec.heartbeat,
                        record.spec.timeout,
                        record.spec.mode.max_clients(),
                        record.spec.authorization_method.clone(),
                        record.spec.totp_binding.clone(),
                    )
                }
                None => {
                    return error_effect_detail(
                        ErrorCode::InvalidSpec,
                        format!("unknown service: {service}"),
                    );
                }
            };
        if !peer.is_verified() || !peer.is_approved() {
            return error_effect_detail(
                ErrorCode::AuthDenied,
                "reservation requires a verified and explicitly approved peer",
            );
        }
        let gate_state = self
            .control_plane
            .refresh(MonotonicMs::from_millis(now.as_millis()));
        if gate_state == ControlPlaneState::GraceExpired {
            let mut effects = self.close_grace_expired_admissions(now);
            effects.push(Effect::SendBusy {
                service,
                request_id,
                generation,
                peer: peer.device_id().clone(),
                retry_after: BUSY_RETRY_DELAY,
            });
            return effects;
        }
        // Enforce expired active leases and pending handshake/authorization
        // deadlines at this event's timestamp before duplicate and capacity
        // decisions use stale admission state.
        let mut effects = Vec::new();
        let active_sessions: Vec<(SessionId, Generation, ServiceName, RequestId)> = self
            .admissions
            .values()
            .filter(|admission| admission.state == AdmissionState::Active)
            .map(|admission| {
                (
                    admission.session_id.clone(),
                    admission.generation,
                    admission.service.clone(),
                    admission.request_id.clone(),
                )
            })
            .collect();
        let mut expired_duplicate = false;
        for (session_id, admission_generation, admission_service, admission_request) in
            active_sessions
        {
            if let Some(expired_effects) =
                self.enforce_active_lease(now, &session_id, admission_generation)
            {
                if admission_service == service
                    && admission_generation == generation
                    && admission_request == request_id
                {
                    expired_duplicate = true;
                }
                effects.extend(expired_effects);
            }
        }
        let pending_sessions: Vec<(SessionId, Generation, ServiceName, RequestId)> = self
            .admissions
            .values()
            .filter(|admission| {
                matches!(
                    admission.state,
                    AdmissionState::Reserved
                        | AdmissionState::Negotiating
                        | AdmissionState::Authorizing
                )
            })
            .map(|admission| {
                (
                    admission.session_id.clone(),
                    admission.generation,
                    admission.service.clone(),
                    admission.request_id.clone(),
                )
            })
            .collect();
        for (session_id, admission_generation, admission_service, admission_request) in
            pending_sessions
        {
            if let Some((reason, expired_effects)) = self.enforce_pending_deadline(now, &session_id)
            {
                let duplicate = admission_service == service
                    && admission_generation == generation
                    && admission_request == request_id;
                if duplicate {
                    expired_duplicate = true;
                }
                effects.extend(expired_effects);
                if reason == CloseReason::AuthorizationTimeout {
                    effects.extend(error_effect_detail(
                        ErrorCode::AuthDenied,
                        "pending authorization decision deadline elapsed",
                    ));
                } else if duplicate {
                    effects.extend(error_effect_detail(
                        ErrorCode::NegotiationFailed,
                        "handshake deadline elapsed before validated HELLO",
                    ));
                }
            }
        }
        if expired_duplicate {
            return effects;
        }
        let existing = self
            .admissions
            .values()
            .find(|admission| {
                admission.service == service
                    && admission.generation == generation
                    && admission.request_id == request_id
            })
            .cloned();
        if let Some(admission) = existing {
            if admission.peer != peer {
                effects.extend(error_effect_detail(
                    ErrorCode::AuthDenied,
                    "conflicting duplicate reservation for the same request",
                ));
                return effects;
            }
            if let Some((reason, expired_effects)) =
                self.enforce_pending_deadline(now, &admission.session_id)
            {
                effects.extend(expired_effects);
                if reason == CloseReason::AuthorizationTimeout {
                    effects.extend(error_effect_detail(
                        ErrorCode::AuthDenied,
                        "pending authorization decision deadline elapsed",
                    ));
                } else {
                    effects.extend(error_effect_detail(
                        ErrorCode::NegotiationFailed,
                        "handshake deadline elapsed before validated HELLO",
                    ));
                }
                return effects;
            }
            effects.push(Effect::SendGrant {
                service,
                request_id,
                generation,
                session_id: admission.session_id.clone(),
                peer: admission.peer.device_id().clone(),
                authorization_method: admission.required_method.clone(),
                handshake_limit,
                heartbeat,
                lease_timeout,
            });
            return effects;
        }
        if !self.control_plane.admissions_allowed()
            || self.occupied_slots(&service, generation) >= max_clients
        {
            effects.push(Effect::SendBusy {
                service,
                request_id,
                generation,
                peer: peer.device_id().clone(),
                retry_after: BUSY_RETRY_DELAY,
            });
            return effects;
        }
        let session_id = match self.next_session_id() {
            Ok(session_id) => session_id,
            Err(error) => {
                effects.extend(error_effect(&error));
                return effects;
            }
        };
        let admission = SessionAdmission {
            session_id: session_id.clone(),
            generation,
            service: service.clone(),
            peer,
            request_id: request_id.clone(),
            state: AdmissionState::Reserved,
            reserved_at: now,
            handshake_deadline: Some(now.saturating_add(handshake_limit)),
            authorizing_started_at: None,
            authorizing_deadline: None,
            challenge: None,
            authorization: None,
            lease: None,
            required_method: required_method.clone(),
            totp_binding,
            method: None,
            dtls_bound: false,
            last_activity: now,
            streams: BTreeMap::new(),
            used_stream_ids: BTreeSet::new(),
            inbound_pings: Vec::new(),
            capacity_held: true,
        };
        let peer_id = admission.peer.device_id().clone();
        self.admissions.insert(session_id.clone(), admission);
        effects.push(Effect::SendGrant {
            service,
            request_id,
            generation,
            session_id,
            peer: peer_id,
            authorization_method: required_method,
            handshake_limit,
            heartbeat,
            lease_timeout,
        });
        effects
    }

    fn handle_negotiation_started(
        &mut self,
        now: Tick,
        session_id: &SessionId,
        generation: Generation,
    ) -> Vec<Effect> {
        let Some(admission) = self.admissions.get(session_id) else {
            return Vec::new();
        };
        if admission.generation != generation || admission.state != AdmissionState::Reserved {
            return Vec::new();
        }
        let service = admission.service.clone();
        let handshake_deadline = admission.handshake_deadline;
        if !self.service_generation_live(&service, generation) {
            return Vec::new();
        }
        if handshake_deadline.is_some_and(|deadline| now >= deadline) {
            let mut effects = self.close_admission(
                session_id,
                CloseReason::HandshakeTimeout,
                CloseEmission::Normal,
            );
            effects.extend(error_effect_detail(
                ErrorCode::NegotiationFailed,
                "handshake deadline elapsed before validated HELLO",
            ));
            return effects;
        }
        if let Some(admission) = self.admissions.get_mut(session_id) {
            admission.state = AdmissionState::Negotiating;
        }
        Vec::new()
    }

    fn handle_control_confirmed(
        &mut self,
        now: Tick,
        session_id: &SessionId,
        generation: Generation,
        peer: VerifiedPeer,
        method: AuthorizationMethod,
        dtls_bound: bool,
    ) -> Vec<Effect> {
        let Some(admission) = self.admissions.get(session_id) else {
            return Vec::new();
        };
        if admission.generation != generation {
            return Vec::new();
        }
        let state = admission.state;
        let service = admission.service.clone();
        let reserved_peer = admission.peer.clone();
        let required_method = admission.required_method.clone();
        let handshake_deadline = admission.handshake_deadline;
        if state == AdmissionState::Authorizing || state == AdmissionState::Active {
            return Vec::new();
        }
        if handshake_deadline.is_some_and(|deadline| now >= deadline) {
            let mut effects = self.close_admission(
                session_id,
                CloseReason::HandshakeTimeout,
                CloseEmission::Normal,
            );
            effects.extend(error_effect_detail(
                ErrorCode::NegotiationFailed,
                "handshake deadline elapsed before validated HELLO",
            ));
            return effects;
        }
        if state == AdmissionState::Reserved {
            let mut effects = self.close_admission(
                session_id,
                CloseReason::NegotiationFailed,
                CloseEmission::Normal,
            );
            effects.extend(error_effect_detail(
                ErrorCode::NegotiationFailed,
                "control confirmation arrived before negotiation started",
            ));
            return effects;
        }
        if state != AdmissionState::Negotiating {
            return Vec::new();
        }
        if !self.service_generation_live(&service, generation) {
            return Vec::new();
        }
        if peer.device_id() != reserved_peer.device_id()
            || peer.key_fingerprint() != reserved_peer.key_fingerprint()
            || !peer.is_verified()
            || !peer.is_approved()
        {
            let mut effects = self.close_admission(
                session_id,
                CloseReason::AuthorizationDenied,
                CloseEmission::Normal,
            );
            effects.extend(error_effect_detail(
                ErrorCode::AuthDenied,
                "control confirmation peer does not match the reservation",
            ));
            return effects;
        }
        if !dtls_bound {
            let mut effects = self.close_admission(
                session_id,
                CloseReason::AuthorizationDenied,
                CloseEmission::Normal,
            );
            effects.extend(error_effect_detail(
                ErrorCode::AuthDenied,
                "control confirmation is not bound to verified DTLS fingerprints",
            ));
            return effects;
        }
        if !method.is_supported() || method != required_method {
            let mut effects = self.close_admission(
                session_id,
                CloseReason::AuthorizationUnsupported,
                CloseEmission::Normal,
            );
            effects.extend(error_effect_detail(
                ErrorCode::AuthUnsupported,
                format!(
                    "authorization method `{}` does not match required method `{}`",
                    method.as_str(),
                    required_method.as_str()
                ),
            ));
            return effects;
        }
        let decision_timeout = if method == AuthorizationMethod::TotpV1 {
            TOTP_AUTHORIZATION_TIMEOUT
        } else {
            DEFAULT_PENDING_DECISION_TIMEOUT
        };
        let mut effects = Vec::new();
        if let Some(admission) = self.admissions.get_mut(session_id) {
            admission.state = AdmissionState::Authorizing;
            admission.peer = peer.clone();
            admission.method = Some(method.clone());
            admission.dtls_bound = dtls_bound;
            admission.handshake_deadline = None;
            admission.authorizing_started_at = Some(now);
            admission.authorizing_deadline = Some(now.saturating_add(decision_timeout));
            admission.challenge = None;
            effects.push(Effect::BeginAuthorization {
                session_id: session_id.clone(),
                generation,
                service,
                peer,
                method,
                dtls_bound,
                decision_timeout,
            });
        }
        effects
    }

    fn handle_cancel(&mut self, session_id: &SessionId, generation: Generation) -> Vec<Effect> {
        let Some(admission) = self.admissions.get(session_id) else {
            return Vec::new();
        };
        if admission.generation != generation {
            return Vec::new();
        }
        self.close_admission(session_id, CloseReason::Cancelled, CloseEmission::Normal)
    }

    fn handle_explicit_close(
        &mut self,
        session_id: &SessionId,
        generation: Generation,
    ) -> Vec<Effect> {
        let Some(admission) = self.admissions.get(session_id) else {
            return Vec::new();
        };
        if admission.generation != generation {
            return Vec::new();
        }
        self.close_admission(
            session_id,
            CloseReason::ExplicitClose,
            CloseEmission::Normal,
        )
    }

    fn handle_negotiation_failed(
        &mut self,
        session_id: &SessionId,
        generation: Generation,
    ) -> Vec<Effect> {
        let Some(admission) = self.admissions.get(session_id) else {
            return Vec::new();
        };
        if admission.generation != generation || admission.state == AdmissionState::Active {
            return Vec::new();
        }
        self.close_admission(
            session_id,
            CloseReason::NegotiationFailed,
            CloseEmission::Normal,
        )
    }

    fn handle_terminal_failure(
        &mut self,
        session_id: &SessionId,
        generation: Generation,
    ) -> Vec<Effect> {
        let Some(admission) = self.admissions.get(session_id) else {
            return Vec::new();
        };
        if admission.generation != generation {
            return Vec::new();
        }
        self.close_admission(
            session_id,
            CloseReason::TerminalFailure,
            CloseEmission::Normal,
        )
    }

    fn handle_heartbeat(
        &mut self,
        now: Tick,
        session_id: &SessionId,
        generation: Generation,
    ) -> Vec<Effect> {
        let Some(admission) = self.admissions.get(session_id) else {
            return Vec::new();
        };
        if admission.generation != generation || admission.state != AdmissionState::Active {
            return Vec::new();
        }
        let service = admission.service.clone();
        if !self.service_generation_live(&service, generation) {
            return Vec::new();
        }
        if !admission.is_authorized() {
            return self.close_admission(
                session_id,
                CloseReason::AuthorizationDenied,
                CloseEmission::Normal,
            );
        }
        if let Some(effects) = self.enforce_active_lease(now, session_id, generation) {
            return effects;
        }
        if let Some(admission) = self.admissions.get_mut(session_id) {
            admission.last_activity = now;
        }
        if let Some(session) = self.sessions.get_mut(session_id) {
            session.last_activity = now;
        }
        Vec::new()
    }

    fn handle_ping(
        &mut self,
        now: Tick,
        session_id: SessionId,
        generation: Generation,
        nonce: PingNonce,
    ) -> Vec<Effect> {
        let Some(admission) = self.admissions.get(&session_id) else {
            return Vec::new();
        };
        if admission.generation != generation || admission.state != AdmissionState::Active {
            return Vec::new();
        }
        let service = admission.service.clone();
        if !self.service_generation_live(&service, generation) {
            return Vec::new();
        }
        if !admission.is_authorized() {
            return self.close_admission(
                &session_id,
                CloseReason::AuthorizationDenied,
                CloseEmission::Normal,
            );
        }
        if let Some(effects) = self.enforce_active_lease(now, &session_id, generation) {
            return effects;
        }
        let monotonic_now = MonotonicMs::from_millis(now.as_millis());
        let Some(timeout) = self
            .admissions
            .get(&session_id)
            .and_then(|admission| admission.lease.as_ref())
            .map(|lease| lease.config().timeout())
        else {
            return Vec::new();
        };
        let duplicate = match self.admissions.get_mut(&session_id) {
            Some(admission) => {
                admission
                    .inbound_pings
                    .retain(|record| record.expires_at > monotonic_now);
                if admission
                    .inbound_pings
                    .iter()
                    .any(|record| record.nonce == nonce)
                {
                    true
                } else {
                    if admission.inbound_pings.len() >= MAX_OUTSTANDING_PINGS {
                        admission.inbound_pings.remove(0);
                    }
                    admission.inbound_pings.push(InboundPingRecord {
                        nonce: nonce.clone(),
                        expires_at: monotonic_now.saturating_add(timeout),
                    });
                    false
                }
            }
            None => return Vec::new(),
        };
        if duplicate {
            return Vec::new();
        }
        vec![Effect::SendPong {
            session_id,
            generation,
            nonce,
        }]
    }

    fn handle_pong(
        &mut self,
        now: Tick,
        session_id: SessionId,
        generation: Generation,
        nonce: PingNonce,
    ) -> Vec<Effect> {
        let Some(admission) = self.admissions.get(&session_id) else {
            return Vec::new();
        };
        if admission.generation != generation || admission.state != AdmissionState::Active {
            return Vec::new();
        }
        let service = admission.service.clone();
        if !self.service_generation_live(&service, generation) {
            return Vec::new();
        }
        if !admission.is_authorized() {
            return self.close_admission(
                &session_id,
                CloseReason::AuthorizationDenied,
                CloseEmission::Normal,
            );
        }
        if let Some(effects) = self.enforce_active_lease(now, &session_id, generation) {
            return effects;
        }
        let monotonic_now = MonotonicMs::from_millis(now.as_millis());
        let pong = Pong::new(session_id.clone(), generation, nonce);
        let action = match self.admissions.get_mut(&session_id) {
            Some(admission) => match admission.lease.as_mut() {
                Some(lease) => {
                    let outcome = lease.receive_pong(monotonic_now, &pong);
                    let state = lease.state();
                    let close_reason = lease
                        .close_reason()
                        .map(close_reason_from_lease)
                        .unwrap_or(CloseReason::LeaseExpired);
                    match outcome {
                        PongOutcome::Accepted { .. } if state != LeaseState::Closed => {
                            admission.last_activity = now;
                            PongAction::Accepted
                        }
                        _ if state == LeaseState::Closed => PongAction::Closed(close_reason),
                        _ => PongAction::Ignored,
                    }
                }
                None => PongAction::Ignored,
            },
            None => PongAction::Ignored,
        };
        match action {
            PongAction::Accepted => {
                if let Some(session) = self.sessions.get_mut(&session_id) {
                    session.last_activity = now;
                }
                Vec::new()
            }
            PongAction::Closed(reason) => {
                self.close_admission(&session_id, reason, CloseEmission::Normal)
            }
            PongAction::Ignored => Vec::new(),
        }
    }

    fn handle_transient_disruption(
        &mut self,
        now: Tick,
        session_id: &SessionId,
        generation: Generation,
    ) -> Vec<Effect> {
        let Some(admission) = self.admissions.get(session_id) else {
            return Vec::new();
        };
        if admission.generation != generation || admission.state != AdmissionState::Active {
            return Vec::new();
        }
        let service = admission.service.clone();
        if !self.service_generation_live(&service, generation) {
            return Vec::new();
        }
        if !admission.is_authorized() {
            return self.close_admission(
                session_id,
                CloseReason::AuthorizationDenied,
                CloseEmission::Normal,
            );
        }
        if let Some(effects) = self.enforce_active_lease(now, session_id, generation) {
            return effects;
        }
        let monotonic_now = MonotonicMs::from_millis(now.as_millis());
        let closed_reason = match self.admissions.get_mut(session_id) {
            Some(admission) => match admission.lease.as_mut() {
                Some(lease) => {
                    let state = lease.on_transient_disruption(monotonic_now);
                    (state == LeaseState::Closed).then(|| {
                        lease
                            .close_reason()
                            .map(close_reason_from_lease)
                            .unwrap_or(CloseReason::LeaseExpired)
                    })
                }
                None => None,
            },
            None => None,
        };
        match closed_reason {
            Some(reason) => self.close_admission(session_id, reason, CloseEmission::Normal),
            None => Vec::new(),
        }
    }

    fn handle_sync_failed(&mut self, now: Tick) -> Vec<Effect> {
        let monotonic_now = MonotonicMs::from_millis(now.as_millis());
        if self.control_plane.on_sync_failure(monotonic_now) == ControlPlaneState::GraceExpired {
            return self.close_grace_expired_admissions(now);
        }
        Vec::new()
    }

    fn handle_sync_restored(&mut self, now: Tick) -> Vec<Effect> {
        let monotonic_now = MonotonicMs::from_millis(now.as_millis());
        let mut effects = Vec::new();
        if self.control_plane.refresh(monotonic_now) == ControlPlaneState::GraceExpired {
            effects.extend(self.close_grace_expired_admissions(now));
        }
        let _ = self.control_plane.on_sync_restored(monotonic_now);
        effects
    }

    fn handle_trust_refreshed(&mut self, now: Tick) -> Vec<Effect> {
        let monotonic_now = MonotonicMs::from_millis(now.as_millis());
        let mut effects = Vec::new();
        if self.control_plane.refresh(monotonic_now) == ControlPlaneState::GraceExpired {
            effects.extend(self.close_grace_expired_admissions(now));
        }
        if let Err(error) = self.control_plane.complete_trust_refresh(monotonic_now) {
            effects.extend(error_effect(&error));
        }
        effects
    }

    fn handle_stream_open(
        &mut self,
        now: Tick,
        session_id: &SessionId,
        generation: Generation,
        stream_id: u32,
        receive_credit: u32,
    ) -> Vec<Effect> {
        let Some((admission_generation, admission_state)) = self
            .admissions
            .get(session_id)
            .map(|admission| (admission.generation, admission.state))
        else {
            return reject_stream(session_id, generation, stream_id, StreamError::Protocol);
        };
        if admission_generation != generation {
            return reject_stream(session_id, generation, stream_id, StreamError::Protocol);
        }
        if admission_state == AdmissionState::Active
            && let Some(mut effects) = self.enforce_active_lease(now, session_id, generation)
        {
            effects.extend(reject_stream(
                session_id,
                generation,
                stream_id,
                StreamError::Protocol,
            ));
            return effects;
        }
        let Some(admission) = self.admissions.get(session_id) else {
            return reject_stream(session_id, generation, stream_id, StreamError::Protocol);
        };
        if admission.state != AdmissionState::Active {
            let mut effects =
                reject_stream(session_id, generation, stream_id, StreamError::Protocol);
            effects.extend(self.close_admission(
                session_id,
                CloseReason::ProtocolViolation,
                CloseEmission::Normal,
            ));
            effects.extend(error_effect_detail(
                ErrorCode::AuthDenied,
                "stream open attempted before authorization completed",
            ));
            return effects;
        }
        let service = admission.service.clone();
        let authorized = admission.is_authorized();
        let used = admission.used_stream_ids.contains(&stream_id);
        let stream_count = admission.streams.len();
        if !self.service_generation_live(&service, generation) || !authorized {
            let mut effects =
                reject_stream(session_id, generation, stream_id, StreamError::Refused);
            effects.extend(self.close_admission(
                session_id,
                CloseReason::AuthorizationDenied,
                CloseEmission::Normal,
            ));
            effects.extend(error_effect_detail(
                ErrorCode::AuthDenied,
                "stream open has no live session authorization",
            ));
            return effects;
        }
        if used {
            return reject_stream(session_id, generation, stream_id, StreamError::Protocol);
        }
        if admission.used_stream_ids.len() >= MAX_TRACKED_STREAM_IDS {
            return reject_stream(session_id, generation, stream_id, StreamError::Limit);
        }
        if stream_count >= MAX_STREAMS_PER_SESSION {
            return reject_stream(session_id, generation, stream_id, StreamError::Limit);
        }
        if receive_credit == 0 {
            return reject_stream(session_id, generation, stream_id, StreamError::Protocol);
        }
        if receive_credit > INITIAL_RECEIVE_CREDIT_BYTES {
            return reject_stream(session_id, generation, stream_id, StreamError::Limit);
        }
        let permit = {
            let Some(admission) = self.admissions.get(session_id) else {
                return Vec::new();
            };
            let Some(capability) = admission.authorized_session() else {
                let mut effects =
                    reject_stream(session_id, generation, stream_id, StreamError::Refused);
                effects.extend(self.close_admission(
                    session_id,
                    CloseReason::AuthorizationDenied,
                    CloseEmission::Normal,
                ));
                return effects;
            };
            match capability.permit_stream(session_id, generation) {
                Ok(permit) => permit,
                Err(_) => {
                    let mut effects =
                        reject_stream(session_id, generation, stream_id, StreamError::Refused);
                    effects.extend(self.close_admission(
                        session_id,
                        CloseReason::AuthorizationDenied,
                        CloseEmission::Normal,
                    ));
                    return effects;
                }
            }
        };
        if let Some(admission) = self.admissions.get_mut(session_id) {
            admission.used_stream_ids.insert(stream_id);
            admission.streams.insert(
                stream_id,
                StreamInfo::new(StreamPhase::Connecting, receive_credit),
            );
        }
        vec![Effect::AcceptStream {
            session_id: session_id.clone(),
            generation,
            stream_id,
            permit,
            receive_credit,
        }]
    }

    fn handle_stream_close(
        &mut self,
        now: Tick,
        session_id: &SessionId,
        generation: Generation,
        stream_id: u32,
    ) -> Vec<Effect> {
        self.close_active_stream(now, session_id, generation, stream_id)
    }

    fn handle_stream_failure(
        &mut self,
        now: Tick,
        session_id: &SessionId,
        generation: Generation,
        stream_id: u32,
    ) -> Vec<Effect> {
        self.close_active_stream(now, session_id, generation, stream_id)
    }

    fn close_active_stream(
        &mut self,
        now: Tick,
        session_id: &SessionId,
        generation: Generation,
        stream_id: u32,
    ) -> Vec<Effect> {
        let Some(admission) = self.admissions.get(session_id) else {
            return Vec::new();
        };
        if admission.generation != generation || admission.state != AdmissionState::Active {
            return Vec::new();
        }
        let service = admission.service.clone();
        if !self.service_generation_live(&service, generation) {
            return Vec::new();
        }
        if !admission.is_authorized() {
            return self.close_admission(
                session_id,
                CloseReason::AuthorizationDenied,
                CloseEmission::Normal,
            );
        }
        if let Some(effects) = self.enforce_active_lease(now, session_id, generation) {
            return effects;
        }
        let Some(admission) = self.admissions.get_mut(session_id) else {
            return Vec::new();
        };
        if admission.streams.remove(&stream_id).is_none() {
            return Vec::new();
        }
        vec![Effect::CloseStream {
            session_id: session_id.clone(),
            generation,
            stream_id,
        }]
    }

    fn handle_authorization_decision(
        &mut self,
        now: Tick,
        session_id: SessionId,
        generation: Generation,
        challenge_id: Option<ChallengeId>,
        decision: AuthorizerDecision,
    ) -> Vec<Effect> {
        let mut capability_guard = GrantedCapabilityGuard::new(&decision);
        if let AuthorizerDecision::Granted(capability) = &decision
            && self.capability_is_stored_active(capability)
        {
            capability_guard.disarm();
        }
        let Some(admission) = self.admissions.get(&session_id) else {
            return Vec::new();
        };
        if admission.generation != generation {
            return Vec::new();
        }
        if admission.state == AdmissionState::Active {
            // Duplicate completion for an already-active admission: preserve the
            // stored live capability when the grant is the same capability.
            if let AuthorizerDecision::Granted(capability) = &decision
                && admission.is_authorized()
                && admission
                    .authorized_session()
                    .is_some_and(|stored| stored.is_same_capability(capability))
            {
                capability_guard.disarm();
            }
            return Vec::new();
        }
        if admission.state != AdmissionState::Authorizing {
            return Vec::new();
        }
        let service = admission.service.clone();
        let required_method = admission.required_method.clone();
        let pending_challenge = admission.challenge.clone();
        let authorizing_deadline = admission.authorizing_deadline;
        if !self.service_generation_live(&service, generation) {
            return Vec::new();
        }
        if authorizing_deadline.is_some_and(|deadline| now >= deadline) {
            let mut effects = self.close_admission(
                &session_id,
                CloseReason::AuthorizationTimeout,
                CloseEmission::Normal,
            );
            effects.extend(error_effect_detail(
                ErrorCode::AuthDenied,
                "pending authorization decision deadline elapsed",
            ));
            return effects;
        }
        match decision {
            AuthorizerDecision::Pending(handle) => {
                let replacing_totp_challenge = required_method == AuthorizationMethod::TotpV1
                    && pending_challenge.as_ref().is_some_and(|existing| {
                        challenge_id.as_ref() == Some(existing.challenge_id())
                    });
                if pending_challenge.is_some() && !replacing_totp_challenge {
                    return Vec::new();
                }
                if challenge_id.is_some() && !replacing_totp_challenge {
                    return Vec::new();
                }
                if handle.session_id() != &session_id || handle.generation() != generation {
                    return Vec::new();
                }
                if handle.deadline().is_zero() {
                    return Vec::new();
                }
                if let Some(admission) = self.admissions.get_mut(&session_id) {
                    if required_method != AuthorizationMethod::TotpV1 {
                        let deadline = admission
                            .authorizing_started_at
                            .unwrap_or(now)
                            .saturating_add(handle.deadline());
                        admission.authorizing_deadline = Some(
                            admission
                                .authorizing_deadline
                                .map_or(deadline, |existing| existing.min(deadline)),
                        );
                    }
                    admission.challenge = Some(handle);
                }
                Vec::new()
            }
            AuthorizerDecision::Granted(capability) => {
                if required_method == AuthorizationMethod::TotpV1 && pending_challenge.is_none() {
                    let mut effects = self.close_admission(
                        &session_id,
                        CloseReason::AuthorizationDenied,
                        CloseEmission::Normal,
                    );
                    effects.extend(error_effect_detail(
                        ErrorCode::AuthDenied,
                        "TOTP authorization grant is missing a bound challenge",
                    ));
                    return effects;
                }
                if let Some(handle) = &pending_challenge {
                    if challenge_id.as_ref() != Some(handle.challenge_id()) {
                        return Vec::new();
                    }
                } else if challenge_id.is_some() {
                    return Vec::new();
                }
                if !capability.permits_generation(&session_id, generation)
                    || capability.live_generation() != Some(generation)
                {
                    let mut effects = self.close_admission(
                        &session_id,
                        CloseReason::AuthorizationDenied,
                        CloseEmission::Normal,
                    );
                    effects.extend(error_effect_detail(
                        ErrorCode::AuthDenied,
                        "authorization capability is stale or invalid",
                    ));
                    return effects;
                }
                self.control_plane
                    .refresh(MonotonicMs::from_millis(now.as_millis()));
                if !self.control_plane.admissions_allowed() {
                    let mut effects = self.close_admission(
                        &session_id,
                        CloseReason::AuthorizationDenied,
                        CloseEmission::Normal,
                    );
                    effects.extend(error_effect_detail(
                        ErrorCode::TrustRequired,
                        "control plane unavailable; trust refresh required before admitting peers",
                    ));
                    return effects;
                }
                let (heartbeat, timeout) = match self.services.get(&service) {
                    Some(record) => (record.spec.heartbeat, record.spec.timeout),
                    None => return Vec::new(),
                };
                let lease_config = match LeaseConfig::new(heartbeat, timeout) {
                    Ok(config) => config,
                    Err(error) => {
                        let mut effects = self.close_admission(
                            &session_id,
                            CloseReason::NegotiationFailed,
                            CloseEmission::Normal,
                        );
                        effects.extend(error_effect(&error));
                        return effects;
                    }
                };
                let lease = Lease::activate(
                    session_id.clone(),
                    generation,
                    lease_config,
                    MonotonicMs::from_millis(now.as_millis()),
                );
                let peer_id = match self.admissions.get(&session_id) {
                    Some(admission) => admission.peer.device_id().clone(),
                    None => return Vec::new(),
                };
                if let Some(admission) = self.admissions.get_mut(&session_id) {
                    admission.state = AdmissionState::Active;
                    admission.authorization = Some(capability);
                    capability_guard.disarm();
                    admission.challenge = None;
                    admission.handshake_deadline = None;
                    admission.authorizing_started_at = None;
                    admission.authorizing_deadline = None;
                    admission.lease = Some(lease);
                    admission.last_activity = now;
                }
                self.sessions.insert(
                    session_id.clone(),
                    ActiveSession {
                        session_id: session_id.clone(),
                        generation,
                        service: service.clone(),
                        peer: peer_id.clone(),
                        opened_at: now,
                        last_activity: now,
                    },
                );
                vec![
                    Effect::SendReady {
                        session_id: session_id.clone(),
                        generation,
                        service,
                        peer: peer_id,
                        max_streams: MAX_STREAMS_PER_SESSION,
                        initial_receive_credit: INITIAL_RECEIVE_CREDIT_BYTES,
                    },
                    Effect::EnableStreams {
                        session_id,
                        generation,
                        max_streams: MAX_STREAMS_PER_SESSION,
                        initial_receive_credit: INITIAL_RECEIVE_CREDIT_BYTES,
                    },
                ]
            }
            AuthorizerDecision::Denied(code) => {
                if let Some(handle) = &pending_challenge {
                    if challenge_id.as_ref() != Some(handle.challenge_id()) {
                        return Vec::new();
                    }
                } else if challenge_id.is_some() {
                    return Vec::new();
                }
                let reason = if code.is_unsupported() {
                    CloseReason::AuthorizationUnsupported
                } else {
                    CloseReason::AuthorizationDenied
                };
                let error_code = if code.is_unsupported() {
                    ErrorCode::AuthUnsupported
                } else {
                    ErrorCode::AuthDenied
                };
                let mut effects = self.close_admission(&session_id, reason, CloseEmission::Normal);
                effects.extend(error_effect_detail(
                    error_code,
                    format!("session authorization denied: {}", code.as_str()),
                ));
                effects
            }
        }
    }

    fn handle_target_connect_result(
        &mut self,
        now: Tick,
        session_id: SessionId,
        generation: Generation,
        stream_id: u32,
        outcome: TargetConnectOutcome,
    ) -> Vec<Effect> {
        let Some(admission) = self.admissions.get(&session_id) else {
            return Vec::new();
        };
        if admission.generation != generation || admission.state != AdmissionState::Active {
            return Vec::new();
        }
        let service = admission.service.clone();
        if !self.service_generation_live(&service, generation) {
            return Vec::new();
        }
        if !admission.is_authorized() {
            return self.close_admission(
                &session_id,
                CloseReason::AuthorizationDenied,
                CloseEmission::Normal,
            );
        }
        let Some(info) = admission.stream(stream_id) else {
            return Vec::new();
        };
        if info.phase() != StreamPhase::Connecting {
            return Vec::new();
        }
        if let Some(effects) = self.enforce_active_lease(now, &session_id, generation) {
            return effects;
        }
        match outcome {
            TargetConnectOutcome::Connected => {
                if let Some(admission) = self.admissions.get_mut(&session_id)
                    && let Some(stream) = admission.streams.get_mut(&stream_id)
                {
                    stream.phase = StreamPhase::Open;
                }
                vec![Effect::StreamOpenOk {
                    session_id,
                    generation,
                    stream_id,
                    receive_credit: INITIAL_RECEIVE_CREDIT_BYTES,
                }]
            }
            TargetConnectOutcome::Failed(code) => {
                if let Some(admission) = self.admissions.get_mut(&session_id) {
                    admission.streams.remove(&stream_id);
                }
                vec![Effect::RejectStream {
                    session_id,
                    generation,
                    stream_id,
                    code,
                }]
            }
        }
    }

    fn handle_attempt_ticks(&mut self, now: Tick) -> Vec<Effect> {
        let mut effects = Vec::new();
        let attempt_ids: Vec<AttemptId> = self.attempts.keys().cloned().collect();
        for attempt_id in attempt_ids {
            let Some(snapshot) = self.attempts.get(&attempt_id).cloned() else {
                continue;
            };
            match &snapshot.phase {
                ConnectPhase::Discovering {
                    request_id,
                    deadline,
                    retry_used,
                    offers,
                } => {
                    if now < *deadline {
                        continue;
                    }
                    match offers.resolve(&snapshot.spec.name, snapshot.selected_device.as_ref()) {
                        DiscoveryResolution::Single(offer) => {
                            let reserve_request = match self.next_request_id() {
                                Ok(id) => id,
                                Err(error) => {
                                    self.attempts.remove(&attempt_id);
                                    effects.push(connect_failed_effect(
                                        &snapshot,
                                        request_id.clone(),
                                        error.code(),
                                        error_detail(&error),
                                        vec![offer.device_id().clone()],
                                    ));
                                    continue;
                                }
                            };
                            let reserve_deadline = reservation_deadline(
                                now,
                                &snapshot.spec,
                                snapshot.attempt_deadline,
                            );
                            if now >= reserve_deadline {
                                self.attempts.remove(&attempt_id);
                                effects.push(Effect::ConnectFailed {
                                    attempt_id,
                                    request_id: request_id.clone(),
                                    job_id: snapshot.job_id.clone(),
                                    service: snapshot.spec.name.clone(),
                                    code: ErrorCode::NoResponse,
                                    detail: "reservation reply deadline elapsed".to_owned(),
                                    device_ids: vec![offer.device_id().clone()],
                                });
                                continue;
                            }
                            if let Some(attempt) = self.attempts.get_mut(&attempt_id) {
                                attempt.request_id = reserve_request.clone();
                                attempt.selected_device = Some(offer.device_id().clone());
                                attempt.phase = ConnectPhase::Reserving {
                                    request_id: reserve_request.clone(),
                                    offer: offer.clone(),
                                    deadline: reserve_deadline,
                                };
                            }
                            effects.push(Effect::SendReserve {
                                attempt_id,
                                request_id: reserve_request,
                                job_id: snapshot.job_id.clone(),
                                service: snapshot.spec.name.clone(),
                                peer: offer.device_id().clone(),
                                generation: offer.generation(),
                                port: offer.port(),
                                mode: offer.mode(),
                                available: offer.available(),
                            });
                        }
                        DiscoveryResolution::Ambiguous { devices, .. } => {
                            self.attempts.remove(&attempt_id);
                            effects.push(Effect::ConnectFailed {
                                attempt_id,
                                request_id: request_id.clone(),
                                job_id: snapshot.job_id.clone(),
                                service: snapshot.spec.name.clone(),
                                code: ErrorCode::Ambiguous,
                                detail: format!(
                                    "multiple verified owners for {}: {}",
                                    snapshot.spec.name,
                                    format_device_ids(&devices)
                                ),
                                device_ids: devices,
                            });
                        }
                        DiscoveryResolution::Empty => {
                            if !*retry_used && now < snapshot.wait_deadline {
                                let fresh_request = match self.next_request_id() {
                                    Ok(id) => id,
                                    Err(error) => {
                                        self.attempts.remove(&attempt_id);
                                        effects.push(connect_failed_effect(
                                            &snapshot,
                                            request_id.clone(),
                                            error.code(),
                                            error_detail(&error),
                                            Vec::new(),
                                        ));
                                        continue;
                                    }
                                };
                                let deadline = now
                                    .saturating_add(snapshot.spec.discovery_timeout)
                                    .min(snapshot.attempt_deadline);
                                if let Some(attempt) = self.attempts.get_mut(&attempt_id) {
                                    attempt.request_id = fresh_request.clone();
                                    attempt.phase = ConnectPhase::Discovering {
                                        request_id: fresh_request.clone(),
                                        deadline,
                                        retry_used: true,
                                        offers: DiscoveryOffers::new(),
                                    };
                                }
                                effects.push(Effect::SendDiscover {
                                    attempt_id,
                                    request_id: fresh_request,
                                    job_id: snapshot.job_id.clone(),
                                    service: snapshot.spec.name.clone(),
                                    selected_device: snapshot.selected_device.clone(),
                                });
                            } else {
                                self.attempts.remove(&attempt_id);
                                effects.push(Effect::ConnectFailed {
                                    attempt_id,
                                    request_id: request_id.clone(),
                                    job_id: snapshot.job_id.clone(),
                                    service: snapshot.spec.name.clone(),
                                    code: ErrorCode::NoResponse,
                                    detail: "no live matching response".to_owned(),
                                    device_ids: Vec::new(),
                                });
                            }
                        }
                    }
                }
                ConnectPhase::WaitingBusy {
                    offer, retry_at, ..
                } => {
                    if now >= snapshot.wait_deadline {
                        self.attempts.remove(&attempt_id);
                        effects.push(Effect::ConnectFailed {
                            attempt_id,
                            request_id: snapshot.request_id.clone(),
                            job_id: snapshot.job_id.clone(),
                            service: snapshot.spec.name.clone(),
                            code: ErrorCode::Busy,
                            detail: "busy wait budget elapsed".to_owned(),
                            device_ids: vec![offer.device_id().clone()],
                        });
                    } else if now >= *retry_at {
                        let fresh_request = match self.next_request_id() {
                            Ok(id) => id,
                            Err(error) => {
                                self.attempts.remove(&attempt_id);
                                effects.push(connect_failed_effect(
                                    &snapshot,
                                    snapshot.request_id.clone(),
                                    error.code(),
                                    error_detail(&error),
                                    vec![offer.device_id().clone()],
                                ));
                                continue;
                            }
                        };
                        let reserve_deadline =
                            reservation_deadline(now, &snapshot.spec, snapshot.attempt_deadline);
                        if let Some(attempt) = self.attempts.get_mut(&attempt_id) {
                            attempt.request_id = fresh_request.clone();
                            attempt.phase = ConnectPhase::Reserving {
                                request_id: fresh_request.clone(),
                                offer: offer.clone(),
                                deadline: reserve_deadline,
                            };
                        }
                        effects.push(Effect::SendReserve {
                            attempt_id,
                            request_id: fresh_request,
                            job_id: snapshot.job_id.clone(),
                            service: snapshot.spec.name.clone(),
                            peer: offer.device_id().clone(),
                            generation: offer.generation(),
                            port: offer.port(),
                            mode: offer.mode(),
                            available: offer.available(),
                        });
                    }
                }
                ConnectPhase::Reserving {
                    request_id,
                    offer,
                    deadline,
                } => {
                    if now >= *deadline {
                        self.attempts.remove(&attempt_id);
                        effects.push(Effect::ConnectFailed {
                            attempt_id,
                            request_id: request_id.clone(),
                            job_id: snapshot.job_id.clone(),
                            service: snapshot.spec.name.clone(),
                            code: ErrorCode::NoResponse,
                            detail: "reservation reply deadline elapsed".to_owned(),
                            device_ids: vec![offer.device_id().clone()],
                        });
                    }
                }
            }
        }
        effects
    }

    fn close_admission(
        &mut self,
        session_id: &SessionId,
        reason: CloseReason,
        emission: CloseEmission,
    ) -> Vec<Effect> {
        let Some(mut admission) = self.admissions.remove(session_id) else {
            return Vec::new();
        };
        let was_active =
            admission.state == AdmissionState::Active || self.sessions.contains_key(session_id);
        let was_authorizing = admission.state == AdmissionState::Authorizing;
        let stream_ids: Vec<u32> = admission.streams.keys().copied().collect();
        let capacity_held = admission.capacity_held;
        if let Some(capability) = admission.authorization.as_ref() {
            capability.invalidate();
        }
        if let Some(lease) = admission.lease.as_mut() {
            lease.close(lease_close_reason(reason));
        }
        admission.capacity_held = false;
        if was_active {
            self.sessions.remove(session_id);
        }
        self.record_closed_admission(admission.session_id.clone(), reason);
        let peer = admission.peer.device_id().clone();
        let mut effects = Vec::new();
        match emission {
            CloseEmission::Teardown => effects.push(Effect::TeardownPeer {
                session_id: admission.session_id.clone(),
                generation: admission.generation,
                service: admission.service.clone(),
                peer: peer.clone(),
            }),
            CloseEmission::Normal if was_active => effects.push(Effect::CloseSession {
                session_id: admission.session_id.clone(),
                generation: admission.generation,
                service: admission.service.clone(),
                peer: peer.clone(),
                reason,
            }),
            CloseEmission::Normal => {}
        }
        for stream_id in stream_ids {
            effects.push(Effect::CloseStream {
                session_id: admission.session_id.clone(),
                generation: admission.generation,
                stream_id,
            });
        }
        if was_authorizing {
            effects.push(Effect::CancelAuthorization {
                session_id: admission.session_id.clone(),
                generation: admission.generation,
            });
        }
        effects.push(Effect::DisposeTransport {
            session_id: admission.session_id.clone(),
            generation: admission.generation,
            service: admission.service.clone(),
            peer: peer.clone(),
        });
        if capacity_held {
            effects.push(Effect::ReleaseSlot {
                service: admission.service,
                generation: admission.generation,
                session_id: admission.session_id,
                peer,
            });
        }
        effects
    }

    fn record_closed_admission(&mut self, session_id: SessionId, reason: CloseReason) {
        if self.closed_admissions.len() >= MAX_CLOSED_SESSION_RECORDS
            && !self.closed_admissions.contains_key(&session_id)
            && let Some(first) = self.closed_admissions.keys().next().cloned()
        {
            self.closed_admissions.remove(&first);
        }
        self.closed_admissions.insert(session_id, reason);
    }

    fn occupied_slots(&self, service: &ServiceName, generation: Generation) -> u16 {
        let mut occupied: u16 = 0;
        for admission in self.admissions.values() {
            if admission.service == *service && admission.generation == generation {
                occupied = occupied.saturating_add(1);
            }
        }
        occupied
    }

    fn service_generation_live(&self, service: &ServiceName, generation: Generation) -> bool {
        self.services
            .get(service)
            .is_some_and(|record| record.generation == generation)
    }

    fn capability_is_stored_active(&self, capability: &AuthorizedSession) -> bool {
        self.admissions.values().any(|admission| {
            admission.state == AdmissionState::Active
                && admission
                    .authorization
                    .as_ref()
                    .is_some_and(|stored| stored.is_same_capability(capability))
        })
    }

    fn next_ping_nonce(&mut self) -> Result<PingNonce, CoreError> {
        let next = self
            .next_nonce_seq
            .checked_add(1)
            .ok_or_else(|| CoreError::invalid_spec("PING nonce sequence overflow"))?;
        self.next_nonce_seq = next;
        let mut bytes = [0_u8; 16];
        bytes[0] = 0x50;
        bytes[8..].copy_from_slice(&next.to_be_bytes());
        Ok(PingNonce::from_bytes(bytes))
    }

    fn next_session_id(&mut self) -> Result<SessionId, CoreError> {
        let next = self
            .next_session_seq
            .checked_add(1)
            .ok_or_else(|| CoreError::invalid_spec("session identifier sequence overflow"))?;
        self.next_session_seq = next;
        Ok(encoded_session_id(self.session_id_prefix, next))
    }

    fn unknown_stop(&self, target: &StopTarget) -> Vec<Effect> {
        let detail = match target {
            StopTarget::Name(name) => format!("unknown service name: {name}"),
            StopTarget::Job(job_id) => format!("unknown job: {job_id}"),
        };
        error_effect_detail(ErrorCode::InvalidSpec, detail)
    }

    fn name_in_use(&self, name: &ServiceName) -> bool {
        self.services.contains_key(name)
            || self
                .attempts
                .values()
                .any(|attempt| attempt.service_name() == name)
    }

    fn next_job_id(&mut self) -> Result<JobId, CoreError> {
        let next = self
            .next_job_seq
            .checked_add(1)
            .ok_or_else(|| CoreError::invalid_spec("job identifier sequence overflow"))?;
        self.next_job_seq = next;
        JobId::new(&format!("job-{next}"))
    }

    fn next_attempt_id(&mut self) -> Result<AttemptId, CoreError> {
        let next = self
            .next_attempt_seq
            .checked_add(1)
            .ok_or_else(|| CoreError::invalid_spec("attempt identifier sequence overflow"))?;
        self.next_attempt_seq = next;
        Ok(encoded_attempt_id(next))
    }

    fn next_request_id(&mut self) -> Result<RequestId, CoreError> {
        let next = self
            .next_request_seq
            .checked_add(1)
            .ok_or_else(|| CoreError::invalid_spec("request identifier sequence overflow"))?;
        self.next_request_seq = next;
        Ok(RequestId::from_bytes(request_id_bytes(
            self.request_namespace,
            next,
        )))
    }
}

/// Invalidates a granted capability unless the reducer actually stored it.
struct GrantedCapabilityGuard {
    capability: Option<AuthorizedSession>,
}

impl GrantedCapabilityGuard {
    fn new(decision: &AuthorizerDecision) -> Self {
        Self {
            capability: match decision {
                AuthorizerDecision::Granted(capability) => Some(capability.clone()),
                _ => None,
            },
        }
    }

    fn disarm(&mut self) {
        self.capability = None;
    }
}

impl Drop for GrantedCapabilityGuard {
    fn drop(&mut self) {
        if let Some(capability) = self.capability.take() {
            capability.invalidate();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseEmission {
    Normal,
    Teardown,
}

enum LeaseTickAction {
    None,
    Close(CloseReason),
    PingDue,
}

enum PongAction {
    Accepted,
    Closed(CloseReason),
    Ignored,
}

fn reject_stream(
    session_id: &SessionId,
    generation: Generation,
    stream_id: u32,
    code: StreamError,
) -> Vec<Effect> {
    vec![Effect::RejectStream {
        session_id: session_id.clone(),
        generation,
        stream_id,
        code,
    }]
}

fn lease_close_reason(reason: CloseReason) -> LeaseCloseReason {
    match reason {
        CloseReason::ServiceStopped => LeaseCloseReason::ListenerStopped,
        CloseReason::PeerRevoked => LeaseCloseReason::RevokedTrust,
        CloseReason::TerminalFailure => LeaseCloseReason::TerminalFailure,
        CloseReason::LeaseExpired => LeaseCloseReason::LeaseExpired,
        CloseReason::ExplicitClose | CloseReason::Cancelled => LeaseCloseReason::PeerClosed,
        CloseReason::ControlGraceExpired => LeaseCloseReason::ControlGraceExpired,
        CloseReason::NegotiationFailed
        | CloseReason::HandshakeTimeout
        | CloseReason::AuthorizationTimeout
        | CloseReason::AuthorizationDenied
        | CloseReason::AuthorizationUnsupported
        | CloseReason::ProtocolViolation => LeaseCloseReason::AuthorizationInvalidated,
    }
}

fn close_reason_from_lease(reason: LeaseCloseReason) -> CloseReason {
    match reason {
        LeaseCloseReason::LeaseExpired => CloseReason::LeaseExpired,
        LeaseCloseReason::TerminalFailure => CloseReason::TerminalFailure,
        LeaseCloseReason::RevokedTrust => CloseReason::PeerRevoked,
        LeaseCloseReason::ControlGraceExpired => CloseReason::ControlGraceExpired,
        LeaseCloseReason::PeerClosed => CloseReason::ExplicitClose,
        LeaseCloseReason::ListenerStopped => CloseReason::ServiceStopped,
        LeaseCloseReason::AuthorizationInvalidated => CloseReason::AuthorizationDenied,
    }
}

fn namespace_mix(namespace: [u8; 16], domain: &[u8], generation: Option<u64>) -> [u8; 8] {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in namespace {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    for byte in domain {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if let Some(generation) = generation {
        for byte in generation.to_be_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    hash ^= hash >> 33;
    hash.to_be_bytes()
}

fn request_id_bytes(namespace: [u8; 16], sequence: u64) -> [u8; 16] {
    let high = namespace_mix(namespace, b"mxcat-request-id-v1-high", Some(sequence));
    let low = namespace_mix(namespace, b"mxcat-request-id-v1-low", Some(sequence));
    let mut bytes = [0_u8; 16];
    bytes[..8].copy_from_slice(&high);
    bytes[8..].copy_from_slice(&low);
    bytes
}

fn session_id_prefix(namespace: [u8; 16], initial_listener_generation: Option<u64>) -> [u8; 7] {
    let bytes = namespace_mix(
        namespace,
        b"mxcat-session-id-v1",
        initial_listener_generation,
    );
    [
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
    ]
}

fn encoded_session_id(prefix: [u8; 7], sequence: u64) -> SessionId {
    let mut bytes = [0_u8; 16];
    bytes[0] = 0x53;
    bytes[1..8].copy_from_slice(&prefix);
    bytes[8..].copy_from_slice(&sequence.to_be_bytes());
    SessionId::from_bytes(bytes)
}

fn encoded_attempt_id(sequence: u64) -> AttemptId {
    let mut bytes = [0_u8; 16];
    bytes[8..].copy_from_slice(&sequence.to_be_bytes());
    AttemptId::from_bytes(bytes)
}

fn reservation_deadline(now: Tick, spec: &ConnectSpec, attempt_deadline: Tick) -> Tick {
    now.saturating_add(spec.discovery_timeout)
        .min(attempt_deadline)
}

fn connect_failed_effect(
    attempt: &PendingAttempt,
    request_id: RequestId,
    code: ErrorCode,
    detail: impl Into<String>,
    device_ids: Vec<DeviceId>,
) -> Effect {
    Effect::ConnectFailed {
        attempt_id: attempt.attempt_id.clone(),
        request_id,
        job_id: attempt.job_id.clone(),
        service: attempt.spec.name.clone(),
        code,
        detail: detail.into(),
        device_ids,
    }
}

fn format_device_ids(devices: &[DeviceId]) -> String {
    devices
        .iter()
        .map(DeviceId::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn error_detail(error: &CoreError) -> String {
    match error.detail() {
        Some(detail) => detail.to_owned(),
        None => error.code_str().to_owned(),
    }
}

fn error_effect(error: &CoreError) -> Vec<Effect> {
    error_effect_detail(error.code(), error_detail(error))
}

fn error_effect_detail(code: ErrorCode, detail: impl Into<String>) -> Vec<Effect> {
    vec![Effect::Error {
        code,
        detail: detail.into(),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::BindSpec;

    fn connect_request(machine: &mut SessionMachine, service: &str) -> RequestId {
        let spec = ConnectSpec::new(
            ServiceName::new(service).expect("valid service name"),
            BindSpec::default(),
        )
        .expect("valid connect spec")
        .with_discovery_timeout(DurationMs::from_millis(1_000))
        .expect("positive timeout")
        .with_wait(DurationMs::from_millis(10_000))
        .expect("valid wait");
        let effects = machine.step(Tick::ZERO, Input::Command(Command::Connect(spec)));
        match effects.as_slice() {
            [Effect::StartConnect { request_id, .. }] => request_id.clone(),
            other => panic!("unexpected connect effects: {other:?}"),
        }
    }

    fn test_peer() -> VerifiedPeer {
        VerifiedPeer::trusted(
            DeviceId::new("PEER").expect("valid device"),
            "fp-peer".to_owned(),
        )
        .expect("trusted peer")
    }

    fn discovered_attempt(machine: &mut SessionMachine, peer: &VerifiedPeer) -> RequestId {
        let discover_request = connect_request(machine, "svc");
        let offer = DiscoveryOffer::new(
            ServiceName::new("svc").expect("valid service name"),
            discover_request,
            Generation::new(1).expect("nonzero generation"),
            peer.clone(),
            Port::new(8080).expect("valid port"),
            Mode::Exclusive,
            true,
        );
        let accepted = machine.step(
            Tick::from_millis(500),
            Input::Event(Event::DiscoveryOffer { offer }),
        );
        assert!(accepted.is_empty());
        let effects = machine.step(Tick::from_millis(1_000), Input::Timer(TimerTick::Tick));
        effects
            .iter()
            .find_map(|effect| match effect {
                Effect::SendReserve { request_id, .. } => Some(request_id.clone()),
                _ => None,
            })
            .expect("SendReserve effect")
    }

    #[test]
    fn request_id_overflow_fails_single_offer_discovery_once() {
        let mut machine = SessionMachine::new();
        let request_id = connect_request(&mut machine, "svc");
        let service = ServiceName::new("svc").expect("valid service name");
        let generation = Generation::new(1).expect("nonzero generation");
        let peer = test_peer();
        let offer = DiscoveryOffer::new(
            service,
            request_id,
            generation,
            peer,
            Port::new(8080).expect("valid port"),
            Mode::Exclusive,
            true,
        );
        let accepted = machine.step(
            Tick::from_millis(500),
            Input::Event(Event::DiscoveryOffer { offer }),
        );
        assert!(accepted.is_empty());
        machine.next_request_seq = u64::MAX;

        let effects = machine.step(Tick::from_millis(1_000), Input::Timer(TimerTick::Tick));
        assert!(matches!(
            effects.as_slice(),
            [Effect::ConnectFailed {
                code: ErrorCode::InvalidSpec,
                ..
            }]
        ));
        assert!(machine.attempts().is_empty());
        let repeated = machine.step(Tick::from_millis(2_000), Input::Timer(TimerTick::Tick));
        assert!(repeated.is_empty());
    }

    #[test]
    fn request_id_overflow_fails_empty_discovery_retry_once() {
        let mut machine = SessionMachine::new();
        let _ = connect_request(&mut machine, "svc");
        machine.next_request_seq = u64::MAX;

        let effects = machine.step(Tick::from_millis(1_000), Input::Timer(TimerTick::Tick));
        assert!(matches!(
            effects.as_slice(),
            [Effect::ConnectFailed {
                code: ErrorCode::InvalidSpec,
                ..
            }]
        ));
        assert!(machine.attempts().is_empty());
        let repeated = machine.step(Tick::from_millis(2_000), Input::Timer(TimerTick::Tick));
        assert!(repeated.is_empty());
    }

    #[test]
    fn request_id_overflow_fails_stale_instance_rediscovery_once() {
        let mut machine = SessionMachine::new();
        let peer = test_peer();
        let reserve_request = discovered_attempt(&mut machine, &peer);
        machine.next_request_seq = u64::MAX;

        let effects = machine.step(
            Tick::from_millis(1_100),
            Input::Event(Event::ReserveRefused {
                service: ServiceName::new("svc").expect("valid service name"),
                request_id: reserve_request,
                generation: Generation::new(2).expect("nonzero generation"),
                peer,
                reason: ReserveRefusal::StaleInstance,
                retry_after: None,
            }),
        );
        assert!(matches!(
            effects.as_slice(),
            [Effect::ConnectFailed {
                code: ErrorCode::InvalidSpec,
                ..
            }]
        ));
        assert!(machine.attempts().is_empty());
        let repeated = machine.step(Tick::from_millis(1_200), Input::Timer(TimerTick::Tick));
        assert!(repeated.is_empty());
    }

    #[test]
    fn request_id_overflow_fails_busy_wait_retry_once() {
        let mut machine = SessionMachine::new();
        let peer = test_peer();
        let reserve_request = discovered_attempt(&mut machine, &peer);
        let waiting = machine.step(
            Tick::from_millis(1_100),
            Input::Event(Event::ReserveRefused {
                service: ServiceName::new("svc").expect("valid service name"),
                request_id: reserve_request,
                generation: Generation::new(1).expect("nonzero generation"),
                peer,
                reason: ReserveRefusal::Busy,
                retry_after: None,
            }),
        );
        let retry_at = waiting
            .iter()
            .find_map(|effect| match effect {
                Effect::WaitBusy { retry_at, .. } => Some(*retry_at),
                _ => None,
            })
            .expect("WaitBusy effect");
        machine.next_request_seq = u64::MAX;

        let effects = machine.step(retry_at, Input::Timer(TimerTick::Tick));
        assert!(matches!(
            effects.as_slice(),
            [Effect::ConnectFailed {
                code: ErrorCode::InvalidSpec,
                ..
            }]
        ));
        assert!(machine.attempts().is_empty());
        let repeated = machine.step(retry_at, Input::Timer(TimerTick::Tick));
        assert!(repeated.is_empty());
    }
}
