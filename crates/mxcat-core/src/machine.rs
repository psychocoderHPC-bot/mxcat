// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Deterministic session reducer with injected time.
//!
//! [`SessionMachine`] is the single serialized reducer for a daemon. It owns
//! listener services, admitted sessions and connector wait jobs. Every method
//! is pure with respect to the injected [`Tick`]: there is no wall clock, no
//! I/O and no shared lock held across I/O. Real SDK, socket and ICE work runs
//! outside the reducer and returns its result as an [`Input`] tagged with the
//! original session identifier and listener generation; stale or mismatched
//! completions are dropped.
//!
//! The reducer mints no authorization capability itself. It builds a
//! [`VerifiedSessionContext`] only in the `Authorizing` phase and asks a
//! [`SessionAuthorizer`] (T4a) for a decision. A capability mints `READY`, and
//! every stream open rechecks the live capability and lease before a target
//! connect is requested.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::admission::{
    ADMISSION_LEASE_TIMEOUT, AdmissionPhase, AdmissionPolicy, MAX_STREAMS_PER_SESSION, StreamInfo,
    StreamLimits, TARGET_CONNECT_DEADLINE, connect_retry_delay,
};
use crate::auth::{
    Admission, AuthorizationMethod, AuthorizedSession, DenialCode, SessionAuthorizer,
};
use crate::lease::{
    ControlPlaneGate, ControlPlaneState, Lease, LeaseCloseReason, LeaseConfig, LeaseState,
    MonotonicMs, Ping, PingNonce, Pong,
};
use crate::model::{
    AttemptId, ChallengeId, ConnectSpec, DeviceId, DurationMs, Generation, JobId, ListenSpec,
    ServiceName, SessionId, VerifiedPeer, VerifiedSessionContext,
};

/// Injected monotonic timestamp for reducer steps.
pub type Tick = MonotonicMs;

/// A stream identifier is unique within one session and never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub u32);

/// Bound error code carried by a refused or aborted stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamErr {
    /// Refused by policy or target.
    Refused,
    /// Target connect did not complete in time.
    Timeout,
    /// Per-session stream limit reached.
    Limit,
    /// Protocol violation such as a premature or duplicate open.
    Protocol,
    /// Local I/O failure.
    LocalIo,
}

/// Non-fatal reason an inbound event was dropped without changing state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DropReason {
    /// No listener service with that name.
    UnknownService,
    /// No live session with that identifier.
    UnknownSession,
    /// Event or reservation targets a stale service generation.
    StaleGeneration,
    /// A listener already serves that name; names are unique.
    DuplicateListener,
    /// A live job already uses that identifier.
    DuplicateJob,
    /// Async completion carried a stale attempt token.
    StaleAttempt,
    /// A completion or discovery named a different owner than selected.
    MismatchedOwner,
    /// Capability is no longer live for the session and generation.
    CapabilityInvalid,
    /// Control plane currently refuses new admissions.
    ControlPlaneBlocked,
    /// Event arrived for a phase that cannot accept it.
    InvalidPhase,
}

/// Fatal reason a connector job cannot proceed; fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FatalKind {
    /// The selected device is unknown or untrusted.
    UnknownDevice,
    /// The listener advertised an unsupported authorization method.
    Unsupported,
    /// The listener daemon is incompatible with required features.
    IncompatibleDaemon,
    /// No permitted ICE path exists.
    NoIcePath,
}

/// Terminal reason a connector job finished without an active session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectFail {
    /// Wait budget elapsed while the owner stayed busy.
    BusyBudget,
    /// The user or a stop command cancelled the job.
    Cancelled,
    /// A fatal, fail-closed reason.
    Fatal(FatalKind),
}

/// Daemon command accepted by the reducer.
#[derive(Debug, Clone)]
pub enum Command {
    /// Start a listener service bound to a job.
    Listen {
        /// Owning job identifier for `Stop`.
        job: JobId,
        /// Validated listener specification.
        spec: ListenSpec,
    },
    /// Start a connector job bound to a service.
    Connect {
        /// Owning job identifier for `Stop`.
        job: JobId,
        /// Validated connector specification.
        spec: ConnectSpec,
    },
    /// Stop a listener or connector job and tear down all its sessions.
    Stop {
        /// Job to stop.
        job: JobId,
    },
    /// Revoke trust in a device, invalidating its sessions and capabilities.
    Revoke {
        /// Device whose approval is withdrawn.
        device: DeviceId,
    },
}

/// A serialized inbound capacity reservation for a listener service.
#[derive(Debug, Clone)]
pub struct Reservation {
    /// Client attempt identifier; replays of the same attempt are idempotent.
    pub attempt_id: AttemptId,
    /// Target service name.
    pub service: ServiceName,
    /// Service generation the client is reserving against.
    pub generation: Generation,
    /// Verified remote device identity for the reservation.
    pub device: DeviceId,
    /// Authorization method the grant must advertise.
    pub method: AuthorizationMethod,
}

/// External event fed into the reducer.
#[derive(Debug, Clone)]
pub enum Input {
    /// A daemon command.
    Command(Command),
    /// A serialized reservation request for a listener service.
    Reserve(Reservation),
    /// Async completion of WebRTC negotiation for a reserved session.
    NegotiationComplete {
        /// Reserved session identifier.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Whether negotiation succeeded.
        ok: bool,
    },
    /// Authenticated control channel with DTLS fingerprint bound.
    ControlConfirmed {
        /// Reserved session identifier.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Peer trust observed by the trusted adapter.
        peer: VerifiedPeer,
        /// Whether the DTLS fingerprint is bound to the channel.
        dtls_bound: bool,
    },
    /// Validated HELLO on the control channel.
    HelloValidated {
        /// Reserved session identifier.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Method selected in HELLO.
        method: AuthorizationMethod,
    },
    /// The outside policy resolved the outstanding challenge; re-run it now.
    AuthorizerDecision {
        /// Session the decision belongs to.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Challenge the decision answers.
        challenge_id: ChallengeId,
    },
    /// A transport event: a terminal ICE failure releases, a transient
    /// disruption only makes the session suspect.
    TransportFailure {
        /// Session affected.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Whether the transport failed terminally.
        terminal: bool,
    },
    /// Cancel or close one session.
    Cancel {
        /// Session to cancel.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
    },
    /// Periodic heartbeat sweep that issues PINGs for due leases.
    HeartbeatTick,
    /// A PONG control reply.
    Pong {
        /// Pong to process.
        pong: Pong,
    },
    /// Matrix sync failed; stop new admissions.
    SyncFailure,
    /// Matrix sync restored; trust must refresh before admissions.
    SyncRestored,
    /// Trust refresh completed after sync restoration.
    TrustRefreshed,
    /// Connector requests opening a TCP stream on an authorized session.
    StreamOpen {
        /// Authorized session identifier.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Unique stream identifier within the session.
        stream: StreamId,
    },
    /// Connector closes one stream cleanly.
    StreamClose {
        /// Session identifier.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Stream identifier.
        stream: StreamId,
    },
    /// One stream failed; the session lease is unaffected.
    StreamFailure {
        /// Session identifier.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Stream identifier.
        stream: StreamId,
    },
    /// Result of a requested target connect for one stream.
    TargetConnectResult {
        /// Session identifier.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Stream identifier.
        stream: StreamId,
        /// Whether the target connect succeeded.
        ok: bool,
    },
    /// A reserve attempt the owner answered as busy.
    AttemptBusy {
        /// Connector job.
        job: JobId,
        /// Attempt token.
        attempt: AttemptId,
    },
    /// A reserve attempt obtained a grant.
    AttemptGranted {
        /// Connector job.
        job: JobId,
        /// Attempt token.
        attempt: AttemptId,
        /// Session granted by the remote listener.
        session: SessionId,
        /// Remote generation.
        generation: Generation,
    },
    /// A reserve attempt failed fatally; fail closed.
    AttemptFailed {
        /// Connector job.
        job: JobId,
        /// Attempt token.
        attempt: AttemptId,
        /// Fatal reason.
        kind: FatalKind,
    },
    /// Discovery or an explicit selection bound an owner to a connector job.
    DiscoverOwner {
        /// Connector job.
        job: JobId,
        /// Selected owner device.
        owner: DeviceId,
    },
    /// Cancel a connector job (for example Ctrl+C).
    CancelJob {
        /// Job to cancel.
        job: JobId,
    },
    /// Advance injected time and run scheduled timers with no other input.
    Tick,
}

/// Observable action the outer runtime must carry out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Issue a grant for a freshly reserved session.
    Grant {
        /// Service name.
        service: ServiceName,
        /// Listener generation.
        generation: Generation,
        /// Minted session identifier.
        session: SessionId,
        /// Method advertised in the grant.
        method: AuthorizationMethod,
    },
    /// Replay an identical live grant idempotently.
    GrantReplayed {
        /// Service name.
        service: ServiceName,
        /// Session holding the live grant.
        session: SessionId,
    },
    /// Service is busy; return a bounded retry delay.
    Busy {
        /// Service name.
        service: ServiceName,
        /// Attempt that was refused.
        attempt: AttemptId,
        /// Suggested retry delay.
        retry_after: DurationMs,
    },
    /// Authorization denied; the session is being closed.
    Denied {
        /// Service name.
        service: ServiceName,
        /// Session closed.
        session: SessionId,
        /// Denial reason.
        code: DenialCode,
    },
    /// Ask the transport layer to begin WebRTC negotiation.
    Negotiate {
        /// Session to negotiate.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
    },
    /// A control-plane authorization decision is pending asynchronously.
    Authorize {
        /// Session under authorization.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Challenge identifier to answer.
        challenge: ChallengeId,
    },
    /// Cancel an outstanding authorization challenge.
    CancelAuthorization {
        /// Session whose authorization is cancelled.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
    },
    /// Send READY after the policy granted access.
    Ready {
        /// Session to mark ready.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
    },
    /// Release one held capacity slot, emitted exactly once per exit.
    ReleaseSlot {
        /// Service whose slot freed.
        service: ServiceName,
        /// Released session.
        session: SessionId,
    },
    /// Close a transport/session; capacity is freed via a separate release.
    CloseTransport {
        /// Session to close.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Close reason.
        reason: LeaseCloseReason,
    },
    /// Issue a heartbeat PING.
    Ping {
        /// PING to send.
        ping: Ping,
    },
    /// Recovered from suspect to active on a valid PONG.
    Recovered {
        /// Recovered session.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
    },
    /// Request a target connect for one stream with a bounded deadline.
    ConnectTarget {
        /// Session identifier.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Stream identifier.
        stream: StreamId,
        /// Absolute deadline for the target connect.
        deadline: Tick,
        /// Initial receive credit advertised in OPEN_OK.
        initial_credit: u32,
    },
    /// Target connect succeeded; the stream is open.
    StreamOpened {
        /// Session identifier.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Stream identifier.
        stream: StreamId,
    },
    /// A single stream is closed or refused; the lease is unaffected.
    CloseStream {
        /// Session identifier.
        session: SessionId,
        /// Listener generation.
        generation: Generation,
        /// Stream identifier.
        stream: StreamId,
        /// Bound error code.
        code: StreamErr,
    },
    /// Tear down every session for a stopped service.
    Teardown {
        /// Stopped service.
        service: ServiceName,
        /// Sessions closed.
        sessions: Vec<SessionId>,
    },
    /// A device was revoked and its capabilities invalidated.
    Revoked {
        /// Revoked device.
        device: DeviceId,
        /// Number of capabilities invalidated.
        invalidated: usize,
    },
    /// Dispatch a reserve attempt to a connector job's owner.
    ConnectAttempt {
        /// Connector job.
        job: JobId,
        /// Selected owner device.
        owner: DeviceId,
        /// Attempt token to attach.
        attempt: AttemptId,
        /// Scheduled dispatch time.
        at: Tick,
        /// Whether this is a busy retry rather than the first attempt.
        retry: bool,
    },
    /// A connector job obtained a session.
    ConnectSucceeded {
        /// Connector job.
        job: JobId,
        /// Granted session.
        session: SessionId,
        /// Remote generation.
        generation: Generation,
    },
    /// A connector job ended without a session.
    ConnectFailed {
        /// Connector job.
        job: JobId,
        /// Terminal reason.
        reason: ConnectFail,
    },
    /// A control-plane state change the runtime should observe.
    ControlPlane {
        /// New control-plane state.
        state: ControlPlaneState,
    },
    /// An inbound event was dropped; recorded for observability only.
    Dropped {
        /// Reason the event was dropped.
        reason: DropReason,
    },
}

#[derive(Debug, Clone)]
struct StreamState {
    open: bool,
}

#[derive(Debug)]
struct Session {
    service: ServiceName,
    generation: Generation,
    session_id: SessionId,
    device: DeviceId,
    method: AuthorizationMethod,
    phase: AdmissionPhase,
    handshake_deadline: Tick,
    control_confirmed: bool,
    dtls_bound: bool,
    peer: Option<VerifiedPeer>,
    capability: Option<AuthorizedSession>,
    pending_challenge: Option<ChallengeId>,
    pending_ctx: Option<VerifiedSessionContext>,
    pending_deadline: Option<DurationMs>,
    authorizing_at: Option<Tick>,
    lease: Option<Lease>,
    streams: BTreeMap<StreamId, StreamState>,
}

#[derive(Debug)]
struct Service {
    name: ServiceName,
    job: JobId,
    generation: Generation,
    policy: AdmissionPolicy,
    lease_config: LeaseConfig,
    ledger: crate::admission::CapacityLedger,
    sessions: BTreeMap<SessionId, Session>,
    attempts: BTreeMap<AttemptId, SessionId>,
}

/// Lifecycle state of a connector wait job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectState {
    /// Awaiting an owner from discovery or an explicit selection.
    Discovering,
    /// A reserve attempt is outstanding with the selected owner.
    Awaiting,
    /// The owner answered busy; a bounded retry is scheduled.
    Waiting,
    /// Finished, with or without a session.
    Done,
}

#[derive(Debug)]
struct ConnectJob {
    owner: Option<DeviceId>,
    fixed_owner: bool,
    wait: DurationMs,
    state: ConnectState,
    budget_deadline: Option<Tick>,
    next_attempt_at: Option<Tick>,
    attempts: u32,
}

#[derive(Debug, Clone)]
enum JobTarget {
    Service(ServiceName),
    Connect,
}

/// Serialized deterministic session reducer.
///
/// The listener authorizer is shared behind an `Arc<Mutex<..>>` so an
/// asynchronous policy layer (for example a fake pending authorizer in tests)
/// can be driven between reducer steps. The mutex is only held across the pure
/// `begin`/`cancel` policy call and never across I/O, so the reducer stays
/// deterministic.
pub struct SessionMachine<A: SessionAuthorizer> {
    authorizer: Arc<Mutex<A>>,
    control: ControlPlaneGate,
    services: BTreeMap<ServiceName, Service>,
    session_service: BTreeMap<SessionId, ServiceName>,
    jobs: BTreeMap<JobId, ConnectJob>,
    job_index: BTreeMap<JobId, JobTarget>,
    revoked: BTreeSet<DeviceId>,
    lease_timeout: DurationMs,
    next_generation: u64,
    next_session: u64,
    next_ping: u64,
    next_attempt: u64,
}

fn dropped(reason: DropReason) -> Vec<Effect> {
    vec![Effect::Dropped { reason }]
}

impl<A: SessionAuthorizer> SessionMachine<A> {
    /// Create a reducer backed by the supplied listener authorizer.
    pub fn new(authorizer: A) -> Self {
        Self::shared(Arc::new(Mutex::new(authorizer)))
    }

    /// Create a reducer sharing an authorizer handle with the caller so an
    /// asynchronous policy can be driven between steps.
    pub fn shared(authorizer: Arc<Mutex<A>>) -> Self {
        Self {
            authorizer,
            control: ControlPlaneGate::new(),
            services: BTreeMap::new(),
            session_service: BTreeMap::new(),
            jobs: BTreeMap::new(),
            job_index: BTreeMap::new(),
            revoked: BTreeSet::new(),
            lease_timeout: ADMISSION_LEASE_TIMEOUT,
            next_generation: 1,
            next_session: 1,
            next_ping: 1,
            next_attempt: 1,
        }
    }

    /// Shared handle to the listener authorizer.
    pub fn authorizer(&self) -> Arc<Mutex<A>> {
        Arc::clone(&self.authorizer)
    }

    /// Lock the authorizer, recovering from a poisoned lock so a policy panic
    /// never corrupts reducer progress.
    fn authorizer_guard(&self) -> MutexGuard<'_, A> {
        match self.authorizer.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Ask the policy layer to evaluate a session context.
    fn authorize_begin(&self, context: VerifiedSessionContext) -> Admission {
        self.authorizer_guard().begin(context)
    }

    /// Cancel and release a session's authorization record.
    fn authorize_cancel(&self, session: SessionId) {
        self.authorizer_guard().cancel(session);
    }

    /// Borrow the control-plane gate.
    pub const fn control(&self) -> &ControlPlaneGate {
        &self.control
    }

    /// Override the default lease timeout used for new authorizations.
    pub const fn with_lease_timeout(mut self, timeout: DurationMs) -> Self {
        self.lease_timeout = timeout;
        self
    }

    /// Whether new sessions may be admitted right now.
    pub fn admissions_allowed(&self) -> bool {
        self.control.admissions_allowed()
    }

    /// Whether a live listener serves `name`.
    pub fn service_exists(&self, name: &ServiceName) -> bool {
        self.services.contains_key(name)
    }

    /// Generation of a live listener service.
    pub fn service_generation(&self, name: &ServiceName) -> Option<Generation> {
        self.services.get(name).map(|s| s.generation)
    }

    /// Slots used and total capacity for a listener service.
    pub fn service_capacity(&self, name: &ServiceName) -> Option<(u16, u16)> {
        self.services
            .get(name)
            .map(|s| (s.ledger.used(), s.ledger.capacity()))
    }

    /// Number of sessions counting toward a service's capacity.
    pub fn service_used(&self, name: &ServiceName) -> u16 {
        self.services
            .get(name)
            .map(|s| s.ledger.used())
            .unwrap_or_default()
    }

    /// Admission phase of a live session.
    pub fn session_phase(&self, session: &SessionId) -> Option<AdmissionPhase> {
        self.lookup(session).map(|s| s.phase)
    }

    /// Device bound to a live session.
    pub fn session_device(&self, session: &SessionId) -> Option<DeviceId> {
        self.lookup(session).map(|s| s.device.clone())
    }

    /// Authorization method the grant advertised for a live session.
    pub fn session_method(&self, session: &SessionId) -> Option<AuthorizationMethod> {
        self.lookup(session).map(|s| s.method.clone())
    }

    /// Lease state of a live session, if it has an active lease.
    pub fn lease_state(&self, session: &SessionId) -> Option<LeaseState> {
        self.lookup(session)
            .and_then(|s| s.lease.as_ref().map(Lease::state))
    }

    /// Open stream count for a session.
    pub fn open_stream_count(&self, session: &SessionId) -> usize {
        self.lookup(session)
            .map(|s| s.streams.values().filter(|st| st.open).count())
            .unwrap_or_default()
    }

    /// Total stream slots (opening plus open) for a session.
    pub fn stream_slots(&self, session: &SessionId) -> usize {
        self.lookup(session)
            .map(|s| s.streams.len())
            .unwrap_or_default()
    }

    /// Stream accounting for a live session.
    pub fn stream_info(&self, session: &SessionId) -> Option<StreamInfo> {
        self.lookup(session)
            .map(|s| StreamInfo::from_open(s.streams.len()))
    }

    /// Built-in stream limits for accounting hooks.
    pub const fn stream_limits(&self) -> StreamLimits {
        StreamLimits::DEFAULT
    }

    /// Owner bound to a connector job.
    pub fn connect_owner(&self, job: &JobId) -> Option<DeviceId> {
        self.jobs.get(job).and_then(|j| j.owner.clone())
    }

    /// State of a connector job.
    pub fn connect_state(&self, job: &JobId) -> Option<ConnectState> {
        self.jobs.get(job).map(|j| j.state)
    }

    /// Number of reserve attempts dispatched for a connector job.
    pub fn connect_attempts(&self, job: &JobId) -> u32 {
        self.jobs.get(job).map(|j| j.attempts).unwrap_or_default()
    }

    /// Live session count across all services.
    pub fn live_session_count(&self) -> usize {
        self.session_service.len()
    }

    /// Drive the reducer with one event at injected time `now`.
    pub fn step(&mut self, now: Tick, event: Input) -> Vec<Effect> {
        let mut effects = self.sweep(now);
        match event {
            Input::Command(cmd) => effects.extend(self.on_command(cmd, now)),
            Input::Reserve(reservation) => effects.extend(self.on_reserve(reservation, now)),
            Input::NegotiationComplete {
                session,
                generation,
                ok,
            } => effects.extend(self.on_negotiation(session, generation, ok)),
            Input::ControlConfirmed {
                session,
                generation,
                peer,
                dtls_bound,
            } => effects.extend(self.on_control(session, generation, peer, dtls_bound)),
            Input::HelloValidated {
                session,
                generation,
                method,
            } => effects.extend(self.on_hello(session, generation, method, now)),
            Input::AuthorizerDecision {
                session,
                generation,
                challenge_id,
            } => {
                effects.extend(self.on_authorizer_decision(session, generation, challenge_id, now))
            }
            Input::TransportFailure {
                session,
                generation,
                terminal,
            } => effects.extend(self.on_transport(session, generation, terminal, now)),
            Input::Cancel {
                session,
                generation,
            } => effects.extend(self.on_cancel(session, generation)),
            Input::HeartbeatTick => effects.extend(self.on_heartbeat(now)),
            Input::Pong { pong } => effects.extend(self.on_pong(now, &pong)),
            Input::SyncFailure => effects.extend(self.on_sync(now, GateEvent::Failure)),
            Input::SyncRestored => effects.extend(self.on_sync(now, GateEvent::Restored)),
            Input::TrustRefreshed => effects.extend(self.on_sync(now, GateEvent::Refreshed)),
            Input::StreamOpen {
                session,
                generation,
                stream,
            } => effects.extend(self.on_stream_open(now, session, generation, stream)),
            Input::StreamClose {
                session,
                generation,
                stream,
            } => effects.extend(self.on_stream_close(
                session,
                generation,
                stream,
                StreamErr::Refused,
            )),
            Input::StreamFailure {
                session,
                generation,
                stream,
            } => effects.extend(self.on_stream_close(
                session,
                generation,
                stream,
                StreamErr::LocalIo,
            )),
            Input::TargetConnectResult {
                session,
                generation,
                stream,
                ok,
            } => effects.extend(self.on_target_result(session, generation, stream, ok)),
            Input::AttemptBusy { job, attempt } => {
                effects.extend(self.on_attempt_busy(job, attempt))
            }
            Input::AttemptGranted {
                job,
                attempt,
                session,
                generation,
            } => effects.extend(self.on_attempt_granted(job, attempt, session, generation)),
            Input::AttemptFailed { job, attempt, kind } => {
                effects.extend(self.on_attempt_failed(job, attempt, kind))
            }
            Input::DiscoverOwner { job, owner } => {
                effects.extend(self.on_discover_owner(job, owner, now))
            }
            Input::CancelJob { job } => effects.extend(self.on_cancel_job(job)),
            Input::Tick => {}
        }
        effects
    }

    fn lookup(&self, session: &SessionId) -> Option<&Session> {
        let name = self.session_service.get(session)?;
        self.services.get(name)?.sessions.get(session)
    }

    fn lookup_mut(&mut self, session: &SessionId) -> Option<&mut Session> {
        let name = self.session_service.get(session).cloned()?;
        self.services.get_mut(&name)?.sessions.get_mut(session)
    }

    fn check_session(
        &self,
        session: &SessionId,
        generation: Generation,
    ) -> Result<ServiceName, DropReason> {
        match self.lookup(session) {
            Some(s) if s.generation == generation => {
                let live_gen = self
                    .services
                    .get(&s.service)
                    .is_some_and(|sv| sv.generation == generation);
                if live_gen {
                    Ok(s.service.clone())
                } else {
                    Err(DropReason::StaleGeneration)
                }
            }
            Some(_) => Err(DropReason::StaleGeneration),
            None => Err(DropReason::UnknownSession),
        }
    }

    fn mint_session(&mut self) -> SessionId {
        let counter = self.next_session;
        self.next_session = self.next_session.wrapping_add(1);
        let mut bytes = [0_u8; 16];
        bytes[8..].copy_from_slice(&counter.to_be_bytes());
        SessionId::from_bytes(bytes)
    }

    fn next_generation(&mut self) -> Generation {
        let value = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);
        Generation::new(value).expect("generation counter starts nonzero and only increments")
    }

    fn next_nonce(&mut self) -> PingNonce {
        let counter = self.next_ping;
        self.next_ping = self.next_ping.wrapping_add(1);
        let mut bytes = [0_u8; 16];
        bytes[8..].copy_from_slice(&counter.to_be_bytes());
        PingNonce::from_bytes(bytes)
    }

    fn mint_attempt(&mut self) -> AttemptId {
        let counter = self.next_attempt;
        self.next_attempt = self.next_attempt.wrapping_add(1);
        let mut bytes = [0_u8; 16];
        bytes[8..].copy_from_slice(&counter.to_be_bytes());
        AttemptId::from_bytes(bytes)
    }
}

// ---- close and capacity helpers -----------------------------------------

impl<A: SessionAuthorizer> SessionMachine<A> {
    fn close_session(
        &mut self,
        service: &ServiceName,
        session: &SessionId,
        reason: LeaseCloseReason,
        effects: &mut Vec<Effect>,
    ) {
        let removed = if let Some(service) = self.services.get_mut(service) {
            service.sessions.remove(session)
        } else {
            None
        };
        let Some(removed) = removed else {
            return;
        };
        if let Some(capability) = &removed.capability {
            capability.invalidate();
        }
        if removed.pending_challenge.is_some() {
            effects.push(Effect::CancelAuthorization {
                session: session.clone(),
                generation: removed.generation,
            });
        }
        self.authorize_cancel(session.clone());
        effects.push(Effect::CloseTransport {
            session: session.clone(),
            generation: removed.generation,
            reason,
        });
        let freed = if let Some(service) = self.services.get_mut(service) {
            service.attempts.retain(|_, held| held != session);
            service.ledger.release(session)
        } else {
            false
        };
        self.session_service.remove(session);
        if freed {
            effects.push(Effect::ReleaseSlot {
                service: service.clone(),
                session: session.clone(),
            });
        }
    }

    fn close_all(
        &mut self,
        service: &ServiceName,
        reason: LeaseCloseReason,
        effects: &mut Vec<Effect>,
    ) {
        let ids: Vec<SessionId> = if let Some(service) = self.services.get(service) {
            service.sessions.keys().cloned().collect()
        } else {
            return;
        };
        for id in &ids {
            self.close_session(service, id, reason, effects);
        }
    }

    fn stop_service(&mut self, service: &ServiceName, effects: &mut Vec<Effect>) {
        if !self.services.contains_key(service) {
            effects.push(Effect::Dropped {
                reason: DropReason::UnknownService,
            });
            return;
        }
        let ids: Vec<SessionId> = self
            .services
            .get(service)
            .map(|s| s.sessions.keys().cloned().collect())
            .unwrap_or_default();
        self.close_all(service, LeaseCloseReason::ListenerStopped, effects);
        if let Some(stopped) = self.services.remove(service) {
            self.job_index.remove(&stopped.job);
        }
        effects.push(Effect::Teardown {
            service: service.clone(),
            sessions: ids,
        });
    }
}

// ---- timer sweep ---------------------------------------------------------

#[derive(Clone, Copy)]
enum GateEvent {
    Failure,
    Restored,
    Refreshed,
}

impl<A: SessionAuthorizer> SessionMachine<A> {
    fn sweep(&mut self, now: Tick) -> Vec<Effect> {
        let mut effects = Vec::new();
        let control_state = self.control.refresh(now);
        if matches!(control_state, ControlPlaneState::GraceExpired) {
            let services: Vec<ServiceName> = self.services.keys().cloned().collect();
            for service in services {
                self.close_all(
                    &service,
                    LeaseCloseReason::ControlGraceExpired,
                    &mut effects,
                );
            }
            effects.push(Effect::ControlPlane {
                state: control_state,
            });
        }
        // Handshake and pending-decision deadlines.
        let sessions: Vec<(ServiceName, SessionId, AdmissionPhase, Tick, Option<Tick>)> = {
            let mut out = Vec::new();
            for service in self.services.values() {
                for session in service.sessions.values() {
                    out.push((
                        service.name.clone(),
                        session.session_id.clone(),
                        session.phase,
                        session.handshake_deadline,
                        session.authorizing_at,
                    ));
                }
            }
            out
        };
        for (service, session_id, phase, handshake_deadline, authorizing_at) in sessions {
            let expired = match phase {
                AdmissionPhase::Reserved | AdmissionPhase::Negotiating => now >= handshake_deadline,
                AdmissionPhase::Authorizing => {
                    self.pending_expired(&session_id, now, authorizing_at)
                }
                _ => false,
            };
            if expired {
                let reason = if phase == AdmissionPhase::Authorizing {
                    LeaseCloseReason::AuthorizationInvalidated
                } else {
                    LeaseCloseReason::TerminalFailure
                };
                if phase == AdmissionPhase::Authorizing {
                    effects.push(Effect::Denied {
                        service: service.clone(),
                        session: session_id.clone(),
                        code: DenialCode::ChallengeExpired,
                    });
                }
                self.close_session(&service, &session_id, reason, &mut effects);
            }
        }
        // Lease health for active and suspect sessions.
        let lease_check: Vec<(ServiceName, SessionId)> = {
            let mut out = Vec::new();
            for service in self.services.values() {
                for session in service.sessions.values() {
                    if session.lease.is_some() {
                        out.push((service.name.clone(), session.session_id.clone()));
                    }
                }
            }
            out
        };
        for (service, session_id) in lease_check {
            let (new_state, closed_reason) = {
                let Some(s) = self.lookup_mut(&session_id) else {
                    continue;
                };
                let Some(lease) = s.lease.as_mut() else {
                    continue;
                };
                let poll = lease.poll(now);
                if poll.state == LeaseState::Suspect && s.phase == AdmissionPhase::Active {
                    s.phase = AdmissionPhase::Suspect;
                }
                if poll.state == LeaseState::Closed {
                    (
                        true,
                        lease
                            .close_reason()
                            .unwrap_or(LeaseCloseReason::LeaseExpired),
                    )
                } else {
                    (false, LeaseCloseReason::LeaseExpired)
                }
            };
            if new_state {
                self.close_session(&service, &session_id, closed_reason, &mut effects);
            }
        }
        // Connector wait scheduling: retry on the 5 s cadence until the busy
        // wait budget elapses, always against the same selected owner.
        let jobs: Vec<JobId> = self.jobs.keys().cloned().collect();
        for job in jobs {
            let action = {
                let Some(conn) = self.jobs.get(&job) else {
                    continue;
                };
                if !matches!(conn.state, ConnectState::Awaiting | ConnectState::Waiting)
                    || conn.wait.is_zero()
                {
                    continue;
                }
                if conn.budget_deadline.is_some_and(|deadline| now >= deadline) {
                    Some(ConnectFail::BusyBudget)
                } else if conn.next_attempt_at.is_some_and(|at| now >= at) {
                    Some(ConnectFail::Cancelled) // sentinel: a retry is due
                } else {
                    None
                }
            };
            match action {
                Some(ConnectFail::BusyBudget) => {
                    self.finish_connect(&job, ConnectFail::BusyBudget, &mut effects);
                }
                Some(ConnectFail::Cancelled) => {
                    let owner = self.jobs.get(&job).and_then(|c| c.owner.clone());
                    let Some(owner) = owner else { continue };
                    if let Some(attempt) = self.dispatch_connect(&job, now) {
                        effects.push(Effect::ConnectAttempt {
                            job: job.clone(),
                            owner,
                            attempt,
                            at: now,
                            retry: true,
                        });
                    }
                }
                Some(ConnectFail::Fatal(_)) | None => {}
            }
        }
        effects
    }

    fn pending_expired(
        &self,
        session: &SessionId,
        now: Tick,
        authorizing_at: Option<Tick>,
    ) -> bool {
        let Some(start) = authorizing_at else {
            return false;
        };
        let Some(deadline) = self.lookup(session).and_then(|s| s.pending_deadline) else {
            return false;
        };
        now >= start.saturating_add(deadline)
    }
}

// ---- command and reservation handlers ------------------------------------

impl<A: SessionAuthorizer> SessionMachine<A> {
    fn on_command(&mut self, command: Command, now: Tick) -> Vec<Effect> {
        match command {
            Command::Listen { job, spec } => self.on_listen(job, spec),
            Command::Connect { job, spec } => self.on_connect(job, spec, now),
            Command::Stop { job } => self.on_stop(job),
            Command::Revoke { device } => self.on_revoke(&device),
        }
    }

    fn on_listen(&mut self, job: JobId, spec: ListenSpec) -> Vec<Effect> {
        if self.services.contains_key(&spec.name) {
            return dropped(DropReason::DuplicateListener);
        }
        if self.job_index.contains_key(&job) {
            return dropped(DropReason::DuplicateJob);
        }
        let generation = self.next_generation();
        let policy = AdmissionPolicy::new(spec.mode, spec.handshake_timeout);
        let lease_config = LeaseConfig::new(spec.heartbeat, spec.timeout).unwrap_or_default();
        let ledger = crate::admission::CapacityLedger::new(spec.mode.max_clients(), generation);
        let service = Service {
            name: spec.name.clone(),
            job: job.clone(),
            generation,
            policy,
            lease_config,
            ledger,
            sessions: BTreeMap::new(),
            attempts: BTreeMap::new(),
        };
        let name = service.name.clone();
        self.services.insert(name.clone(), service);
        self.job_index.insert(job, JobTarget::Service(name));
        Vec::new()
    }

    fn on_connect(&mut self, job: JobId, spec: ConnectSpec, now: Tick) -> Vec<Effect> {
        if self.jobs.contains_key(&job) || self.job_index.contains_key(&job) {
            return dropped(DropReason::DuplicateJob);
        }
        let owner = spec.peer.clone();
        let fixed_owner = owner.is_some();
        let budget_deadline = Some(now.saturating_add(spec.wait));
        let conn = ConnectJob {
            owner: owner.clone(),
            fixed_owner,
            wait: spec.wait,
            state: ConnectState::Discovering,
            budget_deadline,
            next_attempt_at: None,
            attempts: 0,
        };
        self.jobs.insert(job.clone(), conn);
        self.job_index.insert(job.clone(), JobTarget::Connect);
        let Some(owner) = owner else {
            return Vec::new();
        };
        let Some(attempt) = self.dispatch_connect(&job, now) else {
            return Vec::new();
        };
        vec![Effect::ConnectAttempt {
            job,
            owner,
            attempt,
            at: now,
            retry: false,
        }]
    }

    fn dispatch_connect(&mut self, job: &JobId, at: Tick) -> Option<AttemptId> {
        let attempts = self.jobs.get(job)?.attempts + 1;
        let attempt = self.mint_attempt();
        let conn = self.jobs.get_mut(job)?;
        conn.attempts = attempts;
        conn.state = ConnectState::Awaiting;
        if conn.wait.is_zero() {
            conn.next_attempt_at = None;
        } else {
            conn.next_attempt_at = Some(at.saturating_add(connect_retry_delay(attempts)));
        }
        Some(attempt)
    }

    fn on_stop(&mut self, job: JobId) -> Vec<Effect> {
        let Some(target) = self.job_index.get(&job).cloned() else {
            return dropped(DropReason::UnknownService);
        };
        match target {
            JobTarget::Service(service) => {
                let mut effects = Vec::new();
                self.stop_service(&service, &mut effects);
                effects
            }
            JobTarget::Connect => {
                let mut effects = Vec::new();
                self.finish_connect(&job, ConnectFail::Cancelled, &mut effects);
                effects
            }
        }
    }

    fn on_revoke(&mut self, device: &DeviceId) -> Vec<Effect> {
        // Record the revocation first so a concurrent reserve re-evaluation
        // cannot re-admit the device, then tear down its live sessions. Closing
        // each session invalidates the stored capability and frees capacity.
        self.revoked.insert(device.clone());
        let mut targets: Vec<(ServiceName, SessionId)> = Vec::new();
        for service in self.services.values() {
            for session in service.sessions.values() {
                if session.device == *device {
                    targets.push((service.name.clone(), session.session_id.clone()));
                }
            }
        }
        let mut effects = Vec::new();
        for (service, session) in targets {
            self.close_session(
                &service,
                &session,
                LeaseCloseReason::RevokedTrust,
                &mut effects,
            );
        }
        let invalidated = effects
            .iter()
            .filter(|effect| matches!(effect, Effect::CloseTransport { .. }))
            .count();
        effects.push(Effect::Revoked {
            device: device.clone(),
            invalidated,
        });
        effects
    }

    fn on_reserve(&mut self, reservation: Reservation, now: Tick) -> Vec<Effect> {
        if !self.control.admissions_allowed() {
            return dropped(DropReason::ControlPlaneBlocked);
        }
        if self.revoked.contains(&reservation.device) {
            return dropped(DropReason::CapabilityInvalid);
        }
        let Some(service) = self.services.get(&reservation.service) else {
            return dropped(DropReason::UnknownService);
        };
        if service.generation != reservation.generation {
            return dropped(DropReason::StaleGeneration);
        }
        let decision = if let Some(existing) = service.attempts.get(&reservation.attempt_id) {
            if service.sessions.contains_key(existing) {
                AdmitDecision::Replay(existing.clone())
            } else {
                AdmitDecision::Evaluate
            }
        } else if service.ledger.has_capacity() {
            AdmitDecision::Evaluate
        } else {
            AdmitDecision::Busy
        };
        match decision {
            AdmitDecision::Replay(session) => vec![Effect::GrantReplayed {
                service: reservation.service.clone(),
                session,
            }],
            AdmitDecision::Busy => vec![Effect::Busy {
                service: reservation.service.clone(),
                attempt: reservation.attempt_id.clone(),
                retry_after: crate::admission::CONNECT_RETRY_INTERVAL,
            }],
            AdmitDecision::Evaluate => self.issue_grant(reservation, now),
        }
    }

    fn issue_grant(&mut self, reservation: Reservation, _now: Tick) -> Vec<Effect> {
        let Some(service) = self.services.get(&reservation.service) else {
            return dropped(DropReason::UnknownService);
        };
        let handshake = service.policy.handshake_deadline();
        let lease_timeout = service.lease_config.timeout();
        let session_id = self.mint_session();
        let handshake_deadline = _now.saturating_add(handshake);
        let session = Session {
            service: reservation.service.clone(),
            generation: reservation.generation,
            session_id: session_id.clone(),
            device: reservation.device.clone(),
            method: reservation.method.clone(),
            phase: AdmissionPhase::Reserved,
            handshake_deadline,
            control_confirmed: false,
            dtls_bound: false,
            peer: None,
            capability: None,
            pending_challenge: None,
            pending_ctx: None,
            pending_deadline: None,
            authorizing_at: None,
            lease: None,
            streams: BTreeMap::new(),
        };
        {
            let service = self
                .services
                .get_mut(&reservation.service)
                .expect("service checked above");
            service.ledger.claim(&session_id);
            service
                .attempts
                .insert(reservation.attempt_id.clone(), session_id.clone());
            service.sessions.insert(session_id.clone(), session);
        }
        self.lease_timeout = std::cmp::max(self.lease_timeout, lease_timeout);
        self.session_service
            .insert(session_id.clone(), reservation.service.clone());
        vec![
            Effect::Grant {
                service: reservation.service.clone(),
                generation: reservation.generation,
                session: session_id.clone(),
                method: reservation.method,
            },
            Effect::Negotiate {
                session: session_id,
                generation: reservation.generation,
            },
        ]
    }
}

#[derive(Debug)]
enum AdmitDecision {
    Replay(SessionId),
    Evaluate,
    Busy,
}

// ---- negotiation, control, hello, authorizer -----------------------------

impl<A: SessionAuthorizer> SessionMachine<A> {
    fn on_negotiation(
        &mut self,
        session: SessionId,
        generation: Generation,
        ok: bool,
    ) -> Vec<Effect> {
        let service = match self.check_session(&session, generation) {
            Ok(service) => service,
            Err(reason) => return dropped(reason),
        };
        let phase = match self.session_phase(&session) {
            Some(phase) => phase,
            None => return dropped(DropReason::UnknownSession),
        };
        if phase != AdmissionPhase::Reserved {
            return dropped(DropReason::InvalidPhase);
        }
        if !ok {
            let mut effects = Vec::new();
            self.close_session(
                &service,
                &session,
                LeaseCloseReason::TerminalFailure,
                &mut effects,
            );
            return effects;
        }
        if let Some(s) = self.lookup_mut(&session) {
            s.phase = AdmissionPhase::Negotiating;
        }
        Vec::new()
    }

    fn on_control(
        &mut self,
        session: SessionId,
        generation: Generation,
        peer: VerifiedPeer,
        dtls_bound: bool,
    ) -> Vec<Effect> {
        if let Err(reason) = self.check_session(&session, generation) {
            return dropped(reason);
        }
        let phase = match self.session_phase(&session) {
            Some(phase) => phase,
            None => return dropped(DropReason::UnknownSession),
        };
        if !matches!(
            phase,
            AdmissionPhase::Reserved | AdmissionPhase::Negotiating
        ) {
            return dropped(DropReason::InvalidPhase);
        }
        if let Some(s) = self.lookup_mut(&session) {
            s.control_confirmed = true;
            s.dtls_bound = dtls_bound;
            s.peer = Some(peer);
            if s.phase == AdmissionPhase::Reserved {
                s.phase = AdmissionPhase::Negotiating;
            }
        }
        Vec::new()
    }

    fn on_hello(
        &mut self,
        session: SessionId,
        generation: Generation,
        method: AuthorizationMethod,
        now: Tick,
    ) -> Vec<Effect> {
        let service = match self.check_session(&session, generation) {
            Ok(service) => service,
            Err(reason) => return dropped(reason),
        };
        let prepared = {
            let Some(s) = self.lookup(&session) else {
                return dropped(DropReason::UnknownSession);
            };
            if s.phase != AdmissionPhase::Negotiating || !s.control_confirmed {
                return dropped(DropReason::InvalidPhase);
            }
            let Some(peer) = s.peer.clone() else {
                return dropped(DropReason::InvalidPhase);
            };
            (peer, s.dtls_bound, s.session_id.clone(), s.generation)
        };
        let (peer, dtls_bound, session_id, session_gen) = prepared;
        let context = match VerifiedSessionContext::new(
            session_id.clone(),
            session_gen,
            peer,
            dtls_bound,
            method,
        ) {
            Ok(context) => context,
            Err(_) => return dropped(DropReason::InvalidPhase),
        };
        let retry_ctx = context.clone();
        let admission = self.authorize_begin(context);
        self.apply_admission(service, session_id, generation, admission, retry_ctx, now)
    }

    fn apply_admission(
        &mut self,
        service: ServiceName,
        session: SessionId,
        generation: Generation,
        admission: Admission,
        retry_ctx: VerifiedSessionContext,
        now: Tick,
    ) -> Vec<Effect> {
        match admission {
            Admission::Granted(capability) => {
                if !capability.permits_generation(&session, generation) {
                    let mut effects = Vec::new();
                    effects.push(Effect::Dropped {
                        reason: DropReason::CapabilityInvalid,
                    });
                    self.close_session(
                        &service,
                        &session,
                        LeaseCloseReason::AuthorizationInvalidated,
                        &mut effects,
                    );
                    return effects;
                }
                self.activate(&service, &session, generation, capability, now)
            }
            Admission::Pending(handle) => {
                if let Some(s) = self.lookup_mut(&session) {
                    s.phase = AdmissionPhase::Authorizing;
                    s.pending_challenge = Some(handle.challenge_id().clone());
                    s.pending_ctx = Some(retry_ctx);
                    s.authorizing_at = Some(now);
                    s.pending_deadline = Some(handle.deadline());
                }
                vec![Effect::Authorize {
                    session,
                    generation,
                    challenge: handle.challenge_id().clone(),
                }]
            }
            Admission::Denied(code) => {
                let mut effects = vec![Effect::Denied {
                    service: service.clone(),
                    session: session.clone(),
                    code,
                }];
                self.close_session(
                    &service,
                    &session,
                    LeaseCloseReason::AuthorizationInvalidated,
                    &mut effects,
                );
                effects
            }
        }
    }

    fn activate(
        &mut self,
        service: &ServiceName,
        session: &SessionId,
        generation: Generation,
        capability: AuthorizedSession,
        now: Tick,
    ) -> Vec<Effect> {
        let config = self
            .services
            .get(service)
            .map(|s| s.lease_config)
            .unwrap_or_else(LeaseConfig::default_config);
        let lease = Lease::activate(session.clone(), generation, config, now);
        if let Some(s) = self.lookup_mut(session) {
            s.phase = AdmissionPhase::Active;
            s.capability = Some(capability);
            s.pending_challenge = None;
            s.authorizing_at = None;
            s.pending_deadline = None;
            s.lease = Some(lease);
        }
        vec![Effect::Ready {
            session: session.clone(),
            generation,
        }]
    }

    fn on_authorizer_decision(
        &mut self,
        session: SessionId,
        generation: Generation,
        challenge_id: ChallengeId,
        now: Tick,
    ) -> Vec<Effect> {
        let service = match self.check_session(&session, generation) {
            Ok(service) => service,
            Err(reason) => return dropped(reason),
        };
        let (phase, outstanding, retry_ctx) = {
            let Some(s) = self.lookup(&session) else {
                return dropped(DropReason::UnknownSession);
            };
            (s.phase, s.pending_challenge.clone(), s.pending_ctx.clone())
        };
        if phase != AdmissionPhase::Authorizing {
            return dropped(DropReason::InvalidPhase);
        }
        if outstanding.as_ref() != Some(&challenge_id) {
            return dropped(DropReason::StaleAttempt);
        }
        // Re-run the policy through the trait. A stale or mismatched session is
        // already filtered above; the freshly re-evaluated capability is bound
        // to the current session and generation, so a late success can never
        // authorize a different session.
        let Some(retry_ctx) = retry_ctx else {
            return dropped(DropReason::InvalidPhase);
        };
        let admission = self.authorize_begin(retry_ctx.clone());
        self.apply_admission(service, session, generation, admission, retry_ctx, now)
    }

    fn on_cancel(&mut self, session: SessionId, generation: Generation) -> Vec<Effect> {
        let service = match self.check_session(&session, generation) {
            Ok(service) => service,
            Err(reason) => return dropped(reason),
        };
        let mut effects = Vec::new();
        self.close_session(
            &service,
            &session,
            LeaseCloseReason::PeerClosed,
            &mut effects,
        );
        effects
    }

    fn on_transport(
        &mut self,
        session: SessionId,
        generation: Generation,
        terminal: bool,
        now: Tick,
    ) -> Vec<Effect> {
        let service = match self.check_session(&session, generation) {
            Ok(service) => service,
            Err(reason) => return dropped(reason),
        };
        if terminal {
            let mut effects = Vec::new();
            self.close_session(
                &service,
                &session,
                LeaseCloseReason::TerminalFailure,
                &mut effects,
            );
            return effects;
        }
        // A transient disruption holds the slot and marks the lease suspect
        // without extending or releasing it.
        let state = {
            let Some(s) = self.lookup_mut(&session) else {
                return dropped(DropReason::UnknownSession);
            };
            match s.lease.as_mut() {
                Some(lease) => {
                    let state = lease.on_transient_disruption(now);
                    if state == LeaseState::Suspect {
                        s.phase = AdmissionPhase::Suspect;
                    }
                    state
                }
                None => return dropped(DropReason::InvalidPhase),
            }
        };
        let _ = state;
        Vec::new()
    }
}

// ---- heartbeat, pong, sync -----------------------------------------------

impl<A: SessionAuthorizer> SessionMachine<A> {
    fn on_heartbeat(&mut self, now: Tick) -> Vec<Effect> {
        let sessions: Vec<SessionId> = {
            let mut out = Vec::new();
            for service in self.services.values() {
                for session in service.sessions.values() {
                    if session.lease.as_ref().is_some_and(|l| l.ping_due(now)) {
                        out.push(session.session_id.clone());
                    }
                }
            }
            out
        };
        let mut effects = Vec::new();
        for session in sessions {
            let Some(service) = self.session_service.get(&session).cloned() else {
                continue;
            };
            let _ = service;
            let nonce = self.next_nonce();
            let ping = {
                let Some(s) = self.lookup_mut(&session) else {
                    continue;
                };
                match s.lease.as_mut() {
                    Some(lease) => lease.issue_ping(now, nonce).ok().flatten(),
                    None => None,
                }
            };
            if let Some(ping) = ping {
                effects.push(Effect::Ping { ping });
            }
        }
        effects
    }

    fn on_pong(&mut self, now: Tick, pong: &Pong) -> Vec<Effect> {
        let session = pong.session_id().clone();
        let generation = pong.generation();
        let service = match self.check_session(&session, generation) {
            Ok(service) => service,
            Err(reason) => return dropped(reason),
        };
        let outcome = {
            let Some(s) = self.lookup_mut(&session) else {
                return dropped(DropReason::UnknownSession);
            };
            match s.lease.as_mut() {
                Some(lease) => lease.receive_pong(now, pong),
                None => return dropped(DropReason::InvalidPhase),
            }
        };
        let mut effects = Vec::new();
        match outcome {
            crate::lease::PongOutcome::Accepted { recovered } => {
                if let Some(s) = self.lookup_mut(&session) {
                    s.phase = AdmissionPhase::Active;
                }
                if recovered {
                    effects.push(Effect::Recovered {
                        session: session.clone(),
                        generation,
                    });
                }
            }
            crate::lease::PongOutcome::IgnoredClosed => {
                self.close_session(
                    &service,
                    &session,
                    LeaseCloseReason::LeaseExpired,
                    &mut effects,
                );
            }
            other => {
                let _ = other;
                effects.push(Effect::Dropped {
                    reason: DropReason::StaleAttempt,
                });
            }
        }
        let closed = matches!(self.lease_state(&session), Some(LeaseState::Closed));
        if closed {
            self.close_session(
                &service,
                &session,
                LeaseCloseReason::LeaseExpired,
                &mut effects,
            );
        }
        effects
    }

    fn on_sync(&mut self, now: Tick, event: GateEvent) -> Vec<Effect> {
        let state = match event {
            GateEvent::Failure => self.control.on_sync_failure(now),
            GateEvent::Restored => self.control.on_sync_restored(now),
            GateEvent::Refreshed => match self.control.complete_trust_refresh(now) {
                Ok(state) => state,
                Err(_) => return dropped(DropReason::ControlPlaneBlocked),
            },
        };
        vec![Effect::ControlPlane { state }]
    }
}

// ---- streams -------------------------------------------------------------

impl<A: SessionAuthorizer> SessionMachine<A> {
    fn on_stream_open(
        &mut self,
        now: Tick,
        session: SessionId,
        generation: Generation,
        stream: StreamId,
    ) -> Vec<Effect> {
        if let Err(reason) = self.check_session(&session, generation) {
            return dropped(reason);
        }
        let (phase, capability_live) = {
            let Some(s) = self.lookup(&session) else {
                return dropped(DropReason::UnknownSession);
            };
            let live = s
                .capability
                .as_ref()
                .is_some_and(|cap| cap.permits_generation(&session, generation));
            (s.phase, live)
        };
        if !phase.admits_streams() {
            return vec![Effect::CloseStream {
                session,
                generation,
                stream,
                code: StreamErr::Protocol,
            }];
        }
        if !capability_live {
            return dropped(DropReason::CapabilityInvalid);
        }
        let duplicate = self
            .lookup(&session)
            .is_some_and(|s| s.streams.contains_key(&stream));
        if duplicate {
            return vec![Effect::CloseStream {
                session,
                generation,
                stream,
                code: StreamErr::Protocol,
            }];
        }
        let full = self
            .lookup(&session)
            .is_some_and(|s| s.streams.len() >= MAX_STREAMS_PER_SESSION);
        if full {
            return vec![Effect::CloseStream {
                session,
                generation,
                stream,
                code: StreamErr::Limit,
            }];
        }
        let deadline = now.saturating_add(TARGET_CONNECT_DEADLINE);
        let credit = StreamLimits::DEFAULT.initial_credit;
        if let Some(s) = self.lookup_mut(&session) {
            s.streams.insert(stream, StreamState { open: false });
        }
        vec![Effect::ConnectTarget {
            session,
            generation,
            stream,
            deadline,
            initial_credit: credit,
        }]
    }

    fn on_target_result(
        &mut self,
        session: SessionId,
        generation: Generation,
        stream: StreamId,
        ok: bool,
    ) -> Vec<Effect> {
        if let Err(reason) = self.check_session(&session, generation) {
            return dropped(reason);
        }
        let known = self
            .lookup(&session)
            .is_some_and(|s| s.streams.contains_key(&stream));
        if !known {
            return dropped(DropReason::InvalidPhase);
        }
        if ok {
            if let Some(s) = self.lookup_mut(&session)
                && let Some(state) = s.streams.get_mut(&stream)
            {
                state.open = true;
            }
            vec![Effect::StreamOpened {
                session,
                generation,
                stream,
            }]
        } else {
            if let Some(s) = self.lookup_mut(&session) {
                s.streams.remove(&stream);
            }
            vec![Effect::CloseStream {
                session,
                generation,
                stream,
                code: StreamErr::Timeout,
            }]
        }
    }

    fn on_stream_close(
        &mut self,
        session: SessionId,
        generation: Generation,
        stream: StreamId,
        code: StreamErr,
    ) -> Vec<Effect> {
        if let Err(reason) = self.check_session(&session, generation) {
            return dropped(reason);
        }
        let removed = {
            let Some(s) = self.lookup_mut(&session) else {
                return dropped(DropReason::UnknownSession);
            };
            s.streams.remove(&stream).is_some()
        };
        if !removed {
            return dropped(DropReason::InvalidPhase);
        }
        vec![Effect::CloseStream {
            session,
            generation,
            stream,
            code,
        }]
    }
}

// ---- connector jobs ------------------------------------------------------

impl<A: SessionAuthorizer> SessionMachine<A> {
    fn finish_connect(&mut self, job: &JobId, reason: ConnectFail, effects: &mut Vec<Effect>) {
        if let Some(conn) = self.jobs.get_mut(job) {
            conn.state = ConnectState::Done;
        }
        self.job_index.remove(job);
        self.jobs.remove(job);
        effects.push(Effect::ConnectFailed {
            job: job.clone(),
            reason,
        });
    }

    fn on_attempt_busy(&mut self, job: JobId, _attempt: AttemptId) -> Vec<Effect> {
        let Some(conn) = self.jobs.get(&job) else {
            return dropped(DropReason::StaleAttempt);
        };
        if conn.state == ConnectState::Done {
            return dropped(DropReason::StaleAttempt);
        }
        if conn.wait.is_zero() {
            let mut effects = Vec::new();
            self.finish_connect(&job, ConnectFail::BusyBudget, &mut effects);
            return effects;
        }
        if let Some(conn) = self.jobs.get_mut(&job) {
            conn.state = ConnectState::Waiting;
        }
        Vec::new()
    }

    fn on_attempt_granted(
        &mut self,
        job: JobId,
        _attempt: AttemptId,
        session: SessionId,
        generation: Generation,
    ) -> Vec<Effect> {
        let Some(conn) = self.jobs.get(&job) else {
            return dropped(DropReason::StaleAttempt);
        };
        if conn.state == ConnectState::Done {
            return dropped(DropReason::StaleAttempt);
        }
        if let Some(conn) = self.jobs.get_mut(&job) {
            conn.state = ConnectState::Done;
        }
        self.job_index.remove(&job);
        self.jobs.remove(&job);
        vec![Effect::ConnectSucceeded {
            job,
            session,
            generation,
        }]
    }

    fn on_attempt_failed(
        &mut self,
        job: JobId,
        _attempt: AttemptId,
        kind: FatalKind,
    ) -> Vec<Effect> {
        let Some(conn) = self.jobs.get(&job) else {
            return dropped(DropReason::StaleAttempt);
        };
        if conn.state == ConnectState::Done {
            return dropped(DropReason::StaleAttempt);
        }
        let mut effects = Vec::new();
        self.finish_connect(&job, ConnectFail::Fatal(kind), &mut effects);
        effects
    }

    fn on_discover_owner(&mut self, job: JobId, owner: DeviceId, now: Tick) -> Vec<Effect> {
        let decision = {
            let Some(conn) = self.jobs.get(&job) else {
                return dropped(DropReason::StaleAttempt);
            };
            if conn.state == ConnectState::Done {
                return dropped(DropReason::StaleAttempt);
            }
            match &conn.owner {
                Some(existing) if *existing != owner => DropOutcome::Mismatch,
                Some(_) => DropOutcome::AlreadyBound,
                None if conn.fixed_owner => DropOutcome::Mismatch,
                None => DropOutcome::Bind,
            }
        };
        match decision {
            DropOutcome::Mismatch => dropped(DropReason::MismatchedOwner),
            DropOutcome::AlreadyBound => Vec::new(),
            DropOutcome::Bind => {
                if let Some(conn) = self.jobs.get_mut(&job) {
                    conn.owner = Some(owner.clone());
                }
                let Some(attempt) = self.dispatch_connect(&job, now) else {
                    return Vec::new();
                };
                vec![Effect::ConnectAttempt {
                    job,
                    owner,
                    attempt,
                    at: now,
                    retry: false,
                }]
            }
        }
    }

    fn on_cancel_job(&mut self, job: JobId) -> Vec<Effect> {
        if !self.jobs.contains_key(&job) {
            return dropped(DropReason::StaleAttempt);
        }
        let mut effects = Vec::new();
        self.finish_connect(&job, ConnectFail::Cancelled, &mut effects);
        effects
    }
}

enum DropOutcome {
    Mismatch,
    AlreadyBound,
    Bind,
}
