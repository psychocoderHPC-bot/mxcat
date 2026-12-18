// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Deterministic core session-machine skeleton and service registry.
//!
//! This slice covers listener registration, generation tracking, session
//! registration, connect-attempt placeholders and teardown dispatch. Admission
//! policy, authorization, leases, discovery and timer-driven expiry plug into
//! [`SessionMachine::step`] in later work.

use std::collections::BTreeMap;

use crate::error::{CoreError, ErrorCode};
use crate::model::{
    AttemptId, ConnectSpec, DeviceId, DurationMs, Generation, JobId, ListenSpec, RequestId,
    ServiceName, SessionId,
};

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

/// Timer-driven reducer input. Timer processing itself lands in later work.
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

/// Pending connect attempt tracked before discovery and admission exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAttempt {
    attempt_id: AttemptId,
    request_id: RequestId,
    job_id: JobId,
    spec: ConnectSpec,
    selected_device: Option<DeviceId>,
    started_at: Tick,
}

impl PendingAttempt {
    /// Attempt identifier.
    pub const fn attempt_id(&self) -> &AttemptId {
        &self.attempt_id
    }

    /// Request identifier.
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

    fn service_name(&self) -> &ServiceName {
        &self.spec.name
    }
}

/// Deterministic reducer skeleton for services, sessions and connect attempts.
#[derive(Debug, Default)]
pub struct SessionMachine {
    services: BTreeMap<ServiceName, RegisteredService>,
    listener_generations: BTreeMap<ServiceName, Generation>,
    sessions: BTreeMap<SessionId, ActiveSession>,
    attempts: BTreeMap<AttemptId, PendingAttempt>,
    next_job_seq: u64,
    next_attempt_seq: u64,
    next_request_seq: u64,
    pending_effects: Vec<Effect>,
}

impl SessionMachine {
    /// Create an empty machine.
    pub fn new() -> Self {
        Self::default()
    }

    /// Process one input at `now` and return the effects emitted by this step.
    ///
    /// The same effects are also appended to [`Self::pending_effects`] for
    /// adapter or test inspection until drained.
    pub fn step(&mut self, now: Tick, input: Input) -> Vec<Effect> {
        let effects = match input {
            Input::Command(command) => self.handle_command(now, command),
            Input::Timer(TimerTick::Tick) => Vec::new(),
            Input::Completion(completion) => self.handle_completion(now, completion),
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
            None => match Generation::new(1) {
                Ok(generation) => generation,
                Err(error) => return error_effect(&error),
            },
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
        self.attempts.insert(
            attempt_id.clone(),
            PendingAttempt {
                attempt_id: attempt_id.clone(),
                request_id: request_id.clone(),
                job_id: job_id.clone(),
                spec: spec.clone(),
                selected_device: selected_device.clone(),
                started_at: now,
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
            if let Some(session) = self.sessions.remove(&session_id) {
                effects.push(Effect::CloseSession {
                    session_id: session.session_id,
                    generation: session.generation,
                    service: session.service,
                    peer: session.peer,
                    reason: CloseReason::ServiceStopped,
                });
            }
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
            if let Some(session) = self.sessions.remove(&session_id) {
                effects.push(Effect::TeardownPeer {
                    session_id: session.session_id,
                    generation: session.generation,
                    service: session.service,
                    peer: session.peer,
                });
            }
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
                if let Some(session) = self.sessions.get_mut(&completion.session_id) {
                    session.last_activity = now;
                }
                Vec::new()
            }
            CompletionPayload::SessionClosed => {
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
        }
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
        Ok(encoded_request_id(next))
    }
}

fn encoded_attempt_id(sequence: u64) -> AttemptId {
    let mut bytes = [0_u8; 16];
    bytes[8..].copy_from_slice(&sequence.to_be_bytes());
    AttemptId::from_bytes(bytes)
}

fn encoded_request_id(sequence: u64) -> RequestId {
    let mut bytes = [0_u8; 16];
    bytes[0] = 1;
    bytes[8..].copy_from_slice(&sequence.to_be_bytes());
    RequestId::from_bytes(bytes)
}

fn error_effect(error: &CoreError) -> Vec<Effect> {
    let detail = match error.detail() {
        Some(detail) => detail.to_owned(),
        None => error.code_str().to_owned(),
    };
    error_effect_detail(error.code(), detail)
}

fn error_effect_detail(code: ErrorCode, detail: impl Into<String>) -> Vec<Effect> {
    vec![Effect::Error {
        code,
        detail: detail.into(),
    }]
}
