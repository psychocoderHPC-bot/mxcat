// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Deterministic session lease state machine and control-plane sync gate.
//!
//! All timers use an injected monotonic clock value. Heartbeat PONG replies
//! advance a lease only for an outstanding, unexpired nonce bound to the
//! exact session and generation. A terminal failure releases immediately,
//! while a transient disruption leaves the session suspect until a valid
//! response returns or the lease deadline releases it. Closed sessions never
//! reopen automatically.

use std::cell::Cell;
use std::fmt;

use crate::error::{CoreError, CoreResult, ErrorCode};
use crate::model::{DEFAULT_HEARTBEAT, DEFAULT_TIMEOUT, DurationMs, Generation, SessionId};

/// Bounded control-plane grace period after Matrix sync failure (120 s).
pub const CONTROL_PLANE_GRACE: DurationMs = DurationMs::from_millis(120_000);
/// Maximum tracked outstanding PING nonces per lease.
pub const MAX_OUTSTANDING_PINGS: usize = 32;

/// Injected monotonic timestamp in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct MonotonicMs(u64);

impl MonotonicMs {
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

    /// Checked addition of a duration.
    pub fn checked_add(self, duration: DurationMs) -> Option<Self> {
        self.0.checked_add(duration.as_millis()).map(Self)
    }

    /// Saturating addition of a duration.
    pub const fn saturating_add(self, duration: DurationMs) -> Self {
        Self(self.0.saturating_add(duration.as_millis()))
    }
}

/// Clock abstraction used by reducers and adapters.
pub trait MonotonicClock {
    /// Current monotonic time.
    fn now(&self) -> MonotonicMs;
}

/// Deterministic manually advanced clock for tests and reducers.
#[derive(Debug, Default)]
pub struct ManualClock {
    current: Cell<MonotonicMs>,
}

impl ManualClock {
    /// Create a clock at the given monotonic time.
    pub const fn new(start: MonotonicMs) -> Self {
        Self {
            current: Cell::new(start),
        }
    }

    /// Advance by a duration and return the new time.
    pub fn advance(&self, delta: DurationMs) -> MonotonicMs {
        let next = self.current.get().saturating_add(delta);
        self.current.set(next);
        next
    }

    /// Set an absolute time, rejecting backward movement.
    pub fn set(&self, now: MonotonicMs) -> CoreResult<MonotonicMs> {
        if now < self.current.get() {
            return Err(CoreError::invalid_spec(
                "monotonic clock cannot move backward",
            ));
        }
        self.current.set(now);
        Ok(now)
    }
}

impl MonotonicClock for ManualClock {
    fn now(&self) -> MonotonicMs {
        self.current.get()
    }
}

/// Opaque 128-bit PING nonce.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PingNonce([u8; 16]);

impl PingNonce {
    /// Construct from raw bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Parse 32 lowercase hexadecimal characters.
    pub fn parse(input: &str) -> CoreResult<Self> {
        if input.len() != 32 || !input.is_ascii() {
            return Err(CoreError::invalid_spec(
                "PING nonce must be 32 lowercase hexadecimal characters",
            ));
        }
        fn nibble(byte: u8) -> Option<u8> {
            match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                _ => None,
            }
        }
        let bytes = input.as_bytes();
        let mut output = [0_u8; 16];
        for (index, slot) in output.iter_mut().enumerate() {
            let high = nibble(bytes[index * 2]).ok_or_else(|| {
                CoreError::invalid_spec("PING nonce must be lowercase hexadecimal")
            })?;
            let low = nibble(bytes[index * 2 + 1]).ok_or_else(|| {
                CoreError::invalid_spec("PING nonce must be lowercase hexadecimal")
            })?;
            *slot = (high << 4) | low;
        }
        Ok(Self(output))
    }

    /// Borrow the raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for PingNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for PingNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PingNonce").field(&self.to_string()).finish()
    }
}

/// Heartbeat PING bound to one session and generation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ping {
    session_id: SessionId,
    generation: Generation,
    nonce: PingNonce,
}

impl Ping {
    /// Construct a PING control message.
    pub fn new(session_id: SessionId, generation: Generation, nonce: PingNonce) -> Self {
        Self {
            session_id,
            generation,
            nonce,
        }
    }

    /// Session identifier.
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Listener generation.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Fresh nonce.
    pub const fn nonce(&self) -> &PingNonce {
        &self.nonce
    }
}

/// Heartbeat PONG bound to one session and generation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pong {
    session_id: SessionId,
    generation: Generation,
    nonce: PingNonce,
}

impl Pong {
    /// Construct a PONG control message.
    pub fn new(session_id: SessionId, generation: Generation, nonce: PingNonce) -> Self {
        Self {
            session_id,
            generation,
            nonce,
        }
    }

    /// Session identifier.
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Listener generation.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Echoed nonce.
    pub const fn nonce(&self) -> &PingNonce {
        &self.nonce
    }
}

/// Validated lease timing configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseConfig {
    heartbeat: DurationMs,
    timeout: DurationMs,
}

impl LeaseConfig {
    /// Validate heartbeat and lease timeout.
    ///
    /// The timeout must be at least three heartbeat intervals.
    pub fn new(heartbeat: DurationMs, timeout: DurationMs) -> CoreResult<Self> {
        if heartbeat.is_zero() {
            return Err(CoreError::invalid_spec("heartbeat must be positive"));
        }
        if timeout.is_zero() {
            return Err(CoreError::invalid_spec("lease timeout must be positive"));
        }
        let minimum = heartbeat.checked_mul(3)?;
        if timeout < minimum {
            return Err(CoreError::invalid_spec(
                "lease timeout must be at least three heartbeat intervals",
            ));
        }
        Ok(Self { heartbeat, timeout })
    }

    /// Default 20 s heartbeat and 120 s timeout.
    pub fn default_config() -> Self {
        Self {
            heartbeat: DEFAULT_HEARTBEAT,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Heartbeat interval.
    pub const fn heartbeat(&self) -> DurationMs {
        self.heartbeat
    }

    /// Lease timeout.
    pub const fn timeout(&self) -> DurationMs {
        self.timeout
    }

    /// Suspect transition at half the lease timeout.
    pub const fn suspect_after(&self) -> DurationMs {
        DurationMs::from_millis(self.timeout.as_millis() / 2)
    }
}

impl Default for LeaseConfig {
    fn default() -> Self {
        Self::default_config()
    }
}

/// Lease lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeaseState {
    /// Healthy session with a recent valid response.
    Active,
    /// No recent response or transient transport disruption; slot held.
    Suspect,
    /// Released session; terminal until a new admission creates a new lease.
    Closed,
}

/// Reason a lease closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeaseCloseReason {
    /// Lease deadline elapsed.
    LeaseExpired,
    /// Terminal transport or ICE failure.
    TerminalFailure,
    /// Trust or approval was revoked.
    RevokedTrust,
    /// Bounded control-plane grace period expired.
    ControlGraceExpired,
    /// Peer sent an explicit close.
    PeerClosed,
    /// Listener stopped the job or service.
    ListenerStopped,
    /// Authorized capability was invalidated.
    AuthorizationInvalidated,
}

/// Result of processing a PONG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PongOutcome {
    /// PONG matched an outstanding unexpired nonce.
    Accepted {
        /// Whether the lease recovered from `Suspect` to `Active`.
        recovered: bool,
    },
    /// Lease was already closed.
    IgnoredClosed,
    /// PONG carried a different session or generation.
    IgnoredCrossSession,
    /// PONG duplicated an accepted or unknown nonce.
    IgnoredStale,
    /// PONG matched a nonce whose lifetime elapsed.
    IgnoredExpired,
}

/// Periodic poll result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeasePoll {
    /// State after deadline evaluation.
    pub state: LeaseState,
    /// Whether a heartbeat PING should be issued now.
    pub ping_due: bool,
}

#[derive(Debug, Clone)]
struct PingRecord {
    nonce: PingNonce,
    expires_at: MonotonicMs,
}

/// Session lease state machine.
#[derive(Debug, Clone)]
pub struct Lease {
    session_id: SessionId,
    generation: Generation,
    config: LeaseConfig,
    state: LeaseState,
    close_reason: Option<LeaseCloseReason>,
    last_valid_at: MonotonicMs,
    suspect_at: MonotonicMs,
    release_at: MonotonicMs,
    next_ping_at: MonotonicMs,
    outstanding: Vec<PingRecord>,
}

impl Lease {
    /// Initialize a lease after authorization and initialize heartbeat timers.
    pub fn activate(
        session_id: SessionId,
        generation: Generation,
        config: LeaseConfig,
        now: MonotonicMs,
    ) -> Self {
        Self {
            session_id,
            generation,
            config,
            state: LeaseState::Active,
            close_reason: None,
            last_valid_at: now,
            suspect_at: now.saturating_add(config.suspect_after()),
            release_at: now.saturating_add(config.timeout()),
            next_ping_at: now.saturating_add(config.heartbeat()),
            outstanding: Vec::new(),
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

    /// Lease configuration.
    pub const fn config(&self) -> LeaseConfig {
        self.config
    }

    /// Current state without recomputing timers.
    pub const fn state(&self) -> LeaseState {
        self.state
    }

    /// Close reason when closed.
    pub const fn close_reason(&self) -> Option<LeaseCloseReason> {
        self.close_reason
    }

    /// Time of the last accepted valid response (or activation).
    pub const fn last_valid_at(&self) -> MonotonicMs {
        self.last_valid_at
    }

    /// Suspect deadline derived from the last valid response.
    pub const fn suspect_deadline(&self) -> MonotonicMs {
        self.suspect_at
    }

    /// Release deadline derived from the last valid response.
    pub const fn release_deadline(&self) -> MonotonicMs {
        self.release_at
    }

    /// Next scheduled heartbeat time.
    pub const fn next_ping_at(&self) -> MonotonicMs {
        self.next_ping_at
    }

    /// Number of tracked outstanding PING nonces.
    pub fn outstanding_ping_count(&self) -> usize {
        self.outstanding.len()
    }

    /// Whether this lease is live for the exact session and generation.
    pub fn is_live_for(&self, session_id: &SessionId, generation: Generation) -> bool {
        self.state != LeaseState::Closed
            && self.session_id == *session_id
            && self.generation == generation
    }

    fn close_internal(&mut self, reason: LeaseCloseReason) {
        if self.state != LeaseState::Closed {
            self.state = LeaseState::Closed;
            self.close_reason = Some(reason);
        }
        self.outstanding.clear();
    }

    /// Explicitly close the session. Closing is terminal.
    pub fn close(&mut self, reason: LeaseCloseReason) -> LeaseState {
        self.close_internal(reason);
        self.state
    }

    /// Evaluate deadlines at `now`.
    ///
    /// At the suspect deadline the state becomes `Suspect`. At the release
    /// deadline the lease closes with `LeaseExpired`. Closed leases stay
    /// closed and never reconnect automatically.
    pub fn refresh(&mut self, now: MonotonicMs) -> LeaseState {
        if self.state == LeaseState::Closed {
            return self.state;
        }
        if now >= self.release_at {
            self.close_internal(LeaseCloseReason::LeaseExpired);
            return self.state;
        }
        if now >= self.suspect_at {
            self.state = LeaseState::Suspect;
        }
        self.state
    }

    fn prune_nonces(&mut self, now: MonotonicMs) {
        self.outstanding.retain(|record| record.expires_at > now);
    }

    /// Poll timers and report initialized deadline state and PING due status.
    pub fn poll(&mut self, now: MonotonicMs) -> LeasePoll {
        let state = self.refresh(now);
        self.prune_nonces(now);
        LeasePoll {
            state,
            ping_due: state != LeaseState::Closed && now >= self.next_ping_at,
        }
    }

    /// Whether a heartbeat PING is due at `now` without refreshing state.
    pub fn ping_due(&self, now: MonotonicMs) -> bool {
        self.state != LeaseState::Closed && now.as_millis() >= self.next_ping_at.as_millis()
    }

    /// Register a fresh PING nonce and return the control PING to send.
    ///
    /// Closed leases return `Ok(None)` and never reconnect. A duplicate
    /// outstanding nonce is rejected.
    pub fn issue_ping(&mut self, now: MonotonicMs, nonce: PingNonce) -> CoreResult<Option<Ping>> {
        if self.refresh(now) == LeaseState::Closed {
            return Ok(None);
        }
        self.prune_nonces(now);
        if self.outstanding.iter().any(|record| record.nonce == nonce) {
            return Err(CoreError::invalid_spec(
                "PING nonce is already outstanding for this lease",
            ));
        }
        if self.outstanding.len() >= MAX_OUTSTANDING_PINGS {
            self.outstanding.remove(0);
        }
        let expires_at = now.saturating_add(self.config.timeout());
        self.outstanding.push(PingRecord {
            nonce: nonce.clone(),
            expires_at,
        });
        self.next_ping_at = now.saturating_add(self.config.heartbeat());
        Ok(Some(Ping::new(
            self.session_id.clone(),
            self.generation,
            nonce,
        )))
    }

    /// Advance the next heartbeat deadline without issuing a PING.
    ///
    /// Used when an overdue catch-up deadline is suppressed after a timer
    /// stall so later ticks resume probing on the normal heartbeat interval.
    pub fn defer_next_ping(&mut self, now: MonotonicMs) {
        if self.state != LeaseState::Closed {
            self.next_ping_at = now.saturating_add(self.config.heartbeat());
        }
    }

    /// Return a PONG echoing a nonce for this live session and generation.
    pub fn pong_for(&self, nonce: PingNonce) -> Option<Pong> {
        if self.state == LeaseState::Closed {
            None
        } else {
            Some(Pong::new(self.session_id.clone(), self.generation, nonce))
        }
    }

    /// Process an incoming PONG.
    ///
    /// Only an outstanding, unexpired nonce matching this session and
    /// generation advances the lease. Duplicate, stale, expired and
    /// cross-session replies are ignored.
    pub fn receive_pong(&mut self, now: MonotonicMs, pong: &Pong) -> PongOutcome {
        if *pong.session_id() != self.session_id || pong.generation() != self.generation {
            return PongOutcome::IgnoredCrossSession;
        }
        if self.state == LeaseState::Closed {
            return PongOutcome::IgnoredClosed;
        }
        if now < self.last_valid_at {
            return PongOutcome::IgnoredStale;
        }
        let state_before = self.refresh(now);
        if state_before == LeaseState::Closed {
            return PongOutcome::IgnoredClosed;
        }
        let Some(index) = self
            .outstanding
            .iter()
            .position(|record| record.nonce == *pong.nonce())
        else {
            self.prune_nonces(now);
            return PongOutcome::IgnoredStale;
        };
        let record = self.outstanding.remove(index);
        if now >= record.expires_at {
            return PongOutcome::IgnoredExpired;
        }
        let recovered = state_before == LeaseState::Suspect;
        self.last_valid_at = now;
        self.suspect_at = now.saturating_add(self.config.suspect_after());
        self.release_at = now.saturating_add(self.config.timeout());
        self.state = LeaseState::Active;
        PongOutcome::Accepted { recovered }
    }

    /// Record a transient ICE or transport disruption.
    ///
    /// The slot stays held and the lease becomes suspect without extending
    /// the release deadline.
    pub fn on_transient_disruption(&mut self, now: MonotonicMs) -> LeaseState {
        if self.refresh(now) == LeaseState::Closed {
            return LeaseState::Closed;
        }
        self.state = LeaseState::Suspect;
        self.state
    }

    /// Record a terminal transport or ICE failure and release immediately.
    pub fn on_terminal_failure(&mut self) -> LeaseState {
        self.close_internal(LeaseCloseReason::TerminalFailure);
        self.state
    }

    /// Close on trust revocation.
    pub fn on_revoked_trust(&mut self) -> LeaseState {
        self.close_internal(LeaseCloseReason::RevokedTrust);
        self.state
    }

    /// Enforce the control-plane gate for this lease.
    ///
    /// When the gate reports `GraceExpired`, the lease closes with
    /// `ControlGraceExpired`. A closed lease remains closed.
    pub fn enforce_control_plane(
        &mut self,
        now: MonotonicMs,
        gate_state: ControlPlaneState,
    ) -> LeaseState {
        let state = self.refresh(now);
        if state == LeaseState::Closed {
            return state;
        }
        if matches!(gate_state, ControlPlaneState::GraceExpired) {
            self.close_internal(LeaseCloseReason::ControlGraceExpired);
        }
        self.state
    }

    /// Refresh the gate and enforce it on this lease.
    pub fn reconcile_control_plane(
        &mut self,
        now: MonotonicMs,
        gate: &mut ControlPlaneGate,
    ) -> LeaseState {
        let gate_state = gate.refresh(now);
        self.enforce_control_plane(now, gate_state)
    }
}

/// Listener-wide control-plane state after Matrix sync changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlPlaneState {
    /// Sync healthy, trust fresh, new admissions permitted.
    Healthy,
    /// Sync failed; new admissions stopped, existing sessions within grace.
    SyncGrace {
        /// Absolute monotonic deadline for the grace period.
        deadline: MonotonicMs,
    },
    /// Grace elapsed; existing sessions must close before recovery.
    GraceExpired,
    /// Sync restored; admissions remain closed until trust refresh completes.
    TrustRefreshRequired,
}

/// Gate that stops admissions during Matrix sync failure and enforces the
/// bounded control-plane grace period.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlaneGate {
    state: ControlPlaneState,
    grace: DurationMs,
    sync_healthy: bool,
    grace_acknowledged: bool,
    trust_deadline: Option<MonotonicMs>,
}

impl Default for ControlPlaneGate {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlPlaneGate {
    /// Create a healthy gate with the default 120 s grace period.
    pub fn new() -> Self {
        Self {
            state: ControlPlaneState::Healthy,
            grace: CONTROL_PLANE_GRACE,
            sync_healthy: true,
            grace_acknowledged: false,
            trust_deadline: None,
        }
    }

    /// Create a healthy gate with a custom positive grace period.
    pub fn with_grace(grace: DurationMs) -> CoreResult<Self> {
        if grace.is_zero() {
            return Err(CoreError::invalid_spec(
                "control-plane grace period must be positive",
            ));
        }
        Ok(Self {
            state: ControlPlaneState::Healthy,
            grace,
            sync_healthy: true,
            grace_acknowledged: false,
            trust_deadline: None,
        })
    }

    /// Current state without recomputing the deadline.
    pub const fn state(&self) -> ControlPlaneState {
        self.state
    }

    /// Whether new sessions may be admitted.
    pub const fn admissions_allowed(&self) -> bool {
        matches!(self.state, ControlPlaneState::Healthy) && self.sync_healthy
    }

    /// Active bounded control-plane deadline.
    ///
    /// The deadline remains active in `TrustRefreshRequired` after sync
    /// restoration until trust refresh completes or the deadline expires.
    pub const fn grace_deadline(&self) -> Option<MonotonicMs> {
        match self.state {
            ControlPlaneState::SyncGrace { deadline } => Some(deadline),
            ControlPlaneState::TrustRefreshRequired => self.trust_deadline,
            _ => None,
        }
    }

    /// Evaluate grace deadlines at `now`.
    pub fn refresh(&mut self, now: MonotonicMs) -> ControlPlaneState {
        let expired = match self.state {
            ControlPlaneState::SyncGrace { deadline } => now >= deadline,
            ControlPlaneState::TrustRefreshRequired => {
                self.trust_deadline.is_some_and(|deadline| now >= deadline)
            }
            _ => false,
        };
        if expired {
            self.state = ControlPlaneState::GraceExpired;
            self.grace_acknowledged = false;
            self.trust_deadline = None;
        }
        self.state
    }

    /// Record a Matrix sync failure and stop new admissions.
    ///
    /// A subsequent failure while already in grace does not extend the
    /// original bounded deadline. Re-failing while trust refresh is required
    /// keeps the original absolute deadline instead of starting a fresh grace
    /// period.
    pub fn on_sync_failure(&mut self, now: MonotonicMs) -> ControlPlaneState {
        self.refresh(now);
        self.sync_healthy = false;
        match self.state {
            ControlPlaneState::Healthy => {
                let deadline = now.saturating_add(self.grace);
                self.trust_deadline = Some(deadline);
                self.state = ControlPlaneState::SyncGrace { deadline };
            }
            ControlPlaneState::SyncGrace { .. } => {}
            ControlPlaneState::GraceExpired => {
                self.trust_deadline = None;
            }
            ControlPlaneState::TrustRefreshRequired => {
                if let Some(deadline) = self.trust_deadline {
                    self.state = ControlPlaneState::SyncGrace { deadline };
                } else {
                    self.state = ControlPlaneState::GraceExpired;
                    self.grace_acknowledged = false;
                }
            }
        }
        self.state
    }

    /// Record that Matrix sync recovered.
    ///
    /// Admissions remain closed until [`Self::complete_trust_refresh`]
    /// succeeds. After an expired grace period, existing sessions must be
    /// acknowledged as closed before trust refresh can begin. The original
    /// bounded deadline stays active while trust refresh is pending.
    pub fn on_sync_restored(&mut self, now: MonotonicMs) -> ControlPlaneState {
        self.refresh(now);
        self.sync_healthy = true;
        match self.state {
            ControlPlaneState::Healthy => {
                self.trust_deadline = None;
            }
            ControlPlaneState::SyncGrace { deadline } => {
                self.trust_deadline = Some(deadline);
                self.state = ControlPlaneState::TrustRefreshRequired;
            }
            ControlPlaneState::GraceExpired => {
                self.trust_deadline = None;
                if self.grace_acknowledged {
                    self.state = ControlPlaneState::TrustRefreshRequired;
                }
            }
            ControlPlaneState::TrustRefreshRequired => {}
        }
        self.state
    }

    /// Acknowledge that all existing sessions were closed after grace expiry.
    pub fn acknowledge_grace_expired(&mut self, now: MonotonicMs) -> CoreResult<ControlPlaneState> {
        if self.refresh(now) != ControlPlaneState::GraceExpired {
            return Err(CoreError::invalid_spec(
                "control-plane grace has not expired",
            ));
        }
        self.grace_acknowledged = true;
        self.trust_deadline = None;
        if self.sync_healthy {
            self.state = ControlPlaneState::TrustRefreshRequired;
        }
        Ok(self.state)
    }

    /// Complete trust refresh after sync restoration and reopen admissions.
    ///
    /// This fails while sync is still unavailable or while the grace closure
    /// has not been acknowledged.
    pub fn complete_trust_refresh(&mut self, now: MonotonicMs) -> CoreResult<ControlPlaneState> {
        let state = self.refresh(now);
        match state {
            ControlPlaneState::Healthy => Ok(ControlPlaneState::Healthy),
            ControlPlaneState::TrustRefreshRequired if self.sync_healthy => {
                self.state = ControlPlaneState::Healthy;
                self.grace_acknowledged = false;
                self.trust_deadline = None;
                Ok(self.state)
            }
            ControlPlaneState::TrustRefreshRequired
            | ControlPlaneState::SyncGrace { .. }
            | ControlPlaneState::GraceExpired => Err(CoreError::new(
                ErrorCode::TrustRequired,
                "Matrix sync recovery and trust refresh must complete before admitting peers",
            )),
        }
    }
}
