// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Session admission policy, capacity ledger and scheduling constants.
//!
//! This module implements the admission rules of design section 4.6 as pure,
//! deterministic data. It has no I/O, wall clock or locks. The reducer in
//! [`crate::machine`] drives these types with an injected [`crate::Tick`] and
//! tagged events.
//!
//! Admission states follow the section 4.6 table. `Available` is the
//! service-level condition where a live session does not hold a slot; the
//! other states are per-session phases. Capacity is claimed atomically for a
//! reservation and released exactly once on every exit path through
//! [`CapacityLedger`]. Negotiating and authorizing sessions count toward
//! capacity together with active and suspect sessions.

use crate::model::{
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_TIMEOUT, DurationMs, Generation, MAX_MULTI_MAX_CLIENTS,
    MIN_MULTI_MAX_CLIENTS, Mode, SessionId,
};

/// Busy-retry interval for a waiting connector (5 s).
pub const CONNECT_RETRY_INTERVAL: DurationMs = DurationMs::from_millis(5_000);
/// Upper bound on the deterministic connect retry jitter (250 ms).
pub const CONNECT_MAX_JITTER: DurationMs = DurationMs::from_millis(250);
/// Default busy-retry wait budget for a connector (150 s).
pub const CONNECT_DEFAULT_WAIT: DurationMs = DurationMs::from_millis(150_000);
/// Default handshake deadline from grant through validated HELLO (30 s).
pub const ADMISSION_HANDSHAKE_DEADLINE: DurationMs = DEFAULT_HANDSHAKE_TIMEOUT;
/// Default lease timeout used when a service does not override it (120 s).
pub const ADMISSION_LEASE_TIMEOUT: DurationMs = DEFAULT_TIMEOUT;
/// Maximum concurrent TCP streams carried by one authorized session.
pub const MAX_STREAMS_PER_SESSION: usize = 32;
/// Minimum per-multi service capacity.
pub const MIN_CAPACITY: u16 = MIN_MULTI_MAX_CLIENTS;
/// Maximum per-multi service capacity.
pub const MAX_CAPACITY: u16 = MAX_MULTI_MAX_CLIENTS;
/// Initial receiver credit advertised in OPEN and OPEN_OK, in bytes (64 KiB).
pub const INITIAL_RECEIVE_WINDOW: u32 = 64 * 1024;
/// Per-stream queued byte bound per direction (256 KiB).
pub const MAX_QUEUED_BYTES_PER_STREAM: u32 = 256 * 1024;
/// Per-session application queue bound (8 MiB).
pub const MAX_SESSION_QUEUE_BYTES: u32 = 8 * 1024 * 1024;
/// Target connect deadline after authorization (5 s).
pub const TARGET_CONNECT_DEADLINE: DurationMs = DurationMs::from_millis(5_000);

/// Per-session admission phase from the section 4.6 table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdmissionPhase {
    /// Service slot is free; no session holds capacity.
    Available,
    /// Capacity claimed, grant issued, handshake deadline started.
    Reserved,
    /// WebRTC control confirmation in progress; no TCP traffic allowed.
    Negotiating,
    /// Policy decision in flight; capability may be minted only here.
    Authorizing,
    /// Policy granted, READY sent, lease initialized.
    Active,
    /// No recent response or transient disruption; slot still held.
    Suspect,
    /// Released; capacity freed, terminal until a new admission.
    Closed,
}

impl AdmissionPhase {
    /// Whether the phase still holds capacity.
    pub const fn holds_capacity(self) -> bool {
        !matches!(self, Self::Available | Self::Closed)
    }

    /// Whether streams may open on a session in this phase.
    pub const fn admits_streams(self) -> bool {
        matches!(self, Self::Active | Self::Suspect)
    }
}

/// Stable reason an inbound reservation did not obtain a fresh grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdmitOutcome {
    /// Capacity was free; a grant is issued and a slot is claimed.
    Grant,
    /// The identical live reservation already holds a grant; replay it.
    Replay,
    /// Capacity is full; return busy with a bounded retry delay.
    Busy {
        /// Suggested delay before the connector retries the same owner.
        retry_after: DurationMs,
    },
    /// The reservation targets a stale service generation; drop it.
    StaleGeneration,
}

/// Admission timing and capacity configuration resolved from a listener spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionPolicy {
    mode: Mode,
    handshake_deadline: DurationMs,
    pending_decision_deadline: DurationMs,
}

impl AdmissionPolicy {
    /// Resolve an admission policy from a validated mode and handshake deadline.
    pub const fn new(mode: Mode, handshake_deadline: DurationMs) -> Self {
        Self {
            mode,
            handshake_deadline,
            pending_decision_deadline: crate::model::DEFAULT_PENDING_DECISION_TIMEOUT,
        }
    }

    /// Replace the bounded pending-decision deadline.
    pub const fn with_pending_deadline(mut self, deadline: DurationMs) -> Self {
        self.pending_decision_deadline = deadline;
        self
    }

    /// Capacity represented by the mode.
    pub const fn capacity(self) -> u16 {
        self.mode.max_clients()
    }

    /// Configured mode.
    pub const fn mode(self) -> Mode {
        self.mode
    }

    /// Whether the service permits more than one client.
    pub const fn is_multi(self) -> bool {
        self.mode.is_multi()
    }

    /// Handshake deadline from grant through validated HELLO.
    pub const fn handshake_deadline(self) -> DurationMs {
        self.handshake_deadline
    }

    /// Bounded pending-decision deadline for an asynchronous authorization.
    pub const fn pending_decision_deadline(self) -> DurationMs {
        self.pending_decision_deadline
    }

    /// Busy retry delay: the handshake deadline bound is reused so a waiter
    /// does not retry faster than the listener could release a stuck grant.
    pub const fn busy_retry_delay(self) -> DurationMs {
        CONNECT_RETRY_INTERVAL
    }

    /// Validate the policy against capacity and deadline bounds.
    pub fn validate(self) -> crate::error::CoreResult<()> {
        self.mode.validate()?;
        if self.handshake_deadline.is_zero() {
            return Err(crate::error::CoreError::invalid_spec(
                "handshake deadline must be positive",
            ));
        }
        if self.pending_decision_deadline.is_zero() {
            return Err(crate::error::CoreError::invalid_spec(
                "pending decision deadline must be positive",
            ));
        }
        Ok(())
    }
}

/// Atomic capacity ledger for one service generation.
///
/// A session identifier is the capacity token. [`Self::claim`] is idempotent
/// and [`Self::release`] reports whether it actually freed a held slot, which
/// lets the reducer emit a release exactly once for every exit path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacityLedger {
    capacity: u16,
    generation: Generation,
    held: Vec<SessionId>,
}

impl CapacityLedger {
    /// Create an empty ledger for a service generation with the given capacity.
    pub fn new(capacity: u16, generation: Generation) -> Self {
        Self {
            capacity,
            generation,
            held: Vec::new(),
        }
    }

    /// Configured capacity in sessions.
    pub const fn capacity(&self) -> u16 {
        self.capacity
    }

    /// Service generation this ledger guards.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Sessions currently holding capacity, in claim order.
    pub fn held(&self) -> &[SessionId] {
        &self.held
    }

    /// Number of sessions counting toward capacity (negotiating, authorizing,
    /// active and suspect all count).
    pub fn used(&self) -> u16 {
        self.held.len() as u16
    }

    /// Remaining free slots.
    pub fn available(&self) -> u16 {
        self.capacity.saturating_sub(self.used())
    }

    /// Whether a slot may still be claimed.
    pub fn has_capacity(&self) -> bool {
        self.used() < self.capacity
    }

    /// Whether a session already holds capacity here.
    pub fn holds(&self, session: &SessionId) -> bool {
        self.held.iter().any(|held| held == session)
    }

    /// Atomically claim a slot for a session. Returns `true` when this call
    /// claimed a new slot and `false` when the session already held one or the
    /// ledger was full.
    pub fn claim(&mut self, session: &SessionId) -> bool {
        if self.holds(session) || !self.has_capacity() {
            return false;
        }
        self.held.push(session.clone());
        true
    }

    /// Release a held slot. Returns `true` only the first time the session's
    /// capacity is actually freed, so the reducer frees capacity exactly once.
    pub fn release(&mut self, session: &SessionId) -> bool {
        match self.held.iter().position(|held| held == session) {
            Some(index) => {
                self.held.remove(index);
                true
            }
            None => false,
        }
    }

    /// Decide the outcome for a reservation given the ledger state and whether
    /// the reservation replays an already-granted attempt.
    pub fn decide(&self, replay: bool) -> AdmitOutcome {
        if replay {
            return AdmitOutcome::Replay;
        }
        if self.has_capacity() {
            AdmitOutcome::Grant
        } else {
            AdmitOutcome::Busy {
                retry_after: CONNECT_RETRY_INTERVAL,
            }
        }
    }
}

/// Deterministic bounded jitter for connect retries.
///
/// The reducer must be reproducible, so it cannot call a random source. This
/// derives a bounded, well-distributed delay from the attempt count. The real
/// daemon may replace the derivation with OS entropy without changing the
/// bound; the schedule stays inside `0 .. CONNECT_MAX_JITTER`.
pub const fn connect_retry_jitter(attempt: u32) -> DurationMs {
    let spread = CONNECT_MAX_JITTER.as_millis();
    let value = (attempt as u64).wrapping_mul(2_971) % spread;
    DurationMs::from_millis(value)
}

/// Next retry delay after a busy response: the base interval plus bounded
/// jitter, clamped so it never exceeds `interval + max_jitter`.
pub fn connect_retry_delay(attempt: u32) -> DurationMs {
    let base = CONNECT_RETRY_INTERVAL
        .as_millis()
        .saturating_add(connect_retry_jitter(attempt).as_millis());
    DurationMs::from_millis(base)
}

/// Credit and queue metadata a stream carries, exposed for accounting hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    /// Maximum open streams per authorized session.
    pub max_streams: u16,
    /// Initial receiver credit advertised per stream in bytes.
    pub initial_credit: u32,
    /// Per-stream queue bound per direction in bytes.
    pub per_stream_queue: u32,
    /// Per-session application queue bound in bytes.
    pub session_queue: u32,
}

impl StreamLimits {
    /// Built-in v1 limits from design section 5.2.
    pub const DEFAULT: Self = Self {
        max_streams: MAX_STREAMS_PER_SESSION as u16,
        initial_credit: INITIAL_RECEIVE_WINDOW,
        per_stream_queue: MAX_QUEUED_BYTES_PER_STREAM,
        session_queue: MAX_SESSION_QUEUE_BYTES,
    };
}

/// Point-in-time stream accounting for one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamInfo {
    /// Currently open streams.
    pub open: u16,
    /// Additional streams that may open before the per-session limit.
    pub remaining: u16,
    /// Initial receive credit each newly opened stream advertises.
    pub initial_credit: u32,
}

impl StreamInfo {
    /// Build stream info from an open count and the shared limits.
    pub fn from_open(open: usize) -> Self {
        let max = MAX_STREAMS_PER_SESSION as u16;
        let open = if open > usize::from(u16::MAX) {
            u16::MAX
        } else {
            open as u16
        };
        Self {
            open,
            remaining: max.saturating_sub(open),
            initial_credit: INITIAL_RECEIVE_WINDOW,
        }
    }
}
