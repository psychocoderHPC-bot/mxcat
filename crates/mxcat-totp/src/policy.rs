// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Pure rate-limit, replay, rotation and durable compare-and-update policy
//! helpers.
//!
//! The runtime owns durable persistence and suspend-aware monotonic deadlines.
//! This module provides the pure state types, versioned serialization,
//! compare-and-update contract and reference in-memory store. TOTP steps use
//! wall-clock Unix time only; the rate helper takes injected monotonic seconds
//! from the runtime.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{PolicyError, RateDenied};

/// Current policy record schema version.
pub const POLICY_SCHEMA_VERSION: u32 = 1;
/// Maximum attempts per session.
pub const RATE_SESSION_MAX_ATTEMPTS: u32 = 3;
/// Maximum failures per peer and factor in the failure window.
pub const RATE_PEER_FACTOR_MAX_FAILURES: u32 = 5;
/// Maximum failures per factor in the failure window.
pub const RATE_FACTOR_MAX_FAILURES: u32 = 10;
/// Failure window length in injected monotonic seconds.
pub const RATE_FAILURE_WINDOW_SECS: u64 = 300;
/// Cooldown length after a threshold is reached.
pub const RATE_COOLDOWN_SECS: u64 = 300;
/// Absolute authorization phase deadline in milliseconds.
pub const CHALLENGE_DEADLINE_MS: u64 = 60_000;
/// Pending enrollment seed lifetime in seconds.
pub const ENROLLMENT_PENDING_TTL_SECS: u64 = 300;
/// Maximum invalid enrollment confirmations before discarding a pending seed.
pub const ENROLLMENT_MAX_FAILED_CONFIRMATIONS: u32 = 3;
/// Challenge identifier length in bytes.
pub const CHALLENGE_ID_BYTES: usize = 16;
/// Maximum control frame size for TOTP authentication frames.
pub const MAX_AUTH_FRAME_BYTES: usize = 1024;
/// Maximum compare-and-swap retries for a durable high-water update.
pub const MAX_REPLAY_CAS_RETRIES: usize = 4;

#[derive(Deserialize)]
struct SchemaPeek {
    schema_version: u32,
}

/// Durable replay high-water state for one factor generation.
///
/// Accepted steps must be strictly greater than the stored high-water mark.
/// A backward wall-clock change therefore cannot reuse an accepted step, and a
/// previously accepted future step delays the next usable code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayState {
    /// State schema version.
    pub schema_version: u32,
    /// Secret generation the high-water mark belongs to.
    pub generation: u64,
    /// Highest consumed TOTP step, if any.
    pub high_water_step: Option<u64>,
}

/// Outcome of a pure replay compare-and-update calculation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayAcceptance {
    /// Updated state to commit durably before admission.
    pub state: ReplayState,
    /// Accepted step number.
    pub consumed_step: u64,
    /// Previous high-water mark.
    pub previous_high_water: Option<u64>,
}

impl ReplayAcceptance {
    /// Accepted step number.
    pub const fn consumed_step(&self) -> u64 {
        self.consumed_step
    }

    /// Previous high-water mark.
    pub const fn previous_high_water(&self) -> Option<u64> {
        self.previous_high_water
    }
}

impl ReplayState {
    /// Create empty replay state for a generation.
    ///
    /// # Errors
    ///
    /// Rejects generation zero.
    pub fn new(generation: u64) -> Result<Self, PolicyError> {
        if generation == 0 {
            return Err(PolicyError::InvalidState);
        }
        Ok(Self {
            schema_version: POLICY_SCHEMA_VERSION,
            generation,
            high_water_step: None,
        })
    }

    /// Validate schema version and generation.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidSchemaVersion`] or
    /// [`PolicyError::InvalidState`].
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(PolicyError::InvalidSchemaVersion);
        }
        if self.generation == 0 {
            return Err(PolicyError::InvalidState);
        }
        Ok(())
    }

    /// Rotate to the next generation, clearing the old high-water mark.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::GenerationOverflow`] on overflow.
    pub fn rotate(&self) -> Result<Self, PolicyError> {
        self.validate()?;
        let next = self
            .generation
            .checked_add(1)
            .ok_or(PolicyError::GenerationOverflow)?;
        Self::new(next)
    }

    /// Check and calculate the next state for a candidate step.
    ///
    /// Steps equal to or older than the high-water mark are rejected, as are
    /// submissions carrying an older generation.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::StaleGeneration`] or
    /// [`PolicyError::StepAlreadyConsumedOrOlder`].
    pub fn check_and_accept(
        &self,
        generation: u64,
        step: u64,
    ) -> Result<ReplayAcceptance, PolicyError> {
        self.validate()?;
        if generation != self.generation {
            return Err(PolicyError::StaleGeneration);
        }
        if let Some(high) = self.high_water_step
            && step <= high
        {
            return Err(PolicyError::StepAlreadyConsumedOrOlder);
        }
        Ok(ReplayAcceptance {
            state: Self {
                schema_version: POLICY_SCHEMA_VERSION,
                generation: self.generation,
                high_water_step: Some(step),
            },
            consumed_step: step,
            previous_high_water: self.high_water_step,
        })
    }

    /// Serialize to versioned bytes.
    ///
    /// # Errors
    ///
    /// Returns validation or encoding errors.
    pub fn to_bytes(&self) -> Result<Vec<u8>, PolicyError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| PolicyError::InvalidState)
    }

    /// Parse versioned bytes, rejecting unknown versions or fields.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidSchemaVersion`] or
    /// [`PolicyError::InvalidState`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        let peek: SchemaPeek =
            serde_json::from_slice(bytes).map_err(|_| PolicyError::InvalidState)?;
        if peek.schema_version != POLICY_SCHEMA_VERSION {
            return Err(PolicyError::InvalidSchemaVersion);
        }
        let state: Self = serde_json::from_slice(bytes).map_err(|_| PolicyError::InvalidState)?;
        state.validate()?;
        Ok(state)
    }
}

/// Compare-and-swap result for a durable high-water store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasOutcome {
    /// The next state was durably committed.
    Applied,
    /// The stored state differed from the expected state; nothing was written.
    Conflict,
}

/// Durable serialized compare-and-update contract for replay high-water marks.
///
/// Implementations must serialize updates for the same factor and commit
/// `next` durably before returning [`CasOutcome::Applied`]. A failed commit
/// must leave the previous state intact and return an error.
pub trait HighWaterStore {
    /// Load the durable state for a factor, or `None` when none exists.
    ///
    /// # Errors
    ///
    /// Returns storage or validation errors.
    fn load(&self, factor: &str) -> Result<Option<ReplayState>, PolicyError>;

    /// Compare the current state with `expected` and durably store `next`.
    ///
    /// # Errors
    ///
    /// Returns storage or validation errors.
    fn compare_and_swap(
        &mut self,
        factor: &str,
        expected: Option<&ReplayState>,
        next: &ReplayState,
    ) -> Result<CasOutcome, PolicyError>;
}

/// Verify and durably record a step through a [`HighWaterStore`].
///
/// Retries a bounded number of compare-and-swap conflicts and rejects replays
/// and stale generations. The caller must only admit the session after this
/// returns successfully.
///
/// # Errors
///
/// Returns replay, stale generation, contention or storage errors.
pub fn accept_step_durable<S: HighWaterStore + ?Sized>(
    store: &mut S,
    factor: &str,
    generation: u64,
    step: u64,
) -> Result<ReplayAcceptance, PolicyError> {
    for _ in 0..MAX_REPLAY_CAS_RETRIES {
        let current = store.load(factor)?;
        let base = match &current {
            Some(state) => {
                state.validate()?;
                if state.generation > generation {
                    return Err(PolicyError::StaleGeneration);
                }
                if state.generation == generation {
                    state.clone()
                } else {
                    ReplayState::new(generation)?
                }
            }
            None => ReplayState::new(generation)?,
        };
        let acceptance = base.check_and_accept(generation, step)?;
        match store.compare_and_swap(factor, current.as_ref(), &acceptance.state)? {
            CasOutcome::Applied => return Ok(acceptance),
            CasOutcome::Conflict => continue,
        }
    }
    Err(PolicyError::Contention)
}

/// In-memory reference implementation of [`HighWaterStore`] for tests and
/// fixtures. Runtime production persistence uses a durable transactional store.
#[derive(Debug, Default)]
pub struct MemoryHighWaterStore {
    states: BTreeMap<String, ReplayState>,
}

impl MemoryHighWaterStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Restore persisted bytes for a factor, as after a daemon restart.
    ///
    /// # Errors
    ///
    /// Returns decoding or validation errors.
    pub fn put_persisted(
        &mut self,
        factor: impl Into<String>,
        bytes: &[u8],
    ) -> Result<(), PolicyError> {
        let state = ReplayState::from_bytes(bytes)?;
        self.states.insert(factor.into(), state);
        Ok(())
    }

    /// Export persisted bytes for a factor.
    ///
    /// # Errors
    ///
    /// Returns encoding or validation errors.
    pub fn export(&self, factor: &str) -> Result<Option<Vec<u8>>, PolicyError> {
        self.states
            .get(factor)
            .map(ReplayState::to_bytes)
            .transpose()
    }
}

impl HighWaterStore for MemoryHighWaterStore {
    fn load(&self, factor: &str) -> Result<Option<ReplayState>, PolicyError> {
        Ok(self.states.get(factor).cloned())
    }

    fn compare_and_swap(
        &mut self,
        factor: &str,
        expected: Option<&ReplayState>,
        next: &ReplayState,
    ) -> Result<CasOutcome, PolicyError> {
        next.validate()?;
        let current = self.states.get(factor);
        let matches = match (current, expected) {
            (None, None) => true,
            (Some(left), Some(right)) => left == right,
            _ => false,
        };
        if !matches {
            return Ok(CasOutcome::Conflict);
        }
        self.states.insert(factor.to_string(), next.clone());
        Ok(CasOutcome::Applied)
    }
}

/// Fixed-size failure counter window in injected monotonic seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct FailureWindow {
    /// Failure count.
    pub failures: u32,
    /// Start timestamp of the active window.
    pub window_start_secs: Option<u64>,
}

impl FailureWindow {
    /// Active failures at `now_secs`; expired windows count as zero.
    pub fn active_failures(&self, now_secs: u64) -> u32 {
        match self.window_start_secs {
            Some(start)
                if now_secs >= start
                    && now_secs.saturating_sub(start) < RATE_FAILURE_WINDOW_SECS =>
            {
                self.failures
            }
            _ => 0,
        }
    }

    /// Record a failure and return the active count after the update.
    pub fn record_failure(&mut self, now_secs: u64) -> u32 {
        match self.window_start_secs {
            Some(start)
                if now_secs >= start
                    && now_secs.saturating_sub(start) < RATE_FAILURE_WINDOW_SECS =>
            {
                self.failures = self.failures.saturating_add(1);
            }
            _ => {
                self.window_start_secs = Some(now_secs);
                self.failures = 1;
            }
        }
        self.failures
    }

    fn prune(&mut self, now_secs: u64) {
        if self.active_failures(now_secs) == 0 {
            *self = Self::default();
        }
    }
}

/// Per-session attempt counter with a fixed three-attempt limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SessionAttempts {
    /// Failed attempts recorded in this session.
    pub attempts: u32,
}

impl SessionAttempts {
    /// Create a fresh session counter.
    pub const fn new() -> Self {
        Self { attempts: 0 }
    }

    /// Check whether another attempt is permitted.
    ///
    /// # Errors
    ///
    /// Returns [`RateDenied::SessionLimit`] when three attempts were used.
    pub const fn check(&self) -> Result<(), RateDenied> {
        if self.attempts >= RATE_SESSION_MAX_ATTEMPTS {
            Err(RateDenied::SessionLimit)
        } else {
            Ok(())
        }
    }

    /// Record a failed attempt and return the remaining attempts.
    ///
    /// # Errors
    ///
    /// Returns [`RateDenied::SessionLimit`] when the third attempt is reached.
    pub const fn record_failure(&mut self) -> Result<u32, RateDenied> {
        self.attempts = self.attempts.saturating_add(1);
        let remaining = RATE_SESSION_MAX_ATTEMPTS.saturating_sub(self.attempts);
        if remaining == 0 {
            Err(RateDenied::SessionLimit)
        } else {
            Ok(remaining)
        }
    }

    /// Reset the counter for a new session.
    pub const fn reset(&mut self) {
        self.attempts = 0;
    }
}

/// Five-minute cooldown state in injected monotonic seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Cooldown {
    /// End timestamp while a cooldown is active.
    pub until_secs: Option<u64>,
}

impl Cooldown {
    /// Create an inactive cooldown.
    pub const fn new() -> Self {
        Self { until_secs: None }
    }

    /// Whether the cooldown is active at `now_secs`.
    pub fn is_active(&self, now_secs: u64) -> bool {
        matches!(self.until_secs, Some(until) if now_secs < until)
    }

    /// Check whether the cooldown permits an attempt.
    ///
    /// # Errors
    ///
    /// Returns [`RateDenied::Cooldown`] while active.
    pub fn check(&self, now_secs: u64) -> Result<(), RateDenied> {
        if self.is_active(now_secs) {
            Err(RateDenied::Cooldown)
        } else {
            Ok(())
        }
    }

    /// Start a five-minute cooldown from `now_secs`.
    pub fn activate(&mut self, now_secs: u64) -> u64 {
        let until = now_secs.saturating_add(RATE_COOLDOWN_SECS);
        self.until_secs = Some(until);
        until
    }

    /// Clear the cooldown.
    pub fn clear(&mut self) {
        self.until_secs = None;
    }
}

/// Result of recording a failed verification attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateAttempt {
    /// Remaining attempts in this session.
    pub session_attempts_remaining: u32,
    /// Active cooldown end timestamp, if any.
    pub cooldown_until_secs: Option<u64>,
}

/// Fixed-size rate state combining session attempts, peer/factor failures,
/// factor failures and cooldown.
///
/// The state has no unbounded collections. The runtime persists and serializes
/// updates across shared profiles and will normally keep the peer and factor
/// windows in their own transactional records; this type is the pure policy
/// calculation for one verification context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateState {
    /// State schema version.
    pub schema_version: u32,
    /// Last monotonic timestamp observed; clamps backward inputs.
    pub last_seen_secs: u64,
    /// Failed attempts in this session.
    pub session_attempts: u32,
    /// Failures for this peer and factor.
    pub peer_factor_failures: FailureWindow,
    /// Failures across the factor.
    pub factor_failures: FailureWindow,
    /// Active cooldown end timestamp.
    pub cooldown_until_secs: Option<u64>,
}

impl Default for RateState {
    fn default() -> Self {
        Self::new()
    }
}

impl RateState {
    /// Create fresh rate state.
    pub const fn new() -> Self {
        Self {
            schema_version: POLICY_SCHEMA_VERSION,
            last_seen_secs: 0,
            session_attempts: 0,
            peer_factor_failures: FailureWindow {
                failures: 0,
                window_start_secs: None,
            },
            factor_failures: FailureWindow {
                failures: 0,
                window_start_secs: None,
            },
            cooldown_until_secs: None,
        }
    }

    /// Validate the schema version.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidSchemaVersion`].
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(PolicyError::InvalidSchemaVersion);
        }
        Ok(())
    }

    /// Whether the persisted monotonic timestamp lies ahead of `now_secs`,
    /// indicating that the runtime clock origin was reset between runs.
    pub const fn clock_origin_rolled_back(&self, now_secs: u64) -> bool {
        self.last_seen_secs > now_secs
    }

    fn effective_now(&self, now_secs: u64) -> u64 {
        now_secs.max(self.last_seen_secs)
    }

    fn cooldown_expired(&self, now_secs: u64) -> bool {
        matches!(self.cooldown_until_secs, Some(until) if now_secs >= until)
    }

    fn effective_session_attempts(&self, now_secs: u64) -> u32 {
        if self.cooldown_expired(now_secs) {
            0
        } else {
            self.session_attempts
        }
    }

    fn advance(&mut self, now_secs: u64) -> u64 {
        let now = self.effective_now(now_secs);
        self.last_seen_secs = now;
        if self.cooldown_expired(now) {
            self.cooldown_until_secs = None;
            self.session_attempts = 0;
        }
        self.peer_factor_failures.prune(now);
        self.factor_failures.prune(now);
        now
    }

    /// Check whether an attempt is currently allowed.
    ///
    /// An elapsed cooldown resets the per-session attempt count logically for
    /// this check, matching the state updates applied by `advance`, without
    /// mutating the state.
    ///
    /// # Errors
    ///
    /// Returns the applicable [`RateDenied`] reason.
    pub fn check(&self, now_secs: u64) -> Result<(), RateDenied> {
        let now = self.effective_now(now_secs);
        if let Some(until) = self.cooldown_until_secs
            && now < until
        {
            return Err(RateDenied::Cooldown);
        }
        if self.effective_session_attempts(now) >= RATE_SESSION_MAX_ATTEMPTS {
            return Err(RateDenied::SessionLimit);
        }
        if self.peer_factor_failures.active_failures(now) >= RATE_PEER_FACTOR_MAX_FAILURES {
            return Err(RateDenied::PeerFactorLimit);
        }
        if self.factor_failures.active_failures(now) >= RATE_FACTOR_MAX_FAILURES {
            return Err(RateDenied::FactorLimit);
        }
        Ok(())
    }

    /// Record a failed attempt and update counters and cooldown.
    ///
    /// The per-session limit denies further attempts in that session. Reaching
    /// the peer+factor or factor failure threshold returns the applicable
    /// [`RateDenied`] and starts a five-minute cooldown.
    ///
    /// # Errors
    ///
    /// Returns [`RateDenied`] when the attempt is refused or reaches a
    /// threshold.
    pub fn record_failure(&mut self, now_secs: u64) -> Result<RateAttempt, RateDenied> {
        let now = self.advance(now_secs);
        self.check(now)?;
        self.session_attempts = self.session_attempts.saturating_add(1);
        let peer_failures = self.peer_factor_failures.record_failure(now);
        let factor_failures = self.factor_failures.record_failure(now);
        let mut denied = None;
        if peer_failures >= RATE_PEER_FACTOR_MAX_FAILURES {
            denied = Some(RateDenied::PeerFactorLimit);
        }
        if factor_failures >= RATE_FACTOR_MAX_FAILURES {
            denied = Some(RateDenied::FactorLimit);
        }
        if denied.is_none() && self.session_attempts >= RATE_SESSION_MAX_ATTEMPTS {
            denied = Some(RateDenied::SessionLimit);
        }
        if matches!(
            denied,
            Some(RateDenied::PeerFactorLimit | RateDenied::FactorLimit)
        ) {
            self.cooldown_until_secs = Some(now.saturating_add(RATE_COOLDOWN_SECS));
        }
        match denied {
            Some(reason) => Err(reason),
            None => Ok(RateAttempt {
                session_attempts_remaining: RATE_SESSION_MAX_ATTEMPTS
                    .saturating_sub(self.session_attempts),
                cooldown_until_secs: self.cooldown_until_secs,
            }),
        }
    }

    /// Reset the per-session attempt count after a successful verification.
    ///
    /// Failure windows remain intact so brute force across sessions stays
    /// bounded.
    pub fn record_success(&mut self, now_secs: u64) {
        self.advance(now_secs);
        self.session_attempts = 0;
    }

    /// Start a new session, resetting only the per-session attempt counter.
    ///
    /// Failure windows and cooldown remain in effect across sessions.
    pub fn start_new_session(&mut self) {
        self.session_attempts = 0;
    }

    /// Serialize to versioned bytes.
    ///
    /// # Errors
    ///
    /// Returns validation or encoding errors.
    pub fn to_bytes(&self) -> Result<Vec<u8>, PolicyError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| PolicyError::InvalidState)
    }

    /// Parse versioned bytes, rejecting unknown versions or fields.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidSchemaVersion`] or
    /// [`PolicyError::InvalidState`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        let peek: SchemaPeek =
            serde_json::from_slice(bytes).map_err(|_| PolicyError::InvalidState)?;
        if peek.schema_version != POLICY_SCHEMA_VERSION {
            return Err(PolicyError::InvalidSchemaVersion);
        }
        let state: Self = serde_json::from_slice(bytes).map_err(|_| PolicyError::InvalidState)?;
        state.validate()?;
        Ok(state)
    }
}

/// Nonzero secret generation identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct SecretGeneration(u64);

impl<'de> Deserialize<'de> for SecretGeneration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = u64::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

impl SecretGeneration {
    /// Initial generation for a freshly enrolled profile.
    pub const fn initial() -> Self {
        Self(1)
    }

    /// Construct a generation from a nonzero value.
    ///
    /// # Errors
    ///
    /// Rejects zero.
    pub fn new(value: u64) -> Result<Self, PolicyError> {
        if value == 0 {
            return Err(PolicyError::InvalidState);
        }
        Ok(Self(value))
    }

    /// Numeric generation value.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Next generation, used for rotation.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::GenerationOverflow`] on overflow.
    pub fn next(self) -> Result<Self, PolicyError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(PolicyError::GenerationOverflow)
    }
}

/// Versioned rotation metadata used to invalidate old grants and challenges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotationMetadata {
    /// Metadata schema version.
    pub schema_version: u32,
    /// Current secret generation.
    pub generation: SecretGeneration,
}

impl Default for RotationMetadata {
    fn default() -> Self {
        Self::new()
    }
}

impl RotationMetadata {
    /// Create metadata at the initial generation.
    pub const fn new() -> Self {
        Self {
            schema_version: POLICY_SCHEMA_VERSION,
            generation: SecretGeneration::initial(),
        }
    }

    /// Validate the schema version.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidSchemaVersion`].
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(PolicyError::InvalidSchemaVersion);
        }
        Ok(())
    }

    /// Advance to the next generation and return it.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::GenerationOverflow`] on overflow.
    pub fn rotate(&mut self) -> Result<SecretGeneration, PolicyError> {
        self.validate()?;
        let next = self.generation.next()?;
        self.generation = next;
        Ok(next)
    }

    /// Whether a grant or challenge carrying `generation` is still current.
    pub fn is_current(&self, generation: SecretGeneration) -> bool {
        self.generation == generation
    }

    /// Whether a grant or challenge carrying `generation` is invalidated.
    pub fn invalidates(&self, generation: SecretGeneration) -> bool {
        !self.is_current(generation)
    }
}

/// Policy for the bounded pending-enrollment confirmation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrollmentPolicy;

impl EnrollmentPolicy {
    /// Whether a pending enrollment at `started_secs` has expired at
    /// `now_secs` on the runtime monotonic clock.
    pub const fn expired(started_secs: u64, now_secs: u64) -> bool {
        now_secs.saturating_sub(started_secs) >= ENROLLMENT_PENDING_TTL_SECS
    }

    /// Whether invalid confirmations have reached the discard threshold.
    pub const fn must_discard(invalid_confirmations: u32) -> bool {
        invalid_confirmations >= ENROLLMENT_MAX_FAILED_CONFIRMATIONS
    }
}
