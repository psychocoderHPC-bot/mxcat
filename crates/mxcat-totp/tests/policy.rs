// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Replay high-water, rotation invalidation and rate policy tests.

use mxcat_totp::{
    CasOutcome, Cooldown, EnrollmentPolicy, FailureWindow, HighWaterStore, MemoryHighWaterStore,
    PolicyError, RATE_COOLDOWN_SECS, RATE_FACTOR_MAX_FAILURES, RATE_FAILURE_WINDOW_SECS,
    RATE_PEER_FACTOR_MAX_FAILURES, RATE_SESSION_MAX_ATTEMPTS, RateDenied, RateState, ReplayState,
    RotationMetadata, SecretGeneration, SessionAttempts, accept_step_durable,
};

#[test]
fn replay_monotonic_high_water_rejects_equal_and_older() {
    let state = ReplayState::new(1).expect("state");
    assert_eq!(state.high_water_step, None);
    let accepted = state.check_and_accept(1, 100).expect("accept 100");
    assert_eq!(accepted.consumed_step(), 100);
    assert_eq!(accepted.previous_high_water(), None);
    assert_eq!(
        accepted.state,
        ReplayState {
            schema_version: 1,
            generation: 1,
            high_water_step: Some(100),
        }
    );
    assert_eq!(
        accepted.state.check_and_accept(1, 100),
        Err(PolicyError::StepAlreadyConsumedOrOlder)
    );
    assert_eq!(
        accepted.state.check_and_accept(1, 99),
        Err(PolicyError::StepAlreadyConsumedOrOlder)
    );
    let newer = accepted.state.check_and_accept(1, 101).expect("accept 101");
    assert_eq!(newer.previous_high_water(), Some(100));
    assert_eq!(newer.state.high_water_step, Some(101));
    assert_eq!(
        accepted.state.check_and_accept(2, 102),
        Err(PolicyError::StaleGeneration)
    );
    assert!(ReplayState::new(0).is_err());
}

#[test]
fn replay_rotation_clears_high_water_and_invalidates_old() {
    let state = ReplayState::new(1).expect("state");
    let accepted = state.check_and_accept(1, 500).expect("accept");
    let rotated = accepted.state.rotate().expect("rotate");
    assert_eq!(rotated.generation, 2);
    assert_eq!(rotated.high_water_step, None);
    assert_eq!(
        rotated.check_and_accept(1, 501),
        Err(PolicyError::StaleGeneration)
    );
    let accepted2 = rotated
        .check_and_accept(2, 1)
        .expect("generation 2 accepts");
    assert_eq!(
        accepted2.state.check_and_accept(2, 1),
        Err(PolicyError::StepAlreadyConsumedOrOlder)
    );
}

#[test]
fn replay_serialization_and_restart_fixture() {
    let state = ReplayState::new(1)
        .expect("state")
        .check_and_accept(1, 250)
        .expect("accept")
        .state;
    let bytes = state.to_bytes().expect("bytes");
    let restored = ReplayState::from_bytes(&bytes).expect("restore");
    assert_eq!(restored, state);
    assert_eq!(
        restored.check_and_accept(1, 250),
        Err(PolicyError::StepAlreadyConsumedOrOlder)
    );

    let mut store = MemoryHighWaterStore::new();
    let accepted = accept_step_durable(&mut store, "factor", 1, 250).expect("durable accept");
    assert_eq!(accepted.consumed_step(), 250);
    assert_eq!(
        accept_step_durable(&mut store, "factor", 1, 250),
        Err(PolicyError::StepAlreadyConsumedOrOlder)
    );
    let exported = store.export("factor").expect("export").expect("present");

    // Simulated daemon restart: reload persisted high-water state.
    let mut restarted = MemoryHighWaterStore::new();
    restarted
        .put_persisted("factor", &exported)
        .expect("persist restore");
    assert_eq!(
        accept_step_durable(&mut restarted, "factor", 1, 249),
        Err(PolicyError::StepAlreadyConsumedOrOlder)
    );
    assert_eq!(
        accept_step_durable(&mut restarted, "factor", 1, 250),
        Err(PolicyError::StepAlreadyConsumedOrOlder)
    );
    let next = accept_step_durable(&mut restarted, "factor", 1, 251).expect("next step");
    assert_eq!(next.consumed_step(), 251);
}

struct ConflictOnceStore {
    inner: MemoryHighWaterStore,
    conflicts: usize,
}

impl HighWaterStore for ConflictOnceStore {
    fn load(&self, factor: &str) -> Result<Option<ReplayState>, PolicyError> {
        self.inner.load(factor)
    }

    fn compare_and_swap(
        &mut self,
        factor: &str,
        expected: Option<&ReplayState>,
        next: &ReplayState,
    ) -> Result<CasOutcome, PolicyError> {
        if self.conflicts > 0 {
            self.conflicts -= 1;
            return Ok(CasOutcome::Conflict);
        }
        self.inner.compare_and_swap(factor, expected, next)
    }
}

#[test]
fn durable_cas_retries_conflict_and_bounds_contention() {
    let mut retry = ConflictOnceStore {
        inner: MemoryHighWaterStore::new(),
        conflicts: 1,
    };
    let accepted = accept_step_durable(&mut retry, "factor", 1, 42).expect("retry succeeds");
    assert_eq!(accepted.consumed_step(), 42);

    let mut always = ConflictOnceStore {
        inner: MemoryHighWaterStore::new(),
        conflicts: usize::MAX,
    };
    assert_eq!(
        accept_step_durable(&mut always, "factor", 1, 42),
        Err(PolicyError::Contention)
    );
}

#[test]
fn rotation_metadata_invalidates_old_challenges() {
    let mut metadata = RotationMetadata::new();
    let first = SecretGeneration::initial();
    assert!(metadata.is_current(first));
    assert!(!metadata.invalidates(first));
    let second = metadata.rotate().expect("rotate");
    assert_eq!(second.get(), 2);
    assert!(metadata.invalidates(first));
    assert!(metadata.is_current(second));
    assert!(SecretGeneration::new(0).is_err());
}

#[test]
fn rotation_metadata_rejects_zero_generation_on_deserialize() {
    assert!(serde_json::from_str::<SecretGeneration>("0").is_err());
    assert_eq!(
        serde_json::from_str::<SecretGeneration>("1").expect("generation 1"),
        SecretGeneration::initial()
    );
    let zero_metadata = r#"{"schema_version":1,"generation":0}"#;
    assert!(serde_json::from_str::<RotationMetadata>(zero_metadata).is_err());
    let valid_metadata = r#"{"schema_version":1,"generation":1}"#;
    assert_eq!(
        serde_json::from_str::<RotationMetadata>(valid_metadata).expect("valid metadata"),
        RotationMetadata::new()
    );
}

#[test]
fn rate_check_treats_elapsed_cooldown_as_session_attempt_reset() {
    let mut state = RateState::new();
    state.last_seen_secs = 1_000;
    state.session_attempts = RATE_SESSION_MAX_ATTEMPTS;
    let until = 1_000 + RATE_COOLDOWN_SECS;
    state.cooldown_until_secs = Some(until);
    assert_eq!(state.check(until - 1), Err(RateDenied::Cooldown));
    assert_eq!(state.check(until), Ok(()));
    let attempt = state
        .record_failure(until)
        .expect("expired cooldown resets session attempts");
    assert_eq!(attempt.session_attempts_remaining, 2);
    assert_eq!(attempt.cooldown_until_secs, None);
}

#[test]
fn rate_expired_cooldown_resets_stale_session_attempts_before_failure() {
    let mut state = RateState::new();
    state.last_seen_secs = 1_000;
    state.session_attempts = RATE_SESSION_MAX_ATTEMPTS;
    state.cooldown_until_secs = Some(1_000 + RATE_COOLDOWN_SECS);
    let expiry = 1_000 + RATE_COOLDOWN_SECS;
    let attempt = state
        .record_failure(expiry)
        .expect("expired cooldown clears the stale session limit");
    assert_eq!(attempt.session_attempts_remaining, 2);
    assert_eq!(attempt.cooldown_until_secs, None);
}

#[test]
fn rate_session_attempt_limit_and_reset() {
    assert_eq!(RATE_SESSION_MAX_ATTEMPTS, 3);
    let mut state = RateState::new();
    assert!(state.check(1_000).is_ok());
    let first = state.record_failure(1_000).expect("attempt 1");
    assert_eq!(first.session_attempts_remaining, 2);
    let second = state.record_failure(1_000).expect("attempt 2");
    assert_eq!(second.session_attempts_remaining, 1);
    assert_eq!(state.record_failure(1_000), Err(RateDenied::SessionLimit));
    assert_eq!(state.check(1_000), Err(RateDenied::SessionLimit));
    state.start_new_session();
    assert!(state.check(1_000).is_ok());

    let mut attempts = SessionAttempts::new();
    assert_eq!(attempts.record_failure(), Ok(2));
    assert_eq!(attempts.record_failure(), Ok(1));
    assert_eq!(attempts.record_failure(), Err(RateDenied::SessionLimit));
    assert_eq!(attempts.check(), Err(RateDenied::SessionLimit));
    attempts.reset();
    assert_eq!(attempts.check(), Ok(()));
}

#[test]
fn rate_peer_factor_threshold_and_cooldown() {
    assert_eq!(RATE_PEER_FACTOR_MAX_FAILURES, 5);
    let mut state = RateState::new();
    state.record_failure(1_000).expect("1");
    state.record_failure(1_000).expect("2");
    assert_eq!(state.record_failure(1_000), Err(RateDenied::SessionLimit));
    state.start_new_session();
    state.record_failure(1_000).expect("4");
    assert_eq!(
        state.record_failure(1_000),
        Err(RateDenied::PeerFactorLimit)
    );
    assert_eq!(state.cooldown_until_secs, Some(1_000 + RATE_COOLDOWN_SECS));
    state.start_new_session();
    assert_eq!(state.check(1_000), Err(RateDenied::Cooldown));
    assert_eq!(
        state.check(1_000 + RATE_COOLDOWN_SECS - 1),
        Err(RateDenied::Cooldown)
    );
    assert!(state.check(1_000 + RATE_COOLDOWN_SECS).is_ok());
    state.record_success(1_000 + RATE_COOLDOWN_SECS);
    assert!(state.check(1_000 + RATE_COOLDOWN_SECS).is_ok());
}

#[test]
fn rate_factor_threshold_and_window_expiry() {
    assert_eq!(RATE_FACTOR_MAX_FAILURES, 10);
    assert_eq!(RATE_FAILURE_WINDOW_SECS, 300);
    let mut state = RateState::new();
    state.factor_failures = FailureWindow {
        failures: 9,
        window_start_secs: Some(100),
    };
    state.peer_factor_failures = FailureWindow {
        failures: 4,
        window_start_secs: Some(100),
    };
    state.last_seen_secs = 100;
    assert_eq!(state.record_failure(100), Err(RateDenied::FactorLimit));
    assert_eq!(state.cooldown_until_secs, Some(400));
    assert_eq!(state.check(399), Err(RateDenied::Cooldown));
    assert!(state.check(400).is_ok());

    let mut window = FailureWindow::default();
    assert_eq!(window.active_failures(10), 0);
    for index in 0u32..5 {
        assert_eq!(window.record_failure(10 + u64::from(index)), index + 1);
    }
    assert_eq!(window.active_failures(309), 5);
    assert_eq!(window.active_failures(310), 0);
    assert_eq!(window.record_failure(310), 1);
    assert_eq!(window.window_start_secs, Some(310));
}

#[test]
fn rate_backward_clock_does_not_rewind() {
    let mut state = RateState::new();
    assert_eq!(
        state.record_failure(1_000),
        Ok(mxcat_totp::RateAttempt {
            session_attempts_remaining: 2,
            cooldown_until_secs: None,
        })
    );
    state.peer_factor_failures = FailureWindow {
        failures: 4,
        window_start_secs: Some(1_000),
    };
    state.last_seen_secs = 1_000;
    assert_eq!(
        state.record_failure(1_000),
        Err(RateDenied::PeerFactorLimit)
    );
    // A lower timestamp must not clear the cooldown or expiry window.
    assert_eq!(state.check(500), Err(RateDenied::Cooldown));
    assert_eq!(state.last_seen_secs, 1_000);
    assert_eq!(state.cooldown_until_secs, Some(1_000 + RATE_COOLDOWN_SECS));
    // A backdated failure must not rewind the high-water clock or cooldown.
    assert_eq!(state.record_failure(100), Err(RateDenied::Cooldown));
    assert_eq!(state.last_seen_secs, 1_000);
    state.start_new_session();
    assert_eq!(state.check(1_000 + RATE_COOLDOWN_SECS), Ok(()));
    state.record_success(1_000 + RATE_COOLDOWN_SECS);
    assert_eq!(state.last_seen_secs, 1_000 + RATE_COOLDOWN_SECS);
    // After the window advanced, a backdated check still uses the high-water time.
    assert_eq!(state.check(100), Ok(()));
    assert_eq!(state.last_seen_secs, 1_000 + RATE_COOLDOWN_SECS);

    // Isolate the failure-window clamp: without clamping, 500 < window start
    // would make active_failures return 0 and falsely allow the attempt.
    let mut windowed = RateState::new();
    windowed.last_seen_secs = 1_000;
    windowed.peer_factor_failures = FailureWindow {
        failures: RATE_PEER_FACTOR_MAX_FAILURES,
        window_start_secs: Some(1_000),
    };
    assert_eq!(windowed.check(500), Err(RateDenied::PeerFactorLimit));
    assert_eq!(windowed.check(1_000), Err(RateDenied::PeerFactorLimit));
    assert_eq!(windowed.check(1_000 + RATE_FAILURE_WINDOW_SECS), Ok(()));
    // Backdated updates keep the high-water timestamp and active window.
    windowed.record_success(500);
    assert_eq!(windowed.last_seen_secs, 1_000);
    assert_eq!(
        windowed.peer_factor_failures.failures,
        RATE_PEER_FACTOR_MAX_FAILURES
    );
}

#[test]
fn rate_cooldown_helper_and_serialization_restart() {
    let mut cooldown = Cooldown::new();
    assert!(!cooldown.is_active(1));
    assert_eq!(cooldown.activate(1_000), 1_300);
    assert!(cooldown.is_active(1_299));
    assert_eq!(cooldown.check(1_299), Err(RateDenied::Cooldown));
    assert_eq!(cooldown.check(1_300), Ok(()));
    cooldown.clear();
    assert!(!cooldown.is_active(1_300));

    let mut state = RateState::new();
    state.record_failure(2_000).expect("failure");
    let bytes = state.to_bytes().expect("bytes");
    let restored = RateState::from_bytes(&bytes).expect("restore");
    assert_eq!(restored, state);
    let mut bad: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    bad.as_object_mut()
        .expect("object")
        .insert("schema_version".to_string(), serde_json::Value::from(2));
    let bad_bytes = serde_json::to_vec(&bad).expect("serialize");
    assert_eq!(
        RateState::from_bytes(&bad_bytes),
        Err(PolicyError::InvalidSchemaVersion)
    );
    assert_eq!(
        ReplayState::from_bytes(&bad_bytes),
        Err(PolicyError::InvalidSchemaVersion)
    );
}

#[test]
fn enrollment_policy_bounds() {
    assert!(!EnrollmentPolicy::expired(100, 399));
    assert!(EnrollmentPolicy::expired(100, 400));
    assert!(!EnrollmentPolicy::must_discard(2));
    assert!(EnrollmentPolicy::must_discard(3));
}
