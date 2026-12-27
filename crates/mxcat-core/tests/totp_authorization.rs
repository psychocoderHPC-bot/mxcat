// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

use std::cell::RefCell;
use std::rc::Rc;

use mxcat_core::auth::{Admission, AuthorizationMethod, DeviceV1Authorizer, ListenerPolicy};
use mxcat_core::lease::MonotonicMs;
use mxcat_core::local::{
    ExpectedPeerNames, LocalAuthorizationMethod, LocalListenerPolicy, LocalPeerName,
};
use mxcat_core::model::{
    ChallengeId, DeviceId, DurationMs, Generation, ServiceName, SessionId, VerifiedPeer,
    VerifiedSessionContext,
};
use mxcat_core::totp::{
    FactorGeneration, PolicyGeneration, StickyTotpResolution, TOTP_AUTHORIZATION_TIMEOUT_MS,
    TOTP_MAX_ATTEMPTS_PER_SESSION, TOTP_MAX_RATE_ENTRIES, TOTP_MAX_REPLAY_ENTRIES,
    TotpAdmissionRecheck, TotpAuthorizationBinding, TotpAuthorizer, TotpBinding, TotpConnectionId,
    TotpConsumedStep, TotpDenialCause, TotpDurableReplay, TotpFactorName, TotpFactorRateKey,
    TotpInstallationId, TotpListenerPolicy, TotpRateCounters, TotpRateLimitPolicy, TotpRateLimiter,
    TotpRecheckFailure, TotpRecheckOutcome, TotpRecheckRequest, TotpReplayCounter, TotpReplayError,
    TotpReplayKey, TotpReplayState, TotpResponse, TotpResponseOutcome, TotpResponseRejection,
    TotpVerificationOutcome, TotpVerificationRequest, TotpVerifier, peer_satisfies_totp_policy,
    resolve_sticky_policy,
};
use mxcat_core::{
    AdmissionState, AuthorizerDecision, CloseReason, Command, Completion, CompletionPayload,
    DenialCode, Effect, ErrorCode, Event, Input, ListenSpec, SessionMachine, Tick, TimerTick,
};

fn service() -> ServiceName {
    ServiceName::new("opencode").expect("service")
}

fn factor() -> TotpFactorName {
    TotpFactorName::new("work").expect("factor")
}

fn installation() -> TotpInstallationId {
    TotpInstallationId::new("laptop-profile").expect("installation")
}

fn binding() -> TotpBinding {
    TotpBinding::new(
        service(),
        factor(),
        installation(),
        FactorGeneration::new(1).expect("factor gen"),
        PolicyGeneration::new(1).expect("policy gen"),
    )
    .expect("binding")
}

fn session(byte: u8) -> SessionId {
    SessionId::from_bytes([byte; 16])
}

fn challenge(byte: u8) -> ChallengeId {
    ChallengeId::from_bytes([byte; 16])
}

fn generation(value: u64) -> Generation {
    Generation::new(value).expect("generation")
}

fn connection() -> TotpConnectionId {
    TotpConnectionId::from_bytes([0x55; 16])
}

fn peer() -> VerifiedPeer {
    VerifiedPeer::trusted(
        DeviceId::new("HOME_ID").expect("device"),
        "fingerprint-secret-token",
    )
    .expect("peer")
}

fn context(session_id: SessionId, method: AuthorizationMethod) -> VerifiedSessionContext {
    VerifiedSessionContext::new(session_id, generation(7), peer(), true, method).expect("context")
}

const PEER_KEY: &str = "fingerprint-secret-token";

fn policy() -> TotpListenerPolicy {
    TotpListenerPolicy::new(binding())
        .expect("policy")
        .with_approved_peers([(DeviceId::new("HOME_ID").expect("device"), PEER_KEY)])
}

fn new_authorizer() -> TotpAuthorizer {
    TotpAuthorizer::new(policy()).expect("authorizer")
}

fn response(session_id: SessionId, challenge_id: ChallengeId, code_value: &str) -> TotpResponse {
    TotpResponse::parse(session_id, challenge_id, code_value).expect("response")
}

#[derive(Default)]
struct Log {
    events: Rc<RefCell<Vec<String>>>,
}

impl Log {
    fn push(&self, event: &str) {
        self.events.borrow_mut().push(event.to_owned());
    }

    fn snapshot(&self) -> Vec<String> {
        self.events.borrow().clone()
    }
}

struct MockVerifier {
    log: Log,
    outcome: TotpVerificationOutcome,
    seen: Vec<(SessionId, ChallengeId, String)>,
    consumed_codes: Vec<String>,
    reject_replayed_codes: bool,
}

impl MockVerifier {
    fn new(log: &Log, outcome: TotpVerificationOutcome) -> Self {
        Self {
            log: Log {
                events: log.events.clone(),
            },
            outcome,
            seen: Vec::new(),
            consumed_codes: Vec::new(),
            reject_replayed_codes: false,
        }
    }

    fn rejecting_replayed(mut self) -> Self {
        self.reject_replayed_codes = true;
        self
    }
}

impl TotpVerifier for MockVerifier {
    fn verify_and_consume(
        &mut self,
        request: &TotpVerificationRequest<'_>,
    ) -> TotpVerificationOutcome {
        self.log.push("consume");
        self.seen.push((
            request.binding().session_id().clone(),
            request.challenge_id().clone(),
            request.code().expose().to_owned(),
        ));
        let code = request.code().expose().to_owned();
        if self.reject_replayed_codes && self.consumed_codes.contains(&code) {
            return TotpVerificationOutcome::Rejected;
        }
        match self.outcome {
            TotpVerificationOutcome::Approved { consumed } => {
                self.consumed_codes.push(code);
                TotpVerificationOutcome::Approved { consumed }
            }
            other => other,
        }
    }
}

struct MockRecheck {
    log: Log,
    outcome: TotpRecheckOutcome,
    seen_bindings: Vec<TotpAuthorizationBinding>,
}

impl MockRecheck {
    fn new(log: &Log, outcome: TotpRecheckOutcome) -> Self {
        Self {
            log: Log {
                events: log.events.clone(),
            },
            outcome,
            seen_bindings: Vec::new(),
        }
    }
}

impl TotpAdmissionRecheck for MockRecheck {
    fn recheck(&mut self, request: &TotpRecheckRequest<'_>) -> TotpRecheckOutcome {
        self.log.push("recheck");
        self.seen_bindings.push(request.binding().clone());
        self.outcome
    }
}

fn begin(
    authorizer: &mut TotpAuthorizer,
    session_byte: u8,
    challenge_byte: u8,
    now_ms: u64,
) -> (
    SessionId,
    ChallengeId,
    mxcat_core::totp::TotpChallengePrompt,
) {
    let sid = session(session_byte);
    let cid = challenge(challenge_byte);
    let prompt = authorizer
        .begin(
            context(sid.clone(), AuthorizationMethod::TotpV1),
            service(),
            connection(),
            cid.clone(),
            MonotonicMs::from_millis(now_ms),
        )
        .expect("begin");
    (sid, cid, prompt)
}

#[test]
fn totp_begin_binds_context_policy_and_connection_without_downgrade() {
    let mut authorizer = new_authorizer();
    let prompt = authorizer
        .begin(
            context(session(1), AuthorizationMethod::TotpV1),
            service(),
            connection(),
            challenge(90),
            MonotonicMs::from_millis(1_000),
        )
        .expect("begin");
    assert_eq!(prompt.session_id(), &session(1));
    assert_eq!(prompt.challenge_id(), &challenge(90));
    assert_eq!(prompt.method(), &AuthorizationMethod::TotpV1);
    assert_eq!(prompt.remaining_ms(), DurationMs::from_millis(60_000));
    assert_eq!(TOTP_AUTHORIZATION_TIMEOUT_MS, 60_000);
    assert_eq!(policy().max_attempts(), TOTP_MAX_ATTEMPTS_PER_SESSION);
    assert_eq!(policy().schema_version(), 1);
    assert_eq!(TotpListenerPolicy::capability_version(), 1);
    assert_eq!(
        authorizer.policy_generation(),
        PolicyGeneration::new(1).unwrap()
    );
    assert_eq!(
        authorizer.factor_generation(),
        FactorGeneration::new(1).unwrap()
    );
    assert_eq!(authorizer.pending_count(), 1);
    let debug = format!("{prompt:?}");
    assert!(!debug.contains(challenge(90).as_str()));
    assert!(debug.contains("<opaque>"));

    // Device-only clients are refused and never retried as device-v1.
    let err = authorizer
        .begin(
            context(session(2), AuthorizationMethod::DeviceV1),
            service(),
            connection(),
            challenge(2),
            MonotonicMs::from_millis(1_000),
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AuthUnsupported);
    // Duplicate session reservations are refused while pending.
    let duplicate = authorizer
        .begin(
            context(session(1), AuthorizationMethod::TotpV1),
            service(),
            connection(),
            challenge(3),
            MonotonicMs::from_millis(1_000),
        )
        .unwrap_err();
    assert_eq!(duplicate.code(), ErrorCode::AuthDenied);

    // DTLS binding, peer verification and policy approval are required.
    let mut wrong_service = new_authorizer();
    let err = wrong_service
        .begin(
            context(session(4), AuthorizationMethod::TotpV1),
            ServiceName::new("other").expect("service"),
            connection(),
            challenge(4),
            MonotonicMs::from_millis(1_000),
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AuthDenied);

    let unbound_ctx = VerifiedSessionContext::new(
        session(5),
        generation(7),
        peer(),
        false,
        AuthorizationMethod::TotpV1,
    )
    .expect("context");
    let err = authorizer
        .begin(
            unbound_ctx,
            service(),
            connection(),
            challenge(5),
            MonotonicMs::from_millis(1_000),
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AuthDenied);

    let mut revoked_policy = TotpListenerPolicy::new(binding()).expect("policy");
    revoked_policy.revoke_peer(&DeviceId::new("HOME_ID").unwrap());
    let mut revoked = TotpAuthorizer::new(revoked_policy).expect("authorizer");
    let err = revoked
        .begin(
            context(session(6), AuthorizationMethod::TotpV1),
            service(),
            connection(),
            challenge(6),
            MonotonicMs::from_millis(1_000),
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AuthDenied);
    assert_eq!(revoked.pending_count(), 0);

    // Device-v1 policy/authorizer cannot be swapped or downgraded.
    let mut device_policy = ListenerPolicy::device_v1();
    device_policy.approve_peer(DeviceId::new("HOME_ID").unwrap(), PEER_KEY);
    let mut device = DeviceV1Authorizer::new(device_policy).expect("device");
    assert!(matches!(
        mxcat_core::auth::SessionAuthorizer::begin(
            &mut device,
            context(session(7), AuthorizationMethod::TotpV1)
        ),
        Admission::Denied(DenialCode::UnsupportedMethod)
    ));
    assert_eq!(
        DeviceV1Authorizer::new(ListenerPolicy::totp_v1(binding()).expect("totp policy"))
            .unwrap_err()
            .code(),
        ErrorCode::AuthUnsupported
    );
    assert!(peer_satisfies_totp_policy(&policy(), &peer()).is_ok());

    let debug = format!("{authorizer:?}");
    assert!(!debug.contains("fingerprint-secret-token"));
    let auth_binding = TotpAuthorizationBinding::from_context(
        &context(session(8), AuthorizationMethod::TotpV1),
        service(),
        &policy(),
        connection(),
    )
    .expect("binding");
    assert!(!format!("{auth_binding:?}").contains("fingerprint-secret-token"));
    assert_eq!(
        auth_binding.peer_key_fingerprint(),
        "fingerprint-secret-token"
    );
}

#[test]
fn totp_approval_consumes_before_recheck_and_mints_capability() {
    let log = Log::default();
    let mut authorizer = new_authorizer();
    let (sid, cid, _) = begin(&mut authorizer, 1, 1, 1_000);
    let mut verifier = MockVerifier::new(
        &log,
        TotpVerificationOutcome::Approved {
            consumed: TotpConsumedStep::new(42),
        },
    );
    let mut recheck = MockRecheck::new(&log, TotpRecheckOutcome::Valid);
    let outcome = authorizer.respond(
        &response(sid.clone(), cid.clone(), "000123"),
        MonotonicMs::from_millis(2_000),
        &mut verifier,
        &mut recheck,
    );
    let (challenge_id, consumed, capability) = match outcome {
        TotpResponseOutcome::Approved {
            challenge_id,
            consumed,
            capability,
        } => (challenge_id, consumed, capability),
        other => panic!("expected approval, got {other:?}"),
    };
    assert_eq!(challenge_id, cid);
    assert_eq!(consumed.as_u64(), 42);
    assert_eq!(capability.session_id(), &sid);
    assert_eq!(capability.generation(), generation(7));
    assert!(capability.is_live());
    assert_eq!(log.snapshot(), vec!["consume", "recheck"]);
    assert_eq!(verifier.seen.len(), 1);
    assert_eq!(verifier.seen[0].2, "000123");
    assert_eq!(recheck.seen_bindings.len(), 1);
    assert_eq!(
        recheck.seen_bindings[0].policy_generation(),
        PolicyGeneration::new(1).unwrap()
    );
    assert_eq!(authorizer.pending_count(), 0);
    assert_eq!(authorizer.live_session_count(), 1);
    assert_eq!(
        authorizer.consumed_step(&sid),
        Some(TotpConsumedStep::new(42))
    );
    assert_eq!(
        authorizer.issued_session(&sid).unwrap().generation(),
        generation(7)
    );

    // A duplicate response after approval cannot consume or grant again.
    let outcome = authorizer.respond(
        &response(sid.clone(), cid.clone(), "000123"),
        MonotonicMs::from_millis(2_100),
        &mut verifier,
        &mut recheck,
    );
    assert_eq!(
        outcome,
        TotpResponseOutcome::Rejected(TotpResponseRejection::UnknownSession)
    );
    assert_eq!(verifier.seen.len(), 1);
    assert_eq!(log.snapshot(), vec!["consume", "recheck"]);

    let debug = format!("{:?}", response(sid.clone(), challenge(9), "654321"));
    assert!(!debug.contains("654321"));
    assert!(debug.contains("<redacted>"));
}

#[test]
fn totp_rejection_consumes_challenge_and_enforces_three_attempts() {
    let log = Log::default();
    let mut authorizer = new_authorizer();
    let (sid, first, _) = begin(&mut authorizer, 10, 10, 1_000);
    let mut verifier = MockVerifier::new(&log, TotpVerificationOutcome::Rejected);
    let mut recheck = MockRecheck::new(&log, TotpRecheckOutcome::Valid);

    let outcome = authorizer.respond(
        &response(sid.clone(), first.clone(), "111111"),
        MonotonicMs::from_millis(2_000),
        &mut verifier,
        &mut recheck,
    );
    match outcome {
        TotpResponseOutcome::Retry {
            challenge_id,
            remaining_ms,
            attempts_remaining,
        } => {
            assert_eq!(challenge_id, first);
            assert_eq!(remaining_ms, DurationMs::from_millis(59_000));
            assert_eq!(attempts_remaining, 2);
        }
        other => panic!("expected retry, got {other:?}"),
    }
    assert_eq!(authorizer.attempts_used(&sid), Some(1));
    assert!(authorizer.is_awaiting_next_challenge(&sid));
    assert_eq!(authorizer.pending_challenge(&sid), None);
    assert_eq!(
        authorizer.pending_deadline(&sid),
        Some(MonotonicMs::from_millis(61_000))
    );

    // The consumed challenge cannot be replayed or answered out of order.
    let duplicate = authorizer.respond(
        &response(sid.clone(), first.clone(), "111111"),
        MonotonicMs::from_millis(2_100),
        &mut verifier,
        &mut recheck,
    );
    assert_eq!(
        duplicate,
        TotpResponseOutcome::Rejected(TotpResponseRejection::OutOfOrder)
    );
    assert_eq!(verifier.seen.len(), 1);

    // Reusing the consumed challenge id for a fresh challenge is refused.
    assert!(
        authorizer
            .issue_next_challenge(&sid, first.clone(), MonotonicMs::from_millis(2_200))
            .is_err()
    );
    let second = challenge(11);
    let prompt = authorizer
        .issue_next_challenge(&sid, second.clone(), MonotonicMs::from_millis(2_300))
        .expect("next challenge");
    assert_eq!(prompt.remaining_ms(), DurationMs::from_millis(58_700));
    assert_eq!(authorizer.pending_challenge(&sid), Some(&second));

    // Wrong challenge id is rejected without consuming the active challenge.
    let mismatch = authorizer.respond(
        &response(sid.clone(), challenge(99), "222222"),
        MonotonicMs::from_millis(2_400),
        &mut verifier,
        &mut recheck,
    );
    assert_eq!(
        mismatch,
        TotpResponseOutcome::Rejected(TotpResponseRejection::ChallengeMismatch)
    );
    assert_eq!(authorizer.pending_challenge(&sid), Some(&second));
    assert_eq!(verifier.seen.len(), 1);

    let outcome = authorizer.respond(
        &response(sid.clone(), second.clone(), "222222"),
        MonotonicMs::from_millis(3_000),
        &mut verifier,
        &mut recheck,
    );
    match outcome {
        TotpResponseOutcome::Retry {
            attempts_remaining, ..
        } => assert_eq!(attempts_remaining, 1),
        other => panic!("expected retry, got {other:?}"),
    }
    let third = challenge(12);
    authorizer
        .issue_next_challenge(&sid, third.clone(), MonotonicMs::from_millis(3_100))
        .expect("third challenge");
    let final_outcome = authorizer.respond(
        &response(sid.clone(), third.clone(), "333333"),
        MonotonicMs::from_millis(4_000),
        &mut verifier,
        &mut recheck,
    );
    match final_outcome {
        TotpResponseOutcome::Denied {
            challenge_id,
            cause,
        } => {
            assert_eq!(challenge_id, Some(third));
            assert_eq!(cause, TotpDenialCause::AttemptsExhausted);
        }
        other => panic!("expected final denial, got {other:?}"),
    }
    assert_eq!(authorizer.pending_count(), 0);
    assert_eq!(authorizer.live_session_count(), 0);
    assert_eq!(verifier.seen.len(), 3);
    assert_eq!(authorizer.attempts_used(&sid), None);

    // No downgrade after failure: a fresh attempt still requires totp-v1.
    let err = authorizer
        .begin(
            context(session(13), AuthorizationMethod::DeviceV1),
            service(),
            connection(),
            challenge(13),
            MonotonicMs::from_millis(5_000),
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AuthUnsupported);
}

#[test]
fn totp_next_challenge_rejects_identifier_seen_by_another_pending_session() {
    let log = Log::default();
    let mut authorizer = new_authorizer();
    let (pending_sid, pending_cid, _) = begin(&mut authorizer, 50, 50, 1_000);
    let (sid, cid, _) = begin(&mut authorizer, 51, 51, 1_100);
    let mut verifier = MockVerifier::new(&log, TotpVerificationOutcome::Rejected);
    let mut recheck = MockRecheck::new(&log, TotpRecheckOutcome::Valid);
    let outcome = authorizer.respond(
        &response(sid.clone(), cid, "111111"),
        MonotonicMs::from_millis(1_200),
        &mut verifier,
        &mut recheck,
    );
    assert!(matches!(outcome, TotpResponseOutcome::Retry { .. }));
    assert!(authorizer.is_awaiting_next_challenge(&sid));

    let err = authorizer
        .issue_next_challenge(&sid, pending_cid.clone(), MonotonicMs::from_millis(1_300))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSpec);
    assert!(authorizer.is_awaiting_next_challenge(&sid));
    assert_eq!(authorizer.pending_challenge(&sid), None);
    assert_eq!(
        authorizer.pending_challenge(&pending_sid),
        Some(&pending_cid)
    );
}

#[test]
fn totp_deadline_is_absolute_60s_and_retry_never_resets_it() {
    let log = Log::default();
    let mut authorizer = new_authorizer();
    let (sid, first, prompt) = begin(&mut authorizer, 20, 20, 1_000);
    assert_eq!(prompt.remaining_ms(), DurationMs::from_millis(60_000));
    assert_eq!(
        authorizer.pending_deadline(&sid),
        Some(MonotonicMs::from_millis(61_000))
    );

    let mut verifier = MockVerifier::new(&log, TotpVerificationOutcome::Rejected);
    let mut recheck = MockRecheck::new(&log, TotpRecheckOutcome::Valid);
    let retry = authorizer.respond(
        &response(sid.clone(), first.clone(), "111111"),
        MonotonicMs::from_millis(30_000),
        &mut verifier,
        &mut recheck,
    );
    let (remaining_ms, _) = match retry {
        TotpResponseOutcome::Retry {
            remaining_ms,
            attempts_remaining,
            ..
        } => (remaining_ms, attempts_remaining),
        other => panic!("expected retry, got {other:?}"),
    };
    assert_eq!(remaining_ms, DurationMs::from_millis(31_000));
    let second = challenge(21);
    let prompt = authorizer
        .issue_next_challenge(&sid, second.clone(), MonotonicMs::from_millis(30_500))
        .expect("fresh challenge");
    assert_eq!(prompt.remaining_ms(), DurationMs::from_millis(30_500));
    assert_eq!(
        authorizer.pending_deadline(&sid),
        Some(MonotonicMs::from_millis(61_000))
    );
    assert!(!authorizer.has_overdue(MonotonicMs::from_millis(60_999)));
    assert!(authorizer.has_overdue(MonotonicMs::from_millis(61_000)));

    // At the absolute deadline no verifier call is allowed.
    let outcome = authorizer.respond(
        &response(sid.clone(), second.clone(), "222222"),
        MonotonicMs::from_millis(61_000),
        &mut verifier,
        &mut recheck,
    );
    match outcome {
        TotpResponseOutcome::Denied {
            challenge_id,
            cause,
        } => {
            assert_eq!(challenge_id, Some(second));
            assert_eq!(cause, TotpDenialCause::Expired);
        }
        other => panic!("expected expiry denial, got {other:?}"),
    }
    assert_eq!(
        verifier.seen.len(),
        1,
        "expired response must not call verifier"
    );
    assert_eq!(authorizer.pending_count(), 0);

    // Expiry sweep reports pending deadlines and discards them.
    let (sid2, cid2, _) = begin(&mut authorizer, 22, 22, 100_000);
    assert!(authorizer.has_overdue(MonotonicMs::from_millis(160_000)));
    let expired = authorizer.expire_due(MonotonicMs::from_millis(160_000));
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].session_id(), &sid2);
    assert_eq!(expired[0].challenge_id(), Some(&cid2));
    assert_eq!(authorizer.pending_count(), 0);
    assert_eq!(
        authorizer.respond(
            &response(sid2, cid2, "123456"),
            MonotonicMs::from_millis(160_001),
            &mut verifier,
            &mut recheck,
        ),
        TotpResponseOutcome::Rejected(TotpResponseRejection::UnknownSession)
    );
}

#[test]
fn totp_recheck_failure_keeps_code_consumed_and_never_grants() {
    let log = Log::default();
    let mut authorizer = new_authorizer();
    let (sid, cid, _) = begin(&mut authorizer, 30, 30, 1_000);
    let mut verifier = MockVerifier::new(
        &log,
        TotpVerificationOutcome::Approved {
            consumed: TotpConsumedStep::new(9),
        },
    )
    .rejecting_replayed();
    let mut recheck = MockRecheck::new(
        &log,
        TotpRecheckOutcome::Rejected(TotpRecheckFailure::OwnershipLost),
    );
    let outcome = authorizer.respond(
        &response(sid.clone(), cid.clone(), "777777"),
        MonotonicMs::from_millis(2_000),
        &mut verifier,
        &mut recheck,
    );
    match outcome {
        TotpResponseOutcome::Denied {
            challenge_id,
            cause,
        } => {
            assert_eq!(challenge_id, Some(cid));
            assert_eq!(
                cause,
                TotpDenialCause::RecheckRejected(TotpRecheckFailure::OwnershipLost)
            );
        }
        other => panic!("expected recheck denial, got {other:?}"),
    }
    assert_eq!(log.snapshot(), vec!["consume", "recheck"]);
    assert_eq!(authorizer.live_session_count(), 0);
    assert_eq!(authorizer.pending_count(), 0);
    assert!(authorizer.issued_session(&sid).is_none());
    assert_eq!(authorizer.consumed_step(&sid), None);

    // The code remains consumed for a later session.
    let (sid2, cid2, _) = begin(&mut authorizer, 31, 31, 3_000);
    let mut recheck_valid = MockRecheck::new(&log, TotpRecheckOutcome::Valid);
    let outcome = authorizer.respond(
        &response(sid2, cid2, "777777"),
        MonotonicMs::from_millis(3_100),
        &mut verifier,
        &mut recheck_valid,
    );
    match outcome {
        TotpResponseOutcome::Retry { .. } => {}
        other => panic!("replayed consumed code must be rejected, got {other:?}"),
    }
    assert_eq!(log.snapshot(), vec!["consume", "recheck", "consume"]);
}

#[test]
fn totp_rotation_revocation_policy_generation_and_cross_session_binding() {
    let log = Log::default();
    let mut authorizer = new_authorizer();
    let (sid, cid, _) = begin(&mut authorizer, 40, 40, 1_000);
    // Cross-session response is rejected without consuming the active session.
    let outcome = authorizer.respond(
        &response(session(41), cid.clone(), "123456"),
        MonotonicMs::from_millis(2_000),
        &mut MockVerifier::new(&log, TotpVerificationOutcome::Rejected),
        &mut MockRecheck::new(&log, TotpRecheckOutcome::Valid),
    );
    assert_eq!(
        outcome,
        TotpResponseOutcome::Rejected(TotpResponseRejection::UnknownSession)
    );
    assert_eq!(authorizer.pending_challenge(&sid), Some(&cid));

    // Rotating the factor generation invalidates pending challenges.
    let rotated = authorizer
        .rotate_factor_generation(FactorGeneration::new(2).unwrap())
        .expect("rotate factor");
    assert_eq!(rotated, 1);
    assert_eq!(authorizer.pending_count(), 0);
    assert_eq!(
        authorizer.factor_generation(),
        FactorGeneration::new(2).unwrap()
    );
    let error = authorizer
        .rotate_factor_generation(FactorGeneration::new(2).unwrap())
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidSpec);
    let reused = authorizer.respond(
        &response(sid, cid.clone(), "123456"),
        MonotonicMs::from_millis(2_500),
        &mut MockVerifier::new(&log, TotpVerificationOutcome::Rejected),
        &mut MockRecheck::new(&log, TotpRecheckOutcome::Valid),
    );
    assert_eq!(
        reused,
        TotpResponseOutcome::Rejected(TotpResponseRejection::UnknownSession)
    );

    // New generation approves; rotating policy generation invalidates permit.
    let (sid2, cid2, _) = begin(&mut authorizer, 42, 42, 50_000);
    let mut verifier = MockVerifier::new(
        &log,
        TotpVerificationOutcome::Approved {
            consumed: TotpConsumedStep::new(100),
        },
    );
    let mut recheck = MockRecheck::new(&log, TotpRecheckOutcome::Valid);
    let capability = match authorizer.respond(
        &response(sid2.clone(), cid2, "123456"),
        MonotonicMs::from_millis(51_000),
        &mut verifier,
        &mut recheck,
    ) {
        TotpResponseOutcome::Approved { capability, .. } => capability,
        other => panic!("expected approval, got {other:?}"),
    };
    assert!(capability.is_live());
    assert_eq!(authorizer.live_session_count(), 1);
    let invalidated = authorizer
        .rotate_policy_generation(PolicyGeneration::new(2).unwrap())
        .expect("rotate policy");
    assert_eq!(invalidated, 1);
    assert!(!capability.is_live());
    assert_eq!(authorizer.live_session_count(), 0);

    // Revocation invalidates pending and issued sessions for the peer.
    let (sid3, _, _) = begin(&mut authorizer, 43, 43, 100_000);
    assert_eq!(
        authorizer.revoke_peer(&DeviceId::new("HOME_ID").unwrap()),
        1
    );
    assert_eq!(authorizer.pending_challenge(&sid3), None);
    assert!(!authorizer.cancel(&sid3));
    assert!(!authorizer.cancel(&session(200)));
}

#[test]
fn totp_replace_binding_rejects_generation_rollback_and_preserves_state() {
    let log = Log::default();
    let mut authorizer = new_authorizer();
    authorizer
        .rotate_factor_generation(FactorGeneration::new(2).unwrap())
        .expect("factor rotation");
    authorizer
        .rotate_policy_generation(PolicyGeneration::new(2).unwrap())
        .expect("policy rotation");
    let (pending_sid, pending_cid, _) = begin(&mut authorizer, 44, 44, 1_000);
    let (issued_sid, issued_cid, _) = begin(&mut authorizer, 45, 45, 1_100);
    let mut verifier = MockVerifier::new(
        &log,
        TotpVerificationOutcome::Approved {
            consumed: TotpConsumedStep::new(42),
        },
    );
    let mut recheck = MockRecheck::new(&log, TotpRecheckOutcome::Valid);
    let capability = match authorizer.respond(
        &response(issued_sid.clone(), issued_cid, "123456"),
        MonotonicMs::from_millis(1_200),
        &mut verifier,
        &mut recheck,
    ) {
        TotpResponseOutcome::Approved { capability, .. } => capability,
        other => panic!("expected approval, got {other:?}"),
    };
    assert!(capability.is_live());
    assert_eq!(authorizer.pending_count(), 1);
    assert_eq!(authorizer.live_session_count(), 1);

    let identity = authorizer.policy_binding().clone();
    for (factor_generation, policy_generation) in [(1, 2), (2, 1)] {
        let rollback = TotpBinding::new(
            identity.service().clone(),
            identity.factor().clone(),
            identity.installation().clone(),
            FactorGeneration::new(factor_generation).unwrap(),
            PolicyGeneration::new(policy_generation).unwrap(),
        )
        .unwrap();
        let error = authorizer.replace_binding(rollback).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidSpec);
    }
    assert_eq!(
        authorizer.factor_generation(),
        FactorGeneration::new(2).unwrap()
    );
    assert_eq!(
        authorizer.policy_generation(),
        PolicyGeneration::new(2).unwrap()
    );
    assert_eq!(
        authorizer.pending_challenge(&pending_sid),
        Some(&pending_cid)
    );
    assert!(capability.is_live());
    assert_eq!(authorizer.pending_count(), 1);
    assert_eq!(authorizer.live_session_count(), 1);
    assert_eq!(
        authorizer.consumed_step(&issued_sid),
        Some(TotpConsumedStep::new(42))
    );

    let advanced = TotpBinding::new(
        identity.service().clone(),
        identity.factor().clone(),
        identity.installation().clone(),
        FactorGeneration::new(3).unwrap(),
        PolicyGeneration::new(2).unwrap(),
    )
    .unwrap();
    assert_eq!(authorizer.replace_binding(advanced).unwrap(), 2);
    assert_eq!(authorizer.pending_count(), 0);
    assert!(!capability.is_live());
    assert_eq!(authorizer.live_session_count(), 0);
    assert_eq!(authorizer.consumed_step(&issued_sid), None);
}

#[test]
fn totp_rotations_reject_invalid_policy_without_partial_state() {
    let log = Log::default();
    let mut authorizer = new_authorizer();
    let (pending_sid, pending_cid, _) = begin(&mut authorizer, 46, 46, 1_000);
    let (issued_sid, issued_cid, _) = begin(&mut authorizer, 47, 47, 1_100);
    let mut verifier = MockVerifier::new(
        &log,
        TotpVerificationOutcome::Approved {
            consumed: TotpConsumedStep::new(77),
        },
    );
    let mut recheck = MockRecheck::new(&log, TotpRecheckOutcome::Valid);
    let capability = match authorizer.respond(
        &response(issued_sid.clone(), issued_cid, "123456"),
        MonotonicMs::from_millis(1_200),
        &mut verifier,
        &mut recheck,
    ) {
        TotpResponseOutcome::Approved { capability, .. } => capability,
        other => panic!("expected approval, got {other:?}"),
    };
    assert!(capability.is_live());
    assert_eq!(authorizer.pending_count(), 1);
    assert_eq!(authorizer.live_session_count(), 1);
    let original_binding = authorizer.policy_binding().clone();

    let invalid_peer = DeviceId::new("BAD_PEER").expect("device");
    authorizer.approve_peer(invalid_peer.clone(), "not valid key");
    for error in [
        authorizer
            .rotate_factor_generation(FactorGeneration::new(2).unwrap())
            .unwrap_err(),
        authorizer
            .rotate_policy_generation(PolicyGeneration::new(2).unwrap())
            .unwrap_err(),
        authorizer
            .replace_binding(
                TotpBinding::new(
                    original_binding.service().clone(),
                    original_binding.factor().clone(),
                    original_binding.installation().clone(),
                    FactorGeneration::new(2).unwrap(),
                    PolicyGeneration::new(1).unwrap(),
                )
                .unwrap(),
            )
            .unwrap_err(),
    ] {
        assert_eq!(error.code(), ErrorCode::InvalidSpec);
        assert_eq!(authorizer.policy_binding(), &original_binding);
        assert_eq!(
            authorizer.factor_generation(),
            FactorGeneration::new(1).unwrap()
        );
        assert_eq!(
            authorizer.policy_generation(),
            PolicyGeneration::new(1).unwrap()
        );
        assert_eq!(
            authorizer.pending_challenge(&pending_sid),
            Some(&pending_cid)
        );
        assert!(capability.is_live());
        assert_eq!(authorizer.pending_count(), 1);
        assert_eq!(authorizer.live_session_count(), 1);
        assert_eq!(
            authorizer.consumed_step(&issued_sid),
            Some(TotpConsumedStep::new(77))
        );
        assert!(authorizer.issued_session(&issued_sid).is_some());
    }

    assert_eq!(authorizer.revoke_peer(&invalid_peer), 0);
    let invalidated = authorizer
        .rotate_factor_generation(FactorGeneration::new(2).unwrap())
        .expect("valid rotation");
    assert_eq!(invalidated, 2);
    assert_eq!(
        authorizer.factor_generation(),
        FactorGeneration::new(2).unwrap()
    );
    assert_eq!(authorizer.pending_challenge(&pending_sid), None);
    assert!(!capability.is_live());
    assert_eq!(authorizer.pending_count(), 0);
    assert_eq!(authorizer.live_session_count(), 0);
    assert_eq!(authorizer.consumed_step(&issued_sid), None);
    assert!(authorizer.issued_session(&issued_sid).is_none());
}

#[test]
fn totp_rate_and_replay_state_saturation_fail_closed() {
    let policy = TotpRateLimitPolicy::default();
    let peer = DeviceId::new("HOME_ID").unwrap();
    let mut counters = TotpRateCounters::new(policy).expect("counters");
    let pairs = TOTP_MAX_RATE_ENTRIES / 2;
    for index in 0..pairs {
        let key_binding = TotpBinding::new(
            service(),
            TotpFactorName::new(&format!("factor-{index}")).unwrap(),
            installation(),
            FactorGeneration::new(1).unwrap(),
            PolicyGeneration::new(1).unwrap(),
        )
        .unwrap();
        let key = TotpFactorRateKey::from_binding(&key_binding);
        counters
            .record_failure(&key, &peer, 1_000)
            .expect("below entry cap");
    }
    assert_eq!(counters.factor_entry_count(), pairs);
    assert_eq!(counters.peer_factor_entry_count(), pairs);
    assert_eq!(
        counters.factor_entry_count() + counters.peer_factor_entry_count(),
        TOTP_MAX_RATE_ENTRIES
    );
    let overflow_binding = TotpBinding::new(
        service(),
        TotpFactorName::new("factor-overflow").unwrap(),
        installation(),
        FactorGeneration::new(1).unwrap(),
        PolicyGeneration::new(1).unwrap(),
    )
    .unwrap();
    let overflow_key = TotpFactorRateKey::from_binding(&overflow_binding);
    let check_exceeded = counters.check(&overflow_key, &peer, 1_000).unwrap_err();
    assert_eq!(check_exceeded.retry_after_ms(), policy.cooldown_ms());
    let exceeded = counters
        .record_failure(&overflow_key, &peer, 1_000)
        .unwrap_err();
    assert_eq!(exceeded.retry_after_ms(), policy.cooldown_ms());
    assert_eq!(
        counters.factor_entry_count() + counters.peer_factor_entry_count(),
        TOTP_MAX_RATE_ENTRIES
    );
    let expired_at = 1_000 + policy.window_ms().max(policy.cooldown_ms());
    counters
        .check(&overflow_key, &peer, expired_at)
        .expect("expired entries are pruned before capacity check");
    assert_eq!(counters.factor_entry_count(), 0);
    assert_eq!(counters.peer_factor_entry_count(), 0);

    let make_replay_key = |name: String, factor_generation: u64| {
        TotpReplayKey::from_binding(
            &TotpBinding::new(
                service(),
                TotpFactorName::new(&name).unwrap(),
                installation(),
                FactorGeneration::new(factor_generation).unwrap(),
                PolicyGeneration::new(1).unwrap(),
            )
            .unwrap(),
        )
    };
    let mut replay = TotpReplayState::new();
    let first_key = make_replay_key("rf-0".to_owned(), 1);
    for index in 0..TOTP_MAX_REPLAY_ENTRIES {
        let key = if index == 0 {
            first_key.clone()
        } else {
            make_replay_key(format!("rf-{index}"), 1)
        };
        let step = index as u64 + 1;
        assert_eq!(replay.consume_step(&key, step).unwrap().as_u64(), step);
    }
    assert_eq!(replay.entry_count(), TOTP_MAX_REPLAY_ENTRIES);
    let overflow_key = make_replay_key("rf-overflow".to_owned(), 1);
    assert_eq!(
        replay.consume_step(&overflow_key, 1),
        Err(TotpReplayError::StateFull)
    );
    assert_eq!(
        replay.consume_step(&make_replay_key("rf-0".to_owned(), 2), 1),
        Err(TotpReplayError::StateFull)
    );
    assert_eq!(replay.entry_count(), TOTP_MAX_REPLAY_ENTRIES);
    let next_step = TOTP_MAX_REPLAY_ENTRIES as u64 + 5;
    assert_eq!(
        replay.consume_step(&first_key, next_step).unwrap().as_u64(),
        next_step
    );
    assert_eq!(replay.entry_count(), TOTP_MAX_REPLAY_ENTRIES);
}

#[test]
fn totp_rate_limited_and_unavailable_deny_without_retry_or_pending() {
    let log = Log::default();
    let scenarios = [
        (
            TotpVerificationOutcome::RateLimited,
            TotpDenialCause::RateLimited,
        ),
        (
            TotpVerificationOutcome::Unavailable,
            TotpDenialCause::VerifierUnavailable,
        ),
    ];
    for (index, (outcome, expected_cause)) in scenarios.into_iter().enumerate() {
        let mut authorizer = new_authorizer();
        let session_byte = 70 + index as u8;
        let challenge_byte = 80 + index as u8;
        let (sid, cid, _) = begin(&mut authorizer, session_byte, challenge_byte, 1_000);
        let mut verifier = MockVerifier::new(&log, outcome);
        let mut recheck = MockRecheck::new(&log, TotpRecheckOutcome::Valid);
        let events_before = log.snapshot().len();
        let result = authorizer.respond(
            &response(sid.clone(), cid.clone(), "123456"),
            MonotonicMs::from_millis(2_000),
            &mut verifier,
            &mut recheck,
        );
        match result {
            TotpResponseOutcome::Denied {
                challenge_id,
                cause,
            } => {
                assert_eq!(challenge_id, Some(cid.clone()));
                assert_eq!(cause, expected_cause);
            }
            other => panic!("expected denial, got {other:?}"),
        }
        assert_eq!(authorizer.pending_count(), 0);
        assert_eq!(authorizer.pending_challenge(&sid), None);
        assert!(!authorizer.is_awaiting_next_challenge(&sid));
        assert_eq!(authorizer.live_session_count(), 0);
        assert!(authorizer.issued_session(&sid).is_none());
        assert_eq!(authorizer.consumed_step(&sid), None);
        let events_after = log.snapshot();
        assert_eq!(&events_after[events_before..], &["consume".to_owned()]);
        let repeated = authorizer.respond(
            &response(sid.clone(), cid.clone(), "123456"),
            MonotonicMs::from_millis(2_100),
            &mut verifier,
            &mut recheck,
        );
        assert_eq!(
            repeated,
            TotpResponseOutcome::Rejected(TotpResponseRejection::UnknownSession)
        );
        assert_eq!(log.snapshot().len(), events_after.len());
        assert!(
            authorizer
                .issue_next_challenge(
                    &sid,
                    challenge(challenge_byte + 1),
                    MonotonicMs::from_millis(2_200),
                )
                .is_err()
        );
    }
}

#[test]
fn totp_rate_replay_sticky_helpers_and_local_refusal() {
    let policy = TotpRateLimitPolicy::default();
    assert_eq!(policy.max_peer_factor_failures(), 5);
    assert_eq!(policy.max_factor_failures(), 10);
    assert_eq!(policy.window_ms(), 300_000);
    assert_eq!(policy.cooldown_ms(), 300_000);
    let key = TotpFactorRateKey::from_binding(&binding());
    let peer = DeviceId::new("HOME_ID").unwrap();
    let mut counters = TotpRateCounters::new(policy).expect("counters");
    for _ in 0..4 {
        counters.check(&key, &peer, 1_000).expect("allowed");
        counters
            .record_failure(&key, &peer, 1_000)
            .expect("below limit");
    }
    assert!(counters.record_failure(&key, &peer, 1_000).is_err());
    let limited = counters.check(&key, &peer, 1_001).unwrap_err();
    assert_eq!(limited.retry_after_ms(), 299_999);
    // Cooldown expires after five minutes and stale counters reset.
    counters.check(&key, &peer, 301_001).expect("cooldown over");
    counters
        .record_failure(&key, &peer, 301_001)
        .expect("reset window");
    counters.record_success(&key, &peer, 301_002);
    assert_eq!(counters.peer_factor_entry_count(), 1);

    let mut counter = TotpReplayCounter::new();
    assert_eq!(counter.highest_consumed_step(), None);
    assert_eq!(counter.accept_step(10).unwrap().as_u64(), 10);
    assert_eq!(counter.accept_step(10), Err(TotpReplayError::Replayed));
    assert_eq!(counter.accept_step(9), Err(TotpReplayError::Older));
    assert_eq!(counter.accept_step(11).unwrap().as_u64(), 11);
    let replay_key = TotpReplayKey::from_binding(&binding());
    let mut replay = TotpReplayState::new();
    assert_eq!(replay.consume_step(&replay_key, 5).unwrap().as_u64(), 5);
    assert_eq!(
        replay.consume_step(&replay_key, 5),
        Err(TotpReplayError::Replayed)
    );
    let rotated_binding = binding()
        .with_factor_generation(FactorGeneration::new(2).unwrap())
        .unwrap();
    let rotated_key = TotpReplayKey::from_binding(&rotated_binding);
    assert_eq!(replay.consume_step(&rotated_key, 5).unwrap().as_u64(), 5);

    assert_eq!(
        resolve_sticky_policy(None, None, &service(), &installation()).unwrap(),
        StickyTotpResolution::DeviceOnly
    );
    assert!(matches!(
        resolve_sticky_policy(None, Some(&factor()), &service(), &installation()).unwrap(),
        StickyTotpResolution::CreateBinding { .. }
    ));
    let existing = binding();
    assert_eq!(
        resolve_sticky_policy(Some(&existing), None, &service(), &installation()).unwrap(),
        StickyTotpResolution::UseExisting(existing.clone())
    );
    assert_eq!(
        resolve_sticky_policy(
            Some(&existing),
            Some(&factor()),
            &service(),
            &installation()
        )
        .unwrap(),
        StickyTotpResolution::UseExisting(existing.clone())
    );
    let other_factor = TotpFactorName::new("home").unwrap();
    assert_eq!(
        resolve_sticky_policy(
            Some(&existing),
            Some(&other_factor),
            &service(),
            &installation()
        )
        .unwrap_err()
        .code(),
        ErrorCode::AuthDenied
    );
    let other_install = TotpInstallationId::new("other").unwrap();
    assert_eq!(
        resolve_sticky_policy(Some(&existing), None, &service(), &other_install)
            .unwrap_err()
            .code(),
        ErrorCode::AuthDenied
    );

    // Local signaling rejects required TOTP without creating Matrix identity.
    let peers = ExpectedPeerNames::new([LocalPeerName::new("connector.mxcat.test").unwrap()])
        .expect("peers");
    let local_err = LocalListenerPolicy::from_method_identifier("totp-v1", peers.clone())
        .expect_err("local TOTP refusal");
    assert_eq!(local_err.code(), ErrorCode::AuthUnsupported);
    assert_eq!(
        LocalAuthorizationMethod::parse("totp-v1")
            .expect_err("local parse refusal")
            .code(),
        ErrorCode::AuthUnsupported
    );
    let local_device_err = LocalListenerPolicy::from_method_identifier("device-v1", peers.clone())
        .expect_err("local device refusal");
    assert_eq!(local_device_err.code(), ErrorCode::LocalPolicyUnsupported);
    assert_eq!(
        LocalAuthorizationMethod::from_identifier("totp-v1"),
        LocalAuthorizationMethod::Unsupported("totp-v1".to_owned())
    );
}

fn listen_totp() -> ListenSpec {
    ListenSpec::new(
        service(),
        mxcat_core::model::TargetEndpoint::parse("127.0.0.1:8080").expect("target"),
    )
    .expect("listen")
    .with_totp_binding(binding())
    .expect("totp listen")
    .with_mode(mxcat_core::model::Mode::multi_with_limit(2).expect("multi"))
    .expect("multi listen")
}

fn reserve_totp(
    machine: &mut SessionMachine,
    now: u64,
    service: &ServiceName,
    generation: Generation,
) -> (SessionId, Vec<Effect>) {
    let effects = machine.step(
        Tick::from_millis(now),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: mxcat_core::model::RequestId::from_bytes([(now & 0xff) as u8; 16]),
            generation,
            peer: peer(),
        }),
    );
    let session_id = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::SendGrant {
                session_id,
                authorization_method,
                ..
            } => {
                assert_eq!(authorization_method, &AuthorizationMethod::TotpV1);
                Some(session_id.clone())
            }
            _ => None,
        })
        .expect("grant");
    (session_id, effects)
}

#[test]
fn machine_totp_handshake_30s_deadline_is_separate_from_60s_authorization() {
    let mut machine = SessionMachine::new();
    let service = service();
    let effects = machine.step(
        Tick::from_millis(0),
        Input::Command(Command::Listen(listen_totp())),
    );
    let generation = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::StartListener { generation, .. } => Some(*generation),
            _ => None,
        })
        .expect("listener");

    // TOTP policy still uses the 30 s grant-to-HELLO handshake deadline.
    let (no_hello, _) = reserve_totp(&mut machine, 1_000, &service, generation);
    let tick = machine.step(Tick::from_millis(31_000), Input::Timer(TimerTick::Tick));
    assert!(
        tick.iter()
            .any(|effect| matches!(effect, Effect::ReleaseSlot { .. }))
    );
    assert_eq!(
        machine.closed_reason(&no_hello),
        Some(CloseReason::HandshakeTimeout)
    );

    // After validated HELLO the separate absolute 60 s authorization deadline
    // starts and still runs past the former 30 s handshake point.
    let (sid, _) = reserve_totp(&mut machine, 40_000, &service, generation);
    machine.step(
        Tick::from_millis(40_100),
        Input::Event(Event::NegotiationStarted {
            session_id: sid.clone(),
            generation,
        }),
    );
    machine.step(
        Tick::from_millis(40_200),
        Input::Event(Event::ControlConfirmed {
            session_id: sid.clone(),
            generation,
            peer: peer(),
            method: AuthorizationMethod::TotpV1,
            dtls_bound: true,
        }),
    );
    assert_eq!(
        machine.admission_state(&sid),
        Some(AdmissionState::Authorizing)
    );
    assert_eq!(
        machine.admission(&sid).unwrap().authorizing_deadline(),
        Some(Tick::from_millis(100_200))
    );
    let before_auth_timeout =
        machine.step(Tick::from_millis(70_200), Input::Timer(TimerTick::Tick));
    assert!(before_auth_timeout.is_empty());
    assert_eq!(
        machine.admission_state(&sid),
        Some(AdmissionState::Authorizing)
    );
    let at_auth_timeout = machine.step(Tick::from_millis(100_200), Input::Timer(TimerTick::Tick));
    assert!(
        at_auth_timeout
            .iter()
            .any(|effect| matches!(effect, Effect::ReleaseSlot { .. }))
    );
    assert_eq!(
        machine.closed_reason(&sid),
        Some(CloseReason::AuthorizationTimeout)
    );
}

#[test]
fn machine_totp_method_deadline_ready_ordering_and_no_downgrade() {
    let mut machine = SessionMachine::new();
    let service = service();
    let effects = machine.step(
        Tick::from_millis(0),
        Input::Command(Command::Listen(listen_totp())),
    );
    let generation = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::StartListener { generation, .. } => Some(*generation),
            _ => None,
        })
        .expect("listener");
    assert_eq!(
        machine.service_state(&service),
        Some(AdmissionState::Available)
    );

    let (sid, _) = reserve_totp(&mut machine, 1_000, &service, generation);
    machine.step(
        Tick::from_millis(1_100),
        Input::Event(Event::NegotiationStarted {
            session_id: sid.clone(),
            generation,
        }),
    );
    // Device-only HELLO against a TOTP policy is refused without downgrade.
    let rejected = machine.step(
        Tick::from_millis(1_200),
        Input::Event(Event::ControlConfirmed {
            session_id: sid.clone(),
            generation,
            peer: peer(),
            method: AuthorizationMethod::DeviceV1,
            dtls_bound: true,
        }),
    );
    assert!(rejected.iter().any(|effect| matches!(
        effect,
        Effect::Error {
            code: ErrorCode::AuthUnsupported,
            ..
        }
    )));
    assert_eq!(machine.admission_state(&sid), Some(AdmissionState::Closed));
    assert_eq!(
        machine.closed_reason(&sid),
        Some(CloseReason::AuthorizationUnsupported)
    );
    assert!(
        rejected
            .iter()
            .any(|effect| matches!(effect, Effect::ReleaseSlot { .. }))
    );

    // Fresh attempt with TOTP enters Authorizing with a 60 s deadline.
    let (sid, _) = reserve_totp(&mut machine, 2_000, &service, generation);
    machine.step(
        Tick::from_millis(2_100),
        Input::Event(Event::NegotiationStarted {
            session_id: sid.clone(),
            generation,
        }),
    );
    let begin = machine.step(
        Tick::from_millis(2_200),
        Input::Event(Event::ControlConfirmed {
            session_id: sid.clone(),
            generation,
            peer: peer(),
            method: AuthorizationMethod::TotpV1,
            dtls_bound: true,
        }),
    );
    assert!(begin.iter().any(|effect| matches!(
        effect,
        Effect::BeginAuthorization { method: AuthorizationMethod::TotpV1, decision_timeout, .. }
            if *decision_timeout == DurationMs::from_millis(60_000)
    )));
    assert_eq!(
        machine.admission_state(&sid),
        Some(AdmissionState::Authorizing)
    );
    let admission = machine.admission(&sid).expect("admission");
    assert_eq!(admission.required_method(), &AuthorizationMethod::TotpV1);
    assert_eq!(admission.totp_binding(), Some(&binding()));
    assert_eq!(
        admission.authorizing_deadline(),
        Some(Tick::from_millis(62_200))
    );

    // Heartbeats are ignored while authorizing. An early stream bypass is
    // rejected and closes the admission without opening TCP.
    let early_ping = machine.step(
        Tick::from_millis(3_000),
        Input::Event(Event::Ping {
            session_id: sid.clone(),
            generation,
            nonce: mxcat_core::PingNonce::from_bytes([1; 16]),
        }),
    );
    assert!(early_ping.is_empty());
    let early_stream = machine.step(
        Tick::from_millis(3_100),
        Input::Event(Event::StreamOpen {
            session_id: sid.clone(),
            generation,
            stream_id: 1,
            receive_credit: 64 * 1024,
        }),
    );
    assert!(
        early_stream
            .iter()
            .any(|effect| matches!(effect, Effect::RejectStream { stream_id: 1, .. }))
    );
    assert_eq!(machine.admission_state(&sid), Some(AdmissionState::Closed));
    assert_eq!(
        machine.closed_reason(&sid),
        Some(CloseReason::ProtocolViolation)
    );

    // Fresh session: pending challenge with a fresh handle does not reset the
    // absolute 60 s authorization deadline.
    let (sid, _) = reserve_totp(&mut machine, 3_500, &service, generation);
    machine.step(
        Tick::from_millis(3_600),
        Input::Event(Event::NegotiationStarted {
            session_id: sid.clone(),
            generation,
        }),
    );
    machine.step(
        Tick::from_millis(3_700),
        Input::Event(Event::ControlConfirmed {
            session_id: sid.clone(),
            generation,
            peer: peer(),
            method: AuthorizationMethod::TotpV1,
            dtls_bound: true,
        }),
    );
    let deadline = Tick::from_millis(63_700);
    let handle1 = mxcat_core::ChallengeHandle::new(
        challenge(50),
        sid.clone(),
        generation,
        DurationMs::from_millis(60_000),
    )
    .expect("handle");
    machine.step(
        Tick::from_millis(3_800),
        Input::Completion(Completion::new(
            sid.clone(),
            generation,
            CompletionPayload::AuthorizationDecided {
                challenge_id: None,
                decision: AuthorizerDecision::Pending(handle1),
            },
        )),
    );
    let handle2 = mxcat_core::ChallengeHandle::new(
        challenge(51),
        sid.clone(),
        generation,
        DurationMs::from_millis(59_000),
    )
    .expect("handle");
    machine.step(
        Tick::from_millis(4_000),
        Input::Completion(Completion::new(
            sid.clone(),
            generation,
            CompletionPayload::AuthorizationDecided {
                challenge_id: Some(challenge(50)),
                decision: AuthorizerDecision::Pending(handle2),
            },
        )),
    );
    assert_eq!(
        machine.admission(&sid).unwrap().authorizing_deadline(),
        Some(deadline)
    );
    assert_eq!(
        machine
            .admission(&sid)
            .unwrap()
            .challenge()
            .unwrap()
            .challenge_id(),
        &challenge(51)
    );

    // Complete through the existing authorization decision path after the
    // challenge was bound; READY precedes stream enablement.
    let mut fake = FakeState::new();
    let capability = fake.mint(sid.clone(), generation);
    let ready = machine.step(
        Tick::from_millis(5_000),
        Input::Completion(Completion::new(
            sid.clone(),
            generation,
            CompletionPayload::AuthorizationDecided {
                challenge_id: Some(challenge(51)),
                decision: AuthorizerDecision::Granted(capability),
            },
        )),
    );
    assert!(
        ready
            .iter()
            .any(|effect| matches!(effect, Effect::SendReady { .. }))
    );
    assert!(
        ready
            .iter()
            .any(|effect| matches!(effect, Effect::EnableStreams { .. }))
    );
    let ready_pos = ready
        .iter()
        .position(|effect| matches!(effect, Effect::SendReady { .. }))
        .unwrap();
    let enable_pos = ready
        .iter()
        .position(|effect| matches!(effect, Effect::EnableStreams { .. }))
        .unwrap();
    assert!(ready_pos < enable_pos);
    assert_eq!(machine.admission_state(&sid), Some(AdmissionState::Active));

    // A second session times out at the absolute 60 s authorization deadline.
    let (sid2, _) = reserve_totp(&mut machine, 10_000, &service, generation);
    machine.step(
        Tick::from_millis(10_100),
        Input::Event(Event::NegotiationStarted {
            session_id: sid2.clone(),
            generation,
        }),
    );
    machine.step(
        Tick::from_millis(10_200),
        Input::Event(Event::ControlConfirmed {
            session_id: sid2.clone(),
            generation,
            peer: peer(),
            method: AuthorizationMethod::TotpV1,
            dtls_bound: true,
        }),
    );
    assert_eq!(
        machine.admission_state(&sid2),
        Some(AdmissionState::Authorizing)
    );
    let tick = machine.step(Tick::from_millis(70_200), Input::Timer(TimerTick::Tick));
    assert!(tick.iter().any(|effect| matches!(
        effect,
        Effect::Error {
            code: ErrorCode::AuthDenied,
            ..
        }
    )));
    assert!(
        !tick
            .iter()
            .any(|effect| matches!(effect, Effect::SendReady { .. }))
    );
    assert_eq!(machine.admission_state(&sid2), Some(AdmissionState::Closed));
    assert_eq!(
        machine.closed_reason(&sid2),
        Some(CloseReason::AuthorizationTimeout)
    );
    assert!(
        tick.iter()
            .any(|effect| matches!(effect, Effect::ReleaseSlot { .. }))
    );
}

// Helper to mint a capability in integration tests through an approved TOTP
// authorizer; the private AuthorizedSession constructor is not public.
struct FakeState {
    authorizer: TotpAuthorizer,
    log: Log,
}

impl FakeState {
    fn new() -> Self {
        Self {
            authorizer: new_authorizer(),
            log: Log::default(),
        }
    }

    fn mint(
        &mut self,
        session_id: SessionId,
        generation_value: Generation,
    ) -> mxcat_core::AuthorizedSession {
        let cid = challenge(60);
        let prompt = self
            .authorizer
            .begin(
                VerifiedSessionContext::new(
                    session_id.clone(),
                    generation_value,
                    peer(),
                    true,
                    AuthorizationMethod::TotpV1,
                )
                .expect("context"),
                service(),
                connection(),
                cid.clone(),
                MonotonicMs::from_millis(4_500),
            )
            .expect("begin");
        let _ = prompt;
        let mut verifier = MockVerifier::new(
            &self.log,
            TotpVerificationOutcome::Approved {
                consumed: TotpConsumedStep::new(7),
            },
        );
        let mut recheck = MockRecheck::new(&self.log, TotpRecheckOutcome::Valid);
        match self.authorizer.respond(
            &response(session_id, cid, "123456"),
            MonotonicMs::from_millis(4_600),
            &mut verifier,
            &mut recheck,
        ) {
            TotpResponseOutcome::Approved { capability, .. } => capability,
            other => panic!("expected capability, got {other:?}"),
        }
    }
}

#[test]
fn machine_totp_gate_failure_after_grant_invalidates_authorizer_capability() {
    let mut machine = SessionMachine::new();
    let service = service();
    let effects = machine.step(
        Tick::from_millis(0),
        Input::Command(Command::Listen(listen_totp())),
    );
    let generation = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::StartListener { generation, .. } => Some(*generation),
            _ => None,
        })
        .expect("listener");
    let (sid, _) = reserve_totp(&mut machine, 1_000, &service, generation);
    machine.step(
        Tick::from_millis(1_100),
        Input::Event(Event::NegotiationStarted {
            session_id: sid.clone(),
            generation,
        }),
    );
    let begin = machine.step(
        Tick::from_millis(1_200),
        Input::Event(Event::ControlConfirmed {
            session_id: sid.clone(),
            generation,
            peer: peer(),
            method: AuthorizationMethod::TotpV1,
            dtls_bound: true,
        }),
    );
    assert!(
        begin
            .iter()
            .any(|effect| matches!(effect, Effect::BeginAuthorization { .. }))
    );
    let handle = mxcat_core::ChallengeHandle::new(
        challenge(60),
        sid.clone(),
        generation,
        DurationMs::from_millis(60_000),
    )
    .expect("challenge handle");
    machine.step(
        Tick::from_millis(1_300),
        Input::Completion(Completion::new(
            sid.clone(),
            generation,
            CompletionPayload::AuthorizationDecided {
                challenge_id: None,
                decision: AuthorizerDecision::Pending(handle),
            },
        )),
    );
    let mut fake = FakeState::new();
    let capability = fake.mint(sid.clone(), generation);
    assert_eq!(fake.authorizer.live_session_count(), 1);

    let failed = machine.step(Tick::from_millis(1_400), Input::Event(Event::SyncFailed));
    assert!(failed.is_empty());
    let rejected = machine.step(
        Tick::from_millis(1_400),
        Input::Completion(Completion::new(
            sid.clone(),
            generation,
            CompletionPayload::AuthorizationDecided {
                challenge_id: Some(challenge(60)),
                decision: AuthorizerDecision::Granted(capability.clone()),
            },
        )),
    );
    assert!(rejected.iter().any(|effect| matches!(
        effect,
        Effect::Error {
            code: ErrorCode::TrustRequired,
            ..
        }
    )));
    assert!(
        rejected
            .iter()
            .any(|effect| matches!(effect, Effect::ReleaseSlot { .. }))
    );
    assert!(!capability.is_live());
    assert!(capability.permit_stream(&sid, generation).is_err());
    assert_eq!(fake.authorizer.live_session_count(), 0);
    assert_eq!(machine.admission_state(&sid), Some(AdmissionState::Closed));
    assert_eq!(machine.available_slots(&service), Some(2));
}
