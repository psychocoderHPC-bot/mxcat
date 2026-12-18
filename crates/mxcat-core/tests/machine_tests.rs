// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Deterministic reducer coverage for session admission, the authorization
//! boundary, the lease, streams, revocation, the connect wait scheduler and the
//! control-plane gate.
//!
//! Every test drives the reducer with a manually advanced injected clock. There
//! is no sleeping and no dependence on wall-clock time.

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use mxcat_core::admission::{AdmissionPhase, MAX_STREAMS_PER_SESSION};
use mxcat_core::auth::{
    Admission, AuthorizationMethod, DenialCode, DeviceV1Authorizer, ListenerPolicy,
    SessionAuthorizer,
};
use mxcat_core::machine::{
    Command, ConnectFail, ConnectState, DropReason, Effect, FatalKind, Input, Reservation,
    SessionMachine, StreamErr, StreamId,
};
use mxcat_core::model::{
    AttemptId, BindSpec, ChallengeHandle, ChallengeId, ConnectSpec, DeviceId, DurationMs,
    Generation, JobId, ListenSpec, Mode, ServiceName, TargetEndpoint, VerifiedPeer,
    VerifiedSessionContext,
};
use mxcat_core::{PingNonce, Pong, SessionId, Tick};

fn sid(seed: u8) -> SessionId {
    SessionId::from_bytes([seed; 16])
}

fn attempt(seed: u8) -> AttemptId {
    AttemptId::from_bytes([seed; 16])
}

fn challenge(seed: u8) -> ChallengeId {
    ChallengeId::from_bytes([seed; 16])
}

fn dev(name: &str) -> DeviceId {
    DeviceId::new(name).expect("valid device")
}

fn svc(name: &str) -> ServiceName {
    ServiceName::new(name).expect("valid service")
}

fn gene(value: u64) -> Generation {
    Generation::new(value).expect("nonzero generation")
}

fn job(name: &str) -> JobId {
    JobId::new(name).expect("valid job")
}

fn peer(d: DeviceId) -> VerifiedPeer {
    VerifiedPeer::trusted(d, "sha256:0123456789abcdef").expect("valid peer")
}

fn ms(value: u64) -> DurationMs {
    DurationMs::from_millis(value)
}

fn at(value: u64) -> Tick {
    Tick::from_millis(value)
}

fn authorizer_for(devices: &[DeviceId]) -> DeviceV1Authorizer {
    let policy = ListenerPolicy::device_v1_with_peers(devices.to_vec());
    DeviceV1Authorizer::new(policy).expect("valid policy")
}

fn sync_machine(devices: &[&str]) -> SessionMachine<DeviceV1Authorizer> {
    let devices: Vec<DeviceId> = devices.iter().map(|d| dev(d)).collect();
    SessionMachine::new(authorizer_for(&devices))
}

fn listen_spec(name: &str, mode: Mode) -> ListenSpec {
    let target = TargetEndpoint::parse("127.0.0.1:8080").expect("valid target");
    ListenSpec::new(svc(name), target)
        .expect("valid spec")
        .with_mode(mode)
        .expect("valid mode")
}

fn listen_now<A: SessionAuthorizer>(
    m: &mut SessionMachine<A>,
    now: Tick,
    job_name: &str,
    service: &str,
    mode: Mode,
) -> Generation {
    m.step(
        now,
        Input::Command(Command::Listen {
            job: job(job_name),
            spec: listen_spec(service, mode),
        }),
    );
    m.service_generation(&svc(service))
        .expect("service present")
}

fn reserve<A: SessionAuthorizer>(
    m: &mut SessionMachine<A>,
    now: Tick,
    service: &str,
    generation: Generation,
    device: &str,
    attempt_id: AttemptId,
) -> Vec<Effect> {
    m.step(
        now,
        Input::Reserve(Reservation {
            attempt_id,
            service: svc(service),
            generation,
            device: dev(device),
            method: AuthorizationMethod::DeviceV1,
        }),
    )
}

fn drive_active<A: SessionAuthorizer>(
    m: &mut SessionMachine<A>,
    now: Tick,
    service: &str,
    generation: Generation,
    device: &str,
    attempt_id: AttemptId,
) -> SessionId {
    let grant = reserve(m, now, service, generation, device, attempt_id);
    let session = grant_session(&grant);
    m.step(
        now,
        Input::NegotiationComplete {
            session: session.clone(),
            generation,
            ok: true,
        },
    );
    m.step(
        now,
        Input::ControlConfirmed {
            session: session.clone(),
            generation,
            peer: peer(dev(device)),
            dtls_bound: true,
        },
    );
    let ready = m.step(
        now,
        Input::HelloValidated {
            session: session.clone(),
            generation,
            method: AuthorizationMethod::DeviceV1,
        },
    );
    assert!(
        has_ready(&ready, &session),
        "device-v1 HELLO must mint READY"
    );
    assert_eq!(m.session_phase(&session), Some(AdmissionPhase::Active));
    session
}

// ---- effect helpers ------------------------------------------------------

fn grant_session(effects: &[Effect]) -> SessionId {
    effects
        .iter()
        .find_map(|effect| match effect {
            Effect::Grant { session, .. } => Some(session.clone()),
            _ => None,
        })
        .expect("a grant effect")
}

fn release_count(effects: &[Effect]) -> usize {
    effects
        .iter()
        .filter(|effect| matches!(effect, Effect::ReleaseSlot { .. }))
        .count()
}

fn has_ready(effects: &[Effect], session: &SessionId) -> bool {
    effects
        .iter()
        .any(|effect| matches!(effect, Effect::Ready { session: s, .. } if s == session))
}

fn has_close_stream(
    effects: &[Effect],
    session: &SessionId,
    stream: StreamId,
    code: StreamErr,
) -> bool {
    effects.iter().any(|effect| {
        matches!(effect, Effect::CloseStream { session: s, stream: st, code: c, .. }
            if s == session && *st == stream && *c == code)
    })
}

fn busy_retry(effects: &[Effect]) -> Option<DurationMs> {
    effects.iter().find_map(|effect| match effect {
        Effect::Busy { retry_after, .. } => Some(*retry_after),
        _ => None,
    })
}

fn dropped_reason(effects: &[Effect]) -> Option<DropReason> {
    effects.iter().find_map(|effect| match effect {
        Effect::Dropped { reason } => Some(*reason),
        _ => None,
    })
}

fn has_denied(effects: &[Effect], code: DenialCode) -> bool {
    effects
        .iter()
        .any(|effect| matches!(effect, Effect::Denied { code: c, .. } if *c == code))
}

fn authorize_challenge(effects: &[Effect]) -> Option<ChallengeId> {
    effects.iter().find_map(|effect| match effect {
        Effect::Authorize { challenge, .. } => Some(challenge.clone()),
        _ => None,
    })
}

fn ping_nonce(effects: &[Effect]) -> PingNonce {
    effects
        .iter()
        .find_map(|effect| match effect {
            Effect::Ping { ping } => Some(ping.nonce().clone()),
            _ => None,
        })
        .expect("a ping effect")
}

fn connect_target_count(effects: &[Effect]) -> usize {
    effects
        .iter()
        .filter(|effect| matches!(effect, Effect::ConnectTarget { .. }))
        .count()
}

fn teardown_sessions(effects: &[Effect]) -> Option<Vec<SessionId>> {
    effects.iter().find_map(|effect| match effect {
        Effect::Teardown { sessions, .. } => Some(sessions.clone()),
        _ => None,
    })
}

fn revoked_count(effects: &[Effect]) -> Option<usize> {
    effects.iter().find_map(|effect| match effect {
        Effect::Revoked { invalidated, .. } => Some(*invalidated),
        _ => None,
    })
}

fn connect_failed(effects: &[Effect]) -> Option<ConnectFail> {
    effects.iter().find_map(|effect| match effect {
        Effect::ConnectFailed { reason, .. } => Some(*reason),
        _ => None,
    })
}

fn connect_attempts(effects: &[Effect]) -> Vec<(bool, AttemptId)> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::ConnectAttempt { attempt, retry, .. } => Some((*retry, attempt.clone())),
            _ => None,
        })
        .collect()
}

fn control_state(effects: &[Effect]) -> Option<mxcat_core::ControlPlaneState> {
    effects.iter().find_map(|effect| match effect {
        Effect::ControlPlane { state } => Some(*state),
        _ => None,
    })
}

// ---- fake pending authorizer for the asynchronous boundary (C05) ---------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Arm {
    Waiting,
    Grant,
    Deny(DenialCode),
}

struct FakePending {
    inner: DeviceV1Authorizer,
    pending: Option<(ChallengeId, SessionId)>,
    arm: Arm,
}

impl FakePending {
    fn waiting(inner: DeviceV1Authorizer) -> Self {
        Self {
            inner,
            pending: None,
            arm: Arm::Waiting,
        }
    }

    fn arm_grant(&mut self) {
        self.arm = Arm::Grant;
    }

    fn arm_deny(&mut self, code: DenialCode) {
        self.arm = Arm::Deny(code);
    }
}

impl SessionAuthorizer for FakePending {
    fn begin(&mut self, context: VerifiedSessionContext) -> Admission {
        if self.pending.is_none() && self.arm == Arm::Waiting {
            let cid = challenge(0x55);
            let handle = ChallengeHandle::new(
                cid.clone(),
                context.session_id().clone(),
                context.generation(),
                context.decision_timeout(),
            )
            .expect("positive deadline");
            self.pending = Some((cid, context.session_id().clone()));
            return Admission::Pending(handle);
        }
        match self.arm {
            Arm::Grant => {
                let admission = self.inner.begin(context);
                self.pending = None;
                admission
            }
            Arm::Deny(code) => {
                self.pending = None;
                Admission::Denied(code)
            }
            Arm::Waiting => match &self.pending {
                Some((cid, _)) => Admission::Pending(
                    ChallengeHandle::new(
                        cid.clone(),
                        context.session_id().clone(),
                        context.generation(),
                        context.decision_timeout(),
                    )
                    .expect("positive deadline"),
                ),
                None => Admission::Denied(DenialCode::StaleSession),
            },
        }
    }

    fn cancel(&mut self, session_id: SessionId) {
        if self.pending.as_ref().is_some_and(|(_, s)| *s == session_id) {
            self.pending = None;
        }
        self.inner.cancel(session_id);
    }
}

// ---- T08 exclusive admission ---------------------------------------------

#[test]
fn t08_exclusive_grant_busy_duplicate_and_release() {
    let mut m = sync_machine(&["HOME", "ANDROID"]);
    let now = at(0);
    let g = listen_now(&mut m, now, "listen-foo", "foo", Mode::Exclusive);

    // First reservation obtains the only slot.
    let first = reserve(&mut m, now, "foo", g, "HOME", attempt(1));
    let s1 = grant_session(&first);
    assert_eq!(m.service_capacity(&svc("foo")), Some((1, 1)));

    // A simultaneous different reservation is busy with a retry delay.
    let second = reserve(&mut m, now, "foo", g, "ANDROID", attempt(2));
    assert!(matches!(second.as_slice(), [Effect::Busy { .. }]));
    assert_eq!(busy_retry(&second), Some(ms(5_000)));

    // A replay of the first attempt idempotently returns the same grant.
    let replay = reserve(&mut m, now, "foo", g, "HOME", attempt(1));
    assert!(matches!(replay.as_slice(), [Effect::GrantReplayed { session, .. }] if *session == s1));
    assert_eq!(m.service_used(&svc("foo")), 1);

    // Negotiation failure frees the slot exactly once.
    let closed = m.step(
        now,
        Input::NegotiationComplete {
            session: s1.clone(),
            generation: g,
            ok: false,
        },
    );
    assert_eq!(release_count(&closed), 1);
    assert_eq!(m.service_capacity(&svc("foo")), Some((0, 1)));
    assert_eq!(m.session_phase(&s1), None);

    // After release the waiting client can obtain a grant.
    let third = reserve(&mut m, now, "foo", g, "ANDROID", attempt(3));
    let s2 = grant_session(&third);
    assert_ne!(s1, s2);
    assert_eq!(m.service_used(&svc("foo")), 1);
}

// ---- T09 lease timings ----------------------------------------------------

#[test]
fn t09_lease_59_60_119_120_and_stale_pong_ignored() {
    let mut m = sync_machine(&["HOME"]);
    let now = at(0);
    let g = listen_now(&mut m, now, "l", "foo", Mode::Exclusive);
    let s = drive_active(&mut m, now, "foo", g, "HOME", attempt(1));
    assert_eq!(m.lease_state(&s), Some(mxcat_core::LeaseState::Active));

    // Issue a heartbeat PING so a real outstanding nonce exists for recovery.
    let hb = m.step(at(20_000), Input::HeartbeatTick);
    let nonce = ping_nonce(&hb);

    m.step(at(59_000), Input::Tick);
    assert_eq!(m.lease_state(&s), Some(mxcat_core::LeaseState::Active));

    m.step(at(60_000), Input::Tick);
    assert_eq!(m.lease_state(&s), Some(mxcat_core::LeaseState::Suspect));

    // A stale PONG (unknown nonce) is ignored and does not recover.
    let stale = m.step(
        at(60_000),
        Input::Pong {
            pong: Pong::new(s.clone(), g, PingNonce::from_bytes([0xAB; 16])),
        },
    );
    assert!(matches!(
        dropped_reason(&stale),
        Some(DropReason::StaleAttempt)
    ));
    assert_eq!(m.lease_state(&s), Some(mxcat_core::LeaseState::Suspect));

    m.step(at(119_000), Input::Tick);
    assert_eq!(m.lease_state(&s), Some(mxcat_core::LeaseState::Suspect));

    // At 120 s the lease releases and frees capacity once.
    let released = m.step(at(120_000), Input::Tick);
    assert_eq!(release_count(&released), 1);
    assert_eq!(m.session_phase(&s), None);
    assert_eq!(m.service_capacity(&svc("foo")), Some((0, 1)));

    // A valid PONG for the now-closed session cannot resurrect it.
    let resurrect = m.step(
        at(120_000),
        Input::Pong {
            pong: Pong::new(s.clone(), g, nonce),
        },
    );
    assert_eq!(dropped_reason(&resurrect), Some(DropReason::UnknownSession));
}

// ---- T10 recovery and terminal failure ------------------------------------

#[test]
fn t10_suspect_recovery_then_terminal_failure_releases() {
    let mut m = sync_machine(&["HOME"]);
    let now = at(0);
    let g = listen_now(&mut m, now, "l", "foo", Mode::Exclusive);
    let s = drive_active(&mut m, now, "foo", g, "HOME", attempt(1));

    let hb = m.step(at(20_000), Input::HeartbeatTick);
    let nonce = ping_nonce(&hb);

    m.step(at(60_000), Input::Tick);
    assert_eq!(m.lease_state(&s), Some(mxcat_core::LeaseState::Suspect));

    // A fresh valid PONG on the current session recovers it.
    let recover = m.step(
        at(60_000),
        Input::Pong {
            pong: Pong::new(s.clone(), g, nonce),
        },
    );
    assert!(
        recover
            .iter()
            .any(|e| matches!(e, Effect::Recovered { .. }))
    );
    assert_eq!(m.session_phase(&s), Some(AdmissionPhase::Active));

    // A transient disruption holds the slot and marks suspect without release.
    m.step(
        at(61_000),
        Input::TransportFailure {
            session: s.clone(),
            generation: g,
            terminal: false,
        },
    );
    assert_eq!(m.lease_state(&s), Some(mxcat_core::LeaseState::Suspect));
    assert_eq!(m.service_used(&svc("foo")), 1);

    // Terminal ICE failure releases immediately.
    let term = m.step(
        at(61_000),
        Input::TransportFailure {
            session: s.clone(),
            generation: g,
            terminal: true,
        },
    );
    assert_eq!(release_count(&term), 1);
    assert_eq!(m.session_phase(&s), None);
    assert_eq!(m.service_used(&svc("foo")), 0);
}

// ---- T12 multi isolation and disconnect -----------------------------------

#[test]
fn t12_multi_capacity_isolation_and_disconnect() {
    let mut m = sync_machine(&["A", "B"]);
    let now = at(0);
    let g = listen_now(
        &mut m,
        now,
        "l",
        "foo",
        Mode::multi_with_limit(2).expect("mode"),
    );

    let sa = drive_active(&mut m, now, "foo", g, "A", attempt(11));
    let sb = drive_active(&mut m, now, "foo", g, "B", attempt(12));
    assert_eq!(m.service_capacity(&svc("foo")), Some((2, 2)));

    // A third client is busy (exclusive of capacity 2).
    let busy = reserve(&mut m, now, "foo", g, "A", attempt(13));
    assert!(matches!(busy.as_slice(), [Effect::Busy { .. }]));

    // Streams on each session stay within their own session.
    m.step(
        now,
        Input::StreamOpen {
            session: sa.clone(),
            generation: g,
            stream: StreamId(0),
        },
    );
    m.step(
        now,
        Input::TargetConnectResult {
            session: sa.clone(),
            generation: g,
            stream: StreamId(0),
            ok: true,
        },
    );
    m.step(
        now,
        Input::StreamOpen {
            session: sb.clone(),
            generation: g,
            stream: StreamId(0),
        },
    );
    m.step(
        now,
        Input::TargetConnectResult {
            session: sb.clone(),
            generation: g,
            stream: StreamId(0),
            ok: true,
        },
    );
    assert_eq!(m.open_stream_count(&sa), 1);
    assert_eq!(m.open_stream_count(&sb), 1);

    // Disconnecting A leaves B running and frees only A's slot.
    let disc = m.step(
        now,
        Input::Cancel {
            session: sa.clone(),
            generation: g,
        },
    );
    assert_eq!(release_count(&disc), 1);
    assert_eq!(m.session_phase(&sa), None);
    assert_eq!(m.session_phase(&sb), Some(AdmissionPhase::Active));
    assert_eq!(m.open_stream_count(&sb), 1);
    assert_eq!(m.service_capacity(&svc("foo")), Some((1, 2)));
}

// ---- T19 malformed / duplicate / stale + stream limit ---------------------

#[test]
fn t19_malformed_duplicate_stale_events_and_stream_limit() {
    let mut m = sync_machine(&["HOME"]);
    let now = at(0);
    let g = listen_now(&mut m, now, "l", "foo", Mode::Exclusive);
    let s = drive_active(&mut m, now, "foo", g, "HOME", attempt(1));

    // Unknown service.
    let unknown = m.step(
        now,
        Input::Reserve(Reservation {
            attempt_id: attempt(50),
            service: svc("missing"),
            generation: g,
            device: dev("HOME"),
            method: AuthorizationMethod::DeviceV1,
        }),
    );
    assert_eq!(dropped_reason(&unknown), Some(DropReason::UnknownService));

    // Stale service generation.
    let stale = reserve(&mut m, now, "foo", gene(99), "HOME", attempt(51));
    assert_eq!(dropped_reason(&stale), Some(DropReason::StaleGeneration));

    // Event for an unknown session.
    let ghost = m.step(
        now,
        Input::NegotiationComplete {
            session: sid(0xEE),
            generation: g,
            ok: true,
        },
    );
    assert_eq!(dropped_reason(&ghost), Some(DropReason::UnknownSession));

    // Stream open with a mismatched generation is stale.
    let mismatch = m.step(
        now,
        Input::StreamOpen {
            session: s.clone(),
            generation: gene(7),
            stream: StreamId(0),
        },
    );
    assert_eq!(dropped_reason(&mismatch), Some(DropReason::StaleGeneration));

    // Fill to the per-session stream limit, then reject the next and a duplicate.
    for i in 0..MAX_STREAMS_PER_SESSION as u32 {
        m.step(
            now,
            Input::StreamOpen {
                session: s.clone(),
                generation: g,
                stream: StreamId(i),
            },
        );
    }
    assert_eq!(m.stream_slots(&s), MAX_STREAMS_PER_SESSION);
    let over = m.step(
        now,
        Input::StreamOpen {
            session: s.clone(),
            generation: g,
            stream: StreamId(32),
        },
    );
    assert!(has_close_stream(&over, &s, StreamId(32), StreamErr::Limit));
    let dup = m.step(
        now,
        Input::StreamOpen {
            session: s.clone(),
            generation: g,
            stream: StreamId(0),
        },
    );
    assert!(has_close_stream(&dup, &s, StreamId(0), StreamErr::Protocol));
    assert_eq!(m.stream_slots(&s), MAX_STREAMS_PER_SESSION);
}

// ---- C05 pending authorizer boundary --------------------------------------

#[test]
fn c05_pending_authorizer_blocks_tcp_until_granted_and_drops_stale() {
    let d = dev("ANDROID");
    let inner = authorizer_for(std::slice::from_ref(&d));
    let shared = Arc::new(Mutex::new(FakePending::waiting(inner)));
    let mut m = SessionMachine::shared(Arc::clone(&shared));
    let now = at(0);
    let g = listen_now(&mut m, now, "l", "foo", Mode::Exclusive);

    // Reserve through HELLO to reach Authorizing (pending).
    let grant = reserve(&mut m, now, "foo", g, "ANDROID", attempt(1));
    let s = grant_session(&grant);
    m.step(
        now,
        Input::NegotiationComplete {
            session: s.clone(),
            generation: g,
            ok: true,
        },
    );
    m.step(
        now,
        Input::ControlConfirmed {
            session: s.clone(),
            generation: g,
            peer: peer(d.clone()),
            dtls_bound: true,
        },
    );
    let hello = m.step(
        now,
        Input::HelloValidated {
            session: s.clone(),
            generation: g,
            method: AuthorizationMethod::DeviceV1,
        },
    );
    let pending = authorize_challenge(&hello).expect("pending authorize");
    assert_eq!(m.session_phase(&s), Some(AdmissionPhase::Authorizing));

    // Premature stream open before approval yields no TCP operation.
    let early = m.step(
        now,
        Input::StreamOpen {
            session: s.clone(),
            generation: g,
            stream: StreamId(0),
        },
    );
    assert!(has_close_stream(
        &early,
        &s,
        StreamId(0),
        StreamErr::Protocol
    ));
    assert_eq!(connect_target_count(&early), 0);

    // Cancellation tears the attempt down and frees capacity.
    let cancel = m.step(
        now,
        Input::Cancel {
            session: s.clone(),
            generation: g,
        },
    );
    assert_eq!(release_count(&cancel), 1);
    assert_eq!(m.session_phase(&s), None);

    // A late success for the cancelled session never authorizes it.
    shared.lock().unwrap().arm_grant();
    let late = m.step(
        now,
        Input::AuthorizerDecision {
            session: s.clone(),
            generation: g,
            challenge_id: pending,
        },
    );
    assert_eq!(dropped_reason(&late), Some(DropReason::UnknownSession));

    // A fresh session can still be admitted and granted through the same fake.
    let grant2 = reserve(&mut m, now, "foo", g, "ANDROID", attempt(2));
    let s2 = grant_session(&grant2);
    m.step(
        now,
        Input::NegotiationComplete {
            session: s2.clone(),
            generation: g,
            ok: true,
        },
    );
    m.step(
        now,
        Input::ControlConfirmed {
            session: s2.clone(),
            generation: g,
            peer: peer(d),
            dtls_bound: true,
        },
    );
    // Re-arm pending because the fake now grants immediately on begin.
    let hello2 = m.step(
        now,
        Input::HelloValidated {
            session: s2.clone(),
            generation: g,
            method: AuthorizationMethod::DeviceV1,
        },
    );
    // Grant is armed, so begin returns Granted and READY is minted at once.
    assert!(has_ready(&hello2, &s2));
    assert_eq!(m.session_phase(&s2), Some(AdmissionPhase::Active));
}

// ---- C06 device-only success and fail-closed requirements -----------------

#[test]
fn c06_device_only_success_and_unknown_method_fail_closed() {
    let mut m = sync_machine(&["HOME"]);
    let now = at(0);
    let g = listen_now(&mut m, now, "l", "foo", Mode::Exclusive);

    // Ordinary device-only session works (no TOTP dependency).
    let s = drive_active(&mut m, now, "foo", g, "HOME", attempt(1));
    assert_eq!(m.session_phase(&s), Some(AdmissionPhase::Active));
    let _ = m.step(
        now,
        Input::Cancel {
            session: s,
            generation: g,
        },
    );

    // A future / unknown required method fails closed, freeing the slot.
    let g2 = listen_now(&mut m, now, "l2", "bar", Mode::Exclusive);
    let grant = reserve(&mut m, now, "bar", g2, "HOME", attempt(2));
    let sb = grant_session(&grant);
    m.step(
        now,
        Input::NegotiationComplete {
            session: sb.clone(),
            generation: g2,
            ok: true,
        },
    );
    m.step(
        now,
        Input::ControlConfirmed {
            session: sb.clone(),
            generation: g2,
            peer: peer(dev("HOME")),
            dtls_bound: true,
        },
    );
    let denied = m.step(
        now,
        Input::HelloValidated {
            session: sb.clone(),
            generation: g2,
            method: AuthorizationMethod::from_identifier("totp-v1"),
        },
    );
    assert!(has_denied(&denied, DenialCode::UnsupportedMethod));
    assert_eq!(release_count(&denied), 1);
    assert_eq!(m.session_phase(&sb), None);
    assert_eq!(m.service_capacity(&svc("bar")), Some((0, 1)));
}

// ---- parallel services are independent ------------------------------------

#[test]
fn parallel_services_are_independent_with_unique_names() {
    let mut m = sync_machine(&["HOME"]);
    let now = at(0);
    let ga = listen_now(&mut m, now, "la", "foo", Mode::Exclusive);
    let gb = listen_now(&mut m, now, "lb", "bar", Mode::Exclusive);
    assert_ne!(ga, gb);

    // Reusing a live name is rejected (names are unique).
    let dup = m.step(
        now,
        Input::Command(Command::Listen {
            job: job("dup"),
            spec: listen_spec("foo", Mode::Exclusive),
        }),
    );
    assert_eq!(dropped_reason(&dup), Some(DropReason::DuplicateListener));

    let sa = drive_active(&mut m, now, "foo", ga, "HOME", attempt(1));
    let sb = drive_active(&mut m, now, "bar", gb, "HOME", attempt(2));

    // Stopping one service does not disturb the other.
    let stop = m.step(now, Input::Command(Command::Stop { job: job("la") }));
    let sessions = teardown_sessions(&stop).expect("teardown");
    assert_eq!(sessions, vec![sa.clone()]);
    assert_eq!(m.session_phase(&sa), None);
    assert_eq!(m.session_phase(&sb), Some(AdmissionPhase::Active));
    assert!(!m.service_exists(&svc("foo")));
    assert!(m.service_exists(&svc("bar")));
}

// ---- capacity freed exactly once across overlapping exits -----------------

#[test]
fn capacity_is_freed_exactly_once() {
    let mut m = sync_machine(&["HOME"]);
    let now = at(0);
    let g = listen_now(&mut m, now, "l", "foo", Mode::Exclusive);
    let s = drive_active(&mut m, now, "foo", g, "HOME", attempt(1));

    // Two independent exit paths for the same session.
    let mut releases = 0;
    releases += release_count(&m.step(
        now,
        Input::Cancel {
            session: s.clone(),
            generation: g,
        },
    ));
    releases += release_count(&m.step(
        now,
        Input::Cancel {
            session: s.clone(),
            generation: g,
        },
    ));
    releases += release_count(&m.step(
        now,
        Input::TransportFailure {
            session: s.clone(),
            generation: g,
            terminal: true,
        },
    ));
    assert_eq!(releases, 1);
    assert_eq!(m.service_used(&svc("foo")), 0);
}

// ---- stream failure leaves the lease alive --------------------------------

#[test]
fn stream_failure_does_not_end_the_lease() {
    let mut m = sync_machine(&["HOME"]);
    let now = at(0);
    let g = listen_now(&mut m, now, "l", "foo", Mode::Exclusive);
    let s = drive_active(&mut m, now, "foo", g, "HOME", attempt(1));

    m.step(
        now,
        Input::StreamOpen {
            session: s.clone(),
            generation: g,
            stream: StreamId(0),
        },
    );
    m.step(
        now,
        Input::TargetConnectResult {
            session: s.clone(),
            generation: g,
            stream: StreamId(0),
            ok: true,
        },
    );
    assert_eq!(m.open_stream_count(&s), 1);

    let fail = m.step(
        now,
        Input::StreamFailure {
            session: s.clone(),
            generation: g,
            stream: StreamId(0),
        },
    );
    assert!(has_close_stream(&fail, &s, StreamId(0), StreamErr::LocalIo));
    assert_eq!(m.session_phase(&s), Some(AdmissionPhase::Active));
    assert_eq!(m.lease_state(&s), Some(mxcat_core::LeaseState::Active));
    assert_eq!(m.service_used(&svc("foo")), 1);

    // A target connect timeout also only closes the stream.
    m.step(
        now,
        Input::StreamOpen {
            session: s.clone(),
            generation: g,
            stream: StreamId(1),
        },
    );
    m.step(
        now,
        Input::TargetConnectResult {
            session: s.clone(),
            generation: g,
            stream: StreamId(1),
            ok: false,
        },
    );
    assert_eq!(m.lease_state(&s), Some(mxcat_core::LeaseState::Active));
    assert_eq!(m.service_used(&svc("foo")), 1);
}

// ---- revocation tears down sessions ---------------------------------------

#[test]
fn revoke_device_invalidates_sessions_and_blocks_readmission() {
    let mut m = sync_machine(&["HOME", "ANDROID"]);
    let now = at(0);
    let g = listen_now(
        &mut m,
        now,
        "l",
        "foo",
        Mode::multi_with_limit(2).expect("mode"),
    );
    let s_home = drive_active(&mut m, now, "foo", g, "HOME", attempt(1));
    let s_android = drive_active(&mut m, now, "foo", g, "ANDROID", attempt(2));

    let revoked = m.step(
        now,
        Input::Command(Command::Revoke {
            device: dev("HOME"),
        }),
    );
    assert_eq!(revoked_count(&revoked), Some(1));
    assert_eq!(release_count(&revoked), 1);
    assert_eq!(m.session_phase(&s_home), None);
    // The other device keeps its session.
    assert_eq!(m.session_phase(&s_android), Some(AdmissionPhase::Active));

    // A revoked device cannot reserve again.
    let blocked = reserve(&mut m, now, "foo", g, "HOME", attempt(3));
    assert_eq!(
        dropped_reason(&blocked),
        Some(DropReason::CapabilityInvalid)
    );
}

// ---- stale completion is dropped ------------------------------------------

#[test]
fn stale_async_completion_is_dropped() {
    let d = dev("ANDROID");
    let inner = authorizer_for(std::slice::from_ref(&d));
    let shared = Arc::new(Mutex::new(FakePending::waiting(inner)));
    let mut m = SessionMachine::shared(Arc::clone(&shared));
    let now = at(0);
    let g = listen_now(&mut m, now, "l", "foo", Mode::Exclusive);

    let grant = reserve(&mut m, now, "foo", g, "ANDROID", attempt(1));
    let s = grant_session(&grant);
    m.step(
        now,
        Input::NegotiationComplete {
            session: s.clone(),
            generation: g,
            ok: true,
        },
    );
    m.step(
        now,
        Input::ControlConfirmed {
            session: s.clone(),
            generation: g,
            peer: peer(d),
            dtls_bound: true,
        },
    );
    m.step(
        now,
        Input::HelloValidated {
            session: s.clone(),
            generation: g,
            method: AuthorizationMethod::DeviceV1,
        },
    );

    // A decision tagged with a mismatched challenge is dropped.
    let wrong = m.step(
        now,
        Input::AuthorizerDecision {
            session: s.clone(),
            generation: g,
            challenge_id: challenge(0xEE),
        },
    );
    assert_eq!(dropped_reason(&wrong), Some(DropReason::StaleAttempt));
    assert_eq!(m.session_phase(&s), Some(AdmissionPhase::Authorizing));
}

// ---- READY only before a stream may open ----------------------------------

#[test]
fn streams_are_refused_until_ready_then_allowed() {
    let mut m = sync_machine(&["HOME"]);
    let now = at(0);
    let g = listen_now(&mut m, now, "l", "foo", Mode::Exclusive);

    // Reserve + negotiate only: not ready yet.
    let grant = reserve(&mut m, now, "foo", g, "HOME", attempt(1));
    let s = grant_session(&grant);
    m.step(
        now,
        Input::NegotiationComplete {
            session: s.clone(),
            generation: g,
            ok: true,
        },
    );
    let early = m.step(
        now,
        Input::StreamOpen {
            session: s.clone(),
            generation: g,
            stream: StreamId(0),
        },
    );
    assert!(has_close_stream(
        &early,
        &s,
        StreamId(0),
        StreamErr::Protocol
    ));

    // Authorize via HELLO, then a stream may open.
    m.step(
        now,
        Input::ControlConfirmed {
            session: s.clone(),
            generation: g,
            peer: peer(dev("HOME")),
            dtls_bound: true,
        },
    );
    m.step(
        now,
        Input::HelloValidated {
            session: s.clone(),
            generation: g,
            method: AuthorizationMethod::DeviceV1,
        },
    );
    assert_eq!(m.session_phase(&s), Some(AdmissionPhase::Active));

    let open = m.step(
        now,
        Input::StreamOpen {
            session: s.clone(),
            generation: g,
            stream: StreamId(0),
        },
    );
    assert_eq!(connect_target_count(&open), 1);
}

// ---- connect wait scheduling ----------------------------------------------

fn connect_spec(name: &str, owner: Option<&str>, wait: DurationMs) -> ConnectSpec {
    let mut spec = ConnectSpec::new(svc(name), BindSpec::default())
        .expect("spec")
        .with_wait(wait)
        .expect("wait");
    if let Some(o) = owner {
        spec = spec.with_peer(Some(dev(o))).expect("peer");
    }
    spec
}

fn connect_now<A: SessionAuthorizer>(
    m: &mut SessionMachine<A>,
    now: Tick,
    job_name: &str,
    spec: ConnectSpec,
) -> Vec<Effect> {
    m.step(
        now,
        Input::Command(Command::Connect {
            job: job(job_name),
            spec,
        }),
    )
}

#[test]
fn connect_no_wait_makes_a_single_attempt() {
    let mut m = sync_machine(&[]);
    let now = at(0);
    let started = connect_now(
        &mut m,
        now,
        "c",
        connect_spec("foo", Some("HOME"), DurationMs::ZERO),
    );
    let attempts = connect_attempts(&started);
    assert_eq!(attempts.len(), 1);
    assert!(!attempts[0].0);

    // A busy answer for a no-wait job ends immediately, no retry scheduled.
    let busy = m.step(
        now,
        Input::AttemptBusy {
            job: job("c"),
            attempt: attempts[0].1.clone(),
        },
    );
    assert_eq!(connect_failed(&busy), Some(ConnectFail::BusyBudget));
    assert_eq!(m.connect_state(&job("c")), None);
}

#[test]
fn connect_busy_retry_is_bounded_and_owner_stable() {
    let mut m = sync_machine(&[]);
    let now = at(0);
    connect_now(
        &mut m,
        now,
        "c",
        connect_spec("foo", Some("HOME"), ms(150_000)),
    );
    assert_eq!(m.connect_owner(&job("c")), Some(dev("HOME")));

    // No retry strictly before the 5 s base interval.
    let before = m.step(at(5_000), Input::Tick);
    assert!(connect_attempts(&before).is_empty());

    // The bounded-jitter retry fires by interval + max jitter (5250 ms).
    let due = m.step(at(5_250), Input::Tick);
    let attempts = connect_attempts(&due);
    assert_eq!(attempts.len(), 1);
    assert!(attempts[0].0, "the second dispatch is a retry");
    assert_eq!(m.connect_owner(&job("c")), Some(dev("HOME")));

    // A grant finishes the job.
    let grant = m.step(
        at(5_250),
        Input::AttemptGranted {
            job: job("c"),
            attempt: attempt(9),
            session: sid(0x11),
            generation: gene(1),
        },
    );
    assert!(matches!(
        grant.iter().find(|e| matches!(e, Effect::ConnectSucceeded { .. })),
        Some(Effect::ConnectSucceeded { session, .. }) if *session == sid(0x11)
    ));
}

#[test]
fn connect_wait_budget_exhaustion_and_cancel() {
    // Budget exhaustion reports busy after the 150 s wait budget.
    let mut m = sync_machine(&[]);
    connect_now(
        &mut m,
        at(0),
        "c",
        connect_spec("foo", Some("HOME"), ms(150_000)),
    );
    let expired = m.step(at(150_000), Input::Tick);
    assert_eq!(connect_failed(&expired), Some(ConnectFail::BusyBudget));

    // Ctrl+C cancels immediately.
    let mut m2 = sync_machine(&[]);
    connect_now(
        &mut m2,
        at(0),
        "c",
        connect_spec("foo", Some("HOME"), ms(150_000)),
    );
    let cancelled = m2.step(at(1_000), Input::CancelJob { job: job("c") });
    assert_eq!(connect_failed(&cancelled), Some(ConnectFail::Cancelled));
}

#[test]
fn connect_never_switches_owner_silently() {
    let mut m = sync_machine(&[]);
    let now = at(0);
    // Offer mode: no owner at connect time.
    connect_now(&mut m, now, "c", connect_spec("foo", None, ms(150_000)));
    assert_eq!(m.connect_state(&job("c")), Some(ConnectState::Discovering));

    // The first discovered owner binds and dispatches.
    let bound = m.step(
        now,
        Input::DiscoverOwner {
            job: job("c"),
            owner: dev("HOME"),
        },
    );
    assert_eq!(connect_attempts(&bound).len(), 1);
    assert_eq!(m.connect_owner(&job("c")), Some(dev("HOME")));

    // A different owner afterwards is rejected, never adopted.
    let switch = m.step(
        now,
        Input::DiscoverOwner {
            job: job("c"),
            owner: dev("OTHER"),
        },
    );
    assert_eq!(dropped_reason(&switch), Some(DropReason::MismatchedOwner));
    assert_eq!(m.connect_owner(&job("c")), Some(dev("HOME")));

    // A fatal error fails closed.
    let fatal = m.step(
        now,
        Input::AttemptFailed {
            job: job("c"),
            attempt: attempt(1),
            kind: FatalKind::Unsupported,
        },
    );
    assert_eq!(
        connect_failed(&fatal),
        Some(ConnectFail::Fatal(FatalKind::Unsupported))
    );
}

// ---- control-plane sync grace integration ---------------------------------

#[test]
fn sync_failure_stops_admissions_and_grace_closes_lease() {
    let mut m = sync_machine(&["HOME"]);
    let now = at(0);
    // A long lease timeout keeps the session healthy so the 120 s control-plane
    // grace period is the first deadline to fire.
    m.step(
        now,
        Input::Command(Command::Listen {
            job: job("l"),
            spec: listen_spec("foo", Mode::Exclusive)
                .with_timeout(ms(600_000))
                .expect("long lease timeout"),
        }),
    );
    let g = m.service_generation(&svc("foo")).expect("service present");
    let s = drive_active(&mut m, now, "foo", g, "HOME", attempt(1));

    let failure = m.step(now, Input::SyncFailure);
    assert_eq!(
        control_state(&failure),
        Some(mxcat_core::ControlPlaneState::SyncGrace {
            deadline: at(120_000)
        })
    );
    assert!(!m.admissions_allowed());

    // New admissions are refused while sync is degraded.
    let blocked = reserve(&mut m, now, "foo", g, "HOME", attempt(2));
    assert_eq!(
        dropped_reason(&blocked),
        Some(DropReason::ControlPlaneBlocked)
    );

    // The existing healthy session survives the bounded grace period.
    m.step(at(119_000), Input::Tick);
    assert_eq!(m.session_phase(&s), Some(AdmissionPhase::Active));

    // After 120 s of grace the session closes.
    let closed = m.step(at(120_000), Input::Tick);
    assert_eq!(
        control_state(&closed),
        Some(mxcat_core::ControlPlaneState::GraceExpired)
    );
    assert_eq!(m.session_phase(&s), None);
    assert_eq!(m.service_used(&svc("foo")), 0);
}

#[test]
fn pending_authorizer_deny_releases_capacity() {
    let d = dev("ANDROID");
    let inner = authorizer_for(std::slice::from_ref(&d));
    let shared = Arc::new(Mutex::new(FakePending::waiting(inner)));
    let mut m = SessionMachine::shared(Arc::clone(&shared));
    let now = at(0);
    let g = listen_now(&mut m, now, "l", "foo", Mode::Exclusive);

    let grant = reserve(&mut m, now, "foo", g, "ANDROID", attempt(1));
    let s = grant_session(&grant);
    m.step(
        now,
        Input::NegotiationComplete {
            session: s.clone(),
            generation: g,
            ok: true,
        },
    );
    m.step(
        now,
        Input::ControlConfirmed {
            session: s.clone(),
            generation: g,
            peer: peer(d),
            dtls_bound: true,
        },
    );
    let hello = m.step(
        now,
        Input::HelloValidated {
            session: s.clone(),
            generation: g,
            method: AuthorizationMethod::DeviceV1,
        },
    );
    let pending = authorize_challenge(&hello).expect("pending authorize");
    assert_eq!(m.session_phase(&s), Some(AdmissionPhase::Authorizing));

    // Deny the pending decision; the slot frees exactly once.
    shared.lock().unwrap().arm_deny(DenialCode::PolicyDenied);
    let denied = m.step(
        now,
        Input::AuthorizerDecision {
            session: s.clone(),
            generation: g,
            challenge_id: pending,
        },
    );
    assert!(has_denied(&denied, DenialCode::PolicyDenied));
    assert_eq!(release_count(&denied), 1);
    assert_eq!(m.session_phase(&s), None);
    assert_eq!(m.service_capacity(&svc("foo")), Some((0, 1)));
}
