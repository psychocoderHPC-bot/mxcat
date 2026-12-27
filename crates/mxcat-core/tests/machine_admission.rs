// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Deterministic admission, authorization, stream and teardown coverage for
//! the T4b1a slice. Lease timing details (T09/T10), sync grace (T18) and
//! discovery/wait/restart (T07/T11) are covered in later slices.

#![forbid(unsafe_code)]

use mxcat_core::{
    Admission, AdmissionState, AuthorizationMethod, AuthorizerDecision, BUSY_RETRY_DELAY,
    ChallengeHandle, ChallengeId, CloseReason, Command, Completion, CompletionPayload, DenialCode,
    DeviceId, DeviceV1Authorizer, DurationMs, Effect, ErrorCode, Event, Generation,
    INITIAL_RECEIVE_CREDIT_BYTES, Input, LeaseState, ListenSpec, ListenerPolicy,
    MAX_STREAMS_PER_SESSION, Mode, RequestId, ServiceName, SessionAuthorizer, SessionId,
    SessionMachine, StopTarget, StreamError, StreamPhase, TargetConnectOutcome, TargetEndpoint,
    Tick, TimerTick, VerifiedPeer, VerifiedSessionContext,
};

fn name(value: &str) -> ServiceName {
    ServiceName::new(value).expect("valid service name")
}

fn device(value: &str) -> DeviceId {
    DeviceId::new(value).expect("valid device id")
}

fn peer(value: &str) -> VerifiedPeer {
    VerifiedPeer::trusted(device(value), format!("fp-{value}")).expect("trusted peer")
}

fn request(seed: u8) -> RequestId {
    RequestId::from_bytes([seed; 16])
}

fn gen_id(value: u64) -> Generation {
    Generation::new(value).expect("nonzero generation")
}

fn tick(milliseconds: u64) -> Tick {
    Tick::from_millis(milliseconds)
}

fn ms(milliseconds: u64) -> DurationMs {
    DurationMs::from_millis(milliseconds)
}

fn listen(service: &str) -> ListenSpec {
    ListenSpec::new(
        name(service),
        TargetEndpoint::parse("127.0.0.1:8080").expect("valid target"),
    )
    .expect("valid listen spec")
}

fn listen_multi(service: &str, max_clients: u16) -> ListenSpec {
    listen(service)
        .with_mode(Mode::multi_with_limit(max_clients).expect("valid multi mode"))
        .expect("valid mode")
}

fn authorizer_for(peers: &[VerifiedPeer]) -> DeviceV1Authorizer {
    let mut policy = ListenerPolicy::device_v1();
    for peer in peers {
        policy.approve_peer(peer.device_id().clone(), peer.key_fingerprint().to_owned());
    }
    DeviceV1Authorizer::new(policy).expect("valid policy")
}

fn listen_service(machine: &mut SessionMachine, spec: ListenSpec) -> Generation {
    let service = spec.name.clone();
    let effects = machine.step(tick(0), Input::Command(Command::Listen(spec)));
    let start = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::StartListener { generation, .. } => Some(*generation),
            _ => None,
        })
        .expect("StartListener effect");
    assert_eq!(
        machine.service(&service).expect("service").generation(),
        start
    );
    start
}

fn reserve_session(
    machine: &mut SessionMachine,
    now: Tick,
    service: &ServiceName,
    generation: Generation,
    request_id: RequestId,
    peer: VerifiedPeer,
) -> (SessionId, Vec<Effect>) {
    let effects = machine.step(
        now,
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id,
            generation,
            peer,
        }),
    );
    let session_id = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::SendGrant { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .expect("SendGrant effect");
    (session_id, effects)
}

fn start_authorization(
    machine: &mut SessionMachine,
    now: Tick,
    session_id: &SessionId,
    generation: Generation,
    peer: VerifiedPeer,
) -> Vec<Effect> {
    let negotiated = machine.step(
        now,
        Input::Event(Event::NegotiationStarted {
            session_id: session_id.clone(),
            generation,
        }),
    );
    assert!(negotiated.is_empty());
    let effects = machine.step(
        now,
        Input::Event(Event::ControlConfirmed {
            session_id: session_id.clone(),
            generation,
            peer,
            method: AuthorizationMethod::DeviceV1,
            dtls_bound: true,
        }),
    );
    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::BeginAuthorization { .. }))
    );
    effects
}

fn context_from_begin(effects: &[Effect]) -> VerifiedSessionContext {
    effects
        .iter()
        .find_map(|effect| match effect {
            Effect::BeginAuthorization {
                session_id,
                generation,
                peer,
                method,
                dtls_bound,
                decision_timeout,
                ..
            } => Some(
                VerifiedSessionContext::new(
                    session_id.clone(),
                    *generation,
                    peer.clone(),
                    *dtls_bound,
                    method.clone(),
                )
                .expect("valid context")
                .with_decision_timeout(*decision_timeout)
                .expect("positive decision timeout"),
            ),
            _ => None,
        })
        .expect("BeginAuthorization effect")
}

fn decide(
    machine: &mut SessionMachine,
    now: Tick,
    session_id: &SessionId,
    generation: Generation,
    challenge_id: Option<ChallengeId>,
    decision: AuthorizerDecision,
) -> Vec<Effect> {
    machine.step(
        now,
        Input::Completion(Completion::new(
            session_id.clone(),
            generation,
            CompletionPayload::AuthorizationDecided {
                challenge_id,
                decision,
            },
        )),
    )
}

fn complete_immediate(
    machine: &mut SessionMachine,
    authorizer: &mut DeviceV1Authorizer,
    now: Tick,
    session_id: &SessionId,
    generation: Generation,
    control_effects: &[Effect],
) -> Vec<Effect> {
    let context = context_from_begin(control_effects);
    let decision = AuthorizerDecision::from_admission(authorizer.begin(context));
    decide(machine, now, session_id, generation, None, decision)
}

fn authorize_session(
    machine: &mut SessionMachine,
    authorizer: &mut DeviceV1Authorizer,
    now: Tick,
    service: &ServiceName,
    generation: Generation,
    request_id: RequestId,
    peer: VerifiedPeer,
) -> (SessionId, Vec<Effect>) {
    let (session_id, _) =
        reserve_session(machine, now, service, generation, request_id, peer.clone());
    let begin = start_authorization(machine, now, &session_id, generation, peer);
    let ready = complete_immediate(machine, authorizer, now, &session_id, generation, &begin);
    (session_id, ready)
}

fn stream_open(
    machine: &mut SessionMachine,
    now: Tick,
    session_id: &SessionId,
    generation: Generation,
    stream_id: u32,
    receive_credit: u32,
) -> Vec<Effect> {
    machine.step(
        now,
        Input::Event(Event::StreamOpen {
            session_id: session_id.clone(),
            generation,
            stream_id,
            receive_credit,
        }),
    )
}

fn target_result(
    machine: &mut SessionMachine,
    now: Tick,
    session_id: &SessionId,
    generation: Generation,
    stream_id: u32,
    outcome: TargetConnectOutcome,
) -> Vec<Effect> {
    machine.step(
        now,
        Input::Completion(Completion::new(
            session_id.clone(),
            generation,
            CompletionPayload::TargetConnectResult { stream_id, outcome },
        )),
    )
}

fn count_release(effects: &[Effect]) -> usize {
    effects
        .iter()
        .filter(|effect| matches!(effect, Effect::ReleaseSlot { .. }))
        .count()
}

fn count_accept(effects: &[Effect]) -> usize {
    effects
        .iter()
        .filter(|effect| matches!(effect, Effect::AcceptStream { .. }))
        .count()
}

fn count_ready(effects: &[Effect]) -> usize {
    effects
        .iter()
        .filter(|effect| matches!(effect, Effect::SendReady { .. }))
        .count()
}

fn ready_before_streams(effects: &[Effect]) -> bool {
    let ready = effects
        .iter()
        .position(|effect| matches!(effect, Effect::SendReady { .. }));
    let enable = effects
        .iter()
        .position(|effect| matches!(effect, Effect::EnableStreams { .. }));
    matches!((ready, enable), (Some(ready), Some(enable)) if ready < enable)
}

fn is_busy(effect: &Effect) -> bool {
    matches!(
        effect,
        Effect::SendBusy {
            retry_after,
            ..
        } if *retry_after == BUSY_RETRY_DELAY
    )
}

#[test]
fn t08_exclusive_idempotent_busy_failure_and_release_once() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    assert_eq!(
        machine.service_state(&service),
        Some(AdmissionState::Available)
    );
    assert_eq!(machine.available_slots(&service), Some(1));

    let peer_a = peer("HOME");
    let peer_b = peer("WORK");
    let request_a = request(1);
    let request_b = request(2);

    let offer = machine.step(
        tick(900),
        Input::Event(Event::Offer {
            service: service.clone(),
            request_id: request_a.clone(),
            generation,
            peer: peer_a.clone(),
        }),
    );
    assert!(matches!(
        offer.as_slice(),
        [Effect::SendOffer {
            port,
            mode: Mode::Exclusive,
            available: true,
            ..
        }] if port.get() == 8080
    ));
    let stale_offer = machine.step(
        tick(901),
        Input::Event(Event::Offer {
            service: service.clone(),
            request_id: request_a.clone(),
            generation: gen_id(2),
            peer: peer_a.clone(),
        }),
    );
    assert!(matches!(
        stale_offer.as_slice(),
        [Effect::Error {
            code: ErrorCode::InvalidSpec,
            ..
        }]
    ));
    let untrusted = VerifiedPeer::from_adapter(
        device("BAD"),
        "fp-bad",
        mxcat_core::model::PeerVerification::Unverified,
        mxcat_core::model::PeerApproval::Approved,
    )
    .expect("valid peer observation");
    let denied_offer = machine.step(
        tick(902),
        Input::Event(Event::Offer {
            service: service.clone(),
            request_id: request_a.clone(),
            generation,
            peer: untrusted,
        }),
    );
    assert!(matches!(
        denied_offer.as_slice(),
        [Effect::Error {
            code: ErrorCode::AuthDenied,
            ..
        }]
    ));

    let (session_a, grant_a) = reserve_session(
        &mut machine,
        tick(1_000),
        &service,
        generation,
        request_a.clone(),
        peer_a.clone(),
    );
    assert!(matches!(
        grant_a.as_slice(),
        [Effect::SendGrant {
            service: granted_service,
            session_id,
            generation: granted_generation,
            authorization_method: AuthorizationMethod::DeviceV1,
            handshake_limit,
            heartbeat,
            lease_timeout,
            ..
        }] if *granted_service == service
            && *session_id == session_a
            && *granted_generation == generation
            && *handshake_limit == ms(30_000)
            && *heartbeat == ms(20_000)
            && *lease_timeout == ms(120_000)
    ));
    assert_eq!(
        machine.admission_state(&session_a),
        Some(AdmissionState::Reserved)
    );
    assert_eq!(
        machine
            .admission(&session_a)
            .expect("admission")
            .handshake_deadline(),
        Some(tick(31_000))
    );
    assert_eq!(machine.available_slots(&service), Some(0));
    assert_eq!(
        machine.service_state(&service),
        Some(AdmissionState::Reserved)
    );
    assert_eq!(count_ready(&grant_a), 0);

    let duplicate = machine.step(
        tick(1_001),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request_a.clone(),
            generation,
            peer: peer_a.clone(),
        }),
    );
    assert!(matches!(
        duplicate.as_slice(),
        [Effect::SendGrant { session_id, .. }] if *session_id == session_a
    ));
    assert_eq!(machine.admissions().len(), 1);

    let conflicting = machine.step(
        tick(1_002),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request_a,
            generation,
            peer: peer_b.clone(),
        }),
    );
    assert!(matches!(
        conflicting.as_slice(),
        [Effect::Error {
            code: ErrorCode::AuthDenied,
            ..
        }]
    ));
    assert_eq!(machine.admissions().len(), 1);

    let busy = machine.step(
        tick(1_003),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request_b.clone(),
            generation,
            peer: peer_b.clone(),
        }),
    );
    assert_eq!(busy.len(), 1);
    assert!(is_busy(&busy[0]));
    assert_eq!(machine.admissions().len(), 1);

    let stale = machine.step(
        tick(1_004),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(3),
            generation: gen_id(2),
            peer: peer_b.clone(),
        }),
    );
    assert!(matches!(
        stale.as_slice(),
        [Effect::Error {
            code: ErrorCode::InvalidSpec,
            ..
        }]
    ));

    let unverified = VerifiedPeer::from_adapter(
        device("BAD"),
        "fp-bad",
        mxcat_core::model::PeerVerification::Unverified,
        mxcat_core::model::PeerApproval::Approved,
    )
    .expect("valid peer observation");
    let denied = machine.step(
        tick(1_005),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(4),
            generation,
            peer: unverified,
        }),
    );
    assert!(matches!(
        denied.as_slice(),
        [Effect::Error {
            code: ErrorCode::AuthDenied,
            ..
        }]
    ));
    assert_eq!(machine.admissions().len(), 1);

    machine.step(
        tick(1_010),
        Input::Event(Event::NegotiationStarted {
            session_id: session_a.clone(),
            generation,
        }),
    );
    assert_eq!(
        machine.admission_state(&session_a),
        Some(AdmissionState::Negotiating)
    );
    let busy_negotiating = machine.step(
        tick(1_010),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request_b.clone(),
            generation,
            peer: peer_b.clone(),
        }),
    );
    assert!(is_busy(&busy_negotiating[0]));
    let failed = machine.step(
        tick(1_011),
        Input::Event(Event::NegotiationFailed {
            session_id: session_a.clone(),
            generation,
        }),
    );
    assert_eq!(count_release(&failed), 1);
    assert!(failed.iter().any(|effect| matches!(
        effect,
        Effect::DisposeTransport { session_id, .. } if *session_id == session_a
    )));
    assert_eq!(count_ready(&failed), 0);
    assert_eq!(
        machine.admission_state(&session_a),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&session_a),
        Some(CloseReason::NegotiationFailed)
    );
    assert_eq!(machine.available_slots(&service), Some(1));
    assert!(machine.admission(&session_a).is_none());

    let duplicate_failure = machine.step(
        tick(1_012),
        Input::Event(Event::NegotiationFailed {
            session_id: session_a.clone(),
            generation,
        }),
    );
    assert!(duplicate_failure.is_empty());
    assert_eq!(count_release(&duplicate_failure), 0);

    let (session_b, grant_b) = reserve_session(
        &mut machine,
        tick(1_020),
        &service,
        generation,
        request_b,
        peer_b,
    );
    assert_ne!(session_a, session_b);
    assert!(matches!(
        grant_b.as_slice(),
        [Effect::SendGrant { session_id, .. }] if *session_id == session_b
    ));
    assert_eq!(machine.available_slots(&service), Some(0));
}

#[test]
fn t08_handshake_deadline_is_thirty_seconds_and_frees_slot() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let (reserved, _) = reserve_session(
        &mut machine,
        tick(1_000),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    assert_eq!(
        machine
            .admission(&reserved)
            .expect("reserved")
            .handshake_deadline(),
        Some(tick(31_000))
    );
    let early = machine.step(tick(30_999), Input::Timer(TimerTick::Tick));
    assert!(early.is_empty());
    assert_eq!(
        machine.admission_state(&reserved),
        Some(AdmissionState::Reserved)
    );

    let expired = machine.step(tick(31_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&expired), 1);
    assert_eq!(
        machine.closed_reason(&reserved),
        Some(CloseReason::HandshakeTimeout)
    );
    assert_eq!(count_ready(&expired), 0);
    assert_eq!(machine.available_slots(&service), Some(1));

    let (negotiating, _) = reserve_session(
        &mut machine,
        tick(40_000),
        &service,
        generation,
        request(2),
        peer_a.clone(),
    );
    machine.step(
        tick(40_001),
        Input::Event(Event::NegotiationStarted {
            session_id: negotiating.clone(),
            generation,
        }),
    );
    let expired = machine.step(tick(70_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&expired), 1);
    assert_eq!(
        machine.closed_reason(&negotiating),
        Some(CloseReason::HandshakeTimeout)
    );
    assert_eq!(machine.available_slots(&service), Some(1));
}

#[test]
fn t12_multi_clients_isolation_capacity_and_speakers() {
    let mut machine = SessionMachine::new();
    let service = name("multi");
    let generation = listen_service(&mut machine, listen_multi("multi", 2));
    let peer_a = peer("HOME");
    let peer_b = peer("WORK");
    let peer_c = peer("TRAVEL");
    let mut authorizer = authorizer_for(&[peer_a.clone(), peer_b.clone(), peer_c.clone()]);

    let (session_a, _) = reserve_session(
        &mut machine,
        tick(100),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    let (session_b, _) = reserve_session(
        &mut machine,
        tick(101),
        &service,
        generation,
        request(2),
        peer_b.clone(),
    );
    assert_ne!(session_a, session_b);
    assert_eq!(machine.admissions().len(), 2);
    let busy = machine.step(
        tick(102),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(3),
            generation,
            peer: peer_c.clone(),
        }),
    );
    assert!(is_busy(&busy[0]));
    assert_eq!(machine.available_slots(&service), Some(0));

    let begin_a = start_authorization(
        &mut machine,
        tick(110),
        &session_a,
        generation,
        peer_a.clone(),
    );
    let ready_a = complete_immediate(
        &mut machine,
        &mut authorizer,
        tick(110),
        &session_a,
        generation,
        &begin_a,
    );
    assert!(ready_before_streams(&ready_a));
    let begin_b = start_authorization(
        &mut machine,
        tick(111),
        &session_b,
        generation,
        peer_b.clone(),
    );
    let ready_b = complete_immediate(
        &mut machine,
        &mut authorizer,
        tick(111),
        &session_b,
        generation,
        &begin_b,
    );
    assert!(ready_before_streams(&ready_b));

    let accept_a = stream_open(&mut machine, tick(120), &session_a, generation, 1, 1024);
    let accept_b = stream_open(&mut machine, tick(121), &session_b, generation, 1, 2048);
    assert!(matches!(
        accept_a.as_slice(),
        [Effect::AcceptStream {
            session_id: accepted_a,
            permit,
            receive_credit: 1024,
            ..
        }] if *accepted_a == session_a && permit.session_id() == &session_a
    ));
    assert!(matches!(
        accept_b.as_slice(),
        [Effect::AcceptStream {
            session_id: accepted_b,
            permit,
            receive_credit: 2048,
            ..
        }] if *accepted_b == session_b && permit.session_id() == &session_b
    ));
    let failed_a = machine.step(
        tick(122),
        Input::Event(Event::StreamFailure {
            session_id: session_a.clone(),
            generation,
            stream_id: 1,
        }),
    );
    assert!(matches!(
        failed_a.as_slice(),
        [Effect::CloseStream { session_id, stream_id: 1, .. }] if *session_id == session_a
    ));
    assert_eq!(
        machine.admission_state(&session_a),
        Some(AdmissionState::Active)
    );
    assert_eq!(
        machine.admission(&session_a).expect("a").lease_state(),
        Some(LeaseState::Active)
    );
    assert_eq!(machine.admission(&session_b).expect("b").stream_count(), 1);

    let closed_b = machine.step(
        tick(130),
        Input::Event(Event::ExplicitClose {
            session_id: session_b.clone(),
            generation,
        }),
    );
    assert_eq!(count_release(&closed_b), 1);
    assert!(closed_b.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id,
            reason: CloseReason::ExplicitClose,
            ..
        } if *session_id == session_b
    )));
    assert_eq!(
        machine.admission_state(&session_a),
        Some(AdmissionState::Active)
    );
    assert_eq!(machine.available_slots(&service), Some(1));
    let (session_c, _) = reserve_session(
        &mut machine,
        tick(140),
        &service,
        generation,
        request(3),
        peer_c,
    );
    assert_eq!(
        machine.admission_state(&session_c),
        Some(AdmissionState::Reserved)
    );
    assert_eq!(machine.available_slots(&service), Some(0));

    let mut bad = listen("bad");
    bad.mode = Mode::Multi { max_clients: 0 };
    let rejected = machine.step(tick(150), Input::Command(Command::Listen(bad)));
    assert!(matches!(
        rejected.as_slice(),
        [Effect::Error {
            code: ErrorCode::InvalidSpec,
            ..
        }]
    ));
    let mut max_ok = listen_multi("maxed", 16);
    max_ok.name = name("maxed");
    let ok = machine.step(tick(151), Input::Command(Command::Listen(max_ok)));
    assert!(matches!(ok.as_slice(), [Effect::StartListener { .. }]));
}

#[test]
fn t19_stream_limits_credit_validation_and_stale_events() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(100),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Active)
    );

    let duplicate_control = machine.step(
        tick(101),
        Input::Event(Event::ControlConfirmed {
            session_id: session_id.clone(),
            generation,
            peer: peer_a.clone(),
            method: AuthorizationMethod::DeviceV1,
            dtls_bound: true,
        }),
    );
    assert!(duplicate_control.is_empty());

    let stale_open = stream_open(&mut machine, tick(102), &session_id, gen_id(2), 1, 1024);
    assert!(matches!(
        stale_open.as_slice(),
        [Effect::RejectStream {
            code: StreamError::Protocol,
            ..
        }]
    ));
    assert_eq!(count_accept(&stale_open), 0);
    let stale_target = target_result(
        &mut machine,
        tick(103),
        &session_id,
        gen_id(2),
        1,
        TargetConnectOutcome::Connected,
    );
    assert!(stale_target.is_empty());
    let stale_decision = decide(
        &mut machine,
        tick(104),
        &session_id,
        gen_id(2),
        None,
        AuthorizerDecision::Denied(DenialCode::StaleSession),
    );
    assert!(stale_decision.is_empty());

    for (credit, expected) in [
        (0, StreamError::Protocol),
        (INITIAL_RECEIVE_CREDIT_BYTES + 1, StreamError::Limit),
        (u32::MAX, StreamError::Limit),
    ] {
        let effects = stream_open(&mut machine, tick(110), &session_id, generation, 1, credit);
        assert!(matches!(
            effects.as_slice(),
            [Effect::RejectStream { code, .. }] if *code == expected
        ));
    }
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .stream_count(),
        0
    );
    let unknown_close = machine.step(
        tick(111),
        Input::Event(Event::StreamClose {
            session_id: session_id.clone(),
            generation,
            stream_id: 99,
        }),
    );
    assert!(unknown_close.is_empty());
    let unknown_failure = machine.step(
        tick(112),
        Input::Event(Event::StreamFailure {
            session_id: session_id.clone(),
            generation,
            stream_id: 99,
        }),
    );
    assert!(unknown_failure.is_empty());

    for stream_id in 1..=MAX_STREAMS_PER_SESSION as u32 {
        let effects = stream_open(
            &mut machine,
            tick(200),
            &session_id,
            generation,
            stream_id,
            1024,
        );
        assert_eq!(count_accept(&effects), 1, "stream {stream_id}");
        assert!(matches!(
            effects.as_slice(),
            [Effect::AcceptStream {
                permit,
                receive_credit: 1024,
                ..
            }]
                if permit.session_id() == &session_id
                    && permit.generation() == generation
        ));
    }
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .stream_count(),
        MAX_STREAMS_PER_SESSION
    );
    let over_limit = stream_open(
        &mut machine,
        tick(201),
        &session_id,
        generation,
        MAX_STREAMS_PER_SESSION as u32 + 1,
        1024,
    );
    assert!(matches!(
        over_limit.as_slice(),
        [Effect::RejectStream {
            code: StreamError::Limit,
            ..
        }]
    ));
    let duplicate_open = stream_open(&mut machine, tick(202), &session_id, generation, 1, 1024);
    assert!(matches!(
        duplicate_open.as_slice(),
        [Effect::RejectStream {
            code: StreamError::Protocol,
            ..
        }]
    ));

    let connected = target_result(
        &mut machine,
        tick(210),
        &session_id,
        generation,
        1,
        TargetConnectOutcome::Connected,
    );
    assert!(matches!(
        connected.as_slice(),
        [Effect::StreamOpenOk {
            stream_id: 1,
            receive_credit: INITIAL_RECEIVE_CREDIT_BYTES,
            ..
        }]
    ));
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .stream(1)
            .expect("stream")
            .phase(),
        StreamPhase::Open
    );
    let duplicate_result = target_result(
        &mut machine,
        tick(211),
        &session_id,
        generation,
        1,
        TargetConnectOutcome::Connected,
    );
    assert!(duplicate_result.is_empty());
    let failed_target = target_result(
        &mut machine,
        tick(212),
        &session_id,
        generation,
        2,
        TargetConnectOutcome::Failed(StreamError::Timeout),
    );
    assert!(matches!(
        failed_target.as_slice(),
        [Effect::RejectStream {
            code: StreamError::Timeout,
            ..
        }]
    ));
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .stream_count(),
        MAX_STREAMS_PER_SESSION - 1
    );
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .lease_state(),
        Some(LeaseState::Active)
    );
    let closed = machine.step(
        tick(213),
        Input::Event(Event::StreamClose {
            session_id: session_id.clone(),
            generation,
            stream_id: 3,
        }),
    );
    assert_eq!(closed.len(), 1);
    assert!(matches!(
        closed.as_slice(),
        [Effect::CloseStream { stream_id: 3, .. }]
    ));
    let duplicate_close = machine.step(
        tick(214),
        Input::Event(Event::StreamClose {
            session_id: session_id.clone(),
            generation,
            stream_id: 3,
        }),
    );
    assert!(duplicate_close.is_empty());
    let reuse = stream_open(&mut machine, tick(215), &session_id, generation, 3, 1024);
    assert!(matches!(
        reuse.as_slice(),
        [Effect::RejectStream {
            code: StreamError::Protocol,
            ..
        }]
    ));
    let fresh = stream_open(&mut machine, tick(216), &session_id, generation, 100, 512);
    assert!(matches!(
        fresh.as_slice(),
        [Effect::AcceptStream {
            stream_id: 100,
            receive_credit: 512,
            ..
        }]
    ));
    let reduced_connected = target_result(
        &mut machine,
        tick(217),
        &session_id,
        generation,
        100,
        TargetConnectOutcome::Connected,
    );
    assert!(matches!(
        reduced_connected.as_slice(),
        [Effect::StreamOpenOk {
            stream_id: 100,
            receive_credit: INITIAL_RECEIVE_CREDIT_BYTES,
            ..
        }]
    ));
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .stream(100)
            .expect("stream")
            .receive_credit(),
        512
    );

    machine
        .admission(&session_id)
        .expect("admission")
        .authorized_session()
        .expect("live capability")
        .invalidate();
    let invalidated = stream_open(&mut machine, tick(220), &session_id, generation, 200, 512);
    assert_eq!(count_accept(&invalidated), 0);
    assert_eq!(count_release(&invalidated), 1);
    assert!(invalidated.iter().any(|effect| matches!(
        effect,
        Effect::RejectStream {
            code: StreamError::Refused,
            ..
        }
    )));
    assert_eq!(
        machine.closed_reason(&session_id),
        Some(CloseReason::AuthorizationDenied)
    );
}

#[test]
fn c05_pending_authorizer_premature_stream_cancel_late_and_stale() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut fake = FakePendingAuthorizer::new(authorizer_for(std::slice::from_ref(&peer_a)));

    let (shop_session, _) = reserve_session(
        &mut machine,
        tick(100),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    let begin = start_authorization(
        &mut machine,
        tick(100),
        &shop_session,
        generation,
        peer_a.clone(),
    );
    let context = context_from_begin(&begin);
    let handle = match fake.begin(context) {
        Admission::Pending(handle) => handle,
        other => panic!("expected pending admission, got {other:?}"),
    };
    assert_eq!(handle.deadline(), ms(30_000));
    let pending = decide(
        &mut machine,
        tick(100),
        &shop_session,
        generation,
        None,
        AuthorizerDecision::Pending(handle.clone()),
    );
    assert!(pending.is_empty());
    assert_eq!(
        machine.admission_state(&shop_session),
        Some(AdmissionState::Authorizing)
    );
    assert_eq!(
        machine
            .admission(&shop_session)
            .expect("admission")
            .challenge(),
        Some(&handle)
    );

    let premature = stream_open(&mut machine, tick(110), &shop_session, generation, 1, 1024);
    assert_eq!(count_accept(&premature), 0);
    assert_eq!(count_ready(&premature), 0);
    assert!(premature.iter().any(|effect| matches!(
        effect,
        Effect::RejectStream {
            code: StreamError::Protocol,
            ..
        }
    )));
    assert!(premature.iter().any(|effect| matches!(
        effect,
        Effect::CancelAuthorization { session_id, .. } if *session_id == shop_session
    )));
    assert_eq!(count_release(&premature), 1);
    assert_eq!(
        machine.admission_state(&shop_session),
        Some(AdmissionState::Closed)
    );
    fake.cancel(shop_session.clone());
    let late = fake.complete(&handle, ms(200));
    let late_decision = AuthorizerDecision::from_admission(late);
    let dropped = decide(
        &mut machine,
        tick(120),
        &shop_session,
        generation,
        Some(handle.challenge_id().clone()),
        late_decision,
    );
    assert!(dropped.is_empty());
    assert_eq!(count_ready(&dropped), 0);
    assert_eq!(machine.available_slots(&service), Some(1));

    let (cancel_session, _) = reserve_session(
        &mut machine,
        tick(200),
        &service,
        generation,
        request(2),
        peer_a.clone(),
    );
    let begin = start_authorization(
        &mut machine,
        tick(200),
        &cancel_session,
        generation,
        peer_a.clone(),
    );
    let context = context_from_begin(&begin);
    let cancel_handle = match fake.begin(context) {
        Admission::Pending(handle) => handle,
        other => panic!("expected pending admission, got {other:?}"),
    };
    decide(
        &mut machine,
        tick(200),
        &cancel_session,
        generation,
        None,
        AuthorizerDecision::Pending(cancel_handle.clone()),
    );
    let cancelled = machine.step(
        tick(210),
        Input::Event(Event::Cancel {
            session_id: cancel_session.clone(),
            generation,
        }),
    );
    assert_eq!(count_release(&cancelled), 1);
    assert!(
        cancelled
            .iter()
            .any(|effect| matches!(effect, Effect::CancelAuthorization { .. }))
    );
    fake.cancel(cancel_session.clone());
    let late = fake.complete(&cancel_handle, ms(300));
    assert!(matches!(late, Admission::Denied(DenialCode::StaleSession)));
    let dropped = decide(
        &mut machine,
        tick(220),
        &cancel_session,
        generation,
        Some(cancel_handle.challenge_id().clone()),
        AuthorizerDecision::from_admission(late),
    );
    assert!(dropped.is_empty());
    assert_eq!(machine.available_slots(&service), Some(1));

    let (stale_old, _) = reserve_session(
        &mut machine,
        tick(300),
        &service,
        generation,
        request(3),
        peer_a.clone(),
    );
    let begin = start_authorization(
        &mut machine,
        tick(300),
        &stale_old,
        generation,
        peer_a.clone(),
    );
    let old_handle = match fake.begin(context_from_begin(&begin)) {
        Admission::Pending(handle) => handle,
        other => panic!("expected pending admission, got {other:?}"),
    };
    decide(
        &mut machine,
        tick(300),
        &stale_old,
        generation,
        None,
        AuthorizerDecision::Pending(old_handle.clone()),
    );
    let closed_old = machine.step(
        tick(301),
        Input::Event(Event::ExplicitClose {
            session_id: stale_old.clone(),
            generation,
        }),
    );
    assert_eq!(count_release(&closed_old), 1);
    fake.cancel(stale_old.clone());

    let (new_session, _) = reserve_session(
        &mut machine,
        tick(310),
        &service,
        generation,
        request(4),
        peer_a.clone(),
    );
    let begin = start_authorization(
        &mut machine,
        tick(310),
        &new_session,
        generation,
        peer_a.clone(),
    );
    let new_handle = match fake.begin(context_from_begin(&begin)) {
        Admission::Pending(handle) => handle,
        other => panic!("expected pending admission, got {other:?}"),
    };
    decide(
        &mut machine,
        tick(310),
        &new_session,
        generation,
        None,
        AuthorizerDecision::Pending(new_handle.clone()),
    );
    let stale_attempt = fake.complete(&old_handle, ms(400));
    let stale_dropped = decide(
        &mut machine,
        tick(320),
        &new_session,
        generation,
        Some(old_handle.challenge_id().clone()),
        AuthorizerDecision::from_admission(stale_attempt),
    );
    assert!(stale_dropped.is_empty());
    let stale_tagged = decide(
        &mut machine,
        tick(321),
        &stale_old,
        generation,
        Some(old_handle.challenge_id().clone()),
        AuthorizerDecision::Denied(DenialCode::StaleSession),
    );
    assert!(stale_tagged.is_empty());
    assert_eq!(
        machine.admission_state(&new_session),
        Some(AdmissionState::Authorizing)
    );
    assert_eq!(count_ready(&stale_dropped), 0);

    let granted = fake.complete(&new_handle, ms(500));
    assert!(matches!(granted, Admission::Granted(_)));
    let ready = decide(
        &mut machine,
        tick(330),
        &new_session,
        generation,
        Some(new_handle.challenge_id().clone()),
        AuthorizerDecision::from_admission(granted),
    );
    assert!(ready_before_streams(&ready));
    assert_eq!(
        machine.admission_state(&new_session),
        Some(AdmissionState::Active)
    );
    assert_eq!(machine.available_slots(&service), Some(0));
    let closed_new = machine.step(
        tick(350),
        Input::Event(Event::ExplicitClose {
            session_id: new_session,
            generation,
        }),
    );
    assert_eq!(count_release(&closed_new), 1);
    assert_eq!(machine.available_slots(&service), Some(1));

    let (expire_session, _) = reserve_session(
        &mut machine,
        tick(400),
        &service,
        generation,
        request(5),
        peer_a.clone(),
    );
    let begin = start_authorization(
        &mut machine,
        tick(400),
        &expire_session,
        generation,
        peer_a.clone(),
    );
    let short_context = context_from_begin(&begin)
        .with_decision_timeout(ms(5_000))
        .expect("positive timeout");
    let expire_handle = match fake.begin(short_context) {
        Admission::Pending(handle) => handle,
        other => panic!("expected pending admission, got {other:?}"),
    };
    assert_eq!(expire_handle.deadline(), ms(5_000));
    decide(
        &mut machine,
        tick(400),
        &expire_session,
        generation,
        None,
        AuthorizerDecision::Pending(expire_handle.clone()),
    );
    let not_yet = machine.step(tick(4_999), Input::Timer(TimerTick::Tick));
    assert!(not_yet.is_empty());
    let expired = machine.step(tick(5_400), Input::Timer(TimerTick::Tick));
    assert!(expired.iter().any(|effect| matches!(
        effect,
        Effect::CancelAuthorization { session_id, .. } if *session_id == expire_session
    )));
    assert_eq!(count_release(&expired), 1);
    assert_eq!(
        machine.closed_reason(&expire_session),
        Some(CloseReason::AuthorizationTimeout)
    );
    assert_eq!(count_ready(&expired), 0);

    let (late_session, _) = reserve_session(
        &mut machine,
        tick(600),
        &service,
        generation,
        request(6),
        peer_a.clone(),
    );
    let begin = start_authorization(&mut machine, tick(600), &late_session, generation, peer_a);
    let late_context = context_from_begin(&begin)
        .with_decision_timeout(ms(5_000))
        .expect("positive timeout");
    let late_handle = match fake.begin(late_context) {
        Admission::Pending(handle) => handle,
        other => panic!("expected pending admission, got {other:?}"),
    };
    decide(
        &mut machine,
        tick(600),
        &late_session,
        generation,
        None,
        AuthorizerDecision::Pending(late_handle.clone()),
    );
    let late_grant = fake.complete(&late_handle, ms(1_000));
    let late_capability = match &late_grant {
        Admission::Granted(capability) => capability.clone(),
        other => panic!("expected late grant, got {other:?}"),
    };
    assert!(late_capability.is_live());
    let late_success = decide(
        &mut machine,
        tick(6_000),
        &late_session,
        generation,
        Some(late_handle.challenge_id().clone()),
        AuthorizerDecision::from_admission(late_grant),
    );
    assert_eq!(count_ready(&late_success), 0);
    assert!(late_success.iter().any(|effect| matches!(
        effect,
        Effect::CancelAuthorization { session_id, .. } if *session_id == late_session
    )));
    assert_eq!(count_release(&late_success), 1);
    assert_eq!(
        machine.closed_reason(&late_session),
        Some(CloseReason::AuthorizationTimeout)
    );
    assert_eq!(machine.available_slots(&service), Some(1));
    assert!(!late_capability.is_live());
    assert!(
        late_capability
            .permit_stream(&late_session, generation)
            .is_err()
    );
}

#[test]
fn c06_device_only_success_unknown_method_future_daemon_and_no_totp() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen_multi("svc", 4));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, ready) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(100),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    assert_eq!(count_ready(&ready), 1);
    assert!(ready_before_streams(&ready));
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Active)
    );
    let admission = machine.admission(&session_id).expect("admission");
    assert!(admission.is_authorized());
    assert!(admission.authorized_session().is_some());
    assert_eq!(admission.lease_state(), Some(LeaseState::Active));
    assert_eq!(admission.method(), Some(&AuthorizationMethod::DeviceV1));
    assert!(admission.dtls_bound());
    assert!(machine.session(&session_id).is_some());

    for value in ["2fa", "--2fa", "--2fa-stdin"] {
        let error = AuthorizationMethod::parse(value).expect_err("reserved TOTP flag");
        assert_eq!(error.code(), ErrorCode::AuthUnsupported);
    }
    assert_eq!(
        AuthorizationMethod::parse("totp-v1").expect("totp contract method"),
        AuthorizationMethod::TotpV1
    );
    assert!(mxcat_core::auth::is_reserved_totp_identifier("totp-v1"));
    assert!(
        mxcat_core::auth::reject_reserved_auth_flag("--2fa-stdin")
            .expect_err("reserved flag")
            .code()
            == ErrorCode::AuthUnsupported
    );

    for (index, method) in [
        AuthorizationMethod::Unsupported("device-v2".to_owned()),
        AuthorizationMethod::Unsupported("totp-v1".to_owned()),
    ]
    .into_iter()
    .enumerate()
    {
        let request_id = request(10 + index as u8);
        let (bad_session, _) = reserve_session(
            &mut machine,
            tick(200 + index as u64),
            &service,
            generation,
            request_id,
            peer_a.clone(),
        );
        machine.step(
            tick(200 + index as u64),
            Input::Event(Event::NegotiationStarted {
                session_id: bad_session.clone(),
                generation,
            }),
        );
        let effects = machine.step(
            tick(200 + index as u64),
            Input::Event(Event::ControlConfirmed {
                session_id: bad_session.clone(),
                generation,
                peer: peer_a.clone(),
                method,
                dtls_bound: true,
            }),
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::Error {
                code: ErrorCode::AuthUnsupported,
                ..
            }
        )));
        assert!(!effects.iter().any(|effect| matches!(
            effect,
            Effect::BeginAuthorization { .. } | Effect::SendReady { .. }
        )));
        assert_eq!(count_release(&effects), 1);
        assert_eq!(
            machine.admission_state(&bad_session),
            Some(AdmissionState::Closed)
        );
    }
    assert_eq!(machine.available_slots(&service), Some(3));
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Active)
    );

    let (dtls_session, _) = reserve_session(
        &mut machine,
        tick(300),
        &service,
        generation,
        request(20),
        peer_a.clone(),
    );
    machine.step(
        tick(300),
        Input::Event(Event::NegotiationStarted {
            session_id: dtls_session.clone(),
            generation,
        }),
    );
    let unbound = machine.step(
        tick(300),
        Input::Event(Event::ControlConfirmed {
            session_id: dtls_session.clone(),
            generation,
            peer: peer_a,
            method: AuthorizationMethod::DeviceV1,
            dtls_bound: false,
        }),
    );
    assert!(unbound.iter().any(|effect| matches!(
        effect,
        Effect::Error {
            code: ErrorCode::AuthDenied,
            ..
        }
    )));
    assert_eq!(count_ready(&unbound), 0);
    assert_eq!(count_release(&unbound), 1);
    assert_eq!(
        machine.admission_state(&dtls_session),
        Some(AdmissionState::Closed)
    );
}

#[test]
fn ready_after_authorization_and_stream_failure_leaves_lease() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = reserve_session(
        &mut machine,
        tick(100),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    let begin = start_authorization(
        &mut machine,
        tick(100),
        &session_id,
        generation,
        peer_a.clone(),
    );
    assert_eq!(count_ready(&begin), 0);
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Authorizing)
    );
    let context = context_from_begin(&begin);
    let decision = AuthorizerDecision::from_admission(authorizer.begin(context));
    let ready = decide(
        &mut machine,
        tick(110),
        &session_id,
        generation,
        None,
        decision,
    );
    assert!(ready_before_streams(&ready));
    assert_eq!(count_ready(&ready), 1);
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Active)
    );
    let heartbeat = machine.step(
        tick(115),
        Input::Event(Event::Heartbeat {
            session_id: session_id.clone(),
            generation,
        }),
    );
    assert!(heartbeat.is_empty());
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .last_activity(),
        tick(115)
    );
    assert_eq!(
        machine
            .session(&session_id)
            .expect("session")
            .last_activity(),
        tick(115)
    );
    let stale_heartbeat = machine.step(
        tick(116),
        Input::Event(Event::Heartbeat {
            session_id: session_id.clone(),
            generation: gen_id(2),
        }),
    );
    assert!(stale_heartbeat.is_empty());
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .last_activity(),
        tick(115)
    );

    let accepted = stream_open(&mut machine, tick(120), &session_id, generation, 7, 4096);
    assert!(matches!(
        accepted.as_slice(),
        [Effect::AcceptStream { stream_id: 7, .. }]
    ));
    let open_ok = target_result(
        &mut machine,
        tick(121),
        &session_id,
        generation,
        7,
        TargetConnectOutcome::Connected,
    );
    assert!(matches!(
        open_ok.as_slice(),
        [Effect::StreamOpenOk { stream_id: 7, .. }]
    ));
    let failure = machine.step(
        tick(122),
        Input::Event(Event::StreamFailure {
            session_id: session_id.clone(),
            generation,
            stream_id: 7,
        }),
    );
    assert!(matches!(
        failure.as_slice(),
        [Effect::CloseStream { stream_id: 7, .. }]
    ));
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Active)
    );
    let admission = machine.admission(&session_id).expect("admission");
    assert_eq!(admission.lease_state(), Some(LeaseState::Active));
    assert!(admission.is_authorized());
    assert_eq!(admission.stream_count(), 0);
    assert_eq!(machine.available_slots(&service), Some(0));
    assert!(machine.session(&session_id).is_some());
}

#[test]
fn revoke_stop_terminal_and_lease_deadline_teardown_and_capacity_once() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen_multi("svc", 2));
    let peer_a = peer("HOME");
    let peer_b = peer("WORK");
    let mut authorizer = authorizer_for(&[peer_a.clone(), peer_b.clone()]);
    let (session_a, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(100),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    let _ = stream_open(&mut machine, tick(101), &session_a, generation, 1, 1024);
    let _ = stream_open(&mut machine, tick(102), &session_a, generation, 2, 1024);
    let (session_b, _) = reserve_session(
        &mut machine,
        tick(103),
        &service,
        generation,
        request(2),
        peer_b.clone(),
    );

    let revoked = machine.step(tick(110), Input::Command(Command::Revoke(device("HOME"))));
    assert!(revoked.iter().any(|effect| matches!(
        effect,
        Effect::TeardownPeer { session_id, .. } if *session_id == session_a
    )));
    assert_eq!(
        revoked
            .iter()
            .filter(|effect| matches!(
                effect,
                Effect::CloseStream { session_id, .. } if *session_id == session_a
            ))
            .count(),
        2
    );
    assert!(revoked.iter().any(|effect| matches!(
        effect,
        Effect::DisposeTransport { session_id, .. } if *session_id == session_a
    )));
    assert_eq!(count_release(&revoked), 1);
    assert_eq!(
        machine.admission_state(&session_a),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&session_a),
        Some(CloseReason::PeerRevoked)
    );
    assert_eq!(
        machine.admission_state(&session_b),
        Some(AdmissionState::Reserved)
    );
    let repeated = machine.step(tick(111), Input::Command(Command::Revoke(device("HOME"))));
    assert!(repeated.is_empty());
    assert_eq!(count_release(&repeated), 0);
    assert_eq!(machine.available_slots(&service), Some(1));

    let stopped = machine.step(
        tick(120),
        Input::Command(Command::Stop(StopTarget::Name(service.clone()))),
    );
    assert!(
        stopped
            .iter()
            .any(|effect| matches!(effect, Effect::StopListener { .. }))
    );
    assert_eq!(count_release(&stopped), 1);
    assert_eq!(
        machine.admission_state(&session_b),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&session_b),
        Some(CloseReason::ServiceStopped)
    );
    assert!(machine.service(&service).is_none());

    let generation = listen_service(&mut machine, listen_multi("svc", 2));
    let (active, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(200),
        &service,
        generation,
        request(3),
        peer_a.clone(),
    );
    let _ = stream_open(&mut machine, tick(201), &active, generation, 1, 1024);
    let terminal = machine.step(
        tick(210),
        Input::Event(Event::TerminalFailure {
            session_id: active.clone(),
            generation,
        }),
    );
    assert_eq!(count_release(&terminal), 1);
    assert!(terminal.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id,
            reason: CloseReason::TerminalFailure,
            ..
        } if *session_id == active
    )));
    assert!(terminal.iter().any(|effect| matches!(
        effect,
        Effect::CloseStream { session_id, .. } if *session_id == active
    )));
    assert_eq!(
        machine.admission_state(&active),
        Some(AdmissionState::Closed)
    );

    let (leased, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(1_000),
        &service,
        generation,
        request(4),
        peer_b.clone(),
    );
    let before_deadline = machine.step(tick(120_999), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&before_deadline), 0);
    assert!(
        before_deadline
            .iter()
            .all(|effect| matches!(effect, Effect::SendPing { .. }))
    );
    assert_eq!(
        machine.admission_state(&leased),
        Some(AdmissionState::Active)
    );
    let expired = machine.step(tick(121_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&expired), 1);
    assert!(expired.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id,
            reason: CloseReason::LeaseExpired,
            ..
        } if *session_id == leased
    )));
    assert_eq!(
        machine.admission_state(&leased),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&leased),
        Some(CloseReason::LeaseExpired)
    );

    let (explicit, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(2_000),
        &service,
        generation,
        request(5),
        peer_a.clone(),
    );
    let closed = machine.step(
        tick(2_010),
        Input::Event(Event::ExplicitClose {
            session_id: explicit.clone(),
            generation,
        }),
    );
    assert_eq!(count_release(&closed), 1);
    let again = machine.step(
        tick(2_011),
        Input::Event(Event::ExplicitClose {
            session_id: explicit.clone(),
            generation,
        }),
    );
    assert!(again.is_empty());
    assert_eq!(count_release(&again), 0);
    let stale_completion = machine.step(
        tick(2_012),
        Input::Completion(Completion::new(
            explicit.clone(),
            generation,
            CompletionPayload::SessionActivity,
        )),
    );
    assert!(stale_completion.is_empty());
    assert_eq!(
        machine.admission_state(&explicit),
        Some(AdmissionState::Closed)
    );
}

#[test]
fn multi_listener_speakers_are_independent() {
    let mut machine = SessionMachine::new();
    let alpha = name("alpha");
    let beta = name("beta");
    let alpha_gen = listen_service(&mut machine, listen("alpha"));
    let beta_gen = listen_service(&mut machine, listen("beta"));
    let peer_a = peer("HOME");
    let peer_b = peer("WORK");
    let mut authorizer = authorizer_for(&[peer_a.clone(), peer_b.clone()]);
    let (alpha_session, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(100),
        &alpha,
        alpha_gen,
        request(1),
        peer_a.clone(),
    );
    let (beta_session, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(100),
        &beta,
        beta_gen,
        request(2),
        peer_b.clone(),
    );
    assert_eq!(
        count_accept(&stream_open(
            &mut machine,
            tick(101),
            &alpha_session,
            alpha_gen,
            1,
            1024,
        )),
        1
    );
    assert_eq!(
        count_accept(&stream_open(
            &mut machine,
            tick(101),
            &beta_session,
            beta_gen,
            1,
            2048,
        )),
        1
    );

    let stop_alpha = machine.step(
        tick(110),
        Input::Command(Command::Stop(StopTarget::Name(alpha.clone()))),
    );
    assert_eq!(count_release(&stop_alpha), 1);
    assert_eq!(
        machine.admission_state(&alpha_session),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.admission_state(&beta_session),
        Some(AdmissionState::Active)
    );
    assert_eq!(
        machine
            .admission(&beta_session)
            .expect("beta admission")
            .stream_count(),
        1
    );
    assert_eq!(
        machine
            .admission(&beta_session)
            .expect("beta admission")
            .lease_state(),
        Some(LeaseState::Active)
    );
    assert_eq!(machine.available_slots(&beta), Some(0));

    let revoke_beta = machine.step(tick(120), Input::Command(Command::Revoke(device("WORK"))));
    assert_eq!(count_release(&revoke_beta), 1);
    assert_eq!(
        machine.admission_state(&beta_session),
        Some(AdmissionState::Closed)
    );
    assert!(machine.admissions().is_empty());
}

struct PendingEntry {
    handle: ChallengeHandle,
    context: VerifiedSessionContext,
}

struct FakePendingAuthorizer {
    inner: DeviceV1Authorizer,
    pending: Option<PendingEntry>,
    next_challenge: u8,
}

impl FakePendingAuthorizer {
    fn new(inner: DeviceV1Authorizer) -> Self {
        Self {
            inner,
            pending: None,
            next_challenge: 0,
        }
    }

    fn complete(&mut self, handle: &ChallengeHandle, elapsed: DurationMs) -> Admission {
        let Some(pending) = self.pending.as_ref() else {
            return Admission::Denied(DenialCode::StaleSession);
        };
        if pending.handle.session_id() != handle.session_id()
            || pending.handle.generation() != handle.generation()
            || pending.handle.challenge_id() != handle.challenge_id()
        {
            return Admission::Denied(DenialCode::ChallengeMismatch);
        }
        if handle.is_expired(elapsed) {
            self.pending = None;
            return Admission::Denied(DenialCode::ChallengeExpired);
        }
        let Some(pending) = self.pending.take() else {
            return Admission::Denied(DenialCode::StaleSession);
        };
        self.inner.begin(pending.context)
    }
}

impl SessionAuthorizer for FakePendingAuthorizer {
    fn begin(&mut self, context: VerifiedSessionContext) -> Admission {
        self.next_challenge = self.next_challenge.wrapping_add(1);
        let challenge_id = ChallengeId::from_bytes([
            0x44,
            self.next_challenge,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]);
        let handle = ChallengeHandle::new(
            challenge_id,
            context.session_id().clone(),
            context.generation(),
            context.decision_timeout(),
        )
        .expect("valid challenge");
        self.pending = Some(PendingEntry {
            handle: handle.clone(),
            context,
        });
        Admission::Pending(handle)
    }

    fn cancel(&mut self, session_id: SessionId) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| *pending.handle.session_id() == session_id)
        {
            self.pending = None;
        }
        self.inner.cancel(session_id);
    }
}

#[test]
fn rejected_grant_due_to_control_plane_gate_invalidates_capability() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = reserve_session(
        &mut machine,
        tick(100),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    let begin = start_authorization(&mut machine, tick(100), &session_id, generation, peer_a);
    let context = context_from_begin(&begin);
    let decision = AuthorizerDecision::from_admission(authorizer.begin(context));
    let capability = match &decision {
        AuthorizerDecision::Granted(capability) => capability.clone(),
        _ => panic!("expected immediate grant"),
    };
    assert_eq!(authorizer.live_session_count(), 1);

    let failed = machine.step(tick(100), Input::Event(Event::SyncFailed));
    assert!(failed.is_empty());
    assert!(!machine.admissions_allowed());

    let effects = decide(
        &mut machine,
        tick(100),
        &session_id,
        generation,
        None,
        decision,
    );
    assert_eq!(count_release(&effects), 1);
    assert!(effects.iter().any(|effect| matches!(
        effect,
        Effect::Error {
            code: ErrorCode::TrustRequired,
            ..
        }
    )));
    assert!(!capability.is_live());
    assert!(capability.permit_stream(&session_id, generation).is_err());
    assert_eq!(authorizer.live_session_count(), 0);
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Closed)
    );
    assert_eq!(machine.available_slots(&service), Some(1));
}

#[test]
fn duplicate_grant_on_active_admission_preserves_live_capability() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = reserve_session(
        &mut machine,
        tick(100),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    let begin = start_authorization(
        &mut machine,
        tick(100),
        &session_id,
        generation,
        peer_a.clone(),
    );
    let context = context_from_begin(&begin);
    let decision = AuthorizerDecision::from_admission(authorizer.begin(context.clone()));
    let stored = match &decision {
        AuthorizerDecision::Granted(capability) => capability.clone(),
        _ => panic!("expected immediate grant"),
    };
    let ready = decide(
        &mut machine,
        tick(100),
        &session_id,
        generation,
        None,
        decision.clone(),
    );
    assert!(ready_before_streams(&ready));
    assert!(stored.is_live());
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Active)
    );

    let duplicate = decide(
        &mut machine,
        tick(110),
        &session_id,
        generation,
        None,
        decision,
    );
    assert!(duplicate.is_empty());
    assert!(stored.is_live());
    let admission = machine.admission(&session_id).expect("admission");
    assert!(admission.is_authorized());
    assert_eq!(admission.lease_state(), Some(LeaseState::Active));
    assert!(stored.permit_stream(&session_id, generation).is_ok());
    let opened = stream_open(&mut machine, tick(111), &session_id, generation, 1, 1024);
    assert!(matches!(
        opened.as_slice(),
        [Effect::AcceptStream { stream_id: 1, .. }]
    ));

    let mut duplicate_authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let orphan_decision = AuthorizerDecision::from_admission(duplicate_authorizer.begin(context));
    let orphan = match &orphan_decision {
        AuthorizerDecision::Granted(capability) => capability.clone(),
        _ => panic!("expected orphan grant"),
    };
    assert!(orphan.is_live());
    let orphaned = decide(
        &mut machine,
        tick(112),
        &session_id,
        generation,
        None,
        orphan_decision,
    );
    assert!(orphaned.is_empty());
    assert!(!orphan.is_live());
    assert!(stored.is_live());
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Active)
    );
    assert!(
        machine
            .admission(&session_id)
            .expect("admission")
            .is_authorized()
    );
}

#[test]
fn stream_close_and_failure_require_live_authorization() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen_multi("svc", 2));
    let peer_a = peer("HOME");
    let peer_b = peer("WORK");
    let mut authorizer = authorizer_for(&[peer_a.clone(), peer_b.clone()]);
    let (close_session, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(100),
        &service,
        generation,
        request(1),
        peer_a,
    );
    let (failure_session, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(100),
        &service,
        generation,
        request(2),
        peer_b,
    );
    for session_id in [&close_session, &failure_session] {
        let opened = stream_open(&mut machine, tick(101), session_id, generation, 1, 1024);
        assert!(matches!(
            opened.as_slice(),
            [Effect::AcceptStream { stream_id: 1, .. }]
        ));
    }

    machine
        .admission(&close_session)
        .expect("admission")
        .authorized_session()
        .expect("live capability")
        .invalidate();
    let closed = machine.step(
        tick(120),
        Input::Event(Event::StreamClose {
            session_id: close_session.clone(),
            generation,
            stream_id: 1,
        }),
    );
    assert_eq!(count_release(&closed), 1);
    assert!(closed.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id,
            reason: CloseReason::AuthorizationDenied,
            ..
        } if *session_id == close_session
    )));
    assert_eq!(
        machine.closed_reason(&close_session),
        Some(CloseReason::AuthorizationDenied)
    );

    machine
        .admission(&failure_session)
        .expect("admission")
        .authorized_session()
        .expect("live capability")
        .invalidate();
    let failed = machine.step(
        tick(121),
        Input::Event(Event::StreamFailure {
            session_id: failure_session.clone(),
            generation,
            stream_id: 1,
        }),
    );
    assert_eq!(count_release(&failed), 1);
    assert!(failed.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id,
            reason: CloseReason::AuthorizationDenied,
            ..
        } if *session_id == failure_session
    )));
    assert_eq!(
        machine.closed_reason(&failure_session),
        Some(CloseReason::AuthorizationDenied)
    );
}

#[test]
fn expired_duplicate_reservation_is_closed_and_not_regranted() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");

    let (reserved, _) = reserve_session(
        &mut machine,
        tick(1_000),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    let duplicate = machine.step(
        tick(30_999),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(1),
            generation,
            peer: peer_a.clone(),
        }),
    );
    assert!(matches!(
        duplicate.as_slice(),
        [Effect::SendGrant { session_id, .. }] if *session_id == reserved
    ));

    let expired = machine.step(
        tick(31_000),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(1),
            generation,
            peer: peer_a.clone(),
        }),
    );
    assert!(
        !expired
            .iter()
            .any(|effect| matches!(effect, Effect::SendGrant { .. }))
    );
    assert_eq!(count_release(&expired), 1);
    assert_eq!(
        machine.admission_state(&reserved),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&reserved),
        Some(CloseReason::HandshakeTimeout)
    );
    assert_eq!(machine.available_slots(&service), Some(1));

    let (authorizing, _) = reserve_session(
        &mut machine,
        tick(32_000),
        &service,
        generation,
        request(2),
        peer_a.clone(),
    );
    start_authorization(
        &mut machine,
        tick(32_000),
        &authorizing,
        generation,
        peer_a.clone(),
    );
    let expired_auth = machine.step(
        tick(62_000),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(2),
            generation,
            peer: peer_a,
        }),
    );
    assert!(
        !expired_auth
            .iter()
            .any(|effect| matches!(effect, Effect::SendGrant { .. }))
    );
    assert_eq!(count_release(&expired_auth), 1);
    assert_eq!(
        machine.admission_state(&authorizing),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&authorizing),
        Some(CloseReason::AuthorizationTimeout)
    );
    assert_eq!(machine.available_slots(&service), Some(1));
}

#[test]
fn expired_active_duplicate_and_new_reservation_enforce_lease_once() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(0),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );

    let old = machine.step(
        tick(120_000),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(1),
            generation,
            peer: peer_a.clone(),
        }),
    );
    assert_eq!(count_release(&old), 1);
    assert_eq!(
        old.iter()
            .filter(|effect| matches!(
                effect,
                Effect::CloseSession {
                    session_id: closed,
                    reason: CloseReason::LeaseExpired,
                    ..
                } if *closed == session_id
            ))
            .count(),
        1
    );
    assert!(
        !old.iter()
            .any(|effect| matches!(effect, Effect::SendGrant { .. }))
    );
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&session_id),
        Some(CloseReason::LeaseExpired)
    );
    assert_eq!(machine.available_slots(&service), Some(1));

    let new = machine.step(
        tick(120_000),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(2),
            generation,
            peer: peer_a,
        }),
    );
    assert_eq!(count_release(&new), 0);
    assert!(!new.iter().any(is_busy));
    assert!(
        new.iter()
            .any(|effect| matches!(effect, Effect::SendGrant { .. }))
    );
    assert_eq!(machine.available_slots(&service), Some(0));
}

#[test]
fn control_plane_grace_expired_duplicate_reservation_is_rejected() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(0),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    let failed = machine.step(tick(0), Input::Event(Event::SyncFailed));
    assert!(failed.is_empty());

    let duplicate = machine.step(
        tick(120_000),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(1),
            generation,
            peer: peer_a,
        }),
    );
    assert!(
        !duplicate
            .iter()
            .any(|effect| matches!(effect, Effect::SendGrant { .. }))
    );
    assert!(duplicate.iter().any(is_busy));
    assert_eq!(count_release(&duplicate), 1);
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&session_id),
        Some(CloseReason::ControlGraceExpired)
    );
    assert_eq!(machine.available_slots(&service), Some(1));
}

#[test]
fn late_pending_decision_does_not_extend_authorization_deadline() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let (session_id, _) = reserve_session(
        &mut machine,
        tick(0),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    start_authorization(&mut machine, tick(0), &session_id, generation, peer_a);
    let handle = ChallengeHandle::new(
        ChallengeId::from_bytes([0x77; 16]),
        session_id.clone(),
        generation,
        ms(30_000),
    )
    .expect("challenge handle");
    let pending = decide(
        &mut machine,
        tick(20_000),
        &session_id,
        generation,
        None,
        AuthorizerDecision::Pending(handle),
    );
    assert!(pending.is_empty());
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .authorizing_deadline(),
        Some(tick(30_000))
    );

    let at_deadline = machine.step(tick(30_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&at_deadline), 1);
    assert!(at_deadline.iter().any(|effect| matches!(
        effect,
        Effect::CancelAuthorization { session_id: cancelled, .. }
            if *cancelled == session_id
    )));
    assert_eq!(
        machine.closed_reason(&session_id),
        Some(CloseReason::AuthorizationTimeout)
    );
}

#[test]
fn duplicate_grant_completion_preserves_active_session_capability() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, ready) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(100),
        &service,
        generation,
        request(1),
        peer_a,
    );
    assert!(ready_before_streams(&ready));
    let capability = machine
        .admission(&session_id)
        .expect("active admission")
        .authorized_session()
        .expect("active capability")
        .clone();
    assert!(capability.is_live());

    let duplicate = decide(
        &mut machine,
        tick(101),
        &session_id,
        generation,
        None,
        AuthorizerDecision::Granted(capability.clone()),
    );
    assert!(duplicate.is_empty());
    assert!(capability.is_live());
    let stale_tag = decide(
        &mut machine,
        tick(102),
        &session_id,
        gen_id(generation.get() + 1),
        None,
        AuthorizerDecision::Granted(capability.clone()),
    );
    assert!(stale_tag.is_empty());
    assert!(capability.is_live());
    let admission = machine.admission(&session_id).expect("active admission");
    assert!(admission.is_authorized());
    assert_eq!(admission.state(), AdmissionState::Active);
    assert!(admission.authorized_session().is_some());
}

fn mint_authorizing_capability(
    machine: &mut SessionMachine,
    authorizer: &mut DeviceV1Authorizer,
    now: Tick,
    service: &ServiceName,
    generation: Generation,
    request_id: RequestId,
    peer: VerifiedPeer,
) -> (SessionId, mxcat_core::AuthorizedSession) {
    let (session_id, _) =
        reserve_session(machine, now, service, generation, request_id, peer.clone());
    let begin = start_authorization(machine, now, &session_id, generation, peer);
    let capability = match authorizer.begin(context_from_begin(&begin)) {
        Admission::Granted(capability) => capability,
        other => panic!("expected immediate grant, got {other:?}"),
    };
    assert!(capability.is_live());
    (session_id, capability)
}

#[test]
fn late_grant_after_close_invalidates_capability() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, capability) = mint_authorizing_capability(
        &mut machine,
        &mut authorizer,
        tick(100),
        &service,
        generation,
        request(1),
        peer_a,
    );
    assert_eq!(authorizer.live_session_count(), 1);

    let closed = machine.step(
        tick(110),
        Input::Event(Event::ExplicitClose {
            session_id: session_id.clone(),
            generation,
        }),
    );
    assert!(closed.iter().any(|effect| matches!(
        effect,
        Effect::CancelAuthorization { session_id: id, .. } if *id == session_id
    )));
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Closed)
    );
    assert!(capability.is_live());

    let late = decide(
        &mut machine,
        tick(120),
        &session_id,
        generation,
        None,
        AuthorizerDecision::Granted(capability.clone()),
    );
    assert!(late.is_empty());
    assert!(!capability.is_live());
    assert_eq!(authorizer.live_session_count(), 0);
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Closed)
    );
}

#[test]
fn late_grant_after_authorization_timeout_invalidates_capability() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, capability) = mint_authorizing_capability(
        &mut machine,
        &mut authorizer,
        tick(100),
        &service,
        generation,
        request(1),
        peer_a,
    );
    assert_eq!(authorizer.live_session_count(), 1);

    let expired = machine.step(tick(30_100), Input::Timer(TimerTick::Tick));
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&session_id),
        Some(CloseReason::AuthorizationTimeout)
    );
    assert!(
        expired
            .iter()
            .any(|effect| matches!(effect, Effect::ReleaseSlot { .. }))
    );
    assert!(capability.is_live());

    let late = decide(
        &mut machine,
        tick(30_200),
        &session_id,
        generation,
        None,
        AuthorizerDecision::Granted(capability.clone()),
    );
    assert!(late.is_empty());
    assert!(!capability.is_live());
    assert_eq!(authorizer.live_session_count(), 0);
}

#[test]
fn stale_generation_grant_rejected_and_invalidated() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, capability) = mint_authorizing_capability(
        &mut machine,
        &mut authorizer,
        tick(100),
        &service,
        generation,
        request(1),
        peer_a,
    );
    assert_eq!(authorizer.live_session_count(), 1);

    let stale_generation = gen_id(generation.get() + 1);
    let rejected = decide(
        &mut machine,
        tick(110),
        &session_id,
        stale_generation,
        None,
        AuthorizerDecision::Granted(capability.clone()),
    );
    assert!(rejected.is_empty());
    assert!(!capability.is_live());
    assert_eq!(authorizer.live_session_count(), 0);
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Authorizing)
    );
}

#[test]
fn invalidated_active_capability_closes_on_tick_and_session_activity() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));

    let (tick_session, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(0),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    machine
        .admission(&tick_session)
        .expect("admission")
        .authorized_session()
        .expect("live capability")
        .invalidate();
    let closed = machine.step(tick(1), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&closed), 1);
    assert!(closed.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id,
            reason: CloseReason::AuthorizationDenied,
            ..
        } if *session_id == tick_session
    )));
    assert_eq!(
        machine.closed_reason(&tick_session),
        Some(CloseReason::AuthorizationDenied)
    );
    assert_eq!(machine.available_slots(&service), Some(1));
    assert!(machine.session(&tick_session).is_none());

    let (activity_session, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(2),
        &service,
        generation,
        request(2),
        peer_a,
    );
    machine
        .admission(&activity_session)
        .expect("admission")
        .authorized_session()
        .expect("live capability")
        .invalidate();
    let closed_activity = machine.step(
        tick(3),
        Input::Completion(Completion::new(
            activity_session.clone(),
            generation,
            CompletionPayload::SessionActivity,
        )),
    );
    assert_eq!(count_release(&closed_activity), 1);
    assert!(closed_activity.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id,
            reason: CloseReason::AuthorizationDenied,
            ..
        } if *session_id == activity_session
    )));
    assert_eq!(
        machine.closed_reason(&activity_session),
        Some(CloseReason::AuthorizationDenied)
    );
    assert_eq!(machine.available_slots(&service), Some(1));
    assert!(machine.session(&activity_session).is_none());
}

#[test]
fn reserve_expires_elapsed_pending_admissions_before_capacity_scan() {
    let mut reserved_machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut reserved_machine, listen("svc"));
    let peer_a = peer("HOME");
    let (reserved, _) = reserve_session(
        &mut reserved_machine,
        tick(0),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    let replaced = reserved_machine.step(
        tick(30_000),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(2),
            generation,
            peer: peer_a.clone(),
        }),
    );
    assert_eq!(count_release(&replaced), 1);
    assert!(!replaced.iter().any(is_busy));
    assert!(
        replaced
            .iter()
            .any(|effect| matches!(effect, Effect::SendGrant { .. }))
    );
    assert_eq!(
        reserved_machine.admission_state(&reserved),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        reserved_machine.closed_reason(&reserved),
        Some(CloseReason::HandshakeTimeout)
    );
    assert_eq!(reserved_machine.available_slots(&service), Some(0));

    let mut authorizing_machine = SessionMachine::new();
    let generation = listen_service(&mut authorizing_machine, listen("svc"));
    let (authorizing, _) = reserve_session(
        &mut authorizing_machine,
        tick(0),
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );
    start_authorization(
        &mut authorizing_machine,
        tick(0),
        &authorizing,
        generation,
        peer_a.clone(),
    );
    let replaced = authorizing_machine.step(
        tick(30_000),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(2),
            generation,
            peer: peer_a,
        }),
    );
    assert_eq!(count_release(&replaced), 1);
    assert!(!replaced.iter().any(is_busy));
    assert!(
        replaced
            .iter()
            .any(|effect| matches!(effect, Effect::SendGrant { .. }))
    );
    assert_eq!(
        authorizing_machine.admission_state(&authorizing),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        authorizing_machine.closed_reason(&authorizing),
        Some(CloseReason::AuthorizationTimeout)
    );
    assert_eq!(authorizing_machine.available_slots(&service), Some(0));
}
