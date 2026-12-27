// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Deterministic lease heartbeat, suspect, failover and control-plane grace
//! coverage for the T4b1b session-machine integration.

#![forbid(unsafe_code)]

use mxcat_core::lease::ManualClock;
use mxcat_core::{
    AdmissionState, AuthorizationMethod, AuthorizerDecision, BUSY_RETRY_DELAY, BindSpec,
    CloseReason, Command, Completion, CompletionPayload, ConnectSpec, ControlPlaneState, DeviceId,
    DeviceV1Authorizer, DurationMs, Effect, ErrorCode, Event, Generation, Input, LeaseState,
    ListenSpec, ListenerPolicy, Mode, MonotonicClock, MonotonicMs, PingNonce, RequestId,
    ServiceName, SessionAuthorizer, SessionId, SessionMachine, TargetConnectOutcome,
    TargetEndpoint, Tick, TimerTick, VerifiedPeer, VerifiedSessionContext,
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
    let effects = machine.step(Tick::ZERO, Input::Command(Command::Listen(spec)));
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

fn advance_to(clock: &ManualClock, milliseconds: u64) -> Tick {
    let current = clock.now().as_millis();
    if milliseconds > current {
        clock.advance(ms(milliseconds - current));
    }
    Tick::from_millis(clock.now().as_millis())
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
    let grant = machine.step(
        now,
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id,
            generation,
            peer: peer.clone(),
        }),
    );
    let session_id = grant
        .iter()
        .find_map(|effect| match effect {
            Effect::SendGrant { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .expect("SendGrant effect");
    machine.step(
        now,
        Input::Event(Event::NegotiationStarted {
            session_id: session_id.clone(),
            generation,
        }),
    );
    let begin = machine.step(
        now,
        Input::Event(Event::ControlConfirmed {
            session_id: session_id.clone(),
            generation,
            peer,
            method: AuthorizationMethod::DeviceV1,
            dtls_bound: true,
        }),
    );
    let context = begin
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
                .expect("positive timeout"),
            ),
            _ => None,
        })
        .expect("BeginAuthorization effect");
    let decision = AuthorizerDecision::from_admission(authorizer.begin(context));
    let ready = machine.step(
        now,
        Input::Completion(Completion::new(
            session_id.clone(),
            generation,
            CompletionPayload::AuthorizationDecided {
                challenge_id: None,
                decision,
            },
        )),
    );
    (session_id, ready)
}

fn count_release(effects: &[Effect]) -> usize {
    effects
        .iter()
        .filter(|effect| matches!(effect, Effect::ReleaseSlot { .. }))
        .count()
}

fn ping_count(effects: &[Effect]) -> usize {
    effects
        .iter()
        .filter(|effect| matches!(effect, Effect::SendPing { .. }))
        .count()
}

fn ping_nonce(effects: &[Effect], session_id: &SessionId) -> PingNonce {
    effects
        .iter()
        .find_map(|effect| match effect {
            Effect::SendPing {
                session_id: sid,
                nonce,
                ..
            } if sid == session_id => Some(nonce.clone()),
            _ => None,
        })
        .expect("SendPing effect")
}

fn tick_at(clock: &ManualClock, milliseconds: u64) -> Tick {
    advance_to(clock, milliseconds)
}

fn pong_event(session_id: &SessionId, generation: Generation, nonce: PingNonce) -> Input {
    Input::Event(Event::Pong {
        session_id: session_id.clone(),
        generation,
        nonce,
    })
}

fn ping_event(session_id: &SessionId, generation: Generation, nonce: PingNonce) -> Input {
    Input::Event(Event::Ping {
        session_id: session_id.clone(),
        generation,
        nonce,
    })
}

#[test]
fn t09_lease_timings_and_stale_duplicate_cross_session_pongs_ignored() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let service = name("svc");
    let generation = listen_service(&mut machine, listen_multi("svc", 2));
    let peer_a = peer("HOME");
    let peer_b = peer("WORK");
    let mut authorizer = authorizer_for(&[peer_a.clone(), peer_b.clone()]);
    let (session_a, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        peer_a,
    );
    let (session_b, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(2),
        peer_b,
    );
    assert_eq!(machine.available_slots(&service), Some(0));

    let ping_effects = machine.step(tick_at(&clock, 20_000), Input::Timer(TimerTick::Tick));
    assert_eq!(ping_count(&ping_effects), 2);
    let nonce_a = ping_nonce(&ping_effects, &session_a);
    let nonce_b = ping_nonce(&ping_effects, &session_b);
    assert_ne!(nonce_a, nonce_b);

    let accepted = machine.step(
        tick_at(&clock, 20_500),
        pong_event(&session_a, generation, nonce_a.clone()),
    );
    assert!(accepted.is_empty());
    let lease_a = machine
        .admission(&session_a)
        .expect("a")
        .lease()
        .expect("lease");
    assert_eq!(lease_a.state(), LeaseState::Active);
    assert_eq!(lease_a.last_valid_at(), MonotonicMs::from_millis(20_500));
    assert_eq!(
        machine
            .admission(&session_a)
            .expect("a")
            .lease_release_deadline(),
        Some(Tick::from_millis(140_500))
    );

    let duplicate = machine.step(
        tick_at(&clock, 20_600),
        pong_event(&session_a, generation, nonce_a.clone()),
    );
    assert!(duplicate.is_empty());
    assert_eq!(
        machine
            .admission(&session_a)
            .expect("a")
            .lease()
            .expect("lease")
            .last_valid_at(),
        MonotonicMs::from_millis(20_500)
    );
    let cross_session = machine.step(
        tick_at(&clock, 20_700),
        pong_event(&session_b, generation, nonce_a.clone()),
    );
    assert!(cross_session.is_empty());
    let wrong_generation = machine.step(
        tick_at(&clock, 20_800),
        pong_event(&session_a, gen_id(generation.get() + 1), nonce_a),
    );
    assert!(wrong_generation.is_empty());
    let stale = machine.step(
        tick_at(&clock, 20_900),
        pong_event(&session_b, generation, PingNonce::from_bytes([0x99; 16])),
    );
    assert!(stale.is_empty());
    assert_eq!(
        machine
            .admission(&session_b)
            .expect("b")
            .lease()
            .expect("lease")
            .last_valid_at(),
        MonotonicMs::ZERO
    );

    let at_59 = machine.step(tick_at(&clock, 59_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&at_59), 0);
    assert_eq!(
        machine.admission(&session_b).expect("b").lease_state(),
        Some(LeaseState::Active)
    );
    let at_60 = machine.step(tick_at(&clock, 60_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&at_60), 0);
    assert_eq!(
        machine.admission(&session_b).expect("b").lease_state(),
        Some(LeaseState::Suspect)
    );
    assert_eq!(
        machine.admission_state(&session_b),
        Some(AdmissionState::Active)
    );
    assert_eq!(machine.available_slots(&service), Some(0));

    let at_119 = machine.step(tick_at(&clock, 119_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&at_119), 0);
    assert_eq!(
        machine.admission(&session_b).expect("b").lease_state(),
        Some(LeaseState::Suspect)
    );
    assert_eq!(machine.available_slots(&service), Some(0));

    let at_120 = machine.step(tick_at(&clock, 120_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&at_120), 1);
    assert!(at_120.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id,
            reason: CloseReason::LeaseExpired,
            ..
        } if *session_id == session_b
    )));
    assert_eq!(
        machine.admission_state(&session_b),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&session_b),
        Some(CloseReason::LeaseExpired)
    );
    assert_eq!(machine.available_slots(&service), Some(1));

    let late_pong = machine.step(
        tick_at(&clock, 120_001),
        pong_event(&session_b, generation, nonce_b),
    );
    assert!(late_pong.is_empty());
    assert_eq!(count_release(&late_pong), 0);
    assert_eq!(
        machine.admission_state(&session_b),
        Some(AdmissionState::Closed)
    );
}

#[test]
fn t10_valid_response_recovers_suspect_and_terminal_failure_releases_immediately() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        peer_a,
    );

    let ping = machine.step(tick_at(&clock, 20_000), Input::Timer(TimerTick::Tick));
    let nonce = ping_nonce(&ping, &session_id);
    let suspect = machine.step(tick_at(&clock, 60_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&suspect), 0);
    assert_eq!(ping_count(&suspect), 1);
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .lease_state(),
        Some(LeaseState::Suspect)
    );
    assert_eq!(machine.available_slots(&service), Some(0));

    let disrupted = machine.step(
        tick_at(&clock, 65_000),
        Input::Event(Event::TransientDisruption {
            session_id: session_id.clone(),
            generation,
        }),
    );
    assert!(disrupted.is_empty());
    let admission = machine.admission(&session_id).expect("admission");
    assert_eq!(admission.lease_state(), Some(LeaseState::Suspect));
    assert_eq!(
        admission.lease_release_deadline(),
        Some(Tick::from_millis(120_000))
    );
    assert_eq!(machine.available_slots(&service), Some(0));

    let recovered = machine.step(
        tick_at(&clock, 70_000),
        pong_event(&session_id, generation, nonce),
    );
    assert!(recovered.is_empty());
    let admission = machine.admission(&session_id).expect("admission");
    assert_eq!(admission.lease_state(), Some(LeaseState::Active));
    assert_eq!(
        admission.lease().expect("lease").last_valid_at(),
        MonotonicMs::from_millis(70_000)
    );
    assert_eq!(
        admission.lease_release_deadline(),
        Some(Tick::from_millis(190_000))
    );

    let terminal = machine.step(
        tick_at(&clock, 80_000),
        Input::Event(Event::TerminalFailure {
            session_id: session_id.clone(),
            generation,
        }),
    );
    assert_eq!(count_release(&terminal), 1);
    assert!(terminal.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id: sid,
            reason: CloseReason::TerminalFailure,
            ..
        } if *sid == session_id
    )));
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&session_id),
        Some(CloseReason::TerminalFailure)
    );
    assert_eq!(machine.available_slots(&service), Some(1));

    let repeated = machine.step(
        tick_at(&clock, 80_001),
        Input::Event(Event::TerminalFailure {
            session_id,
            generation,
        }),
    );
    assert!(repeated.is_empty());
    assert_eq!(count_release(&repeated), 0);
}

#[test]
fn heartbeat_ping_interval_nonce_expiry_and_inbound_ping_dedup() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        peer_a,
    );

    let before = machine.step(tick_at(&clock, 19_999), Input::Timer(TimerTick::Tick));
    assert!(before.is_empty());
    let first = machine.step(tick_at(&clock, 20_000), Input::Timer(TimerTick::Tick));
    assert_eq!(ping_count(&first), 1);
    let first_nonce = ping_nonce(&first, &session_id);
    assert!(first.iter().any(|effect| matches!(
        effect,
        Effect::SendPing {
            session_id: sid,
            generation: event_generation,
            ..
        } if *sid == session_id && *event_generation == generation
    )));
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .lease_next_ping_at(),
        Some(Tick::from_millis(40_000))
    );
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .lease_outstanding_ping_count(),
        1
    );

    let still_early = machine.step(tick_at(&clock, 39_999), Input::Timer(TimerTick::Tick));
    assert!(still_early.is_empty());
    let second = machine.step(tick_at(&clock, 40_000), Input::Timer(TimerTick::Tick));
    assert_eq!(ping_count(&second), 1);
    let second_nonce = ping_nonce(&second, &session_id);
    assert_ne!(first_nonce, second_nonce);
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .lease_outstanding_ping_count(),
        2
    );

    let answered = machine.step(
        tick_at(&clock, 40_500),
        pong_event(&session_id, generation, second_nonce),
    );
    assert!(answered.is_empty());
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .lease_outstanding_ping_count(),
        1
    );
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .lease()
            .expect("lease")
            .last_valid_at(),
        MonotonicMs::from_millis(40_500)
    );

    let inbound_nonce = PingNonce::from_bytes([0xaa; 16]);
    let reply = machine.step(
        tick_at(&clock, 41_000),
        ping_event(&session_id, generation, inbound_nonce.clone()),
    );
    assert!(matches!(
        reply.as_slice(),
        [Effect::SendPong {
            session_id: sid,
            generation: event_generation,
            nonce,
        }] if *sid == session_id && *event_generation == generation && *nonce == inbound_nonce
    ));
    let duplicate = machine.step(
        tick_at(&clock, 41_100),
        ping_event(&session_id, generation, inbound_nonce.clone()),
    );
    assert!(duplicate.is_empty());
    let cross_ping = machine.step(
        tick_at(&clock, 41_200),
        ping_event(
            &SessionId::from_bytes([7; 16]),
            generation,
            inbound_nonce.clone(),
        ),
    );
    assert!(cross_ping.is_empty());
    let wrong_gen_ping = machine.step(
        tick_at(&clock, 41_300),
        ping_event(
            &session_id,
            gen_id(generation.get() + 1),
            inbound_nonce.clone(),
        ),
    );
    assert!(wrong_gen_ping.is_empty());

    let expiry_tick = machine.step(tick_at(&clock, 140_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&expiry_tick), 0);
    assert_eq!(ping_count(&expiry_tick), 0);
    let admission = machine.admission(&session_id).expect("admission");
    assert_eq!(admission.lease_outstanding_ping_count(), 0);
    assert_eq!(admission.lease_state(), Some(LeaseState::Suspect));
    assert_eq!(
        admission.lease_release_deadline(),
        Some(Tick::from_millis(160_500))
    );

    let old_pong = machine.step(
        tick_at(&clock, 150_000),
        pong_event(&session_id, generation, first_nonce),
    );
    assert!(old_pong.is_empty());
    let admission = machine.admission(&session_id).expect("admission");
    assert_eq!(
        admission.lease().expect("lease").last_valid_at(),
        MonotonicMs::from_millis(40_500)
    );
    assert_eq!(
        admission.lease_release_deadline(),
        Some(Tick::from_millis(160_500))
    );

    let expired = machine.step(tick_at(&clock, 160_500), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&expired), 1);
    assert_eq!(
        machine.closed_reason(&session_id),
        Some(CloseReason::LeaseExpired)
    );
}

#[test]
fn sync_failure_stops_admissions_grace_expiry_closes_and_restore_requires_trust_refresh() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let service = name("svc");
    let generation = listen_service(&mut machine, listen_multi("svc", 2));
    let peer_a = peer("HOME");
    let peer_b = peer("WORK");
    let mut authorizer = authorizer_for(&[peer_a.clone(), peer_b.clone()]);
    let (session_a, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        peer_a,
    );

    let failed = machine.step(tick_at(&clock, 0), Input::Event(Event::SyncFailed));
    assert!(failed.is_empty());
    assert_eq!(
        machine.control_plane_state(),
        ControlPlaneState::SyncGrace {
            deadline: MonotonicMs::from_millis(120_000)
        }
    );
    assert!(!machine.admissions_allowed());
    assert_eq!(
        machine.control_plane_grace_deadline(),
        Some(Tick::from_millis(120_000))
    );

    let premature = machine.step(tick_at(&clock, 1_000), Input::Event(Event::TrustRefreshed));
    assert!(matches!(
        premature.as_slice(),
        [Effect::Error {
            code: ErrorCode::TrustRequired,
            ..
        }]
    ));
    assert!(!machine.admissions_allowed());

    let busy = machine.step(
        tick_at(&clock, 5_000),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(2),
            generation,
            peer: peer_b.clone(),
        }),
    );
    assert!(matches!(
        busy.as_slice(),
        [Effect::SendBusy { retry_after, .. }] if *retry_after == BUSY_RETRY_DELAY
    ));
    assert_eq!(machine.admissions().len(), 1);
    assert_eq!(machine.available_slots(&service), Some(1));

    let ping = machine.step(tick_at(&clock, 30_000), Input::Timer(TimerTick::Tick));
    let nonce = ping_nonce(&ping, &session_a);
    let answered = machine.step(
        tick_at(&clock, 30_001),
        pong_event(&session_a, generation, nonce),
    );
    assert!(answered.is_empty());

    let within_grace = machine.step(tick_at(&clock, 119_999), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&within_grace), 0);
    assert_eq!(
        machine.admission_state(&session_a),
        Some(AdmissionState::Active)
    );
    assert_ne!(
        machine.admission(&session_a).expect("a").lease_state(),
        Some(LeaseState::Closed)
    );
    assert_eq!(machine.available_slots(&service), Some(1));

    let expired = machine.step(tick_at(&clock, 120_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&expired), 1);
    assert!(expired.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id,
            reason: CloseReason::ControlGraceExpired,
            ..
        } if *session_id == session_a
    )));
    assert_eq!(
        machine.admission_state(&session_a),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&session_a),
        Some(CloseReason::ControlGraceExpired)
    );
    assert_eq!(machine.available_slots(&service), Some(2));
    assert_eq!(
        machine.control_plane_state(),
        ControlPlaneState::GraceExpired
    );
    assert_eq!(machine.control_plane_grace_deadline(), None);
    assert!(!machine.admissions_allowed());

    let restored = machine.step(tick_at(&clock, 120_001), Input::Event(Event::SyncRestored));
    assert!(restored.is_empty());
    assert_eq!(
        machine.control_plane_state(),
        ControlPlaneState::TrustRefreshRequired
    );
    assert!(!machine.admissions_allowed());

    let blocked = machine.step(
        tick_at(&clock, 120_002),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(2),
            generation,
            peer: peer_b.clone(),
        }),
    );
    assert!(matches!(
        blocked.as_slice(),
        [Effect::SendBusy { retry_after, .. }] if *retry_after == BUSY_RETRY_DELAY
    ));
    assert_eq!(machine.admissions().len(), 0);

    let refreshed = machine.step(
        tick_at(&clock, 120_003),
        Input::Event(Event::TrustRefreshed),
    );
    assert!(refreshed.is_empty());
    assert_eq!(machine.control_plane_state(), ControlPlaneState::Healthy);
    assert!(machine.admissions_allowed());

    let admitted = machine.step(
        tick_at(&clock, 120_004),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(2),
            generation,
            peer: peer_b,
        }),
    );
    assert!(matches!(
        admitted.as_slice(),
        [Effect::SendGrant { session_id, .. }] if *session_id != session_a
    ));
    assert_eq!(machine.admissions().len(), 1);
}

#[test]
fn revocation_during_grace_tears_down_and_frees_capacity_once() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        peer_a,
    );
    let opened = machine.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::StreamOpen {
            session_id: session_id.clone(),
            generation,
            stream_id: 1,
            receive_credit: 1024,
        }),
    );
    assert!(
        opened
            .iter()
            .any(|effect| matches!(effect, Effect::AcceptStream { .. }))
    );

    let failed = machine.step(tick_at(&clock, 1_000), Input::Event(Event::SyncFailed));
    assert!(failed.is_empty());
    assert!(!machine.admissions_allowed());

    let revoked = machine.step(
        tick_at(&clock, 10_000),
        Input::Command(Command::Revoke(device("HOME"))),
    );
    assert_eq!(count_release(&revoked), 1);
    assert!(revoked.iter().any(|effect| matches!(
        effect,
        Effect::TeardownPeer { session_id: sid, .. } if *sid == session_id
    )));
    assert!(revoked.iter().any(|effect| matches!(
        effect,
        Effect::CloseStream {
            session_id: sid,
            stream_id: 1,
            ..
        } if *sid == session_id
    )));
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&session_id),
        Some(CloseReason::PeerRevoked)
    );
    assert_eq!(machine.available_slots(&service), Some(1));
    assert_eq!(
        machine.control_plane_state(),
        ControlPlaneState::SyncGrace {
            deadline: MonotonicMs::from_millis(121_000)
        }
    );
    assert!(!machine.admissions_allowed());

    let repeated = machine.step(
        tick_at(&clock, 10_001),
        Input::Command(Command::Revoke(device("HOME"))),
    );
    assert!(repeated.is_empty());
    assert_eq!(count_release(&repeated), 0);

    let grace_end = machine.step(tick_at(&clock, 121_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&grace_end), 0);
    assert_eq!(
        machine.control_plane_state(),
        ControlPlaneState::GraceExpired
    );
    let restored = machine.step(tick_at(&clock, 121_001), Input::Event(Event::SyncRestored));
    assert!(restored.is_empty());
    assert_eq!(
        machine.control_plane_state(),
        ControlPlaneState::TrustRefreshRequired
    );
    let refreshed = machine.step(
        tick_at(&clock, 121_002),
        Input::Event(Event::TrustRefreshed),
    );
    assert!(refreshed.is_empty());
    assert!(machine.admissions_allowed());
}

#[test]
fn t23_overdue_lease_closes_before_io_and_never_auto_reconnects() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        peer_a.clone(),
    );

    let resumed_at = tick_at(&clock, 130_000);
    let resumed = machine.step(resumed_at, Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&resumed), 1);
    assert!(resumed.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id: sid,
            reason: CloseReason::LeaseExpired,
            ..
        } if *sid == session_id
    )));
    assert!(!resumed.iter().any(|effect| matches!(
        effect,
        Effect::StartConnect { .. } | Effect::StartListener { .. } | Effect::SendGrant { .. }
    )));
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&session_id),
        Some(CloseReason::LeaseExpired)
    );
    assert_eq!(machine.available_slots(&service), Some(1));

    let stale_pong = machine.step(
        resumed_at,
        pong_event(&session_id, generation, PingNonce::from_bytes([0x55; 16])),
    );
    assert!(stale_pong.is_empty());
    let stale_heartbeat = machine.step(
        resumed_at,
        Input::Event(Event::Heartbeat {
            session_id: session_id.clone(),
            generation,
        }),
    );
    assert!(stale_heartbeat.is_empty());
    let stale_open = machine.step(
        resumed_at,
        Input::Event(Event::StreamOpen {
            session_id: session_id.clone(),
            generation,
            stream_id: 1,
            receive_credit: 1024,
        }),
    );
    assert!(
        !stale_open
            .iter()
            .any(|effect| matches!(effect, Effect::AcceptStream { .. }))
    );
    assert_eq!(count_release(&stale_open), 0);
    assert!(machine.session(&session_id).is_none());
    let stale_activity = machine.step(
        resumed_at,
        Input::Completion(Completion::new(
            session_id.clone(),
            generation,
            CompletionPayload::SessionActivity,
        )),
    );
    assert!(stale_activity.is_empty());
    let stale_target = machine.step(
        resumed_at,
        Input::Completion(Completion::new(
            session_id.clone(),
            generation,
            CompletionPayload::TargetConnectResult {
                stream_id: 1,
                outcome: TargetConnectOutcome::Connected,
            },
        )),
    );
    assert!(stale_target.is_empty());

    let (fresh_id, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        tick_at(&clock, 130_001),
        &service,
        generation,
        request(2),
        peer_a,
    );
    assert_ne!(fresh_id, session_id);
    assert_eq!(
        machine.admission_state(&fresh_id),
        Some(AdmissionState::Active)
    );

    let overdue_at = tick_at(&clock, 250_001);
    let overdue_open = machine.step(
        overdue_at,
        Input::Event(Event::StreamOpen {
            session_id: fresh_id.clone(),
            generation,
            stream_id: 1,
            receive_credit: 1024,
        }),
    );
    assert!(
        !overdue_open
            .iter()
            .any(|effect| matches!(effect, Effect::AcceptStream { .. }))
    );
    assert_eq!(count_release(&overdue_open), 1);
    assert!(overdue_open.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id: sid,
            reason: CloseReason::LeaseExpired,
            ..
        } if *sid == fresh_id
    )));
    assert!(!overdue_open.iter().any(|effect| matches!(
        effect,
        Effect::StartConnect { .. } | Effect::StartListener { .. } | Effect::SendGrant { .. }
    )));
    assert_eq!(
        machine.admission_state(&fresh_id),
        Some(AdmissionState::Closed)
    );
    assert_eq!(machine.available_slots(&service), Some(1));

    let after_close = machine.step(overdue_at, Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&after_close), 0);
    assert!(machine.admissions().is_empty());
}

#[test]
fn has_overdue_timers_reports_lease_and_attempt_deadlines_after_jump() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        peer_a,
    );
    assert!(!machine.has_overdue_timers(Tick::from_millis(19_999)));
    assert!(machine.has_overdue_timers(Tick::from_millis(20_000)));
    assert!(machine.has_overdue_timers(Tick::from_millis(60_000)));
    assert!(machine.has_overdue_timers(Tick::from_millis(120_000)));
    let closed = machine.step(Tick::from_millis(120_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&closed), 1);
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Closed)
    );
    assert!(machine.admissions().is_empty());

    let connect = ConnectSpec::new(name("client"), BindSpec::default()).expect("connect spec");
    let started = machine.step(
        Tick::from_millis(120_000),
        Input::Command(Command::Connect(connect)),
    );
    assert!(
        started
            .iter()
            .any(|effect| matches!(effect, Effect::StartConnect { .. }))
    );
    assert!(!machine.has_overdue_timers(Tick::from_millis(122_000)));
    assert!(machine.has_overdue_timers(Tick::from_millis(123_000)));
    let timed_out = machine.step(Tick::from_millis(123_000), Input::Timer(TimerTick::Tick));
    assert!(
        timed_out
            .iter()
            .any(|effect| matches!(effect, Effect::SendDiscover { .. }))
    );
}

#[test]
fn has_overdue_timers_ignores_past_suspect_deadline_for_suspect_lease() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        peer_a,
    );

    let first = machine.step(tick_at(&clock, 20_000), Input::Timer(TimerTick::Tick));
    assert_eq!(ping_count(&first), 1);
    let second = machine.step(tick_at(&clock, 40_000), Input::Timer(TimerTick::Tick));
    assert_eq!(ping_count(&second), 1);
    assert!(!machine.has_overdue_timers(Tick::from_millis(59_999)));
    let transitioned = machine.step(tick_at(&clock, 60_000), Input::Timer(TimerTick::Tick));
    assert_eq!(ping_count(&transitioned), 1);
    let admission = machine.admission(&session_id).expect("admission");
    assert_eq!(admission.lease_state(), Some(LeaseState::Suspect));
    assert_eq!(
        admission.lease_next_ping_at(),
        Some(Tick::from_millis(80_000))
    );
    assert_eq!(
        admission.lease_release_deadline(),
        Some(Tick::from_millis(120_000))
    );

    assert!(!machine.has_overdue_timers(Tick::from_millis(60_000)));
    assert!(!machine.has_overdue_timers(Tick::from_millis(79_999)));
    assert!(machine.has_overdue_timers(Tick::from_millis(80_000)));
    let next = machine.step(tick_at(&clock, 80_000), Input::Timer(TimerTick::Tick));
    assert_eq!(ping_count(&next), 1);
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .lease_state(),
        Some(LeaseState::Suspect)
    );
    assert!(!machine.has_overdue_timers(Tick::from_millis(80_000)));
    assert!(!machine.has_overdue_timers(Tick::from_millis(99_999)));
    assert!(machine.has_overdue_timers(Tick::from_millis(100_000)));
    assert!(machine.has_overdue_timers(Tick::from_millis(120_000)));
    let closed = machine.step(tick_at(&clock, 120_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&closed), 1);
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Closed)
    );
}

#[test]
fn suspect_suppressed_catch_up_ping_reschedules_and_allows_recovery() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        peer_a,
    );

    let first = machine.step(tick_at(&clock, 20_000), Input::Timer(TimerTick::Tick));
    assert_eq!(ping_count(&first), 1);
    let second = machine.step(tick_at(&clock, 40_000), Input::Timer(TimerTick::Tick));
    assert_eq!(ping_count(&second), 1);
    let second_nonce = ping_nonce(&second, &session_id);
    let answered = machine.step(
        tick_at(&clock, 40_500),
        pong_event(&session_id, generation, second_nonce),
    );
    assert!(answered.is_empty());
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .lease()
            .expect("lease")
            .state(),
        LeaseState::Active
    );

    // A long timer stall leaves the lease Suspect with no outstanding probe
    // and an overdue next_ping_at. The catch-up tick suppresses the burst but
    // must reschedule so a later tick before lease expiry probes and recovers.
    let suppressed = machine.step(tick_at(&clock, 140_000), Input::Timer(TimerTick::Tick));
    assert_eq!(ping_count(&suppressed), 0);
    let admission = machine.admission(&session_id).expect("admission");
    assert_eq!(admission.lease_state(), Some(LeaseState::Suspect));
    assert_eq!(admission.lease_outstanding_ping_count(), 0);
    assert_eq!(
        admission.lease_next_ping_at(),
        Some(Tick::from_millis(160_000))
    );
    assert_eq!(
        admission.lease_release_deadline(),
        Some(Tick::from_millis(160_500))
    );

    let resumed = machine.step(tick_at(&clock, 160_000), Input::Timer(TimerTick::Tick));
    assert_eq!(ping_count(&resumed), 1);
    let recovered_nonce = ping_nonce(&resumed, &session_id);
    assert_eq!(
        machine
            .admission(&session_id)
            .expect("admission")
            .lease_state(),
        Some(LeaseState::Suspect)
    );
    let recovered = machine.step(
        tick_at(&clock, 160_100),
        pong_event(&session_id, generation, recovered_nonce),
    );
    assert!(recovered.is_empty());
    let admission = machine.admission(&session_id).expect("admission");
    assert_eq!(admission.lease_state(), Some(LeaseState::Active));
    assert_eq!(
        admission.lease_release_deadline(),
        Some(Tick::from_millis(280_100))
    );
    assert_eq!(count_release(&recovered), 0);
}

#[test]
fn trust_refresh_deadline_closes_sessions_across_sync_flaps() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        peer_a,
    );

    let failed = machine.step(tick_at(&clock, 0), Input::Event(Event::SyncFailed));
    assert!(failed.is_empty());
    assert_eq!(
        machine.control_plane_grace_deadline(),
        Some(Tick::from_millis(120_000))
    );
    let restored = machine.step(tick_at(&clock, 60_000), Input::Event(Event::SyncRestored));
    assert!(restored.is_empty());
    assert_eq!(
        machine.control_plane_state(),
        ControlPlaneState::TrustRefreshRequired
    );
    assert_eq!(
        machine.control_plane_grace_deadline(),
        Some(Tick::from_millis(120_000))
    );
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Active)
    );

    // Re-failing after restoration must not move the deadline past 120 s.
    let failed_again = machine.step(tick_at(&clock, 61_000), Input::Event(Event::SyncFailed));
    assert!(failed_again.is_empty());
    assert_eq!(
        machine.control_plane_state(),
        ControlPlaneState::SyncGrace {
            deadline: MonotonicMs::from_millis(120_000)
        }
    );
    assert_eq!(
        machine.control_plane_grace_deadline(),
        Some(Tick::from_millis(120_000))
    );
    let restored_again = machine.step(tick_at(&clock, 70_000), Input::Event(Event::SyncRestored));
    assert!(restored_again.is_empty());
    assert_eq!(
        machine.control_plane_state(),
        ControlPlaneState::TrustRefreshRequired
    );
    assert_eq!(
        machine.control_plane_grace_deadline(),
        Some(Tick::from_millis(120_000))
    );

    let before = machine.step(tick_at(&clock, 119_999), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&before), 0);
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Active)
    );

    // Sync is healthy now, but trust refresh never completed: the original
    // absolute deadline still closes the existing session.
    let expired = machine.step(tick_at(&clock, 120_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&expired), 1);
    assert!(expired.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id: sid,
            reason: CloseReason::ControlGraceExpired,
            ..
        } if *sid == session_id
    )));
    assert_eq!(
        machine.admission_state(&session_id),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&session_id),
        Some(CloseReason::ControlGraceExpired)
    );
    assert_eq!(machine.available_slots(&service), Some(1));
    assert_eq!(machine.control_plane_grace_deadline(), None);
    assert!(!machine.admissions_allowed());
    assert_eq!(
        machine.control_plane_state(),
        ControlPlaneState::TrustRefreshRequired
    );
}

#[test]
fn catch_up_ping_is_sent_when_deferral_would_cross_release_deadline() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let service = name("svc");
    let generation = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("HOME");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let (session_id, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        peer_a,
    );

    // A suspend skips every timer until only one heartbeat remains before the
    // 120 s release deadline. Deferring the catch-up probe would leave no PING
    // before expiry, so the reducer must probe immediately.
    let tick = machine.step(tick_at(&clock, 110_000), Input::Timer(TimerTick::Tick));
    assert_eq!(ping_count(&tick), 1);
    let nonce = ping_nonce(&tick, &session_id);
    let admission = machine.admission(&session_id).expect("admission");
    assert_eq!(admission.lease_state(), Some(LeaseState::Suspect));
    assert_eq!(admission.lease_outstanding_ping_count(), 1);

    let recovered = machine.step(
        tick_at(&clock, 110_100),
        pong_event(&session_id, generation, nonce),
    );
    assert!(recovered.is_empty());
    assert_eq!(count_release(&recovered), 0);
    let admission = machine.admission(&session_id).expect("admission");
    assert_eq!(admission.lease_state(), Some(LeaseState::Active));
    assert_eq!(
        admission.lease_release_deadline(),
        Some(Tick::from_millis(230_100))
    );
}

#[test]
fn stream_close_and_failure_at_release_deadline_enforce_lease() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let service = name("svc");
    let generation = listen_service(&mut machine, listen_multi("svc", 2));
    let peer_close = peer("HOME");
    let peer_failure = peer("WORK");
    let mut authorizer = authorizer_for(&[peer_close.clone(), peer_failure.clone()]);
    let (close_session, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        peer_close,
    );
    let (failure_session, _) = authorize_session(
        &mut machine,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(2),
        peer_failure,
    );
    for (session_id, stream_id) in [
        (&close_session, 1),
        (&close_session, 2),
        (&failure_session, 1),
    ] {
        let opened = machine.step(
            tick_at(&clock, 1_000),
            Input::Event(Event::StreamOpen {
                session_id: session_id.clone(),
                generation,
                stream_id,
                receive_credit: 1024,
            }),
        );
        assert!(
            opened
                .iter()
                .any(|effect| matches!(effect, Effect::AcceptStream { .. }))
        );
    }

    let at_deadline = tick_at(&clock, 120_000);
    let closed = machine.step(
        at_deadline,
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
            reason: CloseReason::LeaseExpired,
            ..
        } if *session_id == close_session
    )));
    assert_eq!(
        closed
            .iter()
            .filter(|effect| matches!(effect, Effect::CloseStream { .. }))
            .count(),
        2
    );
    assert_eq!(
        machine.admission_state(&close_session),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&close_session),
        Some(CloseReason::LeaseExpired)
    );
    assert_eq!(machine.available_slots(&service), Some(1));

    let failed = machine.step(
        at_deadline,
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
            reason: CloseReason::LeaseExpired,
            ..
        } if *session_id == failure_session
    )));
    assert!(failed.iter().any(|effect| matches!(
        effect,
        Effect::CloseStream {
            session_id,
            stream_id: 1,
            ..
        } if *session_id == failure_session
    )));
    assert_eq!(
        machine.admission_state(&failure_session),
        Some(AdmissionState::Closed)
    );
    assert_eq!(
        machine.closed_reason(&failure_session),
        Some(CloseReason::LeaseExpired)
    );
    assert_eq!(machine.available_slots(&service), Some(2));
}

#[test]
fn has_overdue_timers_reports_expired_control_plane_grace() {
    let mut machine = SessionMachine::new();
    let _generation = listen_service(&mut machine, listen("svc"));

    let failed = machine.step(Tick::ZERO, Input::Event(Event::SyncFailed));
    assert!(failed.is_empty());
    assert!(!machine.has_overdue_timers(Tick::from_millis(119_999)));
    assert!(machine.has_overdue_timers(Tick::from_millis(120_000)));

    let expired = machine.step(Tick::from_millis(120_000), Input::Timer(TimerTick::Tick));
    assert!(expired.is_empty());
    assert_eq!(
        machine.control_plane_state(),
        ControlPlaneState::GraceExpired
    );
    assert_eq!(machine.control_plane_grace_deadline(), None);
    assert!(machine.has_overdue_timers(Tick::from_millis(120_000)));
    assert!(machine.has_overdue_timers(Tick::from_millis(999_999)));
}

#[test]
fn offers_and_list_services_reflect_control_plane_gate_and_refresh() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let generation = listen_service(&mut machine, listen_multi("svc", 2));
    let asking = peer("ASKER");

    let healthy = machine.step(
        Tick::ZERO,
        Input::Event(Event::Offer {
            service: service.clone(),
            request_id: request(1),
            generation,
            peer: asking.clone(),
        }),
    );
    assert!(matches!(
        healthy.as_slice(),
        [Effect::SendOffer {
            available: true,
            ..
        }]
    ));

    let failed = machine.step(Tick::ZERO, Input::Event(Event::SyncFailed));
    assert!(failed.is_empty());
    assert!(!machine.admissions_allowed());
    let offer = machine.step(
        Tick::from_millis(1_000),
        Input::Event(Event::Offer {
            service: service.clone(),
            request_id: request(2),
            generation,
            peer: asking.clone(),
        }),
    );
    assert!(matches!(
        offer.as_slice(),
        [Effect::SendOffer {
            available: false,
            ..
        }]
    ));
    let listed = machine.step(
        Tick::from_millis(1_000),
        Input::Event(Event::ListServices {
            request_id: request(3),
            peer: asking.clone(),
        }),
    );
    assert!(listed.iter().all(|effect| matches!(
        effect,
        Effect::SendOffer {
            available: false,
            ..
        }
    )));

    let unrefreshed = machine.step(
        Tick::from_millis(120_000),
        Input::Event(Event::ListServices {
            request_id: request(4),
            peer: asking.clone(),
        }),
    );
    assert!(unrefreshed.iter().all(|effect| matches!(
        effect,
        Effect::SendOffer {
            available: false,
            ..
        }
    )));
    assert_eq!(
        machine.control_plane_state(),
        ControlPlaneState::GraceExpired
    );

    let restored = machine.step(
        Tick::from_millis(120_001),
        Input::Event(Event::SyncRestored),
    );
    assert!(restored.is_empty());
    let still_blocked = machine.step(
        Tick::from_millis(120_002),
        Input::Event(Event::Offer {
            service: service.clone(),
            request_id: request(5),
            generation,
            peer: asking.clone(),
        }),
    );
    assert!(matches!(
        still_blocked.as_slice(),
        [Effect::SendOffer {
            available: false,
            ..
        }]
    ));
    let refreshed = machine.step(
        Tick::from_millis(120_003),
        Input::Event(Event::TrustRefreshed),
    );
    assert!(refreshed.is_empty());
    assert!(machine.admissions_allowed());
    let available_offer = machine.step(
        Tick::from_millis(120_004),
        Input::Event(Event::Offer {
            service: service.clone(),
            request_id: request(6),
            generation,
            peer: asking.clone(),
        }),
    );
    assert!(matches!(
        available_offer.as_slice(),
        [Effect::SendOffer {
            available: true,
            ..
        }]
    ));
    let available_list = machine.step(
        Tick::from_millis(120_005),
        Input::Event(Event::ListServices {
            request_id: request(7),
            peer: asking,
        }),
    );
    assert!(available_list.iter().all(|effect| matches!(
        effect,
        Effect::SendOffer {
            available: true,
            ..
        }
    )));
}
