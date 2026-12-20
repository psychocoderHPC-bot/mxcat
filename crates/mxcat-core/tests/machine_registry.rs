// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Integration coverage for the deterministic session-machine registry slice.

#![forbid(unsafe_code)]

use mxcat_core::{
    AdmissionState, AuthorizationMethod, AuthorizerDecision, BindSpec, CancelReason, CloseReason,
    Command, Completion, CompletionPayload, ConnectSpec, DeviceId, DeviceV1Authorizer, Effect,
    ErrorCode, Event, Generation, Input, JobId, ListenSpec, ListenerPolicy, Mode, RequestId,
    ServiceName, SessionAuthorizer, SessionId, SessionMachine, StopTarget, TargetEndpoint, Tick,
    TimerTick, VerifiedPeer, VerifiedSessionContext,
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

fn session(seed: u8) -> SessionId {
    SessionId::from_bytes([seed; 16])
}

fn tick(milliseconds: u64) -> Tick {
    Tick::from_millis(milliseconds)
}

fn generation(value: u64) -> Generation {
    Generation::new(value).expect("nonzero generation")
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

fn connect(service: &str, peer: Option<DeviceId>) -> ConnectSpec {
    ConnectSpec::new(name(service), BindSpec::default())
        .expect("valid connect spec")
        .with_peer(peer)
        .expect("valid peer")
}

fn command(command: Command) -> Input {
    Input::Command(command)
}

fn establish(
    session_id: SessionId,
    generation: Generation,
    service: ServiceName,
    peer: DeviceId,
) -> Input {
    Input::Completion(Completion::new(
        session_id,
        generation,
        CompletionPayload::SessionEstablished { service, peer },
    ))
}

fn activity(session_id: SessionId, generation: Generation) -> Input {
    Input::Completion(Completion::new(
        session_id,
        generation,
        CompletionPayload::SessionActivity,
    ))
}

fn listen_service(machine: &mut SessionMachine, spec: ListenSpec) -> Generation {
    let service = spec.name.clone();
    let effects = machine.step(tick(0), command(Command::Listen(spec)));
    match effects.as_slice() {
        [Effect::StartListener { generation, .. }] => {
            assert_eq!(
                machine.service(&service).expect("service").generation(),
                *generation
            );
            *generation
        }
        other => panic!("unexpected listen effects: {other:?}"),
    }
}

fn authorizer_for(peers: &[VerifiedPeer]) -> DeviceV1Authorizer {
    let mut policy = ListenerPolicy::device_v1();
    for peer in peers {
        policy.approve_peer(peer.device_id().clone(), peer.key_fingerprint().to_owned());
    }
    DeviceV1Authorizer::new(policy).expect("valid policy")
}

fn authorize_session(
    machine: &mut SessionMachine,
    authorizer: &mut DeviceV1Authorizer,
    now: Tick,
    service: &ServiceName,
    generation: Generation,
    request_id: RequestId,
    peer: VerifiedPeer,
) -> SessionId {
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
    assert!(
        machine
            .step(
                now,
                Input::Event(Event::NegotiationStarted {
                    session_id: session_id.clone(),
                    generation,
                }),
            )
            .is_empty()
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
    assert!(
        ready
            .iter()
            .any(|effect| matches!(effect, Effect::SendReady { .. }))
    );
    session_id
}

fn count_release(effects: &[Effect]) -> usize {
    effects
        .iter()
        .filter(|effect| matches!(effect, Effect::ReleaseSlot { .. }))
        .count()
}

#[test]
fn parallel_services_are_independent() {
    let mut machine = SessionMachine::new();
    let alpha = name("alpha");
    let beta = name("beta");

    let alpha_start = machine.step(tick(1), command(Command::Listen(listen("alpha"))));
    let beta_start = machine.step(tick(2), command(Command::Listen(listen("beta"))));
    assert!(matches!(
        alpha_start.as_slice(),
        [Effect::StartListener { service, .. }] if *service == alpha
    ));
    assert!(matches!(
        beta_start.as_slice(),
        [Effect::StartListener { service, .. }] if *service == beta
    ));
    assert_eq!(machine.services().len(), 2);

    let alpha_generation = machine.service(&alpha).expect("alpha").generation();
    let beta_generation = machine.service(&beta).expect("beta").generation();
    let peer_a = peer("PEER-A");
    let peer_b = peer("PEER-B");
    let mut authorizer = authorizer_for(&[peer_a.clone(), peer_b.clone()]);
    let alpha_session = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(3),
        &alpha,
        alpha_generation,
        request(1),
        peer_a,
    );
    let beta_session = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(4),
        &beta,
        beta_generation,
        request(2),
        peer_b,
    );

    let effects = machine.step(
        tick(5),
        command(Command::Stop(StopTarget::Name(alpha.clone()))),
    );
    assert!(machine.service(&alpha).is_none());
    assert_eq!(
        machine.service(&beta).expect("beta").generation(),
        beta_generation
    );
    assert_eq!(machine.sessions().len(), 1);
    assert!(machine.sessions().contains_key(&beta_session));
    assert!(!machine.sessions().contains_key(&alpha_session));
    assert!(effects.iter().any(|effect| matches!(
        effect,
        Effect::StopListener { service, .. } if *service == alpha
    )));
    assert!(effects.iter().all(|effect| !matches!(
        effect,
        Effect::CloseSession { session_id, .. } if *session_id == beta_session
    )));

    machine.step(tick(6), command(Command::Listen(listen("alpha"))));
    assert_eq!(
        machine.service(&alpha).expect("alpha").generation(),
        generation(2)
    );
    assert_eq!(
        machine.service(&beta).expect("beta").generation(),
        beta_generation
    );
    assert_eq!(machine.sessions().len(), 1);
}

#[test]
fn duplicate_service_name_is_rejected() {
    let mut machine = SessionMachine::new();
    let duplicate = name("duplicate");
    machine.step(tick(1), command(Command::Listen(listen("duplicate"))));
    let before = machine
        .service(&duplicate)
        .expect("registered service")
        .generation();

    let effects = machine.step(tick(2), command(Command::Listen(listen("duplicate"))));
    assert_eq!(machine.services().len(), 1);
    assert_eq!(
        machine.service(&duplicate).expect("service").generation(),
        before
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::Error {
            code: ErrorCode::InvalidSpec,
            ..
        }]
    ));

    machine.step(
        tick(3),
        command(Command::Connect(connect("conn", Some(device("PEER-A"))))),
    );
    let effects = machine.step(tick(4), command(Command::Listen(listen("conn"))));
    assert!(matches!(
        effects.as_slice(),
        [Effect::Error {
            code: ErrorCode::InvalidSpec,
            ..
        }]
    ));
    assert_eq!(machine.services().len(), 1);
    assert_eq!(machine.attempts().len(), 1);

    let effects = machine.step(
        tick(5),
        command(Command::Connect(connect("duplicate", None))),
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::Error {
            code: ErrorCode::InvalidSpec,
            ..
        }]
    ));
    assert_eq!(machine.attempts().len(), 1);
}

#[test]
fn generations_strictly_increase_on_restart() {
    let mut machine = SessionMachine::new();
    let service = name("service");

    machine.step(tick(1), command(Command::Listen(listen("service"))));
    let first = machine.service(&service).expect("first").generation();
    let first_job = machine.service(&service).expect("first").job_id().clone();
    machine.step(
        tick(2),
        command(Command::Stop(StopTarget::Job(first_job.clone()))),
    );
    assert!(machine.services().is_empty());

    machine.step(tick(3), command(Command::Listen(listen("service"))));
    let second = machine.service(&service).expect("second").generation();
    let second_job = machine.service(&service).expect("second").job_id().clone();
    assert!(second > first);
    assert_ne!(second_job, first_job);

    machine.step(
        tick(4),
        command(Command::Stop(StopTarget::Name(service.clone()))),
    );
    machine.step(tick(5), command(Command::Listen(listen("service"))));
    let third = machine.service(&service).expect("third").generation();
    assert!(third > second);
    assert_eq!(first, generation(1));
    assert_eq!(second, generation(2));
    assert_eq!(third, generation(3));
}

#[test]
fn stale_completion_is_dropped_without_state_change() {
    let mut machine = SessionMachine::new();
    let service = name("service");
    let current = listen_service(&mut machine, listen("service"));
    let peer_a = peer("PEER-A");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let session_id = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(10),
        &service,
        current,
        request(1),
        peer_a.clone(),
    );
    let opened = machine
        .session(&session_id)
        .expect("session")
        .last_activity();
    let queued_before = machine.pending_effects().len();

    let future = generation(current.get() + 1);
    let effects = machine.step(tick(20), activity(session_id.clone(), future));
    assert!(effects.is_empty());
    assert_eq!(
        machine
            .session(&session_id)
            .expect("session")
            .last_activity(),
        opened
    );
    assert_eq!(machine.pending_effects().len(), queued_before);

    let other_session = session(8);
    let effects = machine.step(tick(30), activity(other_session.clone(), current));
    assert!(effects.is_empty());
    assert!(machine.session(&other_session).is_none());
    assert_eq!(machine.sessions().len(), 1);
    assert_eq!(
        machine
            .session(&session_id)
            .expect("session")
            .last_activity(),
        opened
    );

    let fresh_session = session(9);
    let effects = machine.step(
        tick(40),
        establish(
            fresh_session.clone(),
            future,
            service.clone(),
            peer_a.device_id().clone(),
        ),
    );
    assert!(effects.is_empty());
    assert!(machine.session(&fresh_session).is_none());
    assert_eq!(machine.sessions().len(), 1);

    let effects = machine.step(tick(50), activity(session_id.clone(), current));
    assert!(effects.is_empty());
    assert_eq!(
        machine
            .session(&session_id)
            .expect("session")
            .last_activity(),
        tick(50)
    );
}

#[test]
fn stop_removes_service_and_emits_cleanup_once() {
    let mut machine = SessionMachine::new();
    let alpha = name("alpha");
    let beta = name("beta");
    let alpha_generation = listen_service(&mut machine, listen_multi("alpha", 2));
    let beta_generation = listen_service(&mut machine, listen("beta"));
    let peer_a = peer("PEER-A");
    let peer_b = peer("PEER-B");
    let mut authorizer = authorizer_for(&[peer_a.clone(), peer_b.clone()]);
    let alpha_one = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(3),
        &alpha,
        alpha_generation,
        request(1),
        peer_a.clone(),
    );
    let alpha_two = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(4),
        &alpha,
        alpha_generation,
        request(2),
        peer_b,
    );
    let beta_one = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(5),
        &beta,
        beta_generation,
        request(3),
        peer_a,
    );

    let effects = machine.step(
        tick(10),
        command(Command::Stop(StopTarget::Name(alpha.clone()))),
    );
    assert!(machine.service(&alpha).is_none());
    assert!(machine.service(&beta).is_some());
    assert_eq!(machine.sessions().len(), 1);
    assert!(machine.sessions().contains_key(&beta_one));
    assert!(matches!(effects.first(), Some(Effect::StopListener { .. })));
    assert_eq!(
        effects
            .iter()
            .filter(|effect| matches!(effect, Effect::StopListener { .. }))
            .count(),
        1
    );
    let closed: Vec<SessionId> = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::CloseSession {
                session_id, reason, ..
            } => {
                assert_eq!(*reason, CloseReason::ServiceStopped);
                Some(session_id.clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(closed.len(), 2);
    assert_eq!(closed, vec![alpha_one, alpha_two]);
    assert!(effects.iter().all(|effect| !matches!(
        effect,
        Effect::CloseSession { session_id, .. } if *session_id == beta_one
    )));

    let repeated = machine.step(tick(11), command(Command::Stop(StopTarget::Name(alpha))));
    assert!(matches!(
        repeated.as_slice(),
        [Effect::Error {
            code: ErrorCode::InvalidSpec,
            ..
        }]
    ));
    assert!(
        repeated
            .iter()
            .all(|effect| !matches!(effect, Effect::CloseSession { .. }))
    );

    let unknown_job = JobId::new("no-such-job").expect("valid job id");
    let unknown = machine.step(
        tick(12),
        command(Command::Stop(StopTarget::Job(unknown_job))),
    );
    assert!(matches!(
        unknown.as_slice(),
        [Effect::Error {
            code: ErrorCode::InvalidSpec,
            ..
        }]
    ));

    let beta_job = machine.service(&beta).expect("beta").job_id().clone();
    let stop_beta = machine.step(tick(13), command(Command::Stop(StopTarget::Job(beta_job))));
    assert_eq!(
        stop_beta
            .iter()
            .filter(|effect| matches!(effect, Effect::CloseSession { .. }))
            .count(),
        1
    );
    assert!(machine.sessions().is_empty());
    assert!(machine.services().is_empty());
}

#[test]
fn revoke_emits_teardown_for_matching_peer_only() {
    let mut machine = SessionMachine::new();
    let alpha = name("alpha");
    let beta = name("beta");
    let alpha_generation = listen_service(&mut machine, listen_multi("alpha", 2));
    let beta_generation = listen_service(&mut machine, listen_multi("beta", 2));
    let peer_a = peer("PEER-A");
    let peer_b = peer("PEER-B");
    let mut authorizer = authorizer_for(&[peer_a.clone(), peer_b.clone()]);
    let alpha_a = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(3),
        &alpha,
        alpha_generation,
        request(1),
        peer_a.clone(),
    );
    let alpha_b = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(4),
        &alpha,
        alpha_generation,
        request(2),
        peer_b.clone(),
    );
    let beta_a = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(5),
        &beta,
        beta_generation,
        request(3),
        peer_a.clone(),
    );
    let beta_b = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(6),
        &beta,
        beta_generation,
        request(4),
        peer_b.clone(),
    );
    machine.step(
        tick(7),
        command(Command::Connect(connect(
            "attempt-a",
            Some(peer_a.device_id().clone()),
        ))),
    );

    let effects = machine.step(
        tick(10),
        command(Command::Revoke(peer_a.device_id().clone())),
    );
    let teardowns: Vec<(SessionId, DeviceId)> = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::TeardownPeer {
                session_id, peer, ..
            } => Some((session_id.clone(), peer.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(teardowns.len(), 2);
    assert!(
        teardowns
            .iter()
            .all(|(_, peer)| *peer == *peer_a.device_id())
    );
    assert!(
        teardowns
            .iter()
            .any(|(session_id, _)| *session_id == alpha_a)
    );
    assert!(
        teardowns
            .iter()
            .any(|(session_id, _)| *session_id == beta_a)
    );
    assert!(effects.iter().all(|effect| !matches!(
        effect,
        Effect::TeardownPeer { peer, .. } if *peer == *peer_b.device_id()
    )));
    assert!(effects.iter().any(|effect| matches!(
        effect,
        Effect::CancelConnect {
            reason: CancelReason::PeerRevoked,
            ..
        }
    )));

    assert!(machine.session(&alpha_a).is_none());
    assert!(machine.session(&beta_a).is_none());
    assert!(machine.session(&alpha_b).is_some());
    assert!(machine.session(&beta_b).is_some());
    assert_eq!(machine.sessions().len(), 2);
    assert!(machine.attempts().is_empty());
    assert_eq!(machine.services().len(), 2);
}

#[test]
fn stale_session_established_after_close_is_dropped() {
    let mut machine = SessionMachine::new();
    let service = name("svc");
    let current = listen_service(&mut machine, listen("svc"));
    let peer_a = peer("PEER-A");
    let mut authorizer = authorizer_for(std::slice::from_ref(&peer_a));
    let active = authorize_session(
        &mut machine,
        &mut authorizer,
        tick(10),
        &service,
        current,
        request(1),
        peer_a.clone(),
    );
    let closed = machine.step(
        tick(20),
        Input::Event(Event::ExplicitClose {
            session_id: active.clone(),
            generation: current,
        }),
    );
    assert_eq!(count_release(&closed), 1);
    assert_eq!(machine.available_slots(&service), Some(1));

    let stale = machine.step(
        tick(21),
        establish(
            active.clone(),
            current,
            service.clone(),
            peer_a.device_id().clone(),
        ),
    );
    assert!(stale.is_empty());
    assert!(machine.session(&active).is_none());
    assert!(machine.sessions().is_empty());
    assert_eq!(
        machine.admission_state(&active),
        Some(AdmissionState::Closed)
    );
    assert_eq!(machine.available_slots(&service), Some(1));

    let grant = machine.step(
        tick(30),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(2),
            generation: current,
            peer: peer_a.clone(),
        }),
    );
    let reserved = grant
        .iter()
        .find_map(|effect| match effect {
            Effect::SendGrant { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .expect("reserved grant");
    let cancelled = machine.step(
        tick(31),
        Input::Event(Event::Cancel {
            session_id: reserved.clone(),
            generation: current,
        }),
    );
    assert_eq!(count_release(&cancelled), 1);
    let stale_after_cancel = machine.step(
        tick(32),
        establish(
            reserved.clone(),
            current,
            service.clone(),
            peer_a.device_id().clone(),
        ),
    );
    assert!(stale_after_cancel.is_empty());
    assert!(machine.session(&reserved).is_none());
    assert!(machine.sessions().is_empty());
    assert_eq!(
        machine.admission_state(&reserved),
        Some(AdmissionState::Closed)
    );
    assert_eq!(machine.available_slots(&service), Some(1));

    let fresh = machine.step(
        tick(40),
        Input::Event(Event::Reserve {
            service,
            request_id: request(3),
            generation: current,
            peer: peer_a,
        }),
    );
    assert!(matches!(
        fresh.as_slice(),
        [Effect::SendGrant { session_id, .. }]
            if *session_id != active && *session_id != reserved
    ));
    assert_eq!(machine.available_slots(&name("svc")), Some(0));
}

#[test]
fn connect_attempt_can_be_cancelled() {
    let mut machine = SessionMachine::new();
    let peer = device("PEER-A");
    let start = machine.step(
        tick(1),
        command(Command::Connect(connect("job-a", Some(peer.clone())))),
    );
    assert!(matches!(
        start.as_slice(),
        [Effect::StartConnect {
            selected_device: Some(selected),
            ..
        }] if *selected == peer
    ));
    assert_eq!(machine.attempts().len(), 1);
    let (attempt_id, request_id, selected) = {
        let attempt = machine.attempts().values().next().expect("attempt");
        (
            attempt.attempt_id().clone(),
            attempt.request_id().clone(),
            attempt.selected_device().cloned(),
        )
    };
    assert_eq!(selected, Some(peer.clone()));
    assert!(machine.attempt_by_request(&request_id).is_some());

    let cancelled = machine.step(tick(2), command(Command::CancelAttempt(attempt_id.clone())));
    assert!(matches!(
        cancelled.as_slice(),
        [Effect::CancelConnect {
            attempt_id: id,
            reason: CancelReason::Cancelled,
            ..
        }] if *id == attempt_id
    ));
    assert!(machine.attempts().is_empty());

    let unknown = machine.step(tick(3), command(Command::CancelAttempt(attempt_id)));
    assert!(matches!(
        unknown.as_slice(),
        [Effect::Error {
            code: ErrorCode::InvalidSpec,
            ..
        }]
    ));

    machine.step(tick(4), command(Command::Connect(connect("job-b", None))));
    let request_b = machine
        .attempts()
        .values()
        .next()
        .expect("attempt")
        .request_id()
        .clone();
    let cancelled = machine.step(tick(5), command(Command::CancelRequest(request_b)));
    assert!(matches!(
        cancelled.as_slice(),
        [Effect::CancelConnect {
            reason: CancelReason::Cancelled,
            ..
        }]
    ));
    assert!(machine.attempts().is_empty());

    machine.step(
        tick(6),
        command(Command::Connect(connect("job-c", Some(peer)))),
    );
    let stopped = machine.step(
        tick(7),
        command(Command::Stop(StopTarget::Name(name("job-c")))),
    );
    assert!(matches!(
        stopped.as_slice(),
        [Effect::CancelConnect {
            reason: CancelReason::ServiceStopped,
            ..
        }]
    ));
    assert!(machine.attempts().is_empty());

    machine.step(tick(8), command(Command::Connect(connect("job-d", None))));
    let duplicate = machine.step(tick(9), command(Command::Connect(connect("job-d", None))));
    assert!(matches!(
        duplicate.as_slice(),
        [Effect::Error {
            code: ErrorCode::InvalidSpec,
            ..
        }]
    ));
    assert_eq!(machine.attempts().len(), 1);
}

fn script() -> Vec<(Tick, Input)> {
    let peer = device("PEER-A");
    let alpha = name("alpha");
    let beta = name("beta");
    let current = generation(1);
    vec![
        (tick(1), command(Command::Listen(listen("alpha")))),
        (tick(2), command(Command::Listen(listen("beta")))),
        (
            tick(3),
            command(Command::Connect(connect("conn", Some(peer.clone())))),
        ),
        (
            tick(4),
            establish(session(1), current, alpha.clone(), peer.clone()),
        ),
        (tick(5), activity(session(1), current)),
        (tick(6), Input::Timer(TimerTick::Tick)),
        (tick(7), activity(session(1), generation(99))),
        (tick(8), command(Command::Stop(StopTarget::Name(beta)))),
        (tick(9), command(Command::Revoke(peer))),
    ]
}

fn run_script() -> (SessionMachine, Vec<Vec<Effect>>) {
    let mut machine = SessionMachine::new();
    let trace = script()
        .into_iter()
        .map(|(at, input)| machine.step(at, input))
        .collect();
    (machine, trace)
}

#[test]
fn same_inputs_produce_same_effects() {
    let (mut first, first_trace) = run_script();
    let (second, second_trace) = run_script();

    assert_eq!(first_trace, second_trace);
    assert_eq!(first.services(), second.services());
    assert_eq!(first.sessions(), second.sessions());
    assert_eq!(first.attempts(), second.attempts());
    assert_eq!(first.pending_effects(), second.pending_effects());

    let flattened: Vec<Effect> = first_trace.iter().flatten().cloned().collect();
    assert_eq!(first.pending_effects(), flattened.as_slice());
    let drained = first.drain_effects();
    assert_eq!(drained, flattened);
    assert!(first.pending_effects().is_empty());
}
