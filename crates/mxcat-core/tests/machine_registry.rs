// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Integration coverage for the deterministic session-machine registry slice.

#![forbid(unsafe_code)]

use mxcat_core::{
    BindSpec, CancelReason, CloseReason, Command, Completion, CompletionPayload, ConnectSpec,
    DeviceId, Effect, ErrorCode, Generation, Input, JobId, ListenSpec, ServiceName, SessionId,
    SessionMachine, StopTarget, TargetEndpoint, Tick, TimerTick,
};

fn name(value: &str) -> ServiceName {
    ServiceName::new(value).expect("valid service name")
}

fn device(value: &str) -> DeviceId {
    DeviceId::new(value).expect("valid device id")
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
    let alpha_session = session(1);
    let beta_session = session(2);
    machine.step(
        tick(3),
        establish(
            alpha_session.clone(),
            alpha_generation,
            alpha.clone(),
            device("PEER-A"),
        ),
    );
    machine.step(
        tick(4),
        establish(
            beta_session.clone(),
            beta_generation,
            beta.clone(),
            device("PEER-B"),
        ),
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
    machine.step(tick(1), command(Command::Listen(listen("service"))));
    let current = machine.service(&service).expect("service").generation();
    let session_id = session(7);
    let peer = device("PEER-A");
    machine.step(
        tick(10),
        establish(session_id.clone(), current, service.clone(), peer.clone()),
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
        establish(fresh_session.clone(), future, service.clone(), peer),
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
    machine.step(tick(1), command(Command::Listen(listen("alpha"))));
    machine.step(tick(2), command(Command::Listen(listen("beta"))));
    let alpha_generation = machine.service(&alpha).expect("alpha").generation();
    let beta_generation = machine.service(&beta).expect("beta").generation();
    let alpha_one = session(1);
    let alpha_two = session(2);
    let beta_one = session(3);
    machine.step(
        tick(3),
        establish(
            alpha_one.clone(),
            alpha_generation,
            alpha.clone(),
            device("PEER-A"),
        ),
    );
    machine.step(
        tick(4),
        establish(
            alpha_two.clone(),
            alpha_generation,
            alpha.clone(),
            device("PEER-B"),
        ),
    );
    machine.step(
        tick(5),
        establish(
            beta_one.clone(),
            beta_generation,
            beta.clone(),
            device("PEER-A"),
        ),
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
    machine.step(tick(1), command(Command::Listen(listen("alpha"))));
    machine.step(tick(2), command(Command::Listen(listen("beta"))));
    let alpha_generation = machine.service(&alpha).expect("alpha").generation();
    let beta_generation = machine.service(&beta).expect("beta").generation();
    let peer_a = device("PEER-A");
    let peer_b = device("PEER-B");
    let alpha_a = session(1);
    let alpha_b = session(2);
    let beta_a = session(3);
    let beta_b = session(4);
    for (session_id, generation, service, peer, at) in [
        (&alpha_a, alpha_generation, &alpha, &peer_a, 3),
        (&alpha_b, alpha_generation, &alpha, &peer_b, 4),
        (&beta_a, beta_generation, &beta, &peer_a, 5),
        (&beta_b, beta_generation, &beta, &peer_b, 6),
    ] {
        machine.step(
            tick(at),
            establish(
                session_id.clone(),
                generation,
                service.clone(),
                peer.clone(),
            ),
        );
    }
    machine.step(
        tick(7),
        command(Command::Connect(connect("attempt-a", Some(peer_a.clone())))),
    );

    let effects = machine.step(tick(10), command(Command::Revoke(peer_a.clone())));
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
    assert!(teardowns.iter().all(|(_, peer)| *peer == peer_a));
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
        Effect::TeardownPeer { peer, .. } if *peer == peer_b
    )));
    assert!(matches!(
        effects.as_slice(),
        [
            Effect::TeardownPeer { .. },
            Effect::TeardownPeer { .. },
            Effect::CancelConnect {
                reason: CancelReason::PeerRevoked,
                ..
            }
        ]
    ));

    assert!(machine.session(&alpha_a).is_none());
    assert!(machine.session(&beta_a).is_none());
    assert!(machine.session(&alpha_b).is_some());
    assert!(machine.session(&beta_b).is_some());
    assert_eq!(machine.sessions().len(), 2);
    assert!(machine.attempts().is_empty());
    assert_eq!(machine.services().len(), 2);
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
