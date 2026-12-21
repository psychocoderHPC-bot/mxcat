// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Deterministic discovery, conflict, waiting, restart and failover coverage
//! for the T4b1c core slice.

#![forbid(unsafe_code)]

use mxcat_core::lease::ManualClock;
use mxcat_core::model::{PeerApproval, PeerVerification};
use mxcat_core::{
    AttemptId, AuthorizationMethod, AuthorizerDecision, BUSY_RETRY_DELAY, BUSY_RETRY_JITTER_MAX,
    BindSpec, CancelReason, CloseReason, Command, Completion, CompletionPayload, ConnectPhase,
    ConnectSpec, DeviceId, DeviceV1Authorizer, DiscoveryOffer, DiscoveryOffers, DiscoveryQuery,
    DurationMs, Effect, ErrorCode, Event, Generation, Input, ListenSpec, ListenerPolicy,
    MAX_DISCOVERY_OFFERS, Mode, MonotonicClock, MonotonicMs, Port, RequestId, ReserveRefusal,
    ServiceName, SessionAuthorizer, SessionId, SessionMachine, StopTarget, TargetConnectOutcome,
    TargetEndpoint, Tick, TimerTick, VerifiedPeer, VerifiedSessionContext, busy_retry_jitter,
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

fn port(value: u16) -> Port {
    Port::new(value).expect("nonzero port")
}

fn tick_at(clock: &ManualClock, milliseconds: u64) -> Tick {
    let current = clock.now().as_millis();
    if milliseconds > current {
        clock.advance(ms(milliseconds - current));
    }
    Tick::from_millis(clock.now().as_millis())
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

fn connect_with(
    service: &str,
    selected: Option<DeviceId>,
    discovery_timeout: DurationMs,
    wait: DurationMs,
) -> ConnectSpec {
    ConnectSpec::new(name(service), BindSpec::default())
        .expect("valid connect spec")
        .with_peer(selected)
        .expect("valid peer")
        .with_discovery_timeout(discovery_timeout)
        .expect("positive discovery timeout")
        .with_wait(wait)
        .expect("valid wait")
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

fn start_connect(
    machine: &mut SessionMachine,
    now: Tick,
    spec: ConnectSpec,
) -> (RequestId, AttemptId) {
    let effects = machine.step(now, Input::Command(Command::Connect(spec)));
    match effects.as_slice() {
        [
            Effect::StartConnect {
                attempt_id,
                request_id,
                ..
            },
        ] => (request_id.clone(), attempt_id.clone()),
        other => panic!("unexpected connect effects: {other:?}"),
    }
}

fn offer(
    service: &str,
    request_id: RequestId,
    generation: Generation,
    peer: VerifiedPeer,
    port_value: Port,
    mode: Mode,
    available: bool,
) -> DiscoveryOffer {
    DiscoveryOffer::new(
        name(service),
        request_id,
        generation,
        peer,
        port_value,
        mode,
        available,
    )
}

fn simple_offer(
    service: &str,
    request_id: RequestId,
    generation: Generation,
    peer: VerifiedPeer,
    available: bool,
) -> DiscoveryOffer {
    offer(
        service,
        request_id,
        generation,
        peer,
        port(8080),
        Mode::Exclusive,
        available,
    )
}

fn reserve_call(effects: &[Effect]) -> (RequestId, DeviceId, Generation, Port, Mode, bool) {
    effects
        .iter()
        .find_map(|effect| match effect {
            Effect::SendReserve {
                request_id,
                peer,
                generation,
                port,
                mode,
                available,
                ..
            } => Some((
                request_id.clone(),
                peer.clone(),
                *generation,
                *port,
                *mode,
                *available,
            )),
            _ => None,
        })
        .expect("SendReserve effect")
}

fn wait_busy(effects: &[Effect]) -> (RequestId, Tick, Tick, u32) {
    effects
        .iter()
        .find_map(|effect| match effect {
            Effect::WaitBusy {
                request_id,
                retry_at,
                wait_deadline,
                retries,
                ..
            } => Some((request_id.clone(), *retry_at, *wait_deadline, *retries)),
            _ => None,
        })
        .expect("WaitBusy effect")
}

fn connect_failed(effects: &[Effect]) -> (ErrorCode, Vec<DeviceId>, RequestId) {
    effects
        .iter()
        .find_map(|effect| match effect {
            Effect::ConnectFailed {
                code,
                device_ids,
                request_id,
                ..
            } => Some((*code, device_ids.clone(), request_id.clone())),
            _ => None,
        })
        .expect("ConnectFailed effect")
}

fn send_discover(effects: &[Effect]) -> (RequestId, Option<DeviceId>) {
    effects
        .iter()
        .find_map(|effect| match effect {
            Effect::SendDiscover {
                request_id,
                selected_device,
                ..
            } => Some((request_id.clone(), selected_device.clone())),
            _ => None,
        })
        .expect("SendDiscover effect")
}

fn activate_granted_session(
    machine: &mut SessionMachine,
    authorizer: &mut DeviceV1Authorizer,
    now: Tick,
    session_id: SessionId,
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
    machine.step(
        now,
        Input::Completion(Completion::new(
            session_id,
            generation,
            CompletionPayload::AuthorizationDecided {
                challenge_id: None,
                decision,
            },
        )),
    )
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
    let ready = activate_granted_session(
        machine,
        authorizer,
        now,
        session_id.clone(),
        generation,
        peer,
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

fn no_connect_side_effects(effects: &[Effect]) -> bool {
    effects.iter().all(|effect| {
        !matches!(
            effect,
            Effect::StartConnect { .. }
                | Effect::SendDiscover { .. }
                | Effect::SendReserve { .. }
                | Effect::SendGrant { .. }
                | Effect::StartListener { .. }
                | Effect::AcceptStream { .. }
        )
    })
}

#[test]
fn t04_untrusted_forged_and_invalid_offers_are_ignored() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (request_id, _) = start_connect(
        &mut machine,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(0)),
    );
    let trusted = peer("PEER-A");
    let unverified = VerifiedPeer::from_adapter(
        device("PEER-B"),
        "fp-b",
        PeerVerification::Unverified,
        PeerApproval::Approved,
    )
    .expect("peer observation");
    let forged = VerifiedPeer::from_adapter(
        device("PEER-A"),
        "fp-forged",
        PeerVerification::Unknown,
        PeerApproval::Unknown,
    )
    .expect("peer observation");
    let unapproved = VerifiedPeer::from_adapter(
        device("PEER-C"),
        "fp-c",
        PeerVerification::Verified,
        PeerApproval::Unapproved,
    )
    .expect("peer observation");
    let generation = gen_id(1);
    let at = tick_at(&clock, 1_000);

    let invalid_offers = [
        simple_offer("foo", request_id.clone(), generation, unverified, true),
        simple_offer("foo", request_id.clone(), generation, forged.clone(), true),
        simple_offer("foo", request_id.clone(), generation, unapproved, true),
        offer(
            "foo",
            request_id.clone(),
            generation,
            trusted.clone(),
            port(8080),
            Mode::Multi { max_clients: 0 },
            true,
        ),
        simple_offer(
            "other",
            request_id.clone(),
            generation,
            trusted.clone(),
            true,
        ),
        simple_offer("foo", request(99), generation, trusted.clone(), true),
    ];
    for invalid in invalid_offers {
        let effects = machine.step(at, Input::Event(Event::DiscoveryOffer { offer: invalid }));
        assert!(effects.is_empty());
    }
    assert_eq!(machine.attempts().len(), 1);

    let deadline = tick_at(&clock, 3_000);
    let effects = machine.step(deadline, Input::Timer(TimerTick::Tick));
    let (code, devices, _) = connect_failed(&effects);
    assert_eq!(code, ErrorCode::NoResponse);
    assert!(devices.is_empty());
    assert!(effects.iter().all(|effect| !matches!(
        effect,
        Effect::SendReserve { .. } | Effect::SendDiscover { .. }
    )));
    assert!(machine.attempts().is_empty());
    assert!(machine.sessions().is_empty());
    assert!(machine.admissions().is_empty());
    assert!(
        machine
            .step(tick_at(&clock, 10_000), Input::Timer(TimerTick::Tick))
            .is_empty()
    );

    // Listener-side unverified provenance never produces an offer or grant.
    let mut listener = SessionMachine::new();
    let generation = listen_service(&mut listener, listen("foo"));
    let untrusted = VerifiedPeer::from_adapter(
        device("BAD"),
        "fp-bad",
        PeerVerification::Unverified,
        PeerApproval::Approved,
    )
    .expect("peer observation");
    let offer_request = request(1);
    let effects = listener.step(
        Tick::ZERO,
        Input::Event(Event::Offer {
            service: name("foo"),
            request_id: offer_request.clone(),
            generation,
            peer: untrusted.clone(),
        }),
    );
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Effect::SendOffer { .. }))
    );
    let effects = listener.step(
        Tick::ZERO,
        Input::Event(Event::ListServices {
            request_id: request(2),
            peer: untrusted.clone(),
        }),
    );
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Effect::SendOffer { .. }))
    );
    let effects = listener.step(
        Tick::ZERO,
        Input::Event(Event::Reserve {
            service: name("foo"),
            request_id: request(3),
            generation,
            peer: untrusted,
        }),
    );
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Effect::SendGrant { .. }))
    );
    assert!(listener.sessions().is_empty());
    assert!(listener.admissions().is_empty());
}

#[test]
fn t06_two_owners_are_ambiguous_then_explicit_device_selection_resolves() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (request_id, _) = start_connect(
        &mut machine,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(0)),
    );
    let owner_a = peer("OWNER-A");
    let owner_b = peer("OWNER-B");
    let generation = gen_id(1);
    let at = tick_at(&clock, 1_000);
    for candidate in [
        simple_offer("foo", request_id.clone(), generation, owner_a.clone(), true),
        simple_offer(
            "foo",
            request_id.clone(),
            generation,
            owner_b.clone(),
            false,
        ),
    ] {
        let effects = machine.step(at, Input::Event(Event::DiscoveryOffer { offer: candidate }));
        assert!(effects.is_empty());
    }
    let deadline = tick_at(&clock, 3_000);
    let effects = machine.step(deadline, Input::Timer(TimerTick::Tick));
    let (code, devices, _) = connect_failed(&effects);
    assert_eq!(code, ErrorCode::Ambiguous);
    assert_eq!(devices, vec![device("OWNER-A"), device("OWNER-B")]);
    assert!(matches!(
        effects.as_slice(),
        [Effect::ConnectFailed { detail, .. }]
            if detail.contains("OWNER-A") && detail.contains("OWNER-B")
    ));
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Effect::SendReserve { .. }))
    );
    assert!(machine.attempts().is_empty());

    // Explicit --device resolves the ambiguity and ignores the other owner.
    let (second_request, _) = start_connect(
        &mut machine,
        deadline,
        connect_with("foo", Some(device("OWNER-B")), ms(3_000), ms(0)),
    );
    let at = tick_at(&clock, 4_000);
    for candidate in [
        simple_offer("foo", second_request.clone(), generation, owner_a, true),
        simple_offer("foo", second_request.clone(), generation, owner_b, false),
    ] {
        machine.step(at, Input::Event(Event::DiscoveryOffer { offer: candidate }));
    }
    let effects = machine.step(tick_at(&clock, 6_100), Input::Timer(TimerTick::Tick));
    let (reserve_request, selected, selected_generation, selected_port, mode, available) =
        reserve_call(&effects);
    assert_ne!(reserve_request, second_request);
    assert_eq!(selected, device("OWNER-B"));
    assert_eq!(selected_generation, generation);
    assert_eq!(selected_port, port(8080));
    assert_eq!(mode, Mode::Exclusive);
    assert!(!available);
    let attempt = machine.attempts().values().next().expect("attempt");
    assert_eq!(attempt.selected_device(), Some(&device("OWNER-B")));
}

#[test]
fn discovery_timeout_retry_uses_fresh_request_id_within_wait_budget() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (first_request, attempt_id) = start_connect(
        &mut machine,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(150_000)),
    );
    assert!(
        machine
            .step(tick_at(&clock, 2_999), Input::Timer(TimerTick::Tick))
            .is_empty()
    );

    let at = tick_at(&clock, 3_000);
    let effects = machine.step(at, Input::Timer(TimerTick::Tick));
    let (retry_request, pinned) = send_discover(&effects);
    assert_ne!(retry_request, first_request);
    assert!(pinned.is_none());
    assert_eq!(
        machine.attempt(&attempt_id).expect("attempt").request_id(),
        &retry_request
    );
    assert!(machine.attempt_by_request(&first_request).is_none());
    assert!(machine.attempt_by_request(&retry_request).is_some());
    assert!(matches!(
        machine.attempt(&attempt_id).expect("attempt").phase(),
        ConnectPhase::Discovering {
            retry_used: true,
            deadline,
            ..
        } if *deadline == Tick::from_millis(6_000)
    ));

    // A reply carrying the old discovery request id is late and ignored.
    let late = simple_offer("foo", first_request, gen_id(1), peer("OWNER-A"), true);
    assert!(
        machine
            .step(
                tick_at(&clock, 3_100),
                Input::Event(Event::DiscoveryOffer { offer: late })
            )
            .is_empty()
    );
    assert!(
        machine
            .step(tick_at(&clock, 5_999), Input::Timer(TimerTick::Tick))
            .is_empty()
    );
    let effects = machine.step(tick_at(&clock, 6_000), Input::Timer(TimerTick::Tick));
    let (code, devices, _) = connect_failed(&effects);
    assert_eq!(code, ErrorCode::NoResponse);
    assert!(devices.is_empty());
    assert!(machine.attempts().is_empty());
    assert!(
        machine
            .step(tick_at(&clock, 20_000), Input::Timer(TimerTick::Tick))
            .is_empty()
    );

    // A small wait budget caps the retry collection window.
    let mut limited = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (first_request, _) = start_connect(
        &mut limited,
        Tick::ZERO,
        connect_with("bar", None, ms(3_000), ms(4_000)),
    );
    let effects = limited.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (fresh, _) = send_discover(&effects);
    assert_ne!(fresh, first_request);
    assert!(matches!(
        limited.attempts().values().next().expect("attempt").phase(),
        ConnectPhase::Discovering { deadline, .. } if *deadline == Tick::from_millis(4_000)
    ));
    assert!(
        limited
            .step(tick_at(&clock, 3_999), Input::Timer(TimerTick::Tick))
            .is_empty()
    );
    let effects = limited.step(tick_at(&clock, 4_000), Input::Timer(TimerTick::Tick));
    assert_eq!(connect_failed(&effects).0, ErrorCode::NoResponse);
    assert!(limited.attempts().is_empty());
}

#[test]
fn busy_retry_timing_jitter_bound_wait_zero_and_budget_expiry() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (discover_request, attempt_id) = start_connect(
        &mut machine,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(150_000)),
    );
    let owner = peer("OWNER-A");
    let generation = gen_id(1);
    machine.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", discover_request, generation, owner.clone(), false),
        }),
    );
    let effects = machine.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (first_reserve, selected, _, _, _, _) = reserve_call(&effects);
    assert_eq!(selected, device("OWNER-A"));

    let busy_at = tick_at(&clock, 3_000);
    let effects = machine.step(
        busy_at,
        Input::Event(Event::ReserveRefused {
            service: name("foo"),
            request_id: first_reserve.clone(),
            generation,
            peer: owner.clone(),
            reason: ReserveRefusal::Busy,
            retry_after: None,
        }),
    );
    let (waited_request, retry_at, wait_deadline, retries) = wait_busy(&effects);
    assert_eq!(waited_request, first_reserve);
    assert_eq!(wait_deadline, Tick::from_millis(150_000));
    assert_eq!(retries, 1);
    let delay = retry_at.as_millis() - busy_at.as_millis();
    assert!((5_000..=5_000 + BUSY_RETRY_JITTER_MAX.as_millis()).contains(&delay));

    let jitter = busy_retry_jitter(&attempt_id, 0);
    assert!(jitter <= BUSY_RETRY_JITTER_MAX);
    assert_eq!(jitter, busy_retry_jitter(&attempt_id, 0));

    assert!(
        machine
            .step(
                Tick::from_millis(retry_at.as_millis() - 1),
                Input::Timer(TimerTick::Tick)
            )
            .is_empty()
    );
    let retry_effects = machine.step(retry_at, Input::Timer(TimerTick::Tick));
    let (second_reserve, selected, _, _, _, _) = reserve_call(&retry_effects);
    assert_ne!(second_reserve, first_reserve);
    assert_eq!(selected, device("OWNER-A"));
    assert_eq!(
        machine.attempt(&attempt_id).expect("attempt").request_id(),
        &second_reserve
    );

    // A shorter advertised delay cannot undercut the 5 s base; a second
    // retry keeps the wait bounded by the same jitter interval.
    let busy_again = retry_at;
    let effects = machine.step(
        busy_again,
        Input::Event(Event::ReserveRefused {
            service: name("foo"),
            request_id: second_reserve,
            generation,
            peer: owner.clone(),
            reason: ReserveRefusal::Busy,
            retry_after: Some(ms(1_000)),
        }),
    );
    let (_, retry_again, _, retries) = wait_busy(&effects);
    assert_eq!(retries, 2);
    let second_delay = retry_again.as_millis() - busy_again.as_millis();
    assert!((5_000..=5_000 + BUSY_RETRY_JITTER_MAX.as_millis()).contains(&second_delay));

    let effects = machine.step(tick_at(&clock, 150_000), Input::Timer(TimerTick::Tick));
    let (code, devices, _) = connect_failed(&effects);
    assert_eq!(code, ErrorCode::Busy);
    assert_eq!(devices, vec![device("OWNER-A")]);
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Effect::SendReserve { .. }))
    );
    assert!(machine.attempts().is_empty());
    assert!(
        machine
            .step(tick_at(&clock, 160_000), Input::Timer(TimerTick::Tick))
            .is_empty()
    );

    // --wait 0 allows the initial discovery and one reservation only.
    let mut no_wait = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (discover_request, _) = start_connect(
        &mut no_wait,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(0)),
    );
    no_wait.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", discover_request, generation, owner.clone(), false),
        }),
    );
    let effects = no_wait.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (reserve_request, _, _, _, _, _) = reserve_call(&effects);
    let effects = no_wait.step(
        tick_at(&clock, 3_000),
        Input::Event(Event::ReserveRefused {
            service: name("foo"),
            request_id: reserve_request,
            generation,
            peer: owner,
            reason: ReserveRefusal::Busy,
            retry_after: None,
        }),
    );
    assert_eq!(connect_failed(&effects).0, ErrorCode::Busy);
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Effect::WaitBusy { .. }))
    );
    assert!(no_wait.attempts().is_empty());
    assert!(
        no_wait
            .step(tick_at(&clock, 10_000), Input::Timer(TimerTick::Tick))
            .is_empty()
    );
}

#[test]
fn cancel_is_immediate_and_late_offers_cannot_redirect_selection() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (request_id, attempt_id) = start_connect(
        &mut machine,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(150_000)),
    );
    let at = tick_at(&clock, 100);
    let cancelled = machine.step(at, Input::Command(Command::CancelAttempt(attempt_id)));
    assert!(matches!(
        cancelled.as_slice(),
        [Effect::CancelConnect {
            reason: CancelReason::Cancelled,
            selected_device: None,
            ..
        }]
    ));
    assert!(machine.attempts().is_empty());
    assert!(
        machine
            .step(
                at,
                Input::Event(Event::DiscoveryOffer {
                    offer: simple_offer("foo", request_id, gen_id(1), peer("OWNER-A"), true),
                })
            )
            .is_empty()
    );
    assert!(
        machine
            .step(tick_at(&clock, 10_000), Input::Timer(TimerTick::Tick))
            .is_empty()
    );

    // Cancelling a reservation uses the current fresh reserve request id.
    let mut reserving = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (request_id, _) = start_connect(
        &mut reserving,
        Tick::ZERO,
        connect_with("bar", None, ms(3_000), ms(150_000)),
    );
    reserving.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("bar", request_id, gen_id(1), peer("OWNER-B"), false),
        }),
    );
    let effects = reserving.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (reserve_request, _, _, _, _, _) = reserve_call(&effects);
    let cancelled = reserving.step(
        tick_at(&clock, 3_100),
        Input::Command(Command::CancelRequest(reserve_request)),
    );
    assert!(matches!(
        cancelled.as_slice(),
        [Effect::CancelConnect {
            reason: CancelReason::Cancelled,
            selected_device: Some(selected),
            ..
        }] if *selected == device("OWNER-B")
    ));
    assert!(reserving.attempts().is_empty());

    // Cancelling while waiting busy prevents the scheduled retry.
    let mut waiting = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (request_id, attempt_id) = start_connect(
        &mut waiting,
        Tick::ZERO,
        connect_with("baz", None, ms(3_000), ms(150_000)),
    );
    let owner = peer("OWNER-C");
    waiting.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("baz", request_id, gen_id(1), owner.clone(), false),
        }),
    );
    let effects = waiting.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (reserve_request, _, _, _, _, _) = reserve_call(&effects);
    let effects = waiting.step(
        tick_at(&clock, 3_000),
        Input::Event(Event::ReserveRefused {
            service: name("baz"),
            request_id: reserve_request,
            generation: gen_id(1),
            peer: owner,
            reason: ReserveRefusal::Busy,
            retry_after: None,
        }),
    );
    let (_, retry_at, _, _) = wait_busy(&effects);
    let effects = waiting.step(
        tick_at(&clock, 3_100),
        Input::Command(Command::Stop(StopTarget::Name(name("baz")))),
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::CancelConnect {
            reason: CancelReason::ServiceStopped,
            selected_device: Some(_),
            ..
        }]
    ));
    assert!(waiting.attempts().is_empty());
    assert!(
        waiting
            .step(retry_at, Input::Timer(TimerTick::Tick))
            .is_empty()
    );
    let _ = attempt_id;

    // Newer generation replaces an old offer; offers after selection are late.
    let mut selecting = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (request_id, _) = start_connect(
        &mut selecting,
        Tick::ZERO,
        connect_with("qux", None, ms(3_000), ms(150_000)),
    );
    let owner_a = peer("OWNER-A");
    let owner_b = peer("OWNER-B");
    let first = tick_at(&clock, 1_000);
    for candidate in [
        simple_offer("qux", request_id.clone(), gen_id(1), owner_a.clone(), true),
        simple_offer("qux", request_id.clone(), gen_id(2), owner_a.clone(), true),
        simple_offer("qux", request_id.clone(), gen_id(1), owner_a.clone(), false),
    ] {
        selecting.step(
            first,
            Input::Event(Event::DiscoveryOffer { offer: candidate }),
        );
    }
    let effects = selecting.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (_, selected, selected_generation, _, _, _) = reserve_call(&effects);
    assert_eq!(selected, device("OWNER-A"));
    assert_eq!(selected_generation, gen_id(2));

    let after_selection = tick_at(&clock, 3_100);
    for candidate in [
        simple_offer("qux", request_id.clone(), gen_id(1), owner_b.clone(), true),
        simple_offer("qux", request_id, gen_id(3), owner_a.clone(), true),
    ] {
        let effects = selecting.step(
            after_selection,
            Input::Event(Event::DiscoveryOffer { offer: candidate }),
        );
        assert!(effects.is_empty());
    }
    let attempt = selecting.attempts().values().next().expect("attempt");
    assert_eq!(attempt.selected_device(), Some(&device("OWNER-A")));
    assert_eq!(
        attempt
            .selected_offer()
            .expect("selected offer")
            .generation(),
        gen_id(2)
    );
    assert!(matches!(attempt.phase(), ConnectPhase::Reserving { .. }));
}

#[test]
fn owner_restart_rediscovers_same_device_new_generation_without_switching_owner() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (discover_request, attempt_id) = start_connect(
        &mut machine,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(150_000)),
    );
    let owner_a = peer("OWNER-A");
    let owner_b = peer("OWNER-B");
    machine.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer(
                "foo",
                discover_request.clone(),
                gen_id(1),
                owner_a.clone(),
                true,
            ),
        }),
    );
    let effects = machine.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (first_reserve, _, first_generation, _, _, _) = reserve_call(&effects);
    assert_eq!(first_generation, gen_id(1));

    // The listener restarted and replies with its new generation.
    let effects = machine.step(
        tick_at(&clock, 3_100),
        Input::Event(Event::ReserveRefused {
            service: name("foo"),
            request_id: first_reserve.clone(),
            generation: gen_id(2),
            peer: owner_a.clone(),
            reason: ReserveRefusal::StaleInstance,
            retry_after: None,
        }),
    );
    let (rediscover_request, pinned) = send_discover(&effects);
    assert_ne!(rediscover_request, discover_request);
    assert_eq!(pinned, Some(device("OWNER-A")));
    let attempt = machine.attempt(&attempt_id).expect("attempt");
    assert_eq!(attempt.selected_device(), Some(&device("OWNER-A")));
    assert_eq!(attempt.rediscoveries(), 1);

    // Offers from another owner during pinned rediscovery are ignored.
    machine.step(
        tick_at(&clock, 4_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", rediscover_request.clone(), gen_id(1), owner_b, true),
        }),
    );
    assert!(matches!(
        machine.attempt(&attempt_id).expect("attempt").phase(),
        ConnectPhase::Discovering { offers, .. } if offers.is_empty()
    ));
    machine.step(
        tick_at(&clock, 4_100),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer(
                "foo",
                rediscover_request.clone(),
                gen_id(2),
                owner_a.clone(),
                true,
            ),
        }),
    );
    let effects = machine.step(tick_at(&clock, 6_100), Input::Timer(TimerTick::Tick));
    let (second_reserve, selected, generation, _, _, _) = reserve_call(&effects);
    assert_eq!(selected, device("OWNER-A"));
    assert_eq!(generation, gen_id(2));
    assert_ne!(second_reserve, first_reserve);
    assert_ne!(second_reserve, rediscover_request);

    // If only another owner responds to pinned rediscovery, the client never
    // silently switches owner; it exhausts the bounded discovery rounds.
    let mut strict = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (discover_request, _) = start_connect(
        &mut strict,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(150_000)),
    );
    strict.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", discover_request, gen_id(1), owner_a.clone(), true),
        }),
    );
    let effects = strict.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (first_reserve, _, _, _, _, _) = reserve_call(&effects);
    let effects = strict.step(
        tick_at(&clock, 3_100),
        Input::Event(Event::ReserveRefused {
            service: name("foo"),
            request_id: first_reserve,
            generation: gen_id(2),
            peer: owner_a,
            reason: ReserveRefusal::StaleInstance,
            retry_after: None,
        }),
    );
    let (rediscover_request, _) = send_discover(&effects);
    strict.step(
        tick_at(&clock, 4_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", rediscover_request, gen_id(1), peer("OWNER-B"), true),
        }),
    );
    let effects = strict.step(tick_at(&clock, 6_100), Input::Timer(TimerTick::Tick));
    let (_, pinned) = send_discover(&effects);
    assert_eq!(pinned, Some(device("OWNER-A")));
    let effects = strict.step(tick_at(&clock, 9_100), Input::Timer(TimerTick::Tick));
    assert_eq!(connect_failed(&effects).0, ErrorCode::NoResponse);
    assert!(strict.attempts().is_empty());
}

#[test]
fn t07_listener_restart_replays_stale_grants_and_delayed_events_are_ignored() {
    let mut listener = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let service = name("foo");
    let generation_one = listen_service(&mut listener, listen("foo"));
    let old_peer = peer("OLD");
    let work_peer = peer("WORK");
    let new_peer = peer("NEW");
    let mut authorizer = authorizer_for(&[old_peer.clone(), new_peer.clone()]);
    let old_request = request(1);
    let old_session = authorize_session(
        &mut listener,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation_one,
        old_request.clone(),
        old_peer.clone(),
    );
    let opened = listener.step(
        Tick::ZERO,
        Input::Event(Event::StreamOpen {
            session_id: old_session.clone(),
            generation: generation_one,
            stream_id: 1,
            receive_credit: 1_024,
        }),
    );
    assert!(matches!(
        opened.as_slice(),
        [Effect::AcceptStream { stream_id: 1, .. }]
    ));
    let connected = listener.step(
        Tick::ZERO,
        Input::Completion(Completion::new(
            old_session.clone(),
            generation_one,
            CompletionPayload::TargetConnectResult {
                stream_id: 1,
                outcome: TargetConnectOutcome::Connected,
            },
        )),
    );
    assert!(matches!(
        connected.as_slice(),
        [Effect::StreamOpenOk { stream_id: 1, .. }]
    ));

    // Crash and restart with the same service name creates a new generation.
    let stopped = listener.step(
        tick_at(&clock, 500),
        Input::Command(Command::Stop(StopTarget::Name(service.clone()))),
    );
    assert!(matches!(
        stopped.first(),
        Some(Effect::StopListener { generation, .. }) if *generation == generation_one
    ));
    assert!(stopped.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id,
            reason: CloseReason::ServiceStopped,
            ..
        } if *session_id == old_session
    )));
    assert_eq!(count_release(&stopped), 1);
    assert!(listener.service(&service).is_none());
    assert!(listener.sessions().is_empty());
    assert!(listener.admissions().is_empty());

    let restarted = listener.step(
        tick_at(&clock, 1_000),
        Input::Command(Command::Listen(listen("foo"))),
    );
    let generation_two = match restarted.as_slice() {
        [Effect::StartListener { generation, .. }] => *generation,
        other => panic!("unexpected restart effects: {other:?}"),
    };
    assert!(generation_two > generation_one);
    assert_eq!(listener.available_slots(&service), Some(1));

    // Replayed old reserve and discovery request cannot mint a new grant.
    let replay = listener.step(
        tick_at(&clock, 1_100),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: old_request.clone(),
            generation: generation_one,
            peer: old_peer.clone(),
        }),
    );
    assert!(
        replay
            .iter()
            .all(|effect| !matches!(effect, Effect::SendGrant { .. }))
    );
    assert!(matches!(
        replay.as_slice(),
        [Effect::Error {
            code: ErrorCode::InvalidSpec,
            ..
        }]
    ));
    let stale_offer = listener.step(
        tick_at(&clock, 1_101),
        Input::Event(Event::Offer {
            service: service.clone(),
            request_id: old_request.clone(),
            generation: generation_one,
            peer: old_peer.clone(),
        }),
    );
    assert!(
        stale_offer
            .iter()
            .all(|effect| !matches!(effect, Effect::SendOffer { .. }))
    );

    // Delayed old-session events and completions never revive or affect state.
    let delayed_inputs = [
        Input::Event(Event::ControlConfirmed {
            session_id: old_session.clone(),
            generation: generation_one,
            peer: old_peer.clone(),
            method: AuthorizationMethod::DeviceV1,
            dtls_bound: true,
        }),
        Input::Event(Event::Heartbeat {
            session_id: old_session.clone(),
            generation: generation_one,
        }),
        Input::Event(Event::StreamOpen {
            session_id: old_session.clone(),
            generation: generation_one,
            stream_id: 1,
            receive_credit: 1_024,
        }),
        Input::Event(Event::StreamOpen {
            session_id: old_session.clone(),
            generation: generation_one,
            stream_id: 2,
            receive_credit: 1_024,
        }),
        Input::Completion(Completion::new(
            old_session.clone(),
            generation_one,
            CompletionPayload::SessionActivity,
        )),
        Input::Completion(Completion::new(
            old_session.clone(),
            generation_one,
            CompletionPayload::SessionClosed,
        )),
        Input::Completion(Completion::new(
            old_session.clone(),
            generation_one,
            CompletionPayload::TargetConnectResult {
                stream_id: 1,
                outcome: TargetConnectOutcome::Connected,
            },
        )),
    ];
    for (offset, delayed) in delayed_inputs.into_iter().enumerate() {
        let effects = listener.step(tick_at(&clock, 1_200 + offset as u64), delayed);
        assert!(effects.iter().all(|effect| !matches!(
            effect,
            Effect::AcceptStream { .. }
                | Effect::StreamOpenOk { .. }
                | Effect::CloseSession { .. }
                | Effect::ReleaseSlot { .. }
                | Effect::SendGrant { .. }
        )));
        assert!(listener.sessions().is_empty());
        assert!(listener.admissions().is_empty());
    }

    // Fresh instance works and old delayed client messages cannot redirect.
    let mut client = SessionMachine::new();
    let client_clock = ManualClock::new(MonotonicMs::ZERO);
    let (client_request, _) = start_connect(
        &mut client,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(0)),
    );
    let stale_grant = client.step(
        tick_at(&client_clock, 1_000),
        Input::Event(Event::ReserveGranted {
            service: service.clone(),
            request_id: request(77),
            generation: generation_one,
            session_id: old_session.clone(),
            peer: work_peer.clone(),
        }),
    );
    assert!(stale_grant.is_empty());
    assert_eq!(client.attempts().len(), 1);

    let offer_at = tick_at(&client_clock, 1_500);
    client.step(
        offer_at,
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer(
                "foo",
                client_request.clone(),
                generation_two,
                work_peer.clone(),
                true,
            ),
        }),
    );
    let effects = client.step(tick_at(&client_clock, 3_000), Input::Timer(TimerTick::Tick));
    let (reserve_request, selected, selected_generation, _, _, _) = reserve_call(&effects);
    assert_eq!(selected, device("WORK"));
    assert_eq!(selected_generation, generation_two);

    let grant_time = tick_at(&clock, 3_000);
    let grant = listener.step(
        grant_time,
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: reserve_request.clone(),
            generation: generation_two,
            peer: new_peer.clone(),
        }),
    );
    let new_session = grant
        .iter()
        .find_map(|effect| match effect {
            Effect::SendGrant { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .expect("fresh SendGrant");
    assert_ne!(new_session, old_session);
    let granted = client.step(
        grant_time,
        Input::Event(Event::ReserveGranted {
            service: service.clone(),
            request_id: reserve_request,
            generation: generation_two,
            session_id: new_session.clone(),
            peer: work_peer,
        }),
    );
    assert!(matches!(
        granted.as_slice(),
        [Effect::ConnectGranted { session_id, generation, .. }]
            if *session_id == new_session && *generation == generation_two
    ));
    assert!(client.attempts().is_empty());
    assert!(
        client
            .step(
                grant_time,
                Input::Event(Event::ReserveGranted {
                    service: service.clone(),
                    request_id: old_request,
                    generation: generation_one,
                    session_id: old_session.clone(),
                    peer: peer("WORK"),
                })
            )
            .is_empty()
    );

    // A delayed old-generation offer cannot redirect after selection.
    let delayed_offer = client.step(
        Tick::from_millis(grant_time.as_millis() + 10),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", request(55), generation_one, peer("WORK"), true),
        }),
    );
    assert!(delayed_offer.is_empty());

    let ready = activate_granted_session(
        &mut listener,
        &mut authorizer,
        grant_time,
        new_session.clone(),
        generation_two,
        new_peer,
    );
    assert!(
        ready
            .iter()
            .any(|effect| matches!(effect, Effect::SendReady { .. }))
    );
    let fresh_stream = listener.step(
        grant_time,
        Input::Event(Event::StreamOpen {
            session_id: new_session.clone(),
            generation: generation_two,
            stream_id: 1,
            receive_credit: 1_024,
        }),
    );
    assert!(matches!(
        fresh_stream.as_slice(),
        [Effect::AcceptStream { session_id, generation, stream_id: 1, .. }]
            if *session_id == new_session && *generation == generation_two
    ));
    assert_eq!(listener.available_slots(&service), Some(0));
}

#[test]
fn t11_waiter_replaces_killed_client_and_recovered_old_machine_cannot_preempt() {
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let mut listener = SessionMachine::new();
    let service = name("foo");
    let generation = listen_service(&mut listener, listen("foo"));
    let old_peer = peer("OLD");
    let new_peer = peer("NEW");
    let work_peer = peer("WORK");
    let mut authorizer = authorizer_for(&[old_peer.clone(), new_peer.clone()]);
    let old_session = authorize_session(
        &mut listener,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        old_peer.clone(),
    );
    let old_open = listener.step(
        Tick::ZERO,
        Input::Event(Event::StreamOpen {
            session_id: old_session.clone(),
            generation,
            stream_id: 1,
            receive_credit: 1_024,
        }),
    );
    assert!(matches!(
        old_open.as_slice(),
        [Effect::AcceptStream { stream_id: 1, .. }]
    ));

    let mut client = SessionMachine::new();
    let (discover_request, attempt_id) = start_connect(
        &mut client,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(150_000)),
    );
    client.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer(
                "foo",
                discover_request,
                generation,
                work_peer.clone(),
                false,
            ),
        }),
    );
    let effects = client.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (first_reserve, _, _, _, _, _) = reserve_call(&effects);

    let busy_reply = listener.step(
        tick_at(&clock, 3_000),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: first_reserve.clone(),
            generation,
            peer: new_peer.clone(),
        }),
    );
    assert!(matches!(
        busy_reply.as_slice(),
        [Effect::SendBusy { retry_after, .. }] if *retry_after == BUSY_RETRY_DELAY
    ));
    let effects = client.step(
        tick_at(&clock, 3_000),
        Input::Event(Event::ReserveRefused {
            service: service.clone(),
            request_id: first_reserve,
            generation,
            peer: work_peer.clone(),
            reason: ReserveRefusal::Busy,
            retry_after: Some(BUSY_RETRY_DELAY),
        }),
    );
    let (_, retry_at, _, _) = wait_busy(&effects);

    // One scheduled busy retry still sees the exclusive owner busy.
    let effects = client.step(retry_at, Input::Timer(TimerTick::Tick));
    let (second_reserve, selected, _, _, _, _) = reserve_call(&effects);
    assert_eq!(selected, device("WORK"));
    let busy_again = listener.step(
        retry_at,
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: second_reserve.clone(),
            generation,
            peer: new_peer.clone(),
        }),
    );
    assert!(matches!(busy_again.as_slice(), [Effect::SendBusy { .. }]));
    let effects = client.step(
        retry_at,
        Input::Event(Event::ReserveRefused {
            service: service.clone(),
            request_id: second_reserve.clone(),
            generation,
            peer: work_peer.clone(),
            reason: ReserveRefusal::Busy,
            retry_after: Some(BUSY_RETRY_DELAY),
        }),
    );
    let (_, retry_again, _, _) = wait_busy(&effects);
    assert!(retry_again > retry_at);

    // The old client was killed; its lease expires and releases capacity.
    let lease_released = listener.step(tick_at(&clock, 121_000), Input::Timer(TimerTick::Tick));
    assert_eq!(count_release(&lease_released), 1);
    assert!(lease_released.iter().any(|effect| matches!(
        effect,
        Effect::CloseSession {
            session_id,
            reason: CloseReason::LeaseExpired,
            ..
        } if *session_id == old_session
    )));
    assert_eq!(listener.available_slots(&service), Some(1));
    assert!(no_connect_side_effects(&lease_released));

    // The waiting client retries without a new user command and gets capacity.
    let effects = client.step(tick_at(&clock, 121_000), Input::Timer(TimerTick::Tick));
    let (third_reserve, _, _, _, _, _) = reserve_call(&effects);
    assert_ne!(third_reserve, second_reserve);
    let grant = listener.step(
        tick_at(&clock, 121_000),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: third_reserve.clone(),
            generation,
            peer: new_peer.clone(),
        }),
    );
    let new_session = grant
        .iter()
        .find_map(|effect| match effect {
            Effect::SendGrant { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .expect("replacement SendGrant");
    assert_ne!(new_session, old_session);
    let granted = client.step(
        tick_at(&clock, 121_000),
        Input::Event(Event::ReserveGranted {
            service: service.clone(),
            request_id: third_reserve,
            generation,
            session_id: new_session.clone(),
            peer: work_peer.clone(),
        }),
    );
    assert!(matches!(
        granted.as_slice(),
        [Effect::ConnectGranted { attempt_id: id, session_id, .. }]
            if *id == attempt_id && *session_id == new_session
    ));
    assert!(client.attempts().is_empty());
    let ready = activate_granted_session(
        &mut listener,
        &mut authorizer,
        tick_at(&clock, 121_000),
        new_session.clone(),
        generation,
        new_peer.clone(),
    );
    assert!(
        ready
            .iter()
            .any(|effect| matches!(effect, Effect::SendReady { .. }))
    );

    // A recovered old machine cannot reserve, preempt or steal the slot.
    let old_attempt = listener.step(
        tick_at(&clock, 121_100),
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(88),
            generation,
            peer: old_peer.clone(),
        }),
    );
    assert!(matches!(old_attempt.as_slice(), [Effect::SendBusy { .. }]));
    assert!(old_attempt.iter().all(|effect| !matches!(
        effect,
        Effect::SendGrant { .. } | Effect::CloseSession { .. }
    )));
    assert_eq!(
        listener.admission_state(&new_session),
        Some(mxcat_core::AdmissionState::Active)
    );
    assert!(listener.session(&new_session).is_some());

    // Old streams and session events never migrate or affect the replacement.
    let old_stream = listener.step(
        tick_at(&clock, 121_200),
        Input::Event(Event::StreamOpen {
            session_id: old_session.clone(),
            generation,
            stream_id: 1,
            receive_credit: 1_024,
        }),
    );
    assert!(old_stream.iter().all(|effect| !matches!(
        effect,
        Effect::AcceptStream { .. } | Effect::StreamOpenOk { .. }
    )));
    for delayed in [
        Input::Event(Event::Heartbeat {
            session_id: old_session.clone(),
            generation,
        }),
        Input::Event(Event::Ping {
            session_id: old_session.clone(),
            generation,
            nonce: mxcat_core::PingNonce::from_bytes([7; 16]),
        }),
        Input::Event(Event::Pong {
            session_id: old_session.clone(),
            generation,
            nonce: mxcat_core::PingNonce::from_bytes([8; 16]),
        }),
        Input::Completion(Completion::new(
            old_session.clone(),
            generation,
            CompletionPayload::SessionClosed,
        )),
        Input::Event(Event::ReserveGranted {
            service: service.clone(),
            request_id: request(89),
            generation,
            session_id: old_session,
            peer: work_peer,
        }),
    ] {
        let effects = listener.step(tick_at(&clock, 121_300), delayed);
        assert!(effects.iter().all(|effect| !matches!(
            effect,
            Effect::CloseSession { .. } | Effect::ReleaseSlot { .. }
        )));
    }
    let new_stream = listener.step(
        tick_at(&clock, 121_400),
        Input::Event(Event::StreamOpen {
            session_id: new_session.clone(),
            generation,
            stream_id: 1,
            receive_credit: 1_024,
        }),
    );
    assert!(matches!(
        new_stream.as_slice(),
        [Effect::AcceptStream { session_id, stream_id: 1, .. }] if *session_id == new_session
    ));
    let new_connected = listener.step(
        tick_at(&clock, 121_400),
        Input::Completion(Completion::new(
            new_session.clone(),
            generation,
            CompletionPayload::TargetConnectResult {
                stream_id: 1,
                outcome: TargetConnectOutcome::Connected,
            },
        )),
    );
    assert!(matches!(
        new_connected.as_slice(),
        [Effect::StreamOpenOk { session_id, stream_id: 1, .. }] if *session_id == new_session
    ));

    // Expired client sessions never auto-reconnect; no new attempts appear.
    let quiet_client = client.step(tick_at(&clock, 130_000), Input::Timer(TimerTick::Tick));
    assert!(quiet_client.is_empty());
    assert!(client.attempts().is_empty());
    let quiet_listener = listener.step(tick_at(&clock, 130_000), Input::Timer(TimerTick::Tick));
    assert!(no_connect_side_effects(&quiet_listener));
    assert_eq!(listener.available_slots(&service), Some(0));
    assert!(listener.session(&new_session).is_some());
}

#[test]
fn multi_and_exclusive_capacity_behavior_stays_intact() {
    let mut multi = SessionMachine::new();
    let service = name("dash");
    let generation = listen_service(&mut multi, listen_multi("dash", 2));
    let peers = [peer("A"), peer("B"), peer("C")];
    let mut authorizer = authorizer_for(&peers);
    let first = authorize_session(
        &mut multi,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(1),
        peers[0].clone(),
    );
    let offer_one = multi.step(
        Tick::ZERO,
        Input::Event(Event::Offer {
            service: service.clone(),
            request_id: request(2),
            generation,
            peer: peers[1].clone(),
        }),
    );
    assert!(matches!(
        offer_one.as_slice(),
        [Effect::SendOffer {
            mode: Mode::Multi { max_clients: 2 },
            available: true,
            ..
        }]
    ));
    let _second = authorize_session(
        &mut multi,
        &mut authorizer,
        Tick::ZERO,
        &service,
        generation,
        request(3),
        peers[1].clone(),
    );
    let offer_full = multi.step(
        Tick::ZERO,
        Input::Event(Event::Offer {
            service: service.clone(),
            request_id: request(4),
            generation,
            peer: peers[2].clone(),
        }),
    );
    assert!(matches!(
        offer_full.as_slice(),
        [Effect::SendOffer {
            available: false,
            ..
        }]
    ));
    let busy = multi.step(
        Tick::ZERO,
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(5),
            generation,
            peer: peers[2].clone(),
        }),
    );
    assert!(matches!(busy.as_slice(), [Effect::SendBusy { .. }]));
    let closed = multi.step(
        Tick::ZERO,
        Input::Event(Event::ExplicitClose {
            session_id: first,
            generation,
        }),
    );
    assert_eq!(count_release(&closed), 1);
    let granted = multi.step(
        Tick::ZERO,
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: request(6),
            generation,
            peer: peers[2].clone(),
        }),
    );
    assert!(matches!(granted.as_slice(), [Effect::SendGrant { .. }]));

    let mut exclusive = SessionMachine::new();
    let generation = listen_service(&mut exclusive, listen("solo"));
    let peer_a = peer("A");
    let peer_b = peer("B");
    let mut authorizer = authorizer_for(&[peer_a.clone(), peer_b.clone()]);
    let _active = authorize_session(
        &mut exclusive,
        &mut authorizer,
        Tick::ZERO,
        &name("solo"),
        generation,
        request(1),
        peer_a.clone(),
    );
    let offer = exclusive.step(
        Tick::ZERO,
        Input::Event(Event::Offer {
            service: name("solo"),
            request_id: request(2),
            generation,
            peer: peer_b.clone(),
        }),
    );
    assert!(matches!(
        offer.as_slice(),
        [Effect::SendOffer {
            mode: Mode::Exclusive,
            available: false,
            ..
        }]
    ));
    let busy = exclusive.step(
        Tick::ZERO,
        Input::Event(Event::Reserve {
            service: name("solo"),
            request_id: request(3),
            generation,
            peer: peer_b,
        }),
    );
    assert!(matches!(busy.as_slice(), [Effect::SendBusy { .. }]));
}

#[test]
fn list_discovery_and_query_hooks_do_not_create_sessions() {
    let mut listener = SessionMachine::new();
    let foo_generation = listen_service(&mut listener, listen("foo"));
    let bar_generation = listen_service(&mut listener, listen("bar"));
    let asking = peer("ASKER");
    let effects = listener.step(
        Tick::ZERO,
        Input::Event(Event::ListServices {
            request_id: request(1),
            peer: asking,
        }),
    );
    let offers: Vec<(&ServiceName, Generation, Mode, bool)> = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::SendOffer {
                service,
                generation,
                mode,
                available,
                ..
            } => Some((service, *generation, *mode, *available)),
            _ => None,
        })
        .collect();
    assert_eq!(offers.len(), 2);
    assert!(offers.contains(&(&name("foo"), foo_generation, Mode::Exclusive, true)));
    assert!(offers.contains(&(&name("bar"), bar_generation, Mode::Exclusive, true)));
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Effect::SendGrant { .. } | Effect::SendBusy { .. }))
    );
    assert!(listener.sessions().is_empty());
    assert!(listener.admissions().is_empty());

    assert!(DiscoveryQuery::list(ms(3_000)).validate().is_ok());
    let query = DiscoveryQuery::named(name("foo"), ms(3_000))
        .with_peer(Some(device("PEER-A")))
        .with_wait(ms(150_000));
    assert!(query.validate().is_ok());
    assert_eq!(query.service(), Some(&name("foo")));
    assert_eq!(query.peer(), Some(&device("PEER-A")));
    assert_eq!(query.discovery_timeout(), ms(3_000));
    assert_eq!(query.wait(), ms(150_000));
    assert!(DiscoveryQuery::list(DurationMs::ZERO).validate().is_err());

    let mut pool = DiscoveryOffers::new();
    let owner = peer("PEER-A");
    assert!(pool.insert(simple_offer(
        "foo",
        request(1),
        gen_id(1),
        owner.clone(),
        true
    )));
    assert!(pool.insert(simple_offer(
        "bar",
        request(1),
        gen_id(1),
        owner.clone(),
        false
    )));
    let untrusted = VerifiedPeer::from_adapter(
        device("BAD"),
        "fp-bad",
        PeerVerification::Unverified,
        PeerApproval::Approved,
    )
    .expect("peer observation");
    assert!(!pool.insert(simple_offer("foo", request(1), gen_id(1), untrusted, true)));
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.list().len(), 2);
    assert_eq!(pool.for_service(&name("foo")).len(), 1);
    assert!(matches!(
        pool.resolve(&name("foo"), None),
        mxcat_core::DiscoveryResolution::Single(_)
    ));
    assert_eq!(pool.remove_device(&device("PEER-A")), 2);
    assert!(pool.is_empty());

    let mut bounded = DiscoveryOffers::new();
    for index in 0..(MAX_DISCOVERY_OFFERS + 4) {
        let owner = VerifiedPeer::trusted(device(&format!("DEV{index}")), format!("fp-{index}"))
            .expect("trusted peer");
        let inserted = bounded.insert(simple_offer("foo", request(1), gen_id(1), owner, true));
        assert_eq!(inserted, index < MAX_DISCOVERY_OFFERS);
    }
    assert_eq!(bounded.len(), MAX_DISCOVERY_OFFERS);
}

#[test]
fn discovery_offers_keep_distinct_peer_fingerprints_for_shared_device() {
    let mut pool = DiscoveryOffers::new();
    let shared = device("PEER-A");
    let first = VerifiedPeer::trusted(shared.clone(), "fp-first").expect("trusted peer");
    let second = VerifiedPeer::trusted(shared.clone(), "fp-second").expect("trusted peer");
    assert!(pool.insert(simple_offer(
        "foo",
        request(1),
        gen_id(1),
        first.clone(),
        true
    )));
    assert!(pool.insert(simple_offer(
        "foo",
        request(1),
        gen_id(1),
        second.clone(),
        true
    )));
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.for_service(&name("foo")).len(), 2);
    match pool.resolve(&name("foo"), None) {
        mxcat_core::DiscoveryResolution::Ambiguous { devices, .. } => {
            assert_eq!(devices.len(), 2);
            assert!(devices.iter().all(|entry| *entry == shared));
        }
        other => panic!("expected ambiguous discovery resolution, got {other:?}"),
    }
    assert!(pool.insert(simple_offer("foo", request(2), gen_id(2), first, false)));
    assert_eq!(pool.len(), 2);
    assert!(!pool.insert(simple_offer("foo", request(3), gen_id(1), second, true)));
    assert_eq!(pool.remove_device(&shared), 2);
    assert!(pool.is_empty());
}

#[test]
fn fresh_machines_seed_distinct_generations_and_reject_old_instance_events() {
    let mut first = SessionMachine::with_seeds([0x11; 16], gen_id(0x1001));
    let mut second = SessionMachine::with_seeds([0x22; 16], gen_id(0x2002));
    let first_generation = listen_service(&mut first, listen("foo"));
    let second_generation = listen_service(&mut second, listen("foo"));
    assert_eq!(first_generation, gen_id(0x1001));
    assert_eq!(second_generation, gen_id(0x2002));
    assert_ne!(first_generation, second_generation);

    let owner = peer("OWNER-A");
    let offer = second.step(
        Tick::ZERO,
        Input::Event(Event::Offer {
            service: name("foo"),
            request_id: request(1),
            generation: first_generation,
            peer: owner.clone(),
        }),
    );
    assert!(
        offer
            .iter()
            .all(|effect| !matches!(effect, Effect::SendOffer { .. }))
    );
    assert!(matches!(
        offer.as_slice(),
        [Effect::Error {
            code: ErrorCode::InvalidSpec,
            ..
        }]
    ));

    let reserve = second.step(
        Tick::ZERO,
        Input::Event(Event::Reserve {
            service: name("foo"),
            request_id: request(2),
            generation: first_generation,
            peer: owner,
        }),
    );
    assert!(
        reserve
            .iter()
            .all(|effect| !matches!(effect, Effect::SendGrant { .. }))
    );
    assert!(matches!(
        reserve.as_slice(),
        [Effect::Error {
            code: ErrorCode::InvalidSpec,
            ..
        }]
    ));
    assert_eq!(
        second
            .service(&name("foo"))
            .expect("second service")
            .generation(),
        second_generation
    );
}

#[test]
fn reservation_reply_deadline_fails_no_response_and_frees_service_name() {
    let mut machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (discover_request, attempt_id) = start_connect(
        &mut machine,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(150_000)),
    );
    let owner = peer("OWNER-A");
    machine.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", discover_request, gen_id(1), owner, true),
        }),
    );
    let effects = machine.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (reserve_request, _, _, _, _, _) = reserve_call(&effects);
    let attempt = machine.attempt(&attempt_id).expect("attempt");
    assert!(matches!(
        attempt.phase(),
        ConnectPhase::Reserving {
            request_id,
            deadline,
            ..
        } if *request_id == reserve_request && *deadline == Tick::from_millis(6_000)
    ));
    assert!(!machine.has_overdue_timers(Tick::from_millis(5_999)));
    let early = machine.step(tick_at(&clock, 5_999), Input::Timer(TimerTick::Tick));
    assert!(
        early
            .iter()
            .all(|effect| !matches!(effect, Effect::ConnectFailed { .. }))
    );
    assert!(machine.has_overdue_timers(Tick::from_millis(6_000)));
    let effects = machine.step(tick_at(&clock, 6_000), Input::Timer(TimerTick::Tick));
    let (code, devices, request_id) = connect_failed(&effects);
    assert_eq!(code, ErrorCode::NoResponse);
    assert_eq!(devices, vec![device("OWNER-A")]);
    assert_eq!(request_id, reserve_request);
    assert!(machine.attempts().is_empty());

    start_connect(
        &mut machine,
        Tick::from_millis(6_001),
        connect_with("foo", None, ms(3_000), ms(150_000)),
    );
    assert_eq!(machine.attempts().len(), 1);
}

#[test]
fn stale_instance_rediscovery_respects_wait_zero_and_wait_deadline() {
    let mut no_wait = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (discover_request, _) = start_connect(
        &mut no_wait,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(0)),
    );
    let owner = peer("OWNER-A");
    no_wait.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", discover_request, gen_id(1), owner.clone(), true),
        }),
    );
    let effects = no_wait.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (reserve_request, _, _, _, _, _) = reserve_call(&effects);
    let effects = no_wait.step(
        tick_at(&clock, 3_100),
        Input::Event(Event::ReserveRefused {
            service: name("foo"),
            request_id: reserve_request,
            generation: gen_id(2),
            peer: owner.clone(),
            reason: ReserveRefusal::StaleInstance,
            retry_after: None,
        }),
    );
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Effect::SendDiscover { .. }))
    );
    let (code, devices, _) = connect_failed(&effects);
    assert_eq!(code, ErrorCode::NegotiationFailed);
    assert_eq!(devices, vec![device("OWNER-A")]);
    assert!(no_wait.attempts().is_empty());

    let mut bounded = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (discover_request, attempt_id) = start_connect(
        &mut bounded,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(4_000)),
    );
    bounded.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", discover_request, gen_id(1), owner.clone(), true),
        }),
    );
    let effects = bounded.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (reserve_request, _, _, _, _, _) = reserve_call(&effects);
    let effects = bounded.step(
        tick_at(&clock, 3_100),
        Input::Event(Event::ReserveRefused {
            service: name("foo"),
            request_id: reserve_request,
            generation: gen_id(2),
            peer: owner,
            reason: ReserveRefusal::StaleInstance,
            retry_after: None,
        }),
    );
    let (rediscover_request, pinned) = send_discover(&effects);
    assert_eq!(pinned, Some(device("OWNER-A")));
    assert!(matches!(
        bounded.attempt(&attempt_id).expect("attempt").phase(),
        ConnectPhase::Discovering {
            request_id,
            deadline,
            ..
        } if *request_id == rediscover_request && *deadline == Tick::from_millis(4_000)
    ));
    let effects = bounded.step(tick_at(&clock, 4_000), Input::Timer(TimerTick::Tick));
    assert_eq!(connect_failed(&effects).0, ErrorCode::NoResponse);
    assert!(bounded.attempts().is_empty());
}

#[test]
fn seeded_machines_generate_distinct_session_ids() {
    let mut first = SessionMachine::with_seeds([0x11; 16], gen_id(1));
    let mut second = SessionMachine::with_seeds([0x22; 16], gen_id(1));
    let first_generation = listen_service(&mut first, listen("foo"));
    let second_generation = listen_service(&mut second, listen("foo"));
    assert_eq!(first_generation, second_generation);
    let owner = peer("OWNER-A");

    let first_grant = first.step(
        Tick::ZERO,
        Input::Event(Event::Reserve {
            service: name("foo"),
            request_id: request(1),
            generation: first_generation,
            peer: owner.clone(),
        }),
    );
    let first_session = first_grant
        .iter()
        .find_map(|effect| match effect {
            Effect::SendGrant { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .expect("first SendGrant");
    let second_grant = second.step(
        Tick::ZERO,
        Input::Event(Event::Reserve {
            service: name("foo"),
            request_id: request(2),
            generation: second_generation,
            peer: owner,
        }),
    );
    let second_session = second_grant
        .iter()
        .find_map(|effect| match effect {
            Effect::SendGrant { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .expect("second SendGrant");
    assert_ne!(first_session, second_session);
    assert!(first_session.as_str().starts_with("53"));
    assert!(second_session.as_str().starts_with("53"));
}

#[test]
fn wait_budget_caps_discovery_and_wait_zero_has_one_attempt_deadline() {
    let owner = peer("OWNER-A");
    let mut bounded = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (discover_request, attempt_id) = start_connect(
        &mut bounded,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(2_000)),
    );
    assert!(matches!(
        bounded.attempt(&attempt_id).expect("attempt").phase(),
        ConnectPhase::Discovering { deadline, .. } if *deadline == Tick::from_millis(2_000)
    ));
    assert_eq!(
        bounded
            .attempt(&attempt_id)
            .expect("attempt")
            .attempt_deadline(),
        Tick::from_millis(2_000)
    );
    bounded.step(
        tick_at(&clock, 500),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", discover_request, gen_id(1), owner.clone(), true),
        }),
    );
    let effects = bounded.step(tick_at(&clock, 2_000), Input::Timer(TimerTick::Tick));
    assert!(
        effects
            .iter()
            .all(|effect| !matches!(effect, Effect::SendReserve { .. }))
    );
    assert_eq!(connect_failed(&effects).0, ErrorCode::NoResponse);
    assert!(bounded.attempts().is_empty());

    // wait > discovery timeout still leaves only the remaining wait budget for
    // the reservation reply.
    let mut capped = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (discover_request, attempt_id) = start_connect(
        &mut capped,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(4_000)),
    );
    capped.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", discover_request, gen_id(1), owner.clone(), true),
        }),
    );
    let effects = capped.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (reserve_request, _, _, _, _, _) = reserve_call(&effects);
    assert!(matches!(
        capped.attempt(&attempt_id).expect("attempt").phase(),
        ConnectPhase::Reserving {
            request_id,
            deadline,
            ..
        } if *request_id == reserve_request && *deadline == Tick::from_millis(4_000)
    ));

    // --wait 0 allows one attempt with a single absolute attempt deadline; a
    // late discovery tick cannot start a fresh full reply window.
    let mut no_wait = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (discover_request, attempt_id) = start_connect(
        &mut no_wait,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(0)),
    );
    no_wait.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", discover_request, gen_id(1), owner, true),
        }),
    );
    let effects = no_wait.step(tick_at(&clock, 5_000), Input::Timer(TimerTick::Tick));
    let (reserve_request, _, _, _, _, _) = reserve_call(&effects);
    assert!(matches!(
        no_wait.attempt(&attempt_id).expect("attempt").phase(),
        ConnectPhase::Reserving {
            request_id,
            deadline,
            ..
        } if *request_id == reserve_request && *deadline == Tick::from_millis(6_000)
    ));
    let expired = no_wait.step(tick_at(&clock, 6_000), Input::Timer(TimerTick::Tick));
    let (code, devices, request_id) = connect_failed(&expired);
    assert_eq!(code, ErrorCode::NoResponse);
    assert_eq!(devices, vec![device("OWNER-A")]);
    assert_eq!(request_id, reserve_request);
    assert!(no_wait.attempts().is_empty());
}

#[test]
fn post_deadline_reservation_grant_and_refusal_are_rejected() {
    let owner = peer("OWNER-A");
    let service = name("foo");
    let generation = gen_id(1);

    let mut grant_machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (discover_request, _) = start_connect(
        &mut grant_machine,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(150_000)),
    );
    grant_machine.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", discover_request, gen_id(1), owner.clone(), true),
        }),
    );
    let effects = grant_machine.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (reserve_request, _, _, _, _, _) = reserve_call(&effects);
    let late_grant = grant_machine.step(
        tick_at(&clock, 6_000),
        Input::Event(Event::ReserveGranted {
            service: service.clone(),
            request_id: reserve_request,
            generation,
            session_id: SessionId::from_bytes([0xAA; 16]),
            peer: owner.clone(),
        }),
    );
    assert!(late_grant.is_empty());
    assert_eq!(grant_machine.attempts().len(), 1);
    let expired = grant_machine.step(tick_at(&clock, 6_000), Input::Timer(TimerTick::Tick));
    assert_eq!(connect_failed(&expired).0, ErrorCode::NoResponse);
    assert!(grant_machine.attempts().is_empty());

    let mut refusal_machine = SessionMachine::new();
    let clock = ManualClock::new(MonotonicMs::ZERO);
    let (discover_request, _) = start_connect(
        &mut refusal_machine,
        Tick::ZERO,
        connect_with("foo", None, ms(3_000), ms(150_000)),
    );
    refusal_machine.step(
        tick_at(&clock, 1_000),
        Input::Event(Event::DiscoveryOffer {
            offer: simple_offer("foo", discover_request, gen_id(1), owner.clone(), true),
        }),
    );
    let effects = refusal_machine.step(tick_at(&clock, 3_000), Input::Timer(TimerTick::Tick));
    let (reserve_request, _, _, _, _, _) = reserve_call(&effects);
    let late_refusal = refusal_machine.step(
        tick_at(&clock, 6_000),
        Input::Event(Event::ReserveRefused {
            service,
            request_id: reserve_request,
            generation,
            peer: owner,
            reason: ReserveRefusal::Busy,
            retry_after: None,
        }),
    );
    assert!(late_refusal.is_empty());
    assert_eq!(refusal_machine.attempts().len(), 1);
    let expired = refusal_machine.step(tick_at(&clock, 6_000), Input::Timer(TimerTick::Tick));
    assert_eq!(connect_failed(&expired).0, ErrorCode::NoResponse);
    assert!(refusal_machine.attempts().is_empty());
}

#[test]
fn seeded_request_namespaces_are_disjoint_and_do_not_overflow() {
    let mut first = SessionMachine::with_request_namespace([0_u8; 16]);
    let mut adjacent_namespace = [0_u8; 16];
    adjacent_namespace[15] = 1;
    let mut second = SessionMachine::with_seeds(adjacent_namespace, gen_id(1));
    let mut maximal = SessionMachine::with_seeds([0xff_u8; 16], gen_id(1));

    let (first_a, _) = start_connect(
        &mut first,
        Tick::ZERO,
        connect_with("first-a", None, ms(3_000), ms(150_000)),
    );
    let (first_b, _) = start_connect(
        &mut first,
        Tick::ZERO,
        connect_with("first-b", None, ms(3_000), ms(150_000)),
    );
    let (second_a, _) = start_connect(
        &mut second,
        Tick::ZERO,
        connect_with("second-a", None, ms(3_000), ms(150_000)),
    );
    let (second_b, _) = start_connect(
        &mut second,
        Tick::ZERO,
        connect_with("second-b", None, ms(3_000), ms(150_000)),
    );
    let (maximal_a, _) = start_connect(
        &mut maximal,
        Tick::ZERO,
        connect_with("maximal-a", None, ms(3_000), ms(150_000)),
    );

    let first_ids = [&first_a, &first_b];
    let second_ids = [&second_a, &second_b];
    for left in first_ids {
        assert_ne!(left, &maximal_a);
        assert!(second_ids.iter().all(|right| left != *right));
    }
    assert_ne!(first_a, first_b);
    assert_ne!(second_a, second_b);
}
