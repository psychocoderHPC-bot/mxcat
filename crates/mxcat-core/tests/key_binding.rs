// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Regression coverage for exact full peer-key binding in authorization,
//! machine handshake state and local startup-timeout specification bounds.

#![forbid(unsafe_code)]

use mxcat_core::auth::{
    Admission, AuthorizationMethod, DeviceV1Authorizer, ListenerPolicy, SessionAuthorizer,
};
use mxcat_core::local::IdentityDir;
use mxcat_core::model::{
    BindSpec, ConnectSpec, DeviceId, DurationMs, Generation, InterfaceName, Mode, Port, RequestId,
    ServiceName, SessionId, TargetEndpoint, VerifiedPeer, VerifiedSessionContext,
};
use mxcat_core::signaling::{DirectSpec, MdnsSpec, PeerEndpoint};
use mxcat_core::totp::{FactorGeneration, PolicyGeneration, TotpBinding};
use mxcat_core::{
    Command, DenialCode, DiscoveryOffer, Effect, ErrorCode, Event, Input, ListenSpec,
    SessionMachine, Tick, TimerTick,
};

fn device(value: &str) -> DeviceId {
    DeviceId::new(value).expect("device")
}

fn name(value: &str) -> ServiceName {
    ServiceName::new(value).expect("service")
}

fn peer(id: &str, key: &str) -> VerifiedPeer {
    VerifiedPeer::trusted(device(id), key).expect("peer")
}

fn context(
    session_id: SessionId,
    generation: Generation,
    peer: VerifiedPeer,
) -> VerifiedSessionContext {
    VerifiedSessionContext::new(
        session_id,
        generation,
        peer,
        true,
        AuthorizationMethod::DeviceV1,
    )
    .expect("context")
}

#[test]
fn auth_policy_and_capability_reuse_bind_exact_peer_key() {
    let session_id = SessionId::from_bytes([7; 16]);
    let generation = Generation::new(1).expect("generation");
    let peer_a = peer("HOME_ID", "full-key-a");
    let peer_b = peer("HOME_ID", "full-key-b");

    let mut only_a_policy = ListenerPolicy::device_v1();
    only_a_policy.approve_peer(device("HOME_ID"), "full-key-a");
    let mut only_a = DeviceV1Authorizer::new(only_a_policy).expect("authorizer");
    assert!(matches!(
        only_a.begin(context(session_id.clone(), generation, peer_b.clone())),
        Admission::Denied(DenialCode::UnknownPeer)
    ));

    let mut both_policy = ListenerPolicy::device_v1();
    both_policy.approve_peer(device("HOME_ID"), "full-key-a");
    both_policy.approve_peer(device("HOME_ID"), "full-key-b");
    let mut both = DeviceV1Authorizer::new(both_policy).expect("authorizer");
    let capability = match both.begin(context(session_id.clone(), generation, peer_a.clone())) {
        Admission::Granted(capability) => capability,
        other => panic!("expected grant, got {other:?}"),
    };
    // Same session/generation/device but rotated key must never reuse the live
    // capability minted for the original key.
    assert!(matches!(
        both.begin(context(session_id.clone(), generation, peer_b)),
        Admission::Denied(DenialCode::DuplicateSession)
    ));
    assert!(capability.is_live());
    // Exact same key remains an idempotent reuse.
    assert!(matches!(
        both.begin(context(session_id, generation, peer_a)),
        Admission::Granted(again) if again.session_id() == capability.session_id()
    ));
}

#[test]
fn machine_control_confirmation_and_reserve_grant_bind_exact_peer_key() {
    let service = name("svc");
    let peer_a = peer("PEER", "full-key-a");
    let peer_b = peer("PEER", "full-key-b");
    let listen = ListenSpec::new(
        service.clone(),
        TargetEndpoint::parse("127.0.0.1:8080").expect("target"),
    )
    .expect("listen");

    let mut listener = SessionMachine::new();
    let effects = listener.step(Tick::ZERO, Input::Command(Command::Listen(listen)));
    let generation = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::StartListener { generation, .. } => Some(*generation),
            _ => None,
        })
        .expect("listener generation");
    let reserve = listener.step(
        Tick::ZERO,
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: RequestId::from_bytes([1; 16]),
            generation,
            peer: peer_a.clone(),
        }),
    );
    let session_id = reserve
        .iter()
        .find_map(|effect| match effect {
            Effect::SendGrant { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .expect("grant");
    listener.step(
        Tick::from_millis(1),
        Input::Event(Event::NegotiationStarted {
            session_id: session_id.clone(),
            generation,
        }),
    );
    let rotated = listener.step(
        Tick::from_millis(2),
        Input::Event(Event::ControlConfirmed {
            session_id: session_id.clone(),
            generation,
            peer: peer_b.clone(),
            method: AuthorizationMethod::DeviceV1,
            dtls_bound: true,
        }),
    );
    assert!(
        rotated
            .iter()
            .all(|effect| !matches!(effect, Effect::BeginAuthorization { .. }))
    );
    assert!(rotated.iter().any(|effect| matches!(
        effect,
        Effect::Error {
            code: ErrorCode::AuthDenied,
            ..
        }
    )));
    assert!(listener.admissions().is_empty());
    assert!(listener.admission(&session_id).is_none());

    // The same reservation confirms with the original key.
    let mut good = SessionMachine::new();
    let effects = good.step(
        Tick::ZERO,
        Input::Command(Command::Listen(
            ListenSpec::new(
                service.clone(),
                TargetEndpoint::parse("127.0.0.1:8080").expect("target"),
            )
            .expect("listen"),
        )),
    );
    let generation = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::StartListener { generation, .. } => Some(*generation),
            _ => None,
        })
        .expect("listener generation");
    let effects = good.step(
        Tick::ZERO,
        Input::Event(Event::Reserve {
            service: service.clone(),
            request_id: RequestId::from_bytes([2; 16]),
            generation,
            peer: peer_a.clone(),
        }),
    );
    let session_id = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::SendGrant { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .expect("grant");
    good.step(
        Tick::from_millis(1),
        Input::Event(Event::NegotiationStarted {
            session_id: session_id.clone(),
            generation,
        }),
    );
    let confirmed = good.step(
        Tick::from_millis(2),
        Input::Event(Event::ControlConfirmed {
            session_id,
            generation,
            peer: peer_a.clone(),
            method: AuthorizationMethod::DeviceV1,
            dtls_bound: true,
        }),
    );
    assert!(
        confirmed
            .iter()
            .any(|effect| matches!(effect, Effect::BeginAuthorization { .. }))
    );
}

#[test]
fn connector_reserve_grant_rejects_same_device_rotated_key() {
    let service = name("foo");
    let peer_a = peer("PEER", "full-key-a");
    let peer_b = peer("PEER", "full-key-b");
    let spec = ConnectSpec::new(service.clone(), BindSpec::default())
        .expect("connect")
        .with_discovery_timeout(DurationMs::from_millis(1_000))
        .expect("timeout")
        .with_wait(DurationMs::ZERO)
        .expect("wait");
    let mut client = SessionMachine::new();
    let effects = client.step(Tick::ZERO, Input::Command(Command::Connect(spec)));
    let request_id = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::StartConnect { request_id, .. } => Some(request_id.clone()),
            _ => None,
        })
        .expect("connect start");
    let remote_generation = Generation::new(1).expect("generation");
    client.step(
        Tick::ZERO,
        Input::Event(Event::DiscoveryOffer {
            offer: DiscoveryOffer::new(
                service.clone(),
                request_id,
                remote_generation,
                peer_a.clone(),
                Port::new(8080).expect("port"),
                Mode::Exclusive,
                true,
            ),
        }),
    );
    let effects = client.step(Tick::from_millis(1_000), Input::Timer(TimerTick::Tick));
    let reserve_request = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::SendReserve { request_id, .. } => Some(request_id.clone()),
            _ => None,
        })
        .expect("reserve");
    let session_id = SessionId::from_bytes([9; 16]);
    let rotated = client.step(
        Tick::from_millis(1_000),
        Input::Event(Event::ReserveGranted {
            service: service.clone(),
            request_id: reserve_request.clone(),
            generation: remote_generation,
            session_id: session_id.clone(),
            peer: peer_b,
        }),
    );
    assert!(
        rotated
            .iter()
            .all(|effect| !matches!(effect, Effect::ConnectGranted { .. }))
    );
    assert_eq!(client.attempts().len(), 1);
    let granted = client.step(
        Tick::from_millis(1_000),
        Input::Event(Event::ReserveGranted {
            service,
            request_id: reserve_request,
            generation: remote_generation,
            session_id: session_id.clone(),
            peer: peer_a,
        }),
    );
    assert!(granted.iter().any(|effect| matches!(
        effect,
        Effect::ConnectGranted { session_id: granted, .. } if *granted == session_id
    )));
}

#[test]
fn totp_policy_binds_exact_peer_key() {
    use mxcat_core::lease::MonotonicMs;
    use mxcat_core::totp::TotpAuthorizer;

    let binding = TotpBinding::new(
        name("opencode"),
        mxcat_core::totp::TotpFactorName::new("work").expect("factor"),
        mxcat_core::totp::TotpInstallationId::new("laptop-profile").expect("installation"),
        FactorGeneration::new(1).expect("factor gen"),
        PolicyGeneration::new(1).expect("policy gen"),
    )
    .expect("binding");
    let policy = mxcat_core::totp::TotpListenerPolicy::new(binding)
        .expect("policy")
        .with_approved_peers([(device("HOME_ID"), "full-key-a")]);
    let peer_a = peer("HOME_ID", "full-key-a");
    let peer_b = peer("HOME_ID", "full-key-b");
    assert!(mxcat_core::totp::peer_satisfies_totp_policy(&policy, &peer_a).is_ok());
    assert!(mxcat_core::totp::peer_satisfies_totp_policy(&policy, &peer_b).is_err());
    let mut authorizer = TotpAuthorizer::new(policy).expect("authorizer");
    let session_id = SessionId::from_bytes([11; 16]);
    let generation = Generation::new(1).expect("generation");
    let context_b = VerifiedSessionContext::new(
        session_id.clone(),
        generation,
        peer_b,
        true,
        AuthorizationMethod::TotpV1,
    )
    .expect("context");
    let error = authorizer
        .begin(
            context_b,
            name("opencode"),
            mxcat_core::totp::TotpConnectionId::from_bytes([3; 16]),
            mxcat_core::model::ChallengeId::from_bytes([4; 16]),
            MonotonicMs::ZERO,
        )
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::AuthDenied);
    let context_a = VerifiedSessionContext::new(
        session_id,
        generation,
        peer_a,
        true,
        AuthorizationMethod::TotpV1,
    )
    .expect("context");
    assert!(
        authorizer
            .begin(
                context_a,
                name("opencode"),
                mxcat_core::totp::TotpConnectionId::from_bytes([5; 16]),
                mxcat_core::model::ChallengeId::from_bytes([6; 16]),
                MonotonicMs::ZERO,
            )
            .is_ok()
    );
}

#[test]
fn startup_timeout_range_is_enforced_in_core_specs() {
    let dir = IdentityDir::new("/tmp/lab/startup-timeout").expect("dir");
    let peer = PeerEndpoint::parse("127.0.0.1:19000").expect("peer");
    let iface = InterfaceName::new("sig0").expect("interface");
    for timeout in [
        DurationMs::from_millis(99),
        DurationMs::from_millis(3_600_001),
        DurationMs::from_millis(u64::MAX),
    ] {
        assert!(
            DirectSpec::connector(
                peer.clone(),
                dir.clone(),
                Some(iface.clone()),
                Some(timeout)
            )
            .is_err()
        );
        assert!(
            DirectSpec::discover(
                peer.clone(),
                dir.clone(),
                Some(iface.clone()),
                Some(timeout)
            )
            .is_err()
        );
        assert!(MdnsSpec::connector(iface.clone(), None, dir.clone(), Some(timeout)).is_err());
        assert!(MdnsSpec::discover(iface.clone(), None, dir.clone(), Some(timeout)).is_err());
    }
    for timeout in [
        DurationMs::from_millis(100),
        DurationMs::from_millis(3_600_000),
    ] {
        assert!(
            DirectSpec::connector(
                peer.clone(),
                dir.clone(),
                Some(iface.clone()),
                Some(timeout)
            )
            .is_ok()
        );
        assert!(
            DirectSpec::discover(
                peer.clone(),
                dir.clone(),
                Some(iface.clone()),
                Some(timeout)
            )
            .is_ok()
        );
        assert!(MdnsSpec::connector(iface.clone(), None, dir.clone(), Some(timeout)).is_ok());
        assert!(MdnsSpec::discover(iface.clone(), None, dir.clone(), Some(timeout)).is_ok());
    }
}
