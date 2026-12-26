// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Integration coverage for the core error mapping, model validation,
//! authorization boundary and lease state machine.

#![forbid(unsafe_code)]

use std::net::SocketAddr;

use mxcat_core::auth::{
    AuthorizingControl, classify_authorizing_control, is_reserved_auth_control_type,
    reject_reserved_auth_flag, validate_not_reserved_totp_identifier,
};
use mxcat_core::model::{
    DEFAULT_DISCOVERY_TIMEOUT, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_HEARTBEAT,
    DEFAULT_MULTI_MAX_CLIENTS, DEFAULT_STUN_URI, DEFAULT_TIMEOUT, DEFAULT_WAIT,
    MAX_HANDSHAKE_LIMIT_MS, MAX_HEARTBEAT_MS, MAX_LEASE_TIMEOUT_MS, MAX_MULTI_MAX_CLIENTS,
    MIN_MULTI_MAX_CLIENTS, MIN_TIMEOUT_HEARTBEATS, validate_application_addr,
};
use mxcat_core::{
    Admission, AttemptId, AuthorizationMethod, AuthorizedSession, BindSpec, ChallengeHandle,
    ChallengeId, ConnectSpec, ControlPlaneGate, ControlPlaneState, CoreError, DenialCode, DeviceId,
    DeviceV1Authorizer, DiscoveryOffer, DiscoveryOffers, DurationMs, ErrorCode, ExitStatus,
    Generation, IcePolicy, IpFamily, JobId, Lease, LeaseCloseReason, LeaseConfig, LeaseState,
    ListenSpec, ListenerPolicy, Mode, MonotonicMs, PingNonce, Pong, PongOutcome, Port,
    RecoveryAction, RequestId, ServiceName, SessionAuthorizer, SessionId, SourcePrefix, StunPolicy,
    StunUri, TargetEndpoint, TurnMode, VerifiedPeer, VerifiedSessionContext,
};

fn session_id(seed: u8) -> SessionId {
    SessionId::from_bytes([seed; 16])
}

fn generation(value: u64) -> Generation {
    Generation::new(value).expect("nonzero generation")
}

fn device_id(name: &str) -> DeviceId {
    DeviceId::new(name).expect("valid device id")
}

const TRUSTED_KEY: &str = "sha256:0123456789abcdef";

fn trusted_peer(name: &str) -> VerifiedPeer {
    VerifiedPeer::trusted(device_id(name), TRUSTED_KEY).expect("valid peer")
}

fn trusted_context(
    session: SessionId,
    generation: Generation,
    peer: VerifiedPeer,
) -> VerifiedSessionContext {
    VerifiedSessionContext::new(
        session,
        generation,
        peer,
        true,
        AuthorizationMethod::DeviceV1,
    )
    .expect("valid context")
}

fn authorizer_for(name: &str) -> DeviceV1Authorizer {
    let mut policy = ListenerPolicy::device_v1();
    policy.approve_peer(device_id(name), TRUSTED_KEY);
    DeviceV1Authorizer::new(policy).expect("valid policy")
}

fn ms(value: u64) -> DurationMs {
    DurationMs::from_millis(value)
}

fn at(value: u64) -> MonotonicMs {
    MonotonicMs::from_millis(value)
}

fn assert_denied(admission: Admission, expected: DenialCode) {
    match admission {
        Admission::Denied(code) => assert_eq!(code, expected),
        Admission::Granted(capability) => panic!("unexpected grant: {capability}"),
        Admission::Pending(handle) => panic!("unexpected pending: {handle}"),
    }
}

fn attempt_stream_open(
    admission: &Admission,
    session: &SessionId,
    generation: Generation,
    tcp_operations: &mut usize,
) -> bool {
    if let Admission::Granted(capability) = admission
        && capability.permit_stream(session, generation).is_ok()
    {
        *tcp_operations += 1;
        return true;
    }
    false
}

#[test]
fn error_codes_map_to_contract_exit_statuses_and_recovery() {
    let expected_statuses = [
        (ExitStatus::Success, 0_u8),
        (ExitStatus::InvalidInput, 2),
        (ExitStatus::LoginOrTrustRequired, 3),
        (ExitStatus::NoResponse, 4),
        (ExitStatus::Ambiguous, 5),
        (ExitStatus::Busy, 6),
        (ExitStatus::NegotiationOrNetwork, 7),
        (ExitStatus::LocalSocket, 8),
        (ExitStatus::DaemonOrStorage, 9),
        (ExitStatus::AuthorizationDenied, 10),
        (ExitStatus::Interrupted, 130),
    ];
    assert_eq!(ExitStatus::ALL.len(), expected_statuses.len());
    for (status, code) in expected_statuses {
        assert_eq!(status.code(), code);
        assert_eq!(ExitStatus::from_code(code), Some(status));
    }
    assert_eq!(ExitStatus::from_code(1), None);
    assert_eq!(ExitStatus::from_code(11), None);

    let expected_codes = [
        (ErrorCode::InvalidSpec, "INVALID_SPEC", 2_u8),
        (ErrorCode::LoginRequired, "LOGIN_REQUIRED", 3),
        (ErrorCode::TrustRequired, "TRUST_REQUIRED", 3),
        (ErrorCode::NoResponse, "NO_RESPONSE", 4),
        (ErrorCode::Ambiguous, "AMBIGUOUS", 5),
        (ErrorCode::Busy, "BUSY", 6),
        (ErrorCode::NegotiationFailed, "NEGOTIATION_FAILED", 7),
        (ErrorCode::NetworkFailure, "NETWORK_FAILURE", 7),
        (ErrorCode::NoIcePath, "NO_ICE_PATH", 7),
        (ErrorCode::LocalSocketFailure, "LOCAL_SOCKET_FAILURE", 8),
        (ErrorCode::DaemonFailure, "DAEMON_FAILURE", 9),
        (ErrorCode::StorageFailure, "STORAGE_FAILURE", 9),
        (ErrorCode::AuthDenied, "AUTH_DENIED", 10),
        (ErrorCode::AuthUnsupported, "AUTH_UNSUPPORTED", 10),
        (ErrorCode::Interrupted, "INTERRUPTED", 130),
    ];
    for (code, text, exit) in expected_codes {
        let error = CoreError::new(code, "detail");
        assert_eq!(error.code(), code);
        assert_eq!(error.code_str(), text);
        assert_eq!(error.exit_code(), exit);
        assert_eq!(error.exit_status().code(), exit);
        assert!(!error.recovery().action.is_empty());
        assert!(error.to_string().contains(text));
        assert!(error.to_string().contains("detail"));
    }

    let ambiguous = CoreError::new(ErrorCode::Ambiguous, "WORK_ID, HOME_ID");
    assert_eq!(ambiguous.code_str(), "AMBIGUOUS");
    assert_eq!(ambiguous.exit_status(), ExitStatus::Ambiguous);
    let busy = CoreError::new(ErrorCode::Busy, "retry");
    assert_eq!(busy.exit_code(), 6);
    let no_ice = CoreError::new(ErrorCode::NoIcePath, "no relay");
    assert_eq!(no_ice.exit_code(), 7);
    let invalid = CoreError::invalid_spec("bad");
    assert_eq!(invalid.exit_status(), ExitStatus::InvalidInput);
    let auth_denied = CoreError::auth_denied("peer");
    assert_eq!(auth_denied.exit_status(), ExitStatus::AuthorizationDenied);
    let auth_unsupported = CoreError::auth_unsupported("totp-v1");
    assert_eq!(
        auth_unsupported.exit_status(),
        ExitStatus::AuthorizationDenied
    );
    assert_eq!(auth_unsupported.code_str(), "AUTH_UNSUPPORTED");

    let custom = CoreError::from_code(ErrorCode::Busy).with_recovery(RecoveryAction {
        action: "custom recovery",
        retryable: false,
    });
    assert_eq!(custom.recovery().action, "custom recovery");
    assert!(!custom.is_retryable());
    assert_eq!(CoreError::from_code(ErrorCode::Busy).code_str(), "BUSY");
}

#[test]
fn model_service_name_mode_and_durations() {
    assert!(ServiceName::new("foo").is_ok());
    assert!(ServiceName::new("A0._-z").is_ok());
    assert!(ServiceName::new("Foo").unwrap() != ServiceName::new("foo").unwrap());
    let max_len = format!("a{}", "b".repeat(62));
    assert_eq!(max_len.len(), 63);
    assert!(ServiceName::new(&max_len).is_ok());
    let too_long = format!("a{}", "b".repeat(63));
    assert!(ServiceName::new(&too_long).is_err());
    for invalid in [
        "", "-foo", ".foo", "_foo", "foo bar", "foo/bar", "2fa", "totp-v1",
    ] {
        assert!(
            ServiceName::new(invalid).is_err(),
            "service name {invalid:?} must fail"
        );
    }
    assert_eq!(ServiceName::new("foo").unwrap().to_string(), "foo");
    assert_eq!(ServiceName::new("foo").unwrap().as_str(), "foo");

    assert_eq!(Mode::default(), Mode::Exclusive);
    assert_eq!(Mode::exclusive(), Mode::Exclusive);
    assert!(!Mode::Exclusive.is_multi());
    assert_eq!(Mode::Exclusive.max_clients(), 1);
    assert_eq!(
        Mode::multi(),
        Mode::Multi {
            max_clients: DEFAULT_MULTI_MAX_CLIENTS
        }
    );
    assert_eq!(DEFAULT_MULTI_MAX_CLIENTS, 4);
    assert_eq!(MIN_MULTI_MAX_CLIENTS, 1);
    assert_eq!(MAX_MULTI_MAX_CLIENTS, 16);
    assert!(Mode::multi_with_limit(1).is_ok());
    assert!(Mode::multi_with_limit(16).is_ok());
    assert!(Mode::multi_with_limit(0).is_err());
    assert!(Mode::multi_with_limit(17).is_err());
    assert_eq!(Mode::multi().max_clients(), 4);
    assert!(Mode::multi().is_multi());
    assert_eq!(
        Mode::from_cli_options(false, false, None).unwrap(),
        Mode::Exclusive
    );
    assert_eq!(
        Mode::from_cli_options(false, true, None).unwrap(),
        Mode::Exclusive
    );
    assert_eq!(
        Mode::from_cli_options(true, false, None).unwrap(),
        Mode::multi()
    );
    assert_eq!(
        Mode::from_cli_options(true, false, Some(8)).unwrap(),
        Mode::Multi { max_clients: 8 }
    );
    assert!(Mode::from_cli_options(true, true, None).is_err());
    assert!(Mode::from_cli_options(false, true, Some(4)).is_err());
    assert!(Mode::from_cli_options(false, false, Some(4)).is_err());
    assert!(Mode::from_cli_options(true, false, Some(0)).is_err());
    assert_eq!(
        Mode::Multi { max_clients: 17 }.validate(),
        Err(CoreError::invalid_spec(
            "multi max-clients must be in the range 1 to 16"
        ))
    );

    assert_eq!(DurationMs::parse("500ms").unwrap(), ms(500));
    assert_eq!(DurationMs::parse("20s").unwrap(), ms(20_000));
    assert_eq!(DurationMs::parse("2m").unwrap(), ms(120_000));
    assert_eq!(DurationMs::parse("1h").unwrap(), ms(3_600_000));
    assert_eq!(
        DurationMs::parse_allow_zero("0s").unwrap(),
        DurationMs::ZERO
    );
    for invalid in ["", "30", "0s", "-1s", "1.5s", "1S", "1d", " 1s", "1 s"] {
        assert!(
            DurationMs::parse(invalid).is_err(),
            "duration {invalid:?} must fail"
        );
    }
    assert!(DurationMs::parse("18446744073709551615h").is_err());
    assert_eq!(DurationMs::from_secs(120).unwrap(), ms(120_000));
    assert!(DurationMs::from_secs(u64::MAX).is_err());
    assert_eq!(
        ms(u64::MAX).checked_add(ms(1)).unwrap_err().code(),
        ErrorCode::InvalidSpec
    );
    assert_eq!(
        ms(u64::MAX).checked_mul(2).unwrap_err().code(),
        ErrorCode::InvalidSpec
    );
    assert_eq!(DEFAULT_HEARTBEAT, ms(20_000));
    assert_eq!(DEFAULT_TIMEOUT, ms(120_000));
    assert_eq!(DEFAULT_HANDSHAKE_TIMEOUT, ms(30_000));
    assert_eq!(DEFAULT_WAIT, ms(150_000));
    assert_eq!(DEFAULT_DISCOVERY_TIMEOUT, ms(3_000));
    assert_eq!(MIN_TIMEOUT_HEARTBEATS, 3);
}

#[test]
fn model_listen_spec_enforces_protocol_timing_maxima() {
    assert_eq!(MAX_HANDSHAKE_LIMIT_MS, 300_000);
    assert_eq!(MAX_HEARTBEAT_MS, 120_000);
    assert_eq!(MAX_LEASE_TIMEOUT_MS, 3_600_000);
    let name = ServiceName::new("foo").unwrap();
    let target = TargetEndpoint::parse("127.0.0.1:4096").unwrap();
    let listen = ListenSpec::new(name, target).unwrap();

    assert!(listen.clone().with_handshake_timeout(ms(300_001)).is_err());
    assert!(listen.clone().with_timeout(ms(3_600_001)).is_err());
    let at_heartbeat_limit = listen
        .clone()
        .with_timeout(ms(3 * 120_001))
        .unwrap()
        .with_heartbeat(ms(120_001));
    assert!(at_heartbeat_limit.is_err());

    assert!(listen.clone().with_handshake_timeout(ms(300_000)).is_ok());
    assert!(listen.clone().with_timeout(ms(3_600_000)).is_ok());
    assert!(
        listen
            .clone()
            .with_timeout(ms(3 * 120_000))
            .unwrap()
            .with_heartbeat(ms(120_000))
            .is_ok()
    );
}

#[test]
fn model_listen_and_connect_specs_validate_defaults_and_constraints() {
    let name = ServiceName::new("foo").unwrap();
    let target = TargetEndpoint::parse("127.0.0.1:4096").unwrap();
    let listen = ListenSpec::new(name.clone(), target.clone()).unwrap();
    assert_eq!(listen.mode, Mode::Exclusive);
    assert_eq!(listen.heartbeat, DEFAULT_HEARTBEAT);
    assert_eq!(listen.timeout, DEFAULT_TIMEOUT);
    assert_eq!(listen.handshake_timeout, DEFAULT_HANDSHAKE_TIMEOUT);
    assert_eq!(listen.ice, IcePolicy::default_policy());
    assert_eq!(listen.ice.effective_stun_uris(), vec![DEFAULT_STUN_URI]);
    assert_eq!(listen.ice.turn(), TurnMode::Off);
    assert_eq!(listen.ice.ip_family(), IpFamily::Any);
    assert!(!listen.ice.is_relay_only());

    assert!(listen.clone().with_mode(Mode::multi()).is_ok());
    assert!(
        listen
            .clone()
            .with_mode(Mode::Multi { max_clients: 0 })
            .is_err()
    );
    assert!(listen.clone().with_heartbeat(ms(0)).is_err());
    assert!(listen.clone().with_timeout(ms(59_999)).is_err());
    assert!(listen.clone().with_timeout(ms(60_000)).is_ok());
    assert!(listen.clone().with_handshake_timeout(ms(0)).is_err());
    let relay_missing_turn =
        IcePolicy::new(StunPolicy::Default, TurnMode::Off, true, IpFamily::Any).unwrap_err();
    assert_eq!(relay_missing_turn.code(), ErrorCode::InvalidSpec);
    assert_eq!(
        listen.clone().with_mode(Mode::Multi { max_clients: 17 }),
        Err(CoreError::invalid_spec(
            "multi max-clients must be in the range 1 to 16"
        ))
    );

    let bind = BindSpec::default();
    assert_eq!(bind, BindSpec::loopback(None));
    assert_eq!(bind.to_string(), "127.0.0.1");
    assert!(bind.is_loopback());
    assert_eq!(bind.family(), IpFamily::V4);
    assert_eq!(bind.port(), None);
    let connect = ConnectSpec::new(name.clone(), bind).unwrap();
    assert_eq!(connect.wait, DEFAULT_WAIT);
    assert_eq!(connect.discovery_timeout, DEFAULT_DISCOVERY_TIMEOUT);
    assert_eq!(connect.peer, None);
    assert!(connect.allowed_sources.is_empty());
    assert!(connect.clone().with_wait(DurationMs::ZERO).is_ok());
    assert!(connect.clone().with_discovery_timeout(ms(0)).is_err());
    assert!(
        connect
            .clone()
            .with_peer(Some(device_id("WORK_ID")))
            .is_ok()
    );
    assert!(DeviceId::new("bad id").is_err());

    let port = Port::new(8080).unwrap();
    assert_eq!(port.get(), 8080);
    assert_eq!(Port::parse("8080").unwrap(), port);
    assert!(Port::parse("0").is_err());
    assert!(Port::parse("65536").is_err());
    assert!(Port::parse("+80").is_err());
    assert!(Port::parse("").is_err());
    let loopback_port = BindSpec::loopback(Some(port));
    assert_eq!(loopback_port.to_string(), "127.0.0.1:8080");
    assert_eq!(loopback_port.port(), Some(port));
    assert_eq!(
        BindSpec::interface("eth0", Some(port)).unwrap().to_string(),
        "interface:eth0:8080"
    );
    assert!(BindSpec::interface("", None).is_err());
    assert!(BindSpec::interface("eth0 extra", None).is_err());
}

#[test]
fn model_endpoint_bind_and_source_policy_validation() {
    let v4 = TargetEndpoint::parse("127.0.0.1:4096").unwrap();
    assert_eq!(v4.port().get(), 4096);
    assert_eq!(v4.as_literal(), Some("127.0.0.1:4096".parse().unwrap()));
    assert_eq!(v4.dns_host(), None);
    assert_eq!(v4.to_string(), "127.0.0.1:4096");

    let v6 = TargetEndpoint::parse("[::1]:8080").unwrap();
    assert_eq!(v6.as_literal(), Some("[::1]:8080".parse().unwrap()));
    let mapped = TargetEndpoint::parse("[::ffff:127.0.0.1]:8080").unwrap();
    assert_eq!(mapped.as_literal(), Some("127.0.0.1:8080".parse().unwrap()));
    let private_lan = TargetEndpoint::parse("10.0.0.5:4096").unwrap();
    assert!(private_lan.as_literal().is_some());
    assert!(TargetEndpoint::parse("[fd00::5]:4096").is_ok());
    let dns = TargetEndpoint::parse("my_container:8080").unwrap();
    assert_eq!(dns.dns_host(), Some("my_container"));
    assert_eq!(dns.as_literal(), None);
    assert!(TargetEndpoint::parse("localhost:8080").is_ok());

    let port80 = Port::new(80).unwrap();
    for numeric in [
        "0x7f000001",
        "0X7F000001",
        "0x7f.0.0.1",
        "2130706433",
        "127.0.0.1",
        "127.0.0.01",
    ] {
        assert!(
            TargetEndpoint::from_dns(numeric, port80).is_err(),
            "numeric DNS target {numeric:?} must fail"
        );
    }
    for numeric in [
        "0x7f000001",
        "0X7F000001",
        "0x7f.0.0.1",
        "2130706433",
        "127.0.0.01",
    ] {
        assert!(
            TargetEndpoint::parse(&format!("{numeric}:80")).is_err(),
            "numeric target {numeric:?} must fail"
        );
    }
    assert!(TargetEndpoint::from_dns("host.example", port80).is_ok());
    assert!(TargetEndpoint::from_literal("127.0.0.1:0".parse().unwrap()).is_err());
    assert!(TargetEndpoint::from_literal("[::1]:0".parse().unwrap()).is_err());
    assert_eq!(
        TargetEndpoint::from_literal("127.0.0.1:4096".parse().unwrap())
            .unwrap()
            .port()
            .get(),
        4096
    );

    for invalid in [
        "",
        "127.0.0.1",
        "[::1]",
        "127.0.0.01:80",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "8.8.8.8:80",
        "0.0.0.0:80",
        "169.254.1.1:80",
        "224.0.0.1:80",
        "255.255.255.255:80",
        "[fe80::1]:80",
        "fe80::1:80",
        "http://127.0.0.1:80",
        "user@127.0.0.1:80",
        "127.0.0.1:80/path",
        "*:80",
        "127.0.0.1:80?x",
    ] {
        assert!(
            TargetEndpoint::parse(invalid).is_err(),
            "target {invalid:?} must fail"
        );
    }
    assert!(
        dns.validate_resolved_addrs([IpFamily4::LOOPBACK, IpFamily4::LAN])
            .is_ok()
    );
    assert!(
        dns.validate_resolved_addrs([IpFamily4::LOOPBACK, IpFamily4::PUBLIC])
            .is_err()
    );
    assert!(dns.validate_resolved_addrs(Vec::new()).is_err());
    assert_eq!(
        validate_application_addr("::ffff:10.0.0.7".parse().unwrap()).unwrap(),
        "10.0.0.7".parse::<std::net::IpAddr>().unwrap()
    );
    assert!(validate_application_addr("::ffff:8.8.8.8".parse().unwrap()).is_err());

    let bind = BindSpec::parse("127.0.0.1:8080").unwrap();
    assert!(bind.is_loopback());
    assert_eq!(bind.family(), IpFamily::V4);
    assert_eq!(bind.port().map(Port::get), Some(8080));
    let bind_v6 = BindSpec::parse("[::1]:8080").unwrap();
    assert_eq!(bind_v6.family(), IpFamily::V6);
    assert!(bind_v6.is_loopback());
    for invalid in [
        "localhost:8080",
        "0.0.0.0:8080",
        "8.8.8.8:8080",
        "127.0.0.1",
    ] {
        assert!(
            BindSpec::parse(invalid).is_err(),
            "bind {invalid:?} must fail"
        );
    }

    let source = SourcePrefix::parse("192.168.1.0/24").unwrap();
    assert_eq!(source.family(), IpFamily::V4);
    assert_eq!(source.prefix_len(), 24);
    assert_eq!(source.to_string(), "192.168.1.0/24");
    assert!(source.contains("192.168.1.9".parse().unwrap()));
    assert!(!source.contains("192.168.2.1".parse().unwrap()));
    assert_eq!(
        SourcePrefix::parse("10.1.2.3/8").unwrap().to_string(),
        "10.0.0.0/8"
    );
    assert!(SourcePrefix::parse("172.16.0.0/12").is_ok());
    let ula = SourcePrefix::parse("fd00::/8").unwrap();
    assert_eq!(ula.family(), IpFamily::V6);
    assert!(ula.contains("fd12::1".parse().unwrap()));
    for invalid in [
        "0.0.0.0/0",
        "::/0",
        "8.8.8.0/24",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "192.168.0.0/15",
        "172.15.0.0/12",
        "fe80::/10",
        "2001:db8::/32",
        "fc00::/6",
        "::ffff:10.0.0.0/104",
        "192.168.1.0",
        "192.168.1.0/33",
        "bad/24",
    ] {
        assert!(
            SourcePrefix::parse(invalid).is_err(),
            "source prefix {invalid:?} must fail"
        );
    }

    let loopback = BindSpec::default();
    assert!(loopback.validate_source_policy(&[]).is_ok());
    assert!(loopback.validate_source_policy(&[source]).is_err());
    let lan_bind = BindSpec::from_literal("10.0.0.5:8080".parse::<SocketAddr>().unwrap()).unwrap();
    assert!(!lan_bind.is_loopback());
    assert_eq!(lan_bind.family(), IpFamily::V4);
    assert!(lan_bind.validate_source_policy(&[]).is_err());
    assert!(lan_bind.validate_source_policy(&[source]).is_ok());
    assert!(lan_bind.validate_source_policy(&[ula]).is_err());
    let interface = BindSpec::interface("eth0", None).unwrap();
    assert!(!interface.is_loopback());
    assert_eq!(interface.family(), IpFamily::V4);
    assert!(interface.validate_source_policy(&[]).is_err());
    assert!(interface.validate_source_policy(&[source]).is_ok());
    assert!(interface.validate_source_policy(&[ula]).is_err());
    let loopback_interface = BindSpec::interface("lo", None).unwrap();
    assert!(loopback_interface.is_loopback());
    assert!(loopback_interface.validate_source_policy(&[]).is_ok());
    assert!(
        loopback_interface
            .validate_source_policy(&[source])
            .is_err()
    );

    let name = ServiceName::new("foo").unwrap();
    let mut connect = ConnectSpec::new(name.clone(), BindSpec::default()).unwrap();
    connect.bind = lan_bind.clone();
    assert!(connect.validate().is_err());
    connect.allowed_sources = vec![source];
    assert!(connect.validate().is_ok());
    assert!(ConnectSpec::new_with_sources(name, lan_bind, vec![source]).is_ok());
}

// Small helper constants for readable IP literals in tests.
struct IpFamily4;
impl IpFamily4 {
    const LOOPBACK: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
    const LAN: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));
    const PUBLIC: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));
}

#[test]
fn model_ice_policy_stun_selection_and_validation() {
    let default = IcePolicy::default_policy();
    assert_eq!(default, IcePolicy::default());
    assert_eq!(default.stun(), &StunPolicy::Default);
    assert_eq!(default.effective_stun_uris(), vec![DEFAULT_STUN_URI]);
    assert!(!default.stun_effectively_disabled());

    let replacement = IcePolicy::from_cli_options(
        ["stun:stun.internal.example:3478"],
        false,
        TurnMode::Off,
        false,
        IpFamily::V4,
    )
    .unwrap();
    assert_eq!(
        replacement.effective_stun_uris(),
        vec!["stun:stun.internal.example:3478"]
    );
    assert_eq!(replacement.turn(), TurnMode::Off);
    assert_eq!(replacement.ip_family(), IpFamily::V4);
    assert!(!replacement.stun_effectively_disabled());

    let disabled = IcePolicy::from_cli_options(
        Vec::<String>::new(),
        true,
        TurnMode::Off,
        false,
        IpFamily::Any,
    )
    .unwrap();
    assert!(disabled.effective_stun_uris().is_empty());
    assert!(disabled.stun_effectively_disabled());
    assert!(disabled.stun().is_disabled());

    let empty_list = IcePolicy::from_cli_options(
        Vec::<String>::new(),
        false,
        TurnMode::Off,
        false,
        IpFamily::Any,
    )
    .unwrap();
    assert_eq!(empty_list.stun(), &StunPolicy::Default);

    let conflict = IcePolicy::from_cli_options(
        ["stun:stun.internal.example:3478"],
        true,
        TurnMode::Off,
        false,
        IpFamily::Any,
    )
    .unwrap_err();
    assert_eq!(conflict.code(), ErrorCode::InvalidSpec);

    let relay_off =
        IcePolicy::new(StunPolicy::Default, TurnMode::Off, true, IpFamily::Any).unwrap_err();
    assert_eq!(relay_off.code(), ErrorCode::InvalidSpec);
    let relay = IcePolicy::new(StunPolicy::Disabled, TurnMode::Matrix, true, IpFamily::V6).unwrap();
    assert!(relay.is_relay_only());
    assert_eq!(relay.turn(), TurnMode::Matrix);
    assert_eq!(relay.ip_family(), IpFamily::V6);
    assert!(relay.effective_stun_uris().is_empty());
    assert!(relay.stun_effectively_disabled());
    let explicit_stun_uri = StunUri::parse("stun:stun.internal.example:3478").unwrap();
    assert!(
        IcePolicy::new(
            StunPolicy::Replacement(vec![explicit_stun_uri]),
            TurnMode::Matrix,
            true,
            IpFamily::Any
        )
        .is_err()
    );

    assert!(StunUri::parse("stun:stun.cloudflare.com:3478").is_ok());
    assert_eq!(
        StunUri::parse("stun:[::1]:3478").unwrap().to_string(),
        "stun:[::1]:3478"
    );
    assert!(StunUri::parse("stun:127.0.0.1:3478").is_ok());
    for invalid in [
        "turn:host:3478",
        "stun:host",
        "stun:user@host:3478",
        "stun://host:3478",
        "stun:host:0",
        "stun:host:65536",
        "stun:127.0.0.01:3478",
        "stun:",
        "host:3478",
    ] {
        assert!(
            StunUri::parse(invalid).is_err(),
            "STUN URI {invalid:?} must fail"
        );
    }
    assert_eq!(
        StunPolicy::from_config(None::<Vec<String>>).unwrap(),
        StunPolicy::Default
    );
    assert_eq!(
        StunPolicy::from_config(Some(Vec::<String>::new())).unwrap(),
        StunPolicy::Disabled
    );
    assert!(matches!(
        StunPolicy::from_config(Some(["stun:host.example:3478"])).unwrap(),
        StunPolicy::Replacement(_)
    ));
    assert!(TurnMode::parse("off").is_ok());
    assert!(TurnMode::parse("matrix").is_ok());
    assert!(TurnMode::parse("other").is_err());
    assert!(IpFamily::parse("any").is_ok());
    assert!(IpFamily::parse("v4").is_ok());
    assert!(IpFamily::parse("v6").is_ok());
    assert!(IpFamily::parse("bad").is_err());
}

#[test]
fn discovery_offers_debug_redacts_peer_fingerprint_key() {
    let peer = VerifiedPeer::trusted(device_id("HOME_ID"), "fingerprint-secret-token").unwrap();
    let offer = DiscoveryOffer::new(
        ServiceName::new("work").unwrap(),
        RequestId::from_bytes([1; 16]),
        generation(1),
        peer,
        Port::new(8080).unwrap(),
        Mode::Exclusive,
        true,
    );
    let mut offers = DiscoveryOffers::new();
    assert!(offers.insert(offer));
    let offers_debug = format!("{offers:?}");
    assert!(offers_debug.contains("<redacted>"));
    assert!(!offers_debug.contains("fingerprint-secret-token"));
}

#[test]
fn model_ids_handles_and_safe_formatting() {
    let valid = "0123456789abcdef0123456789abcdef";
    let sid = SessionId::new(valid).unwrap();
    assert_eq!(sid.as_str(), valid);
    assert_eq!(sid.to_string(), valid);
    assert!(format!("{sid:?}").contains("SessionId"));
    assert!(SessionId::new("0123456789ABCDEF0123456789abcdef").is_err());
    assert!(SessionId::new("short").is_err());
    assert!(SessionId::new("0123456789abcdef0123456789abcdeg").is_err());
    assert_eq!(
        SessionId::from_bytes([0xab; 16]).as_str(),
        "abababababababababababababababab"
    );
    assert_eq!(AttemptId::from_bytes([1; 16]).to_string(), "01".repeat(16));
    assert_eq!(RequestId::from_bytes([2; 16]).to_string(), "02".repeat(16));
    assert_eq!(
        ChallengeId::from_bytes([3; 16]).to_string(),
        "03".repeat(16)
    );

    assert!(Generation::new(0).is_err());
    assert_eq!(generation(7).get(), 7);
    assert_eq!(generation(7).next().unwrap().get(), 8);
    assert_eq!(generation(7).to_string(), "7");

    assert_eq!(device_id("WORK_ID").to_string(), "WORK_ID");
    assert!(DeviceId::new("").is_err());
    assert!(DeviceId::new("bad id").is_err());
    assert!(DeviceId::new(&"x".repeat(256)).is_err());
    assert!(!format!("{:?}", device_id("WORK_ID")).is_empty());

    assert_eq!(JobId::new("c7").unwrap().to_string(), "c7");
    assert_eq!(JobId::new("job_1").unwrap().as_str(), "job_1");
    for invalid in ["", "-bad", "bad id", "bad/id", "bad\tid"] {
        assert!(JobId::new(invalid).is_err());
    }

    let peer = VerifiedPeer::trusted(device_id("HOME_ID"), "fingerprint-secret-token").unwrap();
    assert_eq!(peer.device_id(), &device_id("HOME_ID"));
    assert!(peer.is_verified());
    assert!(peer.is_approved());
    assert_eq!(peer.to_string(), "peer HOME_ID");
    let peer_debug = format!("{peer:?}");
    assert!(peer_debug.contains("<redacted>"));
    assert!(!peer_debug.contains("fingerprint-secret-token"));
    let unverified = VerifiedPeer::from_adapter(
        device_id("HOME_ID"),
        "fp",
        mxcat_core::model::PeerVerification::Unverified,
        mxcat_core::model::PeerApproval::Unknown,
    )
    .unwrap();
    assert!(!unverified.is_verified());
    assert!(!unverified.is_approved());
    assert!(VerifiedPeer::trusted(device_id("HOME_ID"), "").is_err());

    let ctx = trusted_context(session_id(1), generation(1), peer);
    assert_eq!(ctx.session_id(), &session_id(1));
    assert_eq!(ctx.generation(), generation(1));
    assert_eq!(ctx.decision_timeout(), ms(30_000));
    assert!(ctx.dtls_bound());
    assert_eq!(ctx.method(), &AuthorizationMethod::DeviceV1);
    let ctx_debug = format!("{ctx:?}");
    assert!(ctx_debug.contains("dtls_bound"));
    assert!(!ctx_debug.contains("fingerprint-secret-token"));
    assert_eq!(
        ctx.clone().with_decision_timeout(ms(0)).unwrap_err().code(),
        ErrorCode::InvalidSpec
    );
    let short_ctx = ctx.with_decision_timeout(ms(5_000)).unwrap();
    assert_eq!(short_ctx.decision_timeout(), ms(5_000));

    let challenge_id = ChallengeId::from_bytes([9; 16]);
    let handle = ChallengeHandle::new(
        challenge_id.clone(),
        session_id(1),
        generation(1),
        ms(5_000),
    )
    .unwrap();
    assert_eq!(handle.session_id(), &session_id(1));
    assert_eq!(handle.generation(), generation(1));
    assert_eq!(handle.deadline(), ms(5_000));
    assert!(!handle.is_expired(ms(4_999)));
    assert!(handle.is_expired(ms(5_000)));
    let handle_debug = format!("{handle:?}");
    assert!(!handle_debug.contains(challenge_id.as_str()));
    assert!(handle_debug.contains("<opaque>"));
    assert!(!handle.to_string().contains(challenge_id.as_str()));
    assert!(
        ChallengeHandle::new(challenge_id, session_id(1), generation(1), DurationMs::ZERO).is_err()
    );
}

#[test]
fn auth_device_v1_success_and_capability_stream_permits() {
    let sid = session_id(1);
    let gen_id = generation(1);
    let peer = trusted_peer("HOME_ID");
    let mut authorizer = authorizer_for("HOME_ID");
    let context = trusted_context(sid.clone(), gen_id, peer);

    let admission = authorizer.begin(context.clone());
    let capability = match admission {
        Admission::Granted(capability) => capability,
        other => panic!("expected grant, got {other:?}"),
    };
    assert_eq!(capability.session_id(), &sid);
    assert_eq!(capability.generation(), gen_id);
    assert_eq!(capability.live_generation(), Some(gen_id));
    assert!(capability.is_live());
    assert!(capability.ensure_live().is_ok());
    assert!(capability.permits_generation(&sid, gen_id));
    assert!(!capability.permits_generation(&session_id(2), gen_id));
    assert!(!capability.permits_generation(&sid, generation(2)));

    let permit = capability.permit_stream(&sid, gen_id).unwrap();
    assert_eq!(permit.session_id(), &sid);
    assert_eq!(permit.generation(), gen_id);
    assert_eq!(
        permit.to_string(),
        format!("StreamPermit(session={sid}, generation={gen_id})")
    );
    assert!(
        capability
            .permit_stream(&session_id(2), gen_id)
            .unwrap_err()
            .code()
            == ErrorCode::AuthDenied
    );
    assert!(
        capability
            .permit_stream(&sid, generation(2))
            .unwrap_err()
            .code()
            == ErrorCode::AuthDenied
    );

    let again = match authorizer.begin(context) {
        Admission::Granted(capability) => capability,
        other => panic!("expected idempotent grant, got {other:?}"),
    };
    assert_eq!(again.session_id(), &sid);
    assert_eq!(again.generation(), gen_id);
    capability.invalidate();
    assert!(!capability.is_live());
    assert_eq!(capability.live_generation(), None);
    assert!(capability.permit_stream(&sid, gen_id).is_err());
    assert!(!again.is_live());
    assert_eq!(capability.to_string(), "AuthorizedSession(<opaque>)");
    assert!(!format!("{capability:?}").contains(sid.as_str()));
}

#[test]
fn auth_device_v1_denies_untrusted_contexts_and_revocation() {
    let sid = session_id(2);
    let gen_id = generation(2);
    let mut authorizer = authorizer_for("HOME_ID");

    let trusted = trusted_peer("HOME_ID");
    let unverified = VerifiedPeer::from_adapter(
        device_id("HOME_ID"),
        "fp",
        mxcat_core::model::PeerVerification::Unverified,
        mxcat_core::model::PeerApproval::Approved,
    )
    .unwrap();
    let unknown_verification = VerifiedPeer::from_adapter(
        device_id("HOME_ID"),
        "fp",
        mxcat_core::model::PeerVerification::Unknown,
        mxcat_core::model::PeerApproval::Approved,
    )
    .unwrap();
    let unapproved = VerifiedPeer::from_adapter(
        device_id("HOME_ID"),
        "fp",
        mxcat_core::model::PeerVerification::Verified,
        mxcat_core::model::PeerApproval::Unapproved,
    )
    .unwrap();
    let unknown_approval = VerifiedPeer::from_adapter(
        device_id("HOME_ID"),
        "fp",
        mxcat_core::model::PeerVerification::Verified,
        mxcat_core::model::PeerApproval::Unknown,
    )
    .unwrap();

    assert_denied(
        authorizer.begin(trusted_context(sid.clone(), gen_id, unverified)),
        DenialCode::UnverifiedPeer,
    );
    assert_denied(
        authorizer.begin(trusted_context(sid.clone(), gen_id, unknown_verification)),
        DenialCode::UnknownPeer,
    );
    assert_denied(
        authorizer.begin(trusted_context(sid.clone(), gen_id, unapproved)),
        DenialCode::UnapprovedPeer,
    );
    assert_denied(
        authorizer.begin(trusted_context(sid.clone(), gen_id, unknown_approval)),
        DenialCode::UnknownPeer,
    );
    assert_denied(
        authorizer.begin(
            VerifiedSessionContext::new(
                sid.clone(),
                gen_id,
                trusted.clone(),
                false,
                AuthorizationMethod::DeviceV1,
            )
            .unwrap(),
        ),
        DenialCode::DtlsNotBound,
    );
    assert_denied(
        authorizer.begin(
            VerifiedSessionContext::new(
                sid.clone(),
                gen_id,
                trusted.clone(),
                true,
                AuthorizationMethod::Unsupported("device-v0".to_owned()),
            )
            .unwrap(),
        ),
        DenialCode::UnsupportedMethod,
    );
    let mut other_authorizer = authorizer_for("OTHER_ID");
    assert_denied(
        other_authorizer.begin(trusted_context(sid.clone(), gen_id, trusted.clone())),
        DenialCode::UnknownPeer,
    );

    for (denial, expected_status) in [
        (DenialCode::UnverifiedPeer, ExitStatus::AuthorizationDenied),
        (
            DenialCode::UnsupportedMethod,
            ExitStatus::AuthorizationDenied,
        ),
        (DenialCode::ReservedMessage, ExitStatus::AuthorizationDenied),
    ] {
        assert_eq!(denial.into_core_error().exit_status(), expected_status);
        assert!(!denial.as_str().is_empty());
    }

    let cap = match authorizer.begin(trusted_context(sid.clone(), gen_id, trusted.clone())) {
        Admission::Granted(cap) => cap,
        other => panic!("expected grant, got {other:?}"),
    };
    assert_eq!(authorizer.live_session_count(), 1);
    assert_denied(
        authorizer.begin(trusted_context(sid.clone(), generation(1), trusted.clone())),
        DenialCode::StaleSession,
    );
    assert!(cap.is_live());
    let mut second_peer_authorizer = {
        let mut policy = ListenerPolicy::device_v1();
        policy.approve_peer(device_id("HOME_ID"), TRUSTED_KEY);
        policy.approve_peer(device_id("WORK_ID"), TRUSTED_KEY);
        DeviceV1Authorizer::new(policy).unwrap()
    };
    let first =
        match second_peer_authorizer.begin(trusted_context(sid.clone(), gen_id, trusted.clone())) {
            Admission::Granted(cap) => cap,
            other => panic!("expected grant, got {other:?}"),
        };
    assert_denied(
        second_peer_authorizer.begin(trusted_context(
            sid.clone(),
            gen_id,
            trusted_peer("WORK_ID"),
        )),
        DenialCode::DuplicateSession,
    );
    assert_eq!(second_peer_authorizer.revoke_peer(&device_id("HOME_ID")), 1);
    assert!(!first.is_live());
    assert_eq!(second_peer_authorizer.live_session_count(), 0);

    let cap_to_cancel = cap;
    authorizer.cancel(sid.clone());
    assert!(!cap_to_cancel.is_live());
    assert_eq!(authorizer.live_session_count(), 0);
    authorizer.cancel(sid);
    assert_eq!(authorizer.invalidate_all(), 0);

    let mut cap_for_invalidate =
        match authorizer.begin(trusted_context(session_id(3), gen_id, trusted)) {
            Admission::Granted(cap) => cap,
            other => panic!("expected grant, got {other:?}"),
        };
    cap_for_invalidate.invalidate();
    assert!(!cap_for_invalidate.is_live());
    assert!(authorizer.invalidate_session(&session_id(3)));
    assert!(!authorizer.invalidate_session(&session_id(3)));
    cap_for_invalidate = match authorizer.begin(trusted_context(
        session_id(3),
        gen_id,
        trusted_peer("HOME_ID"),
    )) {
        Admission::Granted(cap) => cap,
        other => panic!("expected fresh grant, got {other:?}"),
    };
    assert_eq!(authorizer.invalidate_all(), 1);
    assert!(!cap_for_invalidate.is_live());
}

#[test]
fn auth_totp_method_is_available_and_reserved_flags_fail_closed() {
    assert_eq!(
        AuthorizationMethod::parse("totp-v1").unwrap(),
        AuthorizationMethod::TotpV1
    );
    assert_eq!(AuthorizationMethod::TotpV1.as_str(), "totp-v1");
    assert!(AuthorizationMethod::TotpV1.is_supported());
    assert!(AuthorizationMethod::TotpV1.is_totp_v1());
    assert!(!AuthorizationMethod::TotpV1.is_device_v1());
    assert_eq!(
        AuthorizationMethod::from_identifier("totp-v1"),
        AuthorizationMethod::TotpV1
    );
    for identifier in ["2fa", "--2fa", "--2fa-stdin"] {
        assert!(mxcat_core::auth::is_reserved_totp_identifier(identifier));
        let error = validate_not_reserved_totp_identifier(identifier).unwrap_err();
        assert_eq!(error.code(), ErrorCode::AuthUnsupported);
        assert_eq!(error.exit_status(), ExitStatus::AuthorizationDenied);
        assert_eq!(
            reject_reserved_auth_flag(identifier).unwrap_err().code(),
            ErrorCode::AuthUnsupported
        );
        assert_eq!(
            AuthorizationMethod::parse(identifier).unwrap_err().code(),
            ErrorCode::AuthUnsupported
        );
        assert!(!AuthorizationMethod::from_identifier(identifier).is_supported());
    }
    assert!(mxcat_core::auth::is_reserved_totp_identifier("totp-v1"));
    assert_eq!(
        ListenerPolicy::from_method_identifier("totp-v1")
            .unwrap_err()
            .code(),
        ErrorCode::InvalidSpec
    );
    assert_eq!(
        ListenerPolicy::new(AuthorizationMethod::TotpV1)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidSpec
    );
    assert!(
        ListenerPolicy::new(AuthorizationMethod::Unsupported("device-v0".to_owned()))
            .unwrap_err()
            .code()
            == ErrorCode::AuthUnsupported
    );
    assert!(
        ListenerPolicy::new(AuthorizationMethod::Unsupported("other".to_owned()))
            .unwrap_err()
            .code()
            == ErrorCode::AuthUnsupported
    );
    assert!(ListenerPolicy::from_method_identifier("device-v1").is_ok());
    assert_eq!(
        AuthorizationMethod::parse("device-v1").unwrap(),
        AuthorizationMethod::DeviceV1
    );
    assert_eq!(
        AuthorizationMethod::default(),
        AuthorizationMethod::DeviceV1
    );
    assert_eq!(
        AuthorizationMethod::Unsupported("device-v0".to_owned()).to_string(),
        "device-v0"
    );
    assert!(
        ListenerPolicy::device_v1()
            .with_pending_decision_timeout(ms(0))
            .unwrap_err()
            .code()
            == ErrorCode::InvalidSpec
    );

    assert_eq!(
        classify_authorizing_control("HELLO").unwrap(),
        AuthorizingControl::Hello
    );
    assert_eq!(
        classify_authorizing_control("AUTH_CHALLENGE").unwrap(),
        AuthorizingControl::AuthChallenge
    );
    assert_eq!(
        classify_authorizing_control("AUTH_RESPONSE").unwrap(),
        AuthorizingControl::AuthResponse
    );
    assert_eq!(
        classify_authorizing_control("AUTH_DENIED").unwrap(),
        AuthorizingControl::AuthDenied
    );
    assert_eq!(
        classify_authorizing_control("cancel").unwrap(),
        AuthorizingControl::Cancel
    );
    assert_eq!(
        classify_authorizing_control("CLOSE").unwrap(),
        AuthorizingControl::Close
    );
    for critical in ["AUTH_CHALLENGE", "AUTH_RESPONSE", "AUTH_DENIED"] {
        assert!(is_reserved_auth_control_type(critical));
    }
    assert!(
        classify_authorizing_control("UNKNOWN_REQUIRED")
            .unwrap_err()
            .code()
            == ErrorCode::AuthDenied
    );
}

// Test-only fake authorizer; never compiled into the library or release.
struct FakePendingAuthorizer {
    inner: DeviceV1Authorizer,
    pending: Option<PendingEntry>,
    next_denial: Option<DenialCode>,
}

struct PendingEntry {
    handle: ChallengeHandle,
    context: VerifiedSessionContext,
}

enum FakeCompletion {
    Granted(AuthorizedSession),
    Denied(DenialCode),
}

impl FakePendingAuthorizer {
    fn new(inner: DeviceV1Authorizer) -> Self {
        Self {
            inner,
            pending: None,
            next_denial: None,
        }
    }

    fn denying(mut self, code: DenialCode) -> Self {
        self.next_denial = Some(code);
        self
    }

    fn complete(&mut self, handle: &ChallengeHandle, elapsed: DurationMs) -> FakeCompletion {
        let Some(pending) = self.pending.as_ref() else {
            return FakeCompletion::Denied(DenialCode::StaleSession);
        };
        if pending.handle.session_id() != handle.session_id()
            || pending.handle.generation() != handle.generation()
            || pending.handle.challenge_id() != handle.challenge_id()
        {
            return FakeCompletion::Denied(DenialCode::ChallengeMismatch);
        }
        if handle.is_expired(elapsed) {
            self.pending = None;
            return FakeCompletion::Denied(DenialCode::ChallengeExpired);
        }
        let Some(pending) = self.pending.take() else {
            return FakeCompletion::Denied(DenialCode::StaleSession);
        };
        match self.inner.begin(pending.context) {
            Admission::Granted(capability) => FakeCompletion::Granted(capability),
            Admission::Denied(code) => FakeCompletion::Denied(code),
            Admission::Pending(_) => FakeCompletion::Denied(DenialCode::PolicyDenied),
        }
    }
}

impl SessionAuthorizer for FakePendingAuthorizer {
    fn begin(&mut self, context: VerifiedSessionContext) -> Admission {
        if let Some(code) = self.next_denial.take() {
            return Admission::Denied(code);
        }
        if self.pending.is_some() {
            return Admission::Denied(DenialCode::DuplicateSession);
        }
        let challenge_id = ChallengeId::from_bytes([0x44; 16]);
        let handle = ChallengeHandle::new(
            challenge_id,
            context.session_id().clone(),
            context.generation(),
            context.decision_timeout(),
        )
        .expect("valid challenge deadline");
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
fn auth_fake_pending_cancel_stale_completion_and_policy_denial() {
    let sid = session_id(4);
    let gen_id = generation(1);
    let ctx = trusted_context(sid.clone(), gen_id, trusted_peer("HOME_ID"));
    let mut fake = FakePendingAuthorizer::new(authorizer_for("HOME_ID"));

    let admission = fake.begin(ctx.clone());
    let handle = match &admission {
        Admission::Pending(handle) => handle.clone(),
        other => panic!("expected pending, got {other:?}"),
    };
    assert_eq!(handle.session_id(), &sid);
    assert_eq!(handle.generation(), gen_id);
    assert_eq!(handle.deadline(), ms(30_000));
    let mut tcp_operations = 0;
    assert!(!attempt_stream_open(
        &admission,
        &sid,
        gen_id,
        &mut tcp_operations
    ));
    assert_eq!(tcp_operations, 0);

    let completion = fake.complete(&handle, ms(1_000));
    let capability = match completion {
        FakeCompletion::Granted(capability) => capability,
        FakeCompletion::Denied(code) => panic!("unexpected denial {code}"),
    };
    assert_eq!(capability.live_generation(), Some(gen_id));
    let granted = Admission::Granted(capability);
    assert!(attempt_stream_open(
        &granted,
        &sid,
        gen_id,
        &mut tcp_operations
    ));
    assert_eq!(tcp_operations, 1);

    let mut cancel_fake = FakePendingAuthorizer::new(authorizer_for("HOME_ID"));
    let cancel_admission = cancel_fake.begin(ctx.clone());
    let cancel_handle = match &cancel_admission {
        Admission::Pending(handle) => handle.clone(),
        other => panic!("expected pending, got {other:?}"),
    };
    cancel_fake.cancel(sid.clone());
    match cancel_fake.complete(&cancel_handle, ms(500)) {
        FakeCompletion::Granted(capability) => panic!("unexpected grant: {capability}"),
        FakeCompletion::Denied(code) => assert_eq!(code, DenialCode::StaleSession),
    }

    let mut stale_fake = FakePendingAuthorizer::new(authorizer_for("HOME_ID"));
    let old_sid = session_id(5);
    let old_ctx = trusted_context(old_sid.clone(), gen_id, trusted_peer("HOME_ID"));
    let old_admission = stale_fake.begin(old_ctx);
    let old_handle = match &old_admission {
        Admission::Pending(handle) => handle.clone(),
        other => panic!("expected pending, got {other:?}"),
    };
    stale_fake.cancel(old_sid);
    let new_sid = session_id(6);
    let new_ctx = trusted_context(new_sid.clone(), gen_id, trusted_peer("HOME_ID"));
    let new_admission = stale_fake.begin(new_ctx);
    let new_handle = match &new_admission {
        Admission::Pending(handle) => handle.clone(),
        other => panic!("expected pending, got {other:?}"),
    };
    match stale_fake.complete(&old_handle, ms(1_000)) {
        FakeCompletion::Granted(capability) => {
            panic!("stale handle authorized a new session: {capability}")
        }
        FakeCompletion::Denied(code) => assert_eq!(code, DenialCode::ChallengeMismatch),
    }
    match stale_fake.complete(&new_handle, ms(1_000)) {
        FakeCompletion::Granted(capability) => {
            assert_eq!(capability.session_id(), &new_sid);
        }
        FakeCompletion::Denied(code) => panic!("unexpected denial {code}"),
    }

    let mut expire_fake = FakePendingAuthorizer::new(authorizer_for("HOME_ID"));
    let short_ctx = ctx
        .clone()
        .with_decision_timeout(ms(5_000))
        .expect("positive timeout");
    let expire_admission = expire_fake.begin(short_ctx);
    let expire_handle = match &expire_admission {
        Admission::Pending(handle) => handle.clone(),
        other => panic!("expected pending, got {other:?}"),
    };
    assert_eq!(expire_handle.deadline(), ms(5_000));
    match expire_fake.complete(&expire_handle, ms(5_000)) {
        FakeCompletion::Granted(capability) => {
            panic!("expired challenge granted access: {capability}")
        }
        FakeCompletion::Denied(code) => assert_eq!(code, DenialCode::ChallengeExpired),
    }

    let mut denial_fake =
        FakePendingAuthorizer::new(authorizer_for("HOME_ID")).denying(DenialCode::PolicyDenied);
    let denial = denial_fake.begin(ctx);
    assert!(!attempt_stream_open(
        &denial,
        &sid,
        gen_id,
        &mut tcp_operations
    ));
    assert_eq!(tcp_operations, 1);
    assert_denied(denial, DenialCode::PolicyDenied);
}

#[test]
fn lease_timings_59_60_119_120_and_closed_is_terminal() {
    let sid = session_id(7);
    let gen_id = generation(1);
    let config = LeaseConfig::default();
    assert_eq!(config.heartbeat(), ms(20_000));
    assert_eq!(config.timeout(), ms(120_000));
    assert_eq!(config.suspect_after(), ms(60_000));
    assert!(LeaseConfig::new(ms(0), ms(120_000)).is_err());
    assert!(LeaseConfig::new(ms(20_000), ms(0)).is_err());
    assert!(LeaseConfig::new(ms(20_000), ms(59_999)).is_err());
    assert!(LeaseConfig::new(ms(20_000), ms(60_000)).is_ok());

    let mut lease = Lease::activate(sid.clone(), gen_id, config, at(0));
    assert_eq!(lease.refresh(at(59_000)), LeaseState::Active);
    assert_eq!(lease.refresh(at(60_000)), LeaseState::Suspect);
    assert_eq!(lease.refresh(at(119_000)), LeaseState::Suspect);
    assert_eq!(lease.refresh(at(120_000)), LeaseState::Closed);
    assert_eq!(lease.close_reason(), Some(LeaseCloseReason::LeaseExpired));
    assert!(!lease.is_live_for(&sid, gen_id));
    assert_eq!(lease.refresh(at(999_999)), LeaseState::Closed);
    assert_eq!(
        lease
            .issue_ping(at(999_999), PingNonce::from_bytes([1; 16]))
            .unwrap(),
        None
    );
    assert_eq!(
        lease.receive_pong(
            at(999_999),
            &Pong::new(sid, gen_id, PingNonce::from_bytes([1; 16]))
        ),
        PongOutcome::IgnoredClosed
    );
}

#[test]
fn lease_stale_duplicate_expired_and_cross_session_pongs() {
    let sid = session_id(8);
    let other_sid = session_id(9);
    let gen_id = generation(1);
    let config = LeaseConfig::default();
    let mut lease = Lease::activate(sid.clone(), gen_id, config, at(0));

    let nonce = PingNonce::parse("0123456789abcdef0123456789abcdef").unwrap();
    let ping = lease
        .issue_ping(at(20_000), nonce.clone())
        .unwrap()
        .expect("live ping");
    assert_eq!(ping.session_id(), &sid);
    assert_eq!(ping.generation(), gen_id);
    assert_eq!(ping.nonce(), &nonce);
    assert_eq!(lease.outstanding_ping_count(), 1);
    assert_eq!(lease.next_ping_at(), at(40_000));

    let pong = Pong::new(sid.clone(), gen_id, nonce.clone());
    assert_eq!(
        lease.receive_pong(at(20_500), &pong),
        PongOutcome::Accepted { recovered: false }
    );
    assert_eq!(lease.last_valid_at(), at(20_500));
    assert_eq!(lease.suspect_deadline(), at(80_500));
    assert_eq!(lease.release_deadline(), at(140_500));
    assert_eq!(
        lease.receive_pong(at(20_600), &pong),
        PongOutcome::IgnoredStale
    );
    let unknown = Pong::new(sid.clone(), gen_id, PingNonce::from_bytes([2; 16]));
    assert_eq!(
        lease.receive_pong(at(20_700), &unknown),
        PongOutcome::IgnoredStale
    );
    let cross_session = Pong::new(other_sid, gen_id, nonce.clone());
    assert_eq!(
        lease.receive_pong(at(20_800), &cross_session),
        PongOutcome::IgnoredCrossSession
    );
    let cross_generation = Pong::new(sid.clone(), generation(2), nonce);
    assert_eq!(
        lease.receive_pong(at(20_900), &cross_generation),
        PongOutcome::IgnoredCrossSession
    );
    assert_eq!(lease.last_valid_at(), at(20_500));
    assert_eq!(lease.refresh(at(80_499)), LeaseState::Active);
    assert_eq!(lease.refresh(at(80_500)), LeaseState::Suspect);

    let mut expiry_lease = Lease::activate(sid.clone(), gen_id, config, at(0));
    let first_nonce = PingNonce::from_bytes([0x11; 16]);
    let second_nonce = PingNonce::from_bytes([0x22; 16]);
    expiry_lease
        .issue_ping(at(0), first_nonce.clone())
        .unwrap()
        .expect("ping");
    expiry_lease
        .issue_ping(at(50_000), second_nonce.clone())
        .unwrap()
        .expect("ping");
    let second_pong = Pong::new(sid.clone(), gen_id, second_nonce);
    assert_eq!(
        expiry_lease.receive_pong(at(60_000), &second_pong),
        PongOutcome::Accepted { recovered: true }
    );
    let first_pong = Pong::new(sid, gen_id, first_nonce);
    assert_eq!(
        expiry_lease.receive_pong(at(120_001), &first_pong),
        PongOutcome::IgnoredExpired
    );
    assert_eq!(expiry_lease.last_valid_at(), at(60_000));
    assert_eq!(expiry_lease.state(), LeaseState::Suspect);
}

#[test]
fn lease_ping_due_tracking_and_recovery_and_terminal_release() {
    let sid = session_id(10);
    let gen_id = generation(1);
    let config = LeaseConfig::default();
    let mut lease = Lease::activate(sid.clone(), gen_id, config, at(0));

    assert!(!lease.ping_due(at(19_999)));
    let before_due = lease.poll(at(19_999));
    assert_eq!(before_due.state, LeaseState::Active);
    assert!(!before_due.ping_due);
    let due_poll = lease.poll(at(20_000));
    assert_eq!(due_poll.state, LeaseState::Active);
    assert!(due_poll.ping_due);
    let first_nonce = PingNonce::parse("0123456789abcdef0123456789abcdef").unwrap();
    let first_ping = lease
        .issue_ping(at(20_000), first_nonce.clone())
        .unwrap()
        .expect("ping");
    assert_eq!(first_ping.session_id(), &sid);
    assert_eq!(lease.next_ping_at(), at(40_000));
    assert_eq!(
        lease
            .issue_ping(at(25_000), first_nonce.clone())
            .unwrap_err()
            .code(),
        ErrorCode::InvalidSpec
    );
    let second_nonce = PingNonce::from_bytes([0x33; 16]);
    assert!(lease.poll(at(40_000)).ping_due);
    lease
        .issue_ping(at(40_000), second_nonce.clone())
        .unwrap()
        .expect("ping");
    assert_eq!(lease.outstanding_ping_count(), 2);
    assert_eq!(lease.next_ping_at(), at(60_000));

    let first_pong = Pong::new(sid.clone(), gen_id, first_nonce);
    assert_eq!(
        lease.receive_pong(at(45_000), &first_pong),
        PongOutcome::Accepted { recovered: false }
    );
    assert_eq!(lease.outstanding_ping_count(), 1);
    assert!(lease.pong_for(second_nonce.clone()).is_some());

    assert_eq!(
        lease.on_transient_disruption(at(50_000)),
        LeaseState::Suspect
    );
    assert_eq!(lease.refresh(at(60_000)), LeaseState::Suspect);
    assert_eq!(lease.refresh(at(70_000)), LeaseState::Suspect);
    assert_eq!(
        lease.on_transient_disruption(at(75_000)),
        LeaseState::Suspect
    );
    assert_eq!(lease.last_valid_at(), at(45_000));

    let second_pong = Pong::new(sid.clone(), gen_id, second_nonce);
    assert_eq!(
        lease.receive_pong(at(80_000), &second_pong),
        PongOutcome::Accepted { recovered: true }
    );
    assert_eq!(lease.state(), LeaseState::Active);
    assert_eq!(lease.last_valid_at(), at(80_000));
    assert_eq!(lease.suspect_deadline(), at(140_000));
    assert_eq!(lease.release_deadline(), at(200_000));
    assert_eq!(lease.refresh(at(139_999)), LeaseState::Active);
    assert_eq!(lease.refresh(at(140_000)), LeaseState::Suspect);
    assert_eq!(lease.on_terminal_failure(), LeaseState::Closed);
    assert_eq!(
        lease.close_reason(),
        Some(LeaseCloseReason::TerminalFailure)
    );
    assert_eq!(lease.refresh(at(140_000)), LeaseState::Closed);
    assert_eq!(
        lease
            .issue_ping(at(141_000), PingNonce::from_bytes([0x44; 16]))
            .unwrap(),
        None
    );
    assert_eq!(lease.pong_for(PingNonce::from_bytes([0x44; 16])), None);
    assert_eq!(lease.on_revoked_trust(), LeaseState::Closed);
    assert_eq!(
        lease.close_reason(),
        Some(LeaseCloseReason::TerminalFailure)
    );
}

#[test]
fn lease_transient_disruption_holds_suspect_until_deadline() {
    let sid = session_id(11);
    let gen_id = generation(1);
    let mut lease = Lease::activate(sid.clone(), gen_id, LeaseConfig::default(), at(0));
    assert_eq!(
        lease.on_transient_disruption(at(5_000)),
        LeaseState::Suspect
    );
    assert_eq!(lease.refresh(at(59_999)), LeaseState::Suspect);
    assert_eq!(lease.refresh(at(60_000)), LeaseState::Suspect);
    assert_eq!(lease.refresh(at(119_999)), LeaseState::Suspect);
    assert_eq!(lease.refresh(at(120_000)), LeaseState::Closed);
    assert_eq!(lease.close_reason(), Some(LeaseCloseReason::LeaseExpired));
    assert_eq!(
        lease.on_transient_disruption(at(130_000)),
        LeaseState::Closed
    );
    assert_eq!(
        lease.receive_pong(
            at(130_000),
            &Pong::new(sid, gen_id, PingNonce::from_bytes([0x55; 16]))
        ),
        PongOutcome::IgnoredClosed
    );
}

#[test]
fn lease_valid_pong_at_deadline_cannot_recover_closed_session() {
    let sid = session_id(12);
    let gen_id = generation(1);
    let mut lease = Lease::activate(sid.clone(), gen_id, LeaseConfig::default(), at(0));
    let nonce = PingNonce::from_bytes([0x66; 16]);
    lease
        .issue_ping(at(20_000), nonce.clone())
        .unwrap()
        .expect("ping");
    assert_eq!(
        lease.receive_pong(at(120_000), &Pong::new(sid.clone(), gen_id, nonce.clone())),
        PongOutcome::IgnoredClosed
    );
    assert_eq!(lease.state(), LeaseState::Closed);
    assert_eq!(lease.close_reason(), Some(LeaseCloseReason::LeaseExpired));
    assert_eq!(
        lease.receive_pong(at(120_001), &Pong::new(sid, gen_id, nonce)),
        PongOutcome::IgnoredClosed
    );
}

#[test]
fn control_plane_sync_grace_stops_admissions_and_requires_trust_refresh() {
    let t0 = at(1_000_000);
    let mut gate = ControlPlaneGate::new();
    assert!(gate.admissions_allowed());
    assert_eq!(gate.state(), ControlPlaneState::Healthy);
    assert_eq!(gate.refresh(t0), ControlPlaneState::Healthy);

    let sid = session_id(13);
    let gen_id = generation(1);
    let mut lease = Lease::activate(sid.clone(), gen_id, LeaseConfig::default(), t0);
    assert_eq!(
        gate.on_sync_failure(t0),
        ControlPlaneState::SyncGrace {
            deadline: at(1_120_000)
        }
    );
    assert!(!gate.admissions_allowed());
    assert_eq!(gate.grace_deadline(), Some(at(1_120_000)));
    assert_eq!(
        gate.on_sync_failure(at(1_060_000)),
        ControlPlaneState::SyncGrace {
            deadline: at(1_120_000)
        }
    );

    let nonce = PingNonce::from_bytes([0x77; 16]);
    lease
        .issue_ping(at(1_020_000), nonce.clone())
        .unwrap()
        .expect("ping");
    assert_eq!(
        lease.receive_pong(at(1_021_000), &Pong::new(sid.clone(), gen_id, nonce)),
        PongOutcome::Accepted { recovered: false }
    );
    assert_eq!(
        lease.reconcile_control_plane(at(1_119_999), &mut gate),
        LeaseState::Suspect
    );
    assert_eq!(lease.state(), LeaseState::Suspect);
    assert_eq!(
        lease.reconcile_control_plane(at(1_120_000), &mut gate),
        LeaseState::Closed
    );
    assert_eq!(
        lease.close_reason(),
        Some(LeaseCloseReason::ControlGraceExpired)
    );
    assert_eq!(gate.state(), ControlPlaneState::GraceExpired);
    assert!(!gate.admissions_allowed());

    assert!(gate.complete_trust_refresh(at(1_120_100)).is_err());
    assert_eq!(
        gate.acknowledge_grace_expired(at(1_120_200)).unwrap(),
        ControlPlaneState::GraceExpired
    );
    assert_eq!(
        gate.on_sync_restored(at(1_120_300)),
        ControlPlaneState::TrustRefreshRequired
    );
    assert!(!gate.admissions_allowed());
    assert!(gate.complete_trust_refresh(at(1_120_400)).is_ok());
    assert_eq!(gate.state(), ControlPlaneState::Healthy);
    assert!(gate.admissions_allowed());

    let mut fast_gate = ControlPlaneGate::new();
    assert_eq!(
        fast_gate.on_sync_failure(t0),
        ControlPlaneState::SyncGrace {
            deadline: at(1_120_000)
        }
    );
    assert_eq!(
        fast_gate.on_sync_restored(at(1_060_000)),
        ControlPlaneState::TrustRefreshRequired
    );
    assert!(!fast_gate.admissions_allowed());
    assert_eq!(
        fast_gate.complete_trust_refresh(at(1_061_000)).unwrap(),
        ControlPlaneState::Healthy
    );
    assert!(fast_gate.admissions_allowed());
}

#[test]
fn control_plane_trust_refresh_deadline_survives_sync_flaps() {
    let t0 = at(1_000_000);
    let mut gate = ControlPlaneGate::new();
    assert_eq!(
        gate.on_sync_failure(t0),
        ControlPlaneState::SyncGrace {
            deadline: at(1_120_000)
        }
    );
    assert_eq!(
        gate.on_sync_restored(at(1_060_000)),
        ControlPlaneState::TrustRefreshRequired
    );
    assert_eq!(gate.grace_deadline(), Some(at(1_120_000)));
    assert!(!gate.admissions_allowed());

    // A renewed failure during pending trust refresh keeps the original
    // absolute deadline instead of starting a fresh grace window.
    assert_eq!(
        gate.on_sync_failure(at(1_061_000)),
        ControlPlaneState::SyncGrace {
            deadline: at(1_120_000)
        }
    );
    assert_eq!(gate.grace_deadline(), Some(at(1_120_000)));
    assert_eq!(
        gate.on_sync_restored(at(1_070_000)),
        ControlPlaneState::TrustRefreshRequired
    );
    assert_eq!(gate.grace_deadline(), Some(at(1_120_000)));
    assert_eq!(
        gate.refresh(at(1_119_999)),
        ControlPlaneState::TrustRefreshRequired
    );

    // The deadline expires even though sync is healthy again; trust refresh
    // must still complete before reopening admissions.
    assert_eq!(gate.refresh(at(1_120_000)), ControlPlaneState::GraceExpired);
    assert_eq!(gate.grace_deadline(), None);
    assert!(!gate.admissions_allowed());
    assert_eq!(
        gate.on_sync_failure(at(1_121_000)),
        ControlPlaneState::GraceExpired
    );
    assert_eq!(gate.grace_deadline(), None);
    assert_eq!(
        gate.acknowledge_grace_expired(at(1_121_001)).unwrap(),
        ControlPlaneState::GraceExpired
    );
    assert_eq!(
        gate.on_sync_restored(at(1_121_001)),
        ControlPlaneState::TrustRefreshRequired
    );
    assert!(gate.complete_trust_refresh(at(1_121_002)).is_ok());
    assert_eq!(gate.state(), ControlPlaneState::Healthy);

    // Completing trust refresh before the deadline clears the pending timer.
    let mut early = ControlPlaneGate::new();
    assert_eq!(
        early.on_sync_failure(t0),
        ControlPlaneState::SyncGrace {
            deadline: at(1_120_000)
        }
    );
    assert_eq!(
        early.on_sync_restored(at(1_060_000)),
        ControlPlaneState::TrustRefreshRequired
    );
    assert_eq!(
        early.complete_trust_refresh(at(1_061_000)).unwrap(),
        ControlPlaneState::Healthy
    );
    assert_eq!(early.grace_deadline(), None);
    assert!(early.admissions_allowed());
}

#[test]
fn control_plane_second_grace_expiry_requires_fresh_acknowledgement() {
    let t0 = at(1_000_000);
    let mut gate = ControlPlaneGate::new();
    assert_eq!(
        gate.on_sync_failure(t0),
        ControlPlaneState::SyncGrace {
            deadline: at(1_120_000)
        }
    );
    assert_eq!(
        gate.on_sync_restored(at(1_060_000)),
        ControlPlaneState::TrustRefreshRequired
    );
    assert_eq!(gate.refresh(at(1_120_000)), ControlPlaneState::GraceExpired);
    assert_eq!(
        gate.acknowledge_grace_expired(at(1_120_001)).unwrap(),
        ControlPlaneState::TrustRefreshRequired
    );
    assert_eq!(gate.grace_deadline(), None);

    // A renewed sync failure moves back to GraceExpired without a deadline,
    // clearing the earlier acknowledgement.
    assert_eq!(
        gate.on_sync_failure(at(1_120_002)),
        ControlPlaneState::GraceExpired
    );
    assert_eq!(
        gate.on_sync_restored(at(1_120_003)),
        ControlPlaneState::GraceExpired
    );
    assert!(gate.complete_trust_refresh(at(1_120_004)).is_err());
    assert_eq!(
        gate.acknowledge_grace_expired(at(1_120_005)).unwrap(),
        ControlPlaneState::TrustRefreshRequired
    );
    assert_eq!(
        gate.complete_trust_refresh(at(1_120_006)).unwrap(),
        ControlPlaneState::Healthy
    );
    assert!(gate.admissions_allowed());
}

#[test]
fn auth_policy_and_device_authorizer_debug_redact_secrets() {
    let sid = session_id(0x42);
    let mut policy = ListenerPolicy::device_v1();
    policy.approve_peer(device_id("HOME_ID"), TRUSTED_KEY);
    let policy_debug = format!("{policy:?}");
    assert!(!policy_debug.contains(TRUSTED_KEY));
    assert!(policy_debug.contains("approved_peers"));

    let mut authorizer = DeviceV1Authorizer::new(policy).expect("authorizer");
    let capability = match authorizer.begin(trusted_context(
        sid.clone(),
        generation(7),
        trusted_peer("HOME_ID"),
    )) {
        Admission::Granted(capability) => capability,
        other => panic!("expected grant, got {other:?}"),
    };
    assert!(capability.is_live());
    let authorizer_debug = format!("{authorizer:?}");
    assert!(!authorizer_debug.contains(TRUSTED_KEY));
    assert!(!authorizer_debug.contains(sid.as_str()));
    assert!(authorizer_debug.contains("<opaque>"));
    assert!(authorizer_debug.contains("<redacted>"));
}
