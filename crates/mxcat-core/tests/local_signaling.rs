// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

use mxcat_core::auth::{
    Admission, AuthorizationMethod, DeviceV1Authorizer, ListenerPolicy, SessionAuthorizer,
};
use mxcat_core::local::{
    CertificateFingerprint, ChannelBinding, ExpectedPeerNames, IdentityDir, LOCAL_AUTH_METHOD,
    LOCAL_CA_FILE, LOCAL_CERT_FILE, LOCAL_KEY_FILE, LOCAL_PEER_NAME_FILE, LocalAuthorizationMethod,
    LocalAuthorizer, LocalCertificateEvidence, LocalChannelProof, LocalDiscoveryOffer,
    LocalDiscoveryOffers, LocalDiscoveryResolution, LocalListenerPolicy, LocalPeerName, LocalRole,
    LocalSessionContext, Principal, PrincipalKind, UntrustedEndpoint, VerifiedCertificate,
    verify_local_certificate,
};
use mxcat_core::model::{
    DeviceId, DurationMs, Generation, IcePolicy, IpFamily, Mode, Port, RequestId, ServiceName,
    SessionId, StunPolicy, TargetEndpoint, TurnMode, VerifiedPeer, VerifiedSessionContext,
    validate_application_addr,
};
use mxcat_core::signaling::{
    DEFAULT_LOCAL_STARTUP_TIMEOUT, DirectSpec, LOCAL_RETRY_BACKOFF_MAX, LOCAL_RETRY_BACKOFF_MIN,
    LOCAL_TLS_HANDSHAKE_TIMEOUT, MAX_PENDING_LOCAL_HANDSHAKES, MDNS_DEFAULT_SIGNAL_PORT,
    MDNS_SERVICE_TYPE, MDNS_TXT_VERSION, MatrixSpec, MdnsSignalPort, MdnsSpec, PeerEndpoint,
    SIGNALING_ALPN, SignalBind, SignalingMode, SignalingRole, SignalingSpec, validate_signal_addr,
};
use mxcat_core::{CoreError, ErrorCode};

fn fingerprint(byte: u8) -> CertificateFingerprint {
    CertificateFingerprint::from_bytes([byte; 32])
}

fn binding(byte: u8) -> ChannelBinding {
    ChannelBinding::from_bytes([byte; 32])
}

fn proof(fp: CertificateFingerprint, bind: ChannelBinding) -> LocalChannelProof {
    LocalChannelProof::new(SIGNALING_ALPN, fp, bind).expect("valid channel proof")
}

fn verify(
    local_role: LocalRole,
    cert_names: &[&str],
    fp: CertificateFingerprint,
    bind_byte: u8,
    expected: &[&str],
) -> VerifiedCertificate {
    let names: Vec<LocalPeerName> = cert_names
        .iter()
        .map(|name| LocalPeerName::new(name).expect("cert name"))
        .collect();
    let expected = ExpectedPeerNames::new(
        expected
            .iter()
            .map(|name| LocalPeerName::new(name).expect("expected name")),
    )
    .expect("expected names");
    let evidence =
        LocalCertificateEvidence::new(local_role, names, fp.clone(), proof(fp, binding(bind_byte)))
            .expect("evidence");
    verify_local_certificate(evidence, &expected).expect("verified principal")
}

fn principal_for(
    local_role: LocalRole,
    name: &str,
    fp_byte: u8,
    binding_byte: u8,
) -> VerifiedCertificate {
    verify(
        local_role,
        &[name],
        fingerprint(fp_byte),
        binding_byte,
        &[name],
    )
}

/// Verified connector peer as seen by a listener (the principal's peer role is Connector).
fn local_principal(name: &str, fp_byte: u8) -> VerifiedCertificate {
    principal_for(LocalRole::Listener, name, fp_byte, 0x22)
}

/// Verified listener peer as seen by a connector (the principal's peer role is Listener).
fn listener_principal(name: &str, fp_byte: u8) -> VerifiedCertificate {
    principal_for(LocalRole::Connector, name, fp_byte, 0x22)
}

fn expected_one(name: &str) -> ExpectedPeerNames {
    ExpectedPeerNames::new([LocalPeerName::new(name).expect("peer name")]).expect("expected")
}

fn local_context(
    session_byte: u8,
    generation: u64,
    principal: VerifiedCertificate,
    method: LocalAuthorizationMethod,
) -> LocalSessionContext {
    LocalSessionContext::new(
        SessionId::from_bytes([session_byte; 16]),
        Generation::new(generation).expect("generation"),
        principal,
        true,
        method,
    )
    .expect("context")
}

#[test]
fn matrix_is_default_and_local_modes_are_explicit() {
    assert_eq!(SignalingSpec::default(), SignalingSpec::matrix());
    assert_eq!(SignalingSpec::default().mode(), SignalingMode::Matrix);
    assert!(SignalingSpec::default().is_matrix());
    assert!(!SignalingSpec::default().is_local());
    assert_eq!(SignalingMode::default(), SignalingMode::Matrix);
    assert_eq!(
        SignalingMode::parse("matrix").expect("mode"),
        SignalingMode::Matrix
    );
    assert_eq!(
        SignalingMode::parse("direct").expect("mode"),
        SignalingMode::Direct
    );
    assert_eq!(
        SignalingMode::parse("mdns").expect("mode"),
        SignalingMode::Mdns
    );
    assert_eq!(
        SignalingMode::parse("direct").expect("mode").as_str(),
        "direct"
    );
    assert!(matches!(
        SignalingMode::parse("memory"),
        Err(error) if error.code() == ErrorCode::InvalidSpec
    ));
    assert!(matches!(
        SignalingMode::parse("DIRECT"),
        Err(error) if error.code() == ErrorCode::InvalidSpec
    ));
    assert!(MatrixSpec::new().validate().is_ok());
}

#[test]
fn local_signal_endpoints_accept_loopback_private_ula_and_ipv4_link_local() {
    for good in [
        "127.0.0.1:19000",
        "10.77.0.1:19000",
        "172.16.5.4:19000",
        "192.168.1.9:19000",
        "169.254.10.20:19000",
        "[::1]:19000",
        "[fd00::1]:19000",
    ] {
        let bind = SignalBind::parse(good).expect(good);
        assert!(bind.validate().is_ok(), "{good}");
        let peer = PeerEndpoint::parse(good).expect(good);
        assert!(peer.validate().is_ok(), "{good}");
    }

    for bad in [
        "0.0.0.0:19000",
        "255.255.255.255:19000",
        "224.0.0.1:19000",
        "8.8.8.8:19000",
        "2001:db8::1:19000",
        "[::]:19000",
        "[fe80::1]:19000",
        "[ff02::1]:19000",
        "[2001:db8::1]:19000",
        "[::ffff:8.8.8.8]:19000",
    ] {
        assert!(SignalBind::parse(bad).is_err(), "{bad}");
        assert!(PeerEndpoint::parse(bad).is_err(), "{bad}");
    }

    // IPv4-mapped IPv6 normalizes before policy checks.
    let mapped_private = SignalBind::parse("[::ffff:10.1.2.3]:19000").expect("mapped private");
    assert_eq!(mapped_private.ip().to_string(), "10.1.2.3");
    let mapped_link_local =
        PeerEndpoint::parse("[::ffff:169.254.3.4]:19000").expect("mapped link-local");
    assert_eq!(mapped_link_local.ip().to_string(), "169.254.3.4");
    assert!(matches!(
        SignalBind::from_socket_addr("[::ffff:10.1.2.3]:19000".parse().unwrap()),
        Ok(bind) if bind.ip().to_string() == "10.1.2.3"
    ));
    assert_eq!(
        validate_signal_addr("fe80::1".parse().unwrap())
            .expect("link-local")
            .to_string(),
        "fe80::1"
    );

    // Application target validation stays loopback/private/ULA only.
    assert!(validate_application_addr("169.254.1.1".parse().unwrap()).is_err());
    assert!(validate_application_addr("fe80::1".parse().unwrap()).is_err());
    assert!(validate_application_addr("fd00::1".parse().unwrap()).is_ok());
    assert!(validate_application_addr("192.168.1.1".parse().unwrap()).is_ok());
}

#[test]
fn pending_local_handshake_cap_matches_local_signing_policy() {
    assert_eq!(MAX_PENDING_LOCAL_HANDSHAKES, 16);
}

#[test]
fn direct_spec_validation_enforces_bind_peer_interface_and_startup_semantics() {
    let dir = IdentityDir::new("/tmp/lab/listener").expect("dir");
    assert_eq!(dir.ca_path().to_string_lossy(), "/tmp/lab/listener/ca.pem");
    assert_eq!(
        dir.cert_path().to_string_lossy(),
        "/tmp/lab/listener/cert.pem"
    );
    assert_eq!(
        dir.key_path().to_string_lossy(),
        "/tmp/lab/listener/key.pem"
    );
    assert_eq!(
        dir.peer_name_path().to_string_lossy(),
        "/tmp/lab/listener/peer-name"
    );
    assert_eq!(LOCAL_CA_FILE, "ca.pem");
    assert_eq!(LOCAL_CERT_FILE, "cert.pem");
    assert_eq!(LOCAL_KEY_FILE, "key.pem");
    assert_eq!(LOCAL_PEER_NAME_FILE, "peer-name");

    let bind = SignalBind::parse("127.0.0.1:19000").expect("loopback bind");
    assert!(bind.validate().is_ok());
    assert_eq!(bind.port(), 19000);
    let private_bind = SignalBind::parse("10.77.0.1:19000").expect("private bind");
    assert_eq!(private_bind.ip().to_string(), "10.77.0.1");
    let v6_bind = SignalBind::parse("[fd00::1]:19000").expect("ULA bind");
    assert!(v6_bind.validate().is_ok());
    let link_local_v4 = SignalBind::parse("169.254.10.20:19000").expect("link-local IPv4 bind");
    assert_eq!(link_local_v4.ip().to_string(), "169.254.10.20");
    assert!(link_local_v4.validate().is_ok());
    let scoped_link_local = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().expect("link-local IPv6"),
        19000,
        0,
        2,
    ));
    assert!(SignalBind::from_socket_addr(scoped_link_local).is_err());
    assert!(SignalBind::from_socket_addr_for_test_harness(scoped_link_local).is_err());

    for bad in [
        "0.0.0.0:19000",
        "224.0.0.1:19000",
        "255.255.255.255:19000",
        "8.8.8.8:19000",
        "localhost:19000",
        "127.0.0.1:0",
        "127.0.0.1",
        "[fe80::1]:19000",
        "[fe80::1%1]:19000",
        "[fe80::1%eth0]:19000",
    ] {
        assert!(SignalBind::parse(bad).is_err(), "{bad}");
    }
    let ephemeral =
        SignalBind::parse_for_test_harness("127.0.0.1:0").expect("test harness ephemeral");
    assert!(ephemeral.is_ephemeral());
    assert_eq!(ephemeral.port(), 0);

    let listener = DirectSpec::listener(bind.clone(), dir.clone(), None).expect("listener");
    assert_eq!(listener.role(), SignalingRole::Listen);
    assert_eq!(listener.startup_timeout(), None);
    assert_eq!(
        listener
            .require_ice_interface_for_session()
            .expect_err("missing ICE interface")
            .code_str(),
        "ICE_INTERFACE_REQUIRED"
    );
    let ice = mxcat_core::model::InterfaceName::new("sig0").expect("iface");
    let listener_with_ice =
        DirectSpec::listener(bind, dir.clone(), Some(ice.clone())).expect("listener with ice");
    assert_eq!(
        listener_with_ice
            .require_ice_interface_for_session()
            .expect("ice"),
        &ice
    );

    let peer = PeerEndpoint::parse("127.0.0.1:19000").expect("peer");
    let link_local_peer_v4 =
        PeerEndpoint::parse("169.254.10.20:19000").expect("link-local IPv4 peer");
    assert!(link_local_peer_v4.validate().is_ok());
    let scoped_link_local_peer = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().expect("link-local IPv6"),
        19000,
        0,
        2,
    ));
    assert!(PeerEndpoint::from_socket_addr(scoped_link_local_peer).is_err());
    assert!(TargetEndpoint::parse("169.254.10.20:80").is_err());
    assert!(TargetEndpoint::parse("[fe80::1]:80").is_err());
    for bad in [
        "0.0.0.0:19000",
        "10.0.0.1:0",
        "224.0.0.1:19000",
        "192.0.2.1:19000",
        "listener.mxcat.test:19000",
        "[fe80::1]:19000",
        "[fe80::1%1]:19000",
        "[fe80::1%eth0]:19000",
    ] {
        assert!(PeerEndpoint::parse(bad).is_err(), "{bad}");
    }
    let connector = DirectSpec::connector(peer.clone(), dir.clone(), Some(ice.clone()), None)
        .expect("connector");
    assert_eq!(connector.role(), SignalingRole::Connect);
    assert_eq!(
        connector.startup_timeout(),
        Some(DEFAULT_LOCAL_STARTUP_TIMEOUT)
    );
    let discover = DirectSpec::discover(peer, dir, Some(ice), Some(DurationMs::from_millis(5_000)))
        .expect("discover");
    assert_eq!(discover.role(), SignalingRole::Discover);
    assert_eq!(
        discover.startup_timeout(),
        Some(DurationMs::from_millis(5_000))
    );
    let zero_timeout = DirectSpec::connector(
        PeerEndpoint::parse("127.0.0.1:19000").expect("peer"),
        IdentityDir::new("/tmp/lab/connector").expect("dir"),
        None,
        Some(DurationMs::ZERO),
    );
    assert!(matches!(
        zero_timeout,
        Err(error) if error.code() == ErrorCode::InvalidSpec
    ));
}

#[test]
fn signaling_accepts_ipv4_link_local_unicast_and_rejects_ipv6_link_local() {
    let dir = IdentityDir::new("/tmp/lab/listener").expect("dir");
    let bind_v4 = SignalBind::parse("169.254.10.20:19000").expect("link-local IPv4 bind");
    assert_eq!(bind_v4.ip().to_string(), "169.254.10.20");
    assert!(bind_v4.validate().is_ok());
    assert!(SignalBind::parse("[fe80::1]:19000").is_err());
    assert!(SignalBind::parse("[fe80::1]:0").is_err());
    assert!(DirectSpec::listener(bind_v4.clone(), dir.clone(), None).is_ok());

    let peer_v4 = PeerEndpoint::parse("169.254.10.20:19000").expect("link-local IPv4 peer");
    assert_eq!(peer_v4.ip().to_string(), "169.254.10.20");
    assert!(peer_v4.validate().is_ok());
    assert!(PeerEndpoint::parse("[fe80::abcd]:19000").is_err());
    assert!(PeerEndpoint::from_socket_addr("169.254.1.2:19000".parse().unwrap()).is_ok());
    assert!(PeerEndpoint::from_socket_addr("[fe80::2]:19000".parse().unwrap()).is_err());

    assert_eq!(
        validate_signal_addr("::ffff:169.254.10.20".parse().unwrap()).unwrap(),
        "169.254.10.20".parse::<std::net::IpAddr>().unwrap()
    );
    assert!(validate_signal_addr("fe80::1".parse().unwrap()).is_err());
    for bad in [
        "::ffff:8.8.8.8",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "ff02::1",
        "2001:db8::1",
        "::",
    ] {
        assert!(
            validate_signal_addr(bad.parse().unwrap()).is_err(),
            "signaling {bad}"
        );
    }
    for bad in ["169.254.10.20:0", "[fe80::1%eth0]:19000", "fe80::1:19000"] {
        assert!(PeerEndpoint::parse(bad).is_err(), "peer {bad}");
    }
    for bad in ["169.254.10.20:0", "[fe80::1%eth0]:19000"] {
        assert!(SignalBind::parse(bad).is_err(), "bind {bad}");
    }

    for target in ["169.254.10.20:80", "[fe80::1]:80"] {
        assert!(TargetEndpoint::parse(target).is_err(), "target {target}");
    }
    assert!(TargetEndpoint::parse("10.0.0.5:80").is_ok());
    assert!(validate_application_addr("169.254.10.20".parse().unwrap()).is_err());
    assert!(validate_application_addr("fe80::1".parse().unwrap()).is_err());
    assert!(validate_application_addr("fd00::1".parse().unwrap()).is_ok());
}

#[test]
fn mdns_spec_validation_defaults_ice_interface_and_signal_port() {
    let iface = mxcat_core::model::InterfaceName::new("sig0").expect("iface");
    let dir = IdentityDir::new("/tmp/lab/listener").expect("dir");
    let listener = MdnsSpec::listener(iface.clone(), None, None, dir.clone()).expect("listener");
    assert_eq!(listener.role(), SignalingRole::Listen);
    assert_eq!(
        listener.signal_port().expect("port").get(),
        MDNS_DEFAULT_SIGNAL_PORT
    );
    assert_eq!(listener.effective_ice_interface(), &iface);
    assert_eq!(listener.startup_timeout(), None);
    let explicit_port = MdnsSpec::listener(
        iface.clone(),
        Some(MdnsSignalPort::parse("19000").expect("port")),
        None,
        dir.clone(),
    )
    .expect("listener port");
    assert_eq!(explicit_port.signal_port().expect("port").get(), 19000);
    assert!(MdnsSignalPort::parse("0").expect("zero").is_ephemeral());
    assert!(MdnsSignalPort::parse("65536").is_err());
    assert!(MdnsSignalPort::parse("-1").is_err());

    let ice = mxcat_core::model::InterfaceName::new("csig0").expect("ice");
    let connector = MdnsSpec::connector(iface.clone(), Some(ice.clone()), dir.clone(), None)
        .expect("connector");
    assert_eq!(connector.effective_ice_interface(), &ice);
    assert_eq!(connector.signal_port(), None);
    assert_eq!(
        connector.startup_timeout(),
        Some(DEFAULT_LOCAL_STARTUP_TIMEOUT)
    );
    let discover = MdnsSpec::discover(iface.clone(), None, dir.clone(), None).expect("discover");
    assert_eq!(discover.effective_ice_interface(), &iface);
    let subnet = mxcat_core::model::SourcePrefix::parse("10.77.0.0/30").expect("subnet");
    let constrained = listener.with_lab_subnet(subnet).expect("subnet");
    assert_eq!(constrained.lab_subnet(), Some(subnet));
    let v6_subnet = mxcat_core::model::SourcePrefix::parse("fd00::/64").expect("v6 subnet");
    assert!(
        MdnsSpec::listener(iface, None, None, dir)
            .expect("listener")
            .with_lab_subnet(v6_subnet)
            .is_err()
    );
}

#[test]
fn local_ice_policy_ignores_inherited_defaults_and_rejects_matrix_policy() {
    let local = SignalingSpec::Direct(
        DirectSpec::listener(
            SignalBind::parse("127.0.0.1:19000").expect("bind"),
            IdentityDir::new("/tmp/lab/listener").expect("dir"),
            None,
        )
        .expect("direct listener"),
    );
    let matrix_default = IcePolicy::default_policy();
    let effective = local
        .effective_ice_policy(&matrix_default)
        .expect("matrix default resolves for local backend unchanged");
    assert_eq!(effective.turn(), TurnMode::Off);
    assert!(!effective.is_relay_only());
    assert!(effective.stun_effectively_disabled());
    assert_eq!(effective.stun(), &StunPolicy::Disabled);
    assert_eq!(effective.ip_family(), IpFamily::Any);

    let matrix_effective = SignalingSpec::Matrix(MatrixSpec::new())
        .effective_ice_policy(&matrix_default)
        .expect("matrix policy unchanged");
    assert_eq!(matrix_effective, matrix_default);
    assert_eq!(matrix_effective.stun(), &StunPolicy::Default);

    let explicit_stun = StunPolicy::replacement(["stun:stun.example.test:3478"])
        .and_then(|stun| IcePolicy::new(stun, TurnMode::Off, false, IpFamily::Any))
        .expect("valid explicit STUN policy");
    let stun_error = local
        .effective_ice_policy(&explicit_stun)
        .expect_err("explicit STUN rejected");
    assert_eq!(stun_error.code(), ErrorCode::LocalPolicyUnsupported);
    assert_eq!(stun_error.code_str(), "LOCAL_POLICY_UNSUPPORTED");
    assert_eq!(stun_error.exit_code(), 10);

    let turn_matrix = IcePolicy::new(StunPolicy::Disabled, TurnMode::Matrix, false, IpFamily::Any)
        .expect("turn matrix policy");
    let turn_error = local
        .effective_ice_policy(&turn_matrix)
        .expect_err("matrix turn rejected");
    assert_eq!(turn_error.code(), ErrorCode::LocalPolicyUnsupported);

    let relay_only = IcePolicy::new(StunPolicy::Disabled, TurnMode::Matrix, true, IpFamily::Any)
        .expect("relay only policy");
    let relay_error = local
        .effective_ice_policy(&relay_only)
        .expect_err("relay only rejected");
    assert_eq!(relay_error.code(), ErrorCode::LocalPolicyUnsupported);
}

#[test]
fn local_constants_match_signaling_contract() {
    assert_eq!(SIGNALING_ALPN, "mxcat-signal/1");
    assert_eq!(LOCAL_AUTH_METHOD, "local-mtls-v1");
    assert_eq!(
        DEFAULT_LOCAL_STARTUP_TIMEOUT,
        DurationMs::from_millis(15_000)
    );
    assert_eq!(LOCAL_RETRY_BACKOFF_MIN, DurationMs::from_millis(100));
    assert_eq!(LOCAL_RETRY_BACKOFF_MAX, DurationMs::from_millis(1_000));
    assert_eq!(LOCAL_TLS_HANDSHAKE_TIMEOUT, DurationMs::from_millis(5_000));
    assert_eq!(MDNS_SERVICE_TYPE, "_mxcat._tcp.local.");
    assert_eq!(MDNS_TXT_VERSION, "v=1");
    assert_eq!(MDNS_DEFAULT_SIGNAL_PORT, 0);
}

#[test]
fn peer_names_identifier_dirs_and_peer_name_files_are_strict() {
    let name = LocalPeerName::new("Listener.Mxcat.Test").expect("normalized peer name");
    assert_eq!(name.as_str(), "listener.mxcat.test");
    for bad in [
        "",
        "@alice:example.org",
        "device:example",
        "bad_name.mxcat.test",
        "bad name",
        "-bad.mxcat.test",
        "127.0.0.1",
        "listener.mxcat.test.",
        "listener/other",
    ] {
        assert!(LocalPeerName::new(bad).is_err(), "{bad}");
    }
    let expected = ExpectedPeerNames::parse_lines("connector.mxcat.test\n").expect("lines");
    assert_eq!(expected.len(), 1);
    assert!(expected.contains(&LocalPeerName::new("connector.mxcat.test").expect("name")));
    assert!(ExpectedPeerNames::parse_lines("").is_err());
    assert!(ExpectedPeerNames::parse_lines("a.mxcat.test\n\nb.mxcat.test\n").is_err());
    assert!(ExpectedPeerNames::parse_lines(" connector.mxcat.test\n").is_err());
    assert!(ExpectedPeerNames::parse_lines("a.mxcat.test\na.mxcat.test\n").is_err());
    let two = ExpectedPeerNames::parse_lines("connector.mxcat.test\nconnector2.mxcat.test\n")
        .expect("two lines");
    assert_eq!(two.len(), 2);
    for count in [16usize, 17, 32] {
        let names = (0..count)
            .map(|index| format!("connector{index}.mxcat.test"))
            .collect::<Vec<_>>();
        let parsed = ExpectedPeerNames::parse_lines(&names.join("\n"))
            .unwrap_or_else(|error| panic!("{count} peer names rejected: {error}"));
        assert_eq!(parsed.len(), count);
        let direct = ExpectedPeerNames::new(
            names
                .iter()
                .map(|name| LocalPeerName::new(name).expect("peer name")),
        )
        .unwrap_or_else(|error| panic!("{count} direct peer names rejected: {error}"));
        assert_eq!(direct.len(), count);
    }
    let too_many_lines = (0..33)
        .map(|index| format!("connector{index}.mxcat.test"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(ExpectedPeerNames::parse_lines(&too_many_lines).is_err());
    let too_many_direct = (0..33)
        .map(|index| LocalPeerName::new(&format!("connector{index}.mxcat.test")).expect("name"));
    assert!(ExpectedPeerNames::new(too_many_direct).is_err());
    assert!(IdentityDir::new("").is_err());
    assert!(IdentityDir::new("/tmp/lab\n").is_err());
    assert!(
        IdentityDir::new("/tmp/lab/listener")
            .expect("dir")
            .validate()
            .is_ok()
    );
}

#[test]
fn certificate_principal_binds_san_fingerprint_and_channel_proof() {
    let fp = fingerprint(0x11);
    let bind = binding(0x33);
    let channel_proof = proof(fp.clone(), bind.clone());
    assert_eq!(channel_proof.alpn(), SIGNALING_ALPN);
    assert_eq!(channel_proof.certificate_fingerprint(), &fp);
    assert_eq!(channel_proof.channel_binding(), &bind);

    let listener_name = LocalPeerName::new("listener.mxcat.test").expect("name");
    let evidence = LocalCertificateEvidence::new(
        LocalRole::Connector,
        vec![listener_name.clone()],
        fp.clone(),
        channel_proof.clone(),
    )
    .expect("evidence");
    let expected = expected_one("listener.mxcat.test");
    let principal = evidence.clone().verify(&expected).expect("verified");
    assert_eq!(principal.peer_name(), &listener_name);
    assert_eq!(principal.peer_role(), LocalRole::Listener);
    assert_eq!(principal.fingerprint(), &fp);
    assert_eq!(principal.proof(), &channel_proof);
    assert!(principal.validate().is_ok());

    let rendered = format!("{principal:?} {principal}");
    assert!(!rendered.contains(fp.as_str()));
    assert!(!rendered.contains(bind.as_str()));
    assert!(!rendered.contains("device_id"));
    assert!(!rendered.contains("DeviceId"));
    assert!(rendered.contains("listener.mxcat.test"));
    let principal_enum = Principal::Local(principal.clone());
    assert_eq!(principal_enum.kind(), PrincipalKind::Local);
    assert!(principal_enum.is_local());
    assert!(!principal_enum.is_matrix());
    let enum_rendered = format!("{principal_enum:?}");
    assert!(!enum_rendered.contains(fp.as_str()));
    assert!(!enum_rendered.contains(bind.as_str()));

    let wrong_proof = LocalChannelProof::new(SIGNALING_ALPN, fingerprint(0x12), bind.clone())
        .expect("valid unrelated proof");
    assert!(matches!(
        LocalCertificateEvidence::new(
            LocalRole::Connector,
            vec![listener_name.clone()],
            fp.clone(),
            wrong_proof,
        ),
        Err(error) if error.code() == ErrorCode::AuthDenied
    ));
    assert!(LocalChannelProof::new("other/1", fp.clone(), bind.clone()).is_err());

    let wrong_san_evidence =
        LocalCertificateEvidence::new(LocalRole::Connector, vec![listener_name], fp, channel_proof)
            .expect("evidence");
    assert!(matches!(
        wrong_san_evidence.verify(&expected_one("connector.mxcat.test")),
        Err(error) if error.code() == ErrorCode::AuthDenied
    ));
}

#[test]
fn local_authorizer_capability_and_policy_boundaries() {
    let connector = local_principal("connector.mxcat.test", 0x44);
    assert_eq!(connector.peer_role(), LocalRole::Connector);
    let policy = LocalListenerPolicy::new(expected_one("connector.mxcat.test")).expect("policy");
    let mut authorizer = LocalAuthorizer::new(policy).expect("authorizer");
    let context = local_context(
        0x01,
        1,
        connector.clone(),
        LocalAuthorizationMethod::LocalMtlsV1,
    );
    let Admission::Granted(capability) = authorizer.authorize_local(context.clone()) else {
        panic!("expected local grant");
    };
    assert!(capability.is_live());
    assert_eq!(capability.session_id(), context.session_id());
    assert_eq!(capability.generation(), context.generation());
    assert_eq!(authorizer.live_session_count(), 1);
    let permit = capability
        .permit_stream(context.session_id(), context.generation())
        .expect("permit");
    assert_eq!(permit.generation(), context.generation());
    assert!(
        capability
            .permit_stream(
                context.session_id(),
                Generation::new(2).expect("generation")
            )
            .is_err()
    );

    let replay = authorizer.authorize_local(context.clone());
    match replay {
        Admission::Granted(again) => {
            assert_eq!(again.session_id(), capability.session_id());
            assert_eq!(again.generation(), capability.generation());
        }
        other => panic!("expected idempotent grant, got {other:?}"),
    }

    let duplicate = local_context(
        0x01,
        1,
        local_principal("connector.mxcat.test", 0x55),
        LocalAuthorizationMethod::LocalMtlsV1,
    );
    assert!(matches!(
        authorizer.authorize_local(duplicate),
        Admission::Denied(mxcat_core::DenialCode::DuplicateSession)
    ));

    let unapproved = local_principal("other.mxcat.test", 0x66);
    let unapproved_context =
        local_context(0x02, 1, unapproved, LocalAuthorizationMethod::LocalMtlsV1);
    assert!(matches!(
        authorizer.authorize_local(unapproved_context),
        Admission::Denied(mxcat_core::DenialCode::UnapprovedPeer)
    ));

    let device_method = local_context(
        0x03,
        1,
        connector.clone(),
        LocalAuthorizationMethod::from_identifier("device-v1"),
    );
    assert!(matches!(
        authorizer.authorize_local(device_method),
        Admission::Denied(mxcat_core::DenialCode::UnsupportedMethod)
    ));

    let totp_method = local_context(
        0x04,
        1,
        connector.clone(),
        LocalAuthorizationMethod::from_identifier("totp-v1"),
    );
    assert!(matches!(
        authorizer.authorize_local(totp_method),
        Admission::Denied(mxcat_core::DenialCode::UnsupportedMethod)
    ));

    let unbound = LocalSessionContext::new(
        SessionId::from_bytes([0x05; 16]),
        Generation::new(1).expect("generation"),
        connector.clone(),
        false,
        LocalAuthorizationMethod::LocalMtlsV1,
    )
    .expect("context");
    assert!(matches!(
        authorizer.authorize_local(unbound),
        Admission::Denied(mxcat_core::DenialCode::DtlsNotBound)
    ));

    // Replaying the same session/generation metadata with a different TLS
    // channel binding must not return the previously granted capability.
    let replayed_binding = local_context(
        0x01,
        1,
        principal_for(LocalRole::Listener, "connector.mxcat.test", 0x44, 0x23),
        LocalAuthorizationMethod::LocalMtlsV1,
    );
    assert!(matches!(
        authorizer.authorize_local(replayed_binding),
        Admission::Denied(mxcat_core::DenialCode::DuplicateSession)
    ));

    assert_eq!(
        authorizer.revoke_peer(&LocalPeerName::new("connector.mxcat.test").expect("name")),
        1
    );
    assert!(!capability.is_live());
    assert_eq!(authorizer.live_session_count(), 0);

    // Revocation persists for the peer name: a fresh authenticated context
    // cannot be approved again under the unchanged policy.
    let fresh_after_revoke = local_context(
        0x06,
        1,
        local_principal("connector.mxcat.test", 0x44),
        LocalAuthorizationMethod::LocalMtlsV1,
    );
    assert!(matches!(
        authorizer.authorize_local(fresh_after_revoke),
        Admission::Denied(mxcat_core::DenialCode::UnapprovedPeer)
    ));
}

#[test]
fn local_authorizer_enforces_expected_peer_role_for_each_local_role() {
    // Default/new listener-side authorizer expects connector principals.
    let policy = LocalListenerPolicy::new(expected_one("connector.mxcat.test")).expect("policy");
    let mut listener_side = LocalAuthorizer::new(policy.clone()).expect("authorizer");
    assert_eq!(listener_side.expected_peer_role(), LocalRole::Connector);

    let listener = listener_principal("connector.mxcat.test", 0x91);
    assert_eq!(listener.peer_role(), LocalRole::Listener);
    let wrong_listener = local_context(0x11, 1, listener, LocalAuthorizationMethod::LocalMtlsV1);
    assert!(wrong_listener.validate().is_ok());
    assert!(matches!(
        listener_side.authorize_local(wrong_listener),
        Admission::Denied(mxcat_core::DenialCode::UnapprovedPeer)
    ));
    assert_eq!(listener_side.live_session_count(), 0);

    let connector = local_principal("connector.mxcat.test", 0x92);
    assert_eq!(connector.peer_role(), LocalRole::Connector);
    let correct_connector =
        local_context(0x12, 1, connector, LocalAuthorizationMethod::LocalMtlsV1);
    assert!(matches!(
        listener_side.authorize_local(correct_connector),
        Admission::Granted(_)
    ));
    assert_eq!(listener_side.live_session_count(), 1);

    // Connector-side authorizer expects listener principals.
    let policy = LocalListenerPolicy::new(expected_one("listener.mxcat.test")).expect("policy");
    let mut connector_side =
        LocalAuthorizer::new_for_local_role(policy, LocalRole::Connector).expect("authorizer");
    assert_eq!(connector_side.expected_peer_role(), LocalRole::Listener);

    let connector = local_principal("listener.mxcat.test", 0x93);
    assert_eq!(connector.peer_role(), LocalRole::Connector);
    let wrong_connector = local_context(0x13, 1, connector, LocalAuthorizationMethod::LocalMtlsV1);
    assert!(matches!(
        connector_side.authorize_local(wrong_connector),
        Admission::Denied(mxcat_core::DenialCode::UnapprovedPeer)
    ));
    assert_eq!(connector_side.live_session_count(), 0);

    let listener = listener_principal("listener.mxcat.test", 0x94);
    assert_eq!(listener.peer_role(), LocalRole::Listener);
    let correct_listener = local_context(0x14, 1, listener, LocalAuthorizationMethod::LocalMtlsV1);
    assert!(matches!(
        connector_side.authorize_local(correct_listener),
        Admission::Granted(_)
    ));
    assert_eq!(connector_side.live_session_count(), 1);
}

#[test]
fn local_and_matrix_authorizers_cannot_cross_grant() {
    let local_peer = local_principal("connector.mxcat.test", 0x77);
    let local_policy =
        LocalListenerPolicy::new(expected_one("connector.mxcat.test")).expect("local policy");
    let mut local_authorizer = LocalAuthorizer::new(local_policy).expect("local authorizer");

    let device = DeviceId::new("MATRIXDEVICE").expect("device id");
    let matrix_peer = VerifiedPeer::trusted(device.clone(), "sha256:0123").expect("peer");
    let matrix_policy =
        ListenerPolicy::device_v1_with_peers([(device.clone(), matrix_peer.key_fingerprint())]);
    let matrix_context = VerifiedSessionContext::new(
        SessionId::from_bytes([0x0a; 16]),
        Generation::new(1).expect("generation"),
        matrix_peer,
        true,
        AuthorizationMethod::DeviceV1,
    )
    .expect("matrix context");
    assert!(matches!(
        SessionAuthorizer::begin(&mut local_authorizer, matrix_context),
        Admission::Denied(mxcat_core::DenialCode::UnsupportedMethod)
    ));
    assert_eq!(local_authorizer.live_session_count(), 0);

    let mut matrix_authorizer = DeviceV1Authorizer::new(matrix_policy).expect("matrix authorizer");
    let local_context = local_context(0x0b, 1, local_peer, LocalAuthorizationMethod::LocalMtlsV1);
    assert!(matches!(
        SessionAuthorizer::begin_local(&mut matrix_authorizer, local_context),
        Admission::Denied(mxcat_core::DenialCode::UnsupportedMethod)
    ));
    assert_eq!(matrix_authorizer.live_session_count(), 0);
}

#[test]
fn policy_method_substitution_is_rejected_without_weakening_matrix() {
    let expected = expected_one("connector.mxcat.test");
    let device_error = LocalListenerPolicy::from_method_identifier("device-v1", expected.clone())
        .expect_err("device-v1 rejected by local policy");
    assert_eq!(device_error.code(), ErrorCode::LocalPolicyUnsupported);
    assert_eq!(device_error.code_str(), "LOCAL_POLICY_UNSUPPORTED");
    for totp in ["2fa", "totp-v1", "--2fa"] {
        let error = LocalListenerPolicy::from_method_identifier(totp, expected.clone())
            .expect_err("TOTP rejected");
        assert_eq!(error.code(), ErrorCode::AuthUnsupported, "{totp}");
        assert!(
            error.recovery().action.contains("local-mtls-v1"),
            "local TOTP recovery must point at local-mtls-v1: {}",
            error.recovery().action
        );
        let parse_error = LocalAuthorizationMethod::parse(totp).expect_err("TOTP parse");
        assert_eq!(parse_error.code(), ErrorCode::AuthUnsupported, "{totp}");
        assert!(parse_error.recovery().action.contains("local-mtls-v1"));
    }
    let unknown =
        LocalListenerPolicy::from_method_identifier("other", expected.clone()).expect_err("other");
    assert_eq!(unknown.code(), ErrorCode::LocalPolicyUnsupported);
    assert!(LocalListenerPolicy::from_method_identifier(LOCAL_AUTH_METHOD, expected).is_ok());

    let matrix_local_method = ListenerPolicy::from_method_identifier(LOCAL_AUTH_METHOD)
        .expect_err("matrix rejects local");
    assert_eq!(matrix_local_method.code(), ErrorCode::AuthUnsupported);
    let matrix_parse = AuthorizationMethod::parse(LOCAL_AUTH_METHOD).expect_err("matrix parse");
    assert_eq!(matrix_parse.code(), ErrorCode::AuthUnsupported);
    let matrix_default = ListenerPolicy::device_v1();
    assert_eq!(
        matrix_default.required_method(),
        &AuthorizationMethod::DeviceV1
    );
}

#[test]
fn local_discovery_offers_resolve_ambiguity_without_matrix_identifiers() {
    let service = ServiceName::new("foo").expect("service");
    let request_id = RequestId::new("0123456789abcdef0123456789abcdef").expect("request");
    let port = Port::new(18080).expect("port");
    let first = listener_principal("listener-a.mxcat.test", 0x81);
    let second = listener_principal("listener-b.mxcat.test", 0x82);
    let offer_a = LocalDiscoveryOffer::new(
        service.clone(),
        request_id.clone(),
        Generation::new(1).expect("generation"),
        first.clone(),
        port,
        Mode::Exclusive,
        true,
    );
    let offer_b = LocalDiscoveryOffer::new(
        service.clone(),
        request_id.clone(),
        Generation::new(1).expect("generation"),
        second.clone(),
        port,
        Mode::Exclusive,
        true,
    );
    let mut offers = LocalDiscoveryOffers::new();
    let connector_role = local_principal("connector.mxcat.test", 0x83);
    assert_eq!(connector_role.peer_role(), LocalRole::Connector);
    let connector_offer = LocalDiscoveryOffer::new(
        service.clone(),
        request_id,
        Generation::new(1).expect("generation"),
        connector_role,
        port,
        Mode::Exclusive,
        true,
    );
    assert!(connector_offer.validate().is_err());
    assert!(!offers.insert(connector_offer));
    assert!(matches!(
        offers.resolve(&service, None),
        LocalDiscoveryResolution::Empty
    ));
    assert!(offers.insert(offer_a.clone()));
    assert!(offers.insert(offer_b.clone()));
    assert_eq!(offers.len(), 2);
    let resolution = offers.resolve(&service, None);
    match resolution {
        LocalDiscoveryResolution::Ambiguous {
            service: resolved,
            peers,
        } => {
            assert_eq!(resolved, service);
            assert_eq!(peers.len(), 2);
            assert_eq!(peers[0].peer_name().as_str(), "listener-a.mxcat.test");
            assert_eq!(peers[1].peer_name().as_str(), "listener-b.mxcat.test");
        }
        other => panic!("expected ambiguity, got {other:?}"),
    }
    let single = offers.resolve(&service, Some(&first.summary()));
    assert!(matches!(single, LocalDiscoveryResolution::Single(_)));

    let newer = LocalDiscoveryOffer::new(
        service.clone(),
        RequestId::new("fedcba9876543210fedcba9876543210").expect("request"),
        Generation::new(2).expect("generation"),
        first.clone(),
        port,
        Mode::Exclusive,
        true,
    );
    assert!(offers.insert(newer));
    let stale = LocalDiscoveryOffer::new(
        service.clone(),
        RequestId::new("11111111111111111111111111111111").expect("request"),
        Generation::new(1).expect("generation"),
        first.clone(),
        port,
        Mode::Exclusive,
        true,
    );
    assert!(!offers.insert(stale));
    let listed = offers.list();
    assert_eq!(
        listed
            .iter()
            .find(|offer| offer.peer_name().as_str() == "listener-a.mxcat.test")
            .expect("offer")
            .generation(),
        Generation::new(2).expect("generation")
    );
    assert_eq!(offers.remove_peer(&second.summary()), 1);
    assert!(matches!(
        offers.resolve(&service, None),
        LocalDiscoveryResolution::Single(_)
    ));

    let endpoint =
        UntrustedEndpoint::new("10.77.0.1:19000".parse().expect("addr"), None).expect("endpoint");
    assert_eq!(endpoint.socket_addr().to_string(), "10.77.0.1:19000");
    assert!(UntrustedEndpoint::new("8.8.8.8:19000".parse().expect("addr"), None).is_err());
    assert!(UntrustedEndpoint::new("10.77.0.1:0".parse().expect("addr"), None).is_err());
    let link_local = UntrustedEndpoint::new("169.254.10.20:19000".parse().expect("addr"), None)
        .expect("link-local endpoint");
    assert!(link_local.validate().is_ok());
    assert!(UntrustedEndpoint::new("[fe80::1]:19000".parse().expect("addr"), None).is_err());
    let scoped_link_local = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().expect("link-local IPv6"),
        19000,
        0,
        2,
    ));
    assert!(UntrustedEndpoint::new(scoped_link_local, None).is_err());

    let ambiguous_error = CoreError::local_ambiguous("several trusted local listeners");
    assert_eq!(ambiguous_error.code(), ErrorCode::Ambiguous);
    assert!(ambiguous_error.recovery().action.contains("direct"));
}
