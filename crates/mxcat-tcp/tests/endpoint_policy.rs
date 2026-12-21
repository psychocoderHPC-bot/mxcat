// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Endpoint parsing and listener-policy coverage for E01, E02, E05, E06, E07
//! and the local-socket part of T15.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mxcat_core::model::validate_application_addr;
use mxcat_core::{BindSpec, Generation, Port, TargetEndpoint};
use mxcat_tcp::{
    BoundAddressStatus, EndpointSelectors, InterfaceLookup, ListenerTargetPin, OsInterfaceLookup,
    OsTargetResolver, PinnedTarget, SourceDecision, TargetPinConfig, TargetResolver, TcpError,
    TcpErrorCode, TcpResult, parse_allow_from, parse_bind_endpoint, parse_port_value,
    parse_target_endpoint, prepare_bind, resolve_connect_bind, resolve_interface_v4,
    resolve_listen_target, validate_source_policy,
};

fn ip(value: &str) -> IpAddr {
    value.parse().expect("valid test IP")
}

fn port(value: u16) -> Port {
    Port::new(value).expect("valid test port")
}

fn assert_code<T: std::fmt::Debug>(result: TcpResult<T>, expected: TcpErrorCode) {
    let error = result.expect_err("expected an error");
    assert_eq!(error.code(), expected, "unexpected error: {error}");
}

struct MockResolver {
    answer: Mutex<TcpResult<Vec<IpAddr>>>,
    calls: AtomicUsize,
    last_host: Mutex<Option<String>>,
}

impl MockResolver {
    fn new(answers: &[&str]) -> Self {
        Self {
            answer: Mutex::new(Ok(answers.iter().map(|value| ip(value)).collect())),
            calls: AtomicUsize::new(0),
            last_host: Mutex::new(None),
        }
    }

    fn failing() -> Self {
        Self {
            answer: Mutex::new(Err(TcpError::TargetResolutionFailed(
                "mock resolver failure".to_owned(),
            ))),
            calls: AtomicUsize::new(0),
            last_host: Mutex::new(None),
        }
    }

    fn set(&self, answers: &[&str]) {
        *self.answer.lock().expect("mock resolver lock") =
            Ok(answers.iter().map(|value| ip(value)).collect());
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn last_host(&self) -> Option<String> {
        self.last_host.lock().expect("mock resolver lock").clone()
    }
}

impl TargetResolver for MockResolver {
    fn resolve(&self, host: &str, _port: Port) -> TcpResult<Vec<IpAddr>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.last_host.lock().expect("mock resolver lock") = Some(host.to_owned());
        self.answer.lock().expect("mock resolver lock").clone()
    }
}

struct MockInterfaces {
    interfaces: Mutex<HashMap<String, Vec<IpAddr>>>,
    local: Mutex<Vec<IpAddr>>,
}

impl MockInterfaces {
    fn new() -> Self {
        Self {
            interfaces: Mutex::new(HashMap::new()),
            local: Mutex::new(Vec::new()),
        }
    }

    fn with_loopback() -> Self {
        let lookup = Self::new();
        lookup.set_local(&["127.0.0.1", "::1"]);
        lookup.set_interface("lo", &["127.0.0.1", "::1"]);
        lookup
    }

    fn set_interface(&self, name: &str, addresses: &[&str]) {
        self.interfaces
            .lock()
            .expect("mock interfaces lock")
            .insert(
                name.to_owned(),
                addresses.iter().map(|value| ip(value)).collect(),
            );
    }

    fn set_local(&self, addresses: &[&str]) {
        *self.local.lock().expect("mock local lock") =
            addresses.iter().map(|value| ip(value)).collect();
    }
}

impl InterfaceLookup for MockInterfaces {
    fn interface_addresses(&self, interface: &str) -> TcpResult<Vec<IpAddr>> {
        Ok(self
            .interfaces
            .lock()
            .expect("mock interfaces lock")
            .get(interface)
            .cloned()
            .unwrap_or_default())
    }

    fn local_addresses(&self) -> TcpResult<Vec<IpAddr>> {
        Ok(self.local.lock().expect("mock local lock").clone())
    }
}

struct FailingInterfaces;

impl InterfaceLookup for FailingInterfaces {
    fn interface_addresses(&self, _interface: &str) -> TcpResult<Vec<IpAddr>> {
        Err(TcpError::BindAddressRequired(
            "mock interface lookup failure".to_owned(),
        ))
    }

    fn local_addresses(&self) -> TcpResult<Vec<IpAddr>> {
        Err(TcpError::BindNotLocal(
            "mock local address lookup failure".to_owned(),
        ))
    }
}

#[test]
fn e01_role_and_selector_canonicalization() {
    let expected = parse_target_endpoint("127.0.0.1:4096").expect("valid target");
    for selectors in [
        EndpointSelectors::listen(Some("127.0.0.1:4096"), None),
        EndpointSelectors::listen(None, Some("4096")),
    ] {
        let target = resolve_listen_target(&selectors).expect("listen target");
        assert_eq!(target, expected);
        assert_eq!(
            target.as_literal(),
            Some(SocketAddr::from(([127, 0, 0, 1], 4096)))
        );
    }
    let v6 = parse_target_endpoint("[0:0:0:0:0:0:0:1]:4096").expect("canonical IPv6");
    assert_eq!(
        v6.as_literal(),
        Some(SocketAddr::from((Ipv6Addr::LOCALHOST, 4096)))
    );

    let lookup = MockInterfaces::with_loopback();
    let offered = port(8080);
    for (selectors, offered_port, expected_port) in [
        (
            EndpointSelectors::connect(Some("127.0.0.1:9090"), None, None),
            offered,
            port(9090),
        ),
        (
            EndpointSelectors::connect(None, None, Some("8081")),
            offered,
            port(8081),
        ),
        (
            EndpointSelectors::connect(None, None, None),
            offered,
            offered,
        ),
    ] {
        let bind = resolve_connect_bind(&selectors).expect("bind");
        let effective = prepare_bind(&bind, &[], Some(offered_port), &lookup).expect("prepared");
        assert_eq!(
            effective.socket_addr(),
            SocketAddr::from(([127, 0, 0, 1], expected_port.get()))
        );
        assert!(effective.is_loopback());
        assert!(effective.lan_sharing_warning().is_none());
    }

    let bind = resolve_connect_bind(&EndpointSelectors::connect(
        Some("127.0.0.1:9000"),
        None,
        None,
    ))
    .expect("explicit bind");
    let effective = prepare_bind(&bind, &[], Some(offered), &lookup).expect("prepared");
    assert_eq!(effective.socket_addr().port(), 9000);

    let iface_lookup = MockInterfaces::new();
    iface_lookup.set_interface("enp3s0", &["192.168.50.10"]);
    iface_lookup.set_local(&["192.168.50.10"]);
    let allow = parse_allow_from(["192.168.50.21/32"]).expect("allow-from");
    let interface_with_port = resolve_connect_bind(&EndpointSelectors::connect(
        None,
        Some("enp3s0"),
        Some("18081"),
    ))
    .expect("interface bind");
    let interface_with_offered =
        resolve_connect_bind(&EndpointSelectors::connect(None, Some("enp3s0"), None))
            .expect("interface bind");
    let explicit = resolve_connect_bind(&EndpointSelectors::connect(
        Some("192.168.50.10:19090"),
        None,
        None,
    ))
    .expect("explicit bind");
    for (bind, expected) in [
        (&interface_with_port, "192.168.50.10:18081"),
        (&interface_with_offered, "192.168.50.10:18080"),
        (&explicit, "192.168.50.10:19090"),
    ] {
        let effective =
            prepare_bind(bind, &allow, Some(port(18080)), &iface_lookup).expect("prepared bind");
        assert_eq!(
            effective.socket_addr(),
            expected.parse::<SocketAddr>().unwrap()
        );
    }
    let interface_effective = prepare_bind(
        &interface_with_port,
        &allow,
        Some(port(18080)),
        &iface_lookup,
    )
    .expect("prepared interface");
    assert_eq!(
        interface_effective.socket_addr(),
        "192.168.50.10:18081".parse::<SocketAddr>().unwrap()
    );
    assert!(
        interface_effective
            .effective_bind_description()
            .contains("enp3s0")
    );
    assert_eq!(
        interface_effective.interface().map(|name| name.as_str()),
        Some("enp3s0")
    );

    for selectors in [
        EndpointSelectors {
            bind: Some("127.0.0.1:8080".to_owned()),
            ..EndpointSelectors::default()
        },
        EndpointSelectors {
            interface: Some("eth0".to_owned()),
            ..EndpointSelectors::default()
        },
    ] {
        assert_code(
            resolve_listen_target(&selectors),
            TcpErrorCode::InvalidEndpoint,
        );
    }
    assert_code(
        resolve_connect_bind(&EndpointSelectors {
            target: Some("127.0.0.1:4096".to_owned()),
            ..EndpointSelectors::default()
        }),
        TcpErrorCode::InvalidEndpoint,
    );
    assert_code(
        resolve_listen_target(&EndpointSelectors {
            target: Some("127.0.0.1:4096".to_owned()),
            port: Some("4096".to_owned()),
            ..EndpointSelectors::default()
        }),
        TcpErrorCode::InvalidEndpoint,
    );
    assert_code(
        resolve_connect_bind(&EndpointSelectors {
            bind: Some("127.0.0.1:8080".to_owned()),
            port: Some("8080".to_owned()),
            ..EndpointSelectors::default()
        }),
        TcpErrorCode::InvalidEndpoint,
    );
    assert_code(
        resolve_connect_bind(&EndpointSelectors {
            bind: Some("127.0.0.1:8080".to_owned()),
            interface: Some("eth0".to_owned()),
            ..EndpointSelectors::default()
        }),
        TcpErrorCode::InvalidEndpoint,
    );
    assert_code(
        resolve_listen_target(&EndpointSelectors::default()),
        TcpErrorCode::InvalidEndpoint,
    );
    assert_code(
        resolve_connect_bind(&EndpointSelectors::connect(
            None,
            Some("bad interface"),
            None,
        )),
        TcpErrorCode::InvalidEndpoint,
    );
    let default_bind =
        resolve_connect_bind(&EndpointSelectors::connect(None, None, None)).expect("default bind");
    assert_code(
        prepare_bind(&default_bind, &[], None, &lookup),
        TcpErrorCode::InvalidEndpoint,
    );
}

#[test]
fn e02_target_parsing_canonicalization_and_address_policy() {
    let literal_cases = [
        ("127.0.0.1:4096", "127.0.0.1:4096"),
        ("10.0.0.5:1", "10.0.0.5:1"),
        ("172.16.0.1:80", "172.16.0.1:80"),
        ("172.31.255.254:65535", "172.31.255.254:65535"),
        ("192.168.1.1:443", "192.168.1.1:443"),
        ("[::1]:8080", "[::1]:8080"),
        ("[0:0:0:0:0:0:0:1]:8080", "[::1]:8080"),
        ("[fd00::5]:4096", "[fd00::5]:4096"),
        ("[::ffff:127.0.0.1]:8080", "127.0.0.1:8080"),
        ("[::FFFF:10.0.0.7]:8080", "10.0.0.7:8080"),
    ];
    for (input, canonical) in literal_cases {
        let target =
            parse_target_endpoint(input).unwrap_or_else(|error| panic!("{input}: {error}"));
        assert_eq!(
            target.as_literal(),
            Some(canonical.parse::<SocketAddr>().unwrap()),
            "{input}"
        );
        assert_eq!(target.to_string(), canonical);
    }

    for (input, host, port_number) in [
        ("my_container:8080", "my_container", 8080),
        ("AlpakaContainer:12345", "alpakacontainer", 12345),
        ("localhost:8080", "localhost", 8080),
    ] {
        let target = parse_target_endpoint(input).expect("valid DNS target");
        assert_eq!(target.dns_host(), Some(host));
        assert_eq!(target.as_literal(), None);
        assert_eq!(target.port().get(), port_number);
    }

    for input in [
        "0.0.0.0:80",
        "8.8.8.8:80",
        "169.254.1.1:80",
        "224.0.0.1:80",
        "255.255.255.255:80",
        "172.15.0.1:80",
        "172.32.0.1:80",
        "100.64.0.1:80",
        "[::]:80",
        "[fe80::1]:80",
        "[ff02::1]:80",
        "[2001:db8::1]:80",
        "[::ffff:8.8.8.8]:80",
        "[::ffff:192.0.2.1]:80",
    ] {
        assert_code(
            parse_target_endpoint(input),
            TcpErrorCode::TargetAddressDenied,
        );
    }

    for input in [
        "",
        "127.0.0.1",
        "127.0.0.01:80",
        "127.1:80",
        "2130706433:80",
        "0x7f000001:80",
        "0x7f.0.0.1:80",
        "127.0.0.1.5:80",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "127.0.0.1:99999999999999999999999",
        "127.0.0.1:-1",
        "127.0.0.1:+80",
        "127.0.0.1:abc",
        "127.0.0.1:",
        ":80",
        "[::1]",
        "[::1:80",
        "[::1]:",
        "[::1]:0",
        "[::1]:65536",
        "::1:80",
        "fe80::1:80",
        "[fe80::1%eth0]:80",
        "http://127.0.0.1:80",
        "https://[::1]:80",
        "user@127.0.0.1:80",
        "127.0.0.1:80/path",
        "127.0.0.1:80?x",
        "127.0.0.1:80#frag",
        "*:80",
        "192.168.1.0/24:80",
        "192.168.1.0/24",
        "localhost.:80",
        "my host:80",
        "127.0.0.1 :80",
    ] {
        assert_code(parse_target_endpoint(input), TcpErrorCode::InvalidEndpoint);
    }

    let v4_bind = parse_bind_endpoint("127.0.0.1:8080").expect("v4 bind");
    assert_eq!(v4_bind.to_string(), "127.0.0.1:8080");
    let v6_bind = parse_bind_endpoint("[::1]:8080").expect("v6 bind");
    assert_eq!(v6_bind.to_string(), "[::1]:8080");
    let mapped_bind = parse_bind_endpoint("[::ffff:10.0.0.7]:8080").expect("mapped bind");
    assert_eq!(mapped_bind.to_string(), "10.0.0.7:8080");
    for input in ["localhost:8080", "my_container:8080", "127.0.0.1"] {
        assert_code(parse_bind_endpoint(input), TcpErrorCode::InvalidEndpoint);
    }
    for input in ["0.0.0.0:8080", "8.8.8.8:8080"] {
        assert_code(
            parse_bind_endpoint(input),
            TcpErrorCode::TargetAddressDenied,
        );
    }

    assert_eq!(parse_port_value("1").unwrap().get(), 1);
    assert_eq!(parse_port_value("65535").unwrap().get(), 65535);
    for input in ["0", "65536", "99999", "-1", "+80", "abc", "", " 80"] {
        assert_code(parse_port_value(input), TcpErrorCode::InvalidEndpoint);
    }
}

#[test]
fn e05_source_policy_allow_from_and_lan_binding() {
    let valid = parse_allow_from([
        "192.168.50.21/32",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "fd00::/8",
    ])
    .expect("valid prefixes");
    assert_eq!(valid.len(), 4);
    assert_eq!(valid[1].to_string(), "10.0.0.0/8");
    for input in [
        "0.0.0.0/0",
        "::/0",
        "8.8.8.0/24",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/6",
        "192.168.1.0/33",
        "192.168.1.1",
        "192.168.1.0/",
        "*",
        "",
    ] {
        assert_code(parse_allow_from([input]), TcpErrorCode::InvalidEndpoint);
    }

    let lookup = MockInterfaces::new();
    lookup.set_local(&["192.168.50.10", "fd00::1"]);
    lookup.set_interface("lan0", &["192.168.50.10"]);
    let allow = parse_allow_from(["192.168.50.21/32"]).expect("v4 allow-from");
    let lan_bind = parse_bind_endpoint("192.168.50.10:18080").expect("LAN bind");
    assert_code(
        prepare_bind(&lan_bind, &[], None, &lookup),
        TcpErrorCode::SourcePolicyRequired,
    );
    let effective = prepare_bind(&lan_bind, &allow, None, &lookup).expect("LAN effective bind");
    assert_eq!(effective.socket_addr().to_string(), "192.168.50.10:18080");
    assert_eq!(
        effective.apply_source_filter(ip("192.168.50.21")),
        SourceDecision::Allowed
    );
    assert_eq!(
        effective.apply_source_filter(ip("::ffff:192.168.50.21")),
        SourceDecision::Allowed
    );
    assert_eq!(
        effective.apply_source_filter(ip("192.168.50.22")),
        SourceDecision::Denied
    );
    assert_eq!(
        effective.apply_source_filter(ip("10.0.0.1")),
        SourceDecision::Denied
    );
    assert!(effective.source_policy().allows(ip("192.168.50.21")));
    assert!(!effective.source_policy().allows(ip("10.0.0.1")));

    let description = effective.effective_bind_description();
    assert!(description.contains("192.168.50.10:18080"));
    assert!(description.contains("192.168.50.21/32"));
    let warning = effective.lan_sharing_warning().expect("LAN warning");
    assert!(warning.contains("LAN sharing warning"));
    assert!(warning.contains("192.168.50.10:18080"));
    let debug = format!("{effective:?}");
    let redacted = effective.redacted_bind_description();
    let displayed = effective.to_string();
    assert!(!debug.contains("192.168.50.10"));
    assert!(!debug.contains("192.168.50.21"));
    assert!(!redacted.contains("192.168.50.10"));
    assert!(!redacted.contains("192.168.50.21"));
    assert_eq!(displayed, redacted);

    let loopback_lookup = MockInterfaces::with_loopback();
    let loopback_bind = BindSpec::loopback(None);
    assert_code(
        prepare_bind(&loopback_bind, &allow, Some(port(18080)), &loopback_lookup),
        TcpErrorCode::InvalidEndpoint,
    );
    let loopback_effective = prepare_bind(&loopback_bind, &[], Some(port(18080)), &loopback_lookup)
        .expect("loopback bind");
    assert_eq!(
        loopback_effective.apply_source_filter(ip("127.0.0.1")),
        SourceDecision::Allowed
    );
    assert_eq!(
        loopback_effective.apply_source_filter(ip("::1")),
        SourceDecision::Allowed
    );
    assert_eq!(
        loopback_effective.apply_source_filter(ip("::ffff:127.0.0.1")),
        SourceDecision::Allowed
    );
    assert_eq!(
        loopback_effective.apply_source_filter(ip("192.168.50.21")),
        SourceDecision::Denied
    );
    assert!(loopback_effective.lan_sharing_warning().is_none());
    let loop_literal = parse_bind_endpoint("127.0.0.1:18080").expect("loopback literal");
    assert!(prepare_bind(&loop_literal, &[], None, &loopback_lookup).is_ok());

    let ula_prefix = parse_allow_from(["fd00::/8"]).expect("v6 allow-from");
    let ula_bind = parse_bind_endpoint("[fd00::1]:18080").expect("ULA bind");
    let ula_effective = prepare_bind(&ula_bind, &ula_prefix, None, &lookup).expect("ULA effective");
    assert_eq!(
        ula_effective.apply_source_filter(ip("fd12::5")),
        SourceDecision::Allowed
    );
    assert_eq!(
        ula_effective.apply_source_filter(ip("fd12::9")),
        SourceDecision::Allowed
    );
    assert_eq!(
        ula_effective.apply_source_filter(ip("192.168.50.21")),
        SourceDecision::Denied
    );
    assert_code(
        prepare_bind(&ula_bind, &allow, None, &lookup),
        TcpErrorCode::InvalidEndpoint,
    );
    assert_code(
        prepare_bind(&lan_bind, &ula_prefix, None, &lookup),
        TcpErrorCode::InvalidEndpoint,
    );

    let nonlocal = parse_bind_endpoint("192.168.60.10:18080").expect("nonlocal bind");
    assert_code(
        prepare_bind(&nonlocal, &allow, None, &lookup),
        TcpErrorCode::BindNotLocal,
    );

    // Core constructors reject ambiguous numeric hosts and port zero, and
    // pre-resolution source-policy validation keeps stable TCP error codes.
    for numeric in ["0x7f000001", "0x7f.0.0.1", "2130706433", "127.0.0.01"] {
        assert!(TargetEndpoint::parse(&format!("{numeric}:80")).is_err());
        assert!(TargetEndpoint::from_dns(numeric, port(80)).is_err());
    }
    assert!(TargetEndpoint::from_dns("127.0.0.1", port(80)).is_err());
    assert!(TargetEndpoint::from_literal("127.0.0.1:0".parse().unwrap()).is_err());
    assert!(validate_source_policy(&lan_bind, &[]).is_err());
    assert_eq!(
        validate_source_policy(&lan_bind, &[]).unwrap_err().code(),
        TcpErrorCode::SourcePolicyRequired
    );
    assert_eq!(
        validate_source_policy(&loopback_bind, &allow)
            .unwrap_err()
            .code(),
        TcpErrorCode::InvalidEndpoint
    );
    assert_eq!(
        validate_source_policy(&lan_bind, &ula_prefix)
            .unwrap_err()
            .code(),
        TcpErrorCode::InvalidEndpoint
    );
}

#[test]
fn e06_interface_selection_and_address_removal() {
    let lookup = MockInterfaces::new();
    lookup.set_local(&["127.0.0.1"]);
    let interface_bind = resolve_connect_bind(&EndpointSelectors::connect(
        None,
        Some("lan0"),
        Some("18080"),
    ))
    .expect("interface bind");
    let allow = parse_allow_from(["192.168.50.21/32"]).expect("allow-from");

    let missing = resolve_interface_v4("lan0", &lookup).expect_err("missing interface");
    assert_eq!(missing.code(), TcpErrorCode::BindAddressRequired);
    assert_eq!(missing.exit_status(), mxcat_core::ExitStatus::LocalSocket);
    assert!(missing.detail().contains("--bind"));
    assert_code(
        prepare_bind(&interface_bind, &allow, None, &lookup),
        TcpErrorCode::BindAddressRequired,
    );

    lookup.set_interface("lan0", &["169.254.1.2", "fd00::1"]);
    assert_code(
        resolve_interface_v4("lan0", &lookup),
        TcpErrorCode::BindAddressRequired,
    );

    lookup.set_interface("lan0", &["192.168.50.10", "192.168.50.11"]);
    let multiple = resolve_interface_v4("lan0", &lookup).expect_err("ambiguous interface");
    assert_eq!(multiple.code(), TcpErrorCode::BindAddressRequired);
    assert!(multiple.detail().contains("--bind"));

    lookup.set_interface("lan0", &["169.254.1.2", "fd00::1", "192.168.50.10"]);
    assert_eq!(
        resolve_interface_v4("lan0", &lookup).unwrap(),
        Ipv4Addr::new(192, 168, 50, 10)
    );
    let effective = prepare_bind(&interface_bind, &allow, None, &lookup).expect("interface bind");
    assert_eq!(
        effective.socket_addr(),
        "192.168.50.10:18080".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        effective.interface().map(|name| name.as_str()),
        Some("lan0")
    );
    assert!(
        effective
            .effective_bind_description()
            .contains("interface lan0")
    );

    lookup.set_interface("lan0", &["192.168.50.10", "192.168.50.10"]);
    assert_eq!(
        resolve_interface_v4("lan0", &lookup).unwrap(),
        Ipv4Addr::new(192, 168, 50, 10)
    );

    lookup.set_interface("lan0", &["192.168.50.10"]);
    let effective = prepare_bind(&interface_bind, &allow, None, &lookup).expect("interface bind");
    assert_eq!(
        effective.check_address(&lookup).unwrap(),
        BoundAddressStatus::Present
    );
    lookup.set_interface("lan0", &[]);
    let removed = effective.check_address(&lookup).unwrap();
    assert_eq!(removed, BoundAddressStatus::Removed);
    assert!(removed.requires_stop());
    lookup.set_interface("lan0", &["192.168.50.11"]);
    assert_eq!(
        effective.check_address(&lookup).unwrap(),
        BoundAddressStatus::Removed
    );

    lookup.set_local(&["192.168.50.10"]);
    let bind = parse_bind_endpoint("192.168.50.10:18080").expect("explicit bind");
    let effective = prepare_bind(&bind, &allow, None, &lookup).expect("explicit effective bind");
    assert_eq!(
        effective.check_address(&lookup).unwrap(),
        BoundAddressStatus::Present
    );
    lookup.set_local(&["192.168.50.11"]);
    assert_eq!(
        effective.check_address(&lookup).unwrap(),
        BoundAddressStatus::Removed
    );
    assert_code(
        effective.check_address(&FailingInterfaces),
        TcpErrorCode::BindNotLocal,
    );

    lookup.set_interface("lan0", &["192.168.50.10"]);
    let effective = prepare_bind(&interface_bind, &allow, None, &lookup).expect("interface bind");
    assert_code(
        effective.check_address(&FailingInterfaces),
        TcpErrorCode::BindAddressRequired,
    );

    // The loopback interface resolves to 127.0.0.1 with the implicit
    // loopback policy and rejects --allow-from like other loopback binds.
    let loopback = MockInterfaces::with_loopback();
    let loopback_iface =
        resolve_connect_bind(&EndpointSelectors::connect(None, Some("lo"), Some("18080")))
            .expect("loopback interface bind");
    assert!(validate_source_policy(&loopback_iface, &[]).is_ok());
    let effective_lo =
        prepare_bind(&loopback_iface, &[], None, &loopback).expect("loopback interface bind");
    assert_eq!(
        effective_lo.socket_addr(),
        "127.0.0.1:18080".parse::<SocketAddr>().unwrap()
    );
    assert!(effective_lo.is_loopback());
    assert!(effective_lo.source_policy().is_loopback());
    assert_eq!(
        effective_lo.apply_source_filter(ip("127.0.0.1")),
        SourceDecision::Allowed
    );
    assert_eq!(
        effective_lo.apply_source_filter(ip("192.168.50.21")),
        SourceDecision::Denied
    );
    assert_code(
        prepare_bind(&loopback_iface, &allow, None, &loopback),
        TcpErrorCode::InvalidEndpoint,
    );
    assert_code(
        validate_source_policy(&loopback_iface, &allow),
        TcpErrorCode::InvalidEndpoint,
    );
}

#[test]
fn e07_dns_resolution_pinning_and_generation_restart() {
    let resolver = MockResolver::new(&["127.0.0.1", "192.168.10.5"]);
    let endpoint = parse_target_endpoint("alpaka:12345").expect("DNS target");
    let config = TargetPinConfig::default();
    assert_eq!(config.connect_budget(), Duration::from_secs(5));
    let generation1 = Generation::new(1).expect("generation");
    let pin = PinnedTarget::resolve(&endpoint, &resolver, generation1, &config).expect("pin");
    assert_eq!(resolver.calls(), 1);
    assert_eq!(resolver.last_host().as_deref(), Some("alpaka"));
    assert_eq!(pin.generation(), generation1);
    assert_eq!(pin.port().get(), 12345);
    assert_eq!(pin.addresses().len(), 2);
    assert!(
        pin.addresses()
            .contains(&"127.0.0.1:12345".parse().unwrap())
    );
    assert!(
        pin.addresses()
            .contains(&"192.168.10.5:12345".parse().unwrap())
    );

    let plan = pin.connect_plan();
    assert_eq!(plan.generation(), generation1);
    assert_eq!(plan.budget(), Duration::from_secs(5));
    assert_eq!(plan.attempt(0, Duration::ZERO), Some(pin.addresses()[0]));
    assert_eq!(plan.attempt(1, Duration::ZERO), Some(pin.addresses()[1]));
    assert_eq!(plan.attempt(2, Duration::ZERO), Some(pin.addresses()[0]));
    assert!(plan.has_budget(Duration::from_millis(4_999)));
    assert_eq!(plan.attempt(0, Duration::from_secs(5)), None);
    assert!(!plan.has_budget(Duration::from_secs(5)));

    assert_code(
        TargetPinConfig::default().with_connect_budget(Duration::ZERO),
        TcpErrorCode::InvalidEndpoint,
    );
    let custom = TargetPinConfig::default()
        .with_connect_budget(Duration::from_secs(2))
        .expect("custom budget");
    let pin2 = PinnedTarget::resolve(
        &endpoint,
        &resolver,
        Generation::new(2).expect("generation"),
        &custom,
    )
    .expect("custom pin");
    assert_eq!(pin2.connect_budget(), Duration::from_secs(2));
    assert_eq!(pin2.connect_plan().attempt(0, Duration::from_secs(2)), None);
    assert_eq!(resolver.calls(), 2);

    resolver.set(&["10.99.0.7"]);
    assert_eq!(pin.addresses().len(), 2);
    assert!(
        pin.addresses()
            .contains(&"127.0.0.1:12345".parse().unwrap())
    );
    assert!(
        pin.connect_plan()
            .addresses()
            .contains(&"192.168.10.5:12345".parse().unwrap())
    );
    assert_eq!(resolver.calls(), 2);

    let resolver2 = MockResolver::new(&["127.0.0.1"]);
    let mut listener_pin =
        ListenerTargetPin::establish(endpoint.clone(), &resolver2, generation1, &config)
            .expect("listener pin");
    assert_eq!(resolver2.calls(), 1);
    resolver2.set(&["10.1.2.3"]);
    listener_pin
        .renew(&resolver2, generation1, &config)
        .expect("same generation keeps pin");
    assert_eq!(resolver2.calls(), 1);
    assert_eq!(
        listener_pin.pinned().addresses(),
        &["127.0.0.1:12345".parse::<SocketAddr>().unwrap()]
    );
    listener_pin
        .renew(&resolver2, Generation::new(2).expect("generation"), &config)
        .expect("new generation resolves");
    assert_eq!(resolver2.calls(), 2);
    assert_eq!(
        listener_pin.generation(),
        Generation::new(2).expect("generation")
    );
    assert_eq!(
        listener_pin.pinned().addresses(),
        &["10.1.2.3:12345".parse::<SocketAddr>().unwrap()]
    );
    assert_code(
        listener_pin.renew(&resolver2, generation1, &config),
        TcpErrorCode::InvalidEndpoint,
    );
    assert_eq!(resolver2.calls(), 2);

    let generation3 = Generation::new(3).expect("generation");
    let failing_renew = MockResolver::failing();
    assert_code(
        listener_pin.renew(&failing_renew, generation3, &config),
        TcpErrorCode::TargetResolutionFailed,
    );
    assert_eq!(failing_renew.calls(), 1);
    assert_eq!(
        listener_pin.generation(),
        Generation::new(2).expect("generation")
    );
    assert_eq!(
        listener_pin.pinned().addresses(),
        &["10.1.2.3:12345".parse::<SocketAddr>().unwrap()]
    );

    let denied_renew = MockResolver::new(&["8.8.8.8"]);
    assert_code(
        listener_pin.renew(&denied_renew, generation3, &config),
        TcpErrorCode::TargetAddressDenied,
    );
    assert_eq!(denied_renew.calls(), 1);
    assert_eq!(
        listener_pin.generation(),
        Generation::new(2).expect("generation")
    );
    assert_eq!(
        listener_pin.pinned().addresses(),
        &["10.1.2.3:12345".parse::<SocketAddr>().unwrap()]
    );

    let new_endpoint = parse_target_endpoint("newhost:23456").expect("new DNS target");
    let unused = MockResolver::new(&["127.0.0.1"]);
    assert_code(
        listener_pin.renew_with_target(new_endpoint.clone(), &unused, generation1, &config),
        TcpErrorCode::InvalidEndpoint,
    );
    assert_code(
        listener_pin.renew_with_target(
            new_endpoint.clone(),
            &unused,
            Generation::new(2).expect("generation"),
            &config,
        ),
        TcpErrorCode::InvalidEndpoint,
    );
    assert_eq!(unused.calls(), 0);

    let failing_target_renew = MockResolver::failing();
    assert_code(
        listener_pin.renew_with_target(
            new_endpoint.clone(),
            &failing_target_renew,
            generation3,
            &config,
        ),
        TcpErrorCode::TargetResolutionFailed,
    );
    assert_eq!(failing_target_renew.calls(), 1);
    assert_eq!(
        listener_pin.generation(),
        Generation::new(2).expect("generation")
    );
    assert_eq!(listener_pin.pinned().port(), port(12345));
    assert_eq!(
        listener_pin.pinned().local_owner_detail().host.as_deref(),
        Some("alpaka")
    );
    assert_eq!(
        listener_pin.pinned().addresses(),
        &["10.1.2.3:12345".parse::<SocketAddr>().unwrap()]
    );

    let new_resolver = MockResolver::new(&["127.0.0.1"]);
    listener_pin
        .renew_with_target(new_endpoint, &new_resolver, generation3, &config)
        .expect("new target renewal");
    assert_eq!(new_resolver.calls(), 1);
    assert_eq!(new_resolver.last_host().as_deref(), Some("newhost"));
    assert_eq!(listener_pin.generation(), generation3);
    assert_eq!(
        listener_pin.pinned().addresses(),
        &["127.0.0.1:23456".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(
        listener_pin.pinned().local_owner_detail().host.as_deref(),
        Some("newhost")
    );

    for answers in [
        vec!["127.0.0.1", "8.8.8.8"],
        vec!["8.8.8.8"],
        vec!["127.0.0.1", "::ffff:8.8.8.8"],
    ] {
        let mock = MockResolver::new(&answers);
        assert_code(
            PinnedTarget::resolve(&endpoint, &mock, generation1, &config),
            TcpErrorCode::TargetAddressDenied,
        );
        assert_eq!(mock.calls(), 1);
    }

    let empty = MockResolver::new(&[]);
    assert_code(
        PinnedTarget::resolve(&endpoint, &empty, generation1, &config),
        TcpErrorCode::TargetResolutionFailed,
    );
    let failing = MockResolver::failing();
    assert_code(
        PinnedTarget::resolve(&endpoint, &failing, generation1, &config),
        TcpErrorCode::TargetResolutionFailed,
    );
    assert_eq!(failing.calls(), 1);

    let normalized = MockResolver::new(&["127.0.0.1", "::ffff:127.0.0.1", "::ffff:10.0.0.7"]);
    let normalized_pin =
        PinnedTarget::resolve(&endpoint, &normalized, generation1, &config).expect("normalized");
    assert_eq!(normalized_pin.addresses().len(), 2);
    assert!(
        normalized_pin
            .addresses()
            .contains(&"127.0.0.1:12345".parse().unwrap())
    );
    assert!(
        normalized_pin
            .addresses()
            .contains(&"10.0.0.7:12345".parse().unwrap())
    );

    let literal = parse_target_endpoint("127.0.0.1:4096").expect("literal target");
    let unused_resolver = MockResolver::new(&["10.0.0.1"]);
    let literal_pin = PinnedTarget::resolve(&literal, &unused_resolver, generation1, &config)
        .expect("literal pin");
    assert_eq!(unused_resolver.calls(), 0);
    assert_eq!(
        literal_pin.addresses(),
        &["127.0.0.1:4096".parse::<SocketAddr>().unwrap()]
    );

    let detail = normalized_pin.local_owner_detail();
    assert_eq!(detail.host.as_deref(), Some("alpaka"));
    assert_eq!(detail.addresses.len(), 2);
    let debug = format!("{normalized_pin:?}");
    let displayed = normalized_pin.to_string();
    let summary = normalized_pin.redacted_summary();
    for text in [&debug, &displayed, &summary] {
        assert!(!text.contains("alpaka"));
        assert!(!text.contains("192.168.10.5"));
        assert!(!text.contains("10.0.0.7"));
        assert!(!text.contains("127.0.0.1"));
    }
    let listener_pin2 = ListenerTargetPin::establish(
        endpoint,
        &MockResolver::new(&["127.0.0.1"]),
        generation1,
        &config,
    )
    .expect("listener pin");
    let listener_debug = format!("{listener_pin2:?}");
    let listener_display = listener_pin2.to_string();
    for text in [&listener_debug, &listener_display] {
        assert!(!text.contains("alpaka"));
        assert!(!text.contains("127.0.0.1"));
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn listener_sets_reuseaddr_before_bind() {
    use nix::sys::socket::sockopt::ReuseAddr;

    let lookup = MockInterfaces::with_loopback();
    for probe_addr in ["127.0.0.1:0", "[::1]:0"] {
        let probe = TcpListener::bind(probe_addr).expect("ephemeral probe");
        let addr = probe.local_addr().expect("ephemeral addr");
        drop(probe);
        let bind = parse_bind_endpoint(&addr.to_string()).expect("bind spec");
        let effective = prepare_bind(&bind, &[], None, &lookup).expect("prepared bind");
        let bound = effective.bind_listener().expect("bound listener");
        let reuse: bool =
            nix::sys::socket::getsockopt(bound.listener(), ReuseAddr).expect("query SO_REUSEADDR");
        assert!(reuse, "SO_REUSEADDR must be enabled for {addr}");
    }
}

#[test]
fn e15_local_bind_address_in_use_and_ipv6_only() {
    let occupied = TcpListener::bind("127.0.0.1:0").expect("ephemeral listener");
    let addr = occupied.local_addr().expect("ephemeral addr");
    let mock_lookup = MockInterfaces::with_loopback();
    let bind = parse_bind_endpoint(&addr.to_string()).expect("bind");
    let effective = prepare_bind(&bind, &[], None, &mock_lookup).expect("prepared bind");
    assert_code(effective.bind_listener(), TcpErrorCode::AddressInUse);
    drop(occupied);
    let bound = effective.bind_listener().expect("bind after release");
    assert_eq!(bound.local_addr().unwrap(), addr);
    assert!(!bound.ipv6_only().unwrap());
    let debug = format!("{bound:?}");
    assert!(
        debug.contains("<redacted>"),
        "missing redaction marker: {debug}"
    );
    assert!(
        !debug.contains(&addr.ip().to_string()),
        "bound listener debug leaked address: {debug}"
    );
    assert!(
        !debug.contains(&addr.to_string()),
        "bound listener debug leaked socket address: {debug}"
    );

    let os_lookup = OsInterfaceLookup;
    let local = os_lookup.local_addresses().expect("OS local addresses");
    assert!(local.contains(&ip("127.0.0.1")));
    let lo = os_lookup
        .interface_addresses("lo")
        .expect("OS loopback addresses");
    assert!(lo.contains(&ip("127.0.0.1")));
    assert_eq!(
        resolve_interface_v4("lo", &os_lookup).expect("loopback interface"),
        Ipv4Addr::LOCALHOST
    );

    let resolver = OsTargetResolver;
    let resolved = resolver
        .resolve("localhost", port(8080))
        .expect("OS loopback resolution");
    assert!(!resolved.is_empty());
    assert!(resolved.iter().any(IpAddr::is_loopback));
    for address in &resolved {
        assert!(validate_application_addr(*address).is_ok());
    }

    assert!(local.contains(&ip("::1")), "IPv6 loopback ::1 is required");
    let probe = TcpListener::bind("[::1]:0").expect("IPv6 ephemeral listener");
    let v6_addr = probe.local_addr().expect("IPv6 addr");
    drop(probe);
    let v6_bind = parse_bind_endpoint(&v6_addr.to_string()).expect("IPv6 bind");
    let v6_effective = prepare_bind(&v6_bind, &[], None, &os_lookup).expect("IPv6 prepared bind");
    let v6_bound = v6_effective
        .bind_listener()
        .unwrap_or_else(|error| panic!("IPv6 loopback bind {v6_addr}: {error}"));
    assert_eq!(v6_bound.local_addr().unwrap(), v6_addr);
    assert!(v6_bound.ipv6_only().unwrap());

    let probe = TcpListener::bind("127.0.0.1:0").expect("IPv4 ephemeral listener");
    let v4_addr = probe.local_addr().expect("IPv4 addr");
    drop(probe);
    let v4_bind = parse_bind_endpoint(&v4_addr.to_string()).expect("IPv4 bind");
    let v4_effective = prepare_bind(&v4_bind, &[], None, &os_lookup).expect("IPv4 prepared bind");
    let v4_bound = v4_effective.bind_listener().expect("IPv4 loopback bind");
    assert_eq!(v4_bound.local_addr().unwrap(), v4_addr);
    assert!(!v4_bound.ipv6_only().unwrap());
}
