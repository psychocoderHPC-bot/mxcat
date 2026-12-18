// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mxcat_rtc::{
    CallbackTurnProvider, DEFAULT_STUN_URI, IceHost, IpFamily, NetworkPolicy, PolicyError,
    StunOption, StunServer, TurnCredentialProvider, TurnCredentials, TurnMode, TurnProviderError,
};

struct CountingProvider {
    calls: AtomicUsize,
    result: Result<TurnCredentials, TurnProviderError>,
}

impl TurnCredentialProvider for CountingProvider {
    fn credentials(&self) -> Result<TurnCredentials, TurnProviderError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.result.clone()
    }
}

fn turn_credentials(urls: &[&str]) -> TurnCredentials {
    TurnCredentials::new(
        urls.iter().copied(),
        "turn-user",
        "turn-secret",
        Duration::from_secs(600),
    )
}

#[test]
fn default_policy_uses_cloudflare_stun_only() {
    let policy = NetworkPolicy::default();
    assert_eq!(policy.stun_uris(), vec![DEFAULT_STUN_URI]);
    assert_eq!(policy.turn_mode(), TurnMode::Off);
    assert!(!policy.relay_only());
    assert_eq!(policy.ip_family(), IpFamily::Any);
    assert!(!policy.host_candidates_only());

    let resolved = policy.resolve_ice_servers(None).expect("default resolves");
    assert_eq!(resolved.servers.len(), 1);
    assert_eq!(resolved.servers[0].urls, vec![DEFAULT_STUN_URI.to_owned()]);
    assert!(resolved.servers[0].username.is_empty());
    assert!(resolved.servers[0].credential.is_empty());
    assert!(!resolved.uses_relay());
}

#[test]
fn replacement_stun_list_never_appends_public_default() {
    let policy = NetworkPolicy::new(
        StunOption::replacement(["stun:stun.internal.example:3478"]),
        TurnMode::Off,
        false,
        IpFamily::Any,
    )
    .unwrap();
    assert_eq!(policy.stun_uris(), vec!["stun:stun.internal.example:3478"]);
    let resolved = policy.resolve_ice_servers(None).unwrap();
    assert_eq!(
        resolved.servers[0].urls,
        vec!["stun:stun.internal.example:3478".to_owned()]
    );
    assert!(
        !resolved.servers[0]
            .urls
            .iter()
            .any(|url| url.contains("cloudflare"))
    );
}

#[test]
fn disabled_or_empty_stun_is_host_candidates_only() {
    for selection in [StunOption::Disabled, StunOption::Replace(Vec::new())] {
        let policy = NetworkPolicy::new(selection, TurnMode::Off, false, IpFamily::Any).unwrap();
        assert!(policy.stun_servers().is_empty());
        assert!(policy.host_candidates_only());
        let resolved = policy.resolve_ice_servers(None).unwrap();
        assert!(resolved.servers.is_empty());
        assert!(!resolved.uses_relay());
    }
}

#[test]
fn stun_uri_validation_accepts_dns_ipv4_and_bracketed_ipv6() {
    let dns = StunServer::parse("stun:stun.example.org:3478").unwrap();
    assert_eq!(dns.port(), 3478);
    assert!(matches!(dns.host(), IceHost::Dns(host) if host == "stun.example.org"));

    let v4 = StunServer::parse("stun:192.0.2.10:3478").unwrap();
    assert!(matches!(v4.host(), IceHost::V4(ip) if ip.to_string() == "192.0.2.10"));

    let v6 = StunServer::parse("stun:[2001:db8::10]:3478").unwrap();
    assert!(matches!(v6.host(), IceHost::V6(_)));
    assert_eq!(v6.port(), 3478);
}

#[test]
fn stun_uri_validation_rejects_bad_forms() {
    for uri in [
        "stun:stun.example.org",
        "stun:stun.example.org:0",
        "stun:stun.example.org:65536",
        "stun:stun.example.org:abc",
        "stun:user@stun.example.org:3478",
        "stun:user:pass@stun.example.org:3478",
        "stun:2001:db8::1:3478",
        "stun:[2001:db8::1]",
        "stun:stun.example.org:3478?transport=udp",
        "stun:stun.example.org:3478/extra",
        "stun:stun.example.org:3478#frag",
        "stun:stun.example.org:03478", // still valid? checked separately below
        "stun::3478",
        "stun:bad host:3478",
        "stuns:stun.example.org:3478",
        "https://stun.example.org:3478",
    ] {
        if uri == "stun:stun.example.org:03478" {
            // Leading-zero decimal ports are parsed numerically and accepted.
            assert!(StunServer::parse(uri).is_ok());
        } else {
            assert!(StunServer::parse(uri).is_err(), "{uri} should be rejected");
        }
    }
    assert!(matches!(
        StunServer::parse("stun:user@stun.example.org:3478"),
        Err(PolicyError::StunCredentialsNotAllowed(_))
    ));
    assert!(matches!(
        StunServer::parse("stuns:stun.example.org:3478"),
        Err(PolicyError::UnsupportedStunScheme(_))
    ));
    assert!(matches!(
        StunServer::parse("stun:stun.example.org"),
        Err(PolicyError::StunMissingPort(_))
    ));
}

#[test]
fn family_filter_rejects_incompatible_literals_and_remote_addresses() {
    let v4 =
        NetworkPolicy::from_stun_uris(["stun:192.0.2.10:3478"], TurnMode::Off, false, IpFamily::V4)
            .unwrap();
    assert!(v4.allows_address_family(Some("192.0.2.5")));
    assert!(!v4.allows_address_family(Some("2001:db8::5")));
    assert!(!v4.allows_address_family(Some("host.local")));
    assert!(!v4.allows_address_family(None));

    assert!(matches!(
        NetworkPolicy::from_stun_uris(
            ["stun:[2001:db8::10]:3478"],
            TurnMode::Off,
            false,
            IpFamily::V4,
        ),
        Err(PolicyError::StunFamilyUnsupported { .. })
    ));

    let v6 = NetworkPolicy::from_stun_uris(
        ["stun:[2001:db8::10]:3478"],
        TurnMode::Off,
        false,
        IpFamily::V6,
    )
    .unwrap();
    assert!(v6.allows_address_family(Some("2001:db8::5")));
    assert!(!v6.allows_address_family(Some("192.0.2.5")));

    // DNS names stay usable and are resolved later by the stack.
    let dns_v4 = NetworkPolicy::from_stun_uris(
        ["stun:stun.example.org:3478"],
        TurnMode::Off,
        false,
        IpFamily::V4,
    )
    .unwrap();
    assert!(!dns_v4.host_candidates_only());
    assert!(!dns_v4.allows_address_family(Some("2001:db8::5")));
}

#[test]
fn turn_modes_and_relay_only_rules() {
    assert_eq!("off".parse::<TurnMode>().unwrap(), TurnMode::Off);
    assert_eq!("matrix".parse::<TurnMode>().unwrap(), TurnMode::Matrix);
    assert!("always".parse::<TurnMode>().is_err());

    assert!(matches!(
        NetworkPolicy::new(StunOption::Default, TurnMode::Off, true, IpFamily::Any),
        Err(PolicyError::RelayOnlyRequiresMatrixTurn)
    ));
    assert!(matches!(
        NetworkPolicy::new(
            StunOption::replacement(["stun:stun.example.org:3478"]),
            TurnMode::Matrix,
            true,
            IpFamily::Any,
        ),
        Err(PolicyError::RelayOnlyRejectsExplicitStun)
    ));

    let relay_only =
        NetworkPolicy::new(StunOption::Default, TurnMode::Matrix, true, IpFamily::Any).unwrap();
    assert!(relay_only.stun_servers().is_empty());
    assert!(relay_only.relay_only());
    assert!(!relay_only.allows_local_candidate(false, Some("192.0.2.5")));
    assert!(relay_only.allows_local_candidate(true, Some("192.0.2.5")));
}

#[test]
fn turn_uri_validation_and_no_tls_downgrade() {
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();

    let valid = policy
        .validate_turn_credentials(&turn_credentials(&[
            "turn:turn.example.org:3478?transport=udp",
            "turns:turn.example.org:5349?transport=tcp",
        ]))
        .unwrap();
    assert_eq!(
        valid.uris(),
        vec![
            "turn:turn.example.org:3478?transport=udp",
            "turns:turn.example.org:5349?transport=tcp"
        ]
    );
    assert!(valid.has_tls());
    let spec = valid.ice_server_spec();
    assert_eq!(spec.urls[1], "turns:turn.example.org:5349?transport=tcp");
    assert_eq!(spec.username, "turn-user");
    assert_eq!(spec.credential, "turn-secret");

    assert!(matches!(
        policy.validate_turn_credentials(&turn_credentials(&[
            "turns:turn.example.org:5349?transport=udp"
        ])),
        Err(PolicyError::TurnTlsDowngrade(_))
    ));
    assert!(matches!(
        policy.validate_turn_credentials(&turn_credentials(&[
            "turn:turn.example.org:3478?transport=tls"
        ])),
        Err(PolicyError::UnsupportedTurnTransport { .. })
    ));
    assert!(matches!(
        policy.validate_turn_credentials(&turn_credentials(&[
            "turn:user@turn.example.org:3478?transport=udp"
        ])),
        Err(PolicyError::TurnCredentialsNotAllowed(_))
    ));
    assert!(matches!(
        policy.validate_turn_credentials(&turn_credentials(&["http://turn.example.org:3478"])),
        Err(PolicyError::UnsupportedTurnScheme(_))
    ));

    let mut missing = turn_credentials(&["turn:turn.example.org:3478?transport=udp"]);
    missing.password.clear();
    assert!(matches!(
        policy.validate_turn_credentials(&missing),
        Err(PolicyError::TurnCredentialsMissing(_))
    ));

    let mut expired = turn_credentials(&["turn:turn.example.org:3478?transport=udp"]);
    expired.ttl = Duration::ZERO;
    assert!(matches!(
        policy.validate_turn_credentials(&expired),
        Err(PolicyError::TurnInvalidTtl)
    ));

    let v4_policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::V4).unwrap();
    assert!(matches!(
        v4_policy.validate_turn_credentials(&turn_credentials(&[
            "turn:[2001:db8::1]:3478?transport=udp"
        ])),
        Err(PolicyError::TurnFamilyUnsupported { .. })
    ));
}

#[test]
fn matrix_turn_off_never_calls_provider_or_adds_defaults() {
    let provider = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Ok(turn_credentials(&[
            "turns:turn.example.org:5349?transport=tcp",
        ])),
    });
    let policy = NetworkPolicy::from_stun_uris(
        ["stun:internal.example:3478"],
        TurnMode::Off,
        false,
        IpFamily::Any,
    )
    .unwrap();
    let resolved = policy.resolve_ice_servers(Some(provider.as_ref())).unwrap();
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    assert_eq!(resolved.servers.len(), 1);
    assert_eq!(resolved.servers[0].urls, vec!["stun:internal.example:3478"]);
    assert!(resolved.warnings.is_empty());
}

#[test]
fn matrix_turn_ordinary_failure_warns_and_keeps_direct_candidates() {
    let policy =
        NetworkPolicy::new(StunOption::Default, TurnMode::Matrix, false, IpFamily::Any).unwrap();

    let resolved = policy.resolve_ice_servers(None).unwrap();
    assert!(!resolved.uses_relay());
    assert_eq!(resolved.servers.len(), 1);
    assert_eq!(resolved.servers[0].urls, vec![DEFAULT_STUN_URI.to_owned()]);
    assert_eq!(resolved.warnings.len(), 1);

    let provider = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Err(TurnProviderError::new("expired credentials")),
    });
    let resolved = policy.resolve_ice_servers(Some(provider.as_ref())).unwrap();
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    assert!(!resolved.uses_relay());
    assert_eq!(resolved.servers.len(), 1);
    assert!(resolved.warnings[0].contains("expired credentials"));
}

#[test]
fn matrix_turn_success_adds_authenticated_relay_without_stun_downgrade() {
    let provider = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Ok(turn_credentials(&[
            "turns:turn.example.org:5349?transport=tcp",
        ])),
    });
    let policy = NetworkPolicy::from_stun_uris(
        ["stun:internal.example:3478"],
        TurnMode::Matrix,
        false,
        IpFamily::Any,
    )
    .unwrap();
    let resolved = policy.resolve_ice_servers(Some(provider.as_ref())).unwrap();
    assert!(resolved.uses_relay());
    assert!(resolved.warnings.is_empty());
    assert_eq!(resolved.servers.len(), 2);
    assert_eq!(resolved.servers[0].urls, vec!["stun:internal.example:3478"]);
    assert_eq!(
        resolved.servers[1].urls,
        vec!["turns:turn.example.org:5349?transport=tcp"]
    );
    assert_eq!(resolved.servers[1].username, "turn-user");
    assert_eq!(resolved.servers[1].credential, "turn-secret");
}

#[test]
fn relay_only_suppresses_stun_and_fails_closed() {
    let provider = Arc::new(CallbackTurnProvider::new(|| {
        Ok(turn_credentials(&[
            "turn:relay.example.org:3478?transport=udp",
        ]))
    }));
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, true, IpFamily::Any).unwrap();
    let resolved = policy.resolve_ice_servers(Some(provider.as_ref())).unwrap();
    assert!(resolved.uses_relay());
    assert_eq!(resolved.servers.len(), 1);
    assert_eq!(
        resolved.servers[0].urls,
        vec!["turn:relay.example.org:3478?transport=udp"]
    );
    assert!(
        !resolved.servers[0]
            .urls
            .iter()
            .any(|u| u.starts_with("stun:"))
    );

    assert!(policy.resolve_ice_servers(None).is_err());

    let failing = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Err(TurnProviderError::new("no relay")),
    });
    assert!(policy.resolve_ice_servers(Some(failing.as_ref())).is_err());

    let invalid = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Ok(turn_credentials(&[
            "turns:relay.example.org:5349?transport=udp",
        ])),
    });
    assert!(policy.resolve_ice_servers(Some(invalid.as_ref())).is_err());
}

#[test]
fn local_stun_policy_is_preserved_when_matrix_turn_refresh_fails() {
    let policy = NetworkPolicy::from_stun_uris(
        ["stun:stun.internal.example:3478"],
        TurnMode::Matrix,
        false,
        IpFamily::Any,
    )
    .unwrap();
    let failing = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Err(TurnProviderError::new("expired credentials")),
    });
    let resolved = policy.resolve_ice_servers(Some(failing.as_ref())).unwrap();
    assert_eq!(resolved.servers.len(), 1);
    assert_eq!(
        resolved.servers[0].urls,
        vec!["stun:stun.internal.example:3478".to_owned()]
    );
    assert!(!resolved.uses_relay());
    assert_eq!(resolved.warnings.len(), 1);

    let working = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Ok(turn_credentials(&[
            "turns:turn.example.org:5349?transport=tcp",
        ])),
    });
    let resolved = policy.resolve_ice_servers(Some(working.as_ref())).unwrap();
    assert_eq!(resolved.servers.len(), 2);
    assert_eq!(
        resolved.servers[0].urls,
        vec!["stun:stun.internal.example:3478".to_owned()]
    );
    assert!(resolved.uses_relay());
}

#[test]
fn credentials_debug_is_redacted() {
    let creds = turn_credentials(&["turn:turn.example.org:3478?transport=udp"]);
    let text = format!("{creds:?}");
    assert!(text.contains("redacted"));
    assert!(!text.contains("turn-secret"));
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    let validated = policy.validate_turn_credentials(&creds).unwrap();
    let spec = validated.ice_server_spec();
    let text = format!("{validated:?} {spec:?}");
    assert!(text.contains("redacted"));
    assert!(!text.contains("turn-secret"));
}

#[test]
fn disclosure_lists_configured_hosts_and_metadata_exposure() {
    let default = NetworkPolicy::default().disclosure();
    assert_eq!(default.stun_servers(), [DEFAULT_STUN_URI.to_owned()]);
    assert_eq!(default.turn_mode(), TurnMode::Off);
    assert!(!default.relay_only());
    assert!(default.requires_confirmation());
    let metadata = default.observed_metadata().join("\n");
    assert!(metadata.contains("public source IP address"), "{metadata}");
    assert!(metadata.contains("source UDP port"), "{metadata}");
    assert!(metadata.contains("request timing"), "{metadata}");
    assert!(
        metadata.contains("server-reflexive candidates"),
        "{metadata}"
    );
    assert!(!metadata.contains("TURN provider"), "{metadata}");

    let custom = NetworkPolicy::from_stun_uris(
        ["stun:stun.example.org:3478", "stun:[fd00::10]:3478"],
        TurnMode::Matrix,
        true,
        IpFamily::V4,
    );
    assert!(custom.is_err(), "relay-only with explicit stun rejected");
    let custom = NetworkPolicy::from_stun_uris(
        ["stun:stun.example.org:3478", "stun:192.0.2.10:3478"],
        TurnMode::Matrix,
        false,
        IpFamily::Any,
    )
    .unwrap()
    .disclosure();
    assert_eq!(
        custom.stun_servers(),
        [
            "stun:stun.example.org:3478".to_owned(),
            "stun:192.0.2.10:3478".to_owned()
        ]
    );
    assert_eq!(custom.turn_mode(), TurnMode::Matrix);
    assert!(custom.requires_confirmation());
    let metadata = custom.observed_metadata().join("\n");
    assert!(
        metadata.contains("Matrix TURN relay candidates"),
        "{metadata}"
    );
    assert!(
        metadata.contains("relayed traffic volume and endpoints"),
        "{metadata}"
    );
    assert!(
        metadata.contains("GET /_matrix/client/v3/voip/turnServer"),
        "{metadata}"
    );
    assert!(!metadata.contains("stun.cloudflare.com"), "{metadata}");

    let host_only =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::Any).unwrap();
    let host_only = host_only.disclosure();
    assert!(host_only.stun_servers().is_empty());
    assert!(!host_only.requires_confirmation());
    let metadata = host_only.observed_metadata().join("\n");
    assert!(metadata.contains("Local host candidates"), "{metadata}");
    assert!(!metadata.contains("configured STUN service"), "{metadata}");
    assert!(!metadata.contains("Matrix TURN relay"), "{metadata}");

    let relay_only =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, true, IpFamily::Any).unwrap();
    let relay_only = relay_only.disclosure();
    assert!(relay_only.stun_servers().is_empty());
    assert!(relay_only.relay_only());
    assert_eq!(relay_only.turn_mode(), TurnMode::Matrix);
    assert!(relay_only.requires_confirmation());
}

#[test]
fn local_candidate_event_exposes_observed_ip_port_and_protocol() {
    let event = mxcat_rtc::LocalCandidateEvent {
        generation: mxcat_rtc::Generation::new(1),
        candidate: mxcat_rtc::CandidateInit {
            candidate: "candidate:1 1 udp 2122260223 192.0.2.44 40000 typ srflx".to_owned(),
            ..mxcat_rtc::CandidateInit::default()
        },
        candidate_type: mxcat_rtc::CandidateKind::ServerReflexive,
        address: None,
        port: None,
        protocol: None,
        relay_protocol: None,
        url: None,
    };
    assert_eq!(event.observed_address().as_deref(), Some("192.0.2.44"));
    assert_eq!(event.observed_port(), Some(40000));
    assert_eq!(event.observed_protocol().as_deref(), Some("udp"));

    let explicit = mxcat_rtc::LocalCandidateEvent {
        address: Some("198.51.100.7".to_owned()),
        port: Some(5349),
        protocol: Some("TCP".to_owned()),
        ..event
    };
    assert_eq!(explicit.observed_address().as_deref(), Some("198.51.100.7"));
    assert_eq!(explicit.observed_port(), Some(5349));
    assert_eq!(explicit.observed_protocol().as_deref(), Some("TCP"));
}
