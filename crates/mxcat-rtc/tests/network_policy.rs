// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mxcat_rtc::{
    AdapterConfig, CallbackTurnProvider, CandidateKind, DEFAULT_STUN_URI, Generation, IceHost,
    IpFamily, IpSubnet, LOCAL_POLICY_UNSUPPORTED, LOCAL_POLICY_VIOLATION, LocalPolicyViolation,
    LocalRtcPolicy, MAX_FINGERPRINT_VERIFY_TIMEOUT, NetworkPolicy, PolicyError, RtcError,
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
fn ipv4_mapped_ipv6_literals_normalize_for_stun_turn_and_remote_candidates() {
    let mapped = "::ffff:203.0.113.5";
    let v4 = NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::V4).unwrap();
    let v6 = NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::V6).unwrap();
    assert!(v4.allows_address_family(Some(mapped)));
    assert!(!v6.allows_address_family(Some(mapped)));
    assert!(v4.allows_remote_candidate_kind(CandidateKind::Host, Some(mapped)));
    assert!(
        v6.check_remote_candidate(CandidateKind::Host, Some(mapped))
            .is_err()
    );

    let mapped_stun = StunServer::parse("stun:[::ffff:203.0.113.5]:3478").unwrap();
    assert_eq!(
        mapped_stun.host(),
        &IceHost::V4("203.0.113.5".parse().unwrap())
    );
    assert!(mapped_stun.host().matches_family(IpFamily::V4));
    assert!(!mapped_stun.host().matches_family(IpFamily::V6));
    assert!(matches!(
        NetworkPolicy::from_stun_uris(
            ["stun:[::ffff:203.0.113.5]:3478"],
            TurnMode::Off,
            false,
            IpFamily::V6,
        ),
        Err(PolicyError::StunFamilyUnsupported { .. })
    ));
    assert!(
        NetworkPolicy::from_stun_uris(
            ["stun:[::ffff:203.0.113.5]:3478"],
            TurnMode::Off,
            false,
            IpFamily::V4,
        )
        .is_ok()
    );

    let turn_policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::V6).unwrap();
    assert!(matches!(
        turn_policy.validate_turn_credentials(&turn_credentials(&[
            "turn:[::ffff:203.0.113.5]:3478?transport=udp"
        ])),
        Err(PolicyError::TurnFamilyUnsupported { .. })
    ));
    let turn_policy_v4 =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::V4).unwrap();
    let validated = turn_policy_v4
        .validate_turn_credentials(&turn_credentials(&[
            "turn:[::ffff:203.0.113.5]:3478?transport=udp",
        ]))
        .expect("mapped TURN literal is normalized to IPv4");
    assert!(!validated.has_tls());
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
            "TURN:turn.example.org:3478?TRANSPORT=UDP",
        ]))
        .unwrap();
    assert_eq!(
        valid.uris(),
        vec![
            "turn:turn.example.org:3478?transport=udp",
            "TURN:turn.example.org:3478?TRANSPORT=UDP"
        ]
    );
    assert!(!valid.has_tls());
    let spec = valid.ice_server_spec();
    // The RTC stack parser is case-sensitive for the transport query; the
    // adapter must canonicalize accepted mixed-case URIs.
    assert_eq!(spec.urls[0], "turn:turn.example.org:3478?transport=udp");
    assert_eq!(spec.urls[1], "turn:turn.example.org:3478?transport=udp");
    assert_eq!(spec.username, "turn-user");
    assert_eq!(spec.credential, "turn-secret");

    assert!(matches!(
        policy.validate_turn_credentials(&turn_credentials(&[
            "turns:turn.example.org:5349?transport=tcp"
        ])),
        Err(PolicyError::TurnTlsUnsupported(_))
    ));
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
            "turn:turn.example.org:3478?transport=udp",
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
            "turn:turn.example.org:3478?transport=udp",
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
        vec!["turn:turn.example.org:3478?transport=udp"]
    );
    assert_eq!(resolved.servers[1].username, "turn-user");
    assert_eq!(resolved.servers[1].credential, "turn-secret");
}

#[test]
fn matrix_turn_rejects_tls_uri_with_explicit_policy_error_and_warns_in_ordinary_mode() {
    let policy = NetworkPolicy::from_stun_uris(
        ["stun:internal.example:3478"],
        TurnMode::Matrix,
        false,
        IpFamily::Any,
    )
    .unwrap();
    let provider = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Ok(turn_credentials(&[
            "turns:turn.example.org:5349?transport=tcp",
        ])),
    });
    let resolved = policy.resolve_ice_servers(Some(provider.as_ref())).unwrap();
    assert!(!resolved.uses_relay());
    assert_eq!(resolved.servers.len(), 1);
    assert_eq!(resolved.servers[0].urls, vec!["stun:internal.example:3478"]);
    assert_eq!(resolved.warnings.len(), 1);
    assert!(
        resolved.warnings[0].contains("turns:")
            && resolved.warnings[0].contains("does not support"),
        "{}",
        resolved.warnings[0]
    );

    let relay_only =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, true, IpFamily::Any).unwrap();
    assert!(matches!(
        relay_only.resolve_ice_servers(Some(provider.as_ref())),
        Err(PolicyError::TurnTlsUnsupported(_))
    ));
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
            "turns:relay.example.org:5349?transport=tcp",
        ])),
    });
    assert!(matches!(
        policy.resolve_ice_servers(Some(invalid.as_ref())),
        Err(PolicyError::TurnTlsUnsupported(_))
    ));
    let downgraded = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Ok(turn_credentials(&[
            "turns:relay.example.org:5349?transport=udp",
        ])),
    });
    assert!(matches!(
        policy.resolve_ice_servers(Some(downgraded.as_ref())),
        Err(PolicyError::TurnTlsDowngrade(_))
    ));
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
            "turn:turn.example.org:3478?transport=udp",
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
    let creds = TurnCredentials::new(
        ["turn:uri-user:uri-pass@turn.example.org:3478?transport=udp"],
        "turn-user",
        "turn-secret",
        Duration::from_secs(600),
    );
    let text = format!("{creds:?}");
    assert!(text.contains("redacted"));
    assert!(!text.contains("turn-user"));
    assert!(!text.contains("turn-secret"));
    assert!(!text.contains("uri-user"));
    assert!(!text.contains("uri-pass"));
    assert!(text.contains("turn:<redacted>@turn.example.org"));
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    let error = policy
        .validate_turn_credentials(&creds)
        .expect_err("URI userinfo must be rejected");
    assert!(matches!(error, PolicyError::TurnCredentialsNotAllowed(_)));
    let error_text = format!("{error} {error:?}");
    assert!(!error_text.contains("uri-user"));
    assert!(!error_text.contains("uri-pass"));
    assert!(!error_text.contains("turn-secret"));
    assert!(error_text.contains("<redacted>@turn.example.org"));

    let valid = turn_credentials(&["turn:turn.example.org:3478?transport=udp"]);
    let validated = policy.validate_turn_credentials(&valid).unwrap();
    let spec = validated.ice_server_spec();
    let text = format!("{validated:?} {spec:?}");
    assert!(text.contains("redacted"));
    assert!(!text.contains("turn-user"));
    assert!(!text.contains("turn-secret"));

    let stun_error = NetworkPolicy::new(
        StunOption::replacement(["stun:stun-user:stun-pass@stun.example.org:3478"]),
        TurnMode::Off,
        false,
        IpFamily::Any,
    )
    .expect_err("STUN userinfo must be rejected");
    let stun_text = format!("{stun_error} {stun_error:?}");
    assert!(!stun_text.contains("stun-user"));
    assert!(!stun_text.contains("stun-pass"));
    assert!(stun_text.contains("<redacted>@stun.example.org"));

    // Unsupported schemes and non-ASCII failures happen before the '@' credential
    // check; Display and Debug must still redact URI userinfo.
    for uri in [
        "https://uri-user:uri-pass@turn.example.org:3478",
        "turn:üser:üpass@turn.example.org:3478",
        "TURN:üser:üpass@turn.example.org:3478?transport=UDP",
    ] {
        let error = policy
            .validate_turn_credentials(&turn_credentials(&[uri]))
            .expect_err("URI must be rejected");
        let text = format!("{error} {error:?}");
        assert!(!text.contains("uri-user"), "{uri}: {text}");
        assert!(!text.contains("uri-pass"), "{uri}: {text}");
        assert!(!text.contains("üser"), "{uri}: {text}");
        assert!(!text.contains("üpass"), "{uri}: {text}");
        assert!(
            text.contains("<redacted>@turn.example.org"),
            "{uri}: {text}"
        );
    }
    for uri in [
        "https://stun-user:stun-pass@stun.example.org:3478",
        "stun:üser:üpass@stun.example.org:3478",
    ] {
        let error = NetworkPolicy::new(
            StunOption::replacement([uri]),
            TurnMode::Off,
            false,
            IpFamily::Any,
        )
        .expect_err("STUN URI must be rejected");
        let text = format!("{error} {error:?}");
        assert!(!text.contains("stun-user"), "{uri}: {text}");
        assert!(!text.contains("stun-pass"), "{uri}: {text}");
        assert!(!text.contains("üser"), "{uri}: {text}");
        assert!(!text.contains("üpass"), "{uri}: {text}");
        assert!(
            text.contains("<redacted>@stun.example.org"),
            "{uri}: {text}"
        );
    }

    let resolved_provider = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Ok(turn_credentials(&[
            "turn:turn.example.org:3478?transport=udp",
        ])),
    });
    let resolved = policy
        .resolve_ice_servers(Some(resolved_provider.as_ref()))
        .unwrap();
    let resolved_debug = format!("{resolved:?}");
    assert!(!resolved_debug.contains("turn-user"), "{resolved_debug}");
    assert!(!resolved_debug.contains("turn-secret"), "{resolved_debug}");

    let failing_provider = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Err(TurnProviderError::new(
            "relay failed for turn:uri-user:uri-pass@turn.example.org:3478?transport=udp",
        )),
    });
    let resolved = policy
        .resolve_ice_servers(Some(failing_provider.as_ref()))
        .unwrap();
    let warning_text = format!("{:?} {:?}", resolved.warnings, resolved);
    assert!(!warning_text.contains("uri-user"), "{warning_text}");
    assert!(!warning_text.contains("uri-pass"), "{warning_text}");
    assert!(
        warning_text.contains("<redacted>@turn.example.org"),
        "{warning_text}"
    );
}

#[test]
fn uri_redaction_covers_userinfo_sub_delims_in_turn_stun_and_provider_warnings() {
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    let turn_cases = [
        (
            "turn:turn-user;part:turn-pass,part@turn.example.org:3478?transport=udp",
            "turn-user;part",
            "turn-pass,part",
        ),
        (
            "turn:turn-user)part:turn-pass]part@turn.example.org:3478?transport=udp",
            "turn-user)part",
            "turn-pass]part",
        ),
        (
            "TURN:turn-user'part:turn-pass}part@turn.example.org:3478?TRANSPORT=UDP",
            "turn-user'part",
            "turn-pass}part",
        ),
    ];
    for (uri, user, pass) in turn_cases {
        let creds =
            TurnCredentials::new([uri], "turn-user", "turn-secret", Duration::from_secs(60));
        let debug = format!("{creds:?}");
        assert!(!debug.contains(user), "{uri}: {debug}");
        assert!(!debug.contains(pass), "{uri}: {debug}");
        assert!(
            debug.contains("<redacted>@turn.example.org"),
            "{uri}: {debug}"
        );

        let error = policy
            .validate_turn_credentials(&creds)
            .expect_err("userinfo URI must be rejected");
        let text = format!("{error} {error:?}");
        assert!(!text.contains(user), "{uri}: {text}");
        assert!(!text.contains(pass), "{uri}: {text}");
        assert!(
            text.contains("<redacted>@turn.example.org"),
            "{uri}: {text}"
        );
        assert!(!text.contains("turn-secret"), "{uri}: {text}");
    }

    for (uri, user, pass) in [
        (
            "stun:stun-user;part:stun-pass,part@stun.example.org:3478",
            "stun-user;part",
            "stun-pass,part",
        ),
        (
            "stun:stun-user)part:stun-pass]part@stun.example.org:3478",
            "stun-user)part",
            "stun-pass]part",
        ),
        (
            "stun:stun-user'part:stun-pass}part@stun.example.org:3478",
            "stun-user'part",
            "stun-pass}part",
        ),
    ] {
        let error = NetworkPolicy::new(
            StunOption::replacement([uri]),
            TurnMode::Off,
            false,
            IpFamily::Any,
        )
        .expect_err("STUN userinfo must be rejected");
        let text = format!("{error} {error:?}");
        assert!(!text.contains(user), "{uri}: {text}");
        assert!(!text.contains(pass), "{uri}: {text}");
        assert!(
            text.contains("<redacted>@stun.example.org"),
            "{uri}: {text}"
        );
    }

    // Provider error strings flow into TurnProviderError and resolver warnings.
    let provider_error = TurnProviderError::new(
        "relay failed for turn:prov-user;part:prov,pass]part@turn.example.org:3478?transport=udp",
    );
    let direct = format!("{provider_error} {provider_error:?}");
    assert!(!direct.contains("prov-user"), "{direct}");
    assert!(!direct.contains("prov,pass"), "{direct}");
    assert!(direct.contains("<redacted>@turn.example.org"), "{direct}");

    let failing_provider = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Err(provider_error),
    });
    let resolved = policy
        .resolve_ice_servers(Some(failing_provider.as_ref()))
        .unwrap();
    let warning_text = format!("{:?} {:?}", resolved.warnings, resolved);
    assert!(!warning_text.contains("prov-user"), "{warning_text}");
    assert!(!warning_text.contains("prov,pass"), "{warning_text}");
    assert!(
        warning_text.contains("<redacted>@turn.example.org"),
        "{warning_text}"
    );
}

#[test]
fn uri_redaction_detects_scheme_after_underscore_prefix() {
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    let provider_error = TurnProviderError::new(
        "relay failed for prefix_turn:under_user:under_pass@turn.example.org:3478?transport=udp",
    );
    let direct = format!("{provider_error} {provider_error:?}");
    assert!(!direct.contains("under_user"), "{direct}");
    assert!(!direct.contains("under_pass"), "{direct}");
    assert!(
        direct.contains("prefix_turn:<redacted>@turn.example.org"),
        "{direct}"
    );

    let failing_provider = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Err(provider_error),
    });
    let resolved = policy
        .resolve_ice_servers(Some(failing_provider.as_ref()))
        .unwrap();
    let warning_text = format!("{:?} {:?}", resolved.warnings, resolved);
    assert!(!warning_text.contains("under_user"), "{warning_text}");
    assert!(!warning_text.contains("under_pass"), "{warning_text}");
    assert!(
        warning_text.contains("prefix_turn:<redacted>@turn.example.org"),
        "{warning_text}"
    );

    // Userinfo without a password has only the scheme colon; the scheme still
    // starts immediately after the underscore prefix.
    let userinfo_only = TurnProviderError::new("prefix_turn:under_user@turn.example.org:3478");
    let text = format!("{userinfo_only}");
    assert!(!text.contains("under_user"), "{text}");
    assert!(
        text.contains("prefix_turn:<redacted>@turn.example.org"),
        "{text}"
    );

    let creds = TurnCredentials::new(
        ["prefix_turn:under_user:under_pass@turn.example.org:3478"],
        "turn-user",
        "turn-secret",
        Duration::from_secs(60),
    );
    let debug = format!("{creds:?}");
    assert!(!debug.contains("under_user"), "{debug}");
    assert!(!debug.contains("under_pass"), "{debug}");
    assert!(
        debug.contains("prefix_turn:<redacted>@turn.example.org"),
        "{debug}"
    );
}

#[test]
fn uri_redaction_detects_scheme_after_non_alpha_token_prefix() {
    let exact = TurnProviderError::new("1turn:user:pass@host:3478");
    let text = format!("{exact} {exact:?}");
    assert!(!text.contains("user:pass"), "{text}");
    assert!(!text.contains("pass@host"), "{text}");
    assert!(text.contains("1turn:<redacted>@host:3478"), "{text}");

    let prefixed =
        TurnProviderError::new("relay failed for 1turn:user:pass@host:3478?transport=udp");
    let text = format!("{prefixed} {prefixed:?}");
    assert!(!text.contains("user:pass"), "{text}");
    assert!(!text.contains("pass@host"), "{text}");
    assert!(
        text.contains("relay failed for 1turn:<redacted>@host:3478?transport=udp"),
        "{text}"
    );

    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    let creds = TurnCredentials::new(
        ["1turn:user:pass@host:3478"],
        "turn-user",
        "turn-secret",
        Duration::from_secs(60),
    );
    let debug = format!("{creds:?}");
    assert!(!debug.contains("user:pass"), "{debug}");
    assert!(!debug.contains("pass@host"), "{debug}");
    assert!(debug.contains("1turn:<redacted>@host:3478"), "{debug}");

    let error = policy
        .validate_turn_credentials(&creds)
        .expect_err("malformed credential URI must be rejected");
    let text = format!("{error} {error:?}");
    assert!(!text.contains("user:pass"), "{text}");
    assert!(!text.contains("pass@host"), "{text}");
    assert!(text.contains("1turn:<redacted>@host:3478"), "{text}");
}

#[test]
fn long_non_scheme_token_redaction_is_linear_and_unchanged() {
    let long = format!("1{}", "a".repeat(100_000));
    let error = TurnProviderError::new(long.clone());
    assert_eq!(error.message, long);
}

#[test]
fn stun_uri_scheme_is_case_insensitive_and_canonicalized_lowercase() {
    for uri in [
        "STUN:stun.example.org:3478",
        "StUn:stun.example.org:3478",
        "sTuN:stun.example.org:3478",
    ] {
        let server = StunServer::parse(uri).unwrap();
        assert_eq!(server.uri(), "stun:stun.example.org:3478");
        assert_eq!(server.port(), 3478);
        assert!(matches!(server.host(), IceHost::Dns(host) if host == "stun.example.org"));
    }

    let mixed_case_host = StunServer::parse("STUN:Stun.Example.ORG:3478").unwrap();
    assert_eq!(mixed_case_host.uri(), "stun:stun.example.org:3478");
    let policy = NetworkPolicy::new(
        StunOption::replacement(["STUN:Stun.Example.ORG:3478"]),
        TurnMode::Off,
        false,
        IpFamily::Any,
    )
    .unwrap();
    assert_eq!(policy.stun_uris(), vec!["stun:stun.example.org:3478"]);
    let resolved = policy.resolve_ice_servers(None).unwrap();
    assert_eq!(
        resolved.servers[0].urls,
        vec!["stun:stun.example.org:3478".to_owned()]
    );

    assert!(matches!(
        StunServer::parse("STUNS:stun.example.org:3478"),
        Err(PolicyError::UnsupportedStunScheme(_))
    ));
}

#[test]
fn uri_redaction_fails_closed_when_delimiters_precede_at() {
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    let turn_cases = [
        "turn:turn-user/turn-pass@turn.example.org:3478?transport=udp",
        "turn:turn-user?turn-pass@turn.example.org:3478?transport=udp",
        "turn:turn-user#turn-pass@turn.example.org:3478?transport=udp",
        "turn:turn-user\"turn-pass@turn.example.org:3478?transport=udp",
        "turn:turn-user\"\"turn-pass@turn.example.org:3478?transport=udp",
        "turn:turn-user turn-pass@turn.example.org:3478?transport=udp",
        "turn:turn-user:turn-pass,part@turn.example.org:3478?transport=udp",
        "turn:turn-user:turn-pass;part@turn.example.org:3478?transport=udp",
        "turn:turn-user/turn-pass@turn-tail@turn.example.org:3478?transport=udp",
    ];
    for uri in turn_cases {
        for secret in ["turn-user", "turn-pass", "turn-tail"] {
            let creds =
                TurnCredentials::new([uri], "turn-user", "turn-secret", Duration::from_secs(60));
            let debug = format!("{creds:?}");
            assert!(!debug.contains(secret), "{uri}: {debug}");
            assert!(
                debug.contains("<redacted>@turn.example.org"),
                "{uri}: {debug}"
            );

            let error = policy
                .validate_turn_credentials(&creds)
                .expect_err("malformed credential URI must be rejected");
            let text = format!("{error} {error:?}");
            assert!(!text.contains(secret), "{uri}: {text}");
            assert!(!text.contains("turn-secret"), "{uri}: {text}");
            assert!(
                text.contains("<redacted>@turn.example.org"),
                "{uri}: {text}"
            );
        }
    }

    let stun_cases = [
        "stun:stun-user/stun-pass@stun.example.org:3478",
        "stun:stun-user?stun-pass@stun.example.org:3478",
        "stun:stun-user#stun-pass@stun.example.org:3478",
        "stun:stun-user\"stun-pass@stun.example.org:3478",
        "stun:stun-user\"\"stun-pass@stun.example.org:3478",
        "stun:stun-user stun-pass@stun.example.org:3478",
        "stun:stun-user:stun-pass,part@stun.example.org:3478",
        "stun:stun-user:stun-pass;part@stun.example.org:3478",
        "stun:stun-user/stun-pass@stun-tail@stun.example.org:3478",
    ];
    for uri in stun_cases {
        let error = NetworkPolicy::new(
            StunOption::replacement([uri]),
            TurnMode::Off,
            false,
            IpFamily::Any,
        )
        .expect_err("malformed STUN URI must be rejected");
        let text = format!("{error} {error:?}");
        for secret in ["stun-user", "stun-pass", "stun-tail"] {
            assert!(!text.contains(secret), "{uri}: {text}");
        }
        assert!(
            text.contains("<redacted>@stun.example.org"),
            "{uri}: {text}"
        );
    }

    let provider_cases = [
        "relay failed for turn:prov-user/prov-pass@turn.example.org:3478?transport=udp",
        "relay failed for turn:prov-user?prov-pass@turn.example.org:3478?transport=udp",
        "relay failed for turn:prov-user#prov-pass@turn.example.org:3478?transport=udp",
        "relay failed for turn:prov-user\"prov-pass@turn.example.org:3478?transport=udp",
        "relay failed for turn:prov-user\"\"prov-pass@turn.example.org:3478?transport=udp",
        "relay failed for turn:prov-user prov-pass@turn.example.org:3478?transport=udp",
        "relay failed for turn:prov-user:prov-pass,part@turn.example.org:3478?transport=udp",
        "relay failed for turn:prov-user:prov-pass;part@turn.example.org:3478?transport=udp",
    ];
    for message in provider_cases {
        let provider_error = TurnProviderError::new(message);
        let direct = format!("{provider_error} {provider_error:?}");
        for secret in ["prov-user", "prov-pass"] {
            assert!(!direct.contains(secret), "{message}: {direct}");
        }
        assert!(
            direct.contains("<redacted>@turn.example.org"),
            "{message}: {direct}"
        );

        let failing_provider = Arc::new(CountingProvider {
            calls: AtomicUsize::new(0),
            result: Err(provider_error),
        });
        let resolved = policy
            .resolve_ice_servers(Some(failing_provider.as_ref()))
            .unwrap();
        let warning_text = format!("{:?} {:?}", resolved.warnings, resolved);
        for secret in ["prov-user", "prov-pass"] {
            assert!(!warning_text.contains(secret), "{message}: {warning_text}");
        }
        assert!(
            warning_text.contains("<redacted>@turn.example.org"),
            "{message}: {warning_text}"
        );
    }
}

#[test]
fn uri_redaction_handles_incomplete_and_portless_credential_continuations() {
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    let turn_cases = [
        (
            "turn:user:pass @host:3478",
            "turn:<redacted>@host:3478",
            &["user:pass", "pass @"][..],
        ),
        (
            "turn:user:pa ss@host:3478",
            "turn:<redacted>@host:3478",
            &["user:pa", "pa ss"][..],
        ),
        (
            "turn:user pass@host",
            "turn:<redacted>@host",
            &["user pass", "pass@host"][..],
        ),
        (
            "turn:user foo:bar@host:3478",
            "turn:<redacted>@host:3478",
            &["user foo", "foo:bar"][..],
        ),
        (
            "turn:user:1234,pass@host",
            "turn:<redacted>@host",
            &["user:1234", "1234,pass", "pass@host"][..],
        ),
    ];
    for (uri, expected, secrets) in turn_cases {
        let provider_error = TurnProviderError::new(format!("relay failed for {uri}"));
        let message = provider_error.to_string();
        assert_eq!(
            message,
            format!("relay failed for {expected}"),
            "{uri}: {message}"
        );
        let debug = format!("{provider_error:?}");
        for secret in secrets {
            assert!(!message.contains(secret), "{uri}: {message}");
            assert!(!debug.contains(secret), "{uri}: {debug}");
        }

        let creds =
            TurnCredentials::new([uri], "turn-user", "turn-secret", Duration::from_secs(60));
        let creds_debug = format!("{creds:?}");
        assert!(creds_debug.contains(expected), "{uri}: {creds_debug}");
        for secret in secrets {
            assert!(!creds_debug.contains(secret), "{uri}: {creds_debug}");
        }
        assert!(!creds_debug.contains("turn-user"), "{uri}: {creds_debug}");
        assert!(!creds_debug.contains("turn-secret"), "{uri}: {creds_debug}");

        let error = policy
            .validate_turn_credentials(&creds)
            .expect_err("malformed credential URI must be rejected");
        let text = format!("{error} {error:?}");
        assert!(text.contains(expected), "{uri}: {text}");
        for secret in secrets {
            assert!(!text.contains(secret), "{uri}: {text}");
        }
        assert!(!text.contains("turn-secret"), "{uri}: {text}");
    }

    let stun_cases = [
        (
            "stun:stun-user:stun-pass @stun.example.org:3478",
            "stun:<redacted>@stun.example.org:3478",
            &["stun-user", "stun-pass"][..],
        ),
        (
            "stun:stun-user:pa ss@stun.example.org:3478",
            "stun:<redacted>@stun.example.org:3478",
            &["stun-user", "pa ss"][..],
        ),
        (
            "stun:stun-user pass@stun",
            "stun:<redacted>@stun",
            &["stun-user", "pass@stun"][..],
        ),
        (
            "stun:stun-user foo:bar@stun.example.org:3478",
            "stun:<redacted>@stun.example.org:3478",
            &["stun-user", "foo:bar"][..],
        ),
        (
            "stun:stun-user:1234,pass@stun",
            "stun:<redacted>@stun",
            &["stun-user", "1234,pass", "pass@stun"][..],
        ),
    ];
    for (uri, expected, secrets) in stun_cases {
        let error = NetworkPolicy::new(
            StunOption::replacement([uri]),
            TurnMode::Off,
            false,
            IpFamily::Any,
        )
        .expect_err("malformed STUN URI must be rejected");
        let text = format!("{error} {error:?}");
        assert!(text.contains(expected), "{uri}: {text}");
        for secret in secrets {
            assert!(!text.contains(secret), "{uri}: {text}");
        }
    }
}

#[test]
fn uri_redaction_bounds_lookahead_to_current_token() {
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    for message in [
        "relay failed for turn:turn.example.org:3478 contact email@host",
        "relay failed for turn:turn.example.org:3478?transport=udp contact email@host",
        "relay failed for turn:turn.example.org:3478/path contact email@host",
        "relay failed for turn:turn.example.org:3478/path \"email@host\"",
        "relay failed for turn:turn.example.org:3478?transport=udp,email@host",
        "relay failed for turn:turn.example.org:3478; contact email@host",
    ] {
        let provider_error = TurnProviderError::new(message);
        assert_eq!(provider_error.to_string(), message);
        let debug = format!("{provider_error:?}");
        assert!(
            debug.contains("turn.example.org:3478"),
            "{message}: {debug}"
        );
        assert!(debug.contains("email@host"), "{message}: {debug}");
    }

    // A comma-joined token containing `@` can be a credential continuation
    // with a portless host, so redaction fails closed instead of treating it as
    // an unrelated email token.
    let provider_error =
        TurnProviderError::new("relay failed for turn:turn.example.org:3478,email@host");
    assert_eq!(
        provider_error.to_string(),
        "relay failed for turn:<redacted>@host"
    );
    let debug = format!("{provider_error:?}");
    assert!(!debug.contains("email@host"), "{debug}");
    assert!(debug.contains("turn:<redacted>@host"), "{debug}");

    let failing_provider = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        result: Err(TurnProviderError::new(
            "relay failed for turn:turn.example.org:3478 contact email@host",
        )),
    });
    let resolved = policy
        .resolve_ice_servers(Some(failing_provider.as_ref()))
        .unwrap();
    let warning_text = format!("{:?} {:?}", resolved.warnings, resolved);
    assert!(
        warning_text.contains("turn:turn.example.org:3478 contact email@host"),
        "{warning_text}"
    );

    for (message, expected_prefix) in [
        (
            "relay failed for turn:turn.example.org:3478 and turn:user:pass@relay.example.org:3478?transport=udp",
            "relay failed for turn:turn.example.org:3478 and turn:<redacted>@relay.example.org:3478",
        ),
        (
            "relay failed for turn:turn.example.org:3478,turn:user:pass@relay.example.org:3478?transport=udp",
            "relay failed for turn:turn.example.org:3478,turn:<redacted>@relay.example.org:3478",
        ),
        (
            "relay failed for turn:turn.example.org:3478?transport=udp,turn:user:pass@relay.example.org:3478?transport=udp",
            "relay failed for turn:turn.example.org:3478?transport=udp,turn:<redacted>@relay.example.org:3478",
        ),
    ] {
        let provider_error = TurnProviderError::new(message);
        let text = provider_error.to_string();
        assert!(text.contains(expected_prefix), "{message}: {text}");
        assert!(!text.contains("user:pass"), "{message}: {text}");
        assert!(!text.contains("turn:user"), "{message}: {text}");
        let debug = format!("{provider_error:?}");
        assert!(!debug.contains("user:pass"), "{message}: {debug}");
        assert!(!debug.contains("turn:user"), "{message}: {debug}");
    }
}

#[test]
fn uri_redaction_preserves_path_and_query_text_after_userinfo() {
    for (message, expected) in [
        (
            "relay failed for turn:user:pass@host:3478?transport=udp&user=email@host",
            "relay failed for turn:<redacted>@host:3478?transport=udp&user=email@host",
        ),
        (
            "relay failed for turn:user:pass@host:3478/path/email@host",
            "relay failed for turn:<redacted>@host:3478/path/email@host",
        ),
        (
            "relay failed for turn:user/pass@host:3478?transport=udp&user=email@host",
            "relay failed for turn:<redacted>@host:3478?transport=udp&user=email@host",
        ),
        (
            "relay failed for turn:user/pass@host:3478/path/email@host",
            "relay failed for turn:<redacted>@host:3478/path/email@host",
        ),
    ] {
        let provider_error = TurnProviderError::new(message);
        assert_eq!(provider_error.to_string(), expected);
        let debug = format!("{provider_error:?}");
        assert!(!debug.contains("user:pass"), "{message}: {debug}");
        assert!(!debug.contains("user/pass"), "{message}: {debug}");
        assert!(debug.contains("email@host"), "{message}: {debug}");
        assert!(
            debug.contains("/path/email@host") || debug.contains("&user=email@host"),
            "{message}: {debug}"
        );
    }
}

#[test]
fn uri_redaction_fails_closed_for_numeric_password_and_delimiter_runs() {
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any).unwrap();
    let cases = [
        (
            "turn:alice:1234 @host:3478",
            "turn:<redacted>@host:3478",
            &["alice", "1234", "alice:1234"][..],
        ),
        (
            "turn:alice/s3cr3t,more@host:3478",
            "turn:<redacted>@host:3478",
            &["alice", "s3cr3t", "more", "alice/s3cr3t"][..],
        ),
        (
            "turn:alice\"x\"s3cr3t@host:3478",
            "turn:<redacted>@host:3478",
            &["alice", "s3cr3t"][..],
        ),
        (
            "turn:alice/s3cr3t @host:3478",
            "turn:<redacted>@host:3478",
            &["alice", "s3cr3t", "alice/s3cr3t"][..],
        ),
        (
            "turn:alice:1234/s3cr3t @host:3478",
            "turn:<redacted>@host:3478",
            &["alice", "s3cr3t", "1234"][..],
        ),
        (
            "turn:alice/s3cr3t\t@host:3478",
            "turn:<redacted>@host:3478",
            &["alice", "s3cr3t", "alice/s3cr3t"][..],
        ),
        (
            "turn:alice\"x\"s3cr3t\n@host:3478",
            "turn:<redacted>@host:3478",
            &["alice", "s3cr3t"][..],
        ),
    ];
    for (uri, expected, secrets) in cases {
        let provider_error = TurnProviderError::new(format!("relay failed for {uri}"));
        let message = provider_error.to_string();
        assert_eq!(
            message,
            format!("relay failed for {expected}"),
            "{uri}: {message}"
        );
        let debug = format!("{provider_error:?}");
        assert!(message.contains("<redacted>@host"), "{uri}: {message}");
        assert!(debug.contains("<redacted>@host"), "{uri}: {debug}");
        for secret in secrets {
            assert!(!message.contains(secret), "{uri}: {message}");
            assert!(!debug.contains(secret), "{uri}: {debug}");
        }

        let creds =
            TurnCredentials::new([uri], "turn-user", "turn-secret", Duration::from_secs(60));
        let creds_debug = format!("{creds:?}");
        assert!(
            creds_debug.contains("<redacted>@host"),
            "{uri}: {creds_debug}"
        );
        for secret in secrets {
            assert!(!creds_debug.contains(secret), "{uri}: {creds_debug}");
        }

        let error = policy
            .validate_turn_credentials(&creds)
            .expect_err("malformed credential URI must be rejected");
        let text = format!("{error} {error:?}");
        assert!(text.contains("<redacted>@host"), "{uri}: {text}");
        for secret in secrets {
            assert!(!text.contains(secret), "{uri}: {text}");
        }
        assert!(!text.contains("turn-secret"), "{uri}: {text}");
    }

    let contact =
        TurnProviderError::new("relay failed for turn:turn.example.org:3478 contact email@host");
    assert_eq!(
        contact.to_string(),
        "relay failed for turn:turn.example.org:3478 contact email@host"
    );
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

fn private_local_rtc_policy() -> LocalRtcPolicy {
    LocalRtcPolicy::new(
        "10.77.0.1".parse().unwrap(),
        Some("sig0".to_owned()),
        [IpSubnet::parse("10.77.0.0/30").unwrap()],
        [IpSubnet::parse("10.77.0.0/30").unwrap()],
    )
    .expect("private local policy")
}

fn loopback_local_rtc_policy() -> LocalRtcPolicy {
    let subnet = IpSubnet::parse("127.0.0.0/8").unwrap();
    LocalRtcPolicy::loopback_for_tests(
        "127.0.0.1".parse().unwrap(),
        Some("lo".to_owned()),
        [IpSubnet::parse("127.0.0.1/32").unwrap()],
        [subnet],
    )
    .expect("loopback test policy")
}

#[test]
fn subnet_parsing_normalizes_private_and_rejects_public_or_broad_ranges() {
    let subnet = IpSubnet::parse("10.77.0.5/30").unwrap();
    assert_eq!(subnet.network().to_string(), "10.77.0.4");
    assert_eq!(subnet.prefix_len(), 30);
    assert_eq!(subnet.family(), IpFamily::V4);
    assert_eq!(subnet.to_string(), "10.77.0.4/30");
    assert!(subnet.contains("10.77.0.6".parse().unwrap()));
    assert!(!subnet.contains("10.77.0.8".parse().unwrap()));
    assert!(!subnet.contains("fd00::1".parse().unwrap()));

    let v6 = IpSubnet::parse("fd00:1::/64").unwrap();
    assert_eq!(v6.family(), IpFamily::V6);
    assert!(v6.contains("fd00:1::5".parse().unwrap()));
    assert!(!v6.contains("fc00:1::5".parse().unwrap()));

    assert!(IpSubnet::parse("127.0.0.1/32").is_ok());
    assert!(IpSubnet::parse("::1/128").is_ok());
    assert!(IpSubnet::parse("172.16.5.0/24").is_ok());
    assert!(IpSubnet::parse("192.168.1.0/24").is_ok());

    for bad in [
        "0.0.0.0/0",
        "10.0.0.0/7",
        "192.0.2.0/24",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "fe80::/64",
        "2001:db8::/32",
        "fd00::/6",
        "10.0.0.0",
        "10.0.0.0/33",
        "10.0.0.0/abc",
        "",
    ] {
        assert!(IpSubnet::parse(bad).is_err(), "{bad} must be rejected");
    }
}

#[test]
fn local_policy_requires_host_only_and_exposes_configuration() {
    let local = private_local_rtc_policy();
    assert_eq!(local.interface_ip().to_string(), "10.77.0.1");
    assert_eq!(local.interface_name(), Some("sig0"));
    assert_eq!(local.local_subnets().len(), 1);
    assert_eq!(local.remote_subnets().len(), 1);
    assert_eq!(local.interface_family(), IpFamily::V4);
    assert_eq!(local.allowed_local_family(), IpFamily::V4);
    assert_eq!(local.allowed_remote_family(), IpFamily::V4);
    assert!(local.strict());
    assert!(!local.is_loopback_test());

    let policy = NetworkPolicy::local(local.clone()).unwrap();
    assert!(policy.is_local_only());
    assert!(policy.host_candidates_only());
    assert!(!policy.relay_only());
    assert_eq!(policy.turn_mode(), TurnMode::Off);
    assert!(policy.stun_uris().is_empty());
    assert_eq!(policy.ip_family(), IpFamily::V4);
    assert!(!policy.contacts_external_ice_services());
    assert_eq!(policy.local_policy(), Some(&local));
    let disclosure = policy.disclosure();
    assert!(disclosure.local_policy().is_some());
    assert!(!disclosure.requires_confirmation());
    assert!(
        disclosure
            .observed_metadata()
            .join("\n")
            .contains("Strict local signaling")
    );

    assert!(matches!(
        NetworkPolicy::default().with_local_policy(local.clone()),
        Err(PolicyError::LocalRequiresHostOnly)
    ));
    assert!(matches!(
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any)
            .unwrap()
            .with_local_policy(local.clone()),
        Err(PolicyError::LocalRequiresHostOnly)
    ));
    assert!(matches!(
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, true, IpFamily::Any)
            .unwrap()
            .with_local_policy(local.clone()),
        Err(PolicyError::LocalRequiresHostOnly)
    ));
    assert!(matches!(
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::V6)
            .unwrap()
            .with_local_policy(local.clone()),
        Err(PolicyError::LocalFamilyUnsupported { .. })
    ));
    assert!(
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::Any)
            .unwrap()
            .with_local_policy(local)
            .is_ok()
    );
}

#[test]
fn local_policy_rejects_loopback_in_production_and_bad_interfaces() {
    let loopback = "127.0.0.1".parse().unwrap();
    let loopback_subnet = IpSubnet::parse("127.0.0.1/32").unwrap();
    assert!(matches!(
        LocalRtcPolicy::new(
            loopback,
            Some("lo".to_owned()),
            [loopback_subnet],
            [loopback_subnet]
        ),
        Err(PolicyError::LocalLoopbackRequiresTestMode(_))
    ));
    for bad_ip in [
        "0.0.0.0",
        "224.0.0.1",
        "169.254.1.1",
        "192.0.2.1",
        "8.8.8.8",
        "::",
        "ff02::1",
        "fe80::1",
        "2001:db8::1",
    ] {
        assert!(
            LocalRtcPolicy::new(
                bad_ip.parse().unwrap(),
                None,
                [IpSubnet::parse("10.77.0.0/30").unwrap()],
                [IpSubnet::parse("10.77.0.0/30").unwrap()],
            )
            .is_err(),
            "{bad_ip} must be rejected as local interface"
        );
    }

    let test_policy = loopback_local_rtc_policy();
    assert!(test_policy.is_loopback_test());
    assert!(test_policy.allows_local_address(loopback));
    assert!(test_policy.allows_remote_address(loopback));
    assert!(test_policy.allows_remote_address("127.0.0.2".parse().unwrap()));
    assert!(matches!(
        LocalRtcPolicy::loopback_for_tests(
            "10.77.0.1".parse().unwrap(),
            None,
            [IpSubnet::parse("10.77.0.0/30").unwrap()],
            [IpSubnet::parse("10.77.0.0/30").unwrap()],
        ),
        Err(PolicyError::LocalLoopbackTestRequiresLoopback(_))
    ));
    assert!(matches!(
        LocalRtcPolicy::new(
            "10.77.0.1".parse().unwrap(),
            None,
            [IpSubnet::parse("127.0.0.1/32").unwrap()],
            [IpSubnet::parse("10.77.0.0/30").unwrap()],
        ),
        Err(PolicyError::LocalLoopbackRequiresTestMode(_))
    ));
    assert!(matches!(
        LocalRtcPolicy::new(
            "10.77.0.1".parse().unwrap(),
            Some("bad name".to_owned()),
            [IpSubnet::parse("10.77.0.0/30").unwrap()],
            [IpSubnet::parse("10.77.0.0/30").unwrap()],
        ),
        Err(PolicyError::LocalInterfaceNameInvalid)
    ));
    assert!(matches!(
        LocalRtcPolicy::new(
            "10.77.0.1".parse().unwrap(),
            None,
            [IpSubnet::parse("10.77.1.0/30").unwrap()],
            [IpSubnet::parse("10.77.0.0/30").unwrap()],
        ),
        Err(PolicyError::LocalInterfaceNotInSubnets(_))
    ));
    assert!(matches!(
        LocalRtcPolicy::new(
            "10.77.0.1".parse().unwrap(),
            None,
            [] as [IpSubnet; 0],
            [IpSubnet::parse("10.77.0.0/30").unwrap()],
        ),
        Err(PolicyError::LocalSubnetsEmpty)
    ));
    assert!(matches!(
        LocalRtcPolicy::new(
            "10.77.0.1".parse().unwrap(),
            None,
            [IpSubnet::parse("10.77.0.0/30").unwrap()],
            [] as [IpSubnet; 0],
        ),
        Err(PolicyError::RemoteSubnetsEmpty)
    ));
    assert!(matches!(
        LocalRtcPolicy::new(
            "10.77.0.1".parse().unwrap(),
            None,
            [IpSubnet::parse("10.77.0.0/30").unwrap()],
            [IpSubnet::parse("fd00::/64").unwrap()],
        ),
        Err(PolicyError::LocalSubnetFamilyMismatch(_, IpFamily::V4))
    ));

    let v6 = LocalRtcPolicy::new(
        "fd00::1".parse().unwrap(),
        None,
        [IpSubnet::parse("fd00::/64").unwrap()],
        [IpSubnet::parse("fd00::/64").unwrap()],
    )
    .unwrap();
    assert_eq!(v6.interface_family(), IpFamily::V6);

    let local = private_local_rtc_policy();
    assert!(
        local
            .clone()
            .with_allowed_families(IpFamily::V4, IpFamily::V4)
            .is_ok()
    );
    assert!(matches!(
        local
            .clone()
            .with_allowed_families(IpFamily::Any, IpFamily::V4),
        Err(PolicyError::LocalFamilyUnsupported { .. })
    ));
    assert!(matches!(
        local.with_allowed_families(IpFamily::V4, IpFamily::V6),
        Err(PolicyError::LocalFamilyUnsupported { .. })
    ));
}

#[test]
fn local_candidate_address_and_subnet_policy_allow_and_deny() {
    let local = private_local_rtc_policy();
    let policy = NetworkPolicy::local(local.clone()).unwrap();

    assert!(policy.allows_local_candidate_kind(CandidateKind::Host, Some("10.77.0.1")));
    assert!(!policy.allows_local_candidate_kind(CandidateKind::Host, Some("10.77.0.2")));
    assert!(!policy.allows_local_candidate_kind(CandidateKind::Host, Some("10.77.0.5")));
    assert!(!policy.allows_local_candidate_kind(CandidateKind::Host, Some("fd00::1")));
    for kind in [
        CandidateKind::ServerReflexive,
        CandidateKind::PeerReflexive,
        CandidateKind::Relay,
        CandidateKind::Unknown,
    ] {
        assert!(
            !policy.allows_local_candidate_kind(kind, Some("10.77.0.1")),
            "{kind:?} must be rejected"
        );
    }
    assert!(!policy.allows_local_candidate_kind(CandidateKind::Host, Some("host.local")));
    assert!(!policy.allows_local_candidate_kind(CandidateKind::Host, None));
    assert!(!policy.allows_local_candidate(false, Some("10.77.0.2")));
    assert!(policy.allows_local_candidate(false, Some("10.77.0.1")));
    assert!(!policy.allows_local_candidate(true, Some("10.77.0.1")));

    assert!(policy.allows_remote_candidate_kind(CandidateKind::Host, Some("10.77.0.2")));
    assert!(!policy.allows_remote_candidate_kind(CandidateKind::Host, Some("10.77.0.5")));
    assert!(!policy.allows_remote_candidate_kind(CandidateKind::Host, Some("10.77.1.2")));
    assert!(!policy.allows_remote_candidate_kind(CandidateKind::Host, Some("fd00::1")));
    assert!(!policy.allows_remote_candidate_kind(CandidateKind::Host, Some("127.0.0.1")));
    assert!(!policy.allows_remote_candidate_kind(CandidateKind::Host, Some("host.local")));
    assert!(!policy.allows_remote_candidate_kind(CandidateKind::Host, None));
    for kind in [
        CandidateKind::ServerReflexive,
        CandidateKind::PeerReflexive,
        CandidateKind::Relay,
        CandidateKind::Unknown,
    ] {
        assert!(
            !policy.allows_remote_candidate_kind(kind, Some("10.77.0.2")),
            "{kind:?} must be rejected"
        );
    }
    assert!(!policy.allows_address_family(Some("2001:db8::5")));
    assert!(!policy.allows_address_family(Some("host.local")));
    assert!(!policy.allows_address_family(None));

    let Err(LocalPolicyViolation::PeerReflexiveRemotePath) =
        policy.check_remote_candidate(CandidateKind::PeerReflexive, Some("10.77.0.2"))
    else {
        panic!("PRFLX must be rejected");
    };
    let Err(LocalPolicyViolation::NonHostRemote(CandidateKind::ServerReflexive)) =
        policy.check_remote_candidate(CandidateKind::ServerReflexive, Some("10.77.0.2"))
    else {
        panic!("srflx must be rejected");
    };
    let Err(LocalPolicyViolation::AddressFamilyMismatch { side: "remote", .. }) =
        policy.check_remote_candidate(CandidateKind::Host, Some("fd00::1"))
    else {
        panic!("family must be rejected");
    };
    let Err(LocalPolicyViolation::RemoteAddressDisallowed(_)) =
        policy.check_remote_candidate(CandidateKind::Host, Some("10.77.0.5"))
    else {
        panic!("remote subnet must be enforced");
    };
    let Err(LocalPolicyViolation::InvalidAddress { side: "remote", .. }) =
        policy.check_remote_candidate(CandidateKind::Host, Some("host.local"))
    else {
        panic!("mDNS name must be rejected");
    };
    let Err(LocalPolicyViolation::MissingAddress { side: "remote" }) =
        policy.check_remote_candidate(CandidateKind::Host, None)
    else {
        panic!("missing address must be rejected");
    };
    let Err(LocalPolicyViolation::LocalAddressNotInterface { .. }) =
        local.check_local_candidate(CandidateKind::Host, Some("10.77.0.2"))
    else {
        panic!("local candidate must match interface");
    };

    let loopback_policy = NetworkPolicy::local(loopback_local_rtc_policy()).unwrap();
    assert!(loopback_policy.allows_remote_candidate_kind(CandidateKind::Host, Some("127.0.0.1")));
    assert!(loopback_policy.allows_remote_candidate_kind(CandidateKind::Host, Some("127.0.0.2")));
    assert!(!loopback_policy.allows_local_candidate_kind(CandidateKind::Host, Some("127.0.0.2")));
    let production = NetworkPolicy::local(private_local_rtc_policy()).unwrap();
    assert!(!production.allows_remote_candidate_kind(CandidateKind::Host, Some("127.0.0.1")));
}

#[test]
fn local_selected_pair_validation_rejects_prflx_and_unexpected_pairs() {
    let local = private_local_rtc_policy();
    let policy = NetworkPolicy::local(local.clone()).unwrap();

    assert!(
        policy
            .validate_selected_pair(
                CandidateKind::Host,
                Some("10.77.0.1"),
                Some("udp"),
                CandidateKind::Host,
                Some("10.77.0.2"),
                Some("UDP"),
            )
            .is_ok()
    );

    type PairCase<'a> = (
        &'a str,
        CandidateKind,
        Option<&'a str>,
        Option<&'a str>,
        CandidateKind,
        Option<&'a str>,
        Option<&'a str>,
        fn(&LocalPolicyViolation) -> bool,
    );
    let cases: [PairCase<'_>; 14] = [
        (
            "local prflx",
            CandidateKind::PeerReflexive,
            Some("10.77.0.1"),
            Some("udp"),
            CandidateKind::Host,
            Some("10.77.0.2"),
            Some("udp"),
            |v| matches!(v, LocalPolicyViolation::PeerReflexiveLocalPath),
        ),
        (
            "remote prflx",
            CandidateKind::Host,
            Some("10.77.0.1"),
            Some("udp"),
            CandidateKind::PeerReflexive,
            Some("10.77.0.2"),
            Some("udp"),
            |v| matches!(v, LocalPolicyViolation::PeerReflexiveRemotePath),
        ),
        (
            "local srflx",
            CandidateKind::ServerReflexive,
            Some("10.77.0.1"),
            Some("udp"),
            CandidateKind::Host,
            Some("10.77.0.2"),
            Some("udp"),
            |v| {
                matches!(
                    v,
                    LocalPolicyViolation::NonHostLocal(CandidateKind::ServerReflexive)
                )
            },
        ),
        (
            "remote relay",
            CandidateKind::Host,
            Some("10.77.0.1"),
            Some("udp"),
            CandidateKind::Relay,
            Some("10.77.0.2"),
            Some("udp"),
            |v| matches!(v, LocalPolicyViolation::NonHostRemote(CandidateKind::Relay)),
        ),
        (
            "local address mismatch",
            CandidateKind::Host,
            Some("10.77.0.2"),
            Some("udp"),
            CandidateKind::Host,
            Some("10.77.0.2"),
            Some("udp"),
            |v| matches!(v, LocalPolicyViolation::LocalAddressNotInterface { .. }),
        ),
        (
            "local missing",
            CandidateKind::Host,
            None,
            Some("udp"),
            CandidateKind::Host,
            Some("10.77.0.2"),
            Some("udp"),
            |v| matches!(v, LocalPolicyViolation::MissingAddress { side: "local" }),
        ),
        (
            "local malformed",
            CandidateKind::Host,
            Some("bad"),
            Some("udp"),
            CandidateKind::Host,
            Some("10.77.0.2"),
            Some("udp"),
            |v| {
                matches!(
                    v,
                    LocalPolicyViolation::InvalidAddress { side: "local", .. }
                )
            },
        ),
        (
            "local family",
            CandidateKind::Host,
            Some("fd00::1"),
            Some("udp"),
            CandidateKind::Host,
            Some("10.77.0.2"),
            Some("udp"),
            |v| {
                matches!(
                    v,
                    LocalPolicyViolation::AddressFamilyMismatch { side: "local", .. }
                )
            },
        ),
        (
            "remote subnet",
            CandidateKind::Host,
            Some("10.77.0.1"),
            Some("udp"),
            CandidateKind::Host,
            Some("10.77.1.2"),
            Some("udp"),
            |v| matches!(v, LocalPolicyViolation::RemoteAddressDisallowed(_)),
        ),
        (
            "remote family",
            CandidateKind::Host,
            Some("10.77.0.1"),
            Some("udp"),
            CandidateKind::Host,
            Some("fd00::2"),
            Some("udp"),
            |v| {
                matches!(
                    v,
                    LocalPolicyViolation::AddressFamilyMismatch { side: "remote", .. }
                )
            },
        ),
        (
            "remote loopback production",
            CandidateKind::Host,
            Some("10.77.0.1"),
            Some("udp"),
            CandidateKind::Host,
            Some("127.0.0.1"),
            Some("udp"),
            |v| matches!(v, LocalPolicyViolation::RemoteAddressDisallowed(_)),
        ),
        (
            "local tcp",
            CandidateKind::Host,
            Some("10.77.0.1"),
            Some("tcp"),
            CandidateKind::Host,
            Some("10.77.0.2"),
            Some("udp"),
            |v| {
                matches!(
                    v,
                    LocalPolicyViolation::ProtocolNotUdp { side: "local", .. }
                )
            },
        ),
        (
            "remote missing protocol",
            CandidateKind::Host,
            Some("10.77.0.1"),
            Some("udp"),
            CandidateKind::Host,
            Some("10.77.0.2"),
            None,
            |v| {
                matches!(
                    v,
                    LocalPolicyViolation::ProtocolNotUdp { side: "remote", .. }
                )
            },
        ),
        (
            "remote tcp",
            CandidateKind::Host,
            Some("10.77.0.1"),
            Some("udp"),
            CandidateKind::Host,
            Some("10.77.0.2"),
            Some("tcp"),
            |v| {
                matches!(
                    v,
                    LocalPolicyViolation::ProtocolNotUdp { side: "remote", .. }
                )
            },
        ),
    ];
    for (
        label,
        local_kind,
        local_address,
        local_protocol,
        remote_kind,
        remote_address,
        remote_protocol,
        predicate,
    ) in cases
    {
        let violation = policy
            .validate_selected_pair(
                local_kind,
                local_address,
                local_protocol,
                remote_kind,
                remote_address,
                remote_protocol,
            )
            .expect_err(label);
        assert!(predicate(&violation), "{label}: unexpected {violation:?}");
    }

    let loopback = NetworkPolicy::local(loopback_local_rtc_policy()).unwrap();
    assert!(
        loopback
            .validate_selected_pair(
                CandidateKind::Host,
                Some("127.0.0.1"),
                Some("udp"),
                CandidateKind::Host,
                Some("127.0.0.1"),
                Some("udp"),
            )
            .is_ok()
    );
    let matrix =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::Any).unwrap();
    assert!(
        matrix
            .validate_selected_pair(
                CandidateKind::PeerReflexive,
                None,
                None,
                CandidateKind::Relay,
                None,
                Some("tcp"),
            )
            .is_ok()
    );
}

#[test]
fn adapter_config_local_validation_and_unsupported_policy() {
    let generation = Generation::new(1);
    let local = private_local_rtc_policy();
    let policy = NetworkPolicy::local(local).unwrap();
    let config = AdapterConfig::new(generation, policy);
    config.validate().expect("valid local config");
    assert!(config.local_policy().is_some());

    config
        .clone()
        .with_udp_bind_addrs(vec!["10.77.0.1:0".to_owned()])
        .validate()
        .expect("matching selected-interface bind");
    for addrs in [
        vec!["0.0.0.0:0".to_owned()],
        vec!["10.77.0.2:0".to_owned()],
        vec!["[::]:0".to_owned()],
        vec!["10.77.0.1:0".to_owned(), "10.77.0.1:0".to_owned()],
    ] {
        let error = config
            .clone()
            .with_udp_bind_addrs(addrs.clone())
            .validate()
            .expect_err("bind override must be unsupported");
        assert!(
            matches!(error, RtcError::LocalPolicyUnsupported(_)),
            "{addrs:?}: {error}"
        );
        assert!(error.to_string().starts_with(LOCAL_POLICY_UNSUPPORTED));
    }

    let non_strict = private_local_rtc_policy().with_strict(false);
    let policy = NetworkPolicy::local(non_strict).unwrap();
    let error = AdapterConfig::new(generation, policy)
        .validate()
        .expect_err("non-strict local policy unsupported");
    assert!(
        matches!(error, RtcError::LocalPolicyUnsupported(_)),
        "{error}"
    );
    assert_eq!(
        RtcError::LocalPolicy(LocalPolicyViolation::MissingSelectedPair).to_string(),
        format!("{LOCAL_POLICY_VIOLATION}: no selected ICE candidate pair is available")
    );

    let production = NetworkPolicy::local(private_local_rtc_policy()).unwrap();
    let error = AdapterConfig::new(generation, production)
        .with_allow_loopback_candidate(true)
        .validate()
        .expect_err("production local mode rejects loopback test flag");
    assert!(
        matches!(
            error,
            RtcError::Policy(PolicyError::LocalLoopbackCandidateNotAllowed)
        ),
        "{error}"
    );

    let loopback = NetworkPolicy::local(loopback_local_rtc_policy()).unwrap();
    AdapterConfig::new(generation, loopback.clone())
        .with_allow_loopback_candidate(true)
        .with_udp_bind_addrs(vec!["127.0.0.1:0".to_owned()])
        .validate()
        .expect("loopback test policy");
    AdapterConfig::new(generation, loopback)
        .validate()
        .expect("loopback test policy auto-binds selected interface");

    let host_only =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::V4).unwrap();
    AdapterConfig::new(generation, host_only)
        .with_local_policy(private_local_rtc_policy())
        .expect("attach local policy")
        .validate()
        .expect("attached local policy validates");
    assert!(matches!(
        AdapterConfig::new(generation, NetworkPolicy::default())
            .with_local_policy(private_local_rtc_policy()),
        Err(RtcError::Policy(PolicyError::LocalRequiresHostOnly))
    ));
}

#[test]
fn adapter_config_ice_timeout_overflow_is_invalid_config() {
    let generation = Generation::new(1);
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::Any).unwrap();
    let base = AdapterConfig::new(generation, policy);
    let large = Duration::from_secs(u64::MAX / 2 + 1);
    for (disconnected, failed, keepalive) in [
        (Some(Duration::MAX), None, None),
        (None, Some(Duration::MAX), None),
        (None, None, Some(Duration::MAX)),
        (Some(large), Some(large), None),
    ] {
        let error = base
            .clone()
            .with_ice_timeouts(disconnected, failed, keepalive)
            .validate()
            .expect_err("overflowing ICE timeout must be rejected");
        assert!(
            matches!(error, RtcError::InvalidConfig(_)),
            "{disconnected:?}/{failed:?}/{keepalive:?}: {error}"
        );
    }
    base.with_ice_timeouts(
        Some(Duration::from_secs(2)),
        Some(Duration::from_secs(4)),
        Some(Duration::from_secs(1)),
    )
    .validate()
    .expect("bounded ICE timeouts remain valid");
}

#[test]
fn adapter_config_bind_errors_are_classified_as_invalid_config() {
    let generation = Generation::new(1);
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::Any).unwrap();
    let error = AdapterConfig::new(generation, policy.clone())
        .with_udp_bind_addrs(Vec::new())
        .validate()
        .expect_err("empty bind list must be rejected");
    assert!(
        matches!(&error, RtcError::InvalidConfig(message) if message.contains("must not be empty")),
        "{error}"
    );
    let error = AdapterConfig::new(generation, policy)
        .with_udp_bind_addrs(vec!["not-a-socket-addr".to_owned()])
        .validate()
        .expect_err("unparsable bind address must be rejected");
    assert!(
        matches!(&error, RtcError::InvalidConfig(message) if message.contains("invalid UDP bind address")),
        "{error}"
    );
}

#[test]
fn adapter_config_rejects_invalid_fingerprint_verify_timeout() {
    let generation = Generation::new(1);
    let policy =
        NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::Any).unwrap();
    AdapterConfig::new(generation, policy.clone())
        .validate()
        .expect("default fingerprint timeout valid");
    AdapterConfig::new(generation, policy.clone())
        .with_fingerprint_verify_timeout(MAX_FINGERPRINT_VERIFY_TIMEOUT)
        .validate()
        .expect("maximum fingerprint timeout valid");

    let zero = AdapterConfig::new(generation, policy.clone())
        .with_fingerprint_verify_timeout(Duration::ZERO)
        .validate()
        .expect_err("zero fingerprint timeout must be rejected");
    assert!(
        matches!(&zero, RtcError::InvalidConfig(message) if message.contains("fingerprint verification timeout")),
        "{zero}"
    );

    for duration in [
        Duration::MAX,
        MAX_FINGERPRINT_VERIFY_TIMEOUT + Duration::from_nanos(1),
    ] {
        let error = AdapterConfig::new(generation, policy.clone())
            .with_fingerprint_verify_timeout(duration)
            .validate()
            .expect_err("oversized fingerprint timeout must be rejected");
        assert!(
            matches!(&error, RtcError::InvalidConfig(message) if message.contains("fingerprint verification timeout")),
            "{duration:?}: {error}"
        );
    }
}

#[test]
fn uri_redaction_keeps_authority_at_when_following_whitespace_token_has_no_at() {
    let cases = [
        (
            "turn:alice:1234/s3cr3t@host:3478 extra",
            "turn:<redacted>@host:3478 extra",
            &["alice", "1234", "s3cr3t", "s3cr3t@host"][..],
        ),
        (
            "turn:alice/s3cr3t@host extra",
            "turn:<redacted>@host extra",
            &["alice", "s3cr3t", "s3cr3t@host"][..],
        ),
        (
            "turn:alice:1234/s3cr3t@turn.example.org:3478 extra",
            "turn:<redacted>@turn.example.org:3478 extra",
            &["alice", "1234", "s3cr3t", "s3cr3t@turn"][..],
        ),
    ];
    for (uri, expected, secrets) in cases {
        let provider_error = TurnProviderError::new(format!("relay failed for {uri}"));
        let message = provider_error.to_string();
        assert_eq!(
            message,
            format!("relay failed for {expected}"),
            "{uri}: {message}"
        );
        let debug = format!("{provider_error:?}");
        for secret in secrets {
            assert!(!message.contains(secret), "{uri}: {message}");
            assert!(!debug.contains(secret), "{uri}: {debug}");
        }
    }
}
