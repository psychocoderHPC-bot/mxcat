// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Parser and normalization contract tests for the v1 CLI.

use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use clap::Parser;
use mxcat_cli::args::Cli;
use mxcat_cli::cli::{
    Action, ApproverAction, BindSpec, CliError, DEFAULT_DISCOVERY_TIMEOUT_MS,
    DEFAULT_HANDSHAKE_TIMEOUT_MS, DEFAULT_HEARTBEAT_MS, DEFAULT_MAX_CLIENTS, DEFAULT_PROFILE,
    DEFAULT_STUN_URI, DEFAULT_TIMEOUT_MS, DEFAULT_WAIT_MS, INVALID_ARGUMENT, INVALID_DURATION,
    INVALID_ENDPOINT, IceFamily, ListenerMode, LogLevel, ParseError, ParsedInvocation,
    SOURCE_POLICY_REQUIRED, Shell, SourcePrefix, StopSelector, StunHost, StunScheme,
    TARGET_ADDRESS_DENIED, TargetHost, TurnMode, application_ip_is_permitted,
    parse_invocation_from,
};

fn run(args: &[&str]) -> Result<ParsedInvocation, ParseError> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(OsString::from("mxcat"));
    argv.extend(args.iter().map(OsString::from));
    parse_invocation_from(argv)
}

fn parse(args: &[&str]) -> ParsedInvocation {
    run(args).unwrap_or_else(|error| panic!("expected success for {args:?}: {error}"))
}

fn parse_err(args: &[&str]) -> ParseError {
    match run(args) {
        Ok(invocation) => panic!("expected failure for {args:?}, got {invocation:?}"),
        Err(error) => error,
    }
}

fn assert_invalid(args: &[&str], code: &str) {
    let error = parse_err(args);
    assert_eq!(
        error.exit_code(),
        2,
        "unexpected exit status for {args:?}: {error}"
    );
    match &error {
        ParseError::Validation(validation) => {
            assert_eq!(
                validation.code(),
                code,
                "unexpected code for {args:?}: {error}"
            );
        }
        ParseError::Clap(_) => {
            panic!("expected validation error {code} for {args:?}, got clap error: {error}")
        }
    }
}

fn assert_clap_or_validation_error(args: &[&str]) {
    let error = parse_err(args);
    assert_eq!(
        error.exit_code(),
        2,
        "unexpected exit status for {args:?}: {error}"
    );
}

fn listen_job(invocation: &ParsedInvocation) -> &mxcat_cli::ListenerJob {
    match &invocation.action {
        Action::Listen(job) => job,
        other => panic!("expected listen action, got {other:?}"),
    }
}

fn connect_job(invocation: &ParsedInvocation) -> &mxcat_cli::ConnectJob {
    match &invocation.action {
        Action::Connect(job) => job,
        other => panic!("expected connect action, got {other:?}"),
    }
}

fn target_endpoint(invocation: &ParsedInvocation) -> (TargetHost, u16) {
    let job = listen_job(invocation);
    (job.target.host.clone(), job.target.port.get())
}

#[test]
fn listener_permutations_normalize_identically() {
    let cases: &[&[&str]] = &[
        &["listen", "foo", "--target", "127.0.0.1:4096", "-m"],
        &["listen", "foo", "-p", "4096", "-m"],
        &["listen", "-m", "--port=4096", "foo"],
        &["listen", "-p", "4096", "--multi", "--name", "foo"],
        &["listen", "--name=foo", "--port", "4096", "--multi"],
        &["listen", "-n", "foo", "-m", "-p", "4096"],
        &["listen", "-m", "-p", "4096", "--", "foo"],
        &["listen", "foo", "-T", "127.0.0.1:4096", "--multi"],
    ];

    let expected = parse(cases[0]);
    let job = listen_job(&expected);
    assert_eq!(job.name.as_str(), "foo");
    assert_eq!(
        job.target.host,
        TargetHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
    );
    assert_eq!(job.target.port.get(), 4096);
    assert_eq!(job.mode, ListenerMode::Multi);
    assert_eq!(job.max_clients, DEFAULT_MAX_CLIENTS);
    assert_eq!(job.heartbeat.as_millis(), DEFAULT_HEARTBEAT_MS);
    assert_eq!(job.timeout.as_millis(), DEFAULT_TIMEOUT_MS);
    assert_eq!(
        job.handshake_timeout.as_millis(),
        DEFAULT_HANDSHAKE_TIMEOUT_MS
    );
    assert_eq!(job.ice.turn, TurnMode::Off);
    assert!(!job.ice.relay_only);
    assert_eq!(job.ice.family, IceFamily::Auto);
    assert_eq!(job.ice.stun.len(), 1);
    assert_eq!(
        job.ice.stun[0].host,
        StunHost::Dns("stun.cloudflare.com".to_string())
    );
    assert_eq!(job.ice.stun[0].port.get(), 3478);

    for case in cases {
        assert_eq!(parse(case), expected, "case {case:?} differs");
    }
}

#[test]
fn connect_permutations_normalize_identically() {
    let cases: &[&[&str]] = &[
        &["-vv", "connect", "foo", "--bind", "127.0.0.1:8080"],
        &["-vv", "connect", "foo", "-p", "8080"],
        &["connect", "--port=8080", "-vv", "--name=foo"],
        &["connect", "-n", "foo", "-p", "8080", "-vv"],
        &["connect", "--bind=127.0.0.1:8080", "foo", "-vv"],
        &["connect", "-vv", "-b", "127.0.0.1:8080", "--", "foo"],
    ];

    let expected = parse(cases[0]);
    assert_eq!(expected.log.verbose, 2);
    let job = connect_job(&expected);
    assert_eq!(job.name.as_str(), "foo");
    assert_eq!(job.bind, BindSpec::Loopback { port: Some(8080) });
    assert!(job.allow_from.is_empty());
    assert!(job.device.is_none());
    assert_eq!(job.wait.as_millis(), DEFAULT_WAIT_MS);
    assert!(!job.wait_explicit);
    assert_eq!(
        job.discovery_timeout.as_millis(),
        DEFAULT_DISCOVERY_TIMEOUT_MS
    );
    assert!(!job.discovery_timeout_explicit);
    assert_eq!(job.ice.turn, TurnMode::Off);
    assert_eq!(job.ice.family, IceFamily::Auto);
    assert_eq!(job.ice.stun.len(), 1);

    for case in cases {
        assert_eq!(parse(case), expected, "case {case:?} differs");
    }
}

#[test]
fn design_workflow_examples_parse() {
    let invocation = parse(&["login", "--user", "@rene:example.org"]);
    assert_eq!(
        invocation.action,
        Action::Login(mxcat_cli::LoginSpec {
            user: "@rene:example.org".to_string(),
            homeserver: None,
            strict_isolation: false,
            device_name: None,
        })
    );
    let invocation = parse(&[
        "login",
        "-u",
        "@rene:example.org",
        "--homeserver",
        "https://matrix.example.org",
    ]);
    assert_eq!(
        invocation.action,
        Action::Login(mxcat_cli::LoginSpec {
            user: "@rene:example.org".to_string(),
            homeserver: Some("https://matrix.example.org".to_string()),
            strict_isolation: false,
            device_name: None,
        })
    );

    assert_eq!(parse(&["devices"]).action, Action::Devices);
    assert_eq!(
        parse(&["trust", "-d", "HOME_ID"]).action,
        Action::Trust {
            device: "HOME_ID".to_string()
        }
    );
    assert_eq!(
        parse(&["trust", "--device", "WORK_ID"]).action,
        Action::Trust {
            device: "WORK_ID".to_string()
        }
    );
    assert_eq!(
        parse(&["revoke", "-d", "HOME_ID"]).action,
        Action::Revoke {
            device: "HOME_ID".to_string()
        }
    );

    // Section 1.4 connectivity configurations.
    let default_stun = parse(&["listen", "foo", "-p", "4096"]);
    assert_eq!(listen_job(&default_stun).ice.stun.len(), 1);
    let custom_stun = parse(&[
        "listen",
        "foo",
        "-p",
        "4096",
        "--stun",
        "stun:stun.example.org:3478",
    ]);
    let stun = &listen_job(&custom_stun).ice.stun[0];
    assert_eq!(stun.scheme, StunScheme::Stun);
    assert_eq!(stun.host, StunHost::Dns("stun.example.org".to_string()));
    assert_eq!(stun.port.get(), 3478);
    let connect_custom_stun = parse(&[
        "connect",
        "foo",
        "-p",
        "8080",
        "--stun",
        "stun:stun.example.org:3478",
    ]);
    assert_eq!(
        connect_job(&connect_custom_stun).ice.stun,
        listen_job(&custom_stun).ice.stun
    );

    let host_only = parse(&["connect", "foo", "-p", "8080", "--no-stun", "--turn", "off"]);
    let host_ice = &connect_job(&host_only).ice;
    assert!(host_ice.stun.is_empty());
    assert!(host_ice.stun_explicit);
    assert_eq!(host_ice.turn, TurnMode::Off);
    assert!(host_ice.turn_explicit);

    let matrix_turn = parse(&[
        "connect",
        "foo",
        "-p",
        "8080",
        "--no-stun",
        "--turn",
        "matrix",
    ]);
    let matrix_ice = &connect_job(&matrix_turn).ice;
    assert!(matrix_ice.stun.is_empty());
    assert_eq!(matrix_ice.turn, TurnMode::Matrix);

    // Section 1.5 Podman container name.
    let podman_listen = parse(&["listen", "alpaka", "--target", "alpakaContainer:12345"]);
    assert_eq!(
        target_endpoint(&podman_listen),
        (TargetHost::Dns("alpakaContainer".to_string()), 12345)
    );
    let podman_connect = parse(&["connect", "alpaka", "--bind", "127.0.0.1:8080"]);
    assert_eq!(
        connect_job(&podman_connect).bind,
        BindSpec::Loopback { port: Some(8080) }
    );

    // Section 1.6 LAN target examples.
    let home_ui = parse(&["listen", "home-ui", "--target", "192.168.10.42:8080"]);
    assert_eq!(
        target_endpoint(&home_ui),
        (
            TargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 42))),
            8080
        )
    );
    let ha = parse(&["listen", "ha", "--target", "192.168.10.20:8123"]);
    assert_eq!(
        target_endpoint(&ha),
        (
            TargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 20))),
            8123
        )
    );

    // Section 1.7 LAN sharing examples.
    let shared_bind = parse(&[
        "connect",
        "home-ui",
        "--bind",
        "192.168.50.10:18080",
        "--allow-from",
        "192.168.50.21/32",
    ]);
    let job = connect_job(&shared_bind);
    assert_eq!(
        job.bind,
        BindSpec::Socket("192.168.50.10:18080".parse().unwrap())
    );
    assert_eq!(
        job.allow_from,
        vec![SourcePrefix {
            addr: IpAddr::V4(Ipv4Addr::new(192, 168, 50, 21)),
            prefix_len: 32,
        }]
    );
    let shared_iface = parse(&[
        "connect",
        "home-ui",
        "--interface",
        "enp3s0",
        "-p",
        "18080",
        "--allow-from",
        "192.168.50.21/32",
    ]);
    let job = connect_job(&shared_iface);
    assert_eq!(
        job.bind,
        BindSpec::Interface {
            name: "enp3s0".to_string(),
            port: Some(18080),
        }
    );
    assert_eq!(job.allow_from, shared_bind_allow_from(&shared_bind));

    // Management and remaining commands.
    let discover = parse(&["discover", "foo"]);
    match &discover.action {
        Action::Discover(spec) => assert_eq!(spec.name.as_ref().unwrap().as_str(), "foo"),
        other => panic!("unexpected {other:?}"),
    }
    let discover_named = parse(&["discover", "--name", "foo"]);
    assert_eq!(discover_named, discover);
    let discover_none = parse(&["discover"]);
    match discover_none.action {
        Action::Discover(spec) => {
            assert!(spec.name.is_none());
            assert_eq!(
                spec.discovery_timeout.as_millis(),
                DEFAULT_DISCOVERY_TIMEOUT_MS
            );
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(
        parse(&["discover", "--name", "foo", "--discovery-timeout", "5s"]).action,
        Action::Discover(mxcat_cli::DiscoverSpec {
            name: Some(mxcat_cli::ServiceName::new("foo").unwrap()),
            discovery_timeout: mxcat_cli::DurationMs::from_millis(5000),
            discovery_timeout_explicit: true,
        })
    );

    assert_eq!(parse(&["status"]).action, Action::Status);
    assert_eq!(
        parse(&["stop", "--name", "foo"]).action,
        Action::Stop {
            selector: StopSelector::Name(mxcat_cli::ServiceName::new("foo").unwrap()),
            connect_only: false,
        }
    );
    assert_eq!(
        parse(&["stop", "--job", "c7"]).action,
        Action::Stop {
            selector: StopSelector::Job("c7".to_string()),
            connect_only: false,
        }
    );
    assert_eq!(
        parse(&["stop", "--name", "foo", "--connect-only"]).action,
        Action::Stop {
            selector: StopSelector::Name(mxcat_cli::ServiceName::new("foo").unwrap()),
            connect_only: true,
        }
    );
    assert_eq!(
        parse(&["stop", "--connect-only", "--job", "c7"]).action,
        Action::Stop {
            selector: StopSelector::Job("c7".to_string()),
            connect_only: true,
        }
    );
    assert_eq!(parse(&["daemon"]).action, Action::Daemon);
    assert_eq!(parse(&["logout"]).action, Action::Logout);
    assert_eq!(parse(&["doctor"]).action, Action::Doctor { network: false });
    assert_eq!(
        parse(&["doctor", "--network"]).action,
        Action::Doctor { network: true }
    );
    assert_eq!(
        parse(&["completions", "--shell", "bash"]).action,
        Action::Completions { shell: Shell::Bash }
    );
    assert_eq!(
        parse(&["completions", "--shell=zsh"]).action,
        Action::Completions { shell: Shell::Zsh }
    );
    assert_eq!(
        parse(&["completions", "--shell", "fish"]).action,
        Action::Completions { shell: Shell::Fish }
    );
    assert_eq!(
        parse(&["approver", "add", "--device", "ADMIN_ID"]).action,
        Action::Approver(ApproverAction::Add {
            device: "ADMIN_ID".to_string()
        })
    );
    assert_eq!(
        parse(&["approver", "list"]).action,
        Action::Approver(ApproverAction::List)
    );
    assert_eq!(
        parse(&["approver", "remove", "--device", "ADMIN_ID"]).action,
        Action::Approver(ApproverAction::Remove {
            device: "ADMIN_ID".to_string()
        })
    );
    assert_eq!(
        parse(&["request-access", "--device", "WORK_ID"]).action,
        Action::RequestAccess {
            device: "WORK_ID".to_string()
        }
    );
    assert_eq!(parse(&["approvals"]).action, Action::Approvals);
    assert_eq!(
        parse(&["approve", "--request", "REQUEST_ID"]).action,
        Action::Approve {
            request: "REQUEST_ID".to_string()
        }
    );
    assert_eq!(
        parse(&["deny", "--request", "REQUEST_ID"]).action,
        Action::Deny {
            request: "REQUEST_ID".to_string()
        }
    );
}

fn shared_bind_allow_from(invocation: &ParsedInvocation) -> Vec<SourcePrefix> {
    connect_job(invocation).allow_from.clone()
}

#[test]
fn global_options_work_before_and_after_the_action() {
    let before = parse(&[
        "-q",
        "--profile",
        "work",
        "--json",
        "--no-color",
        "-c",
        "/tmp/mxcat.toml",
        "--log-file",
        "/tmp/mxcat.log",
        "status",
    ]);
    let after = parse(&[
        "status",
        "-q",
        "--profile=work",
        "--json",
        "--no-color",
        "--config=/tmp/mxcat.toml",
        "--log-file=/tmp/mxcat.log",
    ]);
    assert_eq!(before, after);
    assert_eq!(before.profile, "work");
    assert!(before.profile_explicit);
    assert_eq!(before.config, Some(PathBuf::from("/tmp/mxcat.toml")));
    assert_eq!(before.log.log_file, Some(PathBuf::from("/tmp/mxcat.log")));
    assert!(before.log.quiet);
    assert!(before.log.json);
    assert!(before.log.no_color);

    let debug_before = parse(&["--log-level", "debug", "status"]);
    let debug_after = parse(&["status", "--log-level=debug"]);
    assert_eq!(debug_before, debug_after);
    assert_eq!(debug_before.log.level, Some(LogLevel::Debug));

    let defaults = parse(&["status"]);
    assert_eq!(defaults.profile, DEFAULT_PROFILE);
    assert!(!defaults.profile_explicit);
    assert!(defaults.config.is_none());
    assert_eq!(defaults.log.verbose, 0);
    assert!(defaults.log.level.is_none());
    assert!(!defaults.log.quiet);
    assert!(!defaults.log.json);
    assert!(!defaults.log.no_color);

    assert_eq!(parse(&["-vvv", "status"]).log.verbose, 3);
    assert_eq!(parse(&["status", "-v", "-v", "-v"]).log.verbose, 3);
    assert_eq!(parse(&["--verbose", "--verbose", "status"]).log.verbose, 2);
}

#[test]
fn invalid_ports_and_durations_are_rejected() {
    for args in [
        vec!["listen", "foo", "-p", "0"],
        vec!["listen", "foo", "-p", "65536"],
        vec!["listen", "foo", "-p", "abc"],
        vec!["listen", "foo", "-p", "+80"],
        vec!["listen", "foo", "--target", "127.0.0.1:0"],
        vec!["listen", "foo", "--target", "127.0.0.1:65536"],
        vec!["connect", "foo", "-p", "0"],
        vec!["connect", "foo", "-p", "65536"],
        vec!["connect", "foo", "--bind", "127.0.0.1:0"],
    ] {
        assert_invalid(&args, INVALID_ENDPOINT);
    }
    assert_invalid(&["stop", "--job", ""], INVALID_ARGUMENT);

    for args in [
        vec!["listen", "foo", "-p", "4096", "--heartbeat", "20"],
        vec!["listen", "foo", "-p", "4096", "--heartbeat=-1s"],
        vec!["listen", "foo", "-p", "4096", "--heartbeat", "+1s"],
        vec!["listen", "foo", "-p", "4096", "--heartbeat", "0s"],
        vec!["listen", "foo", "-p", "4096", "--heartbeat", "0ms"],
        vec!["listen", "foo", "-p", "4096", "--heartbeat", "1.5s"],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--heartbeat",
            "999999999999999999999h",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--heartbeat",
            "18446744073709551615h",
        ],
        vec!["listen", "foo", "-p", "4096", "--timeout", "0s"],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--heartbeat",
            "50s",
            "--timeout",
            "120s",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--heartbeat",
            "20s",
            "--timeout",
            "30s",
        ],
        vec!["listen", "foo", "-p", "4096", "--handshake-timeout", "0s"],
        vec!["listen", "foo", "-p", "4096", "--handshake-timeout", "3"],
        vec!["connect", "foo", "-p", "8080", "--wait", "1"],
        vec!["connect", "foo", "-p", "8080", "--wait", "0s/"],
        vec!["connect", "foo", "-p", "8080", "--discovery-timeout", "0s"],
        vec!["discover", "--discovery-timeout", "0s"],
        vec!["discover", "--discovery-timeout", "99999999999999999999h"],
    ] {
        assert_invalid(&args, INVALID_DURATION);
    }

    // A timeout exactly three heartbeat intervals is valid.
    let tight = parse(&[
        "listen",
        "foo",
        "-p",
        "4096",
        "--heartbeat",
        "500ms",
        "--timeout",
        "1500ms",
        "--handshake-timeout",
        "1h",
    ]);
    let job = listen_job(&tight);
    assert_eq!(job.heartbeat.as_millis(), 500);
    assert_eq!(job.timeout.as_millis(), 1500);
    assert_eq!(job.handshake_timeout.as_millis(), 3_600_000);

    // Units parse as checked milliseconds and --wait 0s equals --no-wait.
    let waited = parse(&["connect", "foo", "-p", "8080", "--wait", "2m"]);
    assert_eq!(connect_job(&waited).wait.as_millis(), 120_000);
    assert!(connect_job(&waited).wait_explicit);
    let zero_wait = parse(&["connect", "foo", "-p", "8080", "--wait", "0s"]);
    let no_wait = parse(&["connect", "foo", "-p", "8080", "--no-wait"]);
    assert_eq!(connect_job(&zero_wait).wait.as_millis(), 0);
    assert_eq!(connect_job(&no_wait).wait.as_millis(), 0);
    assert_eq!(zero_wait, no_wait);
    let discovery = parse(&["discover", "--discovery-timeout", "500ms"]);
    match discovery.action {
        Action::Discover(spec) => assert_eq!(spec.discovery_timeout.as_millis(), 500),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn malformed_uris_and_identifiers_are_rejected() {
    for args in [
        vec!["listen", "foo", "-p", "4096", "--stun", "stun:"],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--stun",
            "stun:stun.example.org",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--stun",
            "http://stun.example.org:3478",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--stun",
            "stun:user@stun.example.org:3478",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--stun",
            "stun:stun.example.org:0",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--stun",
            "stun:stun.example.org:65536",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--stun",
            "stun:stun.example.org/path:3478",
        ],
        vec!["listen", "foo", "-p", "4096", "--stun", "stun:[::1]"],
        vec!["listen", "foo", "-p", "4096", "--stun", "stun:::1:3478"],
        vec!["listen", "foo", "-p", "4096", "--stun", ""],
    ] {
        assert_invalid(&args, INVALID_ENDPOINT);
    }

    let custom = parse(&["connect", "foo", "-p", "8080", "-s", "stun:[fd00::1]:3478"]);
    let stun = &connect_job(&custom).ice.stun[0];
    assert_eq!(
        stun.host,
        StunHost::Ip(IpAddr::V6(Ipv6Addr::from(
            0xfd00_0000_0000_0000_0000_0000_0000_0001
        )))
    );
    let secure = parse(&[
        "connect",
        "foo",
        "-p",
        "8080",
        "-s",
        "stuns:stun.example.org:5349",
    ]);
    assert_eq!(connect_job(&secure).ice.stun[0].scheme, StunScheme::Stuns);

    for args in [
        vec!["login", "-u", "rene:example.org"],
        vec!["login", "-u", "@:example.org"],
        vec!["login", "-u", "@rene"],
        vec!["login", "-u", "@rene:"],
        vec!["login", "-u", "@rene:example.org extra"],
        vec![
            "login",
            "-u",
            "@rene:example.org",
            "--homeserver",
            "http://example.org",
        ],
        vec![
            "login",
            "-u",
            "@rene:example.org",
            "--homeserver",
            "https://",
        ],
        vec![
            "login",
            "-u",
            "@rene:example.org",
            "--homeserver",
            "https://user@example.org",
        ],
        vec![
            "login",
            "-u",
            "@rene:example.org",
            "--homeserver",
            "https://example.org?x=1",
        ],
        vec![
            "login",
            "-u",
            "@rene:example.org",
            "--homeserver",
            "example.org",
        ],
    ] {
        assert_invalid(&args, INVALID_ARGUMENT);
    }

    let login = parse(&[
        "login",
        "-u",
        "@rene:example.org",
        "--homeserver",
        "https://matrix.example.org:8448/base/path",
    ]);
    assert_eq!(
        login.action,
        Action::Login(mxcat_cli::LoginSpec {
            user: "@rene:example.org".to_string(),
            homeserver: Some("https://matrix.example.org:8448/base/path".to_string()),
            strict_isolation: false,
            device_name: None,
        })
    );

    assert_clap_or_validation_error(&["completions", "--shell", "powershell"]);
    assert_clap_or_validation_error(&["aprover", "list"]);
}

#[test]
fn validation_errors_redact_embedded_credentials() {
    for args in [
        vec![
            "login",
            "-u",
            "@you:example.org",
            "--homeserver",
            "https://user:SYNTHETIC_SECRET@example.org",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--stun",
            "stun:user:SYNTHETIC_SECRET@stun.example.org:3478",
        ],
        vec![
            "connect",
            "foo",
            "-p",
            "8080",
            "--stun",
            "stuns:user:SYNTHETIC_SECRET@stun.example.org:5349",
        ],
    ] {
        let error = parse_err(&args);
        let text = error.to_string();
        assert!(
            !text.contains("SYNTHETIC_SECRET"),
            "validation error leaked secret for {args:?}: {text}"
        );
        assert!(
            !text.contains("user:SYNTHETIC_SECRET@"),
            "validation error leaked userinfo for {args:?}: {text}"
        );
    }
}

#[test]
fn validation_messages_do_not_embed_error_codes() {
    for args in [
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--stun",
            "stun:bad*host:3478",
        ],
        vec!["login", "-u", "@rene:example.org/path"],
        vec![
            "login",
            "-u",
            "@rene:example.org",
            "--homeserver",
            "https://exa*mple.org",
        ],
    ] {
        let ParseError::Validation(error) = parse_err(&args) else {
            panic!("expected validation error for {args:?}");
        };
        assert!(
            !error.message().contains("INVALID_"),
            "validation message embeds a code for {args:?}: {}",
            error.message()
        );
        assert_eq!(
            error.message(),
            error
                .to_string()
                .strip_prefix(&format!("{}: ", error.code()))
                .unwrap(),
            "message must match Display without its code prefix for {args:?}"
        );
    }
}

#[test]
fn reserved_totp_identifiers_are_rejected_as_service_names() {
    for reserved in ["2fa", "totp-v1", "--2fa", "--2fa-stdin"] {
        let error = mxcat_cli::ServiceName::new(reserved)
            .expect_err("reserved TOTP identifier must not be a service name");
        assert_eq!(error.code(), INVALID_ARGUMENT);
        assert!(
            !error.message().contains("INVALID_"),
            "reserved-name message embeds a code: {}",
            error.message()
        );
        assert!(
            error.message().contains(reserved),
            "reserved-name message must name {reserved:?}: {}",
            error.message()
        );
    }
    for args in [
        vec!["listen", "2fa", "-p", "4096"],
        vec!["connect", "totp-v1", "-p", "8080"],
        vec!["stop", "-n", "2fa"],
    ] {
        assert_invalid(&args, INVALID_ARGUMENT);
    }
}

#[test]
fn conflicting_and_duplicate_singletons_are_rejected() {
    for args in [
        vec!["listen", "foo", "-p", "4096", "-m", "--exclusive"],
        vec!["listen", "foo", "-p", "4096", "--max-clients", "2"],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--exclusive",
            "--max-clients",
            "1",
        ],
        vec!["listen", "foo", "-p", "4096", "-m", "--max-clients", "0"],
        vec!["listen", "foo", "-p", "4096", "-m", "--max-clients", "17"],
        vec!["listen", "foo", "-p", "4096", "-m", "--max-clients", "abc"],
        vec!["listen", "foo", "-p", "4096", "--target", "127.0.0.1:4096"],
        vec!["listen", "foo", "-m", "-p", "4096", "-4", "-6"],
        vec!["listen", "foo", "-p", "4096", "-v", "--quiet"],
        vec!["listen", "foo", "-p", "4096", "--log-level", "debug", "-v"],
        vec!["listen", "foo", "-p", "4096", "--log-level", "debug", "-q"],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--stun",
            "stun:stun.example.org:3478",
            "--no-stun",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--relay-only",
            "--turn",
            "off",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--relay-only",
            "--turn",
            "matrix",
            "--stun",
            "stun:stun.example.org:3478",
        ],
        vec![
            "connect",
            "foo",
            "--bind",
            "127.0.0.1:8080",
            "--interface",
            "enp3s0",
        ],
        vec!["connect", "foo", "--bind", "127.0.0.1:8080", "-p", "8080"],
        vec!["connect", "foo", "-p", "8080", "--wait", "1s", "--no-wait"],
        vec!["connect", "foo", "--target", "127.0.0.1:8080"],
        vec!["listen", "foo", "--bind", "127.0.0.1:8080"],
        vec!["listen", "foo", "-p", "4096", "--interface", "enp3s0"],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--allow-from",
            "192.168.1.0/24",
        ],
        vec!["connect", "foo", "-p", "8080", "--multi"],
        vec!["listen", "foo", "-p", "4096", "--device", "DEV"],
        vec!["connect", "foo", "-p", "8080", "-m"],
        vec!["connect", "foo", "-p", "8080", "-t", "120s"],
        vec!["connect", "foo", "-p", "8080", "--heartbeat", "20s"],
        vec!["listen", "foo", "-p", "4096", "--wait", "150s"],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--allow-from",
            "192.168.1.0/24",
        ],
    ] {
        assert_clap_or_validation_error(&args);
    }

    // Repetition is only accepted for -v, --stun and --allow-from.
    for args in [
        vec!["-q", "-q", "status"],
        vec!["--json", "--json", "status"],
        vec!["--no-color", "--no-color", "status"],
        vec!["--profile", "a", "--profile", "a", "status"],
        vec!["--profile=default", "--profile", "default", "status"],
        vec!["-c", "a.toml", "-c", "a.toml", "status"],
        vec!["--log-file", "a.log", "--log-file", "a.log", "status"],
        vec!["--log-level", "warn", "--log-level", "warn", "status"],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--heartbeat",
            "20s",
            "--heartbeat",
            "20s",
        ],
        vec!["listen", "foo", "-p", "4096", "--multi", "--multi"],
        vec!["listen", "foo", "--name", "foo", "-m", "-p", "4096"],
        vec!["connect", "foo", "--name", "foo", "-p", "8080"],
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--stun",
            "stun:a.example:1",
            "--stun",
            "stun:b.example:1",
            "--no-stun",
        ],
    ] {
        assert_clap_or_validation_error(&args);
    }
    assert_invalid(&["-vvvv", "status"], INVALID_ARGUMENT);
    assert_invalid(&["-v", "-v", "-v", "-v", "status"], INVALID_ARGUMENT);

    let repeated = parse(&[
        "connect",
        "foo",
        "--bind",
        "192.168.1.10:8080",
        "--allow-from",
        "192.168.1.0/24",
        "--allow-from",
        "192.168.2.0/24",
        "--stun",
        "stun:a.example:3478",
        "-s",
        "stun:b.example:3478",
    ]);
    let job = connect_job(&repeated);
    assert_eq!(job.allow_from.len(), 2);
    assert_eq!(job.ice.stun.len(), 2);
    assert_eq!(job.ice.stun[0].host, StunHost::Dns("a.example".to_string()));
    assert_eq!(job.ice.stun[1].host, StunHost::Dns("b.example".to_string()));

    let multi = parse(&[
        "listen",
        "foo",
        "-p",
        "4096",
        "--multi",
        "--max-clients",
        "16",
    ]);
    assert_eq!(listen_job(&multi).max_clients, 16);
    let exclusive = parse(&["listen", "foo", "-p", "4096", "--exclusive"]);
    assert_eq!(listen_job(&exclusive).mode, ListenerMode::Exclusive);
    assert_eq!(listen_job(&exclusive).max_clients, 1);

    let relay_only = parse(&[
        "connect",
        "foo",
        "-p",
        "8080",
        "--relay-only",
        "--turn",
        "matrix",
        "-4",
    ]);
    let ice = &connect_job(&relay_only).ice;
    assert!(ice.relay_only);
    assert_eq!(ice.turn, TurnMode::Matrix);
    assert_eq!(ice.family, IceFamily::Ipv4);
    assert!(ice.family_explicit);
    assert!(ice.stun.is_empty());
}

#[test]
fn name_selectors_and_service_names_are_validated() {
    for args in [
        vec!["listen"],
        vec!["listen", "-m"],
        vec!["connect"],
        vec!["connect", "-p", "8080"],
        vec!["listen", "foo", "--name", "bar"],
        vec!["listen", "--name", "foo", "bar"],
        vec!["connect", "foo", "--name", "bar"],
        vec!["discover", "foo", "--name", "bar"],
        vec!["stop"],
        vec!["stop", "--connect-only"],
        vec!["stop", "--name", "foo", "--job", "c7"],
        vec!["login"],
        vec!["approver"],
        vec!["approver", "add"],
        vec!["approver", "remove"],
        vec!["approve"],
        vec!["deny"],
        vec!["request-access"],
        vec!["trust"],
        vec!["revoke"],
        vec!["completions"],
    ] {
        assert_clap_or_validation_error(&args);
    }

    for args in [
        vec!["listen", "--name", "", "-p", "4096"],
        vec!["listen", "--name=-foo", "-p", "4096"],
        vec!["listen", "--name", "foo/bar", "-p", "4096"],
        vec!["listen", "--name", "foo bar", "-p", "4096"],
        vec!["listen", "--name", "fóo", "-p", "4096"],
        vec!["listen", "--name", &"a".repeat(64), "-p", "4096"],
        vec!["connect", "--name=-bad", "-p", "8080"],
        vec!["discover", "--name=-bad"],
        vec!["stop", "--name=-bad"],
        vec!["--profile=-bad", "status"],
        vec!["--profile", "a/b", "status"],
        vec!["--profile", &"a".repeat(64), "status"],
    ] {
        assert_invalid(&args, INVALID_ARGUMENT);
    }

    let max_name = "a".repeat(63);
    let max_invocation = parse(&["listen", "--name", &max_name, "-p", "4096"]);
    assert_eq!(listen_job(&max_invocation).name.as_str(), max_name);

    let upper = parse(&["listen", "Foo", "-p", "4096"]);
    let lower = parse(&["listen", "foo", "-p", "4096"]);
    assert_ne!(listen_job(&upper).name, listen_job(&lower).name);
    assert_eq!(listen_job(&upper).name.as_str(), "Foo");

    let all_chars = parse(&["connect", "A0._-z", "-p", "8080"]);
    assert_eq!(connect_job(&all_chars).name.as_str(), "A0._-z");

    // Retired two-positional syntax is rejected with an example of the new form.
    let old_listen = parse_err(&["listen", "foo", "4096"]);
    assert_eq!(old_listen.exit_code(), 2);
    let text = old_listen.to_string();
    assert!(text.contains("mxcat listen foo -p 4096"), "{text}");
    assert!(text.contains("--target"), "{text}");
    let old_listen_endpoint = parse_err(&["listen", "foo", "127.0.0.1:4096"]);
    assert!(
        old_listen_endpoint
            .to_string()
            .contains("mxcat listen foo --target 127.0.0.1:4096")
    );
    let old_connect = parse_err(&["connect", "foo", "8080"]);
    let text = old_connect.to_string();
    assert!(text.contains("mxcat connect foo -p 8080"), "{text}");
    assert!(text.contains("--bind"), "{text}");
    let old_connect_endpoint = parse_err(&["connect", "foo", "127.0.0.1:8080"]);
    assert!(
        old_connect_endpoint
            .to_string()
            .contains("mxcat connect foo --bind 127.0.0.1:8080")
    );
}

#[test]
fn endpoint_syntax_and_address_policy() {
    for target in [
        "127.0.0.1:4096",
        "127.1.2.3:1",
        "10.0.0.1:80",
        "10.255.255.255:65535",
        "172.16.0.1:80",
        "172.31.255.1:80",
        "192.168.1.1:80",
        "[::1]:8080",
        "[fd00::1]:8080",
        "[fc00::1]:80",
        "alpakaContainer:12345",
        "localhost:4096",
        "example.org:80",
    ] {
        let invocation = parse(&["listen", "foo", "--target", target]);
        let (host, port) = target_endpoint(&invocation);
        assert!(port >= 1);
        if target == "[::1]:8080" {
            assert_eq!(host, TargetHost::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        }
    }

    for target in [
        "8.8.8.8:80",
        "1.1.1.1:443",
        "172.32.0.1:80",
        "192.169.1.1:80",
        "100.64.0.1:80",
        "0.0.0.0:80",
        "169.254.1.1:80",
        "224.0.0.1:80",
        "239.255.255.250:1900",
        "255.255.255.255:80",
        "[::]:80",
        "[fe80::1]:80",
        "[ff02::1]:80",
        "[2001:db8::1]:80",
        "[::ffff:8.8.8.8]:80",
    ] {
        assert_invalid(
            &["listen", "foo", "--target", target],
            TARGET_ADDRESS_DENIED,
        );
    }

    // IPv4-mapped IPv6 normalizes to IPv4 before the policy check.
    let mapped = parse(&["listen", "foo", "--target", "[::ffff:127.0.0.1]:4096"]);
    let plain = parse(&["listen", "foo", "--target", "127.0.0.1:4096"]);
    assert_eq!(mapped, plain);
    let mapped_private = parse(&["listen", "foo", "--target", "[::ffff:192.168.1.1]:80"]);
    assert_eq!(
        target_endpoint(&mapped_private),
        (
            TargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            80
        )
    );

    for target in [
        "127.0.01:4096",
        "127.1:80",
        "2130706433:80",
        "0x7f000001:80",
        "0x7f.0.0.1:80",
        "01.2.3.4:80",
        "256.1.1.1:80",
        "1.2.3.4.5:80",
        "127..0.1:80",
        "::1:8080",
        "[::1]",
        "[::1]8080",
        "[::1]:80:90",
        "[127.0.0.1]:80",
        "[::1%lo]:80",
        "127.0.0.1",
        "127.0.0.1:",
        ":4096",
        "127.0.0.1:80/",
        "127.0.0.1:80/path",
        "http://127.0.0.1:80",
        "user@127.0.0.1:80",
        "127.0.0.1:80@other:80",
        "192.168.1.0/24",
        "*.local:80",
        "bad host:80",
        "bad-:80",
        "bad..host:80",
        ".bad:80",
        "bad.:80",
    ] {
        assert_invalid(&["listen", "foo", "--target", target], INVALID_ENDPOINT);
    }
    assert_invalid(&["listen", "foo", "--target=-bad:80"], INVALID_ENDPOINT);

    // Bind selectors accept only literal private/loopback IPs.
    for target in ["localhost:8080", "alpakaContainer:80", "example.org:80"] {
        assert_invalid(&["connect", "foo", "--bind", target], INVALID_ENDPOINT);
    }
    let ipv6_loopback = parse(&["connect", "foo", "--bind", "[::1]:8080"]);
    assert_eq!(
        connect_job(&ipv6_loopback).bind,
        BindSpec::Socket("[::1]:8080".parse().unwrap())
    );
    let ipv6_lan = parse(&[
        "connect",
        "foo",
        "--bind",
        "[fd00::1]:8080",
        "--allow-from",
        "fd00::/8",
    ]);
    assert_eq!(
        connect_job(&ipv6_lan).bind,
        BindSpec::Socket("[fd00::1]:8080".parse().unwrap())
    );
    let mapped_bind = parse(&[
        "connect",
        "foo",
        "--bind",
        "[::ffff:192.168.1.5]:8080",
        "--allow-from",
        "192.168.1.0/24",
    ]);
    assert_eq!(
        connect_job(&mapped_bind).bind,
        BindSpec::Socket("192.168.1.5:8080".parse().unwrap())
    );

    // Explicit loopback bind and -p normalize to the same loopback selector.
    assert_eq!(
        parse(&["connect", "foo", "--bind", "127.0.0.1:18080"]),
        parse(&["connect", "foo", "-p", "18080"])
    );

    // Default connect bind uses the offered port.
    let default_bind = parse(&["connect", "foo"]);
    assert_eq!(
        connect_job(&default_bind).bind,
        BindSpec::Loopback { port: None }
    );
    let interface_default_port = parse(&[
        "connect",
        "foo",
        "--interface",
        "enp3s0",
        "--allow-from",
        "192.168.1.0/24",
    ]);
    assert_eq!(
        connect_job(&interface_default_port).bind,
        BindSpec::Interface {
            name: "enp3s0".to_string(),
            port: None,
        }
    );

    // Listen requires exactly one of target or -p; -p expands to loopback.
    assert_invalid(&["listen", "foo"], INVALID_ARGUMENT);
    assert_invalid(
        &["listen", "foo", "--target", "127.0.0.1:4096", "-p", "4096"],
        INVALID_ARGUMENT,
    );
    let port_only = parse(&["listen", "foo", "-p", "4096"]);
    assert_eq!(
        target_endpoint(&port_only),
        (TargetHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 4096)
    );
}

#[test]
fn allow_from_policy_is_enforced() {
    assert_invalid(
        &["connect", "foo", "--bind", "192.168.50.10:18080"],
        SOURCE_POLICY_REQUIRED,
    );
    assert_invalid(
        &["connect", "foo", "--interface", "enp3s0", "-p", "18080"],
        SOURCE_POLICY_REQUIRED,
    );
    // The loopback interface is a loopback bind and uses the implicit policy.
    let loopback_interface = parse(&["connect", "foo", "--interface", "lo"]);
    let loopback_job = connect_job(&loopback_interface);
    assert_eq!(
        loopback_job.bind,
        BindSpec::Interface {
            name: "lo".to_string(),
            port: None,
        }
    );
    assert!(loopback_job.allow_from.is_empty());
    // Loopback binds reject --allow-from.
    for args in [
        vec![
            "connect",
            "foo",
            "--bind",
            "127.0.0.1:8080",
            "--allow-from",
            "192.168.50.21/32",
        ],
        vec![
            "connect",
            "foo",
            "--interface",
            "lo",
            "--allow-from",
            "192.168.50.21/32",
        ],
        vec![
            "connect",
            "foo",
            "-p",
            "8080",
            "--allow-from",
            "192.168.50.21/32",
        ],
        vec!["connect", "foo", "--allow-from", "192.168.50.21/32"],
        vec![
            "connect",
            "foo",
            "--bind",
            "127.0.0.2:8080",
            "--allow-from",
            "192.168.50.21/32",
        ],
        vec![
            "connect",
            "foo",
            "--bind",
            "[::1]:8080",
            "--allow-from",
            "fd00::/8",
        ],
    ] {
        assert_invalid(&args, INVALID_ARGUMENT);
    }

    // Family mismatch between bind and allow-from.
    assert_invalid(
        &[
            "connect",
            "foo",
            "--bind",
            "192.168.50.10:18080",
            "--allow-from",
            "fd00::/8",
        ],
        INVALID_ENDPOINT,
    );
    assert_invalid(
        &[
            "connect",
            "foo",
            "--bind",
            "[fd00::1]:8080",
            "--allow-from",
            "192.168.50.0/24",
        ],
        INVALID_ENDPOINT,
    );
    assert_invalid(
        &[
            "connect",
            "foo",
            "--interface",
            "enp3s0",
            "--allow-from",
            "fd00::/8",
        ],
        INVALID_ENDPOINT,
    );

    for cidr in [
        "0.0.0.0/0",
        "::/0",
        "8.8.8.0/24",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "192.168.0.0/15",
        "172.0.0.0/8",
        "2001:db8::/32",
        "fe80::/10",
        "ff00::/8",
        "192.168.1.0",
        "192.168.1.0/33",
        "fd00::/129",
        "192.168.1.0/-1",
        "fd00::/a",
        "example.org/24",
        "[fd00::]/8",
        "fd00::1%lo/128",
    ] {
        assert_invalid(
            &[
                "connect",
                "foo",
                "--bind",
                "192.168.50.10:18080",
                "--allow-from",
                cidr,
            ],
            INVALID_ENDPOINT,
        );
    }

    let allowed = parse(&[
        "connect",
        "foo",
        "--bind",
        "172.16.1.5:9000",
        "--allow-from",
        "172.16.0.0/12",
        "--allow-from",
        "10.0.0.5/32",
    ]);
    let prefixes = &connect_job(&allowed).allow_from;
    assert_eq!(
        prefixes[0],
        SourcePrefix {
            addr: IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)),
            prefix_len: 12
        }
    );
    assert_eq!(
        prefixes[1],
        SourcePrefix {
            addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            prefix_len: 32
        }
    );

    let ula = parse(&[
        "connect",
        "foo",
        "--bind",
        "[fd00::1]:8080",
        "--allow-from",
        "fd00::/8",
    ]);
    assert_eq!(
        connect_job(&ula).allow_from[0],
        SourcePrefix {
            addr: IpAddr::V6(Ipv6Addr::from(0xfd00_0000_0000_0000_0000_0000_0000_0000)),
            prefix_len: 8
        }
    );

    // Mapped IPv6 CIDRs normalize to their IPv4 prefix.
    let mapped = parse(&[
        "connect",
        "foo",
        "--bind",
        "192.168.50.10:18080",
        "--allow-from",
        "::ffff:192.168.50.0/120",
    ]);
    assert_eq!(
        connect_job(&mapped).allow_from[0],
        SourcePrefix {
            addr: IpAddr::V4(Ipv4Addr::new(192, 168, 50, 0)),
            prefix_len: 24,
        }
    );

    assert!(application_ip_is_permitted(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(application_ip_is_permitted(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(application_ip_is_permitted(IpAddr::V4(Ipv4Addr::new(
        192, 168, 1, 1
    ))));
    assert!(!application_ip_is_permitted(IpAddr::V4(Ipv4Addr::new(
        8, 8, 8, 8
    ))));
    assert!(!application_ip_is_permitted(IpAddr::V6(Ipv6Addr::from(
        0xfe80_0000_0000_0000_0000_0000_0000_0001
    ))));
}

#[test]
fn ice_policy_defaults_and_overrides() {
    let default = parse(&["listen", "foo", "-p", "4096"]);
    let ice = &listen_job(&default).ice;
    assert_eq!(ice.stun.len(), 1);
    assert!(!ice.stun_explicit);
    assert_eq!(ice.turn, TurnMode::Off);
    assert!(!ice.turn_explicit);
    assert_eq!(ice.family, IceFamily::Auto);
    assert!(!ice.family_explicit);
    assert_eq!(ice.stun[0].port, NonZeroU16::new(3478).unwrap());
    assert_eq!(DEFAULT_STUN_URI, "stun:stun.cloudflare.com:3478");

    for args in [
        vec!["connect", "foo", "-p", "8080", "-4"],
        vec!["connect", "foo", "-p", "8080", "--ipv4"],
    ] {
        let invocation = parse(&args);
        assert_eq!(connect_job(&invocation).ice.family, IceFamily::Ipv4);
        assert!(connect_job(&invocation).ice.family_explicit);
    }
    for args in [
        vec!["listen", "foo", "-p", "4096", "-6"],
        vec!["listen", "foo", "-p", "4096", "--ipv6"],
    ] {
        let invocation = parse(&args);
        assert_eq!(listen_job(&invocation).ice.family, IceFamily::Ipv6);
    }

    let matrix = parse(&[
        "connect",
        "foo",
        "-p",
        "8080",
        "--no-stun",
        "--turn=matrix",
        "--relay-only",
        "--ipv6",
    ]);
    let ice = &connect_job(&matrix).ice;
    assert_eq!(ice.turn, TurnMode::Matrix);
    assert!(ice.turn_explicit);
    assert!(ice.relay_only);
    assert!(ice.stun.is_empty());
    assert_eq!(ice.family, IceFamily::Ipv6);

    // --relay-only accepts --no-stun and suppresses the default STUN list.
    let no_stun_relay = parse(&[
        "listen",
        "foo",
        "-p",
        "4096",
        "--turn",
        "matrix",
        "--relay-only",
        "--no-stun",
    ]);
    assert!(listen_job(&no_stun_relay).ice.stun.is_empty());
    assert_eq!(listen_job(&no_stun_relay).ice.turn, TurnMode::Matrix);
}

#[test]
fn help_version_and_aaa_parse_offline() {
    for args in [
        vec!["--help"],
        vec!["-h"],
        vec!["--version"],
        vec!["-V"],
        vec!["listen", "--help"],
        vec!["listen", "-h"],
        vec!["connect", "--help"],
        vec!["approver", "add", "--help"],
        vec!["listen", "-V"],
        vec!["connect", "--version"],
    ] {
        let error = parse_err(&args);
        assert!(
            error.is_help_or_version(),
            "unexpected error for {args:?}: {error}"
        );
        assert_eq!(error.exit_code(), 0, "unexpected exit status for {args:?}");
        assert!(
            !error.to_string().trim().is_empty(),
            "empty output for {args:?}"
        );
    }

    let top_help = parse_err(&["--help"]).to_string();
    assert!(top_help.contains("Usage"));
    assert!(top_help.contains("listen"));
    assert!(top_help.contains("request-access"));
    let version = parse_err(&["--version"]).to_string();
    assert!(version.contains(env!("CARGO_PKG_VERSION")));
    let listen_help = parse_err(&["listen", "--help"]).to_string();
    assert!(listen_help.contains("--target"));
    assert!(listen_help.contains("--heartbeat"));
    let connect_help = parse_err(&["connect", "--help"]).to_string();
    assert!(connect_help.contains("--bind"));
    assert!(connect_help.contains("--allow-from"));
}

#[test]
fn no_long_option_abbreviation_and_equals_values() {
    for args in [
        vec!["status", "--prof", "work"],
        vec!["status", "--profi", "work"],
        vec!["listen", "foo", "--targ", "127.0.0.1:4096"],
        vec!["listen", "foo", "--hear", "20s", "-p", "4096"],
        vec!["connect", "foo", "--disc", "1s", "-p", "8080"],
        vec!["connect", "foo", "--no-wai", "-p", "8080"],
        vec!["listen", "foo", "--hel"],
    ] {
        assert_clap_or_validation_error(&args);
    }

    assert_eq!(
        parse(&["listen", "foo", "--target=127.0.0.1:4096"]),
        parse(&["listen", "foo", "--target", "127.0.0.1:4096"])
    );
    assert_eq!(
        parse(&[
            "connect",
            "foo",
            "--bind=192.168.50.10:18080",
            "--allow-from=192.168.50.0/24"
        ]),
        parse(&[
            "connect",
            "foo",
            "--bind",
            "192.168.50.10:18080",
            "--allow-from",
            "192.168.50.0/24"
        ])
    );
    assert_eq!(
        parse(&["listen", "foo", "-p", "4096", "--heartbeat=20s"]),
        parse(&["listen", "foo", "-p", "4096", "--heartbeat", "20s"])
    );
    let explicit_wait = parse(&["connect", "foo", "-p", "8080", "--wait=150s"]);
    let default_wait = parse(&["connect", "foo", "-p", "8080"]);
    assert_eq!(
        connect_job(&explicit_wait).wait,
        connect_job(&default_wait).wait
    );
    assert!(connect_job(&explicit_wait).wait_explicit);
    assert!(!connect_job(&default_wait).wait_explicit);
    let explicit_discovery = parse(&["connect", "foo", "-p", "8080", "--discovery-timeout=3s"]);
    assert_eq!(
        connect_job(&explicit_discovery).discovery_timeout,
        connect_job(&default_wait).discovery_timeout
    );
    assert!(connect_job(&explicit_discovery).discovery_timeout_explicit);
    assert!(!connect_job(&default_wait).discovery_timeout_explicit);
    assert_eq!(
        parse(&[
            "connect",
            "foo",
            "-p",
            "8080",
            "--turn=matrix",
            "--relay-only"
        ]),
        parse(&[
            "connect",
            "foo",
            "-p",
            "8080",
            "--turn",
            "matrix",
            "--relay-only"
        ])
    );
    assert_eq!(
        parse(&["status", "--profile=work"]),
        parse(&["status", "--profile", "work"])
    );
}

#[test]
fn non_utf8_paths_and_double_dash_terminator() {
    let non_utf8_config = OsString::from_vec(b"cfg-\xff.toml".to_vec());
    let non_utf8_log = OsString::from_vec(b"log-\xfe.txt".to_vec());
    let argv: Vec<OsString> = vec![
        OsString::from("mxcat"),
        OsString::from("--config"),
        non_utf8_config.clone(),
        OsString::from("--log-file"),
        non_utf8_log.clone(),
        OsString::from("status"),
    ];
    let invocation = parse_invocation_from(argv).expect("non-UTF-8 paths must parse");
    let config = invocation.config.expect("config path");
    let log_file = invocation.log.log_file.expect("log file path");
    assert_eq!(config.as_os_str().as_bytes(), b"cfg-\xff.toml");
    assert_eq!(log_file.as_os_str().as_bytes(), b"log-\xfe.txt");
    assert_eq!(config, PathBuf::from(non_utf8_config));
    assert_eq!(log_file, PathBuf::from(non_utf8_log));

    // Leading-dash option values must use the attached long form; -- only
    // terminates option parsing for positionals.
    let attached = parse(&[
        "--config=-leading.toml",
        "--log-file=-leading.log",
        "status",
    ]);
    assert_eq!(attached.config, Some(PathBuf::from("-leading.toml")));
    assert_eq!(attached.log.log_file, Some(PathBuf::from("-leading.log")));
    assert_clap_or_validation_error(&["--config", "--", "-leading.toml", "status"]);

    // -- terminates option parsing for the service name.
    assert_eq!(
        parse(&["listen", "-m", "-p", "4096", "--", "foo"]),
        parse(&["listen", "foo", "-p", "4096", "-m"])
    );
    assert_eq!(
        parse(&["connect", "-p", "8080", "--", "foo"]),
        parse(&["connect", "foo", "-p", "8080"])
    );
    // Options after -- are not treated as global options.
    assert_clap_or_validation_error(&["listen", "-p", "4096", "--", "foo", "-vv"]);
}

#[test]
fn clap_model_and_normalize_are_usable_separately() {
    let raw = Cli::try_parse_from([
        "mxcat",
        "-vv",
        "listen",
        "foo",
        "--target",
        "127.0.0.1:4096",
        "-m",
    ])
    .expect("clap parse");
    let invocation = raw.into_invocation().expect("normalize");
    assert_eq!(
        invocation.action,
        parse(&["-vv", "listen", "foo", "--target", "127.0.0.1:4096", "-m"]).action
    );
}

#[test]
fn error_codes_are_stable_and_actionable() {
    let error: CliError = mxcat_cli::normalize(
        Cli::try_parse_from(["mxcat", "connect", "foo", "--bind", "192.168.1.10:8080"])
            .expect("clap parse"),
    )
    .unwrap_err();
    assert_eq!(error.code(), SOURCE_POLICY_REQUIRED);
    assert_eq!(error.exit_code(), 2);
    assert_eq!(
        error.message(),
        error
            .to_string()
            .strip_prefix("SOURCE_POLICY_REQUIRED: ")
            .unwrap()
    );

    let target_error = parse_err(&["listen", "foo", "--target", "8.8.8.8:80"]);
    assert_eq!(target_error.validation_code(), Some(TARGET_ADDRESS_DENIED));

    let endpoint_error = parse_err(&["listen", "foo", "--target", "127.0.01:4096"]);
    assert_eq!(endpoint_error.validation_code(), Some(INVALID_ENDPOINT));
}

#[test]
fn login_device_name_is_validated_and_bounded() {
    let parsed = parse(&[
        "login",
        "-u",
        "@rene:example.org",
        "--device-name",
        "mxcat@laptop",
    ]);
    match parsed.action {
        Action::Login(spec) => {
            assert_eq!(spec.device_name.as_deref(), Some("mxcat@laptop"));
        }
        other => panic!("unexpected action {other:?}"),
    }
    let equals = parse(&[
        "login",
        "-u",
        "@rene:example.org",
        "--device-name=mxcat @ workstation",
    ]);
    match equals.action {
        Action::Login(spec) => {
            assert_eq!(spec.device_name.as_deref(), Some("mxcat @ workstation"));
        }
        other => panic!("unexpected action {other:?}"),
    }
    let max = "é".repeat(100);
    let max_args = [
        "login",
        "-u",
        "@rene:example.org",
        "--device-name",
        max.as_str(),
    ];
    assert!(run(&max_args).is_ok());
    let too_long = "é".repeat(101);
    assert_invalid(
        &[
            "login",
            "-u",
            "@rene:example.org",
            "--device-name",
            too_long.as_str(),
        ],
        INVALID_ARGUMENT,
    );
    for invalid in [
        "",
        " leading",
        "trailing ",
        "line\nbreak",
        "tab\tname",
        "nul\0name",
    ] {
        assert_invalid(
            &["login", "-u", "@rene:example.org", "--device-name", invalid],
            INVALID_ARGUMENT,
        );
    }
}

#[test]
fn login_matrix_id_and_homeserver_are_validated_before_resolution() {
    let local_255 = "a".repeat(242);
    let user_255 = format!("@{local_255}:example.org");
    assert_eq!(user_255.len(), 255);
    let parsed = parse(&[
        "login",
        "-u",
        user_255.as_str(),
        "--homeserver",
        "https://matrix.example.org",
    ]);
    match parsed.action {
        Action::Login(spec) => {
            assert_eq!(spec.user, user_255);
            assert_eq!(
                spec.homeserver.as_deref(),
                Some("https://matrix.example.org")
            );
        }
        other => panic!("unexpected action {other:?}"),
    }

    let local_256 = "a".repeat(243);
    let user_256 = format!("@{local_256}:example.org");
    assert_eq!(user_256.len(), 256);
    assert_invalid(&["login", "-u", user_256.as_str()], INVALID_ARGUMENT);

    for (user, url) in [
        ("@rene:example.org", "https://example.org"),
        ("@rene:example.org", "https://matrix.example.org"),
        (
            "@rene:example.org",
            "https://matrix.example.org:8448/base/path",
        ),
        ("@rene:helmholtz.cloud", "https://matrix.helmholtz.cloud"),
        ("@rene:matrix.org", "https://matrix.org"),
    ] {
        let invocation = parse(&["login", "-u", user, "--homeserver", url]);
        match invocation.action {
            Action::Login(spec) => assert_eq!(spec.homeserver.as_deref(), Some(url)),
            other => panic!("unexpected action {other:?}"),
        }
    }

    for (user, url) in [
        ("@rene:example.org", "https://evil.example.com"),
        ("@rene:example.org", "https://notexample.org"),
        ("@rene:example.org", "https://matrix.example.org.evil.com"),
        ("@rene:example.org", "https://example.org.evil.com"),
        ("@rene:[2001:db8::1]", "https://[2001:db8::2]"),
    ] {
        assert_invalid(
            &["login", "-u", user, "--homeserver", url],
            INVALID_ARGUMENT,
        );
    }
}

#[test]
fn opaque_selector_bounds_match_runtime_contracts() {
    let device_max = "D".repeat(255);
    assert!(run(&["trust", "--device", device_max.as_str()]).is_ok());
    assert!(
        run(&[
            "connect",
            "foo",
            "-p",
            "8080",
            "--device",
            device_max.as_str()
        ])
        .is_ok()
    );
    let device_over = "D".repeat(256);
    for prefix in [
        vec!["trust", "--device"],
        vec!["revoke", "--device"],
        vec!["verify", "--device"],
        vec!["approver", "add", "--device"],
        vec!["approver", "remove", "--device"],
        vec!["request-access", "--device"],
        vec!["connect", "foo", "-p", "8080", "--device"],
    ] {
        let mut argv = prefix;
        argv.push(device_over.as_str());
        assert_invalid(&argv, INVALID_ARGUMENT);
    }

    let job_max = format!("a{}", "b".repeat(63));
    assert_eq!(job_max.len(), 64);
    assert!(run(&["stop", "--job", job_max.as_str()]).is_ok());
    let job_over = format!("a{}", "b".repeat(64));
    assert_eq!(job_over.len(), 65);
    assert_invalid(&["stop", "--job", job_over.as_str()], INVALID_ARGUMENT);
    assert_invalid(&["stop", "--job=-leading"], INVALID_ARGUMENT);
    for invalid in [".dot", "_under", "bad id", "bad/id", "bad:id"] {
        assert_invalid(&["stop", "--job", invalid], INVALID_ARGUMENT);
    }

    let request_max = "r".repeat(128);
    assert!(run(&["approve", "--request", request_max.as_str()]).is_ok());
    assert!(run(&["deny", "--request", request_max.as_str()]).is_ok());
    let request_over = "r".repeat(129);
    assert_invalid(
        &["approve", "--request", request_over.as_str()],
        INVALID_ARGUMENT,
    );
    assert_invalid(
        &["deny", "--request", request_over.as_str()],
        INVALID_ARGUMENT,
    );
    assert_invalid(&["approve", "--request", "bad\nid"], INVALID_ARGUMENT);
    assert_invalid(&["deny", "--request", ""], INVALID_ARGUMENT);
}
