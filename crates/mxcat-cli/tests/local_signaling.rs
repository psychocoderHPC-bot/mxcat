// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Local-signaling CLI contract, output schema and IPC dispatch tests.

mod common;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;

use common::{TestEnv, output_text};
use mxcat_cli::cli::{
    Action, DEFAULT_STARTUP_TIMEOUT_MS, DurationMs, INVALID_ARGUMENT, INVALID_DURATION,
    INVALID_ENDPOINT, INVALID_SPEC, LOCAL_POLICY_UNSUPPORTED, ParseError, ParsedInvocation, Shell,
    SignalingMode, TurnMode, parse_invocation_from, signal_ip_is_permitted,
};
use mxcat_cli::config::{ResolvedInvocation, resolve_invocation_with_env};
use mxcat_cli::output::{
    ErrorEvent, LocalJobFields, ReadyEvent, ResultEvent, StatusEvent, StatusJob,
    completion_script_string, error_metadata, exit_status_for_error_code, man_page,
};
use mxcat_runtime::{IpcResult, JobInfo};
use serde_json::Value;

fn parse(args: &[&str]) -> ParsedInvocation {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(OsString::from("mxcat"));
    argv.extend(args.iter().map(OsString::from));
    parse_invocation_from(argv).unwrap_or_else(|error| panic!("parse {args:?}: {error}"))
}

fn parse_err(args: &[&str]) -> ParseError {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(OsString::from("mxcat"));
    argv.extend(args.iter().map(OsString::from));
    match parse_invocation_from(argv) {
        Ok(invocation) => panic!("expected failure for {args:?}, got {invocation:?}"),
        Err(error) => error,
    }
}

fn assert_validation_error(args: &[&str], code: &str, exit: i32) {
    let error = parse_err(args);
    assert_eq!(error.exit_code(), exit, "{args:?}: {error}");
    match error {
        ParseError::Validation(validation) => {
            assert_eq!(validation.code(), code, "{args:?}: {validation}");
            assert_eq!(validation.exit_code(), exit, "{args:?}");
        }
        ParseError::Clap(error) => panic!("expected validation error {code}, got clap: {error}"),
    }
}

fn signaling_of(invocation: &ParsedInvocation) -> &mxcat_cli::SignalingConfig {
    &invocation.signaling
}

#[test]
fn local_signaling_args_normalize_by_role_and_mode() {
    let direct_listen = parse(&[
        "listen",
        "foo",
        "-p",
        "18080",
        "--signaling",
        "direct",
        "--signal-bind",
        "127.0.0.1:19000",
        "--identity-dir",
        "/tmp/mxcat-listener",
        "--ice-interface",
        "lo",
    ]);
    let signaling = signaling_of(&direct_listen);
    assert_eq!(signaling.mode, SignalingMode::Direct);
    assert_eq!(signaling.signal_bind.as_deref(), Some("127.0.0.1:19000"));
    assert!(signaling.peer.is_none());
    assert_eq!(signaling.ice_interface.as_deref(), Some("lo"));
    assert_eq!(
        signaling.identity_dir.as_deref(),
        Some("/tmp/mxcat-listener")
    );
    assert!(signaling.startup_timeout.is_none());
    assert!(signaling.signal_port.is_none());
    match &direct_listen.action {
        Action::Listen(job) => {
            assert!(job.ice.stun.is_empty());
            assert!(job.ice.stun_explicit);
            assert_eq!(job.ice.turn, TurnMode::Off);
            assert!(job.ice.turn_explicit);
            assert!(!job.ice.relay_only);
        }
        other => panic!("unexpected action {other:?}"),
    }

    let erased_connect = parse(&[
        "connect",
        "foo",
        "-p",
        "8080",
        "--signaling",
        "direct",
        "--peer",
        "127.0.0.1:19000",
        "--identity-dir",
        "/tmp/mxcat-connector",
        "--no-stun",
        "--turn",
        "off",
    ]);
    let signaling = signaling_of(&erased_connect);
    assert_eq!(signaling.peer.as_deref(), Some("127.0.0.1:19000"));
    assert_eq!(
        signaling.startup_timeout,
        Some(DurationMs::from_millis(DEFAULT_STARTUP_TIMEOUT_MS))
    );

    let mdns_listen = parse(&[
        "listen",
        "foo",
        "-p",
        "18080",
        "--signaling",
        "mdns",
        "--signal-interface",
        "eth0",
        "--identity-dir",
        "/tmp/mxcat-listener",
    ]);
    let signaling = signaling_of(&mdns_listen);
    assert_eq!(signaling.mode, SignalingMode::Mdns);
    assert_eq!(signaling.signal_interface.as_deref(), Some("eth0"));
    assert_eq!(signaling.signal_port, Some(0));
    assert!(signaling.peer.is_none());
    assert!(signaling.signal_bind.is_none());

    let mdns_discover = parse(&[
        "discover",
        "foo",
        "--signaling",
        "mdns",
        "--signal-interface",
        "eth0",
        "--identity-dir",
        "/tmp/mxcat-connector",
        "--startup-timeout",
        "10s",
        "--json",
    ]);
    let signaling = signaling_of(&mdns_discover);
    assert_eq!(
        signaling.startup_timeout,
        Some(DurationMs::from_millis(10_000))
    );
    assert!(signaling.signal_port.is_none());

    let matrix = parse(&["listen", "foo", "-p", "4096"]);
    assert_eq!(signaling_of(&matrix).mode, SignalingMode::Matrix);
    assert!(!signaling_of(&matrix).is_local());
    assert!(signaling_of(&matrix).identity_dir.is_none());
}

#[test]
fn relative_identity_dir_is_absolutized_at_parse_time() {
    let invocation = parse(&[
        "listen",
        "foo",
        "-p",
        "18080",
        "--signaling",
        "direct",
        "--signal-bind",
        "127.0.0.1:19000",
        "--identity-dir",
        "relative/identity",
    ]);
    let expected = std::env::current_dir()
        .expect("current dir")
        .join("relative/identity");
    assert_eq!(
        invocation.signaling.identity_dir.as_deref(),
        expected.to_str()
    );
}

#[test]
fn local_direct_signaling_accepts_ipv4_link_local_and_rejects_ipv6_link_local() {
    let bind = parse(&[
        "listen",
        "foo",
        "-p",
        "18080",
        "--signaling",
        "direct",
        "--signal-bind",
        "169.254.10.20:19000",
        "--identity-dir",
        "/tmp/mxcat-listener",
        "--ice-interface",
        "eth0",
    ]);
    assert_eq!(
        signaling_of(&bind).signal_bind.as_deref(),
        Some("169.254.10.20:19000")
    );

    let peer_v4 = parse(&[
        "discover",
        "foo",
        "--signaling",
        "direct",
        "--peer",
        "169.254.10.20:19000",
        "--identity-dir",
        "/tmp/mxcat-connector",
    ]);
    assert_eq!(
        signaling_of(&peer_v4).peer.as_deref(),
        Some("169.254.10.20:19000")
    );

    for peer in [
        "[fe80::1]:19000",
        "[fe80::1%1]:19000",
        "[fe80::1%eth0]:19000",
    ] {
        assert_validation_error(
            &[
                "connect",
                "foo",
                "--signaling",
                "direct",
                "--peer",
                peer,
                "--identity-dir",
                "/tmp/mxcat-connector",
            ],
            INVALID_ENDPOINT,
            2,
        );
    }
    for bind in ["[fe80::1]:19000", "[fe80::1%1]:19000"] {
        assert_validation_error(
            &[
                "listen",
                "foo",
                "-p",
                "18080",
                "--signaling",
                "direct",
                "--signal-bind",
                bind,
                "--identity-dir",
                "/tmp/mxcat-listener",
                "--ice-interface",
                "eth0",
            ],
            INVALID_ENDPOINT,
            2,
        );
    }

    assert!(signal_ip_is_permitted("169.254.1.1".parse().unwrap()));
    assert!(signal_ip_is_permitted(
        "::ffff:169.254.1.1".parse().unwrap()
    ));
    assert!(!signal_ip_is_permitted("fe80::1".parse().unwrap()));
    assert!(signal_ip_is_permitted("192.168.1.1".parse().unwrap()));
    assert!(!signal_ip_is_permitted("8.8.8.8".parse().unwrap()));
    assert!(!signal_ip_is_permitted("0.0.0.0".parse().unwrap()));
    assert!(!signal_ip_is_permitted("224.0.0.251".parse().unwrap()));
    assert!(!signal_ip_is_permitted("ff02::1".parse().unwrap()));
    assert!(!signal_ip_is_permitted("2001:db8::1".parse().unwrap()));

    // Application targets still reject link-local addresses.
    let target = parse_err(&["listen", "foo", "--target", "169.254.1.1:80"]);
    assert_eq!(target.exit_code(), 2);
}

#[test]
fn local_signaling_rejects_invalid_combinations_before_daemon() {
    for args in [
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "direct",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "connect",
            "foo",
            "--signaling",
            "direct",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "discover",
            "foo",
            "--signaling",
            "direct",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "direct",
            "--signal-bind",
            "127.0.0.1:19000",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "connect",
            "foo",
            "--signaling",
            "direct",
            "--signal-bind",
            "127.0.0.1:19000",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "discover",
            "foo",
            "--signaling",
            "direct",
            "--signal-bind",
            "127.0.0.1:19000",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "mdns",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "connect",
            "foo",
            "--signaling",
            "mdns",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "discover",
            "foo",
            "--signaling",
            "mdns",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "direct",
            "--signal-bind",
            "127.0.0.1:19000",
        ],
        vec![
            "discover",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "connect",
            "foo",
            "--signaling",
            "mdns",
            "--signal-interface",
            "eth0",
            "--signal-port",
            "19000",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "direct",
            "--signal-bind",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
            "--startup-timeout",
            "5s",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "direct",
            "--signal-bind",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
            "--signal-interface",
            "eth0",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signal-bind",
            "127.0.0.1:19000",
        ],
        vec![
            "discover",
            "foo",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
            "--discovery-timeout",
            "3s",
        ],
        vec![
            "connect",
            "foo",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
            "--discovery-timeout",
            "3s",
        ],
    ] {
        assert_validation_error(&args, INVALID_ARGUMENT, 2);
    }

    for args in [
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "direct",
            "--signal-bind",
            "0.0.0.0:19000",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "direct",
            "--signal-bind",
            "192.0.2.1:19000",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "connect",
            "foo",
            "--signaling",
            "direct",
            "--peer",
            "224.0.0.251:19000",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "connect",
            "foo",
            "--signaling",
            "direct",
            "--peer",
            "192.0.2.1:19000",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "connect",
            "foo",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:0",
            "--identity-dir",
            "/tmp/id",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "mdns",
            "--signal-interface",
            "eth0",
            "--signal-port",
            "70000",
            "--identity-dir",
            "/tmp/id",
        ],
    ] {
        assert_validation_error(&args, INVALID_ENDPOINT, 2);
    }
    let zero_port_bind = vec![
        "listen",
        "foo",
        "-p",
        "18080",
        "--signaling",
        "direct",
        "--signal-bind",
        "127.0.0.1:0",
        "--identity-dir",
        "/tmp/id",
    ];
    assert_validation_error(&zero_port_bind, INVALID_SPEC, 2);
    for args in [
        vec![
            "discover",
            "foo",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
            "--startup-timeout",
            "0s",
        ],
        vec![
            "discover",
            "foo",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
            "--startup-timeout",
            "2h",
        ],
        vec![
            "connect",
            "foo",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
            "--startup-timeout",
            "10ms",
        ],
    ] {
        assert_validation_error(&args, INVALID_DURATION, 2);
    }
    let memory = parse_err(&["listen", "foo", "-p", "18080", "--signaling", "memory"]);
    assert_eq!(memory.exit_code(), 2);

    for args in [
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "direct",
            "--signal-bind",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
            "--stun",
            "stun:127.0.0.1:3478",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "direct",
            "--signal-bind",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
            "--turn",
            "matrix",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "direct",
            "--signal-bind",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
            "--turn",
            "matrix",
            "--relay-only",
        ],
        vec![
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "direct",
            "--signal-bind",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
            "--relay-only",
        ],
        vec![
            "connect",
            "foo",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/id",
            "--device",
            "DEVICE1",
        ],
    ] {
        assert_validation_error(&args, LOCAL_POLICY_UNSUPPORTED, 10);
    }
}

fn resolve_with_config(
    invocation: &ParsedInvocation,
    env_pairs: &[(&str, &str)],
) -> ResolvedInvocation {
    let env: BTreeMap<String, String> = env_pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    resolve_invocation_with_env(invocation, &env).expect("resolve invocation")
}

#[test]
fn local_mode_ignores_inherited_matrix_stun_turn_defaults() {
    let env = TestEnv::new();
    let config_dir = env.config_home.join("mxcat");
    fs::create_dir_all(&config_dir).expect("create config dir");
    fs::write(
        config_dir.join("config.toml"),
        "[ice]\nstun = [\"stun:stun.example.org:3478\"]\nturn = \"matrix\"\n",
    )
    .expect("write config");
    let invocation = parse(&[
        "listen",
        "foo",
        "-p",
        "18080",
        "--signaling",
        "direct",
        "--signal-bind",
        "127.0.0.1:19000",
        "--identity-dir",
        "/tmp/mxcat-listener",
    ]);
    let resolved = resolve_with_config(
        &invocation,
        &[
            ("HOME", env.home.to_str().unwrap()),
            ("XDG_CONFIG_HOME", env.config_home.to_str().unwrap()),
            ("MXCAT_STUN", "stun:stun.other.example:3478"),
            ("MXCAT_TURN", "matrix"),
        ],
    );
    let action = resolved.effective_action();
    match action {
        Action::Listen(job) => {
            assert!(
                job.ice.stun.is_empty(),
                "local mode kept STUN: {:?}",
                job.ice
            );
            assert_eq!(job.ice.turn, TurnMode::Off);
            assert!(!job.ice.relay_only);
        }
        other => panic!("unexpected action {other:?}"),
    }
    assert!(resolved.settings.ice.stun.is_empty());
    assert_eq!(resolved.settings.ice.turn, TurnMode::Off);
}

#[test]
fn local_status_ready_and_result_outputs_extend_schema1_only_for_local() {
    let local_config = parse(&[
        "listen",
        "foo",
        "-p",
        "18080",
        "--signaling",
        "direct",
        "--signal-bind",
        "127.0.0.1:19000",
        "--identity-dir",
        "/tmp/mxcat-listener",
    ])
    .signaling;
    let mut job = JobInfo {
        job: "ll1".into(),
        name: "foo".into(),
        role: "listener".into(),
        state: "listening".into(),
        local_port: None,
        service_port: Some(18080),
        peer: None,
        path: None,
        age_seconds: 2,
        streams: 0,
        bytes_in: 0,
        bytes_out: 0,
        observed_candidates: Vec::new(),
        backend: Some("direct".into()),
        principal_kind: Some("local".into()),
        signaling_endpoint: Some("127.0.0.1:19000".into()),
        signaling_port: Some(19000),
        signal_interface: None,
        ice_interfaces: vec!["lo".into()],
        selected_pair_local_type: Some("host".into()),
        selected_pair_remote_type: Some("host".into()),
        selected_pair_local_interface: Some("lo".into()),
        selected_pair_local_address: Some("127.0.0.1:50000".into()),
        selected_pair_remote_address: Some("127.0.0.1:50001".into()),
        effective_tcp_bind: Some("127.0.0.1:28080".into()),
        sessions: Some(1),
        accepted: Some(2),
        denied: Some(1),
        open_requests: Some(3),
        target_dials: Some(2),
        last_error_code: Some("LOCAL_POLICY_VIOLATION".into()),
    };
    let outcome = mxcat_cli::render::render_ipc_result_with_signaling(
        IpcResult::Status {
            jobs: vec![job.clone()],
        },
        Some(&local_config),
    );
    let Some(mxcat_cli::render::OutputEvent::Status(status_event)) = outcome.event else {
        panic!("expected status event");
    };
    let json: Value = serde_json::from_str(&status_event.to_json_line()).expect("status json");
    assert_eq!(json["schema"], 1);
    let row = &json["jobs"][0];
    assert_eq!(row["backend"], "direct");
    assert_eq!(row["principal_kind"], "local");
    assert_eq!(row["signaling_endpoint"], "127.0.0.1:19000");
    assert_eq!(row["signaling_port"], 19000);
    assert_eq!(row["ice_interfaces"][0], "lo");
    assert_eq!(row["selected_pair_local_type"], "host");
    assert_eq!(row["selected_pair_local_address"], "127.0.0.1:50000");
    assert_eq!(row["effective_tcp_bind"], "127.0.0.1:28080");
    assert_eq!(row["sessions"], 1);
    assert_eq!(row["accepted"], 2);
    assert_eq!(row["denied"], 1);
    assert_eq!(row["open_requests"], 3);
    assert_eq!(row["target_dials"], 2);
    assert_eq!(row["last_error_code"], "LOCAL_POLICY_VIOLATION");
    let human = status_event.render_human(false);
    assert!(human.contains("BACKEND"));
    assert!(human.contains("direct"));
    assert!(human.contains("SIGNALING"));
    assert!(human.contains("127.0.0.1:19000"));

    // Non-owner status: runtime already omits address-bearing owner fields.
    job.signaling_endpoint = None;
    job.selected_pair_local_address = None;
    job.selected_pair_remote_address = None;
    job.effective_tcp_bind = None;
    let outcome = mxcat_cli::render::render_ipc_result_with_signaling(
        IpcResult::Status { jobs: vec![job] },
        Some(&local_config),
    );
    let Some(mxcat_cli::render::OutputEvent::Status(status_event)) = outcome.event else {
        panic!("expected status event");
    };
    let json: Value = serde_json::from_str(&status_event.to_json_line()).expect("status json");
    let row = &json["jobs"][0];
    assert_eq!(row["backend"], "direct");
    assert_eq!(row["signaling_port"], 19000);
    assert!(row.get("signaling_endpoint").is_none());
    assert!(row.get("selected_pair_local_address").is_none());
    assert!(row.get("effective_tcp_bind").is_none());

    // Matrix job shape remains unchanged (no local keys).
    let matrix_job = JobInfo {
        job: "c7".into(),
        name: "bar".into(),
        role: "connect".into(),
        state: "active".into(),
        local_port: Some(8080),
        service_port: Some(4096),
        peer: Some("WORK_ID".into()),
        path: Some("direct".into()),
        age_seconds: 4,
        streams: 1,
        bytes_in: 10,
        bytes_out: 20,
        observed_candidates: Vec::new(),
        backend: None,
        principal_kind: None,
        signaling_endpoint: None,
        signaling_port: None,
        signal_interface: None,
        ice_interfaces: Vec::new(),
        selected_pair_local_type: None,
        selected_pair_remote_type: None,
        selected_pair_local_interface: None,
        selected_pair_local_address: None,
        selected_pair_remote_address: None,
        effective_tcp_bind: None,
        sessions: None,
        accepted: None,
        denied: None,
        open_requests: None,
        target_dials: None,
        last_error_code: None,
    };
    let outcome = mxcat_cli::render::render_ipc_result(IpcResult::Status {
        jobs: vec![matrix_job],
    });
    let Some(mxcat_cli::render::OutputEvent::Status(status_event)) = outcome.event else {
        panic!("expected status event");
    };
    let json: Value = serde_json::from_str(&status_event.to_json_line()).expect("status json");
    let row = &json["jobs"][0];
    for key in [
        "backend",
        "principal_kind",
        "signaling_endpoint",
        "signaling_port",
        "signal_interface",
        "ice_interfaces",
        "selected_pair_local_type",
        "selected_pair_remote_type",
        "selected_pair_local_interface",
        "selected_pair_local_address",
        "selected_pair_remote_address",
        "effective_tcp_bind",
        "sessions",
        "accepted",
        "denied",
        "open_requests",
        "target_dials",
        "last_error_code",
    ] {
        assert!(
            row.get(key).is_none(),
            "Matrix status leaked local key {key}"
        );
    }

    let fields = LocalJobFields::from_job_info(&job_for_local_fields()).expect("local fields");
    let ready = ReadyEvent::new(
        "lc1",
        "foo",
        "127.0.0.1:28080",
        "listener.mxcat.test",
        "direct",
    )
    .with_local_fields(fields.clone());
    let json: Value = serde_json::from_str(&ready.to_json_line()).expect("ready json");
    assert_eq!(json["schema"], 1);
    assert_eq!(json["event"], "ready");
    assert_eq!(json["backend"], "direct");
    assert_eq!(json["principal_kind"], "local");
    assert_eq!(json["effective_tcp_bind"], "127.0.0.1:28080");
    assert!(ready.render_human(false).contains("backend=direct"));
    assert!(ready.render_human(false).contains("principal_kind=local"));

    let matrix_ready = ReadyEvent::new("c7", "foo", "127.0.0.1:8080", "WORK_ID", "direct");
    assert_eq!(
        matrix_ready.to_json_line(),
        "{\"schema\":1,\"event\":\"ready\",\"job\":\"c7\",\"name\":\"foo\",\"local\":\"127.0.0.1:8080\",\"peer\":\"WORK_ID\",\"path\":\"direct\"}\n"
    );

    let local_result = ResultEvent::new(
        "discover",
        "foo availability=available backend=direct principal_kind=local",
    )
    .with_local("direct", "local");
    let json: Value = serde_json::from_str(&local_result.to_json_line()).expect("result json");
    assert_eq!(json["backend"], "direct");
    assert_eq!(json["principal_kind"], "local");
    let matrix_result = ResultEvent::new("stop", "stopped c7");
    let json: Value = serde_json::from_str(&matrix_result.to_json_line()).expect("result json");
    assert!(json.get("backend").is_none());
    assert!(json.get("principal_kind").is_none());

    // Empty local metadata is omitted entirely.
    let empty = StatusEvent::with_local(
        vec![StatusJob {
            job: "j1".into(),
            role: "listener".into(),
            name: "foo".into(),
            local_port: None,
            service_port: Some(18080),
            peer: None,
            path: None,
            state: "listening".into(),
            age_seconds: 0,
            streams: 0,
            bytes_in: 0,
            bytes_out: 0,
            observed_candidates: Vec::new(),
        }],
        vec![None],
    );
    let json: Value = serde_json::from_str(&empty.to_json_line()).expect("status json");
    assert!(json["jobs"][0].get("backend").is_none());
}

fn job_for_local_fields() -> JobInfo {
    JobInfo {
        job: "lc1".into(),
        name: "foo".into(),
        role: "connect".into(),
        state: "active".into(),
        local_port: Some(28080),
        service_port: Some(18080),
        peer: Some("listener.mxcat.test".into()),
        path: Some("direct".into()),
        age_seconds: 1,
        streams: 0,
        bytes_in: 0,
        bytes_out: 0,
        observed_candidates: Vec::new(),
        backend: Some("direct".into()),
        principal_kind: Some("local".into()),
        signaling_endpoint: Some("127.0.0.1:19000".into()),
        signaling_port: Some(19000),
        signal_interface: None,
        ice_interfaces: vec!["lo".into()],
        selected_pair_local_type: Some("host".into()),
        selected_pair_remote_type: Some("host".into()),
        selected_pair_local_interface: Some("lo".into()),
        selected_pair_local_address: Some("127.0.0.1:50000".into()),
        selected_pair_remote_address: Some("127.0.0.1:50001".into()),
        effective_tcp_bind: Some("127.0.0.1:28080".into()),
        sessions: Some(1),
        accepted: Some(1),
        denied: Some(0),
        open_requests: Some(1),
        target_dials: Some(1),
        last_error_code: None,
    }
}

#[test]
fn local_error_codes_metadata_and_docs_cover_flags() {
    for (code, exit) in [
        ("LOCAL_POLICY_UNSUPPORTED", 10),
        ("LOCAL_SIGNALING_UNSUPPORTED", 10),
        ("LOCAL_POLICY_VIOLATION", 10),
        ("AUTH_UNSUPPORTED", 10),
        ("ICE_INTERFACE_REQUIRED", 2),
        ("UNSUPPORTED_FEATURE", 10),
        ("INVALID_SPEC", 2),
    ] {
        assert_eq!(exit_status_for_error_code(code), exit, "{code}");
        let metadata = error_metadata(code);
        assert_eq!(metadata.exit_status, exit);
        assert!(!metadata.recovery.is_empty());
        let event = ErrorEvent::new(code, "detail");
        assert_eq!(event.exit_status, exit);
    }
    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
        let script = completion_script_string(shell);
        for flag in [
            "--signaling",
            "--signal-bind",
            "--peer",
            "--signal-interface",
            "--signal-port",
            "--ice-interface",
            "--identity-dir",
            "--startup-timeout",
        ] {
            let needle = if shell == Shell::Fish {
                format!("-l {}", flag.trim_start_matches("--"))
            } else {
                flag.to_owned()
            };
            assert!(
                script.contains(&needle),
                "{shell:?} completion missing {flag}"
            );
        }
    }
    let man = String::from_utf8(man_page().expect("man page"))
        .expect("man UTF-8")
        .replace("\\-", "-");
    for flag in [
        "--signaling",
        "--signal-bind",
        "--peer",
        "--signal-interface",
        "--signal-port",
        "--ice-interface",
        "--identity-dir",
        "--startup-timeout",
    ] {
        assert!(man.contains(flag), "man page missing {flag}");
    }
}

#[cfg(not(feature = "local-signaling"))]
#[test]
fn feature_off_rejects_local_commands_before_daemon_state() {
    let env = TestEnv::new();
    for args in [
        vec![
            "--profile",
            "lab-off",
            "--json",
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "direct",
            "--signal-bind",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/mxcat-listener",
        ],
        vec![
            "--profile",
            "lab-off",
            "--json",
            "connect",
            "foo",
            "--bind",
            "127.0.0.1:28080",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/mxcat-connector",
        ],
        vec![
            "--profile",
            "lab-off",
            "--json",
            "discover",
            "foo",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/mxcat-connector",
            "--startup-timeout",
            "1s",
        ],
        vec![
            "--profile",
            "lab-off",
            "--json",
            "discover",
            "foo",
            "--signaling",
            "mdns",
            "--signal-interface",
            "lo",
            "--identity-dir",
            "/tmp/mxcat-connector",
            "--startup-timeout",
            "1s",
        ],
    ] {
        let output = env.run(&args);
        let code = output.status.code();
        let (stdout, stderr) = output_text(&output);
        assert_eq!(
            code,
            Some(10),
            "args {args:?} stdout {stdout} stderr {stderr}"
        );
        assert!(
            stdout.is_empty(),
            "feature-off local command wrote stdout: {stdout}"
        );
        let line: Value = serde_json::from_str(stderr.trim()).expect("error JSON");
        assert_eq!(line["event"], "error");
        assert_eq!(line["code"], "LOCAL_SIGNALING_UNSUPPORTED");
        assert_eq!(line["exit_status"], 10);
        assert!(
            line["message"]
                .as_str()
                .unwrap()
                .contains("local-signaling")
        );
        assert!(!stderr.contains("LOGIN_REQUIRED"));
        assert!(!stderr.contains("STORE_LOCKED"));
    }
    let memory = env.run(&[
        "--profile",
        "lab-off",
        "--json",
        "listen",
        "foo",
        "-p",
        "18080",
        "--signaling",
        "memory",
        "--identity-dir",
        "/tmp/mxcat-listener",
    ]);
    assert_eq!(memory.status.code(), Some(2));
    assert!(!env.runtime_dir.join("mxcat").exists());
    assert!(!env.state_home.join("mxcat").exists());
    assert!(!env.config_home.join("mxcat").exists());
}

#[cfg(feature = "local-signaling")]
mod local_on {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use common::{PidGuard, json_lines, pid_running, send_signal, wait_for_socket, wait_until};
    use mxcat_runtime::{
        DiscoveryOffer, EventFrame, IpcError, IpcEvent, IpcRequest, IpcResponse, ResponseFrame,
        encode_frame, read_frame_bytes,
    };
    use tokio::io::AsyncWriteExt;
    use tokio::task::JoinHandle;

    use super::*;

    fn build_rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime")
    }

    type RecordedRequest = (IpcRequest, Vec<String>);

    #[derive(Clone, Default)]
    struct ServerState {
        requests: Arc<Mutex<Vec<RecordedRequest>>>,
        job_id: Arc<Mutex<String>>,
        job_role: Arc<Mutex<String>>,
    }

    fn spawn_rejecting_ping_server(
        rt: &tokio::runtime::Runtime,
        env: &TestEnv,
        profile: &str,
        error: IpcError,
    ) -> (Arc<Mutex<usize>>, JoinHandle<()>) {
        let paths = env.paths(profile);
        paths.prepare_runtime().expect("prepare runtime");
        let socket_path = paths.socket_path.clone();
        let _ = fs::remove_file(&socket_path);
        let listener = rt
            .block_on(async { tokio::net::UnixListener::bind(&socket_path) })
            .expect("bind rejecting fake socket");
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
                .expect("socket mode");
        }
        let accepted = Arc::new(Mutex::new(0usize));
        let task_accepted = accepted.clone();
        let task = rt.spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                *task_accepted.lock().unwrap() += 1;
                let error = error.clone();
                tokio::spawn(async move {
                    if let Ok(body) = read_frame_bytes(&mut stream).await
                        && let Ok(frame) = mxcat_runtime::decode_client_request_frame(&body)
                    {
                        let response = ResponseFrame {
                            protocol: 1,
                            id: frame.id,
                            response: IpcResponse::Error { error },
                        };
                        if let Ok(bytes) = encode_frame(&response) {
                            let _ = stream.write_all(&bytes).await;
                            let _ = stream.flush().await;
                        }
                    }
                    drop(stream);
                });
            }
        });
        (accepted, task)
    }

    fn spawn_fake_server(
        rt: &tokio::runtime::Runtime,
        env: &TestEnv,
        profile: &str,
        features: Vec<&'static str>,
        status_job: Option<JobInfo>,
    ) -> (ServerState, JoinHandle<()>) {
        spawn_fake_server_inner(rt, env, profile, features, status_job, false)
    }

    fn spawn_fake_server_closing_first(
        rt: &tokio::runtime::Runtime,
        env: &TestEnv,
        profile: &str,
        features: Vec<&'static str>,
    ) -> (ServerState, JoinHandle<()>) {
        spawn_fake_server_inner(rt, env, profile, features, None, true)
    }

    fn spawn_fake_server_inner(
        rt: &tokio::runtime::Runtime,
        env: &TestEnv,
        profile: &str,
        features: Vec<&'static str>,
        status_job: Option<JobInfo>,
        close_first_connection: bool,
    ) -> (ServerState, JoinHandle<()>) {
        let paths = env.paths(profile);
        paths.prepare_runtime().expect("prepare runtime");
        let socket_path = paths.socket_path.clone();
        let _ = fs::remove_file(&socket_path);
        let listener = rt
            .block_on(async { tokio::net::UnixListener::bind(&socket_path) })
            .expect("bind fake socket");
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
                .expect("socket mode");
        }
        let state = ServerState::default();
        *state.job_id.lock().unwrap() = "ll1".into();
        *state.job_role.lock().unwrap() = "listener".into();
        let server_state = state.clone();
        let features: Vec<String> = features.into_iter().map(str::to_owned).collect();
        let status_job = status_job.map(Arc::new);
        let task = rt.spawn(async move {
            let mut accepted_count = 0usize;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                accepted_count += 1;
                if close_first_connection && accepted_count == 1 {
                    // Close the first connection before responding so the CLI
                    // must reconnect and re-probe capabilities.
                    drop(stream);
                    continue;
                }
                let state = server_state.clone();
                let features = features.clone();
                let status_job = status_job.clone();
                tokio::spawn(async move {
                    loop {
                        let body = match read_frame_bytes(&mut stream).await {
                            Ok(body) => body,
                            Err(_) => break,
                        };
                        let Ok(frame) = mxcat_runtime::decode_client_request_frame(&body) else {
                            break;
                        };
                        state
                            .requests
                            .lock()
                            .unwrap()
                            .push((frame.request.clone(), frame.required_features.clone()));
                        if let Err(error) = frame.validate_protocol(&features) {
                            let response = ResponseFrame {
                                protocol: 1,
                                id: frame.id.clone(),
                                response: IpcResponse::Error { error },
                            };
                            if let Ok(bytes) = encode_frame(&response) {
                                let _ = stream.write_all(&bytes).await;
                                let _ = stream.flush().await;
                            }
                            break;
                        }
                        let id = frame.id.clone();
                        let (response, events) = match &frame.request {
                            IpcRequest::Ping => (
                                IpcResponse::Ok {
                                    result: IpcResult::Pong {
                                        server_version: "test".into(),
                                        protocol: 1,
                                        supported_features: features.clone(),
                                    },
                                },
                                Vec::new(),
                            ),
                            IpcRequest::LocalDiscover { name, .. } => {
                                if name == "foo" {
                                    (
                                        IpcResponse::Ok {
                                            result: IpcResult::Discovered {
                                                services: vec![DiscoveryOffer {
                                                    service: "foo".into(),
                                                    device: "listener.mxcat.test".into(),
                                                    principal_kind: Some("local".into()),
                                                    principal_fingerprint: Some("deadbeef".into()),
                                                    port: 18080,
                                                    mode: "exclusive".into(),
                                                    availability: "available".into(),
                                                }],
                                            },
                                        },
                                        Vec::new(),
                                    )
                                } else {
                                    (
                                        IpcResponse::Error {
                                            error: IpcError::not_found("service not found"),
                                        },
                                        Vec::new(),
                                    )
                                }
                            }
                            IpcRequest::LocalListen { job } => {
                                *state.job_id.lock().unwrap() = "ll1".into();
                                *state.job_role.lock().unwrap() = "listener".into();
                                (
                                    IpcResponse::Ok {
                                        result: IpcResult::JobAccepted {
                                            job: "ll1".into(),
                                            name: job.name.clone(),
                                            role: "listener".into(),
                                        },
                                    },
                                    Vec::new(),
                                )
                            }
                            IpcRequest::LocalConnect { job } => {
                                *state.job_id.lock().unwrap() = "lc1".into();
                                *state.job_role.lock().unwrap() = "connect".into();
                                (
                                    IpcResponse::Ok {
                                        result: IpcResult::JobAccepted {
                                            job: "lc1".into(),
                                            name: job.name.clone(),
                                            role: "connect".into(),
                                        },
                                    },
                                    Vec::new(),
                                )
                            }
                            IpcRequest::Attach { job } => {
                                let role = state.job_role.lock().unwrap().clone();
                                let (local, peer, path) = if role == "connect" {
                                    (
                                        Some("127.0.0.1:28080".to_owned()),
                                        Some("listener.mxcat.test".to_owned()),
                                        Some("direct".to_owned()),
                                    )
                                } else {
                                    (None, None, None)
                                };
                                let events = vec![
                                    EventFrame {
                                        protocol: 1,
                                        event: IpcEvent::Ready {
                                            job: job.clone(),
                                            name: "foo".into(),
                                            role,
                                            local,
                                            peer,
                                            path,
                                        },
                                    },
                                    EventFrame {
                                        protocol: 1,
                                        event: IpcEvent::JobEnded {
                                            job: job.clone(),
                                            status: "stopped".into(),
                                            error: None,
                                        },
                                    },
                                ];
                                (
                                    IpcResponse::Ok {
                                        result: IpcResult::Attached { job: job.clone() },
                                    },
                                    events,
                                )
                            }
                            IpcRequest::Status { .. } => (
                                IpcResponse::Ok {
                                    result: IpcResult::Status {
                                        jobs: status_job.as_deref().cloned().into_iter().collect(),
                                    },
                                },
                                Vec::new(),
                            ),
                            IpcRequest::Detach { job } => (
                                IpcResponse::Ok {
                                    result: IpcResult::Detached { job: job.clone() },
                                },
                                Vec::new(),
                            ),
                            other => (
                                IpcResponse::Error {
                                    error: IpcError::invalid_request(format!(
                                        "unexpected request: {other:?}"
                                    )),
                                },
                                Vec::new(),
                            ),
                        };
                        let frame = ResponseFrame {
                            protocol: 1,
                            id,
                            response,
                        };
                        if let Ok(bytes) = encode_frame(&frame)
                            && stream.write_all(&bytes).await.is_err()
                        {
                            break;
                        }
                        for event in events {
                            if let Ok(bytes) = encode_frame(&event)
                                && (stream.write_all(&bytes).await.is_err()
                                    || stream.flush().await.is_err())
                            {
                                break;
                            }
                        }
                        if stream.flush().await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (state, task)
    }

    fn local_status_job(job: &str, role: &str) -> JobInfo {
        let mut info = job_for_local_fields();
        info.job = job.into();
        info.role = role.into();
        if role == "listener" {
            info.local_port = None;
            info.service_port = Some(18080);
            info.peer = None;
            info.path = None;
            info.effective_tcp_bind = None;
            info.state = "listening".into();
        }
        info
    }

    #[test]
    fn local_discover_maps_to_local_ipc_and_honors_config_and_ice() {
        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_fake_server(
            &rt,
            &env,
            "lab-b",
            vec!["forwarding.v1", "signaling.local.v1", "attach.v1"],
            None,
        );
        let config_dir = env.config_home.join("mxcat");
        fs::create_dir_all(&config_dir).expect("config dir");
        // Use an inherited STUN/TURN default; local signaling must ignore it.
        fs::write(
            config_dir.join("config.toml"),
            "[ice]\nstun = [\"stun:stun.example.org:3478\"]\nturn = \"matrix\"\n",
        )
        .expect("write config");
        let out = env.run_with_env(
            &[
                "--profile",
                "lab-b",
                "--json",
                "discover",
                "foo",
                "--signaling",
                "direct",
                "--peer",
                "127.0.0.1:19000",
                "--identity-dir",
                "/tmp/mxcat-connector",
                "--startup-timeout",
                "5s",
                "--ice-interface",
                "lo",
            ],
            &[
                ("MXCAT_STUN", "stun:stun.other.example:3478"),
                ("MXCAT_TURN", "matrix"),
            ],
        );
        let (stdout, stderr) = output_text(&out);
        assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
        assert!(stderr.is_empty(), "stderr: {stderr}");
        let lines = json_lines(&stdout);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["event"], "result");
        assert_eq!(lines[0]["action"], "discover");
        assert_eq!(lines[0]["backend"], "direct");
        assert_eq!(lines[0]["principal_kind"], "local");
        let message = lines[0]["message"].as_str().unwrap();
        assert!(message.contains("foo"));
        assert!(message.contains("18080"));
        assert!(message.contains("backend=direct"));
        assert!(message.contains("principal_kind=local"));
        assert!(message.contains("principal_fingerprint=deadbeef"));

        let requests = state.requests.lock().unwrap().clone();
        assert_eq!(
            requests.len(),
            2,
            "expected ping + local discover: {requests:?}"
        );
        assert!(matches!(requests[0].0, IpcRequest::Ping));
        assert_eq!(
            requests[1].1,
            vec![mxcat_runtime::FEATURE_LOCAL_SIGNALING_V1.to_owned()]
        );
        match &requests[1].0 {
            IpcRequest::LocalDiscover { name, signaling } => {
                assert_eq!(name, "foo");
                match signaling {
                    mxcat_runtime::LocalSignalingSpecWire::Direct {
                        signal_bind,
                        peer,
                        ice_interface,
                        identity_dir,
                        startup_timeout_ms,
                        local_subnets,
                        remote_subnets,
                    } => {
                        assert_eq!(signal_bind, &None);
                        assert_eq!(peer.as_deref(), Some("127.0.0.1:19000"));
                        assert_eq!(ice_interface.as_deref(), Some("lo"));
                        assert_eq!(identity_dir, "/tmp/mxcat-connector");
                        assert_eq!(startup_timeout_ms, &Some(5_000));
                        assert!(local_subnets.is_empty());
                        assert!(remote_subnets.is_empty());
                    }
                    other => panic!("unexpected signaling: {other:?}"),
                }
            }
            other => panic!("unexpected request: {other:?}"),
        }
        server.abort();
    }

    #[test]
    fn local_relative_identity_dir_is_absolutized_on_the_ipc_wire() {
        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_fake_server(
            &rt,
            &env,
            "lab-rel",
            vec!["forwarding.v1", "signaling.local.v1", "attach.v1"],
            None,
        );
        let mut command = std::process::Command::new(common::mxcat_bin());
        env.configure_command(&mut command);
        let output = command
            .current_dir(&env.base)
            .args([
                "--profile",
                "lab-rel",
                "--json",
                "discover",
                "foo",
                "--signaling",
                "direct",
                "--peer",
                "127.0.0.1:19000",
                "--identity-dir",
                "relative/identity",
                "--startup-timeout",
                "5s",
                "--ice-interface",
                "lo",
            ])
            .output()
            .expect("run mxcat");
        let (_stdout, stderr) = output_text(&output);
        assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
        assert!(stderr.is_empty(), "stderr: {stderr}");
        let requests = state.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "expected ping + local discover");
        let expected = fs::canonicalize(&env.base)
            .expect("canonical env base")
            .join("relative/identity");
        match &requests[1].0 {
            IpcRequest::LocalDiscover { signaling, .. } => match signaling {
                mxcat_runtime::LocalSignalingSpecWire::Direct { identity_dir, .. } => {
                    assert_eq!(identity_dir, expected.to_str().unwrap());
                }
                other => panic!("unexpected signaling: {other:?}"),
            },
            other => panic!("unexpected request: {other:?}"),
        }
        server.abort();
    }

    #[test]
    fn local_listen_and_connect_map_to_local_ipc_and_ready_status() {
        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_fake_server(
            &rt,
            &env,
            "lab-l",
            vec!["forwarding.v1", "signaling.local.v1", "attach.v1"],
            Some(local_status_job("ll1", "listener")),
        );
        let out = env.run(&[
            "--profile",
            "lab-l",
            "--json",
            "listen",
            "foo",
            "-p",
            "18080",
            "--signaling",
            "direct",
            "--signal-bind",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/mxcat-listener",
            "--ice-interface",
            "lo",
        ]);
        let (stdout, stderr) = output_text(&out);
        assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
        assert!(stderr.is_empty(), "stderr: {stderr}");
        let lines = json_lines(&stdout);
        assert_eq!(lines[0]["event"], "ready");
        assert_eq!(lines[0]["backend"], "direct");
        assert_eq!(lines[0]["principal_kind"], "local");
        assert_eq!(lines[0]["signaling_endpoint"], "127.0.0.1:19000");
        assert_eq!(lines[0]["signaling_port"], 19000);
        assert_eq!(lines[0]["ice_interfaces"][0], "lo");
        assert_eq!(lines[1]["event"], "result");
        assert_eq!(lines[1]["action"], "job_ended");
        let requests = state.requests.lock().unwrap().clone();
        assert!(matches!(requests[0].0, IpcRequest::Ping));
        assert!(requests[1].1.iter().any(|f| f == "forwarding.v1"));
        assert!(
            requests[1]
                .1
                .iter()
                .any(|f| f == mxcat_runtime::FEATURE_LOCAL_SIGNALING_V1)
        );
        match &requests[1].0 {
            IpcRequest::LocalListen { job } => {
                assert_eq!(job.name, "foo");
                assert_eq!(job.target, "127.0.0.1:18080");
                assert_eq!(job.max_clients, Some(1));
                assert!(job.ice.stun.is_empty());
                assert!(job.ice.no_stun);
                assert_eq!(job.ice.turn, mxcat_runtime::TurnModeWire::Off);
                assert!(!job.ice.relay_only);
                assert!(!job.ice.network_consent);
                assert!(job.authorization_method.is_none());
                assert!(requests[1].1.iter().any(|f| f == "forwarding.v1"));
                match &job.signaling {
                    mxcat_runtime::LocalSignalingSpecWire::Direct {
                        signal_bind,
                        peer,
                        ice_interface,
                        identity_dir,
                        startup_timeout_ms,
                        ..
                    } => {
                        assert_eq!(signal_bind.as_deref(), Some("127.0.0.1:19000"));
                        assert_eq!(peer, &None);
                        assert_eq!(ice_interface.as_deref(), Some("lo"));
                        assert_eq!(identity_dir, "/tmp/mxcat-listener");
                        assert_eq!(startup_timeout_ms, &None);
                    }
                    other => panic!("unexpected signaling: {other:?}"),
                }
            }
            other => panic!("unexpected request: {other:?}"),
        }
        assert!(
            requests
                .iter()
                .any(|(request, _)| matches!(request, IpcRequest::Status { job: Some(job) } if job == "ll1")),
            "local ready must query owner status: {requests:?}"
        );
        server.abort();

        let env = TestEnv::new();
        let (state, server) = spawn_fake_server(
            &rt,
            &env,
            "lab-c",
            vec!["forwarding.v1", "signaling.local.v1", "attach.v1"],
            Some(local_status_job("lc1", "connect")),
        );
        let out = env.run(&[
            "--profile",
            "lab-c",
            "--json",
            "connect",
            "foo",
            "--bind",
            "127.0.0.1:28080",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:19000",
            "--ice-interface",
            "lo",
            "--identity-dir",
            "/tmp/mxcat-connector",
        ]);
        let (stdout, stderr) = output_text(&out);
        assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
        assert!(stderr.is_empty(), "stderr: {stderr}");
        let lines = json_lines(&stdout);
        assert_eq!(lines[0]["event"], "ready");
        assert_eq!(lines[0]["backend"], "direct");
        assert_eq!(lines[0]["principal_kind"], "local");
        assert_eq!(lines[0]["effective_tcp_bind"], "127.0.0.1:28080");
        assert_eq!(lines[0]["selected_pair_local_type"], "host");
        let requests = state.requests.lock().unwrap().clone();
        match &requests[1].0 {
            IpcRequest::LocalConnect { job } => {
                assert_eq!(job.name, "foo");
                assert_eq!(job.bind, None);
                assert_eq!(job.interface, None);
                assert_eq!(job.port, Some(28080));
                assert!(job.device.is_none());
                assert!(job.ice.no_stun);
                assert!(job.ice.stun.is_empty());
                assert_eq!(job.ice.turn, mxcat_runtime::TurnModeWire::Off);
                assert!(job.authorization_method.is_none());
                match &job.signaling {
                    mxcat_runtime::LocalSignalingSpecWire::Direct {
                        signal_bind,
                        peer,
                        ice_interface,
                        identity_dir,
                        startup_timeout_ms,
                        ..
                    } => {
                        assert_eq!(signal_bind, &None);
                        assert_eq!(peer.as_deref(), Some("127.0.0.1:19000"));
                        assert_eq!(ice_interface.as_deref(), Some("lo"));
                        assert_eq!(identity_dir, "/tmp/mxcat-connector");
                        assert_eq!(startup_timeout_ms, &Some(15_000));
                    }
                    other => panic!("unexpected signaling: {other:?}"),
                }
            }
            other => panic!("unexpected request: {other:?}"),
        }
        server.abort();
    }

    #[test]
    fn local_mdns_mapping_and_capability_check() {
        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_fake_server(
            &rt,
            &env,
            "lab-mdns",
            vec!["forwarding.v1", "signaling.local.v1", "attach.v1"],
            None,
        );
        let out = env.run(&[
            "--profile",
            "lab-mdns",
            "--json",
            "discover",
            "foo",
            "--signaling",
            "mdns",
            "--signal-interface",
            "eth0",
            "--identity-dir",
            "/tmp/mxcat-connector",
            "--startup-timeout",
            "10s",
        ]);
        assert_eq!(out.status.code(), Some(0), "{}", output_text(&out).1);
        let requests = state.requests.lock().unwrap().clone();
        match &requests[1].0 {
            IpcRequest::LocalDiscover { signaling, .. } => match signaling {
                mxcat_runtime::LocalSignalingSpecWire::Mdns {
                    signal_interface,
                    signal_port,
                    ice_interface,
                    identity_dir,
                    startup_timeout_ms,
                    lab_subnet,
                    ..
                } => {
                    assert_eq!(signal_interface, "eth0");
                    assert_eq!(signal_port, &None);
                    assert_eq!(ice_interface, &None);
                    assert_eq!(identity_dir, "/tmp/mxcat-connector");
                    assert_eq!(startup_timeout_ms, &Some(10_000));
                    assert_eq!(lab_subnet, &None);
                }
                other => panic!("unexpected signaling: {other:?}"),
            },
            other => panic!("unexpected request: {other:?}"),
        }
        server.abort();

        let env = TestEnv::new();
        let (state, server) = spawn_fake_server(&rt, &env, "lab-cap", vec!["forwarding.v1"], None);
        let out = env.run(&[
            "--profile",
            "lab-cap",
            "--json",
            "discover",
            "foo",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/mxcat-connector",
        ]);
        let (stdout, stderr) = output_text(&out);
        assert_eq!(
            out.status.code(),
            Some(10),
            "stdout {stdout} stderr {stderr}"
        );
        assert!(stdout.is_empty());
        let error: Value = serde_json::from_str(stderr.trim()).expect("error JSON");
        assert_eq!(error["code"], "LOCAL_SIGNALING_UNSUPPORTED");
        let requests = state.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert!(matches!(requests[0].0, IpcRequest::Ping));
        server.abort();
    }

    #[test]
    fn local_capability_ping_reconnects_after_closed_connection() {
        let env = TestEnv::new();
        let rt = build_rt();
        let (state, server) = spawn_fake_server_closing_first(
            &rt,
            &env,
            "lab-reconnect",
            vec!["forwarding.v1", "signaling.local.v1", "attach.v1"],
        );
        let out = env.run(&[
            "--profile",
            "lab-reconnect",
            "--json",
            "discover",
            "foo",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:19000",
            "--identity-dir",
            "/tmp/mxcat-connector",
        ]);
        let (stdout, stderr) = output_text(&out);
        assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
        assert!(stderr.is_empty(), "stderr: {stderr}");
        let lines = json_lines(&stdout);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["action"], "discover");
        assert_eq!(lines[0]["backend"], "direct");
        let requests = state.requests.lock().unwrap().clone();
        assert_eq!(
            requests.len(),
            2,
            "expected reconnected ping + discover: {requests:?}"
        );
        assert!(matches!(requests[0].0, IpcRequest::Ping));
        assert!(matches!(requests[1].0, IpcRequest::LocalDiscover { .. }));
        assert_eq!(
            requests[1].1,
            vec![mxcat_runtime::FEATURE_LOCAL_SIGNALING_V1.to_owned()]
        );
        server.abort();
    }

    #[test]
    fn local_capability_ping_rejection_does_not_reconnect() {
        let rt = build_rt();
        for (profile, error, expected_code) in [
            (
                "lab-version",
                IpcError::version_mismatch(),
                "IPC_VERSION_MISMATCH",
            ),
            (
                "lab-feature",
                IpcError::unsupported_feature(mxcat_runtime::FEATURE_LOCAL_SIGNALING_V1),
                "UNSUPPORTED_FEATURE",
            ),
        ] {
            let env = TestEnv::new();
            let (accepted, server) = spawn_rejecting_ping_server(&rt, &env, profile, error);
            let out = env.run(&[
                "--profile",
                profile,
                "--json",
                "discover",
                "foo",
                "--signaling",
                "direct",
                "--peer",
                "127.0.0.1:19000",
                "--identity-dir",
                "/tmp/mxcat-connector",
            ]);
            let (stdout, stderr) = output_text(&out);
            assert_eq!(
                out.status.code(),
                Some(10),
                "stdout {stdout} stderr {stderr}"
            );
            assert!(stdout.is_empty(), "stdout {stdout}");
            let value: Value = serde_json::from_str(stderr.trim()).expect("error JSON");
            assert_eq!(value["code"], expected_code, "stderr {stderr}");
            assert_eq!(
                *accepted.lock().unwrap(),
                1,
                "rejection response must not trigger reconnect"
            );
            server.abort();
        }
    }

    #[test]
    fn local_auto_start_daemon_needs_no_matrix_credentials_or_passphrase() {
        let env = TestEnv::new();
        let rt = build_rt();
        let profile = "local-auto";
        let paths = env.paths(profile);
        let identity = env.base.join("empty-identity");
        fs::create_dir_all(&identity).expect("identity dir");
        let out = env.run(&[
            "--profile",
            profile,
            "--json",
            "discover",
            "foo",
            "--signaling",
            "direct",
            "--peer",
            "127.0.0.1:1",
            "--identity-dir",
            identity.to_str().unwrap(),
            "--startup-timeout",
            "1s",
        ]);
        let (stdout, stderr) = output_text(&out);
        let code = out.status.code();
        assert_ne!(
            code,
            Some(3),
            "local auto-start demanded Matrix login: {stderr}"
        );
        assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
        assert!(!stderr.contains("LOGIN_REQUIRED"));
        assert!(!stderr.contains("STORE_LOCKED"));
        assert!(!stderr.contains("STORE_UNLOCK_FAILED"));
        assert!(wait_for_socket(&paths, Duration::from_secs(3)));
        let pid = common::daemon_pid(&rt, &paths);
        let mut guard = PidGuard::new(pid);
        assert!(pid_running(pid));
        for name in ["credentials.enc", "credentials.revoked", "approvals.json"] {
            assert!(
                !paths.profile_state_dir.join(name).exists(),
                "local mode created Matrix state {name}"
            );
        }
        send_signal(pid, "TERM");
        assert!(
            wait_until(Duration::from_secs(5), || !pid_running(pid)),
            "local auto-started daemon did not exit"
        );
        guard.disarm();
        assert!(!paths.socket_path.exists());
    }
}
