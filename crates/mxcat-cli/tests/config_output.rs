// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Configuration precedence, environment validation, output schema and
//! offline documentation generation tests for the v1 CLI.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use clap::Parser;
use mxcat_cli::args::Cli;
use mxcat_cli::cli::{
    Action, DurationMs, IceFamily, LogLevel, ParsedInvocation, Shell, StunHost, TurnMode,
    parse_invocation_from,
};
use mxcat_cli::config::{
    CONFIG_INVALID, CONFIG_NOT_FOUND, ConfigError, ENV_CONFIG, ENV_DEVICE_NAME,
    ENV_DISCOVERY_TIMEOUT, ENV_FORBIDDEN, ENV_HANDSHAKE_TIMEOUT, ENV_HEARTBEAT, ENV_INVALID,
    ENV_LOG_LEVEL, ENV_NO_AUTO_START, ENV_NO_COLOR, ENV_PROFILE, ENV_STUN, ENV_TIMEOUT, ENV_TURN,
    ENV_WAIT, INVALID_SETTINGS, MANDATORY_AUTH_METHOD, MAX_CONFIG_BYTES, ResolvedInvocation,
    resolve_invocation_with_env,
};
use mxcat_cli::output::{
    ErrorEvent, Output, PromptDestination, ReadyEvent, ResultEvent, StatusEvent, StatusJob,
    color_enabled, command, completion_script, completion_script_string, error_metadata,
    exit_status_for_error_code, man_page, prompt_destination, recovery_for_error_code,
    write_completion, write_man_page,
};
use mxcat_cli::render::{OutputEvent, approval_pending_message, render_ipc_result};
use mxcat_runtime::{
    ApprovalRequestInfo, DeviceInfo, IpFamilyWire, IpcResult, NetworkDisclosureInfo,
    ObservedCandidateInfo, TurnModeWire,
};
use serde_json::Value;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("mxcat-cli-t9a2b-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write_config(&self, contents: &str) -> PathBuf {
        let path = self.path.join("config.toml");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create config parent");
        }
        fs::write(&path, contents).expect("write config");
        set_private_mode(&path, 0o600);
        path
    }

    fn write_named(&self, relative: &str, contents: &str) -> PathBuf {
        let path = self.path.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create config parent");
        }
        fs::write(&path, contents).expect("write config");
        set_private_mode(&path, 0o600);
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn set_private_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set config permissions");
}

fn parse(args: &[&str]) -> ParsedInvocation {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(OsString::from("mxcat"));
    argv.extend(args.iter().map(OsString::from));
    parse_invocation_from(argv).unwrap_or_else(|error| panic!("parse {args:?}: {error}"))
}

fn env_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|&(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

fn resolve(invocation: &ParsedInvocation, pairs: &[(&str, &str)]) -> ResolvedInvocation {
    resolve_invocation_with_env(invocation, &env_map(pairs))
        .unwrap_or_else(|error| panic!("resolve failed: {error}"))
}

fn resolve_err_in(invocation: &ParsedInvocation, env: &BTreeMap<String, String>) -> ConfigError {
    match resolve_invocation_with_env(invocation, env) {
        Ok(resolved) => panic!("expected failure, got {resolved:?}"),
        Err(error) => error,
    }
}

fn resolve_err(invocation: &ParsedInvocation, pairs: &[(&str, &str)]) -> ConfigError {
    resolve_err_in(invocation, &env_map(pairs))
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("temp path is UTF-8")
}

fn current_hostname_label() -> String {
    let hostname = nix::unistd::gethostname()
        .expect("read hostname")
        .into_string()
        .expect("hostname is UTF-8");
    hostname.trim().trim_end_matches('.').to_owned()
}

fn expected_default_device_name() -> String {
    format!("mxcat on {}", current_hostname_label())
}

fn stun_hosts(resolved: &ResolvedInvocation) -> Vec<String> {
    resolved
        .settings
        .ice
        .stun
        .iter()
        .map(|endpoint| match &endpoint.host {
            StunHost::Dns(name) => name.clone(),
            StunHost::Ip(ip) => ip.to_string(),
        })
        .collect()
}

#[test]
fn built_in_defaults_apply_without_config_or_env() {
    let invocation = parse(&["listen", "foo", "-p", "4096"]);
    let resolved = resolve(&invocation, &[]);
    let settings = &resolved.settings;

    assert_eq!(settings.profile, "default");
    let hostname = current_hostname_label();
    assert_eq!(settings.login.device_name, format!("mxcat on {hostname}"));
    assert!(settings.login.device_name.contains(&hostname));
    assert_eq!(settings.config_path, None);
    assert!(!settings.config_explicit);
    assert!(!settings.config_loaded);
    assert_eq!(settings.heartbeat, DurationMs::from_millis(20_000));
    assert_eq!(settings.timeout, DurationMs::from_millis(120_000));
    assert_eq!(settings.handshake_timeout, DurationMs::from_millis(30_000));
    assert_eq!(settings.wait, DurationMs::from_millis(150_000));
    assert_eq!(settings.discovery_timeout, DurationMs::from_millis(3_000));
    assert_eq!(stun_hosts(&resolved), vec!["stun.cloudflare.com"]);
    assert_eq!(settings.ice.turn, TurnMode::Off);
    assert_eq!(settings.ice.family, IceFamily::Auto);
    assert!(!settings.ice.stun_explicit);
    assert!(!settings.ice.turn_explicit);
    assert!(!settings.ice.family_explicit);
    assert!(!settings.ice.relay_only);
    assert_eq!(settings.log.level, LogLevel::Warn);
    assert!(!settings.log.no_color);
    assert!(!settings.log.json);
    assert_eq!(settings.log.cli_level, None);
    assert_eq!(MANDATORY_AUTH_METHOD, "device-v1");

    assert_eq!(resolved.invocation, invocation);
    assert_eq!(resolved.effective_action(), invocation.action);
    match resolved.effective_action() {
        Action::Listen(job) => {
            assert_eq!(job.heartbeat, settings.heartbeat);
            assert_eq!(job.timeout, settings.timeout);
            assert_eq!(job.handshake_timeout, settings.handshake_timeout);
            assert_eq!(job.ice, settings.ice);
            assert!(!job.heartbeat_explicit);
            assert!(!job.timeout_explicit);
            assert!(!job.handshake_timeout_explicit);
        }
        other => panic!("unexpected action {other:?}"),
    }
}

#[test]
fn precedence_toml_env_cli_and_explicit_markers() {
    let temp = TempDir::new();
    let config = temp.write_config(
        r#"
[ice]
stun = ["stun:toml.example:3478", "stuns:toml2.example:5349"]
turn = "matrix"

[session]
heartbeat_seconds = 40
timeout_seconds = 200
handshake_seconds = 50
wait_seconds = 70

[discovery]
timeout_seconds = 9

[log]
level = "info"
"#,
    );
    let config_path = path_str(&config);

    // TOML only for a connector.
    let connect = parse(&["connect", "foo", "-p", "8080"]);
    let from_toml = resolve(&connect, &[(ENV_CONFIG, config_path)]);
    assert!(from_toml.settings.config_explicit);
    assert!(from_toml.settings.config_loaded);
    assert_eq!(from_toml.settings.heartbeat.as_millis(), 40_000);
    assert_eq!(from_toml.settings.timeout.as_millis(), 200_000);
    assert_eq!(from_toml.settings.handshake_timeout.as_millis(), 50_000);
    assert_eq!(from_toml.settings.wait.as_millis(), 70_000);
    assert_eq!(from_toml.settings.discovery_timeout.as_millis(), 9_000);
    assert_eq!(
        stun_hosts(&from_toml),
        vec!["toml.example", "toml2.example"]
    );
    assert_eq!(from_toml.settings.ice.turn, TurnMode::Matrix);
    assert_eq!(from_toml.settings.log.level, LogLevel::Info);
    match from_toml.effective_action() {
        Action::Connect(job) => {
            assert_eq!(job.wait.as_millis(), 70_000);
            assert_eq!(job.discovery_timeout.as_millis(), 9_000);
            assert_eq!(job.ice.turn, TurnMode::Matrix);
            assert!(!job.wait_explicit);
            assert!(!job.discovery_timeout_explicit);
            assert!(!job.ice.stun_explicit);
            assert!(!job.ice.turn_explicit);
        }
        other => panic!("unexpected action {other:?}"),
    }

    // Environment overrides TOML.
    let env_pairs = [
        (ENV_CONFIG, config_path),
        (ENV_STUN, "stun:env.example:3478"),
        (ENV_TURN, "off"),
        (ENV_HEARTBEAT, "50s"),
        (ENV_TIMEOUT, "300s"),
        (ENV_HANDSHAKE_TIMEOUT, "60s"),
        (ENV_WAIT, "80s"),
        (ENV_DISCOVERY_TIMEOUT, "11s"),
        (ENV_LOG_LEVEL, "debug"),
        (ENV_NO_COLOR, "on"),
    ];
    let listen = parse(&["listen", "foo", "-p", "4096"]);
    let from_env = resolve(&listen, &env_pairs);
    assert_eq!(from_env.settings.heartbeat.as_millis(), 50_000);
    assert_eq!(from_env.settings.timeout.as_millis(), 300_000);
    assert_eq!(from_env.settings.handshake_timeout.as_millis(), 60_000);
    assert_eq!(from_env.settings.wait.as_millis(), 80_000);
    assert_eq!(from_env.settings.discovery_timeout.as_millis(), 11_000);
    assert_eq!(stun_hosts(&from_env), vec!["env.example"]);
    assert_eq!(from_env.settings.ice.turn, TurnMode::Off);
    assert_eq!(from_env.settings.log.level, LogLevel::Debug);
    assert!(from_env.settings.log.no_color);
    assert_eq!(from_env.invocation, listen);
    assert!(
        matches!(from_env.effective_action(), Action::Listen(job) if job.heartbeat.as_millis() == 50_000)
    );

    // Explicit CLI flags override environment and TOML.
    let explicit_listen = parse(&[
        "listen",
        "foo",
        "-p",
        "4096",
        "--heartbeat",
        "30s",
        "--timeout",
        "200s",
        "--handshake-timeout",
        "45s",
        "--stun",
        "stun:cli.example:3478",
        "--turn",
        "matrix",
        "--log-level",
        "trace",
    ]);
    let from_cli = resolve(&explicit_listen, &env_pairs);
    assert_eq!(from_cli.settings.heartbeat.as_millis(), 30_000);
    assert_eq!(from_cli.settings.timeout.as_millis(), 200_000);
    assert_eq!(from_cli.settings.handshake_timeout.as_millis(), 45_000);
    assert_eq!(stun_hosts(&from_cli), vec!["cli.example"]);
    assert_eq!(from_cli.settings.ice.turn, TurnMode::Matrix);
    assert_eq!(from_cli.settings.log.level, LogLevel::Trace);
    assert_eq!(from_cli.settings.log.cli_level, Some(LogLevel::Trace));
    assert!(from_cli.settings.log.no_color);
    assert_eq!(from_cli.invocation, explicit_listen);
    match from_cli.effective_action() {
        Action::Listen(job) => {
            assert_eq!(job.heartbeat.as_millis(), 30_000);
            assert_eq!(job.timeout.as_millis(), 200_000);
            assert_eq!(job.handshake_timeout.as_millis(), 45_000);
            assert_eq!(job.ice.turn, TurnMode::Matrix);
            assert!(job.heartbeat_explicit);
            assert!(job.timeout_explicit);
            assert!(job.handshake_timeout_explicit);
            assert!(job.ice.stun_explicit);
            assert!(job.ice.turn_explicit);
        }
        other => panic!("unexpected action {other:?}"),
    }

    // Explicit CLI wait and discovery timeout override environment.
    let explicit_connect = parse(&[
        "connect",
        "foo",
        "-p",
        "8080",
        "--wait",
        "5s",
        "--discovery-timeout",
        "2s",
    ]);
    let cli_connect = resolve(&explicit_connect, &env_pairs);
    assert_eq!(cli_connect.settings.wait.as_millis(), 5_000);
    assert_eq!(cli_connect.settings.discovery_timeout.as_millis(), 2_000);
    match cli_connect.effective_action() {
        Action::Connect(job) => {
            assert_eq!(job.wait.as_millis(), 5_000);
            assert_eq!(job.discovery_timeout.as_millis(), 2_000);
            assert!(job.wait_explicit);
            assert!(job.discovery_timeout_explicit);
        }
        other => panic!("unexpected action {other:?}"),
    }
}

#[test]
fn exclusive_groups_replace_lower_tiers_and_same_level_conflicts_fail() {
    let temp = TempDir::new();
    let config = temp.write_config(
        r#"
[ice]
stun = ["stun:toml-a.example:3478", "stun:toml-b.example:3478"]
turn = "matrix"

[session]
heartbeat_seconds = 20
timeout_seconds = 120

[log]
level = "info"
"#,
    );
    let config_path = path_str(&config);
    let invocation = parse(&["listen", "foo", "-p", "4096"]);

    // Environment STUN is a complete replacement, not an append.
    let from_env = resolve(
        &invocation,
        &[
            (ENV_CONFIG, config_path),
            (ENV_STUN, "stun:env.example:3478"),
        ],
    );
    assert_eq!(stun_hosts(&from_env), vec!["env.example"]);
    assert_eq!(from_env.settings.ice.turn, TurnMode::Matrix);

    // Empty environment STUN disables gathering.
    let disabled = resolve(&invocation, &[(ENV_CONFIG, config_path), (ENV_STUN, "")]);
    assert!(disabled.settings.ice.stun.is_empty());

    // Explicit CLI --no-stun replaces the TOML/env list completely.
    let no_stun = parse(&["listen", "foo", "-p", "4096", "--no-stun"]);
    let resolved = resolve(
        &no_stun,
        &[
            (ENV_CONFIG, config_path),
            (ENV_STUN, "stun:env.example:3478"),
        ],
    );
    assert!(resolved.settings.ice.stun.is_empty());
    assert!(resolved.settings.ice.stun_explicit);

    // Repeated CLI --stun replaces the environment list as a whole.
    let cli_stun = parse(&[
        "listen",
        "foo",
        "-p",
        "4096",
        "--stun",
        "stun:one.example:3478",
        "--stun",
        "stun:two.example:3478",
    ]);
    let resolved = resolve(
        &cli_stun,
        &[
            (ENV_CONFIG, config_path),
            (ENV_STUN, "stun:env.example:3478"),
        ],
    );
    assert_eq!(stun_hosts(&resolved), vec!["one.example", "two.example"]);

    // CLI TURN choice replaces the environment/TOML choice.
    let turn_off = parse(&["listen", "foo", "-p", "4096", "--turn", "off"]);
    let resolved = resolve(&turn_off, &[(ENV_CONFIG, config_path)]);
    assert_eq!(resolved.settings.ice.turn, TurnMode::Off);
    assert!(resolved.settings.ice.turn_explicit);

    // CLI logging group replaces environment/TOML choices.
    let quiet = parse(&["-q", "listen", "foo", "-p", "4096"]);
    let resolved = resolve(
        &quiet,
        &[(ENV_CONFIG, config_path), (ENV_LOG_LEVEL, "debug")],
    );
    assert_eq!(resolved.settings.log.level, LogLevel::Error);
    assert!(resolved.settings.log.quiet);

    let verbose = parse(&["-v", "listen", "foo", "-p", "4096"]);
    let resolved = resolve(
        &verbose,
        &[(ENV_CONFIG, config_path), (ENV_LOG_LEVEL, "debug")],
    );
    assert_eq!(resolved.settings.log.level, LogLevel::Info);

    // Same-level CLI conflicts are rejected during parsing.
    for args in [
        vec![
            "listen",
            "foo",
            "-p",
            "4096",
            "--stun",
            "stun:a.example:1",
            "--no-stun",
        ],
        vec!["listen", "foo", "-p", "4096", "-v", "-q"],
        vec!["listen", "foo", "-p", "4096", "--log-level", "debug", "-q"],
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
            "stun:a.example:1",
        ],
    ] {
        let mut argv = vec![OsString::from("mxcat")];
        argv.extend(args.iter().map(OsString::from));
        let error = parse_invocation_from(argv).expect_err("conflict must fail");
        assert_eq!(error.exit_code(), 2, "args {args:?}");
    }

    // Unknown or conflicting same-level TOML fields fail closed.
    for contents in [
        "[ice]\nstun = []\nno_stun = true\n",
        "[ice]\nstun = []\nstun = []\n",
        "[ice]\nturn = \"off\"\nno_turn = true\n",
        "[auth]\nrequired_method = \"none\"\n",
        "[security]\npolicy = \"device-v1\"\n",
    ] {
        let path = temp.write_config(contents);
        let error = resolve_err(&invocation, &[(ENV_CONFIG, path_str(&path))]);
        assert_eq!(error.code(), CONFIG_INVALID, "config {contents}");
        assert_eq!(error.exit_code(), 2);
    }
}

#[test]
fn profile_selection_and_validation() {
    let temp = TempDir::new();
    let config = temp.write_config(
        r#"
[ice]
stun = ["stun:default.example:3478"]
turn = "off"

[session]
heartbeat_seconds = 11
timeout_seconds = 60
handshake_seconds = 12
wait_seconds = 13

[discovery]
timeout_seconds = 4

[log]
level = "warn"

[profiles.work.ice]
stun = ["stun:work.example:3478"]
turn = "matrix"

[profiles.work.session]
heartbeat_seconds = 21
timeout_seconds = 120
handshake_seconds = 22
wait_seconds = 23

[profiles.work.discovery]
timeout_seconds = 5

[profiles.work.log]
level = "debug"

[profiles.cli.session]
heartbeat_seconds = 31
timeout_seconds = 120
handshake_seconds = 32
wait_seconds = 33
"#,
    );
    let config_path = path_str(&config);

    let default = resolve(
        &parse(&["listen", "foo", "-p", "4096"]),
        &[(ENV_CONFIG, config_path)],
    );
    assert_eq!(default.settings.profile, "default");
    assert_eq!(default.settings.heartbeat.as_millis(), 11_000);
    assert_eq!(default.settings.timeout.as_millis(), 60_000);
    assert_eq!(default.settings.handshake_timeout.as_millis(), 12_000);
    assert_eq!(default.settings.wait.as_millis(), 13_000);
    assert_eq!(default.settings.discovery_timeout.as_millis(), 4_000);
    assert_eq!(default.settings.log.level, LogLevel::Warn);
    assert_eq!(stun_hosts(&default), vec!["default.example"]);
    assert_eq!(default.settings.ice.turn, TurnMode::Off);

    let cli_profile = parse(&["--profile", "work", "listen", "foo", "-p", "4096"]);
    let work_cli = resolve(&cli_profile, &[(ENV_CONFIG, config_path)]);
    assert_eq!(work_cli.settings.profile, "work");
    assert!(work_cli.invocation.profile_explicit);
    assert_eq!(work_cli.settings.heartbeat.as_millis(), 21_000);
    assert_eq!(work_cli.settings.timeout.as_millis(), 120_000);
    assert_eq!(work_cli.settings.handshake_timeout.as_millis(), 22_000);
    assert_eq!(work_cli.settings.wait.as_millis(), 23_000);
    assert_eq!(work_cli.settings.discovery_timeout.as_millis(), 5_000);
    assert_eq!(work_cli.settings.log.level, LogLevel::Debug);
    assert_eq!(stun_hosts(&work_cli), vec!["work.example"]);
    assert_eq!(work_cli.settings.ice.turn, TurnMode::Matrix);
    match work_cli.effective_action() {
        Action::Listen(job) => {
            assert_eq!(job.heartbeat.as_millis(), 21_000);
            assert_eq!(job.timeout.as_millis(), 120_000);
            assert_eq!(job.handshake_timeout.as_millis(), 22_000);
            assert!(!job.heartbeat_explicit);
        }
        other => panic!("unexpected action {other:?}"),
    }

    let env_profile = parse(&["listen", "foo", "-p", "4096"]);
    let work_env = resolve(
        &env_profile,
        &[(ENV_CONFIG, config_path), (ENV_PROFILE, "work")],
    );
    assert_eq!(work_env.settings.profile, "work");
    assert!(!work_env.invocation.profile_explicit);
    assert_eq!(work_env.settings.heartbeat.as_millis(), 21_000);

    let both_profiles = parse(&["--profile", "cli", "listen", "foo", "-p", "4096"]);
    let cli_wins = resolve(
        &both_profiles,
        &[(ENV_CONFIG, config_path), (ENV_PROFILE, "work")],
    );
    assert_eq!(cli_wins.settings.profile, "cli");
    assert_eq!(cli_wins.settings.heartbeat.as_millis(), 31_000);
    assert_eq!(cli_wins.settings.wait.as_millis(), 33_000);

    // A named profile absent from an existing config keeps built-ins.
    let absent = resolve(
        &parse(&["listen", "foo", "-p", "4096"]),
        &[(ENV_CONFIG, config_path), (ENV_PROFILE, "nonexistent")],
    );
    assert_eq!(absent.settings.profile, "nonexistent");
    assert_eq!(absent.settings.heartbeat.as_millis(), 20_000);
    assert_eq!(stun_hosts(&absent), vec!["stun.cloudflare.com"]);

    // Profile validation happens before the config path is read.
    let missing_config = "/tmp/mxcat-cli-t9a2b-definitely-missing-config.toml";
    let error = resolve_err(
        &parse(&["listen", "foo", "-p", "4096"]),
        &[(ENV_CONFIG, missing_config), (ENV_PROFILE, "bad/name")],
    );
    assert_eq!(error.code(), ENV_INVALID);
    assert_eq!(error.exit_code(), 2);

    // Invalid profile names in TOML are rejected.
    for contents in [
        "[profiles.\"bad/name\"]\n[session]\nheartbeat_seconds = 20\n",
        "[ice]\n[profiles.default]\n[session]\nheartbeat_seconds = 20\n",
    ] {
        let path = temp.write_named("bad-profile.toml", contents);
        let error = resolve_err(
            &parse(&["listen", "foo", "-p", "4096"]),
            &[(ENV_CONFIG, path_str(&path))],
        );
        assert_eq!(error.code(), CONFIG_INVALID, "config {contents}");
    }

    // Invalid profile selection on the CLI already fails parsing with exit 2.
    let mut argv = vec![OsString::from("mxcat"), OsString::from("--profile")];
    argv.push(OsString::from("bad/name"));
    argv.push(OsString::from("status"));
    assert_eq!(
        parse_invocation_from(argv)
            .expect_err("invalid profile")
            .exit_code(),
        2
    );
}

#[test]
fn env_overrides_all_allowlisted_variables() {
    let invocation = parse(&["connect", "foo", "-p", "8080"]);
    let resolved = resolve(
        &invocation,
        &[
            (ENV_STUN, "stun:a.example:3478,stuns:[::1]:5349"),
            (ENV_TURN, "matrix"),
            (ENV_HEARTBEAT, "15s"),
            (ENV_TIMEOUT, "3m"),
            (ENV_HANDSHAKE_TIMEOUT, "45000ms"),
            (ENV_WAIT, "0s"),
            (ENV_DISCOVERY_TIMEOUT, "1m"),
            (ENV_LOG_LEVEL, "trace"),
            (ENV_NO_COLOR, "TRUE"),
            (ENV_NO_AUTO_START, "yes"),
            (ENV_PROFILE, "work"),
            (ENV_DEVICE_NAME, "mxcat@env-host"),
        ],
    );
    let settings = &resolved.settings;
    assert_eq!(settings.profile, "work");
    assert!(!settings.auto_start_daemon);
    assert_eq!(settings.login.device_name, "mxcat@env-host");
    assert_eq!(settings.heartbeat.as_millis(), 15_000);
    assert_eq!(settings.timeout.as_millis(), 180_000);
    assert_eq!(settings.handshake_timeout.as_millis(), 45_000);
    assert_eq!(settings.wait.as_millis(), 0);
    assert_eq!(settings.discovery_timeout.as_millis(), 60_000);
    assert_eq!(settings.ice.stun.len(), 2);
    assert_eq!(stun_hosts(&resolved), vec!["a.example", "::1"]);
    assert_eq!(settings.ice.stun[1].scheme, mxcat_cli::StunScheme::Stuns);
    assert_eq!(settings.ice.turn, TurnMode::Matrix);
    assert_eq!(settings.log.level, LogLevel::Trace);
    assert!(settings.log.no_color);
    match resolved.effective_action() {
        Action::Connect(job) => {
            assert_eq!(job.wait.as_millis(), 0);
            assert_eq!(job.discovery_timeout.as_millis(), 60_000);
            assert_eq!(job.ice.turn, TurnMode::Matrix);
            assert_eq!(job.ice.stun.len(), 2);
        }
        other => panic!("unexpected action {other:?}"),
    }

    // Empty MXCAT_STUN disables standalone STUN.
    let disabled = resolve(&invocation, &[(ENV_STUN, "")]);
    assert!(disabled.settings.ice.stun.is_empty());

    // Boolean spellings accepted by MXCAT_NO_COLOR.
    for value in ["1", "true", "yes", "on", "TRUE"] {
        assert!(
            resolve(&invocation, &[(ENV_NO_COLOR, value)])
                .settings
                .log
                .no_color
        );
    }
    for value in ["0", "false", "no", "off", "False"] {
        assert!(
            !resolve(&invocation, &[(ENV_NO_COLOR, value)])
                .settings
                .log
                .no_color
        );
    }

    // Auto-start is controlled independently by MXCAT_NO_AUTO_START.
    assert!(resolve(&invocation, &[]).settings.auto_start_daemon);
    for value in ["1", "true", "yes", "on", "TRUE"] {
        assert!(
            !resolve(&invocation, &[(ENV_NO_AUTO_START, value)])
                .settings
                .auto_start_daemon
        );
    }
    for value in ["0", "false", "no", "off", "False"] {
        assert!(
            resolve(&invocation, &[(ENV_NO_AUTO_START, value)])
                .settings
                .auto_start_daemon
        );
    }

    // Unknown non-secret MXCAT_ variables are ignored.
    let unknown = resolve(&invocation, &[("MXCAT_UNRELATED", "ignored")]);
    assert_eq!(unknown.settings, resolve(&invocation, &[]).settings);
}

#[test]
fn malformed_env_values_are_rejected() {
    let invocation = parse(&["listen", "foo", "-p", "4096"]);
    let malformed = [
        (ENV_CONFIG, ""),
        (ENV_PROFILE, ""),
        (ENV_PROFILE, "bad/name"),
        (ENV_STUN, "not-a-uri"),
        (ENV_STUN, "stun:missing-port.example"),
        (ENV_STUN, "stun:a.example:3478,"),
        (ENV_STUN, "stun:a.example:3478,,stun:b.example:3478"),
        (ENV_TURN, "relay"),
        (ENV_TURN, "Matrix"),
        (ENV_HEARTBEAT, "20"),
        (ENV_HEARTBEAT, "0s"),
        (ENV_HEARTBEAT, "-5s"),
        (ENV_HEARTBEAT, "1x"),
        (ENV_TIMEOUT, "120"),
        (ENV_TIMEOUT, "0s"),
        (ENV_TIMEOUT, "120s extra"),
        (ENV_HANDSHAKE_TIMEOUT, "abc"),
        (ENV_WAIT, "10"),
        (ENV_WAIT, "-1s"),
        (ENV_DISCOVERY_TIMEOUT, "0s"),
        (ENV_DISCOVERY_TIMEOUT, "1"),
        (ENV_LOG_LEVEL, "verbose"),
        (ENV_LOG_LEVEL, "DEBUG"),
        (ENV_NO_COLOR, "maybe"),
        (ENV_NO_COLOR, "2"),
        (ENV_NO_COLOR, ""),
        (ENV_NO_AUTO_START, "maybe"),
        (ENV_NO_AUTO_START, "2"),
        (ENV_NO_AUTO_START, ""),
        (ENV_DEVICE_NAME, ""),
        (ENV_DEVICE_NAME, " leading"),
        (ENV_DEVICE_NAME, "trailing "),
        (ENV_DEVICE_NAME, "line\nbreak"),
    ];
    for (key, value) in malformed {
        let error = resolve_err(&invocation, &[(key, value)]);
        assert_eq!(error.code(), ENV_INVALID, "{key}={value:?}");
        assert_eq!(error.exit_code(), 2, "{key}={value:?}");
    }

    // Effective timers across tiers must still satisfy timeout >= 3 heartbeat.
    let temp = TempDir::new();
    let config = temp.write_config("[session]\nheartbeat_seconds = 20\ntimeout_seconds = 120\n");
    let error = resolve_err(
        &invocation,
        &[(ENV_CONFIG, path_str(&config)), (ENV_HEARTBEAT, "50s")],
    );
    assert_eq!(error.code(), INVALID_SETTINGS);
    assert_eq!(error.exit_code(), 2);

    let short_timeout = temp.write_config("[session]\ntimeout_seconds = 50\n");
    let error = resolve_err(&invocation, &[(ENV_CONFIG, path_str(&short_timeout))]);
    assert_eq!(error.code(), INVALID_SETTINGS);
}

#[test]
fn toml_seconds_conversion_and_schema_validation() {
    let temp = TempDir::new();
    let invocation = parse(&["connect", "foo", "-p", "8080"]);
    let config = temp.write_config(
        r#"
[session]
heartbeat_seconds = 5
timeout_seconds = 15
handshake_seconds = 7
wait_seconds = 0

[discovery]
timeout_seconds = 2
"#,
    );
    let resolved = resolve(&invocation, &[(ENV_CONFIG, path_str(&config))]);
    assert_eq!(resolved.settings.heartbeat.as_millis(), 5_000);
    assert_eq!(resolved.settings.timeout.as_millis(), 15_000);
    assert_eq!(resolved.settings.handshake_timeout.as_millis(), 7_000);
    assert_eq!(resolved.settings.wait.as_millis(), 0);
    assert_eq!(resolved.settings.discovery_timeout.as_millis(), 2_000);

    let invalid_configs = [
        "[session]\nheartbeat_seconds = 20.0\n",
        "[session]\ntimeout_seconds = \"20\"\n",
        "[session]\nhandshake_seconds = -1\n",
        "[session]\nheartbeat_seconds = 0\n",
        "[session]\ntimeout_seconds = 0\n",
        "[session]\nhandshake_seconds = 0\n",
        "[session]\nheartbeat_seconds = 9223372036854775807\n",
        "[discovery]\ntimeout_seconds = 0\n",
        "[session]\nunknown = 1\n",
        "[ice]\nunknown = 1\n",
        "[discovery]\nunknown = 1\n",
        "[log]\nunknown = 1\n",
        "[unknown]\nvalue = 1\n",
        "unknown = 1\n",
        "[ice\n",
        "[ice]\nstun = \"stun:a.example:3478\"\n",
        "[ice]\nstun = [1]\n",
        "[ice]\nturn = \"relay\"\n",
        "[ice]\nturn = true\n",
        "[log]\nlevel = \"verbose\"\n",
        "[log]\nlevel = 1\n",
    ];
    for (index, contents) in invalid_configs.iter().enumerate() {
        let path = temp.write_named(&format!("invalid-{index}.toml"), contents);
        let error = resolve_err(&invocation, &[(ENV_CONFIG, path_str(&path))]);
        assert_eq!(error.code(), CONFIG_INVALID, "config {contents:?}");
        assert_eq!(error.exit_code(), 2);
    }

    // Explicit CLI and environment config paths reject missing files.
    let missing = temp.path().join("missing.toml");
    let missing_str = path_str(&missing);
    let cli_missing = parse(&["-c", missing_str, "status"]);
    let error = resolve_err(&cli_missing, &[]);
    assert_eq!(error.code(), CONFIG_NOT_FOUND);
    assert_eq!(error.exit_code(), 2);

    let error = resolve_err(&parse(&["status"]), &[(ENV_CONFIG, missing_str)]);
    assert_eq!(error.code(), CONFIG_NOT_FOUND);

    // A missing default path is not an error.
    let home = TempDir::new();
    let error_free = resolve(&parse(&["status"]), &[("HOME", path_str(home.path()))]);
    assert!(!error_free.settings.config_explicit);
    assert!(!error_free.settings.config_loaded);
    assert_eq!(
        error_free.settings.config_path,
        Some(home.path().join(".config/mxcat/config.toml"))
    );

    // Default config path is read when present.
    let default_path = home.write_named(
        ".config/mxcat/config.toml",
        "[session]\nheartbeat_seconds = 10\ntimeout_seconds = 40\n",
    );
    let loaded = resolve(&parse(&["status"]), &[("HOME", path_str(home.path()))]);
    assert!(loaded.settings.config_loaded);
    assert!(!loaded.settings.config_explicit);
    assert_eq!(loaded.settings.config_path, Some(default_path));
    assert_eq!(loaded.settings.heartbeat.as_millis(), 10_000);

    // XDG_CONFIG_HOME takes precedence over HOME for the default path.
    let xdg = TempDir::new();
    let xdg_config = xdg.write_named(
        "mxcat/config.toml",
        "[session]\nheartbeat_seconds = 12\ntimeout_seconds = 42\n",
    );
    let loaded = resolve(
        &parse(&["status"]),
        &[
            ("HOME", path_str(home.path())),
            ("XDG_CONFIG_HOME", path_str(xdg.path())),
        ],
    );
    assert_eq!(loaded.settings.config_path, Some(xdg_config));
    assert_eq!(loaded.settings.heartbeat.as_millis(), 12_000);
}

#[test]
fn relay_only_uses_effective_turn_policy_after_resolution() {
    let invocation = parse(&["listen", "foo", "-p", "4096", "--relay-only"]);
    let temp = TempDir::new();
    let config = temp.write_config("[ice]\nturn = \"matrix\"\n");

    let from_toml = resolve(&invocation, &[(ENV_CONFIG, path_str(&config))]);
    assert_eq!(from_toml.settings.ice.turn, TurnMode::Matrix);
    assert!(from_toml.settings.ice.relay_only);
    assert!(from_toml.settings.ice.stun.is_empty());
    assert!(!from_toml.settings.ice.turn_explicit);

    let from_env = resolve(&invocation, &[(ENV_TURN, "matrix")]);
    assert_eq!(from_env.settings.ice.turn, TurnMode::Matrix);
    assert!(from_env.settings.ice.relay_only);
    assert!(from_env.settings.ice.stun.is_empty());

    let connect = parse(&["connect", "foo", "-p", "8080", "--relay-only"]);
    let connect_env = resolve(&connect, &[(ENV_TURN, "matrix")]);
    assert_eq!(connect_env.settings.ice.turn, TurnMode::Matrix);
    assert!(connect_env.settings.ice.relay_only);

    let error = resolve_err(&invocation, &[]);
    assert_eq!(error.code(), INVALID_SETTINGS);
    let error = resolve_err(
        &invocation,
        &[(ENV_CONFIG, path_str(&config)), (ENV_TURN, "off")],
    );
    assert_eq!(error.code(), INVALID_SETTINGS);
}

#[test]
fn one_sided_cli_timer_overrides_validate_after_resolution() {
    let temp = TempDir::new();
    let heartbeat_cli = parse(&["listen", "foo", "-p", "4096", "--heartbeat", "50s"]);
    let long_timeout = temp.write_config("[session]\ntimeout_seconds = 200\n");
    let resolved = resolve(&heartbeat_cli, &[(ENV_CONFIG, path_str(&long_timeout))]);
    assert_eq!(resolved.settings.heartbeat.as_millis(), 50_000);
    assert_eq!(resolved.settings.timeout.as_millis(), 200_000);
    match resolved.effective_action() {
        Action::Listen(job) => {
            assert_eq!(job.heartbeat.as_millis(), 50_000);
            assert_eq!(job.timeout.as_millis(), 200_000);
            assert!(job.heartbeat_explicit);
            assert!(!job.timeout_explicit);
        }
        other => panic!("unexpected action {other:?}"),
    }
    let env_resolved = resolve(&heartbeat_cli, &[(ENV_TIMEOUT, "200s")]);
    assert_eq!(env_resolved.settings.heartbeat.as_millis(), 50_000);
    assert_eq!(env_resolved.settings.timeout.as_millis(), 200_000);

    let short_timeout = temp.write_config("[session]\ntimeout_seconds = 149\n");
    let error = resolve_err(&heartbeat_cli, &[(ENV_CONFIG, path_str(&short_timeout))]);
    assert_eq!(error.code(), INVALID_SETTINGS);

    let timeout_cli = parse(&["listen", "foo", "-p", "4096", "--timeout", "40s"]);
    let short_heartbeat = temp.write_config("[session]\nheartbeat_seconds = 10\n");
    let resolved = resolve(&timeout_cli, &[(ENV_CONFIG, path_str(&short_heartbeat))]);
    assert_eq!(resolved.settings.heartbeat.as_millis(), 10_000);
    assert_eq!(resolved.settings.timeout.as_millis(), 40_000);
    let long_heartbeat = temp.write_config("[session]\nheartbeat_seconds = 20\n");
    let error = resolve_err(&timeout_cli, &[(ENV_CONFIG, path_str(&long_heartbeat))]);
    assert_eq!(error.code(), INVALID_SETTINGS);

    let error = resolve_err(&heartbeat_cli, &[]);
    assert_eq!(error.code(), INVALID_SETTINGS);
    let error = resolve_err(&timeout_cli, &[]);
    assert_eq!(error.code(), INVALID_SETTINGS);
}

#[test]
fn default_config_path_handles_empty_and_relative_xdg_bases() {
    let invocation = parse(&["status"]);
    let home = TempDir::new();
    let expected = home.write_named(
        ".config/mxcat/config.toml",
        "[session]\nheartbeat_seconds = 13\ntimeout_seconds = 39\n",
    );
    let loaded = resolve(
        &invocation,
        &[("HOME", path_str(home.path())), ("XDG_CONFIG_HOME", "")],
    );
    assert!(loaded.settings.config_loaded);
    assert_eq!(loaded.settings.config_path, Some(expected));
    assert_eq!(loaded.settings.heartbeat.as_millis(), 13_000);

    for (pairs, key) in [
        (
            vec![
                ("HOME", path_str(home.path())),
                ("XDG_CONFIG_HOME", "relative/config"),
            ],
            "XDG_CONFIG_HOME",
        ),
        (vec![("HOME", "relative/home")], "HOME"),
    ] {
        let error = resolve_err(&invocation, &pairs);
        assert_eq!(error.code(), ENV_INVALID, "key {key}");
        assert!(error.message().contains(key), "{key}: {error}");
    }
}

#[test]
fn explicit_config_rejects_symlink_and_non_private_files() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new();
    let target = temp.write_config("[ice]\nturn = \"matrix\"\n");
    let link = temp.path().join("config-link.toml");
    symlink(&target, &link).expect("symlink config");

    let cli_link = parse(&["--config", path_str(&link), "status"]);
    let error = resolve_err(&cli_link, &[]);
    assert_eq!(error.code(), CONFIG_INVALID);
    assert!(error.message().contains("symlink"), "{error}");

    let error = resolve_err(&parse(&["status"]), &[(ENV_CONFIG, path_str(&link))]);
    assert_eq!(error.code(), CONFIG_INVALID);
    assert!(error.message().contains("symlink"), "{error}");

    let wide = temp.write_named("wide.toml", "[ice]\nturn = \"matrix\"\n");
    set_private_mode(&wide, 0o644);
    let cli_wide = parse(&["--config", path_str(&wide), "status"]);
    let error = resolve_err(&cli_wide, &[]);
    assert_eq!(error.code(), CONFIG_INVALID);
    assert!(error.message().contains("permissions"), "{error}");

    let error = resolve_err(&parse(&["status"]), &[(ENV_CONFIG, path_str(&wide))]);
    assert_eq!(error.code(), CONFIG_INVALID);
    assert!(error.message().contains("permissions"), "{error}");

    // Non-explicit default configuration keeps the legacy read behavior.
    let home = TempDir::new();
    let default_config = home.write_named(
        ".config/mxcat/config.toml",
        "[session]\nheartbeat_seconds = 14\ntimeout_seconds = 42\n",
    );
    set_private_mode(&default_config, 0o644);
    let loaded = resolve(&parse(&["status"]), &[("HOME", path_str(home.path()))]);
    assert!(loaded.settings.config_loaded);
    assert_eq!(loaded.settings.heartbeat.as_millis(), 14_000);
}

#[test]
fn default_config_fifo_is_rejected_promptly() {
    let home = TempDir::new();
    let config = home.path().join(".config/mxcat/config.toml");
    fs::create_dir_all(config.parent().expect("config parent")).expect("create config parent");
    nix::unistd::mkfifo(&config, nix::sys::stat::Mode::from_bits_truncate(0o600))
        .expect("create FIFO default config");

    let invocation = parse(&["status"]);
    let home_path = home.path().to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let env = env_map(&[("HOME", path_str(&home_path))]);
        tx.send(resolve_invocation_with_env(&invocation, &env).map(|_| ()))
            .expect("send resolution result");
    });
    let result = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("FIFO default config must not block");
    let error = result.expect_err("FIFO default config must be rejected");
    assert_eq!(error.code(), CONFIG_INVALID);
    assert!(error.message().contains("regular file"), "{error}");
    worker.join().expect("resolution worker");
}

#[test]
fn oversized_explicit_config_is_rejected() {
    let temp = TempDir::new();
    let oversized = temp.path().join("oversized.toml");
    fs::write(&oversized, vec![b'#'; (MAX_CONFIG_BYTES + 1) as usize])
        .expect("write oversized config");
    set_private_mode(&oversized, 0o600);

    let invocation = parse(&["status"]);
    let error = resolve_err(&invocation, &[(ENV_CONFIG, path_str(&oversized))]);
    assert_eq!(error.code(), CONFIG_INVALID);
    assert!(error.message().contains("exceeds maximum size"), "{error}");

    let cli_error = resolve_err(&parse(&["--config", path_str(&oversized), "status"]), &[]);
    assert_eq!(cli_error.code(), CONFIG_INVALID);
    assert!(
        cli_error.message().contains("exceeds maximum size"),
        "{cli_error}"
    );
}

#[test]
fn malformed_toml_errors_do_not_echo_source_lines() {
    let temp = TempDir::new();
    let invocation = parse(&["status"]);
    let marker = "SYNTHETIC_SECRET_TOKEN_7f3a";
    for contents in [
        format!("[ice]\nturn = \"{marker}\n"),
        format!("[login]\ndevice_name = \"{marker}\n"),
    ] {
        let path = temp.write_named("malformed-secret.toml", &contents);
        let error = resolve_err(&invocation, &[(ENV_CONFIG, path_str(&path))]);
        assert_eq!(error.code(), CONFIG_INVALID);
        assert!(
            !error.message().contains(marker),
            "source marker leaked: {error}"
        );
        assert!(
            !error.to_string().contains(marker),
            "source marker leaked: {error}"
        );
        assert!(error.message().contains("line "), "{error}");
        assert!(error.message().contains("column "), "{error}");
        assert!(error.message().contains("byte span "), "{error}");
    }
}

#[test]
fn secrets_are_never_read_from_environment() {
    let invocation = parse(&["listen", "foo", "-p", "4096"]);
    let secret = "super-secret-value-123";
    for key in [
        "MXCAT_ACCESS_TOKEN",
        "MXCAT_TOKEN",
        "MXCAT_OTP",
        "MXCAT_TOTP",
        "MXCAT_DEVICE_PIN",
        "MXCAT_IDENTITY_GRANT",
        "MXCAT_SECRET",
        "MXCAT_PASSWORD",
        "MXCAT_RECOVERY_KEY",
        "MXCAT_AUTH_POLICY",
    ] {
        let error = resolve_err(&invocation, &[(key, secret)]);
        assert_eq!(error.code(), ENV_FORBIDDEN, "{key}");
        assert_eq!(error.exit_code(), 2, "{key}");
        let text = error.to_string();
        assert!(text.contains(key), "message should name {key}: {text}");
        assert!(!text.contains(secret), "secret leaked in error: {text}");
    }

    // Secrets cannot enter through configuration fields either.
    let temp = TempDir::new();
    let config = temp.write_config(
        r#"
[auth]
token = "super-secret-value-123"
"#,
    );
    let error = resolve_err(&invocation, &[(ENV_CONFIG, path_str(&config))]);
    assert_eq!(error.code(), CONFIG_INVALID);
    assert!(!error.to_string().contains(secret));
}

#[test]
fn json_events_schema_and_error_mapping() {
    let ready = ReadyEvent::new("c7", "foo", "127.0.0.1:8080", "WORK_ID", "direct");
    assert_eq!(
        ready.to_json_line(),
        "{\"schema\":1,\"event\":\"ready\",\"job\":\"c7\",\"name\":\"foo\",\"local\":\"127.0.0.1:8080\",\"peer\":\"WORK_ID\",\"path\":\"direct\"}\n"
    );
    assert_eq!(ready.to_json_line().matches('\n').count(), 1);
    let parsed: Value = serde_json::from_str(&ready.to_json_line()).expect("ready JSON");
    assert_eq!(parsed["schema"], 1);
    assert_eq!(parsed["event"], "ready");
    assert_eq!(parsed["job"], "c7");
    assert_eq!(parsed["name"], "foo");
    assert_eq!(parsed["local"], "127.0.0.1:8080");
    assert_eq!(parsed["peer"], "WORK_ID");
    assert_eq!(parsed["path"], "direct");
    assert_eq!(parsed.as_object().unwrap().len(), 7);

    let unknown_code = ErrorEvent::new("BUSY", "exclusive listener is busy");
    assert_eq!(unknown_code.exit_status, 6);
    assert!(unknown_code.recovery.contains("--wait"));
    assert!(unknown_code.recovery.contains("--multi"));
    let parsed: Value = serde_json::from_str(&unknown_code.to_json_line()).expect("error JSON");
    assert_eq!(parsed["schema"], 1);
    assert_eq!(parsed["event"], "error");
    assert_eq!(parsed["code"], "BUSY");
    assert_eq!(parsed["message"], "exclusive listener is busy");
    assert_eq!(parsed["exit_status"], 6);
    assert_eq!(parsed.as_object().unwrap().len(), 6);
    assert_eq!(unknown_code.to_json_line().matches('\n').count(), 1);

    let custom =
        ErrorEvent::new("ADDRESS_IN_USE", "bind failed").with_recovery("Use `-p 9090` instead.");
    assert_eq!(custom.exit_status, 8);
    assert_eq!(custom.recovery, "Use `-p 9090` instead.");

    let status = StatusEvent::new(vec![StatusJob {
        job: "c7".to_string(),
        role: "connector".to_string(),
        name: "foo".to_string(),
        local_port: Some(8080),
        service_port: Some(4096),
        peer: Some("WORK_ID".to_string()),
        path: Some("direct".to_string()),
        state: "active".to_string(),
        age_seconds: 42,
        streams: 2,
        bytes_in: 100,
        bytes_out: 200,
        observed_candidates: Vec::new(),
    }]);
    let parsed: Value = serde_json::from_str(&status.to_json_line()).expect("status JSON");
    assert_eq!(parsed["schema"], 1);
    assert_eq!(parsed["event"], "status");
    assert_eq!(parsed["jobs"][0]["job"], "c7");
    assert_eq!(parsed["jobs"][0]["local_port"], 8080);
    assert_eq!(parsed["jobs"][0]["service_port"], 4096);
    assert_eq!(parsed["jobs"][0]["peer"], "WORK_ID");
    assert_eq!(parsed["jobs"][0]["path"], "direct");
    assert_eq!(parsed["jobs"][0]["streams"], 2);
    assert_eq!(parsed["jobs"][0]["bytes_in"], 100);
    assert_eq!(parsed["jobs"][0]["bytes_out"], 200);
    let empty_status = StatusEvent::new(Vec::new());
    let parsed: Value =
        serde_json::from_str(&empty_status.to_json_line()).expect("empty status JSON");
    assert_eq!(parsed["jobs"].as_array().unwrap().len(), 0);
    assert_eq!(empty_status.render_human(false), "No active jobs.\n");
    let human_status = status.render_human(false);
    assert!(human_status.contains("JOB"));
    assert!(human_status.contains("c7"));
    assert!(human_status.contains("connector"));
    assert!(human_status.contains("WORK_ID"));
    assert!(human_status.contains("direct"));

    let result = ResultEvent::new("stop", "stopped c7 (foo)");
    let parsed: Value = serde_json::from_str(&result.to_json_line()).expect("result JSON");
    assert_eq!(parsed["schema"], 1);
    assert_eq!(parsed["event"], "result");
    assert_eq!(parsed["action"], "stop");
    assert_eq!(parsed["message"], "stopped c7 (foo)");

    let mappings = [
        ("OK", 0),
        ("INVALID_ARGUMENT", 2),
        ("LOGIN_REQUIRED", 3),
        ("NO_LIVE_RESPONSE", 4),
        ("AMBIGUOUS_SELECTION", 5),
        ("BUSY", 6),
        ("NO_ICE_PATH", 7),
        ("ADDRESS_IN_USE", 8),
        ("DAEMON_FAILURE", 9),
        ("AUTHORIZATION_DENIED", 10),
        ("INTERRUPTED", 130),
    ];
    for (code, status) in mappings {
        assert_eq!(
            exit_status_for_error_code(code),
            status,
            "exit status for {code}"
        );
        let metadata = error_metadata(code);
        assert_eq!(metadata.exit_status, status);
        assert_eq!(metadata.recovery, recovery_for_error_code(code));
        assert!(!metadata.recovery.is_empty());
        let event = ErrorEvent::new(code, "detail");
        assert_eq!(event.exit_status, status);
        assert_eq!(event.recovery, metadata.recovery);
        let parsed: Value = serde_json::from_str(&event.to_json_line()).expect("mapped error JSON");
        assert_eq!(parsed["exit_status"], status);
    }
    assert_eq!(exit_status_for_error_code("UNKNOWN_CODE"), 9);
    assert!(!recovery_for_error_code("UNKNOWN_CODE").is_empty());
    assert!(recovery_for_error_code("SOURCE_POLICY_REQUIRED").contains("--allow-from"));
    assert!(recovery_for_error_code("ADDRESS_IN_USE").contains("-p PORT"));
    assert!(recovery_for_error_code("NO_ICE_PATH").contains("--turn matrix"));
    assert!(recovery_for_error_code("AMBIGUOUS_SELECTION").contains("discover"));
    assert!(recovery_for_error_code("BUSY").contains("--wait"));
    assert!(recovery_for_error_code("TARGET_ADDRESS_DENIED").contains("private"));
    for code in ["INVALID_REQUEST", "NOT_FOUND"] {
        let recovery = recovery_for_error_code(code).to_ascii_lowercase();
        assert!(
            !recovery.contains("totp") && !recovery.contains("2fa"),
            "generic recovery for {code} must be identifier-neutral"
        );
    }
    assert_eq!(exit_status_for_error_code(CONFIG_NOT_FOUND), 2);
    assert_eq!(exit_status_for_error_code(CONFIG_INVALID), 2);
    assert_eq!(exit_status_for_error_code(ENV_INVALID), 2);
    assert_eq!(exit_status_for_error_code(ENV_FORBIDDEN), 2);
    assert_eq!(exit_status_for_error_code(INVALID_SETTINGS), 2);
}

#[test]
fn no_color_and_output_separation() {
    assert!(color_enabled(false, false, true));
    assert!(!color_enabled(true, false, true));
    assert!(!color_enabled(false, true, true));
    assert!(!color_enabled(false, false, false));
    assert!(!color_enabled(true, true, false));

    let ready = ReadyEvent::new("c7", "foo", "127.0.0.1:8080", "WORK_ID", "direct");
    let error = ErrorEvent::new("ADDRESS_IN_USE", "port already bound");
    let status = StatusEvent::new(vec![StatusJob {
        job: "c7".to_string(),
        role: "listener".to_string(),
        name: "foo".to_string(),
        local_port: None,
        service_port: Some(4096),
        peer: None,
        path: None,
        state: "listening".to_string(),
        age_seconds: 3,
        streams: 0,
        bytes_in: 0,
        bytes_out: 0,
        observed_candidates: Vec::new(),
    }]);
    let result = ResultEvent::new("trust", "pinned WORK_ID");

    for text in [
        ready.render_human(false),
        error.render_human(false),
        status.render_human(false),
        result.render_human(false),
    ] {
        assert!(!text.contains("\x1b["), "unexpected ANSI: {text:?}");
    }
    assert!(ready.render_human(true).contains("\x1b["));
    assert!(error.render_human(true).contains("\x1b["));
    assert!(status.render_human(true).contains("\x1b["));
    assert!(result.render_human(true).contains("\x1b["));

    let json_output = Output::new(true, false, true, true);
    assert!(!json_output.stdout_color());
    assert!(!json_output.stderr_color());
    assert!(json_output.json());
    assert!(!json_output.no_color());

    let no_color_output = Output::new(false, true, true, true);
    assert!(!no_color_output.stdout_color());
    assert!(!no_color_output.stderr_color());

    let tty_output = Output::new(false, false, true, true);
    assert!(tty_output.stdout_color());
    assert!(tty_output.stderr_color());

    let redirected = Output::new(false, false, false, true);
    assert!(!redirected.stdout_color());
    assert!(redirected.stderr_color());

    // JSON events are separated: results on stdout, errors on stderr.
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    json_output
        .emit_ready(&mut stdout, &ready)
        .expect("emit ready");
    json_output
        .emit_status(&mut stdout, &status)
        .expect("emit status");
    json_output
        .emit_result(&mut stdout, &result)
        .expect("emit result");
    json_output
        .emit_error(&mut stderr, &error)
        .expect("emit error");
    let stdout_text = String::from_utf8(stdout).expect("stdout UTF-8");
    let stderr_text = String::from_utf8(stderr).expect("stderr UTF-8");
    assert_eq!(stdout_text.lines().count(), 3);
    assert_eq!(stderr_text.lines().count(), 1);
    assert!(!stdout_text.contains("\"event\":\"error\""));
    assert!(!stderr_text.contains("\"event\":\"ready\""));
    assert!(!stdout_text.contains("ADDRESS_IN_USE"));
    for line in stdout_text.lines().chain(stderr_text.lines()) {
        let parsed: Value = serde_json::from_str(line).expect("NDJSON line");
        assert_eq!(parsed["schema"], 1);
        assert!(parsed.get("event").is_some());
    }

    // Human output honors no-color and keeps errors off stdout.
    let human = Output::new(false, true, true, true);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    human.emit_ready(&mut stdout, &ready).expect("emit ready");
    human.emit_error(&mut stderr, &error).expect("emit error");
    let stdout_text = String::from_utf8(stdout).expect("stdout UTF-8");
    let stderr_text = String::from_utf8(stderr).expect("stderr UTF-8");
    assert!(!stdout_text.contains("\x1b["));
    assert!(!stderr_text.contains("\x1b["));
    assert!(stdout_text.contains("ready"));
    assert!(stderr_text.contains("ADDRESS_IN_USE"));
    assert!(!stdout_text.contains("ADDRESS_IN_USE"));

    assert_eq!(prompt_destination(true), PromptDestination::ControllingTty);
    assert_eq!(prompt_destination(false), PromptDestination::Stderr);
}

#[test]
fn completions_man_and_help_are_offline() {
    let bash = completion_script_string(Shell::Bash);
    let zsh = completion_script_string(Shell::Zsh);
    let fish = completion_script_string(Shell::Fish);
    for script in [&bash, &zsh, &fish] {
        assert!(!script.trim().is_empty());
        assert!(script.contains("mxcat"));
    }
    assert_ne!(bash, zsh);
    assert_ne!(bash, fish);
    assert_ne!(zsh, fish);
    assert!(bash.contains("complete") || bash.contains("_mxcat"));
    assert!(zsh.contains("#compdef") || zsh.contains("compdef"));
    assert!(fish.contains("complete -c mxcat"));
    assert_eq!(
        completion_script(Shell::Bash),
        completion_script(Shell::Bash)
    );

    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
        let mut buffer = Vec::new();
        write_completion(&mut buffer, shell).expect("write completion");
        assert_eq!(buffer, completion_script(shell));
    }

    let man = man_page().expect("man page");
    let man_text = String::from_utf8(man.clone()).expect("man UTF-8");
    assert!(!man_text.trim().is_empty());
    assert!(man_text.contains(".TH"));
    assert!(man_text.contains("mxcat"));
    assert!(man_text.contains("listen"));
    assert!(man_text.contains("connect"));
    assert!(man_text.contains("completions"));
    assert!(man_text.replace("\\-", "-").contains("--device-name"));
    assert!(man_text.contains("mxcat on HOSTNAME"));
    for script in [&bash, &zsh, &fish] {
        assert!(script.contains("device-name"));
    }
    let mut man_buffer = Vec::new();
    write_man_page(&mut man_buffer).expect("write man page");
    assert_eq!(man_buffer, man);

    let cmd = command();
    assert_eq!(cmd.get_name(), "mxcat");
    let subcommands: Vec<_> = cmd.get_subcommands().map(|c| c.get_name()).collect();
    assert!(subcommands.contains(&"listen"));
    assert!(subcommands.contains(&"connect"));
    assert!(subcommands.contains(&"completions"));

    // The completions action and help/version require neither login nor config.
    let completions_invocation = parse(&["completions", "--shell", "bash"]);
    let resolved = resolve(&completions_invocation, &[]);
    assert_eq!(
        resolved.effective_action(),
        Action::Completions { shell: Shell::Bash }
    );

    for args in [
        vec!["--help"],
        vec!["-h"],
        vec!["--version"],
        vec!["-V"],
        vec!["listen", "--help"],
        vec!["completions", "--help"],
    ] {
        let mut argv = vec![OsString::from("mxcat")];
        argv.extend(args.iter().map(OsString::from));
        let error = parse_invocation_from(argv).expect_err("help/version");
        assert!(error.is_help_or_version(), "args {args:?}");
        assert_eq!(error.exit_code(), 0, "args {args:?}");
        assert!(!error.to_string().trim().is_empty());
    }

    // The raw clap model and shared command model agree on command name.
    let raw = Cli::try_parse_from(["mxcat", "completions", "--shell", "zsh"]).expect("clap parse");
    let invocation = raw.into_invocation().expect("normalize");
    assert_eq!(invocation.action, Action::Completions { shell: Shell::Zsh });
}

#[test]
fn cli_permutations_and_multi_job_resolution_are_independent() {
    // C01: equivalent option order and spelling resolve to identical actions.
    let left = parse(&[
        "listen",
        "foo",
        "--target",
        "127.0.0.1:4096",
        "-m",
        "--heartbeat",
        "30s",
        "--timeout=200s",
    ]);
    let right = parse(&[
        "listen",
        "--timeout",
        "200s",
        "--heartbeat=30s",
        "-m",
        "--target=127.0.0.1:4096",
        "--name",
        "foo",
    ]);
    let left_resolved = resolve(&left, &[]);
    let right_resolved = resolve(&right, &[]);
    assert_eq!(
        left_resolved.effective_action(),
        right_resolved.effective_action()
    );
    assert_eq!(left_resolved.settings, right_resolved.settings);

    // C03: two jobs with different CLI/env/profile values resolve per invocation.
    let temp = TempDir::new();
    let config = temp.write_config(
        r#"
[session]
heartbeat_seconds = 11
timeout_seconds = 60
handshake_seconds = 12
wait_seconds = 13

[discovery]
timeout_seconds = 4

[log]
level = "warn"

[profiles.work.ice]
stun = ["stun:work.example:3478"]
turn = "matrix"

[profiles.work.session]
heartbeat_seconds = 21
timeout_seconds = 120
handshake_seconds = 22
wait_seconds = 23

[profiles.work.discovery]
timeout_seconds = 5

[profiles.work.log]
level = "debug"
"#,
    );
    let config_path = path_str(&config);

    let job_a_invocation = parse(&[
        "listen",
        "foo",
        "-p",
        "4096",
        "--heartbeat",
        "25s",
        "--timeout",
        "180s",
    ]);
    let job_a = resolve(
        &job_a_invocation,
        &[
            (ENV_CONFIG, config_path),
            (ENV_HEARTBEAT, "15s"),
            (ENV_PROFILE, "default"),
        ],
    );
    let job_b_invocation = parse(&["listen", "bar", "-p", "4097"]);
    let job_b = resolve(
        &job_b_invocation,
        &[
            (ENV_CONFIG, config_path),
            (ENV_PROFILE, "work"),
            (ENV_TIMEOUT, "200s"),
        ],
    );

    assert_eq!(job_a.settings.profile, "default");
    assert_eq!(job_a.settings.heartbeat.as_millis(), 25_000);
    assert_eq!(job_a.settings.timeout.as_millis(), 180_000);
    assert_eq!(job_a.settings.handshake_timeout.as_millis(), 12_000);
    assert_eq!(job_a.settings.log.level, LogLevel::Warn);
    assert_eq!(stun_hosts(&job_a), vec!["stun.cloudflare.com"]);

    assert_eq!(job_b.settings.profile, "work");
    assert_eq!(job_b.settings.heartbeat.as_millis(), 21_000);
    assert_eq!(job_b.settings.timeout.as_millis(), 200_000);
    assert_eq!(job_b.settings.handshake_timeout.as_millis(), 22_000);
    assert_eq!(job_b.settings.log.level, LogLevel::Debug);
    assert_eq!(stun_hosts(&job_b), vec!["work.example"]);
    assert_eq!(job_b.settings.ice.turn, TurnMode::Matrix);

    assert_ne!(job_a.settings, job_b.settings);
    assert_ne!(job_a.effective_action(), job_b.effective_action());
    match job_a.effective_action() {
        Action::Listen(job) => {
            assert_eq!(job.name.as_str(), "foo");
            assert_eq!(job.target.port.get(), 4096);
            assert!(job.heartbeat_explicit);
            assert!(job.timeout_explicit);
            assert!(!job.handshake_timeout_explicit);
        }
        other => panic!("unexpected action {other:?}"),
    }
    match job_b.effective_action() {
        Action::Listen(job) => {
            assert_eq!(job.name.as_str(), "bar");
            assert_eq!(job.target.port.get(), 4097);
            assert!(!job.heartbeat_explicit);
            assert!(!job.timeout_explicit);
            assert!(!job.handshake_timeout_explicit);
        }
        other => panic!("unexpected action {other:?}"),
    }
    assert_eq!(job_a.invocation, job_a_invocation);
    assert_eq!(job_b.invocation, job_b_invocation);

    // Resolution is deterministic and does not mutate prior results.
    let job_a_again = resolve(
        &job_a_invocation,
        &[
            (ENV_CONFIG, config_path),
            (ENV_HEARTBEAT, "15s"),
            (ENV_PROFILE, "default"),
        ],
    );
    assert_eq!(job_a_again, job_a);
    assert_eq!(job_b.settings.profile, "work");
}

#[test]
fn login_strict_isolation_cli_and_privacy_config() {
    let direct = parse(&["login", "--user", "@you:example.org", "--strict-isolation"]);
    match direct.action {
        Action::Login(spec) => {
            assert!(spec.strict_isolation);
            assert_eq!(spec.user, "@you:example.org");
        }
        other => panic!("unexpected action {other:?}"),
    }

    let temp = TempDir::new();
    let config = temp.write_config(
        r#"
[privacy]
strict_isolation = true
"#,
    );
    let config_path = path_str(&config);
    let login = parse(&["login", "--user", "@you:example.org"]);
    let resolved = resolve(&login, &[(ENV_CONFIG, config_path)]);
    assert!(resolved.settings.privacy.strict_isolation);
    match resolved.effective_action() {
        Action::Login(spec) => assert!(spec.strict_isolation),
        other => panic!("unexpected action {other:?}"),
    }

    let default = resolve(&login, &[]);
    assert!(!default.settings.privacy.strict_isolation);
    match default.effective_action() {
        Action::Login(spec) => assert!(!spec.strict_isolation),
        other => panic!("unexpected action {other:?}"),
    }

    let named_config = temp.write_named(
        "named.toml",
        r#"
[profiles.work.privacy]
strict_isolation = true
"#,
    );
    let named = parse(&["--profile", "work", "login", "--user", "@you:example.org"]);
    let resolved = resolve(&named, &[(ENV_CONFIG, path_str(&named_config))]);
    assert!(resolved.settings.privacy.strict_isolation);
    match resolved.effective_action() {
        Action::Login(spec) => assert!(spec.strict_isolation),
        other => panic!("unexpected action {other:?}"),
    }

    let invalid_type = temp.write_named(
        "invalid-type.toml",
        r#"
[privacy]
strict_isolation = "yes"
"#,
    );
    let error = resolve_err(&login, &[(ENV_CONFIG, path_str(&invalid_type))]);
    assert_eq!(error.code(), CONFIG_INVALID);

    let unknown_field = temp.write_named(
        "unknown-field.toml",
        r#"
[privacy]
server_enforced = true
"#,
    );
    let error = resolve_err(&login, &[(ENV_CONFIG, path_str(&unknown_field))]);
    assert_eq!(error.code(), CONFIG_INVALID);
}

#[test]
fn login_device_name_defaults_and_precedence_validation() {
    let login = parse(&["login", "--user", "@you:example.org"]);
    match &login.action {
        Action::Login(spec) => assert_eq!(spec.device_name, None),
        other => panic!("unexpected action {other:?}"),
    }
    let hostname = current_hostname_label();
    let expected_default = expected_default_device_name();
    let default = resolve(&login, &[]);
    assert_eq!(default.settings.login.device_name, expected_default);
    assert!(
        default.settings.login.device_name.contains(&hostname),
        "default device name must include the system hostname"
    );
    match default.effective_action() {
        Action::Login(spec) => {
            assert_eq!(spec.device_name.as_deref(), Some(expected_default.as_str()))
        }
        other => panic!("unexpected action {other:?}"),
    }

    let work_login = parse(&["--profile", "work", "login", "--user", "@you:example.org"]);
    let work_default = resolve(&work_login, &[]);
    assert_eq!(
        work_default.settings.login.device_name, expected_default,
        "profile name must not appear in the default device display name"
    );
    match work_default.effective_action() {
        Action::Login(spec) => {
            assert_eq!(spec.device_name.as_deref(), Some(expected_default.as_str()))
        }
        other => panic!("unexpected action {other:?}"),
    }

    let temp = TempDir::new();
    let config = temp.write_config(
        r#"
[login]
device_name = "mxcat@config"
"#,
    );
    let config_path = path_str(&config);
    let from_config = resolve(&login, &[(ENV_CONFIG, config_path)]);
    assert_eq!(from_config.settings.login.device_name, "mxcat@config");
    match from_config.effective_action() {
        Action::Login(spec) => assert_eq!(spec.device_name.as_deref(), Some("mxcat@config")),
        other => panic!("unexpected action {other:?}"),
    }

    let from_env = resolve(
        &login,
        &[(ENV_CONFIG, config_path), (ENV_DEVICE_NAME, "mxcat@env")],
    );
    assert_eq!(from_env.settings.login.device_name, "mxcat@env");
    match from_env.effective_action() {
        Action::Login(spec) => assert_eq!(spec.device_name.as_deref(), Some("mxcat@env")),
        other => panic!("unexpected action {other:?}"),
    }

    let cli = parse(&[
        "login",
        "--user",
        "@you:example.org",
        "--device-name",
        "mxcat@cli",
    ]);
    let from_cli = resolve(
        &cli,
        &[(ENV_CONFIG, config_path), (ENV_DEVICE_NAME, "mxcat@env")],
    );
    assert_eq!(from_cli.settings.login.device_name, "mxcat@cli");
    match from_cli.effective_action() {
        Action::Login(spec) => assert_eq!(spec.device_name.as_deref(), Some("mxcat@cli")),
        other => panic!("unexpected action {other:?}"),
    }

    let named_config = temp.write_named(
        "named-login.toml",
        r#"
[profiles.work.login]
device_name = "mxcat@work-laptop"
"#,
    );
    let named = resolve(&work_login, &[(ENV_CONFIG, path_str(&named_config))]);
    assert_eq!(named.settings.login.device_name, "mxcat@work-laptop");
    match named.effective_action() {
        Action::Login(spec) => assert_eq!(spec.device_name.as_deref(), Some("mxcat@work-laptop")),
        other => panic!("unexpected action {other:?}"),
    }

    for contents in [
        "[login]\ndevice_name = 42\n",
        "[login]\ndevice_name = \"\"\n",
        "[login]\ndevice_name = \" leading\"\n",
        "[login]\ndevice_name = \"line\\nbreak\"\n",
        "[login]\nunknown = 1\n",
    ] {
        let path = temp.write_named("invalid-login.toml", contents);
        let error = resolve_err(&login, &[(ENV_CONFIG, path_str(&path))]);
        assert_eq!(error.code(), CONFIG_INVALID, "config {contents:?}");
    }
}

#[test]
fn network_disclosure_rendering_and_status_observed_candidates() {
    let disclosure = NetworkDisclosureInfo {
        stun_hosts: vec![
            "stun:stun.example.org:3478".to_owned(),
            "stun:192.0.2.10:3478".to_owned(),
        ],
        turn_mode: TurnModeWire::Matrix,
        relay_only: false,
        ip_family: IpFamilyWire::Auto,
        contacts_external: true,
        observed_metadata: vec![
            "The configured STUN service observes your public source IP address, source UDP port, and request timing."
                .to_owned(),
            "Matrix TURN relay candidates expose relay IP addresses and ports; the TURN provider sees relayed traffic volume and endpoints."
                .to_owned(),
        ],
    };
    assert!(disclosure.requires_confirmation());
    let text = disclosure.render_text();
    assert!(text.contains("stun:stun.example.org:3478"), "{text}");
    assert!(text.contains("stun:192.0.2.10:3478"), "{text}");
    assert!(!text.contains("cloudflare"), "{text}");
    assert!(text.contains("homeserver-provided Matrix relay"), "{text}");
    assert!(text.contains("public source IP address"), "{text}");
    assert!(text.contains("source UDP port"), "{text}");
    assert!(text.contains("request timing"), "{text}");
    assert!(
        text.contains("relayed traffic volume and endpoints"),
        "{text}"
    );
    assert!(
        text.contains("refusal starts no network gathering"),
        "{text}"
    );

    let host_only = NetworkDisclosureInfo {
        stun_hosts: Vec::new(),
        turn_mode: TurnModeWire::Off,
        relay_only: false,
        ip_family: IpFamilyWire::Auto,
        contacts_external: false,
        observed_metadata: vec!["Local host candidates expose local interface IP addresses and UDP ports to the direct peer.".to_owned()],
    };
    assert!(!host_only.requires_confirmation());
    let text = host_only.render_text();
    assert!(text.contains("none (standalone STUN disabled)"), "{text}");
    assert!(
        text.contains("No external STUN/TURN host is configured"),
        "{text}"
    );

    let status = StatusEvent::new(vec![StatusJob {
        job: "c7".to_string(),
        role: "connector".to_string(),
        name: "foo".to_string(),
        local_port: Some(8080),
        service_port: Some(4096),
        peer: Some("WORK_ID".to_string()),
        path: Some("direct".to_string()),
        state: "active".to_string(),
        age_seconds: 42,
        streams: 2,
        bytes_in: 100,
        bytes_out: 200,
        observed_candidates: vec![ObservedCandidateInfo {
            candidate_type: "srflx".to_owned(),
            address: Some("203.0.113.9".to_owned()),
            port: Some(41234),
            protocol: Some("udp".to_owned()),
        }],
    }]);
    let parsed: Value = serde_json::from_str(&status.to_json_line()).expect("status JSON");
    assert_eq!(parsed["schema"], 1);
    assert_eq!(parsed["event"], "status");
    assert_eq!(parsed["jobs"][0]["job"], "c7");
    assert_eq!(
        parsed["jobs"][0]["observed_candidates"][0]["candidate_type"],
        "srflx"
    );
    assert_eq!(
        parsed["jobs"][0]["observed_candidates"][0]["address"],
        "203.0.113.9"
    );
    assert_eq!(parsed["jobs"][0]["observed_candidates"][0]["port"], 41234);
    assert_eq!(
        parsed["jobs"][0]["observed_candidates"][0]["protocol"],
        "udp"
    );
    let human = status.render_human(false);
    assert!(human.contains("OBSERVED_CANDIDATES"), "{human}");
    assert!(human.contains("srflx:203.0.113.9:41234/udp"), "{human}");

    // Status without observed candidates keeps the previous schema-1 shape.
    let no_candidates = StatusEvent::new(vec![StatusJob {
        observed_candidates: Vec::new(),
        ..status.jobs[0].clone()
    }]);
    let parsed: Value = serde_json::from_str(&no_candidates.to_json_line()).expect("status JSON");
    assert!(parsed["jobs"][0].get("observed_candidates").is_none());
}

#[test]
fn documented_cli_error_codes_map_to_documented_exits_and_recovery() {
    let docs = include_str!("../../../docs/cli.md");
    let mut in_section = false;
    let mut seen = std::collections::BTreeSet::new();
    for line in docs.lines() {
        if line.starts_with("## Exit statuses and stable error codes") {
            in_section = true;
            continue;
        }
        if in_section && line.starts_with("## ") {
            break;
        }
        if !in_section || !line.starts_with('|') {
            continue;
        }
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        if cells.len() != 3 {
            continue;
        }
        let Ok(exit) = cells[0].parse::<i32>() else {
            continue;
        };
        for token in cells[2].split('`').skip(1).step_by(2) {
            let mut bytes = token.bytes();
            let is_code = bytes.next().is_some_and(|b| b.is_ascii_uppercase())
                && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
            if !is_code {
                continue;
            }
            seen.insert(token.to_owned());
            assert_eq!(exit_status_for_error_code(token), exit, "exit for {token}");
            let metadata = error_metadata(token);
            assert_eq!(metadata.exit_status, exit, "metadata exit for {token}");
            assert_eq!(
                metadata.recovery,
                recovery_for_error_code(token),
                "recovery for {token}"
            );
            assert!(!metadata.recovery.is_empty(), "empty recovery for {token}");
            let event = ErrorEvent::new(token, "detail");
            assert_eq!(event.exit_status, exit, "event exit for {token}");
            assert_eq!(event.recovery, metadata.recovery);
        }
    }
    for expected in [
        "OK",
        "INVALID_ARGUMENT",
        "LOGIN_EXPIRED",
        "LOGIN_DENIED",
        "LOGIN_ACCOUNT_MISMATCH",
        "MATRIX_BACKEND_UNAVAILABLE",
        "MATRIX_BACKEND_FAILURE",
        "UNSUPPORTED_FEATURE",
        "LOCAL_POLICY_VIOLATION",
        "INTERRUPTED",
        "CANCELLED",
    ] {
        assert!(
            seen.contains(expected),
            "documented code {expected} not parsed"
        );
    }
    assert_eq!(exit_status_for_error_code("LOGIN_EXPIRED"), 3);
    assert_eq!(exit_status_for_error_code("LOGIN_DENIED"), 10);
    assert_eq!(exit_status_for_error_code("LOGIN_ACCOUNT_MISMATCH"), 10);
    assert_eq!(exit_status_for_error_code("MATRIX_BACKEND_UNAVAILABLE"), 7);
    assert_eq!(exit_status_for_error_code("MATRIX_BACKEND_FAILURE"), 7);
    assert_eq!(exit_status_for_error_code("LOGIN_CANCELLED"), 130);
    assert_eq!(exit_status_for_error_code("ACCOUNT_MISMATCH"), 2);
    assert!(!recovery_for_error_code("LOGIN_CANCELLED").is_empty());
    assert!(!recovery_for_error_code("ACCOUNT_MISMATCH").is_empty());
}

#[test]
fn doctor_with_no_checks_fails_with_trailing_error_event() {
    let outcome = render_ipc_result(IpcResult::Doctor {
        checks: Vec::new(),
        effective_account: None,
        privacy_mode: None,
        isolation_mode: None,
        token_mode: None,
    });
    assert_eq!(outcome.exit_status, 9);
    let Some(OutputEvent::Result(event)) = outcome.event else {
        panic!("expected doctor result event");
    };
    assert_eq!(event.action, "doctor");
    assert_eq!(event.message, "no checks ran");
    let error = outcome.trailing_error.expect("trailing error event");
    assert_eq!(error.code, "DAEMON_FAILURE");
    assert_eq!(error.exit_status, 9);
    assert!(!error.recovery.is_empty());
}

#[test]
fn human_output_escapes_control_characters_in_device_and_approval_fields() {
    let evil = "bad\nline\x1b[31mred\tend\r";
    let device_outcome = render_ipc_result(IpcResult::Devices {
        devices: vec![DeviceInfo {
            device_id: evil.into(),
            label: Some(evil.into()),
            verified: true,
            approved: false,
            fingerprint: Some(evil.into()),
        }],
    });
    let Some(OutputEvent::Result(event)) = device_outcome.event else {
        panic!("expected devices result event");
    };
    let human = Output::new(false, true, true, true).result_text(&event);
    assert_eq!(human.lines().count(), 1, "{human:?}");
    assert!(!human.contains('\x1b'), "{human:?}");
    assert!(
        human.contains("\\x0a") && human.contains("\\x1b") && human.contains("\\x09"),
        "{human:?}"
    );
    let parsed: Value = serde_json::from_str(&event.to_json_line()).expect("devices json");
    assert_eq!(parsed["message"], event.message.as_str());

    let approvals_outcome = render_ipc_result(IpcResult::Approvals {
        requests: vec![ApprovalRequestInfo {
            request: evil.into(),
            account: Some(evil.into()),
            device_label: Some(evil.into()),
            device: evil.into(),
            fingerprint: Some(evil.into()),
            expires_in_ms: Some(5000),
            confirmation_phrase: Some(evil.into()),
        }],
    });
    let Some(OutputEvent::Result(event)) = approvals_outcome.event else {
        panic!("expected approvals result event");
    };
    let human = Output::new(false, true, true, true).result_text(&event);
    assert_eq!(human.lines().count(), 1, "{human:?}");
    assert!(!human.contains('\x1b'), "{human:?}");
    assert!(
        human.contains("\\x0a") && human.contains("\\x1b") && human.contains("\\x0d"),
        "{human:?}"
    );
    let parsed: Value = serde_json::from_str(&event.to_json_line()).expect("approvals json");
    assert_eq!(parsed["message"], event.message.as_str());

    let line = approval_pending_message(evil, Some(evil), Some(evil), evil, Some(evil), Some(1000));
    assert!(!line.chars().any(char::is_control), "{line:?}");
    assert!(line.contains("\\x0a") && line.contains("\\x1b"), "{line:?}");
}

#[test]
fn human_output_escapes_bidi_and_zero_width_format_controls() {
    let format_controls = [
        '\u{061c}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{200e}', '\u{200f}', '\u{202a}',
        '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}',
        '\u{2069}', '\u{feff}',
    ];
    let evil: String = format_controls.iter().collect();
    let assert_escaped = |human: &str, context: &str| {
        assert!(
            !human.chars().any(|ch| format_controls.contains(&ch)),
            "raw format control leaked in {context}: {human:?}"
        );
        for &ch in &format_controls {
            let escaped = format!("\\u{{{:x}}}", ch as u32);
            assert!(
                human.contains(&escaped),
                "missing {escaped} in {context}: {human:?}"
            );
        }
    };

    let device_outcome = render_ipc_result(IpcResult::Devices {
        devices: vec![DeviceInfo {
            device_id: evil.clone(),
            label: Some(evil.clone()),
            verified: true,
            approved: false,
            fingerprint: Some(evil.clone()),
        }],
    });
    let Some(OutputEvent::Result(event)) = device_outcome.event else {
        panic!("expected devices result event");
    };
    let human = Output::new(false, true, true, true).result_text(&event);
    assert_eq!(human.lines().count(), 1, "{human:?}");
    assert_escaped(&human, "devices");
    let parsed: Value = serde_json::from_str(&event.to_json_line()).expect("devices json");
    assert_eq!(parsed["message"], event.message.as_str());

    let approvals_outcome = render_ipc_result(IpcResult::Approvals {
        requests: vec![ApprovalRequestInfo {
            request: evil.clone(),
            account: Some(evil.clone()),
            device_label: Some(evil.clone()),
            device: evil.clone(),
            fingerprint: Some(evil.clone()),
            expires_in_ms: Some(5000),
            confirmation_phrase: Some(evil.clone()),
        }],
    });
    let Some(OutputEvent::Result(event)) = approvals_outcome.event else {
        panic!("expected approvals result event");
    };
    let human = Output::new(false, true, true, true).result_text(&event);
    assert_eq!(human.lines().count(), 1, "{human:?}");
    assert_escaped(&human, "approvals");
    let parsed: Value = serde_json::from_str(&event.to_json_line()).expect("approvals json");
    assert_eq!(parsed["message"], event.message.as_str());

    let line = approval_pending_message(
        &evil,
        Some(&evil),
        Some(&evil),
        &evil,
        Some(&evil),
        Some(1000),
    );
    assert_escaped(&line, "approval_pending_message");

    // escape_human_lines applies to raw message and recovery fields too.
    let error = ErrorEvent::new("BIDI_TEST", evil.clone()).with_recovery(evil.clone());
    let human = Output::new(false, true, true, true).error_text(&error);
    assert_escaped(&human, "error");
    let parsed: Value = serde_json::from_str(error.to_json_line().trim()).expect("error json");
    assert_eq!(parsed["message"], evil.as_str());
    let result = ResultEvent::new("action", evil.clone());
    let human = Output::new(false, true, true, true).result_text(&result);
    assert_escaped(&human, "result");
    let parsed: Value = serde_json::from_str(&result.to_json_line()).expect("result json");
    assert_eq!(parsed["message"], evil.as_str());
}

#[test]
fn login_result_escapes_control_characters_and_emits_valid_json() {
    let evil = "bad\nline\x1b[31mred\tend\r\u{9b}end";
    let outcome = render_ipc_result(IpcResult::LoginStarted {
        scope_warning: None,
        user: evil.into(),
        homeserver: Some(evil.into()),
        state: evil.into(),
        method: Some(evil.into()),
        login_id: None,
        verification_uri: Some(evil.into()),
        verification_uri_complete: Some(evil.into()),
        user_code: Some(evil.into()),
        interval_ms: Some(5_000),
        expires_at_ms: Some(10_000),
    });
    let Some(OutputEvent::Result(event)) = outcome.event else {
        panic!("expected login result event");
    };
    let human = Output::new(false, true, true, true).result_text(&event);
    assert_eq!(human.lines().count(), 1, "{human:?}");
    assert!(
        !human.chars().any(|ch| ch.is_control() && ch != '\n'),
        "{human:?}"
    );
    assert!(
        human.contains("\\x0a")
            && human.contains("\\x1b")
            && human.contains("\\x0d")
            && human.contains("\\x09")
            && human.contains("\\u{9b}"),
        "{human:?}"
    );
    assert!(
        !human.contains('\x1b') && !human.contains('\u{9b}'),
        "{human:?}"
    );
    let wire = event.to_json_line();
    assert!(
        !wire.chars().any(|ch| ch.is_control() && ch != '\n'),
        "{wire:?}"
    );
    let parsed: Value = serde_json::from_str(&wire).expect("valid login json");
    let message = parsed["message"].as_str().expect("message");
    assert!(
        !message.chars().any(char::is_control),
        "parsed message leaked controls: {message:?}"
    );
    assert!(message.contains("\\x1b") && message.contains("\\u{9b}"));

    // Other login variants and lifecycle results escape dynamic fields too.
    for result in [
        IpcResult::LoginPending {
            login_id: "login-1".into(),
            user: evil.into(),
            state: evil.into(),
            next_poll_at_ms: 1,
            interval_ms: 2,
            expires_at_ms: 3,
        },
        IpcResult::LoginCompleted {
            login_id: "login-1".into(),
            user: evil.into(),
            device: evil.into(),
            homeserver: evil.into(),
            state: evil.into(),
        },
        IpcResult::Trusted {
            device: evil.into(),
        },
        IpcResult::Stopped { job: evil.into() },
        IpcResult::TotpVerified { name: evil.into() },
    ] {
        let outcome = render_ipc_result(result);
        let Some(OutputEvent::Result(event)) = outcome.event else {
            panic!("expected result event");
        };
        assert!(
            !event.message.chars().any(char::is_control),
            "unescaped control in {:?}",
            event.message
        );
        let parsed: Value = serde_json::from_str(&event.to_json_line()).expect("valid json");
        assert_eq!(parsed["message"], event.message.as_str());
    }
}

#[test]
fn bind_address_required_cli_error_maps_to_local_socket_exit() {
    let error = mxcat_runtime::IpcError::new(
        "BIND_ADDRESS_REQUIRED",
        "selected interface has zero eligible addresses",
        mxcat_core::ExitStatus::LocalSocket,
        false,
    );
    let event = mxcat_cli::render::error_event_from_ipc(&error);
    assert_eq!(event.code, "BIND_ADDRESS_REQUIRED");
    assert_eq!(event.exit_status, 8);
    let json = Output::new(true, true, true, true).error_text(&event);
    let parsed: Value = serde_json::from_str(json.trim()).expect("error json");
    assert_eq!(parsed["code"], "BIND_ADDRESS_REQUIRED");
    assert_eq!(parsed["exit_status"], 8);
    let human = Output::new(false, true, true, true).error_text(&event);
    assert!(human.contains("exit status: 8"), "{human}");
}

#[test]
fn error_event_from_ipc_rejects_success_and_invalid_exit_status() {
    let error = mxcat_runtime::IpcError::new(
        "BIND_ADDRESS_REQUIRED",
        "selected interface has zero eligible addresses",
        mxcat_core::ExitStatus::Success,
        false,
    );
    assert_eq!(error.exit_status, 0);
    let event = mxcat_cli::render::error_event_from_ipc(&error);
    assert_eq!(event.exit_status, 8);
    assert_eq!(
        event.exit_status,
        exit_status_for_error_code("BIND_ADDRESS_REQUIRED")
    );

    let invalid = mxcat_runtime::IpcError {
        exit_status: 1,
        ..error
    };
    let event = mxcat_cli::render::error_event_from_ipc(&invalid);
    assert_eq!(event.exit_status, 8);
}

#[test]
fn duplicate_default_profile_is_rejected_for_any_selected_profile() {
    let temp = TempDir::new();
    let path = temp.write_named(
        "duplicate-default.toml",
        "[ice]\n[profiles.default]\n[session]\nheartbeat_seconds = 20\n[profiles.work.session]\nheartbeat_seconds = 25\n",
    );
    let error = resolve_err(
        &parse(&["--profile", "work", "listen", "foo", "-p", "4096"]),
        &[(ENV_CONFIG, path_str(&path))],
    );
    assert_eq!(error.code(), CONFIG_INVALID);
    assert_eq!(error.exit_code(), 2);
    assert!(
        error.message().contains(
            "profile `default` is defined both at the top level and under `[profiles.default]`"
        ),
        "message: {}",
        error.message()
    );
}
