// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! End-to-end tests for the `mxcat` binary: offline help/completions, exit
//! status mapping, daemon foreground and auto-start lifecycle, profile
//! isolation, foreground listen/connect cancellation and mocked IPC results.

mod common;

use std::fs;
use std::io::Read;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::{Command, Output as ProcessOutput, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use mxcat_runtime::{
    CREDENTIALS_SCHEMA_VERSION, Daemon, DaemonConfig, EngineCommand, EngineContext, EngineFuture,
    EngineHandler, IcePolicyWire, IpFamilyWire, IpcClient, IpcError, IpcRequest, IpcResponse,
    IpcResult, JobContext, JobEventSender, JobSpec, ListenRequest, ListenerModeWire,
    ProfileStateStore, ResponseFrame, SecretText, StateStore, StoredCredentials, TurnModeWire,
    UnlockablePassphraseKeyProvider, read_frame_bytes, wait_for_ready, write_frame_body,
};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

fn build_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build tokio runtime")
}

fn assert_status_json(output: &ProcessOutput) -> Value {
    assert_eq!(
        output.status.code(),
        Some(0),
        "status failed: {}",
        output_text(output).1
    );
    let (stdout, stderr) = output_text(output);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    let events = json_lines(&stdout);
    assert_eq!(events.len(), 1, "stdout: {stdout}");
    let event = events[0].clone();
    assert_eq!(event["schema"].as_u64(), Some(1));
    assert_eq!(event["event"].as_str(), Some("status"));
    assert!(event["jobs"].is_array(), "missing jobs: {event}");
    event
}

fn assert_result_json(output: &ProcessOutput, action: &str) -> Value {
    assert_eq!(
        output.status.code(),
        Some(0),
        "command failed: {}",
        output_text(output).1
    );
    let (stdout, stderr) = output_text(output);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    let events = json_lines(&stdout);
    assert_eq!(events.len(), 1, "stdout: {stdout}");
    let event = events[0].clone();
    assert_eq!(event["schema"].as_u64(), Some(1));
    assert_eq!(event["event"].as_str(), Some("result"));
    assert_eq!(event["action"].as_str(), Some(action));
    assert!(event["message"].as_str().is_some_and(|m| !m.is_empty()));
    event
}

fn assert_error_json(output: &ProcessOutput, code: &str, exit: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(exit),
        "unexpected exit: {}",
        output_text(output).1
    );
    let (stdout, stderr) = output_text(output);
    assert!(stdout.is_empty(), "unexpected stdout on error: {stdout}");
    let events = json_lines(&stderr);
    assert_eq!(events.len(), 1, "stderr: {stderr}");
    let event = events[0].clone();
    assert_eq!(event["schema"].as_u64(), Some(1));
    assert_eq!(event["event"].as_str(), Some("error"));
    assert_eq!(event["code"].as_str(), Some(code));
    assert_eq!(event["exit_status"].as_i64(), Some(i64::from(exit)));
    assert!(
        event["message"]
            .as_str()
            .is_some_and(|message| !message.is_empty())
    );
    assert!(
        event["recovery"]
            .as_str()
            .is_some_and(|recovery| !recovery.is_empty())
    );
    event
}

fn assert_error_json_with_warning(output: &ProcessOutput, code: &str, exit: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(exit),
        "unexpected exit: {}",
        output_text(output).1
    );
    let (stdout, stderr) = output_text(output);
    let stdout_events = json_lines(&stdout);
    assert_eq!(stdout_events.len(), 1, "expected warning stdout: {stdout}");
    assert_eq!(stdout_events[0]["event"].as_str(), Some("result"));
    assert_eq!(stdout_events[0]["action"].as_str(), Some("warning"));
    assert!(
        stdout_events[0]["message"]
            .as_str()
            .is_some_and(|message| message.contains("Matrix login grants broad"))
    );
    let events = json_lines(&stderr);
    assert_eq!(events.len(), 1, "stderr: {stderr}");
    let event = events[0].clone();
    assert_eq!(event["schema"].as_u64(), Some(1));
    assert_eq!(event["event"].as_str(), Some("error"));
    assert_eq!(event["code"].as_str(), Some(code));
    assert_eq!(event["exit_status"].as_i64(), Some(i64::from(exit)));
    assert!(
        event["message"]
            .as_str()
            .is_some_and(|message| !message.is_empty())
    );
    assert!(
        event["recovery"]
            .as_str()
            .is_some_and(|recovery| !recovery.is_empty())
    );
    event
}

fn assert_no_secret(text: &str) {
    for marker in [
        "SECRETVALUE123",
        "access_token",
        "Bearer ",
        "a=fingerprint:",
        "a=candidate:",
    ] {
        assert!(
            !text.contains(marker),
            "unexpected secret marker {marker:?} in output: {text}"
        );
    }
}

fn proc_pgid(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.rsplit_once(')')?.1;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    let _ppid = fields.next()?;
    fields.next()?.parse().ok()
}

#[test]
fn help_version_and_completions_are_offline() {
    let env = TestEnv::new();
    let out = env.run_with_env(
        &["--help"],
        &[
            ("MXCAT_STUN", "not-a-stun-uri"),
            ("MXCAT_ACCESS_TOKEN", "SECRETVALUE123"),
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let (stdout, stderr) = output_text(&out);
    assert!(stderr.is_empty(), "help stderr: {stderr}");
    assert!(stdout.contains("Usage"));
    assert!(stdout.contains("listen"));
    assert!(stdout.contains("connect"));
    assert!(stdout.contains("browser PKCE"), "top help: {stdout}");
    assert!(
        !stdout.contains("or SSO"),
        "top help still advertises SSO: {stdout}"
    );

    let version = env.run_with_env(&["--version"], &[("MXCAT_ACCESS_TOKEN", "SECRETVALUE123")]);
    assert_eq!(version.status.code(), Some(0));
    let (stdout, stderr) = output_text(&version);
    assert!(stderr.is_empty());
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")));

    for args in [
        vec!["listen", "--help"],
        vec!["connect", "--help"],
        vec!["approver", "add", "--help"],
    ] {
        let out = env.run(&args);
        assert_eq!(out.status.code(), Some(0));
        let (stdout, stderr) = output_text(&out);
        assert!(stderr.is_empty());
        assert!(stdout.contains("Usage"));
    }
    let login_help = env.run(&["login", "--help"]);
    assert_eq!(login_help.status.code(), Some(0));
    let (stdout, stderr) = output_text(&login_help);
    assert!(stderr.is_empty());
    assert!(stdout.contains("browser PKCE"), "login help: {stdout}");
    assert!(
        !stdout.contains("or SSO"),
        "login help advertises SSO: {stdout}"
    );
    assert!(stdout.contains("--device-name"));
    assert!(stdout.contains("mxcat on HOSTNAME"));

    let mut scripts = Vec::new();
    for shell in ["bash", "zsh", "fish"] {
        let out = env.run(&["completions", "--shell", shell]);
        assert_eq!(out.status.code(), Some(0), "shell {shell}");
        let (stdout, stderr) = output_text(&out);
        assert!(stderr.is_empty(), "shell {shell} stderr: {stderr}");
        assert!(!stdout.trim().is_empty(), "shell {shell} empty");
        assert!(stdout.contains("mxcat"));
        scripts.push(stdout);
    }
    assert_ne!(scripts[0], scripts[1]);
    assert_ne!(scripts[0], scripts[2]);
    assert_ne!(scripts[1], scripts[2]);
    assert!(!env.runtime_dir.join("mxcat").exists());
}

#[test]
fn malformed_url_errors_do_not_echo_embedded_credentials() {
    let env = TestEnv::new();
    let secret = "SYNTHETIC_SECRET";
    let userinfo = "user:SYNTHETIC_SECRET@";
    let homeserver = "https://user:SYNTHETIC_SECRET@example.org";
    let stun = "stun:user:SYNTHETIC_SECRET@stun.example.org:3478";

    for (args, code, prefix) in [
        (
            vec![
                "login",
                "-u",
                "@you:example.org",
                "--homeserver",
                homeserver,
            ],
            "INVALID_ARGUMENT",
            "invalid homeserver URL",
        ),
        (
            vec!["listen", "foo", "-p", "4096", "--stun", stun],
            "INVALID_ENDPOINT",
            "invalid STUN URI",
        ),
    ] {
        let human = env.run(&args);
        assert_eq!(human.status.code(), Some(2), "args: {args:?}");
        let (stdout, stderr) = output_text(&human);
        assert!(stdout.is_empty(), "stdout for {args:?}: {stdout}");
        assert!(stderr.contains(prefix), "stderr for {args:?}: {stderr}");
        assert!(
            !stderr.contains(secret),
            "human error leaked secret for {args:?}: {stderr}"
        );
        assert!(
            !stderr.contains(userinfo),
            "human error leaked userinfo for {args:?}: {stderr}"
        );

        let mut json_args = vec!["--json"];
        json_args.extend(args.iter().copied());
        let json = env.run(&json_args);
        let event = assert_error_json(&json, code, 2);
        let message = event["message"].as_str().expect("message");
        let (_, json_stderr) = output_text(&json);
        assert!(message.contains(prefix), "message: {message}");
        for output in [message, json_stderr.as_str()] {
            assert!(
                !output.contains(secret),
                "JSON error leaked secret for {args:?}: {output}"
            );
            assert!(
                !output.contains(userinfo),
                "JSON error leaked userinfo for {args:?}: {output}"
            );
        }
    }
}

#[test]
fn completions_ignore_forbidden_env_invalid_config_and_unsafe_log_file() {
    let env = TestEnv::new();
    let invalid_config = env.config_home.join("mxcat").join("config.toml");
    fs::create_dir_all(invalid_config.parent().expect("config parent")).expect("config dir");
    fs::write(&invalid_config, "not valid = [").expect("write invalid config");
    let unsafe_log = env.base.join("unsafe.log");
    fs::write(&unsafe_log, b"").expect("write unsafe log");
    set_mode(&unsafe_log, 0o644);
    let unsafe_log_arg = unsafe_log.to_str().expect("utf8 log path").to_owned();
    let invalid_config_arg = invalid_config
        .to_str()
        .expect("utf8 config path")
        .to_owned();

    for shell in ["bash", "zsh", "fish"] {
        let out = env.run_with_env(
            &[
                "--profile",
                "completions-test",
                "--log-file",
                &unsafe_log_arg,
                "completions",
                "--shell",
                shell,
            ],
            &[
                ("MXCAT_ACCESS_TOKEN", "SECRETVALUE123"),
                ("MXCAT_CONFIG", &invalid_config_arg),
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "shell {shell}: {}",
            output_text(&out).1
        );
        let (stdout, stderr) = output_text(&out);
        assert!(stderr.is_empty(), "shell {shell} stderr: {stderr}");
        assert!(stdout.contains("mxcat"), "shell {shell} stdout: {stdout}");
        assert!(!stdout.contains("SECRETVALUE123"));
    }
    assert_eq!(
        fs::read(&unsafe_log).expect("read unsafe log"),
        b"",
        "completions must not initialize or write the log file"
    );
    assert!(!env.runtime_dir.join("mxcat").exists());

    // Invalid default config alone must not affect offline completion output.
    let default_config = env.run(&["completions", "--shell", "bash"]);
    assert_eq!(
        default_config.status.code(),
        Some(0),
        "stderr: {}",
        output_text(&default_config).1
    );
    let (stdout, stderr) = output_text(&default_config);
    assert!(stderr.is_empty(), "stderr: {stderr}");
    assert!(stdout.contains("complete") || stdout.contains("_mxcat"));

    // Unsafe log file alone must not create logging side effects either.
    fs::remove_file(&invalid_config).expect("remove invalid config");
    let log_only = env.run(&[
        "--profile",
        "completions-test",
        "--log-file",
        &unsafe_log_arg,
        "completions",
        "--shell",
        "fish",
    ]);
    assert_eq!(
        log_only.status.code(),
        Some(0),
        "stderr: {}",
        output_text(&log_only).1
    );
    let (stdout, stderr) = output_text(&log_only);
    assert!(stderr.is_empty(), "stderr: {stderr}");
    assert!(stdout.contains("complete -c mxcat"));
    assert_eq!(fs::read(&unsafe_log).expect("read unsafe log"), b"");
}

#[test]
fn completions_are_offline_with_malformed_env_config_secret_and_log_file() {
    let env = TestEnv::new();
    let invalid_config = env.base.join("invalid.toml");
    fs::write(&invalid_config, "not valid = [").expect("write invalid config");
    set_mode(&invalid_config, 0o600);
    let invalid_config = invalid_config
        .to_str()
        .expect("utf8 config path")
        .to_owned();
    let log_path = env.base.join("completions.log");
    let log_path_str = log_path.to_str().expect("utf8 log path").to_owned();

    let assert_script = |out: &ProcessOutput, shell: &str| {
        assert_eq!(
            out.status.code(),
            Some(0),
            "shell {shell}: {}",
            output_text(out).1
        );
        let (stdout, stderr) = output_text(out);
        assert!(stderr.is_empty(), "shell {shell} stderr: {stderr}");
        assert!(!stdout.trim().is_empty(), "shell {shell} empty output");
        assert!(stdout.contains("mxcat"), "shell {shell} script: {stdout}");
        assert!(
            !stdout.contains("SECRETVALUE123"),
            "shell {shell} leaked secret: {stdout}"
        );
    };

    for shell in ["bash", "zsh", "fish"] {
        let args = [
            "--log-file",
            log_path_str.as_str(),
            "completions",
            "--shell",
            shell,
        ];
        assert_script(
            &env.run_with_env(&args, &[("MXCAT_STUN", "not-a-stun-uri")]),
            shell,
        );
        assert_script(
            &env.run_with_env(
                &args,
                &[
                    ("MXCAT_CONFIG", invalid_config.as_str()),
                    ("MXCAT_HEARTBEAT", "not-a-duration"),
                ],
            ),
            shell,
        );
        assert_script(
            &env.run_with_env(&args, &[("MXCAT_ACCESS_TOKEN", "SECRETVALUE123")]),
            shell,
        );
        assert_script(
            &env.run_with_env(
                &args,
                &[
                    ("MXCAT_CONFIG", invalid_config.as_str()),
                    ("MXCAT_STUN", "not-a-stun-uri"),
                    ("MXCAT_ACCESS_TOKEN", "SECRETVALUE123"),
                ],
            ),
            shell,
        );
        assert!(
            !log_path.exists(),
            "--log-file was created for completions shell {shell}"
        );
        assert!(!env.runtime_dir.join("mxcat").exists());
    }
}

#[test]
fn invalid_input_and_old_two_positional_exit_2() {
    let env = TestEnv::new();

    let old_listen = env.run(&["listen", "foo", "4096"]);
    assert_eq!(old_listen.status.code(), Some(2));
    let (stdout, stderr) = output_text(&old_listen);
    assert!(stdout.is_empty());
    assert!(stderr.contains("INVALID_ARGUMENT"));
    assert!(stderr.contains("retired two-positional"));
    assert!(stderr.contains("mxcat listen foo --target"));
    assert!(stderr.contains("recovery:"));

    let old_connect_json = env.run(&["--json", "connect", "foo", "8080"]);
    let event = assert_error_json(&old_connect_json, "INVALID_ARGUMENT", 2);
    let message = event["message"].as_str().expect("message");
    assert!(message.contains("retired two-positional"));
    assert!(message.contains("mxcat connect foo --bind"));

    let port_zero = env.run(&["--json", "listen", "foo", "-p", "0"]);
    let event = assert_error_json(&port_zero, "INVALID_ENDPOINT", 2);
    assert!(event["message"].as_str().unwrap().contains("port"));

    let zero_duration = env.run(&["--json", "listen", "foo", "-p", "4096", "--heartbeat", "0s"]);
    assert_error_json(&zero_duration, "INVALID_DURATION", 2);

    let missing_target = env.run(&["--json", "listen", "foo"]);
    assert_error_json(&missing_target, "INVALID_ARGUMENT", 2);

    let unknown_flag = env.run(&["--json", "--definitely-not-a-flag"]);
    assert_error_json(&unknown_flag, "INVALID_ARGUMENT", 2);

    let bad_log_level = env.run(&["-v", "--log-level", "debug", "status"]);
    assert_eq!(bad_log_level.status.code(), Some(2));
    let (stdout, stderr) = output_text(&bad_log_level);
    assert!(stdout.is_empty());
    assert!(stderr.contains("INVALID_ARGUMENT"));

    let forbidden = env.run_with_env(&["status"], &[("MXCAT_ACCESS_TOKEN", "SECRETVALUE123")]);
    assert_eq!(forbidden.status.code(), Some(2));
    let (stdout, stderr) = output_text(&forbidden);
    assert!(stdout.is_empty());
    assert!(stderr.contains("ENV_FORBIDDEN"));
    assert!(stderr.contains("MXCAT_ACCESS_TOKEN"));
    assert!(!stderr.contains("SECRETVALUE123"));
    assert_no_secret(&stderr);
    assert!(!env.runtime_dir.join("mxcat").exists());
}

#[test]
fn log_file_safety_is_validated_before_daemon_start() {
    let env = TestEnv::new();
    let target = env.base.join("log-target");
    fs::write(&target, b"").expect("target log");
    set_mode(&target, 0o600);
    let link = env.base.join("log-link");
    symlink(&target, &link).expect("symlink log");

    let symlink_out = env.run(&[
        "--profile",
        "logtest",
        "--log-file",
        link.to_str().unwrap(),
        "--json",
        "status",
    ]);
    let event = assert_error_json(&symlink_out, "STORAGE_FAILURE", 9);
    assert!(
        event["message"]
            .as_str()
            .unwrap()
            .contains("refusing symlink")
    );
    assert!(!env.runtime_dir.join("mxcat").exists());

    let unsafe_file = env.base.join("unsafe.log");
    fs::write(&unsafe_file, b"").expect("write unsafe log");
    set_mode(&unsafe_file, 0o644);
    let unsafe_out = env.run(&[
        "--profile",
        "logtest",
        "--log-file",
        unsafe_file.to_str().unwrap(),
        "--json",
        "status",
    ]);
    assert_error_json(&unsafe_out, "STORAGE_FAILURE", 9);
    assert!(!env.runtime_dir.join("mxcat").exists());
}

fn assert_single_escaped_human_error(output: &ProcessOutput, code: &str, exit: i32) -> String {
    assert_eq!(
        output.status.code(),
        Some(exit),
        "unexpected exit: {}",
        output_text(output).1
    );
    let (stdout, stderr) = output_text(output);
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert!(!stderr.contains('\x1b'), "raw ESC leaked: {stderr:?}");
    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "expected one 3-line error block: {stderr:?}"
    );
    assert!(
        lines[0].starts_with(&format!("error [{code}]: ")),
        "stderr: {stderr:?}"
    );
    assert!(lines[1].starts_with("recovery: "), "stderr: {stderr:?}");
    assert_eq!(lines[2], format!("exit status: {exit}"));
    assert!(
        lines[0].contains("\\x0a") && lines[0].contains("\\x1b"),
        "escaped path missing: {stderr:?}"
    );
    stderr
}

#[test]
fn config_and_log_paths_escape_control_characters_in_human_and_json_errors() {
    let env = TestEnv::new();
    let evil_config = "/missing\nrecovery: forged\nexit status: 0\x1b[31m";

    let human = env.run(&["--config", evil_config, "status"]);
    let stderr = assert_single_escaped_human_error(&human, "INVALID_ARGUMENT", 2);
    assert!(
        stderr
            .lines()
            .nth(1)
            .is_some_and(|line| line.contains("Check the command syntax")),
        "forged recovery replaced real recovery: {stderr:?}"
    );
    let json = env.run(&["--json", "--config", evil_config, "status"]);
    let event = assert_error_json(&json, "INVALID_ARGUMENT", 2);
    let message = event["message"].as_str().unwrap();
    assert!(
        message.contains("\\x0a") && message.contains("\\x1b"),
        "message: {message:?}"
    );
    assert!(
        !message.chars().any(char::is_control),
        "raw control in message: {message:?}"
    );

    let env_human = env.run_with_env(&["status"], &[("MXCAT_CONFIG", evil_config)]);
    assert_single_escaped_human_error(&env_human, "ENV_INVALID", 2);
    let env_json = env.run_with_env(&["--json", "status"], &[("MXCAT_CONFIG", evil_config)]);
    let event = assert_error_json(&env_json, "ENV_INVALID", 2);
    let message = event["message"].as_str().unwrap();
    assert!(
        message.contains("\\x0a") && message.contains("\\x1b"),
        "message: {message:?}"
    );
    assert!(
        !message.chars().any(char::is_control),
        "raw control in message: {message:?}"
    );

    let evil_log = "log\nrecovery: forged\nexit status: 0\x1b[31m";
    let human = env.run(&["--log-file", evil_log, "status"]);
    assert_single_escaped_human_error(&human, "INVALID_ARGUMENT", 2);
    let json = env.run(&["--json", "--log-file", evil_log, "status"]);
    let event = assert_error_json(&json, "INVALID_ARGUMENT", 2);
    let message = event["message"].as_str().unwrap();
    assert!(
        message.contains("\\x0a") && message.contains("\\x1b"),
        "message: {message:?}"
    );
    assert!(
        !message.chars().any(char::is_control),
        "raw control in message: {message:?}"
    );

    assert!(
        !env.runtime_dir.join("mxcat").exists(),
        "path validation started a daemon or created runtime state"
    );
}

#[test]
fn foreground_daemon_ping_status_doctor_and_graceful_shutdown() {
    let env = TestEnv::new();
    let rt = build_rt();
    let paths = env.paths("default");

    let mut command = Command::new(mxcat_bin());
    env.configure_command(&mut command);
    let mut child = command
        .args(["--profile", "default", "daemon"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn foreground daemon");
    let mut guard = PidGuard::new(child.id());
    if let Err(error) = wait_for_daemon_child(&mut child, &paths, DAEMON_READY_TIMEOUT) {
        guard.disarm();
        panic!("daemon socket not ready: {error}");
    }

    let pong = rt.block_on(async {
        let mut client = IpcClient::connect(&paths.socket_path)
            .await
            .expect("connect daemon");
        mxcat_cli::client::ping(&mut client).await.expect("ping")
    });
    match pong {
        IpcResult::Pong {
            server_version,
            protocol,
            supported_features,
        } => {
            assert_eq!(protocol, 1);
            assert_eq!(server_version, env!("CARGO_PKG_VERSION"));
            assert!(supported_features.iter().any(|f| f == "forwarding.v1"));
            assert!(supported_features.iter().any(|f| f == "enrollment.v1"));
        }
        other => panic!("expected Pong, got {other:?}"),
    }

    let status = env.run(&["--profile", "default", "--json", "status"]);
    let status_event = assert_status_json(&status);
    assert!(status_event["jobs"].as_array().unwrap().is_empty());

    let doctor = env.run(&["--profile", "default", "--json", "doctor"]);
    let doctor_event = assert_result_json(&doctor, "doctor");
    let message = doctor_event["message"].as_str().unwrap();
    assert!(message.contains("ok profile"));
    assert!(message.contains("state_directory"));
    assert!(message.contains("network: skipped"));

    let second = env.run(&["--profile", "default", "daemon"]);
    assert_eq!(second.status.code(), Some(9));
    let (stdout, stderr) = output_text(&second);
    assert!(stdout.is_empty());
    assert!(stderr.contains("DAEMON_ALREADY_RUNNING"));
    assert!(stderr.contains("recovery:"));
    assert!(wait_for_socket(&paths, Duration::from_secs(2)));

    send_signal(child.id(), "TERM");
    let status = wait_child(&mut child, Duration::from_secs(5)).expect("daemon did not exit");
    assert!(status.success(), "daemon exit status: {status:?}");
    guard.disarm();

    let mut stdout = String::new();
    let mut stderr = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(stdout.is_empty(), "daemon stdout: {stdout}");
    assert!(stderr.is_empty(), "daemon stderr: {stderr}");
    assert!(
        wait_until(Duration::from_secs(2), || !paths.socket_path.exists()),
        "daemon socket was not removed"
    );
    assert!(wait_until(Duration::from_secs(2), || !pid_running(
        child.id()
    )));
}

#[test]
fn daemon_privacy_config_strict_isolation_is_authoritative_for_legacy_ipc_and_doctor() {
    let env = TestEnv::new();
    let rt = build_rt();
    let paths = env.paths("default");
    let config_dir = env.config_home.join("mxcat");
    fs::create_dir_all(&config_dir).expect("create config dir");
    set_mode(&config_dir, 0o700);
    let config_path = config_dir.join("config.toml");
    fs::write(&config_path, "[privacy]\nstrict_isolation = true\n").expect("write config");
    set_mode(&config_path, 0o600);

    let mut command = Command::new(mxcat_bin());
    env.configure_command(&mut command);
    let mut child = command
        .args(["--profile", "default", "daemon"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn foreground daemon");
    let mut guard = PidGuard::new(child.id());
    if let Err(error) = wait_for_daemon_child(&mut child, &paths, DAEMON_READY_TIMEOUT) {
        guard.disarm();
        panic!("daemon socket not ready: {error}");
    }

    let raw_paths = paths.clone();
    let error = rt.block_on(async move {
        // Login secrets use the private non-JSON frame; configured daemon
        // strict isolation remains authoritative when the request field is
        // false.
        let request_id = mxcat_runtime::RequestId::new("config-strict-login").expect("id");
        let login = IpcRequest::Login {
            user: "@you:example.org".into(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        };
        let private = mxcat_runtime::PrivateRequestFrame::new(request_id, login).expect("frame");
        let body = private.encode_body().expect("encode private frame");
        let mut stream = tokio::net::UnixStream::connect(&raw_paths.socket_path)
            .await
            .expect("connect raw IPC");
        write_frame_body(&mut stream, &body)
            .await
            .expect("write private frame");
        let response_body = read_frame_bytes(&mut stream)
            .await
            .expect("read login response");
        let response: ResponseFrame =
            serde_json::from_slice(&response_body).expect("decode response frame");
        match response {
            ResponseFrame {
                response: IpcResponse::Error { error },
                ..
            } => error,
            other => panic!("expected error response, got {other:?}"),
        }
    });
    assert_eq!(error.code, "STRICT_ISOLATION_REFUSED");
    assert_eq!(error.exit_code(), 10);
    assert!(
        error.message.contains("dedicated Matrix account"),
        "message: {}",
        error.message
    );
    assert!(
        error
            .recovery
            .as_deref()
            .is_some_and(|recovery| recovery.contains("dedicated Matrix account"))
    );

    let doctor = env.run(&["--profile", "default", "--json", "doctor"]);
    let event = assert_result_json(&doctor, "doctor");
    let message = event["message"].as_str().unwrap();
    assert!(
        message.contains("isolation_mode: strict_isolation_refused"),
        "message: {message}"
    );
    assert!(message.contains("strict_isolation=unsupported_refused"));

    send_signal(child.id(), "TERM");
    let status = wait_child(&mut child, Duration::from_secs(5)).expect("daemon did not exit");
    assert!(status.success(), "daemon exit status: {status:?}");
    guard.disarm();
    let mut stdout = String::new();
    let mut stderr = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(stdout.is_empty(), "daemon stdout: {stdout}");
    assert!(stderr.is_empty(), "daemon stderr: {stderr}");
    assert!(wait_until(Duration::from_secs(2), || !paths
        .socket_path
        .exists()));
}

#[test]
fn daemon_login_explicit_strict_isolation_refuses_without_config_policy() {
    let env = TestEnv::new();
    let rt = build_rt();
    let paths = env.paths("default");
    let output = env.run(&[
        "--json",
        "login",
        "--user",
        "@you:example.org",
        "--strict-isolation",
    ]);
    assert_eq!(
        output.status.code(),
        Some(10),
        "stderr: {}",
        output_text(&output).1
    );
    let (stdout, stderr) = output_text(&output);
    let events = json_lines(&stdout);
    assert_eq!(events.len(), 1, "stdout: {stdout}");
    assert_eq!(events[0]["action"].as_str(), Some("warning"));
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("STRICT_ISOLATION_REFUSED"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(10));
    assert!(
        errors[0]["recovery"]
            .as_str()
            .is_some_and(|recovery| recovery.contains("dedicated Matrix account"))
    );
    assert!(
        wait_for_socket(&paths, Duration::from_secs(2)),
        "auto-started daemon socket missing"
    );
    let pid = daemon_pid(&rt, &paths);
    let mut guard = PidGuard::new(pid);
    send_signal(pid, "TERM");
    assert!(wait_until(Duration::from_secs(5), || !paths
        .socket_path
        .exists()));
    assert!(wait_until(Duration::from_secs(3), || !pid_running(pid)));
    guard.disarm();
}

#[test]
fn auto_start_creates_one_daemon_per_profile_and_cleans_up() {
    let env = TestEnv::new();
    let rt = build_rt();
    let alpha = env.paths("alpha");
    let beta = env.paths("beta");

    let first = env.run(&["--profile", "alpha", "--json", "status"]);
    let event = assert_status_json(&first);
    assert!(event["jobs"].as_array().unwrap().is_empty());
    assert!(wait_for_socket(&alpha, Duration::from_secs(2)));

    let pid_alpha = daemon_pid(&rt, &alpha);
    let mut guard_alpha = PidGuard::new(pid_alpha);
    let pong = rt.block_on(async {
        let mut client = IpcClient::connect(&alpha.socket_path)
            .await
            .expect("connect alpha daemon");
        mxcat_cli::client::ping(&mut client).await.expect("ping")
    });
    assert!(matches!(pong, IpcResult::Pong { .. }));

    let second = env.run(&["--profile", "alpha", "--json", "status"]);
    assert_status_json(&second);
    assert_eq!(daemon_pid(&rt, &alpha), pid_alpha);

    let beta_status = env.run(&["--profile", "beta", "--json", "doctor"]);
    let beta_event = assert_result_json(&beta_status, "doctor");
    assert!(
        beta_event["message"]
            .as_str()
            .unwrap()
            .contains("ok profile")
    );
    assert!(wait_for_socket(&beta, Duration::from_secs(2)));
    let pid_beta = daemon_pid(&rt, &beta);
    let mut guard_beta = PidGuard::new(pid_beta);
    assert_ne!(pid_alpha, pid_beta);
    assert_ne!(alpha.socket_path, beta.socket_path);
    assert_ne!(alpha.profile_state_dir, beta.profile_state_dir);
    assert!(pid_running(pid_alpha));
    assert!(pid_running(pid_beta));

    send_signal(pid_alpha, "TERM");
    send_signal(pid_beta, "TERM");
    assert!(
        wait_until(Duration::from_secs(5), || !alpha.socket_path.exists()),
        "alpha socket was not removed"
    );
    assert!(
        wait_until(Duration::from_secs(5), || !beta.socket_path.exists()),
        "beta socket was not removed"
    );
    assert!(wait_until(Duration::from_secs(3), || !pid_running(
        pid_alpha
    )));
    assert!(wait_until(Duration::from_secs(3), || !pid_running(
        pid_beta
    )));
    guard_alpha.disarm();
    guard_beta.disarm();
}

#[test]
fn mock_daemon_commands_json_human_and_exit_mapping() {
    let env = TestEnv::new();
    let rt = build_rt();
    let daemon = start_mock_daemon(&rt, &env, "default");
    let paths = daemon.paths.clone();

    let log_path = env.base.join("mxcat.log");
    let logged = env.run(&[
        "--log-level",
        "debug",
        "--log-file",
        log_path.to_str().unwrap(),
        "--json",
        "status",
    ]);
    assert_status_json(&logged);
    let metadata = fs::symlink_metadata(&log_path).expect("log file metadata");
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    let login = env.run(&["--json", "login", "--user", "@you:example.org"]);
    assert_eq!(login.status.code(), Some(0));
    let (login_stdout, login_stderr) = output_text(&login);
    assert!(login_stderr.is_empty(), "stderr: {login_stderr}");
    let login_events = json_lines(&login_stdout);
    assert_eq!(login_events.len(), 2, "stdout: {login_stdout}");
    assert_eq!(login_events[0]["action"].as_str(), Some("warning"));
    assert!(
        login_events[0]["message"]
            .as_str()
            .unwrap()
            .contains("broad Client-Server API access")
    );
    assert_eq!(login_events[1]["action"].as_str(), Some("login"));
    let message = login_events[1]["message"].as_str().unwrap();
    assert!(message.contains("@you:example.org"));
    assert!(message.contains("not exposed"));
    assert!(!message.contains("token"));
    assert_no_secret(message);

    let login_human = env.run(&["login", "--user", "@you:example.org"]);
    assert_eq!(login_human.status.code(), Some(0));
    let (stdout, stderr) = output_text(&login_human);
    assert!(stderr.is_empty());
    assert!(stdout.contains("warning:"));
    assert!(stdout.contains("broad Client-Server API access"));
    assert!(stdout.contains("login:"));
    assert!(stdout.contains("@you:example.org"));
    assert!(stdout.contains("verification URL"));

    let login_fail = env.run(&["--json", "login", "--user", "@fail:example.org"]);
    assert_error_json_with_warning(&login_fail, "MATRIX_BACKEND_UNAVAILABLE", 7);

    let devices = env.run(&["--json", "devices"]);
    let event = assert_result_json(&devices, "devices");
    let message = event["message"].as_str().unwrap();
    assert!(message.contains("WORK_ID"));
    assert!(message.contains("HOME_ID"));
    assert!(message.contains("ABCD 1234"));
    let devices_human = env.run(&["devices"]);
    assert_eq!(devices_human.status.code(), Some(0));
    let (stdout, stderr) = output_text(&devices_human);
    assert!(stderr.is_empty());
    assert!(stdout.contains("devices:"));
    assert!(stdout.contains("WORK_ID"));

    let trust = env.run(&["--json", "trust", "--device", "WORK_ID"]);
    assert_eq!(trust.status.code(), Some(0));
    let (trust_stdout, trust_stderr) = output_text(&trust);
    assert!(trust_stderr.is_empty(), "stderr: {trust_stderr}");
    let trust_events = json_lines(&trust_stdout);
    assert_eq!(trust_events.len(), 2, "stdout: {trust_stdout}");
    assert_eq!(trust_events[0]["action"].as_str(), Some("warning"));
    assert_eq!(trust_events[1]["action"].as_str(), Some("trust"));
    assert!(
        trust_events[1]["message"]
            .as_str()
            .unwrap()
            .contains("WORK_ID")
    );
    let trust_fail = env.run(&["--json", "trust", "--device", "UNVERIFIED"]);
    assert_error_json_with_warning(&trust_fail, "TRUST_REQUIRED", 3);
    let trust_human = env.run(&["trust", "--device", "UNVERIFIED"]);
    assert_eq!(trust_human.status.code(), Some(3));
    let (stdout, stderr) = output_text(&trust_human);
    assert!(stdout.contains("warning:"));
    assert!(stderr.contains("error [TRUST_REQUIRED]"));
    assert!(stderr.contains("recovery:"));

    let trust_own = env.run(&["--json", "trust", "--device", "OWN_ID"]);
    let trust_own_error = assert_error_json_with_warning(&trust_own, "INVALID_REQUEST", 2);
    assert!(
        trust_own_error["message"]
            .as_str()
            .unwrap()
            .contains("cannot trust the current device itself")
    );
    let trust_own_human = env.run(&["trust", "--device", "OWN_ID"]);
    assert_eq!(trust_own_human.status.code(), Some(2));
    let (stdout, stderr) = output_text(&trust_own_human);
    assert!(stdout.contains("warning:"));
    assert!(stderr.contains("error [INVALID_REQUEST]"));

    let revoke = env.run(&["--json", "revoke", "--device", "WORK_ID"]);
    let event = assert_result_json(&revoke, "revoke");
    assert!(event["message"].as_str().unwrap().contains("WORK_ID"));
    let revoke_missing = env.run(&["--json", "revoke", "--device", "UNKNOWN"]);
    assert_error_json(&revoke_missing, "NOT_FOUND", 2);

    let discover = env.run(&["--json", "discover", "foo"]);
    let event = assert_result_json(&discover, "discover");
    let message = event["message"].as_str().unwrap();
    assert!(message.contains("foo"));
    assert!(message.contains("WORK_ID"));
    assert!(message.contains("available"));
    let discover_all = env.run(&["--json", "discover"]);
    let event = assert_result_json(&discover_all, "discover");
    let message = event["message"].as_str().unwrap();
    assert!(message.contains("bar") && message.contains("HOME_ID") && message.contains("busy"));
    let discover_dup = env.run(&["--json", "discover", "dup"]);
    let event = assert_result_json(&discover_dup, "discover");
    let message = event["message"].as_str().unwrap();
    assert!(
        message.contains("WORK_ID") && message.contains("HOME_ID") && message.contains("ambiguous")
    );
    let discover_offline = env.run(&["--json", "discover", "offline"]);
    assert_error_json(&discover_offline, "NO_RESPONSE", 4);
    let discover_human = env.run(&["discover", "foo"]);
    assert_eq!(discover_human.status.code(), Some(0));
    let (stdout, stderr) = output_text(&discover_human);
    assert!(stderr.is_empty());
    assert!(stdout.contains("discover:") && stdout.contains("foo"));

    let logout = env.run(&["--json", "logout"]);
    let event = assert_result_json(&logout, "logout");
    assert!(event["message"].as_str().unwrap().contains("incomplete"));

    let doctor = env.run(&["--json", "doctor"]);
    let event = assert_result_json(&doctor, "doctor");
    let message = event["message"].as_str().unwrap();
    assert!(message.contains("ok profile"));
    assert!(message.contains("network: skipped"));
    assert!(message.contains("account: @you:example.org"));
    assert!(message.contains("privacy_mode: filtered_sync_only"));
    assert!(message.contains("isolation_mode: standard"));
    assert!(message.contains("token_mode: broad_oauth_client_scope"));
    let doctor_network = env.run(&["--json", "doctor", "--network"]);
    let event = assert_result_json(&doctor_network, "doctor");
    assert!(
        event["message"]
            .as_str()
            .unwrap()
            .contains("network probe completed")
    );
    let doctor_human = env.run(&["doctor"]);
    assert_eq!(doctor_human.status.code(), Some(0));
    let (stdout, stderr) = output_text(&doctor_human);
    assert!(stderr.is_empty());
    assert!(stdout.contains("doctor:") && stdout.contains("ok profile"));
    assert!(stdout.contains("account: @you:example.org"));
    assert!(stdout.contains("privacy_mode: filtered_sync_only"));

    let approver_add = env.run(&["--json", "approver", "add", "--device", "ADMIN1"]);
    let event = assert_result_json(&approver_add, "approver-add");
    assert!(event["message"].as_str().unwrap().contains("ADMIN1"));
    let approver_fail = env.run(&["--json", "approver", "add", "--device", "UNTRUSTED"]);
    assert_error_json(&approver_fail, "TRUST_REQUIRED", 3);
    let approver_list = env.run(&["--json", "approver", "list"]);
    let event = assert_result_json(&approver_list, "approver-list");
    assert!(event["message"].as_str().unwrap().contains("ADMIN1"));
    let approver_list_human = env.run(&["approver", "list"]);
    assert_eq!(approver_list_human.status.code(), Some(0));
    let (stdout, stderr) = output_text(&approver_list_human);
    assert!(stderr.is_empty());
    assert!(stdout.contains("approver-list:") && stdout.contains("ADMIN1"));
    let approver_remove = env.run(&["--json", "approver", "remove", "--device", "ADMIN1"]);
    let event = assert_result_json(&approver_remove, "approver-remove");
    assert!(event["message"].as_str().unwrap().contains("ADMIN1"));

    let request = env.run(&["--json", "request-access", "--device", "WORK_ID"]);
    let event = assert_result_json(&request, "request-access");
    let message = event["message"].as_str().unwrap();
    assert!(message.contains("req-123") && message.contains("WORK_ID"));
    let approvals = env.run(&["--json", "approvals"]);
    let event = assert_result_json(&approvals, "approvals");
    let message = event["message"].as_str().unwrap();
    assert!(message.contains("req-123") && message.contains("NEW_ID"));
    assert!(message.contains("account=@you:example.org"));
    assert!(message.contains("device_label=mxcat@home"));
    assert!(message.contains("fingerprint=EFGH 5678"));
    assert!(message.contains("expires_in_ms=60000"));
    let approvals_human = env.run(&["approvals"]);
    assert_eq!(approvals_human.status.code(), Some(0));
    let (stdout, stderr) = output_text(&approvals_human);
    assert!(stderr.is_empty());
    assert!(stdout.contains("account=@you:example.org"));
    assert!(stdout.contains("device_label=mxcat@home"));
    assert!(stdout.contains("fingerprint=EFGH 5678"));
    let approval_log = env.base.join("approvals.log");
    let approvals_logged = env.run(&[
        "--log-level",
        "debug",
        "--log-file",
        approval_log.to_str().unwrap(),
        "--json",
        "approvals",
    ]);
    assert_eq!(approvals_logged.status.code(), Some(0));
    let log_contents = fs::read_to_string(&approval_log).unwrap_or_default();
    assert!(!log_contents.contains("@you:example.org"));
    assert!(!log_contents.contains("mxcat@home"));
    let approve = env.run(&["--json", "approve", "--request", "req-123"]);
    let event = assert_result_json(&approve, "approve");
    assert!(event["message"].as_str().unwrap().contains("req-123"));
    let deny = env.run(&["--json", "deny", "--request", "req-123"]);
    let event = assert_result_json(&deny, "deny");
    assert!(event["message"].as_str().unwrap().contains("req-123"));
    let approve_fail = env.run(&["--json", "approve", "--request", "bad"]);
    assert_error_json(&approve_fail, "AUTHORIZATION_DENIED", 10);

    let report = daemon.finish(&rt);
    assert!(report.socket_removed);
    assert!(!paths.socket_path.exists());
}

#[test]
fn mock_foreground_listen_connect_sigint_and_status_stop() {
    let env = TestEnv::new();
    let rt = build_rt();
    let daemon = start_mock_daemon(&rt, &env, "default");
    let paths = daemon.paths.clone();

    let listen = ChildSession::spawn(
        &env,
        &[
            "--json",
            "listen",
            "foo",
            "-p",
            "4096",
            "--no-stun",
            "--turn",
            "off",
        ],
    );
    let line = listen.wait_line(Duration::from_secs(5));
    let ready: Value = serde_json::from_str(&line).expect("ready json");
    assert_eq!(ready["schema"].as_u64(), Some(1));
    assert_eq!(ready["event"].as_str(), Some("ready"));
    assert_eq!(ready["name"].as_str(), Some("foo"));
    assert_eq!(ready["job"].as_str(), Some("l1"));
    assert!(
        ready["local"]
            .as_str()
            .is_some_and(|local| local.contains("4096")),
        "listener ready local: {ready}"
    );
    send_signal(listen.child.id(), "INT");
    let (status, stdout_rest, stderr) = listen.finish(Duration::from_secs(5));
    assert_eq!(status.code(), Some(130));
    assert!(stdout_rest.trim().is_empty(), "extra stdout: {stdout_rest}");
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["event"].as_str(), Some("error"));
    assert_eq!(errors[0]["code"].as_str(), Some("INTERRUPTED"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(130));
    assert!(
        errors[0]["message"]
            .as_str()
            .unwrap()
            .contains("listener remains active")
    );

    let jobs = status_jobs(&rt, &paths);
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].name, "foo");
    assert_eq!(jobs[0].role, "listener");
    assert_eq!(jobs[0].state, "listening");
    assert_eq!(jobs[0].service_port, Some(4096));

    let status_human = env.run(&["status"]);
    assert_eq!(status_human.status.code(), Some(0));
    let (stdout, stderr) = output_text(&status_human);
    assert!(stderr.is_empty());
    assert!(stdout.contains("JOB") && stdout.contains("foo") && stdout.contains("listener"));

    let stop_human = env.run(&["stop", "--name", "foo"]);
    assert_eq!(stop_human.status.code(), Some(0));
    let (stdout, stderr) = output_text(&stop_human);
    assert!(stderr.is_empty());
    assert!(stdout.contains("stop:") && stdout.contains("stopped job"));
    assert!(status_jobs(&rt, &paths).is_empty());

    let connect = ChildSession::spawn(
        &env,
        &[
            "--json",
            "--quiet",
            "connect",
            "foo",
            "-p",
            "8080",
            "--no-stun",
            "--turn",
            "off",
        ],
    );
    let line = connect.wait_line(Duration::from_secs(5));
    let ready: Value = serde_json::from_str(&line).expect("ready json");
    assert_eq!(ready["schema"].as_u64(), Some(1));
    assert_eq!(ready["event"].as_str(), Some("ready"));
    assert_eq!(ready["name"].as_str(), Some("foo"));
    assert_eq!(ready["local"].as_str(), Some("127.0.0.1:8080"));
    assert_eq!(ready["peer"].as_str(), Some("WORK_ID"));
    assert_eq!(ready["path"].as_str(), Some("direct"));
    assert!(
        ready["job"]
            .as_str()
            .is_some_and(|job| job.starts_with('c')),
        "connect job id: {ready}"
    );
    send_signal(connect.child.id(), "INT");
    let (status, stdout_rest, stderr) = connect.finish(Duration::from_secs(5));
    assert_eq!(status.code(), Some(130));
    assert!(stdout_rest.trim().is_empty(), "extra stdout: {stdout_rest}");
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("INTERRUPTED"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(130));
    assert!(errors[0]["message"].as_str().unwrap().contains("cancelled"));
    assert!(
        wait_until(Duration::from_secs(3), || status_jobs(&rt, &paths)
            .is_empty()),
        "connect job was not cancelled"
    );

    let busy = env.run(&[
        "--json",
        "connect",
        "busy",
        "-p",
        "8080",
        "--no-stun",
        "--turn",
        "off",
    ]);
    assert_error_json(&busy, "BUSY", 6);
    let addr_in_use = env.run(&[
        "--json",
        "connect",
        "addr-in-use",
        "-p",
        "8080",
        "--no-stun",
        "--turn",
        "off",
    ]);
    assert_error_json(&addr_in_use, "ADDRESS_IN_USE", 8);
    let busy_human = env.run(&[
        "connect",
        "busy",
        "-p",
        "8080",
        "--no-stun",
        "--turn",
        "off",
    ]);
    assert_eq!(busy_human.status.code(), Some(6));
    let (stdout, stderr) = output_text(&busy_human);
    assert!(stdout.is_empty());
    assert!(stderr.contains("error [BUSY]") && stderr.contains("recovery:"));

    let human = ChildSession::spawn(
        &env,
        &["connect", "bar", "-p", "8081", "--no-stun", "--turn", "off"],
    );
    let line = human.wait_output_line(Duration::from_secs(5), |line| line.contains("ready:"));
    assert!(line.contains("bar") && line.contains("127.0.0.1:8081"));
    send_signal(human.child.id(), "INT");
    let (status, _stdout_rest, stderr) = human.finish(Duration::from_secs(5));
    assert_eq!(status.code(), Some(130));
    assert!(stderr.contains("error [INTERRUPTED]") && stderr.contains("cancelled"));
    assert!(
        wait_until(Duration::from_secs(3), || status_jobs(&rt, &paths)
            .is_empty()),
        "human connect job was not cancelled"
    );

    let lan = ChildSession::spawn(
        &env,
        &[
            "--json",
            "--quiet",
            "connect",
            "lan",
            "--bind",
            "192.168.50.10:8080",
            "--allow-from",
            "192.168.50.21/32",
            "--no-stun",
            "--turn",
            "off",
        ],
    );
    let line = lan.wait_line(Duration::from_secs(5));
    let warning: Value = serde_json::from_str(&line).expect("lan warning json");
    assert_eq!(warning["event"].as_str(), Some("result"));
    assert_eq!(warning["action"].as_str(), Some("warning"));
    let warning = warning["message"].as_str().unwrap();
    assert!(warning.contains("LAN sharing warning"));
    assert!(warning.contains("Effective bind: 192.168.50.10:8080"));
    let line = lan.wait_line(Duration::from_secs(5));
    let ready: Value = serde_json::from_str(&line).expect("lan ready json");
    assert_eq!(ready["event"].as_str(), Some("ready"));
    assert_eq!(ready["local"].as_str(), Some("192.168.50.10:8080"));
    send_signal(lan.child.id(), "INT");
    let (status, stdout_rest, stderr) = lan.finish(Duration::from_secs(5));
    assert_eq!(status.code(), Some(130));
    assert!(
        stdout_rest.trim().is_empty(),
        "warning was already emitted before ready: {stdout_rest}"
    );
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "lan stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("INTERRUPTED"));
    assert!(
        wait_until(Duration::from_secs(3), || status_jobs(&rt, &paths)
            .is_empty()),
        "lan connect job was not cancelled"
    );

    let report = daemon.finish(&rt);
    assert!(report.socket_removed);
    assert!(!paths.socket_path.exists());
}

#[test]
fn ambiguous_stop_exits_5_with_ids_and_recovery() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, task) = spawn_ambiguous_stop_server(&rt, &env, "default");
    assert!(socket.exists());
    let output = env.run(&["--json", "stop", "--name", "foo"]);
    let event = assert_error_json(&output, "AMBIGUOUS_JOB", 5);
    let message = event["message"].as_str().unwrap();
    assert!(message.contains("c2") && message.contains("l1"));
    let recovery = event["recovery"].as_str().unwrap();
    assert!(recovery.contains("--job") && recovery.contains("c2") && recovery.contains("l1"));
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("fake server timeout")
            .expect("fake server join");
    });
    let _ = fs::remove_file(&socket);

    let (socket, task) = spawn_ambiguous_stop_server(&rt, &env, "human");
    let output = env.run(&["--profile", "human", "stop", "--name", "foo"]);
    assert_eq!(output.status.code(), Some(5));
    let (stdout, stderr) = output_text(&output);
    assert!(stdout.is_empty());
    assert!(stderr.contains("AMBIGUOUS_JOB"));
    assert!(stderr.contains("c2") && stderr.contains("l1"));
    assert!(stderr.contains("exit status: 5"));
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("fake server timeout")
            .expect("fake server join");
    });
    let _ = fs::remove_file(&socket);
}

#[test]
fn production_live_matrix_errors_are_clean() {
    let env = TestEnv::new();
    let rt = build_rt();
    let paths = env.paths("default");

    let login = env.run(&["--json", "login", "--user", "@you:example.org"]);
    let event = assert_error_json_with_warning(&login, "MATRIX_BACKEND_UNAVAILABLE", 7);
    assert_no_secret(event["message"].as_str().unwrap());
    assert_no_secret(event["recovery"].as_str().unwrap());
    let (_, stderr) = output_text(&login);
    assert_no_secret(&stderr);
    assert!(wait_for_socket(&paths, Duration::from_secs(2)));

    let pid = daemon_pid(&rt, &paths);
    let mut guard = PidGuard::new(pid);

    let doctor = env.run(&["--json", "doctor"]);
    let event = assert_result_json(&doctor, "doctor");
    let message = event["message"].as_str().unwrap();
    assert!(message.contains("ok profile"));
    assert!(message.contains("network: skipped"));
    assert!(message.contains("account: none (not logged in)"));
    assert!(message.contains("privacy_mode: filtered_sync_only"));

    let devices = env.run(&["--json", "devices"]);
    assert_error_json(&devices, "LOGIN_REQUIRED", 3);

    let listen = env.run(&[
        "--json",
        "listen",
        "foo",
        "-p",
        "4096",
        "--no-stun",
        "--turn",
        "off",
    ]);
    assert_error_json(&listen, "LOGIN_REQUIRED", 3);

    send_signal(pid, "TERM");
    assert!(
        wait_until(Duration::from_secs(5), || !paths.socket_path.exists()),
        "production daemon socket was not removed"
    );
    assert!(wait_until(Duration::from_secs(3), || !pid_running(pid)));
    guard.disarm();
}

#[test]
fn stun_turn_disclosure_consent_gate_is_fail_closed_and_deterministic() {
    let env = TestEnv::new();
    let rt = build_rt();
    let daemon = start_mock_daemon(&rt, &env, "default");
    let paths = daemon.paths.clone();

    // Non-interactive JSON invocation fails closed and shows configured hosts/metadata.
    let out = env.run(&["--json", "listen", "foo", "-p", "4096"]);
    let event = assert_error_json(&out, "NETWORK_DISCLOSURE_REQUIRED", 2);
    let message = event["message"].as_str().unwrap();
    assert!(
        message.contains("stun:stun.cloudflare.com:3478"),
        "{message}"
    );
    assert!(message.contains("public source IP address"), "{message}");
    assert!(message.contains("source UDP port"), "{message}");
    assert!(message.contains("controlling terminal"), "{message}");
    assert!(status_jobs(&rt, &paths).is_empty());

    let custom = env.run(&[
        "--json",
        "connect",
        "foo",
        "-p",
        "8080",
        "--stun",
        "stun:stun.example.org:3478",
        "--turn",
        "matrix",
    ]);
    let event = assert_error_json(&custom, "NETWORK_DISCLOSURE_REQUIRED", 2);
    let message = event["message"].as_str().unwrap();
    assert!(message.contains("stun:stun.example.org:3478"), "{message}");
    assert!(
        message.contains("homeserver-provided Matrix relay"),
        "{message}"
    );
    assert!(!message.contains("stun.cloudflare.com"), "{message}");
    assert!(status_jobs(&rt, &paths).is_empty());

    // Human non-interactive invocation also fails closed without starting a job.
    let human = env.run(&[
        "connect",
        "foo",
        "-p",
        "8080",
        "--stun",
        "stun:stun.example.org:3478",
    ]);
    assert_eq!(human.status.code(), Some(2));
    let (stdout, stderr) = output_text(&human);
    assert!(stdout.is_empty());
    assert!(stderr.contains("NETWORK_DISCLOSURE_REQUIRED"));
    assert!(stderr.contains("stun:stun.example.org:3478"));
    assert!(status_jobs(&rt, &paths).is_empty());

    // Injected confirmation callback: refusal and missing terminal start no job.
    rt.block_on(async {
        let mut client = IpcClient::connect(&paths.socket_path)
            .await
            .expect("connect daemon");
        let mut request = IpcRequest::Listen {
            job: ListenRequest {
                name: "foo".into(),
                target: "127.0.0.1:4096".into(),
                mode: ListenerModeWire::Exclusive,
                max_clients: None,
                heartbeat_ms: 20_000,
                timeout_ms: 120_000,
                handshake_timeout_ms: 30_000,
                ice: IcePolicyWire {
                    stun: vec!["stun:stun.example.org:3478".into()],
                    no_stun: false,
                    turn: TurnModeWire::Off,
                    relay_only: false,
                    ip_family: IpFamilyWire::Auto,
                    network_consent: false,
                },
            },
        };
        let declined = mxcat_cli::run::start_foreground_job(
            &mut client,
            &mut request,
            |disclosure| async move {
                assert_eq!(disclosure.stun_hosts, vec!["stun:stun.example.org:3478"]);
                Ok::<_, std::io::Error>(Some(false))
            },
        )
        .await;
        let error = match declined {
            Ok(other) => panic!("declined disclosure must not start a job: {other:?}"),
            Err(error) => error,
        };
        assert_eq!(error.code, "NETWORK_DISCLOSURE_DECLINED");
        assert_eq!(error.exit_status, 2);
        assert!(error.message.contains("stun:stun.example.org:3478"));
        assert!(matches!(
            client.call(IpcRequest::Status { job: None }).await.unwrap(),
            IpcResult::Status { jobs } if jobs.is_empty()
        ));

        let missing_tty = mxcat_cli::run::start_foreground_job(
            &mut client,
            &mut request,
            |_disclosure| async move { Ok::<_, std::io::Error>(None) },
        )
        .await;
        let error = match missing_tty {
            Ok(other) => panic!("missing terminal must not start a job: {other:?}"),
            Err(error) => error,
        };
        assert_eq!(error.code, "NETWORK_DISCLOSURE_REQUIRED");
        assert!(matches!(
            client.call(IpcRequest::Status { job: None }).await.unwrap(),
            IpcResult::Status { jobs } if jobs.is_empty()
        ));

        // Explicit confirmation resends the request with consent and starts one job.
        let accepted = mxcat_cli::run::start_foreground_job(
            &mut client,
            &mut request,
            |_disclosure| async move { Ok::<_, std::io::Error>(Some(true)) },
        )
        .await
        .expect("confirmed disclosure");
        assert!(matches!(accepted, IpcResult::JobAccepted { .. }));
        let _ = client
            .call(IpcRequest::Stop {
                selector: mxcat_runtime::StopSelectorWire::Name { name: "foo".into() },
            })
            .await
            .expect("stop job");
    });

    let report = daemon.finish(&rt);
    assert!(report.socket_removed);
    assert!(!paths.socket_path.exists());
}

#[derive(Default)]
struct LockedOrderingEngine {
    unlock_calls: AtomicUsize,
    job_starts: AtomicUsize,
}

impl EngineHandler for LockedOrderingEngine {
    fn handle_command<'a>(
        &'a self,
        _ctx: &'a EngineContext,
        command: EngineCommand,
    ) -> EngineFuture<'a, Result<IpcResult, IpcError>> {
        Box::pin(async move {
            match command {
                EngineCommand::Unlock { .. } => {
                    self.unlock_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(IpcResult::Unlocked {
                        user: None,
                        device: None,
                        homeserver: None,
                    })
                }
                other => Err(IpcError::invalid_request(format!(
                    "unexpected engine command in locked ordering test: {other:?}"
                ))),
            }
        })
    }

    fn start_job<'a>(
        &'a self,
        _ctx: &'a EngineContext,
        _job: JobContext,
        _spec: JobSpec,
        cancel: CancellationToken,
        _events: JobEventSender,
    ) -> EngineFuture<'a, Result<(), IpcError>> {
        Box::pin(async move {
            self.job_starts.fetch_add(1, Ordering::SeqCst);
            cancel.cancelled().await;
            Ok(())
        })
    }
}

#[test]
fn locked_store_disclosure_consent_precedes_unlock_and_decline_starts_nothing() {
    let env = TestEnv::new();
    let rt = build_rt();
    let paths = env.paths("default");

    // Seed encrypted credentials, then reopen with a deferred provider so the
    // profile store starts locked exactly like a daemon restart.
    let seed = ProfileStateStore::open(
        &paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("seed store");
    seed.unlock("locked-consent-passphrase")
        .expect("unlock seed");
    seed.save_credentials(&StoredCredentials {
        schema_version: CREDENTIALS_SCHEMA_VERSION,
        user_id: "@locked:example.org".into(),
        device_id: "DEV-LOCKED".into(),
        homeserver: "https://matrix.example.org".into(),
        access_token: SecretText::new("ACCESS-TOKEN-LOCKED-SECRET"),
        refresh_token: None,
        oauth_session_json: None,
        access_token_expires_at_ms: None,
        saved_at_ms: 1,
    })
    .expect("save credentials");
    drop(seed);
    let locked = ProfileStateStore::open(
        &paths,
        Arc::new(UnlockablePassphraseKeyProvider::with_iterations(1)),
    )
    .expect("reopen locked store");
    assert!(locked.is_locked());
    let store: Arc<dyn StateStore> = Arc::new(locked);

    let engine = Arc::new(LockedOrderingEngine::default());
    let cancel = CancellationToken::new();
    let config = DaemonConfig::new(paths.clone()).expect("daemon config");
    let handle = rt.spawn(
        Daemon::new(
            config,
            engine.clone() as Arc<dyn EngineHandler>,
            store.clone(),
        )
        .run_until(cancel.clone()),
    );

    let engine_probe = engine.clone();
    let declined_error = rt.block_on(async {
        let mut client = wait_for_ready(&paths, Duration::from_secs(3))
            .await
            .expect("daemon ready");
        let mut request = IpcRequest::Listen {
            job: ListenRequest {
                name: "foo".into(),
                target: "127.0.0.1:4096".into(),
                mode: ListenerModeWire::Exclusive,
                max_clients: None,
                heartbeat_ms: 20_000,
                timeout_ms: 120_000,
                handshake_timeout_ms: 30_000,
                ice: IcePolicyWire {
                    stun: vec!["stun:stun.example.org:3478".into()],
                    no_stun: false,
                    turn: TurnModeWire::Off,
                    relay_only: false,
                    ip_family: IpFamilyWire::Auto,
                    network_consent: false,
                },
            },
        };
        let declined =
            mxcat_cli::run::start_foreground_job(&mut client, &mut request, move |disclosure| {
                let engine_probe = engine_probe.clone();
                async move {
                    assert_eq!(disclosure.stun_hosts, vec!["stun:stun.example.org:3478"]);
                    assert_eq!(
                        engine_probe.unlock_calls.load(Ordering::SeqCst),
                        0,
                        "consent prompt must happen before any unlock/backend restore"
                    );
                    assert_eq!(engine_probe.job_starts.load(Ordering::SeqCst), 0);
                    Ok::<_, std::io::Error>(Some(false))
                }
            })
            .await;
        let error = match declined {
            Ok(other) => panic!("declined disclosure must not start a job: {other:?}"),
            Err(error) => error,
        };
        assert_eq!(error.code, "NETWORK_DISCLOSURE_DECLINED");
        assert_eq!(error.exit_status, 2);
        assert!(error.message.contains("stun:stun.example.org:3478"));

        // The store is still locked after refusal: host-only effort reports the
        // lock without invoking the engine or unlocking the store.
        let host_only = IpcRequest::Listen {
            job: ListenRequest {
                name: "bar".into(),
                target: "127.0.0.1:4097".into(),
                mode: ListenerModeWire::Exclusive,
                max_clients: None,
                heartbeat_ms: 20_000,
                timeout_ms: 120_000,
                handshake_timeout_ms: 30_000,
                ice: IcePolicyWire {
                    stun: Vec::new(),
                    no_stun: true,
                    turn: TurnModeWire::Off,
                    relay_only: false,
                    ip_family: IpFamilyWire::Auto,
                    network_consent: false,
                },
            },
        };
        let locked = client
            .call(host_only)
            .await
            .expect_err("host-only request on locked store must not start");
        assert_eq!(locked.code, "STORE_LOCKED");
        error
    });
    assert_eq!(declined_error.code, "NETWORK_DISCLOSURE_DECLINED");
    assert!(status_jobs(&rt, &paths).is_empty());
    assert_eq!(engine.unlock_calls.load(Ordering::SeqCst), 0);
    assert_eq!(engine.job_starts.load(Ordering::SeqCst), 0);
    assert!(store.is_locked());

    cancel.cancel();
    let report = rt
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(3), handle)
                .await
                .expect("daemon shutdown timed out")
                .expect("daemon join")
        })
        .expect("daemon report");
    assert_eq!(report.remaining_tasks, 0);
    assert!(report.socket_removed);
}

#[test]
fn warning_write_failure_aborts_before_trust_and_login_mutation() {
    let env = TestEnv::new();
    let rt = build_rt();
    let daemon = start_mock_daemon(&rt, &env, "default");
    let run_to_full = |args: &[&str]| -> ProcessOutput {
        let full = fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open /dev/full");
        let mut command = Command::new(mxcat_bin());
        env.configure_command(&mut command);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(full))
            .stderr(Stdio::piped());
        command
            .spawn()
            .expect("spawn mxcat")
            .wait_with_output()
            .expect("wait mxcat")
    };

    let trust = run_to_full(&["--json", "trust", "--device", "WORK_ID"]);
    assert_eq!(trust.status.code(), Some(9));
    let (stdout, stderr) = output_text(&trust);
    assert!(stdout.is_empty());
    let events = json_lines(&stderr);
    assert_eq!(events.len(), 1, "stderr: {stderr}");
    assert_eq!(events[0]["event"].as_str(), Some("error"));
    assert_eq!(events[0]["code"].as_str(), Some("OUTPUT_FAILURE"));
    assert_eq!(events[0]["exit_status"].as_i64(), Some(9));
    assert_eq!(daemon.trust_calls.load(Ordering::SeqCst), 0);

    let login = run_to_full(&["--json", "login", "--user", "@you:example.org"]);
    assert_eq!(login.status.code(), Some(9));
    let (stdout, stderr) = output_text(&login);
    assert!(stdout.is_empty());
    let events = json_lines(&stderr);
    assert_eq!(events.len(), 1, "stderr: {stderr}");
    assert_eq!(events[0]["event"].as_str(), Some("error"));
    assert_eq!(events[0]["code"].as_str(), Some("OUTPUT_FAILURE"));
    assert_eq!(events[0]["exit_status"].as_i64(), Some(9));
    assert_eq!(daemon.login_calls.load(Ordering::SeqCst), 0);

    let report = daemon.finish(&rt);
    assert!(report.socket_removed);
}

#[test]
fn stdout_broken_pipe_exits_cleanly_without_error_event() {
    let env = TestEnv::new();
    let rt = build_rt();
    let daemon = start_mock_daemon(&rt, &env, "default");
    let run_broken_pipe = |args: &[&str]| -> ProcessOutput {
        let mut command = Command::new(mxcat_bin());
        env.configure_command(&mut command);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(broken_stdout_stdio())
            .stderr(Stdio::piped());
        command
            .spawn()
            .expect("spawn mxcat")
            .wait_with_output()
            .expect("wait mxcat")
    };

    let completions = run_broken_pipe(&["completions", "--shell", "bash"]);
    assert_eq!(completions.status.code(), Some(0));
    let (stdout, stderr) = output_text(&completions);
    assert!(stdout.is_empty());
    assert!(stderr.is_empty(), "stderr: {stderr}");

    let devices = run_broken_pipe(&["--json", "devices"]);
    assert_eq!(devices.status.code(), Some(0));
    let (stdout, stderr) = output_text(&devices);
    assert!(stdout.is_empty());
    assert!(stderr.is_empty(), "stderr: {stderr}");

    let report = daemon.finish(&rt);
    assert!(report.socket_removed);
}

#[test]
fn unknown_toml_field_control_characters_are_escaped_human_and_json() {
    let env = TestEnv::new();
    let config = env.config_home.join("mxcat").join("config.toml");
    fs::create_dir_all(config.parent().expect("config parent")).expect("config dir");
    fs::write(
        &config,
        "[log]\n\"evil\\nrecovery: forged\\nexit status: 0\" = \"warn\"\n",
    )
    .expect("write config");
    set_mode(&config, 0o600);
    let config_path = config.to_str().expect("utf8 config path");

    let human = env.run_with_env(&["--no-color", "status"], &[("MXCAT_CONFIG", config_path)]);
    assert_eq!(human.status.code(), Some(2));
    let (stdout, stderr) = output_text(&human);
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert_eq!(stderr.lines().count(), 3, "stderr: {stderr:?}");
    assert!(
        !stderr.chars().any(|ch| ch.is_control() && ch != '\n'),
        "raw control leaked into human stderr: {stderr:?}"
    );
    assert!(
        !stderr
            .lines()
            .any(|line| { line == "recovery: forged" || line == "exit status: 0" }),
        "forged line leaked into human stderr: {stderr:?}"
    );
    assert!(
        stderr.contains("unknown field") && stderr.contains("\\x0a"),
        "stderr: {stderr:?}"
    );

    let json = env.run_with_env(&["--json", "status"], &[("MXCAT_CONFIG", config_path)]);
    assert_eq!(json.status.code(), Some(2));
    let (stdout, stderr) = output_text(&json);
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert!(
        !stderr.chars().any(|ch| ch.is_control() && ch != '\n'),
        "raw control leaked into JSON stderr: {stderr:?}"
    );
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("CONFIG_INVALID"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(2));
    let message = errors[0]["message"].as_str().unwrap_or_default();
    assert!(
        !message.chars().any(char::is_control),
        "parsed JSON message leaked controls: {message:?}"
    );
    assert!(message.contains("\\x0a"), "message: {message:?}");
}

#[test]
fn mxcat_no_color_suppresses_ansi_for_early_errors_on_pty() {
    let env = TestEnv::new();

    let (code, output) = run_in_pty(&env, &["--definitely-not-a-flag"], &[]);
    assert_eq!(code, Some(2));
    assert!(
        output.contains("\x1b["),
        "expected ANSI color on a pty without MXCAT_NO_COLOR: {output:?}"
    );

    let (code, output) = run_in_pty(
        &env,
        &["--definitely-not-a-flag"],
        &[("MXCAT_NO_COLOR", "true")],
    );
    assert_eq!(code, Some(2));
    assert!(!output.contains('\x1b'), "unexpected ANSI: {output:?}");

    let config = env.config_home.join("mxcat").join("config.toml");
    fs::create_dir_all(config.parent().expect("config parent")).expect("config dir");
    fs::write(&config, "not valid = [").expect("write invalid config");
    set_mode(&config, 0o600);
    let (code, output) = run_in_pty(
        &env,
        &["status"],
        &[
            ("MXCAT_CONFIG", config.to_str().expect("utf8 config path")),
            ("MXCAT_NO_COLOR", "1"),
        ],
    );
    assert_eq!(code, Some(2));
    assert!(output.contains("CONFIG_INVALID"), "{output:?}");
    assert!(!output.contains('\x1b'), "unexpected ANSI: {output:?}");
}

#[test]
fn stop_connect_only_without_daemon_is_idempotent_and_does_not_spawn() {
    let env = TestEnv::new();
    let paths = env.paths("default");

    let out = env.run(&["--json", "stop", "--name", "missing", "--connect-only"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        output_text(&out).1
    );
    let (stdout, stderr) = output_text(&out);
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    let events = json_lines(&stdout);
    assert_eq!(events.len(), 1, "stdout: {stdout}");
    assert_eq!(events[0]["schema"].as_u64(), Some(1));
    assert_eq!(events[0]["event"].as_str(), Some("result"));
    assert_eq!(events[0]["action"].as_str(), Some("stop"));
    assert!(
        events[0]["message"]
            .as_str()
            .unwrap()
            .contains("no running daemon"),
        "event: {}",
        events[0]
    );
    assert!(
        !env.runtime_dir.join("mxcat").exists(),
        "connect-only stop must not spawn a daemon or create runtime state"
    );
    assert!(!paths.socket_path.exists());
}

#[test]
fn stop_connect_only_stops_existing_job_and_treats_missing_job_as_success() {
    let env = TestEnv::new();
    let rt = build_rt();
    let daemon = start_mock_daemon(&rt, &env, "default");
    let paths = daemon.paths.clone();

    let listen = ChildSession::spawn(
        &env,
        &[
            "--json",
            "listen",
            "foo",
            "-p",
            "4096",
            "--no-stun",
            "--turn",
            "off",
        ],
    );
    let line = listen.wait_line(Duration::from_secs(5));
    let ready: Value = serde_json::from_str(&line).expect("ready json");
    assert_eq!(ready["event"].as_str(), Some("ready"));

    let stop = env.run(&["--json", "stop", "--name", "foo", "--connect-only"]);
    let event = assert_result_json(&stop, "stop");
    assert!(
        event["message"].as_str().unwrap().contains("stopped job"),
        "event: {event}"
    );
    let (status, _stdout, stderr) = listen.finish(Duration::from_secs(5));
    assert_eq!(status.code(), Some(0), "listener stderr: {stderr}");
    assert!(status_jobs(&rt, &paths).is_empty());

    let again = env.run(&["--json", "stop", "--name", "foo", "--connect-only"]);
    let event = assert_result_json(&again, "stop");
    assert!(
        event["message"]
            .as_str()
            .unwrap()
            .contains("already stopped"),
        "event: {event}"
    );

    let missing_job = env.run(&["--json", "stop", "--job", "l99", "--connect-only"]);
    let event = assert_result_json(&missing_job, "stop");
    assert!(
        event["message"]
            .as_str()
            .unwrap()
            .contains("already stopped"),
        "event: {event}"
    );

    let report = daemon.finish(&rt);
    assert!(report.socket_removed);
    assert!(!paths.socket_path.exists());
}

#[test]
fn default_stop_still_auto_starts_daemon_and_reports_missing_job() {
    let env = TestEnv::new();
    let rt = build_rt();
    let paths = env.paths("default");

    let out = env.run(&["--json", "stop", "--name", "missing"]);
    let event = assert_error_json(&out, "NOT_FOUND", 2);
    assert!(
        event["message"].as_str().unwrap().contains("job not found"),
        "event: {event}"
    );
    let recovery = event["recovery"].as_str().unwrap();
    assert!(
        !recovery.to_ascii_lowercase().contains("2fa")
            && !recovery.to_ascii_lowercase().contains("totp"),
        "missing job recovery must be identifier-neutral: {recovery}"
    );
    assert!(
        wait_for_socket(&paths, Duration::from_secs(2)),
        "ordinary stop did not auto-start the daemon"
    );
    let pid = daemon_pid(&rt, &paths);
    let mut guard = PidGuard::new(pid);
    send_signal(pid, "TERM");
    assert!(wait_until(Duration::from_secs(5), || !paths
        .socket_path
        .exists()));
    assert!(wait_until(Duration::from_secs(3), || !pid_running(pid)));
    guard.disarm();
}

#[test]
fn no_auto_start_env_blocks_spawn_and_keeps_existing_daemon_usable() {
    let env = TestEnv::new();
    let rt = build_rt();
    let paths = env.paths("default");

    for args in [
        vec!["--json", "status"],
        vec!["--json", "stop", "--name", "foo"],
        vec![
            "--json",
            "listen",
            "foo",
            "-p",
            "4096",
            "--no-stun",
            "--turn",
            "off",
        ],
    ] {
        let out = env.run_with_env(&args, &[("MXCAT_NO_AUTO_START", "1")]);
        let event = assert_error_json(&out, "DAEMON_FAILURE", 9);
        assert!(
            event["message"]
                .as_str()
                .unwrap()
                .contains("auto-start is disabled"),
            "args {args:?} event: {event}"
        );
        assert!(
            !env.runtime_dir.join("mxcat").exists(),
            "args {args:?} created runtime state or spawned a daemon"
        );
    }

    let daemon = start_mock_daemon(&rt, &env, "default");
    let status = env.run_with_env(&["--json", "status"], &[("MXCAT_NO_AUTO_START", "1")]);
    assert_status_json(&status);
    let report = daemon.finish(&rt);
    assert!(report.socket_removed);
    assert!(!paths.socket_path.exists());
}

#[test]
fn double_dash_and_option_values_do_not_enable_json_error_output() {
    let env = TestEnv::new();
    let out = env.run(&["--", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    let (stdout, stderr) = output_text(&out);
    assert!(stdout.is_empty(), "stdout: {stdout}");
    assert!(
        !stderr.trim_start().starts_with('{') && !stderr.contains("\"event\":\"error\""),
        "stderr must be human text: {stderr}"
    );
    assert!(
        stderr.contains("error [INVALID_ARGUMENT]"),
        "stderr: {stderr}"
    );

    let out = env.run(&["--config", "--json", "status"]);
    assert_eq!(out.status.code(), Some(2));
    let (stdout, stderr) = output_text(&out);
    assert!(stdout.is_empty(), "stdout: {stdout}");
    assert!(
        !stderr.contains("\"event\":\"error\""),
        "option value must not enable json: {stderr}"
    );
    assert!(
        stderr.contains("error [INVALID_ARGUMENT]"),
        "stderr: {stderr}"
    );

    let out = env.run(&["--json", "--", "--whatever"]);
    assert_eq!(out.status.code(), Some(2));
    let (stdout, stderr) = output_text(&out);
    assert!(stdout.is_empty(), "stdout: {stdout}");
    let events = json_lines(&stderr);
    assert_eq!(events.len(), 1, "stderr: {stderr}");
    assert_eq!(events[0]["event"].as_str(), Some("error"));
    assert_eq!(events[0]["code"].as_str(), Some("INVALID_ARGUMENT"));

    for args in [
        &["status", "--bind", "--json"][..],
        &["status", "-p", "--json"][..],
        &["2fa", "list", "--name", "--json"][..],
    ] {
        let out = env.run(args);
        assert_eq!(out.status.code(), Some(2), "args: {args:?}");
        let (stdout, stderr) = output_text(&out);
        assert!(stdout.is_empty(), "stdout for {args:?}: {stdout}");
        let events = json_lines(&stderr);
        assert_eq!(events.len(), 1, "stderr for {args:?}: {stderr}");
        assert_eq!(events[0]["event"].as_str(), Some("error"));
        assert_eq!(events[0]["code"].as_str(), Some("INVALID_ARGUMENT"));
    }
}

#[test]
fn auto_started_daemon_is_in_its_own_process_group_and_survives_group_signal() {
    use std::os::unix::process::CommandExt;
    let env = TestEnv::new();
    let rt = build_rt();
    let paths = env.paths("default");
    let mut command = Command::new(mxcat_bin());
    env.configure_command(&mut command);
    command
        .args(["--json", "status"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.process_group(0);
    let child = command.spawn().expect("spawn mxcat");
    let client_pid = child.id();
    let output = child.wait_with_output().expect("wait mxcat");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(wait_for_socket(&paths, Duration::from_secs(3)));
    let daemon = daemon_pid(&rt, &paths);
    let mut guard = PidGuard::new(daemon);
    let daemon_pgid = proc_pgid(daemon).expect("daemon process group");
    assert_eq!(
        daemon_pgid, daemon,
        "auto-started daemon must lead its own process group"
    );
    assert_ne!(daemon_pgid, client_pid);
    let _ = nix::sys::signal::killpg(
        nix::unistd::Pid::from_raw(i32::try_from(client_pid).expect("pid")),
        nix::sys::signal::Signal::SIGINT,
    );
    std::thread::sleep(Duration::from_millis(250));
    assert!(
        pid_running(daemon),
        "daemon died after signal to the foreground CLI process group"
    );
    assert!(
        paths.socket_path.exists() && wait_for_socket(&paths, Duration::from_secs(2)),
        "daemon socket disappeared after foreground group signal"
    );
    send_signal(daemon, "TERM");
    assert!(wait_until(Duration::from_secs(5), || !paths
        .socket_path
        .exists()));
    assert!(wait_until(Duration::from_secs(3), || !pid_running(daemon)));
    guard.disarm();
}
