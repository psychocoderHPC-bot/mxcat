// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! End-to-end CLI login tests against a fake peer-verified IPC server.

mod common;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::*;
use mxcat_runtime::{
    IpcRequest, IpcResponse, IpcResult, ResponseFrame, encode_frame, read_frame_bytes,
};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;

fn build_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime")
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

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

#[derive(Clone, Copy)]
enum LoginMode {
    Success,
    BrowserPkceSuccess,
    Denied,
    Expiry,
    PendingForever,
    HoldLoginStart,
    HoldLoginPoll,
    CommitThenHoldPoll,
    PollError,
    IgnoreCancel,
    Unsupported,
}

#[derive(Default)]
struct ServerState {
    login_calls: usize,
    polls: usize,
    cancels: usize,
    disconnects: usize,
    login_passphrase_seen: bool,
    strict_isolation_seen: bool,
    device_name: Option<String>,
    expires_at_ms: u64,
    login_seen: bool,
    release_login: bool,
    poll_seen: bool,
    login_committed: bool,
}

fn spawn_fake_login_server(
    rt: &tokio::runtime::Runtime,
    env: &TestEnv,
    profile: &str,
    mode: LoginMode,
) -> (PathBuf, Arc<Mutex<ServerState>>, JoinHandle<()>) {
    let paths = env.paths(profile);
    paths.prepare_runtime().expect("prepare runtime");
    let socket_path = paths.socket_path.clone();
    let _ = std::fs::remove_file(&socket_path);
    let listener = rt
        .block_on(async { tokio::net::UnixListener::bind(&socket_path) })
        .expect("bind fake socket");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        .expect("socket mode");
    let state = Arc::new(Mutex::new(ServerState::default()));
    let task_state = state.clone();
    let task = rt.spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let state = task_state.clone();
            tokio::spawn(async move {
                loop {
                    let body = match read_frame_bytes(&mut stream).await {
                        Ok(body) => body,
                        Err(_) => break,
                    };
                    let Ok(frame) = mxcat_runtime::decode_client_request_frame(&body) else {
                        break;
                    };
                    let response = match frame.request {
                        IpcRequest::Login {
                            user,
                            homeserver,
                            passphrase,
                            strict_isolation,
                            device_name,
                        } => {
                            state.lock().unwrap().login_calls += 1;
                            if strict_isolation {
                                state.lock().unwrap().strict_isolation_seen = true;
                            }
                            if passphrase.is_some() {
                                state.lock().unwrap().login_passphrase_seen = true;
                            }
                            state.lock().unwrap().device_name = device_name;
                            if matches!(mode, LoginMode::HoldLoginStart) {
                                state.lock().unwrap().login_seen = true;
                                loop {
                                    if state.lock().unwrap().release_login {
                                        break;
                                    }
                                    let mut probe = [0u8; 1];
                                    match stream.try_read(&mut probe) {
                                        Ok(0) => {
                                            state.lock().unwrap().disconnects += 1;
                                            return;
                                        }
                                        Ok(_) => {}
                                        Err(error)
                                            if error.kind() == std::io::ErrorKind::WouldBlock => {}
                                        Err(_) => {
                                            state.lock().unwrap().disconnects += 1;
                                            return;
                                        }
                                    }
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                            }
                            let now = now_ms();
                            if strict_isolation {
                                let mut error = mxcat_runtime::IpcError::new(
                                    "STRICT_ISOLATION_REFUSED",
                                    "strict server-enforced isolation was requested, but mxcat only obtains broad Matrix Client-Server login tokens; use a dedicated Matrix account without personal rooms",
                                    mxcat_core::ExitStatus::AuthorizationDenied,
                                    false,
                                );
                                error.recovery = Some(
                                    "Use a dedicated Matrix account for account-level isolation.".into(),
                                );
                                IpcResponse::Error { error }
                            } else if matches!(mode, LoginMode::Unsupported) {
                                state.lock().unwrap().expires_at_ms = 0;
                                IpcResponse::Error {
                                    error: mxcat_runtime::IpcError::new(
                                        "LOGIN_UNSUPPORTED",
                                        "homeserver advertises neither OAuth device-code nor PKCE browser login, and legacy SSO is unavailable",
                                        mxcat_core::ExitStatus::LoginOrTrustRequired,
                                        false,
                                    ),
                                }
                            } else {
                                let expires = match mode {
                                    LoginMode::Expiry => now.saturating_add(60),
                                    LoginMode::PendingForever
                                    | LoginMode::HoldLoginStart
                                    | LoginMode::HoldLoginPoll
                                    | LoginMode::CommitThenHoldPoll
                                    | LoginMode::PollError
                                    | LoginMode::IgnoreCancel => now.saturating_add(600_000),
                                    LoginMode::BrowserPkceSuccess => now.saturating_add(600_000),
                                    _ => now.saturating_add(60_000),
                                };
                                let interval = match mode {
                                    LoginMode::Success
                                    | LoginMode::BrowserPkceSuccess
                                    | LoginMode::HoldLoginPoll
                                    | LoginMode::CommitThenHoldPoll
                                    | LoginMode::PollError => 10,
                                    LoginMode::PendingForever
                                    | LoginMode::HoldLoginStart
                                    | LoginMode::IgnoreCancel => 60_000,
                                    LoginMode::Expiry => 60_000,
                                    LoginMode::Denied => 1_000,
                                    LoginMode::Unsupported => 1_000,
                                };
                                state.lock().unwrap().expires_at_ms = expires;
                                let result = if matches!(mode, LoginMode::BrowserPkceSuccess) {
                                    IpcResult::LoginStarted {
                                        scope_warning: Some(mxcat_runtime::SCOPE_WARNING.to_owned()),
                                        user,
                                        homeserver: homeserver
                                            .or_else(|| Some("https://matrix.example.org".into())),
                                        state: "browser_pkce_pending".into(),
                                        method: Some("browser_pkce".into()),
                                        login_id: Some("login-1".into()),
                                        verification_uri: Some(
                                            "https://auth.example.org/login?state=opaque".into(),
                                        ),
                                        verification_uri_complete: None,
                                        user_code: None,
                                        interval_ms: Some(interval),
                                        expires_at_ms: Some(expires),
                                    }
                                } else {
                                    IpcResult::LoginStarted {
                                        scope_warning: Some(mxcat_runtime::SCOPE_WARNING.to_owned()),
                                        user,
                                        homeserver: homeserver
                                            .or_else(|| Some("https://matrix.example.org".into())),
                                        state: "device_code_pending".into(),
                                        method: Some("device_code".into()),
                                        login_id: Some("login-1".into()),
                                        verification_uri: Some(
                                            "https://verify.example/device".into(),
                                        ),
                                        verification_uri_complete: Some(
                                            "https://verify.example/device?user_code=ABCD-1234"
                                                .into(),
                                        ),
                                        user_code: Some("ABCD-1234".into()),
                                        interval_ms: Some(interval),
                                        expires_at_ms: Some(expires),
                                    }
                                };
                                IpcResponse::Ok { result }
                            }
                        }
                        IpcRequest::LoginPoll { login_id } => {
                            let poll = {
                                let mut guard = state.lock().unwrap();
                                guard.polls += 1;
                                guard.polls
                            };
                            if matches!(
                                mode,
                                LoginMode::HoldLoginPoll | LoginMode::CommitThenHoldPoll
                            ) {
                                {
                                    let mut guard = state.lock().unwrap();
                                    if matches!(mode, LoginMode::CommitThenHoldPoll) {
                                        guard.login_committed = true;
                                    }
                                    guard.poll_seen = true;
                                }
                                loop {
                                    let mut probe = [0u8; 1];
                                    let read = stream.try_read(&mut probe);
                                    match read {
                                        Ok(0) => {
                                            let mut guard = state.lock().unwrap();
                                            guard.disconnects += 1;
                                            return;
                                        }
                                        Ok(_) => {}
                                        Err(error)
                                            if error.kind() == std::io::ErrorKind::WouldBlock => {}
                                        Err(_) => {
                                            let mut guard = state.lock().unwrap();
                                            guard.disconnects += 1;
                                            return;
                                        }
                                    }
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                            }
                            match mode {
                                LoginMode::Success | LoginMode::BrowserPkceSuccess
                                    if poll >= 2 =>
                                {
                                    IpcResponse::Ok {
                                        result: IpcResult::LoginCompleted {
                                            login_id,
                                            user: "@you:example.org".into(),
                                            device: "DEV-NEW".into(),
                                            homeserver: "https://matrix.example.org".into(),
                                            state: "complete".into(),
                                        },
                                    }
                                }
                                LoginMode::Success | LoginMode::BrowserPkceSuccess => {
                                    IpcResponse::Ok {
                                        result: IpcResult::LoginPending {
                                            login_id,
                                            user: "@you:example.org".into(),
                                            state: if matches!(mode, LoginMode::BrowserPkceSuccess) {
                                                "browser_pkce_pending".into()
                                            } else {
                                                "device_code_pending".into()
                                            },
                                            next_poll_at_ms: now_ms().saturating_add(10),
                                            interval_ms: 10,
                                            expires_at_ms: now_ms().saturating_add(60_000),
                                        },
                                    }
                                }
                                LoginMode::Denied => IpcResponse::Error {
                                    error: mxcat_runtime::IpcError::new(
                                        "LOGIN_DENIED",
                                        "authorization was denied",
                                        mxcat_core::ExitStatus::AuthorizationDenied,
                                        false,
                                    ),
                                },
                                LoginMode::PollError => IpcResponse::Error {
                                    error: mxcat_runtime::IpcError::new(
                                        "MATRIX_BACKEND_UNAVAILABLE",
                                        "backend poll failed",
                                        mxcat_core::ExitStatus::NegotiationOrNetwork,
                                        false,
                                    ),
                                },
                                LoginMode::Expiry => {
                                    let fixed = state.lock().unwrap().expires_at_ms;
                                    IpcResponse::Ok {
                                        result: IpcResult::LoginPending {
                                            login_id,
                                            user: "@you:example.org".into(),
                                            state: "device_code_pending".into(),
                                            next_poll_at_ms: now_ms().saturating_add(600_000),
                                            interval_ms: 60_000,
                                            expires_at_ms: fixed,
                                        },
                                    }
                                }
                                LoginMode::PendingForever
                                | LoginMode::HoldLoginStart
                                | LoginMode::IgnoreCancel
                                | LoginMode::HoldLoginPoll
                                | LoginMode::CommitThenHoldPoll => {
                                    IpcResponse::Ok {
                                        result: IpcResult::LoginPending {
                                            login_id,
                                            user: "@you:example.org".into(),
                                            state: "device_code_pending".into(),
                                            next_poll_at_ms: now_ms().saturating_add(600_000),
                                            interval_ms: 60_000,
                                            expires_at_ms: now_ms().saturating_add(600_000),
                                        },
                                    }
                                }
                                LoginMode::Unsupported => IpcResponse::Error {
                                    error: mxcat_runtime::IpcError::new(
                                        "LOGIN_UNSUPPORTED",
                                        "homeserver advertises neither OAuth device-code nor PKCE browser login, and legacy SSO is unavailable",
                                        mxcat_core::ExitStatus::LoginOrTrustRequired,
                                        false,
                                    ),
                                },
                            }
                        }
                        IpcRequest::LoginCancel { login_id } => {
                            state.lock().unwrap().cancels += 1;
                            if matches!(mode, LoginMode::IgnoreCancel) {
                                loop {
                                    let mut probe = [0u8; 1];
                                    match stream.try_read(&mut probe) {
                                        Ok(0) => {
                                            state.lock().unwrap().disconnects += 1;
                                            return;
                                        }
                                        Ok(_) => {}
                                        Err(error)
                                            if error.kind() == std::io::ErrorKind::WouldBlock => {}
                                        Err(_) => {
                                            state.lock().unwrap().disconnects += 1;
                                            return;
                                        }
                                    }
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                            }
                            let committed = matches!(mode, LoginMode::CommitThenHoldPoll)
                                && state.lock().unwrap().login_committed;
                            IpcResponse::Ok {
                                result: if committed {
                                    IpcResult::LoginNotPending { login_id }
                                } else {
                                    IpcResult::LoginCancelled { login_id }
                                },
                            }
                        }
                        other => IpcResponse::Error {
                            error: mxcat_runtime::IpcError::invalid_request(format!(
                                "unexpected request {other:?}"
                            )),
                        },
                    };
                    let frame = ResponseFrame {
                        protocol: 1,
                        id: frame.id,
                        response,
                    };
                    let Ok(bytes) = encode_frame(&frame) else {
                        break;
                    };
                    if stream.write_all(&bytes).await.is_err() || stream.flush().await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (socket_path, state, task)
}

fn assert_no_login_secret(text: &str) {
    for marker in [
        "ACCESS-TOKEN-SECRET",
        "REFRESH-TOKEN-SECRET",
        "OAUTH-SESSION-SECRET",
        "DEVICE-CODE-SECRET",
        "STORE-PASSPHRASE-SECRET",
    ] {
        assert!(
            !text.contains(marker),
            "secret marker {marker} leaked in {text}"
        );
    }
}

#[test]
fn login_cli_polls_and_prints_only_safe_prompt_fields() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) = spawn_fake_login_server(&rt, &env, "default", LoginMode::Success);
    let log_path = env.base.join("login.log");

    let output = env.run(&[
        "--log-level",
        "debug",
        "--log-file",
        log_path.to_str().unwrap(),
        "--json",
        "login",
        "--user",
        "@you:example.org",
        "--homeserver",
        "https://matrix.example.org",
    ]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        output_text(&output).1
    );
    let (stdout, stderr) = output_text(&output);
    assert!(stderr.is_empty(), "stderr: {stderr}");
    let events = json_lines(&stdout);
    assert_eq!(events.len(), 3, "stdout: {stdout}");
    assert_eq!(events[0]["event"].as_str(), Some("result"));
    assert_eq!(events[0]["action"].as_str(), Some("warning"));
    assert!(
        events[0]["message"]
            .as_str()
            .unwrap()
            .contains("Matrix login grants broad Client-Server API access")
    );
    assert_eq!(events[1]["action"].as_str(), Some("login"));
    let start_message = events[1]["message"].as_str().unwrap();
    assert!(start_message.contains("https://verify.example/device"));
    assert!(start_message.contains("ABCD-1234"));
    assert_eq!(events[2]["action"].as_str(), Some("login_completed"));
    let complete_message = events[2]["message"].as_str().unwrap();
    assert!(complete_message.contains("@you:example.org"));
    assert!(complete_message.contains("DEV-NEW"));
    assert_no_login_secret(&stdout);
    assert_no_login_secret(&stderr);
    assert!(state.lock().unwrap().polls >= 2);
    assert!(!state.lock().unwrap().login_passphrase_seen);
    let log_contents = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert_no_login_secret(&log_contents);

    // Human output on the same fake server.
    state.lock().unwrap().polls = 0;
    let human = env.run(&["login", "--user", "@you:example.org"]);
    assert_eq!(human.status.code(), Some(0));
    let (stdout, stderr) = output_text(&human);
    assert!(stderr.is_empty(), "stderr: {stderr}");
    assert!(stdout.contains("warning:"));
    assert!(stdout.contains("Matrix login grants broad Client-Server API access"));
    assert!(stdout.contains("login:"));
    assert!(stdout.contains("https://verify.example/device"));
    assert!(stdout.contains("ABCD-1234"));
    assert!(stdout.contains("login_completed:"));
    assert_no_login_secret(&stdout);
    let hostname = current_hostname_label();
    let expected_default = expected_default_device_name();
    assert_eq!(
        state.lock().unwrap().device_name.as_deref(),
        Some(expected_default.as_str())
    );
    assert!(expected_default.contains(&hostname));

    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn login_cli_rejects_overlong_passphrase_before_sending_login() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) = spawn_fake_login_server(&rt, &env, "default", LoginMode::Success);
    let mut session = PtySession::spawn(
        &env,
        &["--json", "login", "--user", "@you:example.org"],
        &[],
    );
    assert!(
        session.wait_echo(false, Duration::from_secs(5)),
        "passphrase prompt did not disable echo: {}",
        session.output_text()
    );
    let mut overlong = "A".repeat(1025);
    overlong.push_str("trailing-junk\n");
    session.write_input(&overlong);
    let status = session
        .wait_exit(Duration::from_secs(10))
        .expect("child did not exit")
        .expect("exit code");
    let pending = session.read_pending_input(Duration::from_millis(100));
    assert!(
        pending.is_empty(),
        "overlong login passphrase left queued tty bytes: {pending:?}"
    );
    let result = session.finish(Duration::from_secs(5));
    assert_eq!(
        status, 2,
        "overlong login passphrase must fail closed: {}",
        result.output
    );
    assert!(
        result.output.contains("INVALID_REQUEST") && result.output.contains("1024"),
        "overlong login passphrase output: {}",
        result.output
    );
    assert!(
        !result.output.contains("trailing-junk") && !result.output.contains("AAAA"),
        "queued login passphrase input was echoed or rendered: {}",
        result.output
    );
    assert_eq!(
        state.lock().unwrap().login_calls,
        0,
        "overlong passphrase must not reach Login"
    );
    assert!(!state.lock().unwrap().login_passphrase_seen);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn login_cli_rejects_non_utf8_passphrase_before_sending_login() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) = spawn_fake_login_server(&rt, &env, "default", LoginMode::Success);
    for input in [vec![0xff, 0xfe, b'\n'], {
        let mut invalid = vec![0xff; 1024];
        invalid.push(b'\n');
        invalid
    }] {
        let mut session = PtySession::spawn(
            &env,
            &["--json", "login", "--user", "@you:example.org"],
            &[],
        );
        assert!(
            session.wait_echo(false, Duration::from_secs(5)),
            "passphrase prompt did not disable echo: {}",
            session.output_text()
        );
        session.write_input_bytes(&input);
        let status = session
            .wait_exit(Duration::from_secs(10))
            .expect("child did not exit")
            .expect("exit code");
        let pending = session.read_pending_input(Duration::from_millis(100));
        assert!(
            pending.is_empty(),
            "invalid login passphrase left queued tty bytes: {pending:?}"
        );
        let result = session.finish(Duration::from_secs(5));
        assert_eq!(
            status,
            2,
            "non-UTF-8 login passphrase must fail closed for {} bytes: {}",
            input.len(),
            result.output
        );
        assert!(
            result.output.contains("INVALID_REQUEST"),
            "non-UTF-8 login passphrase output: {}",
            result.output
        );
        assert!(
            result.output.contains("not valid UTF-8") && !result.output.contains("maximum length"),
            "non-UTF-8 login passphrase must preserve the specific input error: {}",
            result.output
        );
        assert!(
            !result.output.contains('\u{fffd}'),
            "non-UTF-8 login passphrase was rendered lossily: {}",
            result.output
        );
        let guard = state.lock().unwrap();
        assert_eq!(
            guard.login_calls, 0,
            "non-UTF-8 passphrase must not reach Login"
        );
        assert!(!guard.login_passphrase_seen);
        assert_eq!(guard.polls, 0);
    }
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn login_cli_denial_and_expiry_exit_cleanly_without_secrets() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, _state, server) = spawn_fake_login_server(&rt, &env, "default", LoginMode::Denied);
    let denied = env.run(&["--json", "login", "--user", "@you:example.org"]);
    assert_eq!(denied.status.code(), Some(10));
    let (stdout, stderr) = output_text(&denied);
    let stdout_events = json_lines(&stdout);
    assert_eq!(stdout_events.len(), 2, "stdout: {stdout}");
    assert_eq!(stdout_events[0]["action"].as_str(), Some("warning"));
    assert_eq!(stdout_events[1]["action"].as_str(), Some("login"));
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("LOGIN_DENIED"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(10));
    assert_no_login_secret(&stdout);
    assert_no_login_secret(&stderr);
    assert!(_state.lock().unwrap().cancels >= 1);
    server.abort();
    let _ = std::fs::remove_file(&socket);

    let env = TestEnv::new();
    let (socket, expiry_state, server) =
        spawn_fake_login_server(&rt, &env, "default", LoginMode::Expiry);
    let expired = env.run(&["--json", "login", "--user", "@you:example.org"]);
    assert_eq!(expired.status.code(), Some(3));
    let (stdout, stderr) = output_text(&expired);
    let stdout_events = json_lines(&stdout);
    assert_eq!(stdout_events.len(), 2, "stdout: {stdout}");
    assert_eq!(stdout_events[0]["action"].as_str(), Some("warning"));
    assert_eq!(stdout_events[1]["action"].as_str(), Some("login"));
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("LOGIN_EXPIRED"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(3));
    assert_no_login_secret(&stdout);
    assert_no_login_secret(&stderr);
    assert!(expiry_state.lock().unwrap().cancels >= 1);
    server.abort();
    let _ = std::fs::remove_file(&socket);
}

#[test]
fn login_cli_ctrl_c_cancels_pending_flow_with_exit_130() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_login_server(&rt, &env, "default", LoginMode::PendingForever);
    let session = ChildSession::spawn(&env, &["--json", "login", "--user", "@you:example.org"]);
    let warning_line = session.wait_line(Duration::from_secs(5));
    let warning: serde_json::Value = serde_json::from_str(&warning_line).expect("json");
    assert_eq!(warning["action"].as_str(), Some("warning"));
    let line = session.wait_line(Duration::from_secs(5));
    let event: serde_json::Value = serde_json::from_str(&line).expect("json");
    assert_eq!(event["action"].as_str(), Some("login"));
    send_signal(session.child.id(), "INT");
    let (status, stdout_rest, stderr) = session.finish(Duration::from_secs(5));
    assert_eq!(status.code(), Some(130));
    assert!(stdout_rest.trim().is_empty(), "extra stdout: {stdout_rest}");
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("INTERRUPTED"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(130));
    assert_no_login_secret(&stderr);
    assert!(state.lock().unwrap().cancels >= 1);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn login_cli_ctrl_c_during_login_start_is_not_lost() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_login_server(&rt, &env, "default", LoginMode::HoldLoginStart);
    let session = ChildSession::spawn(&env, &["--json", "login", "--user", "@you:example.org"]);
    let warning_line = session.wait_line(Duration::from_secs(5));
    let warning: serde_json::Value = serde_json::from_str(&warning_line).expect("json");
    assert_eq!(warning["action"].as_str(), Some("warning"));
    assert!(
        wait_until(Duration::from_secs(5), || {
            state.lock().unwrap().login_seen
        }),
        "fake server did not receive the login request"
    );
    send_signal(session.child.id(), "INT");
    // Do not release the held LoginStart: the client must cancel the in-flight
    // request, close the connection (daemon disconnect cleanup cancels the
    // connection-bound flow) and exit without waiting for the server.
    let (status, stdout_rest, stderr) = session.finish(Duration::from_secs(5));
    assert_eq!(status.code(), Some(130));
    assert!(stdout_rest.trim().is_empty(), "extra stdout: {stdout_rest}");
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("INTERRUPTED"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(130));
    assert_no_login_secret(&stderr);
    assert!(
        wait_until(Duration::from_secs(2), || state.lock().unwrap().disconnects
            >= 1),
        "held LoginStart connection was not closed on signal"
    );
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn login_cli_ctrl_c_during_held_poll_sends_bounded_cancel_without_release() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_login_server(&rt, &env, "default", LoginMode::HoldLoginPoll);
    let session = ChildSession::spawn(&env, &["--json", "login", "--user", "@you:example.org"]);
    let warning_line = session.wait_line(Duration::from_secs(5));
    let warning: serde_json::Value = serde_json::from_str(&warning_line).expect("json");
    assert_eq!(warning["action"].as_str(), Some("warning"));
    let line = session.wait_line(Duration::from_secs(5));
    let event: serde_json::Value = serde_json::from_str(&line).expect("json");
    assert_eq!(event["action"].as_str(), Some("login"));
    assert!(
        wait_until(Duration::from_secs(5), || {
            state.lock().unwrap().poll_seen
        }),
        "fake server did not receive the held LoginPoll"
    );
    send_signal(session.child.id(), "INT");
    let (status, stdout_rest, stderr) = session.finish(Duration::from_secs(5));
    assert_eq!(status.code(), Some(130));
    assert!(stdout_rest.trim().is_empty(), "extra stdout: {stdout_rest}");
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("INTERRUPTED"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(130));
    assert_no_login_secret(&stderr);
    assert!(
        state.lock().unwrap().cancels >= 1,
        "held LoginPoll must be cancelled over a bounded connection"
    );
    assert!(
        wait_until(Duration::from_secs(2), || state.lock().unwrap().disconnects
            >= 1),
        "held LoginPoll connection was not closed on signal"
    );
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn login_cli_ctrl_c_after_committed_login_does_not_claim_no_session() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_login_server(&rt, &env, "default", LoginMode::CommitThenHoldPoll);
    let session = ChildSession::spawn(&env, &["--json", "login", "--user", "@you:example.org"]);
    let warning_line = session.wait_line(Duration::from_secs(5));
    let warning: serde_json::Value = serde_json::from_str(&warning_line).expect("json");
    assert_eq!(warning["action"].as_str(), Some("warning"));
    let line = session.wait_line(Duration::from_secs(5));
    let event: serde_json::Value = serde_json::from_str(&line).expect("json");
    assert_eq!(event["action"].as_str(), Some("login"));
    assert!(
        wait_until(Duration::from_secs(5), || {
            state.lock().unwrap().login_committed
        }),
        "fake server did not commit the held LoginPoll"
    );
    send_signal(session.child.id(), "INT");
    let (status, stdout_rest, stderr) = session.finish(Duration::from_secs(5));
    assert_eq!(status.code(), Some(130));
    assert!(stdout_rest.trim().is_empty(), "extra stdout: {stdout_rest}");
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("INTERRUPTED"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(130));
    let message = errors[0]["message"].as_str().unwrap();
    assert!(
        !message.contains("no session was stored"),
        "post-commit interruption must not claim no session: {message}"
    );
    assert!(
        message.contains("no pending login flow was cancelled"),
        "message: {message}"
    );
    assert_no_login_secret(&stderr);
    assert!(state.lock().unwrap().cancels >= 1);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn login_cli_output_failure_after_start_cancels_pending_flow() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::Stdio;

    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_login_server(&rt, &env, "default", LoginMode::HoldLoginStart);
    let mut command = std::process::Command::new(mxcat_bin());
    env.configure_command(&mut command);
    let mut child = command
        .args(["--json", "login", "--user", "@you:example.org"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mxcat");
    let stdout = child.stdout.take().expect("stdout pipe");
    let mut reader = BufReader::new(stdout);
    let mut warning_line = String::new();
    reader
        .read_line(&mut warning_line)
        .expect("read warning line");
    let warning: serde_json::Value =
        serde_json::from_str(warning_line.trim()).expect("warning json");
    assert_eq!(warning["action"].as_str(), Some("warning"));
    assert!(
        wait_until(Duration::from_secs(5), || {
            state.lock().unwrap().login_seen
        }),
        "fake server did not receive Login"
    );
    // Close the read end of stdout before LoginStarted is written, producing a
    // broken-pipe output failure with login_id armed.
    drop(reader);
    state.lock().unwrap().release_login = true;
    let status = wait_child(&mut child, Duration::from_secs(5)).expect("child did not exit");
    let mut stderr_text = String::new();
    child
        .stderr
        .take()
        .expect("stderr pipe")
        .read_to_string(&mut stderr_text)
        .expect("read stderr");
    assert_eq!(status.code(), Some(0));
    assert_no_login_secret(&stderr_text);
    assert!(
        wait_until(Duration::from_secs(2), || state.lock().unwrap().cancels
            >= 1),
        "output failure after LoginStarted must cancel the pending flow"
    );
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn login_cli_poll_error_cancels_pending_flow() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_login_server(&rt, &env, "default", LoginMode::PollError);
    let output = env.run(&["--json", "login", "--user", "@you:example.org"]);
    assert_eq!(output.status.code(), Some(7));
    let (stdout, stderr) = output_text(&output);
    assert!(!stdout.is_empty());
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(
        errors[0]["code"].as_str(),
        Some("MATRIX_BACKEND_UNAVAILABLE")
    );
    assert_no_login_secret(&stdout);
    assert_no_login_secret(&stderr);
    assert!(
        state.lock().unwrap().cancels >= 1,
        "poll error after login started must cancel the pending flow"
    );
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn login_cli_unacknowledged_cancel_does_not_claim_cancelled() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_login_server(&rt, &env, "default", LoginMode::IgnoreCancel);
    let session = ChildSession::spawn(&env, &["--json", "login", "--user", "@you:example.org"]);
    let warning_line = session.wait_line(Duration::from_secs(5));
    let warning: serde_json::Value = serde_json::from_str(&warning_line).expect("json");
    assert_eq!(warning["action"].as_str(), Some("warning"));
    let line = session.wait_line(Duration::from_secs(5));
    let event: serde_json::Value = serde_json::from_str(&line).expect("json");
    assert_eq!(event["action"].as_str(), Some("login"));
    send_signal(session.child.id(), "INT");
    assert!(
        wait_until(Duration::from_secs(3), || state.lock().unwrap().cancels
            >= 1),
        "client did not send bounded LoginCancel"
    );
    let (status, stdout_rest, stderr) = session.finish(Duration::from_secs(5));
    assert_eq!(status.code(), Some(130));
    assert!(stdout_rest.trim().is_empty(), "extra stdout: {stdout_rest}");
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("INTERRUPTED"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(130));
    let message = errors[0]["message"].as_str().unwrap();
    assert!(
        message.contains("not acknowledged") && !message.contains("no session was stored"),
        "message: {message}"
    );
    assert_no_login_secret(&stderr);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn login_cli_rejects_cleartext_homeserver_before_daemon_activity() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    for url in [
        "http://matrix.example.org",
        "https://user:pass@matrix.example.org",
        "https://matrix.example.org/?x=1",
        "https://matrix.example.org/#frag",
        "https://evil.example.com",
        "https://notexample.org",
        "https://example.org.evil.com",
        "https://matrix.example.org.evil.com",
    ] {
        let output = env.run(&[
            "--json",
            "login",
            "--user",
            "@you:example.org",
            "--homeserver",
            url,
        ]);
        assert_eq!(output.status.code(), Some(2), "url {url}");
        let (stdout, stderr) = output_text(&output);
        assert!(stdout.is_empty());
        let errors = json_lines(&stderr);
        assert_eq!(errors[0]["code"].as_str(), Some("INVALID_ARGUMENT"));
        assert_eq!(errors[0]["exit_status"].as_i64(), Some(2));
        assert_no_login_secret(&stderr);
    }
    assert!(!paths.socket_path.exists());
    assert!(!env.runtime_dir.join("mxcat").exists());
}

#[test]
fn login_cli_rejects_oversized_matrix_id_before_daemon_activity() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let oversized = format!("@{}:example.org", "a".repeat(243));
    assert_eq!(oversized.len(), 256);
    let output = env.run(&["--json", "login", "--user", &oversized]);
    assert_eq!(output.status.code(), Some(2));
    let (stdout, stderr) = output_text(&output);
    assert!(stdout.is_empty());
    let errors = json_lines(&stderr);
    assert_eq!(errors[0]["code"].as_str(), Some("INVALID_ARGUMENT"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(2));
    assert!(!paths.socket_path.exists());
    assert!(!env.runtime_dir.join("mxcat").exists());
}

#[test]
fn login_cli_browser_pkce_prints_url_without_tokens_and_completes() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_login_server(&rt, &env, "default", LoginMode::BrowserPkceSuccess);
    let log_path = env.base.join("login-pkce.log");
    let output = env.run(&[
        "--log-level",
        "debug",
        "--log-file",
        log_path.to_str().unwrap(),
        "--json",
        "login",
        "--user",
        "@you:example.org",
    ]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        output_text(&output).1
    );
    let (stdout, stderr) = output_text(&output);
    assert!(stderr.is_empty(), "stderr: {stderr}");
    let events = json_lines(&stdout);
    assert_eq!(events.len(), 3, "stdout: {stdout}");
    assert_eq!(events[0]["action"].as_str(), Some("warning"));
    assert_eq!(events[1]["action"].as_str(), Some("login"));
    let start_message = events[1]["message"].as_str().unwrap();
    assert!(start_message.contains("browser_pkce"));
    assert!(start_message.contains("https://auth.example.org/login?state=opaque"));
    assert!(!start_message.contains("user code"));
    assert_eq!(events[2]["action"].as_str(), Some("login_completed"));
    assert_no_login_secret(&stdout);
    assert_no_login_secret(&stderr);
    assert!(state.lock().unwrap().polls >= 2);
    let log_contents = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert_no_login_secret(&log_contents);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn login_cli_unsupported_diagnostic_exits_without_tokens() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, _state, server) =
        spawn_fake_login_server(&rt, &env, "default", LoginMode::Unsupported);
    let output = env.run(&["--json", "login", "--user", "@you:example.org"]);
    assert_eq!(output.status.code(), Some(3));
    let (stdout, stderr) = output_text(&output);
    let events = json_lines(&stdout);
    assert_eq!(events.len(), 1, "stdout: {stdout}");
    assert_eq!(events[0]["action"].as_str(), Some("warning"));
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("LOGIN_UNSUPPORTED"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(3));
    assert!(
        errors[0]["message"]
            .as_str()
            .unwrap()
            .contains("device-code")
    );
    assert_no_login_secret(&stderr);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn login_cli_device_name_default_env_and_cli_precedence() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) = spawn_fake_login_server(&rt, &env, "default", LoginMode::Success);
    let (work_socket, work_state, work_server) =
        spawn_fake_login_server(&rt, &env, "work", LoginMode::Success);

    let explicit = env.run_with_env(
        &[
            "login",
            "--user",
            "@you:example.org",
            "--device-name",
            "mxcat@laptop",
        ],
        &[("MXCAT_DEVICE_NAME", "mxcat@env")],
    );
    assert_eq!(
        explicit.status.code(),
        Some(0),
        "stderr: {}",
        output_text(&explicit).1
    );
    assert_eq!(
        state.lock().unwrap().device_name.as_deref(),
        Some("mxcat@laptop")
    );

    let from_env = env.run_with_env(
        &["login", "--user", "@you:example.org"],
        &[("MXCAT_DEVICE_NAME", "mxcat@env")],
    );
    assert_eq!(
        from_env.status.code(),
        Some(0),
        "stderr: {}",
        output_text(&from_env).1
    );
    assert_eq!(
        state.lock().unwrap().device_name.as_deref(),
        Some("mxcat@env")
    );

    let from_profile = env.run(&["--profile", "work", "login", "--user", "@you:example.org"]);
    assert_eq!(
        from_profile.status.code(),
        Some(0),
        "stderr: {}",
        output_text(&from_profile).1
    );
    let expected_work = expected_default_device_name();
    assert_eq!(
        work_state.lock().unwrap().device_name.as_deref(),
        Some(expected_work.as_str())
    );
    assert!(expected_work.contains(&current_hostname_label()));

    server.abort();
    work_server.abort();
    let _ = std::fs::remove_file(socket);
    let _ = std::fs::remove_file(work_socket);
}

#[test]
fn login_cli_rejects_invalid_device_name_before_daemon_activity() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    for name in ["", " mxcat", "mxcat ", "mx\ncat"] {
        let output = env.run(&[
            "--json",
            "login",
            "--user",
            "@you:example.org",
            "--device-name",
            name,
        ]);
        assert_eq!(output.status.code(), Some(2), "name {name:?}");
        let (stdout, stderr) = output_text(&output);
        assert!(stdout.is_empty(), "name {name:?}: {stdout}");
        let errors = json_lines(&stderr);
        assert_eq!(errors[0]["code"].as_str(), Some("INVALID_ARGUMENT"));
        assert_eq!(errors[0]["exit_status"].as_i64(), Some(2));
    }
    assert!(!paths.socket_path.exists());
    assert!(!env.runtime_dir.join("mxcat").exists());
}

#[test]
fn login_cli_strict_isolation_refuses_generic_token_with_dedicated_account_guidance() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) = spawn_fake_login_server(&rt, &env, "default", LoginMode::Success);
    let direct = env.run(&[
        "--json",
        "login",
        "--user",
        "@you:example.org",
        "--strict-isolation",
    ]);
    assert_eq!(
        direct.status.code(),
        Some(10),
        "stderr: {}",
        output_text(&direct).1
    );
    let (stdout, stderr) = output_text(&direct);
    let events = json_lines(&stdout);
    assert_eq!(events.len(), 1, "stdout: {stdout}");
    assert_eq!(events[0]["action"].as_str(), Some("warning"));
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("STRICT_ISOLATION_REFUSED"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(10));
    assert!(
        errors[0]["message"]
            .as_str()
            .unwrap()
            .contains("dedicated Matrix account")
    );
    assert!(state.lock().unwrap().strict_isolation_seen);
    assert_no_login_secret(&stdout);
    assert_no_login_secret(&stderr);

    state.lock().unwrap().strict_isolation_seen = false;
    let config_dir = env.config_home.join("mxcat");
    std::fs::create_dir_all(&config_dir).expect("create config dir");
    let config_path = config_dir.join("config.toml");
    std::fs::write(&config_path, "[privacy]\nstrict_isolation = true\n").expect("write config");
    set_mode(&config_path, 0o600);
    let from_config = env.run(&[
        "--config",
        config_path.to_str().unwrap(),
        "--json",
        "login",
        "--user",
        "@you:example.org",
    ]);
    assert_eq!(
        from_config.status.code(),
        Some(10),
        "stderr: {}",
        output_text(&from_config).1
    );
    let errors = json_lines(&output_text(&from_config).1);
    assert_eq!(errors[0]["code"].as_str(), Some("STRICT_ISOLATION_REFUSED"));
    assert!(state.lock().unwrap().strict_isolation_seen);
    server.abort();
    let _ = std::fs::remove_file(socket);
}
