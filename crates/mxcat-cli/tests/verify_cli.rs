// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! CLI SAS verification rendering, prompt decisions and IPC client flow tests.

mod common;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use mxcat_cli::client::parse_confirmation_answer;
use mxcat_cli::render::{format_sas_prompt, render_ipc_result};
use mxcat_cli::{
    Action, EXIT_AUTHORIZATION_DENIED, EXIT_NEGOTIATION_OR_NETWORK, ParseError, Shell,
    completion_script_string, exit_status_for_error_code, parse_invocation_from,
    recovery_for_error_code,
};
use mxcat_runtime::{
    IpcRequest, IpcResponse, IpcResult, ResponseFrame, SasEmojiInfo, encode_frame, read_frame_bytes,
};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;

fn sample_emojis() -> Vec<SasEmojiInfo> {
    vec![
        SasEmojiInfo {
            symbol: "🐶".into(),
            description: "Dog".into(),
        },
        SasEmojiInfo {
            symbol: "🐱".into(),
            description: "Cat".into(),
        },
        SasEmojiInfo {
            symbol: "🦁".into(),
            description: "Lion".into(),
        },
        SasEmojiInfo {
            symbol: "🐎".into(),
            description: "Horse".into(),
        },
        SasEmojiInfo {
            symbol: "🦄".into(),
            description: "Unicorn".into(),
        },
        SasEmojiInfo {
            symbol: "🐷".into(),
            description: "Pig".into(),
        },
        SasEmojiInfo {
            symbol: "🐘".into(),
            description: "Elephant".into(),
        },
    ]
}

fn invocation(args: &[&str]) -> Result<mxcat_cli::ParsedInvocation, ParseError> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(OsString::from("mxcat"));
    argv.extend(args.iter().map(OsString::from));
    parse_invocation_from(argv)
}

#[test]
fn verify_subcommand_parses_device_and_completions_include_it() {
    let short = invocation(&["verify", "-d", "ELEMENT_DEVICE"]).expect("verify -d");
    assert!(matches!(
        short.action,
        Action::Verify { ref device } if device == "ELEMENT_DEVICE"
    ));
    let long = invocation(&["verify", "--device", "ELEMENT_DEVICE"]).expect("verify --device");
    assert_eq!(short.action, long.action);
    assert!(invocation(&["verify"]).is_err());
    assert!(invocation(&["verify", "--device", "bad device"]).is_err());

    let help = mxcat_cli::output::command().render_help().to_string();
    assert!(help.contains("verify"));
    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
        let script = completion_script_string(shell);
        assert!(
            script.contains("verify"),
            "missing verify in {shell:?} completions"
        );
    }
}

#[test]
fn sas_prompt_formatting_and_confirmation_decisions_are_fail_closed() {
    let emojis = sample_emojis();
    let prompt = format_sas_prompt(&emojis, &[12345, 54321, 11111]).expect("prompt");
    assert!(prompt.contains("Dog"));
    assert!(prompt.contains("🐘"));
    assert!(prompt.contains("12345 54321 11111"));
    assert!(format_sas_prompt(&emojis[..6], &[1, 2, 3]).is_none());
    assert!(format_sas_prompt(&emojis, &[1, 2]).is_none());

    let mut hostile = sample_emojis();
    hostile[0].symbol = "\u{1b}[31mX".into();
    hostile[1].description = "Cat\nInjected\u{7}".into();
    let sanitized = format_sas_prompt(&hostile, &[1, 2, 3]).expect("sanitized prompt");
    assert!(!sanitized.contains('\u{1b}'));
    assert!(!sanitized.contains('\u{7}'));
    assert!(sanitized.contains("\\x1b[31mX"));
    assert!(sanitized.contains("Cat\\x0aInjected\\x07"));

    assert!(parse_confirmation_answer("y"));
    assert!(parse_confirmation_answer("Y\n"));
    assert!(parse_confirmation_answer("  yes  "));
    assert!(!parse_confirmation_answer(""));
    assert!(!parse_confirmation_answer("n"));
    assert!(!parse_confirmation_answer("no"));
    assert!(!parse_confirmation_answer("maybe"));
    assert!(!parse_confirmation_answer("yy"));
}

#[test]
fn verification_renderer_never_emits_sas_symbols_and_maps_exit_codes() {
    let result = IpcResult::VerifyPrompt {
        device: "ELEMENT_DEVICE".into(),
        emojis: sample_emojis(),
        decimals: vec![55555, 44444, 33333],
    };
    let outcome = render_ipc_result(result);
    assert_eq!(outcome.exit_status, 0);
    let event = outcome.event.expect("event");
    let mxcat_cli::render::OutputEvent::Result(event) = event else {
        panic!("expected result event");
    };
    assert_eq!(event.action, "verify_prompt");
    assert!(!event.message.contains("🐶"));
    assert!(!event.message.contains("Dog"));
    assert!(!event.message.contains("55555"));
    assert!(event.message.contains("ELEMENT_DEVICE"));

    let completed = render_ipc_result(IpcResult::VerifyCompleted {
        device: "ELEMENT_DEVICE".into(),
    });
    assert_eq!(completed.exit_status, 0);
    let mxcat_cli::render::OutputEvent::Result(completed) = completed.event.unwrap() else {
        panic!("expected result event");
    };
    assert_eq!(completed.action, "verify");
    assert!(completed.message.contains("ELEMENT_DEVICE"));

    let waiting = render_ipc_result(IpcResult::VerifyWaiting {
        device: "ELEMENT_DEVICE".into(),
        state: "requested".into(),
    });
    let mxcat_cli::render::OutputEvent::Result(waiting) = waiting.event.unwrap() else {
        panic!("expected result event");
    };
    assert_eq!(waiting.action, "verify_waiting");
    assert!(!waiting.message.contains("🐶"));

    for code in [
        "VERIFICATION_DENIED",
        "VERIFICATION_UNSUPPORTED",
        "VERIFICATION_MISMATCH",
        "VERIFICATION_CANCELLED",
        "VERIFICATION_INTERACTIVE_REQUIRED",
    ] {
        assert_eq!(
            exit_status_for_error_code(code),
            EXIT_AUTHORIZATION_DENIED,
            "{code}"
        );
        assert!(!recovery_for_error_code(code).is_empty());
    }
    assert_eq!(
        exit_status_for_error_code("VERIFICATION_TIMEOUT"),
        EXIT_NEGOTIATION_OR_NETWORK
    );
}

#[derive(Clone, Copy)]
enum VerifyMode {
    Normal,
    HoldVerify,
    StoreLockedThenHoldUnlock,
    StoreLockedPoll,
    InteractivePrompt,
    ImmediateCompletion,
    PromptReady,
    RepeatedPrompt,
}

struct VerifyServerState {
    polls: usize,
    responds: usize,
    cancels: usize,
    disconnects: usize,
    verify_seen: bool,
    unlock_seen: bool,
    include_symbols: Vec<bool>,
    confirmations: Vec<bool>,
}

async fn hold_connection_until_disconnect(
    stream: &mut tokio::net::UnixStream,
    state: &Arc<Mutex<VerifyServerState>>,
) {
    loop {
        let mut probe = [0u8; 1];
        match stream.try_read(&mut probe) {
            Ok(0) => {
                state.lock().unwrap().disconnects += 1;
                return;
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => {
                state.lock().unwrap().disconnects += 1;
                return;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

fn build_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime")
}

fn spawn_fake_verify_server(
    rt: &tokio::runtime::Runtime,
    env: &TestEnv,
    profile: &str,
) -> (PathBuf, Arc<Mutex<VerifyServerState>>, JoinHandle<()>) {
    spawn_fake_verify_server_with_mode(rt, env, profile, VerifyMode::Normal)
}

fn spawn_fake_verify_server_with_mode(
    rt: &tokio::runtime::Runtime,
    env: &TestEnv,
    profile: &str,
    mode: VerifyMode,
) -> (PathBuf, Arc<Mutex<VerifyServerState>>, JoinHandle<()>) {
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
    let state = Arc::new(Mutex::new(VerifyServerState {
        polls: 0,
        responds: 0,
        cancels: 0,
        disconnects: 0,
        verify_seen: false,
        unlock_seen: false,
        include_symbols: Vec::new(),
        confirmations: Vec::new(),
    }));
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
                    if matches!(
                        &frame.request,
                        IpcRequest::Verify { .. }
                            | IpcRequest::VerifyPoll { .. }
                            | IpcRequest::VerifyRespond { .. }
                            | IpcRequest::VerifyCancel { .. }
                    ) {
                        assert!(
                            frame
                                .required_features
                                .iter()
                                .any(|feature| feature == "verify.sas.v1"),
                            "verify request must declare verify.sas.v1"
                        );
                    }
                    let response = match frame.request {
                        IpcRequest::Verify { device } => match mode {
                            VerifyMode::HoldVerify => {
                                state.lock().unwrap().verify_seen = true;
                                hold_connection_until_disconnect(&mut stream, &state).await;
                                break;
                            }
                            VerifyMode::StoreLockedThenHoldUnlock => IpcResponse::Error {
                                error: mxcat_runtime::IpcError::new(
                                    "STORE_LOCKED",
                                    "profile store is locked; passphrase required",
                                    mxcat_core::ExitStatus::LoginOrTrustRequired,
                                    false,
                                ),
                            },
                            VerifyMode::Normal
                            | VerifyMode::StoreLockedPoll
                            | VerifyMode::InteractivePrompt
                            | VerifyMode::ImmediateCompletion
                            | VerifyMode::PromptReady
                            | VerifyMode::RepeatedPrompt => IpcResponse::Ok {
                                result: IpcResult::VerifyWaiting {
                                    device,
                                    state: "requested".into(),
                                },
                            },
                        },
                        IpcRequest::Unlock { .. } => match mode {
                            VerifyMode::StoreLockedThenHoldUnlock => {
                                state.lock().unwrap().unlock_seen = true;
                                hold_connection_until_disconnect(&mut stream, &state).await;
                                break;
                            }
                            VerifyMode::Normal
                            | VerifyMode::HoldVerify
                            | VerifyMode::StoreLockedPoll
                            | VerifyMode::InteractivePrompt
                            | VerifyMode::ImmediateCompletion
                            | VerifyMode::PromptReady
                            | VerifyMode::RepeatedPrompt => IpcResponse::Ok {
                                result: IpcResult::Unlocked {
                                    user: None,
                                    device: None,
                                    homeserver: None,
                                },
                            },
                        },
                        IpcRequest::VerifyPoll {
                            device,
                            include_symbols,
                        } => {
                            let mut guard = state.lock().unwrap();
                            guard.polls += 1;
                            guard.include_symbols.push(include_symbols);
                            let poll = guard.polls;
                            let responds = guard.responds;
                            let last_confirmation = guard.confirmations.last().copied();
                            drop(guard);
                            if matches!(mode, VerifyMode::StoreLockedPoll) {
                                IpcResponse::Error {
                                    error: mxcat_runtime::IpcError::new(
                                        "STORE_LOCKED",
                                        "profile store is locked; passphrase required",
                                        mxcat_core::ExitStatus::LoginOrTrustRequired,
                                        false,
                                    ),
                                }
                            } else if matches!(mode, VerifyMode::PromptReady) {
                                IpcResponse::Ok {
                                    result: IpcResult::VerifyPromptReady { device },
                                }
                            } else if matches!(mode, VerifyMode::RepeatedPrompt) {
                                IpcResponse::Ok {
                                    result: IpcResult::VerifyPrompt {
                                        device,
                                        emojis: sample_emojis(),
                                        decimals: vec![12345, 54321, 11111],
                                    },
                                }
                            } else if matches!(
                                mode,
                                VerifyMode::InteractivePrompt | VerifyMode::ImmediateCompletion
                            ) {
                                if responds == 0 {
                                    IpcResponse::Ok {
                                        result: IpcResult::VerifyPrompt {
                                            device,
                                            emojis: sample_emojis(),
                                            decimals: vec![12345, 54321, 11111],
                                        },
                                    }
                                } else if last_confirmation == Some(true) {
                                    IpcResponse::Ok {
                                        result: IpcResult::VerifyCompleted { device },
                                    }
                                } else {
                                    IpcResponse::Error {
                                        error: mxcat_runtime::IpcError::new(
                                            "VERIFICATION_MISMATCH",
                                            "SAS symbols did not match",
                                            mxcat_core::ExitStatus::AuthorizationDenied,
                                            false,
                                        ),
                                    }
                                }
                            } else if poll == 1 {
                                IpcResponse::Ok {
                                    result: IpcResult::VerifyWaiting {
                                        device,
                                        state: "accepted".into(),
                                    },
                                }
                            } else {
                                IpcResponse::Ok {
                                    result: IpcResult::VerifyCompleted { device },
                                }
                            }
                        }
                        IpcRequest::VerifyCancel { device } => {
                            state.lock().unwrap().cancels += 1;
                            IpcResponse::Ok {
                                result: IpcResult::VerifyCancelled { device },
                            }
                        }
                        IpcRequest::VerifyRespond { device, confirm } => {
                            let mut guard = state.lock().unwrap();
                            guard.responds += 1;
                            guard.confirmations.push(confirm);
                            drop(guard);
                            if matches!(mode, VerifyMode::ImmediateCompletion) {
                                if confirm {
                                    IpcResponse::Ok {
                                        result: IpcResult::VerifyCompleted { device },
                                    }
                                } else {
                                    IpcResponse::Error {
                                        error: mxcat_runtime::IpcError::new(
                                            "VERIFICATION_MISMATCH",
                                            "SAS symbols did not match",
                                            mxcat_core::ExitStatus::AuthorizationDenied,
                                            false,
                                        ),
                                    }
                                }
                            } else if matches!(
                                mode,
                                VerifyMode::InteractivePrompt | VerifyMode::RepeatedPrompt
                            ) {
                                if confirm {
                                    IpcResponse::Ok {
                                        result: IpcResult::VerifyWaiting {
                                            device,
                                            state: "confirmed".into(),
                                        },
                                    }
                                } else {
                                    IpcResponse::Error {
                                        error: mxcat_runtime::IpcError::new(
                                            "VERIFICATION_MISMATCH",
                                            "SAS symbols did not match",
                                            mxcat_core::ExitStatus::AuthorizationDenied,
                                            false,
                                        ),
                                    }
                                }
                            } else {
                                IpcResponse::Error {
                                    error: mxcat_runtime::IpcError::new(
                                        "VERIFICATION_UNSUPPORTED",
                                        "unexpected confirmation without prompt",
                                        mxcat_core::ExitStatus::AuthorizationDenied,
                                        false,
                                    ),
                                }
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

#[test]
fn verify_cli_json_waiting_and_completion_flow_has_no_symbols_or_auto_confirm() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (_socket, state, server) = spawn_fake_verify_server(&rt, &env, "default");
    let output = env.run(&["--json", "verify", "--device", "ELEMENT_DEVICE"]);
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
    assert_eq!(events[0]["action"].as_str(), Some("verify_waiting"));
    assert!(
        events[0]["message"]
            .as_str()
            .unwrap()
            .contains("waiting for verification request to be accepted on the other device")
    );
    assert_eq!(events[1]["action"].as_str(), Some("verify_waiting"));
    assert_eq!(events[2]["action"].as_str(), Some("verify"));
    assert!(
        events[2]["message"]
            .as_str()
            .unwrap()
            .contains("ELEMENT_DEVICE")
    );
    assert!(!stdout.contains("🐶"));
    let guard = state.lock().unwrap();
    assert_eq!(guard.responds, 0);
    assert_eq!(guard.polls, 2);
    assert_eq!(guard.include_symbols.len(), 2);
    drop(guard);
    server.abort();
}

#[test]
fn verify_cli_broken_stdout_on_waiting_stops_without_polling() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) = spawn_fake_verify_server(&rt, &env, "default");
    let mut command = Command::new(mxcat_bin());
    env.configure_command(&mut command);
    let output = command
        .args(["--json", "verify", "--device", "ELEMENT_DEVICE"])
        .stdin(Stdio::null())
        .stdout(broken_stdout_stdio())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mxcat")
        .wait_with_output()
        .expect("wait mxcat");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        output_text(&output).1
    );
    let (stdout, stderr) = output_text(&output);
    assert!(stdout.is_empty(), "stdout: {stdout}");
    assert!(stderr.is_empty(), "stderr: {stderr}");
    let guard = state.lock().unwrap();
    assert_eq!(guard.polls, 0, "broken verify waiting output must not poll");
    drop(guard);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn verify_cli_held_start_signal_emits_interrupted_json_without_prior_prompt() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_verify_server_with_mode(&rt, &env, "default", VerifyMode::HoldVerify);
    let session = ChildSession::spawn(&env, &["--json", "verify", "--device", "ELEMENT_DEVICE"]);
    assert!(
        wait_until(Duration::from_secs(5), || {
            state.lock().unwrap().verify_seen
        }),
        "fake server did not receive Verify"
    );
    send_signal(session.child.id(), "INT");
    let (status, stdout_rest, stderr) = session.finish(Duration::from_secs(5));
    assert_eq!(status.code(), Some(130));
    assert!(stdout_rest.trim().is_empty(), "extra stdout: {stdout_rest}");
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("INTERRUPTED"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(130));
    assert!(
        wait_until(Duration::from_secs(2), || {
            state.lock().unwrap().disconnects >= 1
        }),
        "held Verify connection was not closed on signal"
    );
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn verify_cli_pty_store_locked_poll_signal_restores_echo_and_exits_130() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_verify_server_with_mode(&rt, &env, "default", VerifyMode::StoreLockedPoll);
    let session = PtySession::spawn(
        &env,
        &["--json", "verify", "--device", "ELEMENT_DEVICE"],
        &[],
    );
    assert!(
        session.wait_echo(false, Duration::from_secs(5)),
        "passphrase prompt did not disable terminal echo; output: {}",
        session.output_text()
    );
    session.send_signal("INT");
    let result = session.finish(Duration::from_secs(5));
    assert_eq!(result.status, Some(130), "output: {}", result.output);
    assert!(
        result.echo_enabled_after,
        "terminal echo was not restored after prompt cancellation; output: {}",
        result.output
    );
    assert!(
        result.output.contains("\"code\":\"INTERRUPTED\"") || result.output.contains("INTERRUPTED"),
        "missing INTERRUPTED error: {}",
        result.output
    );
    assert!(
        wait_until(Duration::from_secs(2), || {
            state.lock().unwrap().cancels >= 1
        }),
        "verification was not cancelled after prompt interruption"
    );
    server.abort();
    let _ = std::fs::remove_file(socket);
}

fn assert_json_lines_hide_sas_symbols(output: &str) {
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('{'))
    {
        let value: serde_json::Value =
            serde_json::from_str(line).unwrap_or_else(|err| panic!("invalid JSON {line:?}: {err}"));
        let text = value.to_string();
        for marker in ["🐶", "Dog", "12345", "54321", "11111"] {
            assert!(
                !text.contains(marker),
                "JSON line leaked SAS material {marker:?}: {text}"
            );
        }
    }
}

fn run_without_controlling_tty(env: &TestEnv, args: &[&str]) -> std::process::Output {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    let mut command = Command::new(mxcat_bin());
    env.configure_command(&mut command);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: setsid affects only the forked child before exec and detaches
    // any inherited controlling terminal so /dev/tty cannot be opened.
    unsafe {
        command.pre_exec(|| {
            nix::unistd::setsid().map_err(std::io::Error::from)?;
            Ok(())
        });
    }
    command.output().expect("run mxcat without tty")
}

#[test]
fn verify_cli_pty_interactive_prompt_confirm_true_and_no_json_symbol_leak() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_verify_server_with_mode(&rt, &env, "default", VerifyMode::InteractivePrompt);
    let mut session = PtySession::spawn(
        &env,
        &["--json", "verify", "--device", "ELEMENT_DEVICE"],
        &[],
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            session.output_text().contains("Matches the other device?")
        }),
        "SAS prompt was not rendered on the controlling terminal: {}",
        session.output_text()
    );
    assert_json_lines_hide_sas_symbols(&session.output_text());
    session.write_input("y\n");
    let result = session.finish(Duration::from_secs(5));
    assert_eq!(result.status, Some(0), "output: {}", result.output);
    assert!(
        result.echo_enabled_after,
        "terminal echo was not restored after SAS confirmation"
    );
    assert_json_lines_hide_sas_symbols(&result.output);
    let guard = state.lock().unwrap();
    assert_eq!(guard.responds, 1);
    assert_eq!(guard.confirmations, vec![true]);
    assert!(
        guard.include_symbols.iter().all(|include| *include),
        "controlling terminal must request SAS symbols"
    );
    drop(guard);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn verify_cli_pty_immediate_done_response_completes_without_another_poll() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_verify_server_with_mode(&rt, &env, "default", VerifyMode::ImmediateCompletion);
    let mut session = PtySession::spawn(
        &env,
        &["--json", "verify", "--device", "ELEMENT_DEVICE"],
        &[],
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            session.output_text().contains("Matches the other device?")
        }),
        "SAS prompt was not rendered on the controlling terminal: {}",
        session.output_text()
    );
    session.write_input("y\n");
    let result = session.finish(Duration::from_secs(5));
    assert_eq!(result.status, Some(0), "output: {}", result.output);
    assert!(
        result.echo_enabled_after,
        "terminal echo was not restored after immediate completion"
    );
    assert!(
        result
            .output
            .lines()
            .map(str::trim)
            .any(|line| line.contains("\"action\":\"verify\"")),
        "missing verify completion event: {}",
        result.output
    );
    assert_json_lines_hide_sas_symbols(&result.output);
    let guard = state.lock().unwrap();
    assert_eq!(guard.responds, 1);
    assert_eq!(guard.confirmations, vec![true]);
    assert_eq!(
        guard.polls, 1,
        "immediate VerifyCompleted must not poll again"
    );
    drop(guard);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn verify_cli_pty_repeated_prompt_after_confirmation_fails_closed() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_verify_server_with_mode(&rt, &env, "default", VerifyMode::RepeatedPrompt);
    let mut session = PtySession::spawn(
        &env,
        &["--json", "verify", "--device", "ELEMENT_DEVICE"],
        &[],
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            session.output_text().contains("Matches the other device?")
        }),
        "SAS prompt was not rendered on the controlling terminal: {}",
        session.output_text()
    );
    session.write_input("y\n");
    let result = session.finish(Duration::from_secs(5));
    assert_eq!(result.status, Some(10), "output: {}", result.output);
    assert!(
        result.echo_enabled_after,
        "terminal echo was not restored after repeated prompt failure"
    );
    assert!(
        result.output.contains("VERIFICATION_UNSUPPORTED"),
        "missing repeated prompt error: {}",
        result.output
    );
    let guard = state.lock().unwrap();
    assert_eq!(guard.responds, 1);
    assert_eq!(guard.confirmations, vec![true]);
    assert_eq!(
        guard.cancels, 1,
        "repeated prompt must cancel active verification"
    );
    assert_eq!(
        guard.polls, 2,
        "repeated prompt must not tight-loop polling"
    );
    drop(guard);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn verify_cli_pty_interactive_prompt_confirm_false_submits_mismatch() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_verify_server_with_mode(&rt, &env, "default", VerifyMode::InteractivePrompt);
    let mut session = PtySession::spawn(
        &env,
        &["--json", "verify", "--device", "ELEMENT_DEVICE"],
        &[],
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            session.output_text().contains("Matches the other device?")
        }),
        "SAS prompt was not rendered on the controlling terminal: {}",
        session.output_text()
    );
    session.write_input("n\n");
    let result = session.finish(Duration::from_secs(5));
    assert_eq!(result.status, Some(10), "output: {}", result.output);
    assert!(
        result.echo_enabled_after,
        "terminal echo was not restored after SAS decline"
    );
    assert!(
        result.output.contains("VERIFICATION_MISMATCH"),
        "missing mismatch error: {}",
        result.output
    );
    assert_json_lines_hide_sas_symbols(&result.output);
    let guard = state.lock().unwrap();
    assert_eq!(guard.responds, 1);
    assert_eq!(guard.confirmations, vec![false]);
    drop(guard);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn verify_cli_pty_overlong_confirmation_declines_truncated_prefix() {
    for input in [
        format!("y{}n\n", " ".repeat(64)),
        format!("yes{}n\n", " ".repeat(62)),
    ] {
        let env = TestEnv::new();
        let rt = build_rt();
        let (socket, state, server) =
            spawn_fake_verify_server_with_mode(&rt, &env, "default", VerifyMode::InteractivePrompt);
        let mut session = PtySession::spawn(
            &env,
            &["--json", "verify", "--device", "ELEMENT_DEVICE"],
            &[],
        );
        assert!(
            wait_until(Duration::from_secs(5), || {
                session.output_text().contains("Matches the other device?")
            }),
            "SAS prompt was not rendered on the controlling terminal: {}",
            session.output_text()
        );
        session.write_input(&input);
        let result = session.finish(Duration::from_secs(5));
        assert_eq!(
            result.status,
            Some(10),
            "overlong confirmation of {} bytes was not declined: {}",
            input.len(),
            result.output
        );
        assert!(
            result.echo_enabled_after,
            "terminal echo was not restored after overlong confirmation"
        );
        assert!(
            result.output.contains("VERIFICATION_MISMATCH"),
            "missing mismatch error: {}",
            result.output
        );
        let guard = state.lock().unwrap();
        assert_eq!(guard.responds, 1);
        assert_eq!(guard.confirmations, vec![false]);
        drop(guard);
        server.abort();
        let _ = std::fs::remove_file(socket);
    }
}

#[test]
fn verify_cli_pty_signal_during_pending_sas_prompt_exits_130_and_restores_echo() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_verify_server_with_mode(&rt, &env, "default", VerifyMode::InteractivePrompt);
    let session = PtySession::spawn(
        &env,
        &["--json", "verify", "--device", "ELEMENT_DEVICE"],
        &[],
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            session.output_text().contains("Matches the other device?")
        }),
        "SAS prompt was not rendered on the controlling terminal: {}",
        session.output_text()
    );
    assert!(
        session.wait_echo(false, Duration::from_secs(5)),
        "SAS prompt did not disable terminal echo; output: {}",
        session.output_text()
    );
    assert_json_lines_hide_sas_symbols(&session.output_text());
    session.send_signal("INT");
    let result = session.finish(Duration::from_secs(5));
    assert_eq!(result.status, Some(130), "output: {}", result.output);
    assert!(
        result.echo_enabled_after,
        "terminal echo was not restored after SAS prompt cancellation; output: {}",
        result.output
    );
    assert!(
        result.output.contains("INTERRUPTED"),
        "missing INTERRUPTED error: {}",
        result.output
    );
    assert_json_lines_hide_sas_symbols(&result.output);
    assert!(
        wait_until(Duration::from_secs(2), || {
            state.lock().unwrap().cancels >= 1
        }),
        "verification was not cancelled after SAS prompt interruption"
    );
    let guard = state.lock().unwrap();
    assert_eq!(guard.responds, 0, "signal must not submit a confirmation");
    assert!(
        guard.confirmations.is_empty(),
        "unexpected confirmations: {:?}",
        guard.confirmations
    );
    drop(guard);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn verify_cli_without_controlling_tty_requires_interactive_confirmation() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_verify_server_with_mode(&rt, &env, "default", VerifyMode::PromptReady);
    let output =
        run_without_controlling_tty(&env, &["--json", "verify", "--device", "ELEMENT_DEVICE"]);
    let (stdout, stderr) = output_text(&output);
    assert_eq!(output.status.code(), Some(10), "stderr: {stderr}");
    assert!(
        stderr.contains("VERIFICATION_INTERACTIVE_REQUIRED"),
        "stderr: {stderr}"
    );
    assert!(!stdout.contains("🐶"));
    assert!(!stdout.contains("Dog"));
    assert!(!stderr.contains("🐶"));
    assert_json_lines_hide_sas_symbols(&stdout);
    let guard = state.lock().unwrap();
    assert_eq!(guard.responds, 0);
    assert!(
        guard.include_symbols.iter().all(|include| !*include),
        "non-interactive poll must not request SAS symbols"
    );
    drop(guard);
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn verify_cli_pty_after_prompt_signal_while_unlock_held_exits_130() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) = spawn_fake_verify_server_with_mode(
        &rt,
        &env,
        "default",
        VerifyMode::StoreLockedThenHoldUnlock,
    );
    let mut session = PtySession::spawn(
        &env,
        &["--json", "verify", "--device", "ELEMENT_DEVICE"],
        &[],
    );
    assert!(
        session.wait_echo(false, Duration::from_secs(5)),
        "passphrase prompt did not disable terminal echo; output: {}",
        session.output_text()
    );
    session.write_input("test-store-passphrase\n");
    assert!(
        wait_until(Duration::from_secs(5), || {
            state.lock().unwrap().unlock_seen
        }),
        "fake server did not receive Unlock after prompt"
    );
    session.send_signal("INT");
    let result = session.finish(Duration::from_secs(5));
    assert_eq!(result.status, Some(130), "output: {}", result.output);
    assert!(
        result.echo_enabled_after,
        "terminal echo was not restored; output: {}",
        result.output
    );
    assert!(
        result.output.contains("INTERRUPTED"),
        "output: {}",
        result.output
    );
    assert!(
        wait_until(Duration::from_secs(2), || {
            state.lock().unwrap().disconnects >= 1
        }),
        "held Unlock connection was not closed on signal"
    );
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn verify_cli_pty_icrnl_cleared_confirmation_accepts_cr_and_restores_termios() {
    use nix::sys::termios::{InputFlags, LocalFlags};

    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_verify_server_with_mode(&rt, &env, "default", VerifyMode::InteractivePrompt);
    let mut session = PtySession::spawn_without_icrnl(
        &env,
        &["--json", "verify", "--device", "ELEMENT_DEVICE"],
        &[],
    );
    let initial = session.initial_termios();
    assert!(!initial.input_flags.contains(InputFlags::ICRNL));
    assert!(initial.local_flags.contains(LocalFlags::ECHO));
    assert!(
        wait_until(Duration::from_secs(5), || {
            session.output_text().contains("Matches the other device?")
        }),
        "SAS prompt was not rendered on the controlling terminal: {}",
        session.output_text()
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            let termios = session.termios();
            !termios.local_flags.contains(LocalFlags::ECHO)
                && termios.input_flags.contains(InputFlags::ICRNL)
                && !termios.input_flags.contains(InputFlags::IGNCR)
        }),
        "SAS confirmation guard did not disable echo or update input flags: {}",
        session.output_text()
    );
    session.write_input("y\r");
    let result = session.finish(Duration::from_secs(10));
    assert_eq!(result.status, Some(0), "output: {}", result.output);
    assert!(
        result.echo_enabled_after,
        "terminal echo was not restored after SAS confirmation: {}",
        result.output
    );
    let restored = result
        .termios_after
        .as_ref()
        .expect("pty slave termios captured after exit");
    assert_eq!(restored.local_flags, initial.local_flags);
    assert_eq!(restored.input_flags, initial.input_flags);
    assert_json_lines_hide_sas_symbols(&result.output);
    let guard = state.lock().unwrap();
    assert_eq!(guard.responds, 1);
    assert_eq!(guard.confirmations, vec![true]);
    drop(guard);
    server.abort();
    let _ = std::fs::remove_file(socket);
}
