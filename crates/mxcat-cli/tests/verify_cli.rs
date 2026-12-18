// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! CLI SAS verification rendering, prompt decisions and IPC client flow tests.

mod common;

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use common::*;
use mxcat_cli::client::parse_confirmation_answer;
use mxcat_cli::render::{format_sas_prompt, render_ipc_result};
use mxcat_cli::{
    Action, EXIT_AUTHORIZATION_DENIED, EXIT_NEGOTIATION_OR_NETWORK, ParseError, Shell,
    completion_script_string, exit_status_for_error_code, parse_invocation_from,
    recovery_for_error_code,
};
use mxcat_runtime::{
    IpcRequest, IpcResponse, IpcResult, RequestFrame, ResponseFrame, SasEmojiInfo, encode_frame,
    read_frame_bytes,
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

struct VerifyServerState {
    polls: usize,
    responds: usize,
    include_symbols: Vec<bool>,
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
        include_symbols: Vec::new(),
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
                    let Ok(frame) = serde_json::from_slice::<RequestFrame>(&body) else {
                        break;
                    };
                    assert!(
                        frame
                            .required_features
                            .iter()
                            .any(|feature| feature == "verify.sas.v1"),
                        "verify request must declare verify.sas.v1"
                    );
                    let response = match frame.request {
                        IpcRequest::Verify { device } => IpcResponse::Ok {
                            result: IpcResult::VerifyWaiting {
                                device,
                                state: "requested".into(),
                            },
                        },
                        IpcRequest::VerifyPoll {
                            device,
                            include_symbols,
                        } => {
                            let mut guard = state.lock().unwrap();
                            guard.polls += 1;
                            guard.include_symbols.push(include_symbols);
                            if guard.polls == 1 {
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
                        IpcRequest::VerifyRespond { .. } => {
                            state.lock().unwrap().responds += 1;
                            IpcResponse::Error {
                                error: mxcat_runtime::IpcError::new(
                                    "VERIFICATION_UNSUPPORTED",
                                    "unexpected confirmation without prompt",
                                    mxcat_core::ExitStatus::AuthorizationDenied,
                                    false,
                                ),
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
