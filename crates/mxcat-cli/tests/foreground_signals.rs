// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Foreground startup signal handling against a fake peer-verified IPC server.

mod common;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use mxcat_runtime::{
    IpcRequest, IpcResponse, IpcResult, ResponseFrame, encode_frame, read_frame_bytes,
};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;

#[derive(Clone, Copy)]
enum FgMode {
    HoldRequest,
    StoreLockedHoldUnlock,
    StoreLockedHoldAttach,
    AttachNotFound,
}

#[derive(Default)]
struct FgServerState {
    request_seen: bool,
    unlock_seen: bool,
    attach_seen: bool,
    disconnects: usize,
    requests: Vec<&'static str>,
}

async fn hold_connection_until_disconnect(
    stream: &mut tokio::net::UnixStream,
    state: &Arc<Mutex<FgServerState>>,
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
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn build_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime")
}

fn spawn_fake_foreground_server(
    rt: &tokio::runtime::Runtime,
    env: &TestEnv,
    profile: &str,
    mode: FgMode,
) -> (PathBuf, Arc<Mutex<FgServerState>>, JoinHandle<()>) {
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
    let state = Arc::new(Mutex::new(FgServerState::default()));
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
                        IpcRequest::Connect { .. }
                        | IpcRequest::ConnectTotp { .. }
                        | IpcRequest::Listen { .. }
                        | IpcRequest::ListenTotp { .. } => match mode {
                            FgMode::HoldRequest => {
                                {
                                    let mut guard = state.lock().unwrap();
                                    guard.request_seen = true;
                                    guard.requests.push("job");
                                }
                                hold_connection_until_disconnect(&mut stream, &state).await;
                                break;
                            }
                            FgMode::StoreLockedHoldUnlock | FgMode::StoreLockedHoldAttach => {
                                {
                                    let mut guard = state.lock().unwrap();
                                    guard.request_seen = true;
                                    guard.requests.push("job");
                                }
                                if state.lock().unwrap().unlock_seen {
                                    IpcResponse::Ok {
                                        result: IpcResult::JobAccepted {
                                            job: "c1".into(),
                                            name: "foo".into(),
                                            role: "connect".into(),
                                        },
                                    }
                                } else {
                                    IpcResponse::Error {
                                        error: mxcat_runtime::IpcError::new(
                                            "STORE_LOCKED",
                                            "profile store is locked; passphrase required",
                                            mxcat_core::ExitStatus::LoginOrTrustRequired,
                                            false,
                                        ),
                                    }
                                }
                            }
                            FgMode::AttachNotFound => {
                                {
                                    let mut guard = state.lock().unwrap();
                                    guard.request_seen = true;
                                    guard.requests.push("job");
                                }
                                IpcResponse::Ok {
                                    result: IpcResult::JobAccepted {
                                        job: "c1".into(),
                                        name: "foo".into(),
                                        role: "connect".into(),
                                    },
                                }
                            }
                        },
                        IpcRequest::Unlock { .. } => match mode {
                            FgMode::StoreLockedHoldUnlock => {
                                state.lock().unwrap().unlock_seen = true;
                                hold_connection_until_disconnect(&mut stream, &state).await;
                                break;
                            }
                            FgMode::StoreLockedHoldAttach => {
                                state.lock().unwrap().unlock_seen = true;
                                IpcResponse::Ok {
                                    result: IpcResult::Unlocked {
                                        user: None,
                                        device: None,
                                        homeserver: None,
                                    },
                                }
                            }
                            FgMode::HoldRequest | FgMode::AttachNotFound => IpcResponse::Error {
                                error: mxcat_runtime::IpcError::invalid_request(
                                    "unexpected Unlock in this test mode",
                                ),
                            },
                        },
                        IpcRequest::Attach { job } => match mode {
                            FgMode::StoreLockedHoldAttach => {
                                state.lock().unwrap().attach_seen = true;
                                hold_connection_until_disconnect(&mut stream, &state).await;
                                break;
                            }
                            FgMode::AttachNotFound => {
                                state.lock().unwrap().attach_seen = true;
                                IpcResponse::Error {
                                    error: mxcat_runtime::IpcError::not_found("job not found"),
                                }
                            }
                            FgMode::HoldRequest | FgMode::StoreLockedHoldUnlock => {
                                IpcResponse::Ok {
                                    result: IpcResult::Attached { job },
                                }
                            }
                        },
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
fn foreground_held_request_signal_emits_interrupted_json() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_foreground_server(&rt, &env, "default", FgMode::HoldRequest);
    let session = ChildSession::spawn(
        &env,
        &[
            "--json",
            "connect",
            "foo",
            "-p",
            "18080",
            "--no-stun",
            "--turn",
            "off",
        ],
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            state.lock().unwrap().request_seen
        }),
        "fake server did not receive foreground request"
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
        "held foreground request connection was not closed on signal"
    );
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn foreground_attach_not_found_reports_terminal_outcome_without_hanging() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_foreground_server(&rt, &env, "default", FgMode::AttachNotFound);
    let session = ChildSession::spawn(
        &env,
        &[
            "--json",
            "connect",
            "foo",
            "-p",
            "18080",
            "--no-stun",
            "--turn",
            "off",
        ],
    );
    let (status, stdout, stderr) = session.finish(Duration::from_secs(5));
    assert_eq!(status.code(), Some(9), "stderr: {stderr}");
    assert!(stdout.trim().is_empty(), "extra stdout: {stdout}");
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("DAEMON_FAILURE"));
    assert_eq!(errors[0]["exit_status"].as_i64(), Some(9));
    let message = errors[0]["message"].as_str().unwrap();
    assert!(
        message.contains("c1") && message.contains("before attach"),
        "message: {message}"
    );
    assert!(
        state.lock().unwrap().attach_seen,
        "fake server did not receive Attach"
    );
    server.abort();
    let _ = std::fs::remove_file(socket);
}

#[test]
fn foreground_pty_unlock_after_prompt_signal_exits_130_and_restores_echo() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_foreground_server(&rt, &env, "default", FgMode::StoreLockedHoldUnlock);
    let mut session = PtySession::spawn(
        &env,
        &[
            "--json",
            "connect",
            "foo",
            "-p",
            "18080",
            "--no-stun",
            "--turn",
            "off",
        ],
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
fn foreground_pty_attach_after_prompt_signal_exits_130_and_cleans_up() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_foreground_server(&rt, &env, "default", FgMode::StoreLockedHoldAttach);
    let mut session = PtySession::spawn(
        &env,
        &[
            "--json",
            "connect",
            "foo",
            "-p",
            "18080",
            "--no-stun",
            "--turn",
            "off",
        ],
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
            state.lock().unwrap().attach_seen
        }),
        "fake server did not receive held Attach after prompt"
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
        "held Attach connection was not closed on signal"
    );
    server.abort();
    let _ = std::fs::remove_file(socket);
}
