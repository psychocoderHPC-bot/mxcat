// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Accepted-listener cleanup against a fake foreground IPC server.

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use mxcat_runtime::{
    EventFrame, IpcError, IpcEvent, IpcRequest, IpcResponse, IpcResult, ResponseFrame,
    StopSelectorWire, encode_frame, read_frame_bytes,
};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    AttachFailure,
    AttachFailureUnacknowledged,
    ReadyListener,
}

#[derive(Default)]
struct ServerState {
    attach_seen: bool,
    stop_jobs: Vec<String>,
}

fn build_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime")
}

fn spawn_fake_listener_server(
    rt: &tokio::runtime::Runtime,
    env: &TestEnv,
    profile: &str,
    mode: Mode,
) -> (PathBuf, Arc<Mutex<ServerState>>, JoinHandle<()>) {
    let paths = env.paths(profile);
    paths.prepare_runtime().expect("prepare runtime");
    let socket_path = paths.socket_path.clone();
    let _ = fs::remove_file(&socket_path);
    let listener = rt
        .block_on(async { tokio::net::UnixListener::bind(&socket_path) })
        .expect("bind fake socket");
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).expect("socket mode");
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
                    let id = frame.id.clone();
                    let mut events = Vec::new();
                    let response = match frame.request {
                        IpcRequest::Listen { .. } | IpcRequest::ListenTotp { .. } => {
                            IpcResponse::Ok {
                                result: IpcResult::JobAccepted {
                                    job: "l1".into(),
                                    name: "foo".into(),
                                    role: "listener".into(),
                                },
                            }
                        }
                        IpcRequest::Connect { .. } | IpcRequest::ConnectTotp { .. } => {
                            IpcResponse::Ok {
                                result: IpcResult::JobAccepted {
                                    job: "c1".into(),
                                    name: "foo".into(),
                                    role: "connect".into(),
                                },
                            }
                        }
                        IpcRequest::Attach { job } => {
                            state.lock().unwrap().attach_seen = true;
                            match mode {
                                Mode::AttachFailure | Mode::AttachFailureUnacknowledged => {
                                    IpcResponse::Error {
                                        error: IpcError::ipc_failure("simulated attach failure"),
                                    }
                                }
                                Mode::ReadyListener => {
                                    events.push(EventFrame {
                                        protocol: 1,
                                        event: IpcEvent::Ready {
                                            job: job.clone(),
                                            name: "foo".into(),
                                            role: "listener".into(),
                                            local: Some("127.0.0.1:4096".into()),
                                            peer: None,
                                            path: None,
                                        },
                                    });
                                    IpcResponse::Ok {
                                        result: IpcResult::Attached { job },
                                    }
                                }
                            }
                        }
                        IpcRequest::Stop { selector } => {
                            let job = match selector {
                                StopSelectorWire::Job { job } => job,
                                StopSelectorWire::Name { name } => name,
                            };
                            state.lock().unwrap().stop_jobs.push(job.clone());
                            if mode == Mode::AttachFailureUnacknowledged {
                                tokio::time::sleep(Duration::from_secs(10)).await;
                                break;
                            }
                            IpcResponse::Ok {
                                result: IpcResult::Stopped { job },
                            }
                        }
                        other => IpcResponse::Error {
                            error: IpcError::invalid_request(format!(
                                "unexpected request {other:?}"
                            )),
                        },
                    };
                    let response = ResponseFrame {
                        protocol: 1,
                        id,
                        response,
                    };
                    let Ok(bytes) = encode_frame(&response) else {
                        break;
                    };
                    if stream.write_all(&bytes).await.is_err() {
                        break;
                    }
                    let mut write_failed = false;
                    for event in events {
                        let Ok(bytes) = encode_frame(&event) else {
                            write_failed = true;
                            break;
                        };
                        if stream.write_all(&bytes).await.is_err() || stream.flush().await.is_err()
                        {
                            write_failed = true;
                            break;
                        }
                    }
                    if write_failed || stream.flush().await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (socket_path, state, task)
}

fn listen_args() -> [&'static str; 8] {
    [
        "--json",
        "listen",
        "foo",
        "-p",
        "4096",
        "--no-stun",
        "--turn",
        "off",
    ]
}

#[test]
fn accepted_listener_stops_when_attach_fails() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_listener_server(&rt, &env, "default", Mode::AttachFailure);
    let output = env.run(&listen_args());
    assert_eq!(output.status.code(), Some(9));
    let (stdout, stderr) = output_text(&output);
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    assert_eq!(errors[0]["code"].as_str(), Some("IPC_FAILURE"));
    let message = errors[0]["message"].as_str().unwrap_or_default();
    assert!(message.contains("l1"), "message: {message}");
    assert!(
        message.contains("cleanup state stopped"),
        "message: {message}"
    );
    let recovery = errors[0]["recovery"].as_str().unwrap_or_default();
    assert!(recovery.contains("l1"), "recovery: {recovery}");
    assert!(
        wait_until(Duration::from_secs(2), || {
            state
                .lock()
                .unwrap()
                .stop_jobs
                .iter()
                .any(|job| job == "l1")
        }),
        "CLI did not send bounded Stop for the accepted listener"
    );
    assert!(state.lock().unwrap().attach_seen);
    server.abort();
    let _ = fs::remove_file(socket);
}

#[test]
fn accepted_listener_failure_reports_unacknowledged_cleanup_guidance() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_listener_server(&rt, &env, "default", Mode::AttachFailureUnacknowledged);
    let started = Instant::now();
    let output = env.run(&listen_args());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "bounded Stop cleanup exceeded its timeout"
    );
    assert_eq!(output.status.code(), Some(9));
    let (stdout, stderr) = output_text(&output);
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    let message = errors[0]["message"].as_str().unwrap_or_default();
    assert!(message.contains("l1"), "message: {message}");
    assert!(
        message.contains("cleanup state unacknowledged"),
        "message: {message}"
    );
    let recovery = errors[0]["recovery"].as_str().unwrap_or_default();
    assert!(
        recovery.contains("mxcat stop --job l1"),
        "recovery: {recovery}"
    );
    assert!(
        wait_until(Duration::from_secs(2), || {
            state
                .lock()
                .unwrap()
                .stop_jobs
                .iter()
                .any(|job| job == "l1")
        }),
        "CLI did not attempt bounded Stop for the accepted listener"
    );
    server.abort();
    let _ = fs::remove_file(socket);
}

#[test]
fn broken_pipe_on_ready_stops_accepted_listener() {
    let env = TestEnv::new();
    let rt = build_rt();
    let (socket, state, server) =
        spawn_fake_listener_server(&rt, &env, "default", Mode::ReadyListener);
    let mut command = Command::new(mxcat_bin());
    env.configure_command(&mut command);
    let output = command
        .args(listen_args())
        .stdin(Stdio::null())
        .stdout(broken_stdout_stdio())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mxcat")
        .wait_with_output()
        .expect("wait mxcat");
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    let errors = json_lines(&stderr);
    assert_eq!(errors.len(), 1, "stderr: {stderr}");
    let message = errors[0]["message"].as_str().unwrap_or_default();
    assert!(message.contains("l1"), "message: {message}");
    assert!(
        message.contains("cleanup state stopped"),
        "message: {message}"
    );
    assert!(
        wait_until(Duration::from_secs(2), || {
            state
                .lock()
                .unwrap()
                .stop_jobs
                .iter()
                .any(|job| job == "l1")
        }),
        "CLI did not stop the accepted listener after Ready output failed"
    );
    server.abort();
    let _ = fs::remove_file(socket);
}
