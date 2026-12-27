// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output as ProcessOutput};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use mxcat_core::ExitStatus;
use mxcat_runtime::{
    Daemon, DaemonConfig, DaemonError, DaemonExitReport, EngineCommand, EngineContext,
    EngineFuture, EngineHandler, IpcClient, IpcError, IpcRequest, IpcResponse, IpcResult,
    JobContext, JobEventSender, JobInfo, JobSpec, MemoryStateStore, PathEnv, ProfilePaths,
    ResponseFrame, StateStore, encode_frame, read_frame_bytes, wait_for_ready,
};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub fn mxcat_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mxcat")
}

/// Build a stdout handle whose peer read direction is already shut down.
///
/// `pipe()` without `O_CLOEXEC` can leak the read end into processes spawned by
/// sibling test threads if the test thread is preempted before closing it;
/// such a leaked reader keeps the pipe writable and hides `BrokenPipe`. A
/// socket pair whose peer is shut down for reading makes every write fail with
/// `EPIPE` through shared socket state, regardless of descriptor inheritance.
pub fn broken_stdout_stdio() -> std::process::Stdio {
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::Stdio;

    let (stdout, peer) = UnixStream::pair().expect("stdout socketpair");
    peer.shutdown(Shutdown::Read)
        .expect("shutdown stdout peer read direction");
    drop(peer);
    let stdout: OwnedFd = stdout.into();
    Stdio::from(stdout)
}

pub struct TestEnv {
    pub base: PathBuf,
    pub home: PathBuf,
    pub config_home: PathBuf,
    pub state_home: PathBuf,
    pub runtime_dir: PathBuf,
}

impl TestEnv {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("mxcat-t9b-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create base");
        set_mode(&base, 0o700);
        let home = base.join("home");
        let config_home = base.join("config");
        let state_home = base.join("state");
        let runtime_dir = base.join("runtime");
        for path in [&home, &config_home, &state_home, &runtime_dir] {
            fs::create_dir_all(path).expect("create env dir");
            set_mode(path, 0o700);
        }
        Self {
            base,
            home,
            config_home,
            state_home,
            runtime_dir,
        }
    }

    pub fn path_env(&self) -> PathEnv {
        PathEnv {
            home: Some(self.home.clone()),
            xdg_config_home: Some(self.config_home.clone()),
            xdg_state_home: Some(self.state_home.clone()),
            xdg_runtime_dir: Some(self.runtime_dir.clone()),
        }
    }

    pub fn paths(&self, profile: &str) -> ProfilePaths {
        self.path_env()
            .resolve(profile)
            .expect("resolve profile paths")
    }

    pub fn configure_command(&self, command: &mut Command) {
        command.env_clear();
        command.env("HOME", &self.home);
        command.env("XDG_CONFIG_HOME", &self.config_home);
        command.env("XDG_STATE_HOME", &self.state_home);
        command.env("XDG_RUNTIME_DIR", &self.runtime_dir);
    }

    pub fn run(&self, args: &[&str]) -> ProcessOutput {
        let mut command = Command::new(mxcat_bin());
        self.configure_command(&mut command);
        command.args(args).output().expect("run mxcat")
    }

    pub fn run_with_env(&self, args: &[&str], extra: &[(&str, &str)]) -> ProcessOutput {
        let mut command = Command::new(mxcat_bin());
        self.configure_command(&mut command);
        for (key, value) in extra {
            command.env(key, value);
        }
        command.args(args).output().expect("run mxcat")
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

pub fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set permissions");
}

pub fn output_text(output: &ProcessOutput) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

pub fn json_lines(text: &str) -> Vec<serde_json::Value> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|err| panic!("invalid JSON line {line:?}: {err}"))
        })
        .collect()
}

pub fn wait_for_socket(paths: &ProfilePaths, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if std::os::unix::net::UnixStream::connect(&paths.socket_path).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// Readiness budget for a freshly spawned all-features debug daemon binary.
///
/// Loading the large debug executable and starting the daemon under parallel
/// integration-test load can exceed a few seconds on slow CI runners. This
/// matches the readiness budget used by the runtime daemon tests.
pub const DAEMON_READY_TIMEOUT: Duration = Duration::from_secs(15);

fn drain_child_pipe<R: std::io::Read>(pipe: Option<R>) -> String {
    let Some(mut pipe) = pipe else {
        return String::new();
    };
    let mut bytes = Vec::new();
    let _ = pipe.read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Wait until a spawned daemon child accepts IPC connections.
///
/// Socket readiness is polled together with child liveness: an early daemon
/// exit fails immediately with its exit status and captured output, while a
/// timeout kills and reaps the child and reports process, path and connect
/// diagnostics instead of a bare readiness timeout.
pub fn wait_for_daemon_child(
    child: &mut std::process::Child,
    paths: &ProfilePaths,
    timeout: Duration,
) -> Result<(), String> {
    let started = Instant::now();
    let deadline = started + timeout;
    let mut last_connect_error = String::from("none");
    loop {
        if let Some(status) = child.try_wait().expect("poll daemon child") {
            let stdout = drain_child_pipe(child.stdout.take());
            let stderr = drain_child_pipe(child.stderr.take());
            return Err(format!(
                "daemon exited before socket readiness after {:?}: status={status}; socket_exists={}; lock_exists={}; last_connect_error={last_connect_error}; stdout={stdout:?}; stderr={stderr:?}",
                started.elapsed(),
                paths.socket_path.exists(),
                paths.lock_path.exists(),
            ));
        }
        match std::os::unix::net::UnixStream::connect(&paths.socket_path) {
            Ok(_) => return Ok(()),
            Err(error) => last_connect_error = error.to_string(),
        }
        if Instant::now() >= deadline {
            let elapsed = started.elapsed();
            let socket_exists = paths.socket_path.exists();
            let lock_exists = paths.lock_path.exists();
            let _ = child.kill();
            let status = child.wait().ok();
            let stdout = drain_child_pipe(child.stdout.take());
            let stderr = drain_child_pipe(child.stderr.take());
            return Err(format!(
                "daemon socket not ready after {elapsed:?} (timeout {timeout:?}): status={status:?}; socket_exists={socket_exists}; lock_exists={lock_exists}; last_connect_error={last_connect_error}; stdout={stdout:?}; stderr={stderr:?}"
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub fn send_signal(pid: u32, signal: &str) {
    let status = Command::new("kill")
        .arg(format!("-{signal}"))
        .arg(pid.to_string())
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -{signal} {pid} failed");
}

pub fn pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

pub fn wait_until<F: Fn() -> bool>(timeout: Duration, condition: F) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    condition()
}

pub struct MockEngine {
    login_calls: Arc<AtomicUsize>,
    trust_calls: Arc<AtomicUsize>,
}

fn ipc_error(code: &str, message: &str, status: ExitStatus, recovery: &str) -> IpcError {
    let mut error = IpcError::new(code, message, status, false);
    error.recovery = Some(recovery.to_owned());
    error
}

impl EngineHandler for MockEngine {
    fn restore<'a>(
        &'a self,
        _state: mxcat_runtime::RestoredState,
    ) -> EngineFuture<'a, Result<(), IpcError>> {
        Box::pin(async { Ok(()) })
    }

    fn handle_command<'a>(
        &'a self,
        _ctx: &'a EngineContext,
        command: EngineCommand,
    ) -> EngineFuture<'a, Result<IpcResult, IpcError>> {
        Box::pin(async move {
            match command {
                EngineCommand::Login {
                    user,
                    homeserver,
                    passphrase: _,
                    strict_isolation: _,
                    device_name: _,
                } => {
                    self.login_calls.fetch_add(1, Ordering::SeqCst);
                    if user == "@fail:example.org" {
                        return Err(ipc_error(
                            "MATRIX_BACKEND_UNAVAILABLE",
                            "live Matrix backend is unavailable",
                            ExitStatus::NegotiationOrNetwork,
                            "Attach a live Matrix session and retry.",
                        ));
                    }
                    Ok(IpcResult::LoginStarted {
                        scope_warning: Some(mxcat_runtime::SCOPE_WARNING.to_owned()),
                        user,
                        homeserver,
                        state: "device_code_pending".into(),
                        method: None,
                        login_id: None,
                        verification_uri: None,
                        verification_uri_complete: None,
                        user_code: None,
                        interval_ms: None,
                        expires_at_ms: None,
                    })
                }
                EngineCommand::Devices => Ok(IpcResult::Devices {
                    devices: vec![
                        mxcat_runtime::DeviceInfo {
                            device_id: "WORK_ID".into(),
                            label: Some("mxcat@work".into()),
                            verified: true,
                            approved: true,
                            fingerprint: Some("ABCD 1234".into()),
                        },
                        mxcat_runtime::DeviceInfo {
                            device_id: "HOME_ID".into(),
                            label: None,
                            verified: false,
                            approved: false,
                            fingerprint: None,
                        },
                    ],
                }),
                EngineCommand::Trust { device } => {
                    self.trust_calls.fetch_add(1, Ordering::SeqCst);
                    if device == "UNVERIFIED" {
                        return Err(ipc_error(
                            "TRUST_REQUIRED",
                            "device key is not Matrix-verified",
                            ExitStatus::LoginOrTrustRequired,
                            "Verify the peer and retry `mxcat trust --device ID`.",
                        ));
                    }
                    if device == "OWN_ID" {
                        return Err(ipc_error(
                            "INVALID_REQUEST",
                            "cannot trust the current device itself",
                            ExitStatus::InvalidInput,
                            "Correct the request and retry.",
                        ));
                    }
                    Ok(IpcResult::Trusted { device })
                }
                EngineCommand::Revoke { device } => {
                    if device == "UNKNOWN" {
                        return Err(ipc_error(
                            "NOT_FOUND",
                            "device is not approved",
                            ExitStatus::InvalidInput,
                            "Check the device ID and retry.",
                        ));
                    }
                    Ok(IpcResult::Revoked { device })
                }
                EngineCommand::Discover { name, .. } => match name.as_deref() {
                    Some("offline") => Err(ipc_error(
                        "NO_RESPONSE",
                        "no live response arrived",
                        ExitStatus::NoResponse,
                        "Check that the peer is online, trusted and reachable.",
                    )),
                    Some("dup") => Ok(IpcResult::Discovered {
                        services: vec![
                            mxcat_runtime::DiscoveryOffer {
                                service: "foo".into(),
                                device: "WORK_ID".into(),
                                principal_kind: None,
                                principal_fingerprint: None,
                                port: 4096,
                                mode: "exclusive".into(),
                                availability: "available".into(),
                            },
                            mxcat_runtime::DiscoveryOffer {
                                service: "foo".into(),
                                device: "HOME_ID".into(),
                                principal_kind: None,
                                principal_fingerprint: None,
                                port: 4096,
                                mode: "exclusive".into(),
                                availability: "ambiguous".into(),
                            },
                        ],
                    }),
                    Some("foo") => Ok(IpcResult::Discovered {
                        services: vec![mxcat_runtime::DiscoveryOffer {
                            service: "foo".into(),
                            device: "WORK_ID".into(),
                                principal_kind: None,
                                principal_fingerprint: None,
                            port: 4096,
                            mode: "exclusive".into(),
                            availability: "available".into(),
                        }],
                    }),
                    Some(_) => Ok(IpcResult::Discovered {
                        services: Vec::new(),
                    }),
                    None => Ok(IpcResult::Discovered {
                        services: vec![
                            mxcat_runtime::DiscoveryOffer {
                                service: "foo".into(),
                                device: "WORK_ID".into(),
                                principal_kind: None,
                                principal_fingerprint: None,
                                port: 4096,
                                mode: "exclusive".into(),
                                availability: "available".into(),
                            },
                            mxcat_runtime::DiscoveryOffer {
                                service: "bar".into(),
                                device: "HOME_ID".into(),
                                principal_kind: None,
                                principal_fingerprint: None,
                                port: 8888,
                                mode: "multi".into(),
                                availability: "busy".into(),
                            },
                        ],
                    }),
                },
                EngineCommand::Logout => Ok(IpcResult::LoggedOut {
                    remote_invalidation_incomplete: true,
                }),
                EngineCommand::Doctor { network, .. } => Ok(IpcResult::Doctor {
                    checks: vec![
                        mxcat_runtime::DoctorCheck {
                            name: "profile".into(),
                            ok: true,
                            detail: "valid profile name".into(),
                        },
                        mxcat_runtime::DoctorCheck {
                            name: "state_directory".into(),
                            ok: true,
                            detail: "private state directory present".into(),
                        },
                        mxcat_runtime::DoctorCheck {
                            name: "account".into(),
                            ok: true,
                            detail: "@you:example.org device DEV-NEW at https://matrix.example.org".into(),
                        },
                        mxcat_runtime::DoctorCheck {
                            name: "privacy_mode".into(),
                            ok: true,
                            detail: "filtered_sync_only; plaintext_room_fallback_disabled=true; server_enforced_isolation=false; dedicated_account_recommended=true".into(),
                        },
                        mxcat_runtime::DoctorCheck {
                            name: "isolation_mode".into(),
                            ok: true,
                            detail: "standard; strict_isolation=unsupported_refused; dedicated_account_recommended=true".into(),
                        },
                        mxcat_runtime::DoctorCheck {
                            name: "token_mode".into(),
                            ok: true,
                            detail: "broad_oauth_client_scope (urn:matrix:client:api:*); narrowed_server_grant=false; scope_warning=disclosed_before_login_and_trust".into(),
                        },
                        mxcat_runtime::DoctorCheck {
                            name: "network".into(),
                            ok: true,
                            detail: if network {
                                "network probe completed".into()
                            } else {
                                "skipped (offline doctor)".into()
                            },
                        },
                    ],
                    effective_account: Some("@you:example.org".into()),
                    privacy_mode: Some("filtered_sync_only".into()),
                    isolation_mode: Some("standard".into()),
                    token_mode: Some("broad_oauth_client_scope".into()),
                }),
                EngineCommand::ApproverAdd { device } => {
                    if device == "UNTRUSTED" {
                        return Err(ipc_error(
                            "TRUST_REQUIRED",
                            "approver device is not trusted",
                            ExitStatus::LoginOrTrustRequired,
                            "Trust the device before adding it as approver.",
                        ));
                    }
                    Ok(IpcResult::ApproverAdded { device })
                }
                EngineCommand::ApproverList => Ok(IpcResult::ApproverList {
                    approvers: vec!["ADMIN1".into()],
                }),
                EngineCommand::ApproverRemove { device } => {
                    Ok(IpcResult::ApproverRemoved { device })
                }
                EngineCommand::RequestAccess { device } => Ok(IpcResult::AccessRequested {
                    request: "req-123".into(),
                    device,
                }),
                EngineCommand::Approvals => Ok(IpcResult::Approvals {
                    requests: vec![mxcat_runtime::ApprovalRequestInfo {
                        request: "req-123".into(),
                        account: Some("@you:example.org".into()),
                        device_label: Some("mxcat@home".into()),
                        device: "NEW_ID".into(),
                        fingerprint: Some("EFGH 5678".into()),
                        expires_in_ms: Some(60_000),
                        confirmation_phrase: None,
                    }],
                }),
                EngineCommand::Approve { request } => {
                    if request == "bad" {
                        return Err(ipc_error(
                            "AUTHORIZATION_DENIED",
                            "requesting device failed authorization checks",
                            ExitStatus::AuthorizationDenied,
                            "Verify the requesting device and retry.",
                        ));
                    }
                    Ok(IpcResult::Approved { request })
                }
                EngineCommand::Deny { request } => Ok(IpcResult::Denied { request }),
                EngineCommand::Verify { device } => Ok(IpcResult::VerifyWaiting {
                    device,
                    state: "requested".into(),
                }),
                EngineCommand::VerifyPoll { device, .. } => {
                    Ok(IpcResult::VerifyCompleted { device })
                }
                EngineCommand::VerifyRespond { device, .. } => Ok(IpcResult::VerifyWaiting {
                    device,
                    state: "confirmed".into(),
                }),
                EngineCommand::VerifyCancel { device } => Ok(IpcResult::VerifyCancelled { device }),
                EngineCommand::LoginPoll { login_id } => Ok(IpcResult::LoginPending {
                    login_id,
                    user: "@you:example.org".into(),
                    state: "device_code_pending".into(),
                    next_poll_at_ms: 0,
                    interval_ms: 1000,
                    expires_at_ms: 10_000,
                }),
                EngineCommand::LoginCancel { login_id } => {
                    Ok(IpcResult::LoginCancelled { login_id })
                }
                EngineCommand::Unlock { .. } => Ok(IpcResult::Unlocked {
                    user: None,
                    device: None,
                    homeserver: None,
                }),
                _ => Err(ipc_error(
                    "INVALID_REQUEST",
                    "mock engine does not implement this command",
                    ExitStatus::InvalidInput,
                    "Correct the request and retry.",
                )),
            }
        })
    }

    fn start_job<'a>(
        &'a self,
        _ctx: &'a EngineContext,
        job: JobContext,
        spec: JobSpec,
        cancel: CancellationToken,
        events: JobEventSender,
    ) -> EngineFuture<'a, Result<(), IpcError>> {
        Box::pin(async move {
            match spec {
                JobSpec::Listen(_) => {
                    events.state("starting");
                    events.ready(None, None, None);
                    events.state("listening");
                    cancel.cancelled().await;
                    Ok(())
                }
                JobSpec::Connect(request) => {
                    if job.name == "busy" {
                        return Err(ipc_error(
                            "BUSY",
                            "exclusive listener is busy",
                            ExitStatus::Busy,
                            "Wait with `--wait DURATION` or use `--multi`.",
                        ));
                    }
                    if job.name == "addr-in-use" {
                        return Err(ipc_error(
                            "ADDRESS_IN_USE",
                            "local bind address is already in use",
                            ExitStatus::LocalSocket,
                            "Choose another local port with `-p PORT`.",
                        ));
                    }
                    events.state("discovering");
                    if job.name == "no-ready" {
                        cancel.cancelled().await;
                        return Ok(());
                    }
                    let local = if job.name == "lan" {
                        "192.168.50.10:8080".to_owned()
                    } else if let Some(bind) = request.bind {
                        bind
                    } else {
                        format!("127.0.0.1:{}", request.port.unwrap_or(8080))
                    };
                    if job.name == "lan" {
                        let warning = format!(
                            "LAN sharing warning: this connector socket is reachable from other devices on the local network. Those devices share this workstation's authorized mxcat session and are not individually authenticated by mxcat; rely on source filtering, host firewall rules, application authentication and application TLS. Effective bind: {local}."
                        );
                        let ack = events.lan_warning(&local, &warning).map_err(|detail| {
                            ipc_error(
                                "INVALID_REQUEST",
                                &detail,
                                ExitStatus::InvalidInput,
                                "Correct the local bind configuration and retry.",
                            )
                        })?;
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => return Ok(()),
                            result = ack => {
                                if result.is_err() {
                                    return Err(ipc_error(
                                        "INVALID_REQUEST",
                                        "LAN-sharing warning was not acknowledged",
                                        ExitStatus::InvalidInput,
                                        "Retry the connector job from a local client.",
                                    ));
                                }
                            }
                        }
                    }
                    events.ready(Some(local), Some("WORK_ID".into()), Some("direct".into()));
                    events.state("active");
                    events.stats(1, 10, 20);
                    cancel.cancelled().await;
                    Ok(())
                }
                JobSpec::ListenTotp { .. } | JobSpec::ConnectTotp { .. } => Err(ipc_error(
                    "INVALID_REQUEST",
                    "mock engine does not implement TOTP jobs",
                    ExitStatus::InvalidInput,
                    "Correct the request and retry.",
                )),
            }
        })
    }

    fn shutdown<'a>(&'a self) -> EngineFuture<'a, ()> {
        Box::pin(async {})
    }
}

pub struct MockDaemon {
    pub paths: ProfilePaths,
    pub cancel: CancellationToken,
    pub login_calls: Arc<AtomicUsize>,
    pub trust_calls: Arc<AtomicUsize>,
    handle: JoinHandle<Result<DaemonExitReport, DaemonError>>,
}

impl MockDaemon {
    pub fn finish(self, rt: &tokio::runtime::Runtime) -> DaemonExitReport {
        self.cancel.cancel();
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(3), self.handle)
                .await
                .expect("mock daemon shutdown timed out")
                .expect("mock daemon join")
        })
        .expect("mock daemon run")
    }
}

pub fn start_mock_daemon(rt: &tokio::runtime::Runtime, env: &TestEnv, profile: &str) -> MockDaemon {
    let paths = env.paths(profile);
    let config = DaemonConfig::new(paths.clone()).expect("daemon config");
    let login_calls = Arc::new(AtomicUsize::new(0));
    let trust_calls = Arc::new(AtomicUsize::new(0));
    let engine: Arc<dyn EngineHandler> = Arc::new(MockEngine {
        login_calls: login_calls.clone(),
        trust_calls: trust_calls.clone(),
    });
    let store: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new());
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let handle = rt.spawn(Daemon::new(config, engine, store).run_until(token));
    rt.block_on(async { wait_for_ready(&paths, Duration::from_secs(3)).await })
        .expect("mock daemon ready");
    MockDaemon {
        paths,
        cancel,
        login_calls,
        trust_calls,
        handle,
    }
}

pub fn spawn_ambiguous_stop_server(
    rt: &tokio::runtime::Runtime,
    env: &TestEnv,
    profile: &str,
) -> (PathBuf, JoinHandle<()>) {
    let paths = env.paths(profile);
    paths.prepare_runtime().expect("prepare runtime");
    let socket_path = paths.socket_path.clone();
    let _ = fs::remove_file(&socket_path);
    let listener = rt
        .block_on(async { tokio::net::UnixListener::bind(&socket_path) })
        .expect("bind fake ipc socket");
    set_mode(&socket_path, 0o600);
    let task = rt.spawn(async move {
        use tokio::io::AsyncWriteExt;
        if let Ok((mut stream, _)) = listener.accept().await
            && let Ok(body) = read_frame_bytes(&mut stream).await
            && let Ok(frame) = mxcat_runtime::decode_client_request_frame(&body)
        {
            let response = ResponseFrame {
                protocol: 1,
                id: frame.id,
                response: IpcResponse::Error {
                    error: IpcError::ambiguous_job("foo", &["c2".to_owned(), "l1".to_owned()]),
                },
            };
            if let Ok(bytes) = encode_frame(&response) {
                let _ = stream.write_all(&bytes).await;
                let _ = stream.flush().await;
            }
        }
    });
    (socket_path, task)
}

pub fn run_in_pty(
    env: &TestEnv,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> (Option<i32>, String) {
    use std::fs::File;
    use std::io::Read;
    use std::process::Stdio;

    let pty = nix::pty::openpty(None, None).expect("openpty");
    let master = pty.master;
    let slave_file = File::from(pty.slave);
    let slave_in = slave_file.try_clone().expect("clone pty slave");
    let slave_out = slave_file.try_clone().expect("clone pty slave");
    let slave_err = slave_file.try_clone().expect("clone pty slave");
    drop(slave_file);

    let mut command = Command::new(mxcat_bin());
    env.configure_command(&mut command);
    for (key, value) in extra_env {
        command.env(key, value);
    }
    command
        .args(args)
        .stdin(Stdio::from(slave_in))
        .stdout(Stdio::from(slave_out))
        .stderr(Stdio::from(slave_err));
    let mut child = command.spawn().expect("spawn mxcat in pty");
    drop(command);

    let mut master_file = File::from(master);
    let reader = std::thread::spawn(move || {
        let mut collected = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match master_file.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => collected.extend_from_slice(&chunk[..count]),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        collected
    });
    let status = wait_child(&mut child, Duration::from_secs(10));
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let output = reader.join().unwrap_or_default();
    (
        status.and_then(|status| status.code()),
        String::from_utf8_lossy(&output).into_owned(),
    )
}

pub struct PtyResult {
    pub status: Option<i32>,
    pub echo_enabled_after: bool,
    pub termios_after: Option<nix::sys::termios::Termios>,
    pub output: String,
}

pub struct PtySession {
    pub child: std::process::Child,
    master: std::fs::File,
    slave_probe: Option<std::fs::File>,
    output: Arc<std::sync::Mutex<Vec<u8>>>,
    reader: Option<std::thread::JoinHandle<()>>,
    initial_termios: nix::sys::termios::Termios,
}

impl PtySession {
    pub fn spawn(env: &TestEnv, args: &[&str], extra_env: &[(&str, &str)]) -> Self {
        Self::spawn_inner(env, args, extra_env, None, false)
    }

    pub fn spawn_with_size(
        env: &TestEnv,
        args: &[&str],
        extra_env: &[(&str, &str)],
        cols: u16,
        rows: u16,
    ) -> Self {
        Self::spawn_inner(
            env,
            args,
            extra_env,
            Some(nix::pty::Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            }),
            false,
        )
    }

    pub fn spawn_without_icrnl(env: &TestEnv, args: &[&str], extra_env: &[(&str, &str)]) -> Self {
        Self::spawn_inner(env, args, extra_env, None, true)
    }

    fn spawn_inner(
        env: &TestEnv,
        args: &[&str],
        extra_env: &[(&str, &str)],
        winsize: Option<nix::pty::Winsize>,
        disable_icrnl: bool,
    ) -> Self {
        use std::os::fd::AsFd;
        use std::os::unix::process::CommandExt;
        use std::process::Stdio;

        let pty = match winsize {
            Some(winsize) => nix::pty::openpty(Some(&winsize), None).expect("openpty sized"),
            None => nix::pty::openpty(None, None).expect("openpty"),
        };
        let master = std::fs::File::from(pty.master);
        let slave_file = std::fs::File::from(pty.slave);
        let slave_probe = slave_file.try_clone().expect("clone pty slave probe");
        let slave_in = slave_file.try_clone().expect("clone pty slave in");
        let slave_out = slave_file.try_clone().expect("clone pty slave out");
        let slave_err = slave_file.try_clone().expect("clone pty slave err");
        drop(slave_file);
        let mut initial_termios =
            nix::sys::termios::tcgetattr(slave_probe.as_fd()).expect("tcgetattr pty slave");
        if disable_icrnl {
            initial_termios
                .input_flags
                .remove(nix::sys::termios::InputFlags::ICRNL);
            initial_termios
                .input_flags
                .insert(nix::sys::termios::InputFlags::IGNCR);
            nix::sys::termios::tcsetattr(
                slave_probe.as_fd(),
                nix::sys::termios::SetArg::TCSANOW,
                &initial_termios,
            )
            .expect("configure pty slave termios");
        }

        let mut command = Command::new(mxcat_bin());
        env.configure_command(&mut command);
        for (key, value) in extra_env {
            command.env(key, value);
        }
        command
            .args(args)
            .stdin(Stdio::from(slave_in))
            .stdout(Stdio::from(slave_out))
            .stderr(Stdio::from(slave_err));
        // SAFETY: setsid and TIOCSCTTY only affect the forked child before exec.
        unsafe {
            command.pre_exec(|| {
                nix::unistd::setsid().map_err(std::io::Error::from)?;
                if nix::libc::ioctl(0, nix::libc::TIOCSCTTY as _, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().expect("spawn mxcat in pty");

        let mut master_read = master.try_clone().expect("clone pty master for reader");
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let reader_output = output.clone();
        let reader = std::thread::spawn(move || {
            use std::io::Read;
            let mut buffer = [0u8; 4096];
            loop {
                match master_read.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => reader_output
                        .lock()
                        .unwrap()
                        .extend_from_slice(&buffer[..count]),
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });
        Self {
            child,
            master,
            slave_probe: Some(slave_probe),
            output,
            reader: Some(reader),
            initial_termios,
        }
    }

    pub fn write_input(&mut self, data: &str) {
        self.write_input_bytes(data.as_bytes());
    }

    pub fn write_input_bytes(&mut self, data: &[u8]) {
        use std::io::Write;
        self.master.write_all(data).expect("write pty input");
        self.master.flush().expect("flush pty input");
    }

    pub fn termios(&self) -> nix::sys::termios::Termios {
        use std::os::fd::AsFd;
        let probe = self.slave_probe.as_ref().expect("slave probe present");
        nix::sys::termios::tcgetattr(probe.as_fd()).expect("tcgetattr pty slave")
    }

    pub fn initial_termios(&self) -> nix::sys::termios::Termios {
        self.initial_termios.clone()
    }

    pub fn echo_enabled(&self) -> bool {
        self.termios()
            .local_flags
            .contains(nix::sys::termios::LocalFlags::ECHO)
    }

    pub fn wait_echo(&self, enabled: bool, timeout: Duration) -> bool {
        wait_until(timeout, || self.echo_enabled() == enabled)
    }

    pub fn send_signal(&self, signal: &str) {
        send_signal(self.child.id(), signal);
    }

    pub fn output_text(&self) -> String {
        String::from_utf8_lossy(&self.output.lock().unwrap()).into_owned()
    }

    pub fn wait_exit(&mut self, timeout: Duration) -> Option<Option<i32>> {
        wait_child(&mut self.child, timeout).map(|status| status.code())
    }

    pub fn read_pending_input(&self, quiet: Duration) -> Vec<u8> {
        use std::io::Read;
        use std::os::fd::AsFd;

        let Some(probe) = self.slave_probe.as_ref() else {
            return Vec::new();
        };
        let mut collected = Vec::new();
        let mut deadline = Instant::now() + quiet;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let slice = remaining.as_millis().clamp(1, 50) as u16;
            let mut fds = [nix::poll::PollFd::new(
                probe.as_fd(),
                nix::poll::PollFlags::POLLIN,
            )];
            let ready =
                nix::poll::poll(&mut fds, nix::poll::PollTimeout::from(slice)).unwrap_or_default();
            if ready > 0 {
                let mut buffer = [0u8; 64];
                let mut reader = probe;
                match reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => {
                        collected.extend_from_slice(&buffer[..count]);
                        deadline = Instant::now() + quiet;
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::Interrupted
                            || error.kind() == std::io::ErrorKind::WouldBlock =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            } else if !collected.is_empty() {
                break;
            }
        }
        collected
    }

    pub fn finish(mut self, timeout: Duration) -> PtyResult {
        let status = wait_child(&mut self.child, timeout);
        if status.is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let termios_after = self.slave_probe.as_ref().map(|probe| {
            use std::os::fd::AsFd;
            nix::sys::termios::tcgetattr(probe.as_fd()).expect("tcgetattr pty slave")
        });
        let echo_enabled_after = termios_after.as_ref().is_some_and(|termios| {
            termios
                .local_flags
                .contains(nix::sys::termios::LocalFlags::ECHO)
        });
        drop(self.slave_probe.take());
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let output = self.output_text();
        PtyResult {
            status: status.and_then(|status| status.code()),
            echo_enabled_after,
            termios_after,
            output,
        }
    }
}

pub struct PidGuard {
    pub pid: u32,
    armed: bool,
}

impl PidGuard {
    pub fn new(pid: u32) -> Self {
        Self { pid, armed: true }
    }

    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PidGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = Command::new("kill")
                .arg("-KILL")
                .arg(self.pid.to_string())
                .status();
        }
    }
}

pub fn pid_running(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => {
            let state = stat
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().next());
            state != Some("Z")
        }
        Err(_) => false,
    }
}

pub fn wait_child(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => return Some(status),
            None if Instant::now() >= deadline => return None,
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

pub struct ChildSession {
    pub child: std::process::Child,
    pub lines: std::sync::mpsc::Receiver<String>,
    stdout_reader: Option<std::thread::JoinHandle<()>>,
    stderr_pipe: Option<std::process::ChildStderr>,
    reaped: bool,
}

impl ChildSession {
    pub fn spawn(env: &TestEnv, args: &[&str]) -> Self {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;
        let mut command = Command::new(mxcat_bin());
        env.configure_command(&mut command);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn mxcat");
        let stdout = child.stdout.take().expect("stdout pipe");
        let stderr = child.stderr.take().expect("stderr pipe");
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else {
                    break;
                };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            lines: rx,
            stdout_reader: Some(reader),
            stderr_pipe: Some(stderr),
            reaped: false,
        }
    }

    pub fn wait_line(&self, timeout: Duration) -> String {
        self.lines.recv_timeout(timeout).unwrap_or_else(|error| {
            panic!("timed out waiting for child output line after {timeout:?}: {error}")
        })
    }

    pub fn wait_output_line<F>(&self, timeout: Duration, predicate: F) -> String
    where
        F: Fn(&str) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for matching output line"
            );
            let line = self.lines.recv_timeout(remaining).expect("read line");
            if predicate(&line) {
                return line;
            }
        }
    }

    pub fn finish(mut self, timeout: Duration) -> (std::process::ExitStatus, String, String) {
        use std::io::Read;
        let status = match wait_child(&mut self.child, timeout) {
            Some(status) => status,
            None => {
                let _ = self.child.kill();
                let wait_result = self.child.wait();
                self.reaped = true;
                let mut stderr_text = String::new();
                if let Some(mut stderr) = self.stderr_pipe.take() {
                    let _ = stderr.read_to_string(&mut stderr_text);
                }
                if let Some(reader) = self.stdout_reader.take() {
                    let _ = reader.join();
                }
                let mut stdout_lines = Vec::new();
                while let Ok(line) = self.lines.try_recv() {
                    stdout_lines.push(line);
                }
                panic!(
                    "child did not exit within {timeout:?}; killed and reaped (wait={wait_result:?}); stdout: {}; stderr: {stderr_text}",
                    stdout_lines.join("\n")
                );
            }
        };
        self.reaped = true;
        let mut stderr_text = String::new();
        if let Some(mut stderr) = self.stderr_pipe.take() {
            let _ = stderr.read_to_string(&mut stderr_text);
        }
        if let Some(reader) = self.stdout_reader.take() {
            let _ = reader.join();
        }
        let mut stdout_lines = Vec::new();
        while let Ok(line) = self.lines.try_recv() {
            stdout_lines.push(line);
        }
        let stdout_text = if stdout_lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", stdout_lines.join("\n"))
        };
        (status, stdout_text, stderr_text)
    }
}

impl Drop for ChildSession {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.reaped = true;
        }
        drop(self.stderr_pipe.take());
        if let Some(reader) = self.stdout_reader.take() {
            let _ = reader.join();
        }
    }
}

pub fn daemon_pid(rt: &tokio::runtime::Runtime, paths: &ProfilePaths) -> u32 {
    rt.block_on(async {
        let mut client = IpcClient::connect(&paths.socket_path)
            .await
            .expect("connect daemon");
        match client.call(IpcRequest::Daemon).await.expect("daemon info") {
            IpcResult::DaemonInfo { pid, .. } => pid,
            other => panic!("expected DaemonInfo, got {other:?}"),
        }
    })
}

pub fn status_jobs(rt: &tokio::runtime::Runtime, paths: &ProfilePaths) -> Vec<JobInfo> {
    rt.block_on(async {
        let mut client = IpcClient::connect(&paths.socket_path)
            .await
            .expect("connect daemon");
        match client
            .call(IpcRequest::Status { job: None })
            .await
            .expect("status")
        {
            IpcResult::Status { jobs } => jobs,
            other => panic!("expected Status, got {other:?}"),
        }
    })
}
