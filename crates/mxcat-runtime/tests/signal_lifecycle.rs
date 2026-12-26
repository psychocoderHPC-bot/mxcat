// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod common;

use std::io;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{FastKeyProvider, TestEnv};
use mxcat_runtime::{
    Daemon, DaemonConfig, EngineCommand, EngineContext, EngineFuture, EngineHandler, IpcError,
    IpcRequest, IpcResult, JobContext, JobEventSender, JobSpec, PathEnv, ProfileStateStore,
};
use tokio_util::sync::CancellationToken;

const CHILD_ENV: &str = "MXCAT_SIGNAL_LIFECYCLE_CHILD";
const PROFILE_ENV: &str = "MXCAT_SIGNAL_LIFECYCLE_PROFILE";
const MARKER_ENV: &str = "MXCAT_SIGNAL_LIFECYCLE_MARKER";
const TEST_NAME: &str = "repeated_signals_force_exit_blocked_daemon_shutdown";

struct PendingShutdownEngine {
    marker: PathBuf,
}

impl EngineHandler for PendingShutdownEngine {
    fn handle_command<'a>(
        &'a self,
        _ctx: &'a EngineContext,
        _command: EngineCommand,
    ) -> EngineFuture<'a, Result<IpcResult, IpcError>> {
        Box::pin(async { Err(IpcError::invalid_request("unused")) })
    }

    fn start_job<'a>(
        &'a self,
        _ctx: &'a EngineContext,
        _job: JobContext,
        _spec: JobSpec,
        _cancel: CancellationToken,
        _events: JobEventSender,
    ) -> EngineFuture<'a, Result<(), IpcError>> {
        Box::pin(async { Ok(()) })
    }

    fn shutdown<'a>(&'a self) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let _ = std::fs::write(&self.marker, b"entered");
            std::future::pending::<()>().await;
        })
    }
}

async fn run_signal_child() {
    let profile = std::env::var(PROFILE_ENV).expect("child profile");
    let marker = PathBuf::from(std::env::var_os(MARKER_ENV).expect("child marker"));
    let paths = PathEnv::from_process_env()
        .resolve(&profile)
        .expect("resolve child paths");
    let store =
        ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).expect("open child store");
    let engine: Arc<dyn EngineHandler> = Arc::new(PendingShutdownEngine { marker });
    let mut config = DaemonConfig::new(paths).expect("child daemon config");
    config.install_signal_handlers = true;
    config.shutdown_timeout = Duration::from_secs(30);
    let daemon = Daemon::new(config, engine, Arc::new(store));
    let result = daemon.run().await;
    panic!("child daemon exited before forced signal exit: {result:?}");
}

struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    fn wait_timeout(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {}
                Err(error) => panic!("waiting for signal child failed: {error}"),
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        match self.child.try_wait() {
            Ok(Some(_)) | Err(_) => {}
            Ok(None) => {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }
}

fn wait_until(timeout: Duration, mut predicate: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if predicate() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn send_signal(pid: u32, signal: &str) {
    let status = Command::new("kill")
        .arg(format!("-{signal}"))
        .arg(pid.to_string())
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -{signal} {pid} failed");
}

fn assert_force_exit(env: &TestEnv, profile: &str, first: &str, second: &str, expected: i32) {
    let paths = env.paths(profile);
    let marker = env.base.join(format!("shutdown-{profile}.marker"));
    let mut command = Command::new(std::env::current_exe().expect("test executable"));
    command
        .arg(TEST_NAME)
        .arg("--exact")
        .arg("--nocapture")
        .arg("--test-threads=1")
        .env(CHILD_ENV, "1")
        .env(PROFILE_ENV, profile)
        .env(MARKER_ENV, &marker)
        .env("HOME", env.env.home.as_ref().expect("home"))
        .env(
            "XDG_CONFIG_HOME",
            env.env.xdg_config_home.as_ref().expect("config home"),
        )
        .env(
            "XDG_STATE_HOME",
            env.env.xdg_state_home.as_ref().expect("state home"),
        )
        .env(
            "XDG_RUNTIME_DIR",
            env.env.xdg_runtime_dir.as_ref().expect("runtime dir"),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = command.spawn().expect("spawn signal child");
    let mut child = ChildGuard { child };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("parent runtime");
    let client = runtime.block_on(async {
        let mut client = mxcat_runtime::wait_for_ready(&paths, Duration::from_secs(10))
            .await
            .expect("child daemon ready");
        let pong = client
            .call(IpcRequest::Ping)
            .await
            .expect("child daemon ping");
        assert!(matches!(pong, IpcResult::Pong { .. }));
        client
    });
    drop(client);
    drop(runtime);

    send_signal(child.pid(), first);
    assert!(
        wait_until(Duration::from_secs(5), || marker.exists()),
        "first {first} signal did not start graceful shutdown"
    );
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "child exited after first signal instead of waiting for graceful shutdown"
    );

    send_signal(child.pid(), second);
    let status = child
        .wait_timeout(Duration::from_secs(5))
        .unwrap_or_else(|| {
            panic!("child did not force-exit after second {second} signal during shutdown")
        });
    assert_eq!(
        status.code(),
        Some(expected),
        "expected forced exit status for {second}"
    );
}

#[test]
fn repeated_signals_force_exit_blocked_daemon_shutdown() {
    if std::env::var_os(CHILD_ENV).is_some() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("child runtime");
        runtime.block_on(run_signal_child());
        return;
    }

    let env = TestEnv::new();
    for (profile, first, second, expected) in [
        ("term-then-int", "TERM", "INT", 130),
        ("term-then-term", "TERM", "TERM", 143),
    ] {
        assert_force_exit(&env, profile, first, second, expected);
    }
}
