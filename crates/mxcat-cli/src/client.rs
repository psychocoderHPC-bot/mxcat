// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! IPC client helpers for the `mxcat` binary.
//!
//! This module resolves per-profile XDG paths, connects to an existing
//! per-user daemon or auto-starts one from the current executable, and wraps
//! the ping/attach/detach requests used by foreground commands. It performs
//! no network activity and never reads or logs secret credentials.

use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use mxcat_core::ExitStatus;
use mxcat_runtime::{
    DaemonError, IpcClient, IpcError, IpcRequest, IpcResult, LogLevel, PathEnv, ProfilePaths,
    SecretKeyProvider, SecretText, StoreError, connect_or_start,
};

/// Default wait for an auto-started daemon to accept connections.
pub const DEFAULT_DAEMON_START_TIMEOUT: Duration = Duration::from_secs(5);

/// Options forwarded to an auto-started `mxcat daemon` child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonSpawnOptions {
    /// Effective profile name.
    pub profile: String,
    /// Explicitly selected configuration path, if any.
    pub config_path: Option<PathBuf>,
    /// Effective log level.
    pub log_level: Option<LogLevel>,
    /// Explicitly selected private log file, if any.
    pub log_file: Option<PathBuf>,
}

/// Fail-closed key provider used until an OS-protected keyring or passphrase
/// provisioning channel is wired into the CLI. Empty profiles still start and
/// operate; any encrypted credential record fails closed with a clear error.
#[derive(Debug, Default, Clone, Copy)]
pub struct FailClosedKeyProvider;

impl SecretKeyProvider for FailClosedKeyProvider {
    fn derive_keys(&self, _salt: &[u8; 16], _out: &mut [u8; 64]) -> Result<(), StoreError> {
        Err(StoreError::KeyProviderUnavailable(
            "no OS-protected store passphrase is configured for this daemon".into(),
        ))
    }
}

/// Resolve profile paths for the current process environment.
pub fn profile_paths(profile: &str) -> Result<ProfilePaths, IpcError> {
    PathEnv::from_process_env()
        .resolve(profile)
        .map_err(|error| store_error_to_ipc(&error))
}

/// Resolve profile paths with an explicit environment snapshot.
pub fn profile_paths_with_env(env: &PathEnv, profile: &str) -> Result<ProfilePaths, IpcError> {
    env.resolve(profile)
        .map_err(|error| store_error_to_ipc(&error))
}

/// Map a runtime store error to a stable IPC/CLI error with recovery text.
pub fn store_error_to_ipc(error: &StoreError) -> IpcError {
    let mut ipc = IpcError::from_store(error);
    ipc.recovery = Some(
        match error {
            StoreError::EnvironmentUnavailable(_) => {
                "Set HOME to an absolute directory and XDG_RUNTIME_DIR to a private 0700 directory owned by your user, then retry."
            }
            StoreError::Symlink
            | StoreError::UnsafePermissions
            | StoreError::UnsafeOwner
            | StoreError::NotDirectory
            | StoreError::NotRegularFile => {
                "Fix ownership and permissions on the mxcat profile directory: directories 0700, files 0600, no symlinks, then retry."
            }
            _ => "Run `mxcat doctor`, fix the profile storage, and retry.",
        }
        .to_owned(),
    );
    ipc
}

/// Map a daemon lifecycle error to an IPC error preserving exit categories.
pub fn daemon_error_to_ipc(error: DaemonError) -> IpcError {
    match error {
        DaemonError::Restore(ipc) => ipc,
        DaemonError::Store(error) => store_error_to_ipc(&error),
        DaemonError::AlreadyRunning => {
            let mut ipc = IpcError::new(
                "DAEMON_ALREADY_RUNNING",
                "daemon already running for this profile",
                ExitStatus::DaemonOrStorage,
                true,
            );
            ipc.recovery = Some(
                "Use the running daemon or select another profile with `--profile NAME`.".into(),
            );
            ipc
        }
        DaemonError::Socket(error) => {
            let mut ipc = IpcError::new(
                "DAEMON_FAILURE",
                format!("daemon socket error: {error}"),
                ExitStatus::DaemonOrStorage,
                true,
            );
            ipc.recovery = Some(
                "Fix the profile runtime directory ownership and permissions (0700, no symlinks), then retry."
                    .into(),
            );
            ipc
        }
        DaemonError::Io(message) => {
            let mut ipc =
                IpcError::new("DAEMON_FAILURE", message, ExitStatus::DaemonOrStorage, true);
            ipc.recovery = Some(
                "Start the daemon explicitly with `mxcat daemon` to inspect diagnostics, then retry."
                    .into(),
            );
            ipc
        }
    }
}

/// Build the auto-start command line for `mxcat daemon`.
///
/// The child inherits the current environment (including XDG paths and
/// profile-scoped `MXCAT_` settings). Explicit config, log level and log file
/// are forwarded so the daemon uses the same resolved invocation settings.
#[must_use]
pub fn build_daemon_command(executable: &Path, options: &DaemonSpawnOptions) -> Command {
    let mut command = Command::new(executable);
    command.arg("--profile").arg(&options.profile);
    if let Some(config_path) = &options.config_path {
        command.arg("--config").arg(config_path);
    }
    if let Some(level) = options.log_level {
        command.arg("--log-level").arg(level.as_str());
    }
    if let Some(log_file) = &options.log_file {
        command.arg("--log-file").arg(log_file);
    }
    command.arg("daemon");
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn spawn_daemon_process(options: &DaemonSpawnOptions) -> Result<(), DaemonError> {
    let executable = std::env::current_exe().map_err(|error| {
        DaemonError::Io(format!(
            "cannot locate the mxcat executable: {}",
            error.kind()
        ))
    })?;
    let mut command = build_daemon_command(&executable, options);
    let _child = command.spawn().map_err(|error| {
        DaemonError::Io(format!(
            "failed to start the profile daemon: {}",
            error.kind()
        ))
    })?;
    Ok(())
}

/// Connect to the profile daemon or auto-start it from the current executable.
///
/// Startup is serialized by the daemon's exclusive profile lock; concurrent
/// callers either connect or wait for the winner's socket to become ready.
pub async fn connect_or_start_daemon(
    paths: &ProfilePaths,
    options: &DaemonSpawnOptions,
    timeout: Duration,
) -> Result<IpcClient, IpcError> {
    let options = options.clone();
    connect_or_start(paths, timeout, move || {
        let options = options.clone();
        async move { spawn_daemon_process(&options) }
    })
    .await
    .map_err(daemon_error_to_ipc)
}

/// Send a liveness and capability probe.
pub async fn ping(client: &mut IpcClient) -> Result<IpcResult, IpcError> {
    client.call(IpcRequest::Ping).await
}

/// Subscribe this connection to a job's event stream.
pub async fn attach(client: &mut IpcClient, job: &str) -> Result<IpcResult, IpcError> {
    client
        .call(IpcRequest::Attach {
            job: job.to_owned(),
        })
        .await
}

/// Remove this connection's subscription from a job's event stream.
pub async fn detach(client: &mut IpcClient, job: &str) -> Result<IpcResult, IpcError> {
    client
        .call(IpcRequest::Detach {
            job: job.to_owned(),
        })
        .await
}

/// Send an arbitrary validated IPC request.
pub async fn call(client: &mut IpcClient, request: IpcRequest) -> Result<IpcResult, IpcError> {
    client.call(request).await
}

/// Read a profile store passphrase from the controlling terminal with echo
/// disabled. Returns `Ok(None)` when no controlling terminal is available so
/// non-interactive invocations fail closed instead of reading secrets from
/// stdin, argv or the environment.
pub fn prompt_passphrase(prompt: &str) -> io::Result<Option<SecretText>> {
    use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};

    let mut tty = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    {
        Ok(tty) => tty,
        Err(_) => return Ok(None),
    };
    if !tty.is_terminal() {
        return Ok(None);
    }
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    let original = match tcgetattr(tty.as_fd()) {
        Ok(termios) => termios,
        Err(_) => {
            let _ = tty.write_all(b"\n");
            return Ok(None);
        }
    };
    let mut quiet = original.clone();
    quiet.local_flags.remove(LocalFlags::ECHO);
    let _ = tcsetattr(tty.as_fd(), SetArg::TCSANOW, &quiet);
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 1];
    let read_result = loop {
        match tty.read(&mut buffer) {
            Ok(0) => break Ok(()),
            Ok(_) => {
                if buffer[0] == b'\n' {
                    break Ok(());
                }
                if buffer[0] != b'\r' {
                    bytes.push(buffer[0]);
                }
                if bytes.len() > 1024 {
                    break Ok(());
                }
            }
            Err(error) => break Err(error),
        }
    };
    let _ = tcsetattr(tty.as_fd(), SetArg::TCSANOW, &original);
    let _ = tty.write_all(b"\n");
    let _ = tty.flush();
    read_result?;
    let value = String::from_utf8_lossy(&bytes).into_owned();
    if value.is_empty() {
        Ok(None)
    } else {
        Ok(Some(SecretText::new(value)))
    }
}
