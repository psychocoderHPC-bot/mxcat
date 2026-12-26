// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! IPC client helpers for the `mxcat` binary.
//!
//! This module resolves per-profile XDG paths, connects to an existing
//! per-user daemon or auto-starts one from the current executable, and wraps
//! the ping/attach/detach requests used by foreground commands. It performs
//! no network activity and never reads or logs secret credentials.

use std::ffi::OsString;
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mxcat_core::ExitStatus;
use mxcat_runtime::{
    DaemonError, IpcClient, IpcError, IpcRequest, IpcResult, LogLevel, PathEnv, ProfilePaths,
    SecretKeyProvider, SecretText, StoreError, connect_or_start,
};
use tokio_util::sync::CancellationToken;

/// Default wait for an auto-started daemon to accept connections.
pub const DEFAULT_DAEMON_START_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum passphrase length accepted from the controlling terminal, matching
/// the IPC and TOTP vault validation bound.
pub const MAX_PASSPHRASE_BYTES: usize = 1024;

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
///
/// Specific recovery actions already attached by [`IpcError::from_store`]
/// (locked, unlock failed, poisoned approval state, revoked credentials) are
/// preserved; a generic recovery is filled in only when none is present.
pub fn store_error_to_ipc(error: &StoreError) -> IpcError {
    let mut ipc = IpcError::from_store(error);
    if ipc.recovery.is_none() {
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
    }
    ipc
}

/// Map a daemon lifecycle error to an IPC error preserving exit categories.
pub fn daemon_error_to_ipc(error: DaemonError) -> IpcError {
    match error {
        DaemonError::Restore(ipc) | DaemonError::Ipc(ipc) => ipc,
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
        command.arg(attached_option("--config=", config_path.as_os_str()));
    }
    if let Some(level) = options.log_level {
        command.arg("--log-level").arg(level.as_str());
    }
    if let Some(log_file) = &options.log_file {
        command.arg(attached_option("--log-file=", log_file.as_os_str()));
    }
    command.arg("daemon");
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

/// Join a long option name and its path value into one argument so clap does
/// not interpret leading-dash path values as separate options.
fn attached_option(option: &str, value: &std::ffi::OsStr) -> OsString {
    let mut argument = OsString::from(option);
    argument.push(value);
    argument
}

/// Wait on a spawned daemon child in a detached thread so it is reaped if it
/// exits while the foreground CLI is still alive. The returned handle is
/// primarily useful for tests; production callers discard it. On thread
/// creation failure the child is handed back so the caller can terminate and
/// reap it.
fn spawn_child_reaper(
    child: Child,
) -> Result<std::thread::JoinHandle<io::Result<std::process::ExitStatus>>, (io::Error, Child)> {
    let slot = Arc::new(Mutex::new(Some(child)));
    let thread_slot = Arc::clone(&slot);
    let spawned = std::thread::Builder::new()
        .name("mxcat-daemon-reaper".to_owned())
        .spawn(move || {
            let mut guard = thread_slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut child = guard
                .take()
                .expect("daemon child slot must be populated before reaper starts");
            child.wait()
        });
    match spawned {
        Ok(handle) => Ok(handle),
        Err(error) => {
            let child = slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
                .expect("reaper spawn failure must leave child in slot");
            Err((error, child))
        }
    }
}

/// Kill and wait for a child that cannot be handed to a reaper thread.
fn terminate_and_reap_child(mut child: Child) -> io::Result<std::process::ExitStatus> {
    let _ = child.kill();
    child.wait()
}

fn spawn_daemon_process(options: &DaemonSpawnOptions) -> Result<(), DaemonError> {
    let executable = std::env::current_exe().map_err(|error| {
        DaemonError::Io(format!(
            "cannot locate the mxcat executable: {}",
            error.kind()
        ))
    })?;
    let mut command = build_daemon_command(&executable, options);
    // Put the background daemon in its own process group so terminal and
    // process-group signals aimed at the foreground CLI (Ctrl+C, SIGINT,
    // SIGTERM) do not tear down the shared profile daemon.
    command.process_group(0);
    let child = command.spawn().map_err(|error| {
        DaemonError::Io(format!(
            "failed to start the profile daemon: {}",
            error.kind()
        ))
    })?;
    match spawn_child_reaper(child) {
        Ok(_) => Ok(()),
        Err((error, child)) => {
            let _ = terminate_and_reap_child(child);
            Err(DaemonError::Io(format!(
                "failed to start daemon reaper thread: {error}"
            )))
        }
    }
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

/// Connect only to an already-running profile daemon without auto-starting.
///
/// Returns `Ok(None)` when the daemon is absent or no process is accepting on
/// the profile socket. Unsafe path, socket ownership/permission and peer
/// identity failures remain errors.
pub async fn connect_existing_daemon(paths: &ProfilePaths) -> Result<Option<IpcClient>, IpcError> {
    IpcClient::connect_if_running(&paths.socket_path).await
}

/// Parse a SAS confirmation answer from the controlling terminal. Only an
/// explicit "y" or "yes" (case-insensitive, surrounding whitespace ignored)
/// confirms; every other answer, including empty input, declines.
#[must_use]
pub fn parse_confirmation_answer(input: &str) -> bool {
    matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Error returned when a prompt was cancelled by a terminating signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptInterrupted;

/// Action-scoped signal listener guard. Dropping the guard stops the listener
/// task at the end of the action; while alive, the task continues draining
/// signals so Tokio's installed OS handlers never silently swallow a signal.
pub(crate) struct ActionSignalsGuard {
    cancel: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ActionSignalsGuard {
    pub(crate) fn token(&self) -> CancellationToken {
        self.cancel.clone()
    }
}

impl Drop for ActionSignalsGuard {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Install one action-scoped SIGINT/SIGTERM/SIGHUP listener.
pub(crate) fn install_action_signals() -> ActionSignalsGuard {
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    #[cfg(unix)]
    let task = {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt = signal(SignalKind::interrupt()).ok();
        let mut terminate = signal(SignalKind::terminate()).ok();
        let mut hangup = signal(SignalKind::hangup()).ok();
        tokio::spawn(async move {
            async fn wait(signal: &mut Option<tokio::signal::unix::Signal>) {
                match signal {
                    Some(signal) => {
                        let _ = signal.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            }
            tokio::select! {
                () = wait(&mut interrupt) => {}
                () = wait(&mut terminate) => {}
                () = wait(&mut hangup) => {}
            }
            task_cancel.cancel();
            loop {
                tokio::select! {
                    () = wait(&mut interrupt) => {}
                    () = wait(&mut terminate) => {}
                    () = wait(&mut hangup) => {}
                }
            }
        })
    };
    #[cfg(not(unix))]
    let task = tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        task_cancel.cancel();
        std::future::pending::<()>().await;
    });
    ActionSignalsGuard {
        cancel,
        task: Some(task),
    }
}

/// Run a blocking prompt on the blocking pool with shared action cancellation.
///
/// The caller's cancellation token is set by the action-scoped signal listener.
/// On cancellation the token-aware prompt observes it, drops its terminal
/// guard and returns; this function waits for the blocking task to finish
/// before returning, without a fixed drain timeout, so terminal echo is
/// restored and no prompt task is left detached.
pub async fn run_prompt_with_cancel<T, F>(
    cancel: CancellationToken,
    f: F,
) -> Result<T, PromptInterrupted>
where
    T: Send + 'static,
    F: FnOnce(CancellationToken) -> T + Send + 'static,
{
    let block_cancel = cancel.clone();
    let mut handle = tokio::task::spawn_blocking(move || f(block_cancel));
    tokio::select! {
        result = &mut handle => {
            if cancel.is_cancelled() {
                Err(PromptInterrupted)
            } else {
                result.map_err(|_| PromptInterrupted)
            }
        }
        () = cancel.cancelled() => {
            // The token is already cancelled. Wait for the blocking prompt to
            // observe it, drop its RAII terminal guard and restore echo before
            // returning; a fixed timeout could return while echo is still off.
            let _ = (&mut handle).await;
            Err(PromptInterrupted)
        }
    }
}

struct TtyTermiosGuard {
    fd: std::os::fd::OwnedFd,
    original: nix::sys::termios::Termios,
}

impl TtyTermiosGuard {
    fn new<F: AsFd>(fd: F) -> io::Result<Self> {
        use nix::sys::termios::{InputFlags, LocalFlags, SetArg, tcgetattr, tcsetattr};

        let original = tcgetattr(fd.as_fd())?;
        let restore_fd = fd.as_fd().try_clone_to_owned()?;
        let mut quiet = original.clone();
        quiet.local_flags.remove(LocalFlags::ECHO);
        quiet.input_flags.insert(InputFlags::ICRNL);
        quiet.input_flags.remove(InputFlags::IGNCR);
        let guard = Self {
            fd: restore_fd,
            original,
        };
        tcsetattr(fd.as_fd(), SetArg::TCSANOW, &quiet)?;
        Ok(guard)
    }
}

impl Drop for TtyTermiosGuard {
    fn drop(&mut self) {
        // Drop unread terminal input (for example the remainder of a pasted
        // overlong line) before restoring echo so it cannot reach the shell.
        let _ = nix::sys::termios::tcflush(self.fd.as_fd(), nix::sys::termios::FlushArg::TCIFLUSH);
        let _ = nix::sys::termios::tcsetattr(
            self.fd.as_fd(),
            nix::sys::termios::SetArg::TCSANOW,
            &self.original,
        );
    }
}

/// Disable terminal echo, then write and flush the prompt through an RAII
/// guard. Constructing the guard first ensures the prompt is entered after
/// echo is disabled and that echo is restored if writing or flushing fails.
fn write_prompt_with_echo_off<T>(tty: &mut T, prompt_text: &str) -> io::Result<TtyTermiosGuard>
where
    T: Write + AsFd,
{
    let guard = TtyTermiosGuard::new(tty.as_fd())?;
    tty.write_all(prompt_text.as_bytes())?;
    tty.flush()?;
    Ok(guard)
}

/// Bounded byte buffer for secret terminal input that zeroizes on drop.
struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn push(&mut self, byte: u8) {
        self.0.push(byte);
    }

    fn zeroize(&mut self) {
        self.0.fill(0);
    }

    fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// Check whether a controlling terminal is available for interactive SAS
/// confirmation without touching stdin or stdout.
#[must_use]
pub fn controlling_tty_available() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok_and(|file| file.is_terminal())
}

/// Bounded confirmation line read from the terminal before zeroization.
struct ConfirmationLine {
    bytes: Vec<u8>,
    invalid: bool,
}

/// Read one confirmation line from the terminal, polling in 50 ms slices so
/// cancellation is observed promptly. Both poll and read interruptions are
/// retried after rechecking cancellation; returns `Ok(None)` when cancelled.
fn read_confirmation_line<T>(
    tty: &mut T,
    cancel: &CancellationToken,
) -> io::Result<Option<ConfirmationLine>>
where
    T: Read + AsFd,
{
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

    let mut bytes = Vec::new();
    let mut invalid = false;
    loop {
        if cancel.is_cancelled() {
            return Ok(None);
        }
        {
            let mut fds = [PollFd::new(tty.as_fd(), PollFlags::POLLIN)];
            match poll(&mut fds, PollTimeout::from(50u16)) {
                Ok(0) => continue,
                Ok(_) => {}
                Err(nix::errno::Errno::EINTR) => continue,
                Err(error) => return Err(io::Error::from(error)),
            }
        }
        let mut buffer = [0u8; 64];
        let read = match tty.read(&mut buffer) {
            Ok(0) => return Ok(Some(ConfirmationLine { bytes, invalid })),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        for byte in &buffer[..read] {
            if *byte == b'\n' || *byte == b'\r' {
                return Ok(Some(ConfirmationLine { bytes, invalid }));
            }
            if invalid {
                continue;
            }
            if bytes.len() >= 64 {
                invalid = true;
                bytes.fill(0);
                bytes.clear();
                continue;
            }
            bytes.push(*byte);
        }
    }
}

/// Display a confirmation prompt with echo disabled on an already-open
/// terminal and read an explicit yes/no answer.
fn prompt_tty_confirmation_on<T>(
    tty: &mut T,
    prompt_text: &str,
    cancel: &CancellationToken,
) -> io::Result<Option<bool>>
where
    T: Read + Write + AsFd,
{
    let guard = write_prompt_with_echo_off(tty, prompt_text)?;
    let line = read_confirmation_line(tty, cancel)?;
    drop(guard);
    let _ = tty.write_all(b"\n");
    let _ = tty.flush();
    let Some(mut line) = line else {
        return Ok(None);
    };
    let accepted =
        !line.invalid && parse_confirmation_answer(&String::from_utf8_lossy(&line.bytes));
    line.bytes.fill(0);
    Ok(Some(accepted))
}

/// Display a prompt on the controlling terminal and read an explicit yes/no
/// answer with echo disabled. The blocking implementation polls in 50 ms slices
/// so a cancellation flag set by the async caller stops it promptly and restores
/// the terminal state.
fn prompt_tty_confirmation(
    prompt_text: &str,
    cancel: &CancellationToken,
) -> io::Result<Option<bool>> {
    if cancel.is_cancelled() {
        return Ok(None);
    }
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
    prompt_tty_confirmation_on(&mut tty, prompt_text, cancel)
}

/// Prompt for an explicit local administrative confirmation on the
/// controlling terminal with echo disabled. Returns `Ok(None)` when no
/// controlling terminal is available.
pub fn prompt_local_confirmation(prompt: &str) -> io::Result<Option<bool>> {
    let cancel = CancellationToken::new();
    prompt_tty_confirmation(prompt, &cancel)
}

/// Display the SAS comparison preamble and read an explicit yes/no answer from
/// the controlling terminal with echo disabled.
///
/// The blocking implementation polls in 50 ms slices so a cancellation flag set
/// by the async caller stops it promptly and restores the terminal state.
pub fn prompt_verify_confirmation_blocking(
    preamble: &str,
    cancel: &CancellationToken,
) -> io::Result<Option<bool>> {
    let prompt_text = format!("{}\nMatches the other device? [y/N] ", preamble.trim_end());
    prompt_tty_confirmation(&prompt_text, cancel)
}

/// Display the STUN/TURN disclosure and read an explicit yes/no consent answer
/// from the controlling terminal with echo disabled. Returns `Ok(None)` when
/// no controlling terminal is available so non-interactive invocations fail
/// closed instead of silently starting network gathering.
pub fn prompt_network_disclosure_blocking(
    disclosure: &str,
    cancel: &CancellationToken,
) -> io::Result<Option<bool>> {
    let prompt_text = format!(
        "{}\nAllow mxcat to contact these STUN/TURN services and gather ICE candidates? [y/N] ",
        disclosure.trim_end()
    );
    prompt_tty_confirmation(&prompt_text, cancel)
}

/// Async wrapper around [`prompt_verify_confirmation_blocking`] using the
/// shared action cancellation token so terminal echo is always restored.
pub async fn prompt_verify_confirmation(
    preamble: &str,
    cancel: CancellationToken,
) -> io::Result<Option<bool>> {
    let preamble = preamble.to_owned();
    match run_prompt_with_cancel(cancel, move |cancel| {
        prompt_verify_confirmation_blocking(&preamble, &cancel)
    })
    .await
    {
        Ok(result) => result,
        Err(PromptInterrupted) => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "prompt cancelled by signal",
        )),
    }
}

/// Async wrapper around [`prompt_network_disclosure_blocking`] using the
/// shared action cancellation token so terminal echo is always restored.
pub async fn prompt_network_disclosure(
    disclosure: &str,
    cancel: CancellationToken,
) -> io::Result<Option<bool>> {
    let disclosure = disclosure.to_owned();
    match run_prompt_with_cancel(cancel, move |cancel| {
        prompt_network_disclosure_blocking(&disclosure, &cancel)
    })
    .await
    {
        Ok(result) => result,
        Err(PromptInterrupted) => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "prompt cancelled by signal",
        )),
    }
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
///
/// Polls in short slices so a cancellation flag stops it promptly and the RAII
/// guard restores terminal echo before returning.
pub fn prompt_passphrase_blocking(
    prompt: &str,
    cancel: &CancellationToken,
) -> io::Result<Option<SecretText>> {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sys::termios::{InputFlags, LocalFlags, SetArg, tcgetattr, tcsetattr};

    if cancel.is_cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "passphrase prompt cancelled",
        ));
    }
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
    let original = match tcgetattr(tty.as_fd()) {
        Ok(termios) => termios,
        Err(_) => {
            let _ = tty.write_all(b"\n");
            return Ok(None);
        }
    };
    let restore_fd = match tty.as_fd().try_clone_to_owned() {
        Ok(fd) => fd,
        Err(_) => {
            let _ = tty.write_all(b"\n");
            return Ok(None);
        }
    };
    let guard = TtyTermiosGuard {
        fd: restore_fd,
        original: original.clone(),
    };
    let mut quiet = original;
    quiet.local_flags.remove(LocalFlags::ECHO);
    quiet.input_flags.insert(InputFlags::ICRNL);
    quiet.input_flags.remove(InputFlags::IGNCR);
    tcsetattr(tty.as_fd(), SetArg::TCSANOW, &quiet)?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    let mut bytes = ZeroizingBytes::new();
    let mut buffer = [0u8; 1];
    let mut overlong = false;
    let overlong_error = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "passphrase exceeds the maximum length of {} bytes",
                MAX_PASSPHRASE_BYTES
            ),
        )
    };
    let read_result: io::Result<()> = loop {
        if cancel.is_cancelled() {
            break Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "passphrase prompt cancelled",
            ));
        }
        let mut fds = [PollFd::new(tty.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::from(50u16)) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(error) => break Err(io::Error::from(error)),
        }
        match tty.read(&mut buffer) {
            Ok(0) => {
                break if overlong {
                    Err(overlong_error())
                } else {
                    Ok(())
                };
            }
            Ok(_) => {
                let byte = buffer[0];
                if byte == b'\n' || byte == b'\r' {
                    break if overlong {
                        Err(overlong_error())
                    } else {
                        Ok(())
                    };
                }
                if overlong {
                    continue;
                }
                if bytes.len() >= MAX_PASSPHRASE_BYTES {
                    overlong = true;
                    bytes.zeroize();
                    continue;
                }
                bytes.push(byte);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => break Err(error),
        }
    };
    drop(guard);
    let _ = tty.write_all(b"\n");
    let _ = tty.flush();
    read_result?;
    let raw = bytes.take();
    if raw.is_empty() {
        return Ok(None);
    }
    match String::from_utf8(raw) {
        Ok(value) => Ok(Some(SecretText::new(value))),
        Err(error) => {
            let mut invalid = error.into_bytes();
            invalid.fill(0);
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "passphrase input is not valid UTF-8",
            ))
        }
    }
}

/// Read a profile store passphrase synchronously with no external
/// cancellation. Async callers should use [`run_prompt_with_cancel`] together
/// with [`prompt_passphrase_blocking`].
pub fn prompt_passphrase(prompt: &str) -> io::Result<Option<SecretText>> {
    let cancel = CancellationToken::new();
    prompt_passphrase_blocking(prompt, &cancel)
}

/// Prompt for an explicit local confirmation with signal-safe echo restore.
pub async fn prompt_local_confirmation_async(
    prompt: &str,
    cancel: CancellationToken,
) -> Result<io::Result<Option<bool>>, PromptInterrupted> {
    let prompt = prompt.to_owned();
    run_prompt_with_cancel(cancel, move |cancel| {
        prompt_tty_confirmation(&prompt, &cancel)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use nix::sys::termios::{LocalFlags, Termios, tcgetattr};

    struct RestoreFlag(Arc<AtomicBool>);

    impl Drop for RestoreFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn cancelled_prompt_waits_for_slow_blocking_guard_restore() {
        let cancel = CancellationToken::new();
        let started = Arc::new(AtomicBool::new(false));
        let restored = Arc::new(AtomicBool::new(false));
        let task_cancel = cancel.clone();
        let task_started = started.clone();
        let task_restored = restored.clone();
        let task = tokio::spawn(async move {
            run_prompt_with_cancel(task_cancel, move |block_cancel| {
                let _guard = RestoreFlag(task_restored);
                task_started.store(true, Ordering::SeqCst);
                while !block_cancel.is_cancelled() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                // Exceed the former two-second drain timeout so returning early
                // leaves the simulated terminal guard unrestored.
                std::thread::sleep(Duration::from_millis(2200));
            })
            .await
        });
        while !started.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(6), task)
            .await
            .expect("prompt wrapper timed out")
            .expect("prompt task panicked");
        assert!(matches!(result, Err(PromptInterrupted)));
        assert!(
            restored.load(Ordering::SeqCst),
            "wrapper returned before the blocking prompt dropped its terminal guard"
        );
    }

    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn build_daemon_command_attaches_leading_dash_paths() {
        let options = DaemonSpawnOptions {
            profile: "work".to_owned(),
            config_path: Some(PathBuf::from("-leading.toml")),
            log_level: Some(LogLevel::Info),
            log_file: Some(PathBuf::from("-leading.log")),
        };
        let command = build_daemon_command(Path::new("/usr/bin/mxcat"), &options);
        let args: Vec<OsString> = command.get_args().map(OsString::from).collect();
        assert_eq!(
            args,
            vec![
                OsString::from("--profile"),
                OsString::from("work"),
                OsString::from("--config=-leading.toml"),
                OsString::from("--log-level"),
                OsString::from("info"),
                OsString::from("--log-file=-leading.log"),
                OsString::from("daemon"),
            ]
        );

        let argv = std::iter::once(OsString::from("mxcat")).chain(args);
        let invocation =
            crate::cli::parse_invocation_from(argv).expect("auto-start argv must parse");
        assert_eq!(invocation.config, Some(PathBuf::from("-leading.toml")));
        assert_eq!(invocation.log.log_file, Some(PathBuf::from("-leading.log")));
    }

    #[test]
    fn build_daemon_command_preserves_non_utf8_paths() {
        let config = OsString::from_vec(b"-cfg-\xff.toml".to_vec());
        let log_file = OsString::from_vec(b"-log-\xfe.txt".to_vec());
        let options = DaemonSpawnOptions {
            profile: "work".to_owned(),
            config_path: Some(PathBuf::from(config.clone())),
            log_level: None,
            log_file: Some(PathBuf::from(log_file.clone())),
        };
        let command = build_daemon_command(Path::new("/usr/bin/mxcat"), &options);
        let args: Vec<OsString> = command.get_args().map(OsString::from).collect();
        let mut expected_config = OsString::from("--config=");
        expected_config.push(&config);
        let mut expected_log = OsString::from("--log-file=");
        expected_log.push(&log_file);
        assert!(args.contains(&expected_config), "args: {args:?}");
        assert!(args.contains(&expected_log), "args: {args:?}");

        let argv = std::iter::once(OsString::from("mxcat")).chain(args);
        let invocation =
            crate::cli::parse_invocation_from(argv).expect("non-UTF-8 argv must parse");
        assert_eq!(invocation.config, Some(PathBuf::from(config)));
        assert_eq!(invocation.log.log_file, Some(PathBuf::from(log_file)));
    }

    #[test]
    fn spawned_daemon_child_is_reaped() {
        let child = Command::new("sh")
            .args(["-c", "exit 7"])
            .spawn()
            .expect("spawn short-lived child");
        let reaper = spawn_child_reaper(child).expect("spawn reaper thread");
        let status = reaper
            .join()
            .expect("join reaper thread")
            .expect("wait child");
        assert_eq!(status.code(), Some(7));
    }

    #[test]
    fn failed_reaper_cleanup_kills_and_reaps_child() {
        let child = Command::new("sh")
            .args(["-c", "sleep 30"])
            .spawn()
            .expect("spawn long-lived child");
        let status = terminate_and_reap_child(child).expect("kill and wait child");
        assert!(
            !status.success(),
            "child should have been killed: {status:?}"
        );
    }

    struct PromptWriteProbe {
        inner: std::fs::File,
        probe: std::fs::File,
        echo_disabled_during_write: bool,
        echo_disabled_during_flush: bool,
        fail_write: bool,
    }

    impl Write for PromptWriteProbe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let termios = tcgetattr(self.probe.as_fd()).map_err(io::Error::from)?;
            assert!(
                !termios.local_flags.contains(LocalFlags::ECHO),
                "prompt write ran while terminal echo was enabled"
            );
            self.echo_disabled_during_write = true;
            if self.fail_write {
                return Err(io::Error::other("injected prompt write failure"));
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            let termios = tcgetattr(self.probe.as_fd()).map_err(io::Error::from)?;
            assert!(
                !termios.local_flags.contains(LocalFlags::ECHO),
                "prompt flush ran while terminal echo was enabled"
            );
            self.echo_disabled_during_flush = true;
            self.inner.flush()
        }
    }

    impl AsFd for PromptWriteProbe {
        fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
            self.inner.as_fd()
        }
    }

    fn prompt_write_probe(fail_write: bool) -> (std::fs::File, PromptWriteProbe, Termios) {
        let pty = nix::pty::openpty(None, None).expect("open pty");
        let master = std::fs::File::from(pty.master);
        let inner = std::fs::File::from(pty.slave);
        let probe = inner.try_clone().expect("clone pty slave probe");
        let original = tcgetattr(probe.as_fd()).expect("original termios");
        let writer = PromptWriteProbe {
            inner,
            probe: probe.try_clone().expect("clone pty slave for writes"),
            echo_disabled_during_write: false,
            echo_disabled_during_flush: false,
            fail_write,
        };
        (master, writer, original)
    }

    #[test]
    fn confirmation_prompt_write_and_flush_run_after_echo_disabled() {
        let (_master, mut writer, original) = prompt_write_probe(false);
        let guard = write_prompt_with_echo_off(&mut writer, "Confirm? [y/N] ").expect("prompt");
        assert!(writer.echo_disabled_during_write);
        assert!(writer.echo_disabled_during_flush);
        let during = tcgetattr(writer.probe.as_fd()).expect("termios during prompt");
        assert!(!during.local_flags.contains(LocalFlags::ECHO));
        drop(guard);
        let restored = tcgetattr(writer.probe.as_fd()).expect("termios restored");
        assert_eq!(restored.local_flags, original.local_flags);
    }

    #[test]
    fn confirmation_prompt_write_failure_restores_echo() {
        let (_master, mut writer, original) = prompt_write_probe(true);
        assert!(write_prompt_with_echo_off(&mut writer, "Confirm? [y/N] ").is_err());
        let restored = tcgetattr(writer.probe.as_fd()).expect("termios restored");
        assert!(restored.local_flags.contains(LocalFlags::ECHO));
        assert_eq!(restored.local_flags, original.local_flags);
    }

    struct InterruptingTty {
        inner: std::fs::File,
        interrupt_next_read: bool,
        cancel_on_interrupt: Option<CancellationToken>,
        reads: usize,
    }

    impl Read for InterruptingTty {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            if self.interrupt_next_read {
                self.interrupt_next_read = false;
                if let Some(cancel) = &self.cancel_on_interrupt {
                    cancel.cancel();
                }
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "injected interrupted read",
                ));
            }
            self.inner.read(buf)
        }
    }

    impl Write for InterruptingTty {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.inner.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    impl AsFd for InterruptingTty {
        fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
            self.inner.as_fd()
        }
    }

    fn interrupting_tty(
        cancel_on_interrupt: Option<CancellationToken>,
    ) -> (std::fs::File, InterruptingTty, std::fs::File, Termios) {
        let pty = nix::pty::openpty(None, None).expect("open pty");
        let master = std::fs::File::from(pty.master);
        let inner = std::fs::File::from(pty.slave);
        let probe = inner.try_clone().expect("clone pty slave probe");
        let original = tcgetattr(probe.as_fd()).expect("original termios");
        (
            master,
            InterruptingTty {
                inner,
                interrupt_next_read: true,
                cancel_on_interrupt,
                reads: 0,
            },
            probe,
            original,
        )
    }

    #[test]
    fn confirmation_prompt_retries_interrupted_read() {
        let (mut master, mut tty, probe, original) = interrupting_tty(None);
        master.write_all(b"y\r\n").expect("write pty input");
        master.flush().expect("flush pty input");
        let cancel = CancellationToken::new();
        let result = prompt_tty_confirmation_on(&mut tty, "Confirm? [y/N] ", &cancel)
            .expect("confirmation prompt");
        assert_eq!(result, Some(true));
        assert!(
            tty.reads >= 2,
            "interrupted read was not retried: reads={}",
            tty.reads
        );
        let restored = tcgetattr(probe.as_fd()).expect("restored termios");
        assert_eq!(restored.local_flags, original.local_flags);
        assert!(restored.local_flags.contains(LocalFlags::ECHO));
    }

    #[test]
    fn confirmation_prompt_rechecks_cancellation_after_interrupted_read() {
        let cancel = CancellationToken::new();
        let (mut master, mut tty, probe, original) = interrupting_tty(Some(cancel.clone()));
        master.write_all(b"y\n").expect("write pty input");
        master.flush().expect("flush pty input");
        let result = prompt_tty_confirmation_on(&mut tty, "Confirm? [y/N] ", &cancel)
            .expect("confirmation prompt");
        assert_eq!(result, None);
        assert_eq!(
            tty.reads, 1,
            "cancelled prompt should stop before another read"
        );
        let restored = tcgetattr(probe.as_fd()).expect("restored termios");
        assert_eq!(restored.local_flags, original.local_flags);
        assert!(restored.local_flags.contains(LocalFlags::ECHO));
    }

    #[test]
    fn store_error_to_ipc_preserves_specific_recovery_actions() {
        for error in [
            StoreError::Locked,
            StoreError::UnlockFailed,
            StoreError::ApprovalStatePoisoned("persist failed".into()),
            StoreError::CredentialsRevoked("delete failed".into()),
        ] {
            let expected = IpcError::from_store(&error)
                .recovery
                .expect("specific store error recovery");
            let ipc = store_error_to_ipc(&error);
            assert_eq!(
                ipc.code,
                IpcError::from_store(&error).code,
                "code for {error:?}"
            );
            assert_eq!(
                ipc.recovery.as_deref(),
                Some(expected.as_str()),
                "specific recovery overwritten for {error:?}"
            );
            assert!(
                !ipc.recovery.as_deref().unwrap().contains("mxcat doctor"),
                "specific recovery replaced with generic doctor for {error:?}"
            );
        }
    }

    #[test]
    fn store_error_to_ipc_fills_generic_recovery_only_when_missing() {
        let ipc = store_error_to_ipc(&StoreError::Corrupt);
        assert_eq!(
            ipc.recovery.as_deref(),
            Some("Run `mxcat doctor`, fix the profile storage, and retry.")
        );
        let environment = store_error_to_ipc(&StoreError::EnvironmentUnavailable("missing".into()));
        assert!(
            environment
                .recovery
                .as_deref()
                .is_some_and(|recovery| recovery.contains("XDG_RUNTIME_DIR"))
        );
        let permissions = store_error_to_ipc(&StoreError::UnsafePermissions);
        assert!(
            permissions
                .recovery
                .as_deref()
                .is_some_and(|recovery| recovery.contains("0700"))
        );
    }
}
