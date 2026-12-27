// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Executable entry flow, daemon dispatch and IPC command orchestration.
//!
//! Offline help/version are handled by clap before any configuration or
//! daemon activity. Shell completions are generated and written directly
//! before configuration/environment resolution and logging setup. Every other
//! action resolves configuration/environment precedence, installs redacted
//! logging, and either runs the foreground profile daemon or talks to it over
//! the per-user Unix socket, auto-starting it on demand.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::{CommandFactory, Parser};
use mxcat_runtime::{
    ConnectRequest, Daemon, DaemonConfig, EngineHandler, FEATURE_AUTHZ_TOTP_V1,
    FEATURE_LOCAL_SIGNALING_V1, IcePolicyWire, IpFamilyWire, IpcClient, IpcEvent, IpcRequest,
    IpcResult, ListenerModeWire, LocalConnectRequest, LocalListenRequest, LocalSignalingSpecWire,
    LogError, LogLevel as RuntimeLogLevel, LogOptions, ProfilePaths, ProfileStateStore,
    RuntimeEngine, SCOPE_WARNING, SecretText, StateStore, StopSelectorWire, TOTP_AUTH_METHOD,
    TurnModeWire, UnlockablePassphraseKeyProvider, WirePath, init_logging,
};

use crate::args::Cli;
use crate::cli::{
    Action, ApproverAction, BindSpec, ConnectJob, IceFamily, IcePolicy, ListenerJob, ListenerMode,
    LogLevel as CliLogLevel, ServiceName, SignalingConfig, SignalingMode, StopSelector,
    StunEndpoint, StunHost, StunScheme, TargetEndpoint, TargetHost, TotpAction, TurnMode,
    normalize,
};
use crate::client::{self, DaemonSpawnOptions};
use crate::config::{ResolvedSettings, resolve_invocation};
use crate::output::{
    EXIT_INTERRUPTED, EXIT_SUCCESS, ErrorEvent, LocalJobFields, Output, ReadyEvent, ResultEvent,
};
use crate::render::{self, CommandOutcome, OutputEvent};
use crate::totp::{self, TotpInputError};
use tokio_util::sync::CancellationToken;

/// Execute the binary using the process arguments and environment.
#[must_use]
pub fn entry_from_env() -> i32 {
    entry(std::env::args_os())
}

/// Execute one command line. Returns the process exit status.
pub fn entry<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let raw_args = args.clone();
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = error.print();
                return error.exit_code();
            }
            let (json, no_color_flag) = error_output_flags(&raw_args);
            let no_color = no_color_flag || crate::config::early_no_color(false);
            let output = Output::detect(json, no_color);
            let event = ErrorEvent::new("INVALID_ARGUMENT", error.to_string().trim_end());
            return write_stderr_error(&output, &event);
        }
    };

    let raw_json = cli.json;
    let raw_no_color = cli.no_color;
    let invocation = match normalize(cli) {
        Ok(invocation) => invocation,
        Err(error) => {
            let output = Output::detect(raw_json, crate::config::early_no_color(raw_no_color));
            let event = ErrorEvent::new(error.code(), error.message());
            return write_stderr_error(&output, &event);
        }
    };

    if let Action::Completions { shell } = &invocation.action {
        let mut stdout = io::stdout().lock();
        let result =
            crate::output::write_completion(&mut stdout, *shell).and_then(|()| stdout.flush());
        match result {
            Ok(()) => return EXIT_SUCCESS,
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => return EXIT_SUCCESS,
            Err(error) => {
                let output = Output::detect(raw_json, raw_no_color);
                let event = ErrorEvent::new(
                    "OUTPUT_FAILURE",
                    format!("failed to write completion script: {}", error.kind()),
                );
                return write_stderr_error(&output, &event);
            }
        }
    }

    if invocation.signaling.is_local() && !cfg!(feature = "local-signaling") {
        let output = Output::detect(
            invocation.log.json,
            crate::config::early_no_color(invocation.log.no_color),
        );
        let event = ErrorEvent::new(
            "LOCAL_SIGNALING_UNSUPPORTED",
            "local signaling is not enabled in this mxcat build; rebuild with the `local-signaling` Cargo feature",
        );
        return write_stderr_error(&output, &event);
    }

    let resolved = match resolve_invocation(&invocation) {
        Ok(resolved) => resolved,
        Err(error) => {
            let output = Output::detect(
                invocation.log.json,
                crate::config::early_no_color(invocation.log.no_color),
            );
            let event = ErrorEvent::new(error.code(), render::escape_control(error.message()));
            return write_stderr_error(&output, &event);
        }
    };
    let output = Output::detect(resolved.settings.log.json, resolved.settings.log.no_color);

    let log_options = LogOptions {
        verbose: 0,
        quiet: false,
        level: Some(map_log_level(resolved.settings.log.level)),
        log_file: resolved.settings.log.log_file.clone(),
    };
    match init_logging(&log_options) {
        Ok(()) | Err(LogError::AlreadyInitialized) => {}
        Err(LogError::InvalidOptions(message)) => {
            let event = ErrorEvent::new("INVALID_ARGUMENT", message);
            return write_stderr_error(&output, &event);
        }
        Err(LogError::UnsafeLogFile(error)) => {
            let mut event = ErrorEvent::new("STORAGE_FAILURE", format!("unsafe log file: {error}"));
            event.recovery = "Use a private 0600 log file inside a 0700 directory owned by your user; symlinks and unsafe permissions are refused.".to_owned();
            return write_stderr_error(&output, &event);
        }
    }

    let signaling = resolved.invocation.signaling.clone();
    let action = resolved.effective_action();
    let settings = resolved.settings;
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let event = ErrorEvent::new(
                "DAEMON_FAILURE",
                format!("failed to start async runtime: {error}"),
            );
            return write_stderr_error(&output, &event);
        }
    };

    runtime.block_on(async move {
        match action {
            Action::Daemon => run_daemon(settings, output).await,
            action => run_client_action(action, settings, signaling, output).await,
        }
    })
}

/// Value-taking options active for one command and its subcommands.
struct OptionScope {
    long_value_options: BTreeSet<String>,
    short_value_options: BTreeSet<char>,
    subcommands: Vec<(String, OptionScope)>,
}

/// Determine whether clap error output should be JSON/colorless by scanning
/// arguments with clap's option-value, subcommand-scope and `--` rules.
fn error_output_flags(raw_args: &[OsString]) -> (bool, bool) {
    let root = option_scope_tree(&Cli::command(), &BTreeSet::new(), &BTreeSet::new());
    let mut scope = &root;

    let mut json = false;
    let mut no_color = false;
    let mut index = 1usize;
    while index < raw_args.len() {
        let Some(arg) = raw_args[index].to_str() else {
            index += 1;
            continue;
        };
        if arg == "--" {
            break;
        }
        let mut takes_next = false;
        if let Some(long) = arg.strip_prefix("--") {
            let (name, has_value) = match long.split_once('=') {
                Some((name, _)) => (name, true),
                None => (long, false),
            };
            if !has_value {
                match name {
                    "json" => json = true,
                    "no-color" => no_color = true,
                    _ => {}
                }
                if scope.long_value_options.contains(name) {
                    takes_next = true;
                }
            }
        } else if let Some(shorts) = arg.strip_prefix('-')
            && !shorts.is_empty()
        {
            for (position, ch) in shorts.char_indices() {
                if scope.short_value_options.contains(&ch) {
                    if position + ch.len_utf8() == shorts.len() {
                        takes_next = true;
                    }
                    break;
                }
            }
        } else if !arg.starts_with('-') {
            let next = scope.subcommands.iter().position(|(name, _)| name == arg);
            if let Some(position) = next {
                scope = &scope.subcommands[position].1;
            }
        }
        index += if takes_next { 2 } else { 1 };
    }
    (json, no_color)
}

fn option_scope_tree(
    command: &clap::Command,
    inherited_long: &BTreeSet<String>,
    inherited_short: &BTreeSet<char>,
) -> OptionScope {
    let mut long_value_options = inherited_long.clone();
    let mut short_value_options = inherited_short.clone();
    let mut child_long = inherited_long.clone();
    let mut child_short = inherited_short.clone();
    for arg in command.get_arguments() {
        if !arg.get_action().takes_values() || arg.is_require_equals_set() {
            continue;
        }
        if let Some(name) = arg.get_long() {
            long_value_options.insert(name.to_owned());
            if arg.is_global_set() {
                child_long.insert(name.to_owned());
            }
        }
        if let Some(name) = arg.get_short() {
            short_value_options.insert(name);
            if arg.is_global_set() {
                child_short.insert(name);
            }
        }
    }
    let subcommands = command
        .get_subcommands()
        .map(|subcommand| {
            (
                subcommand.get_name().to_owned(),
                option_scope_tree(subcommand, &child_long, &child_short),
            )
        })
        .collect();
    OptionScope {
        long_value_options,
        short_value_options,
        subcommands,
    }
}

fn map_log_level(level: CliLogLevel) -> RuntimeLogLevel {
    match level {
        CliLogLevel::Error => RuntimeLogLevel::Error,
        CliLogLevel::Warn => RuntimeLogLevel::Warn,
        CliLogLevel::Info => RuntimeLogLevel::Info,
        CliLogLevel::Debug => RuntimeLogLevel::Debug,
        CliLogLevel::Trace => RuntimeLogLevel::Trace,
    }
}

fn write_stderr_error(output: &Output, event: &ErrorEvent) -> i32 {
    let text = output.error_text(event);
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_all(text.as_bytes());
    let _ = stderr.flush();
    event.exit_status
}

enum StdoutError {
    BrokenPipe,
    Failure(ErrorEvent),
}

impl StdoutError {
    fn from_io(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::BrokenPipe {
            Self::BrokenPipe
        } else {
            Self::Failure(ErrorEvent::new(
                "OUTPUT_FAILURE",
                format!("failed to write output: {}", error.kind()),
            ))
        }
    }

    fn into_status(self, output: &Output) -> i32 {
        match self {
            Self::BrokenPipe => EXIT_SUCCESS,
            Self::Failure(event) => write_stderr_error(output, &event),
        }
    }
}

fn emit_stdout(_output: &Output, text: &str) -> Result<(), StdoutError> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(StdoutError::from_io)
}

fn emit_outcome(output: &Output, outcome: CommandOutcome) -> i32 {
    emit_outcome_detailed(output, outcome).0
}

/// Emit one outcome, returning its exit status and whether stdout failed.
/// Broken-pipe is a successful exit by contract but still counts as an output
/// failure so multi-step commands can stop and clean up pending daemon state.
fn emit_outcome_detailed(output: &Output, outcome: CommandOutcome) -> (i32, bool) {
    if let Some(event) = outcome.event {
        let text = match &event {
            OutputEvent::Ready(event) => output.ready_text(event),
            OutputEvent::Status(event) => output.status_text(event),
            OutputEvent::Result(event) => output.result_text(event),
        };
        if let Err(error) = emit_stdout(output, &text) {
            return (error.into_status(output), true);
        }
    }
    let mut status = outcome.exit_status;
    if let Some(error) = outcome.trailing_error {
        let code = write_stderr_error(output, &error);
        if status == 0 {
            status = code;
        }
    }
    (status, false)
}

async fn run_daemon(settings: ResolvedSettings, output: Output) -> i32 {
    let paths = match client::profile_paths(&settings.profile) {
        Ok(paths) => paths,
        Err(error) => {
            let event = render::error_event_from_ipc(&error);
            return write_stderr_error(&output, &event);
        }
    };
    let store =
        match ProfileStateStore::open(&paths, Arc::new(UnlockablePassphraseKeyProvider::new())) {
            Ok(store) => store,
            Err(error) => {
                let ipc = client::store_error_to_ipc(&error);
                let event = render::error_event_from_ipc(&ipc);
                return write_stderr_error(&output, &event);
            }
        };
    let config = match DaemonConfig::foreground(paths) {
        Ok(config) => config.with_strict_isolation(settings.privacy.strict_isolation),
        Err(error) => {
            let ipc = client::daemon_error_to_ipc(error);
            let event = render::error_event_from_ipc(&ipc);
            return write_stderr_error(&output, &event);
        }
    };
    let engine: Arc<dyn EngineHandler> = Arc::new(RuntimeEngine::production());
    let store: Arc<dyn StateStore> = Arc::new(store);
    tracing::debug!(profile = %settings.profile, "starting foreground profile daemon");
    let daemon = Daemon::new(config, engine, store);
    match daemon.run().await {
        Ok(report) => match daemon_exit_event(&report) {
            Ok(()) => EXIT_SUCCESS,
            Err(event) => write_stderr_error(&output, &event),
        },
        Err(error) => {
            let ipc = client::daemon_error_to_ipc(error);
            let event = render::error_event_from_ipc(&ipc);
            write_stderr_error(&output, &event)
        }
    }
}

/// Convert a daemon exit report into success or a daemon-failure event.
///
/// Clean idle timeouts and clean signal shutdowns exit 0. Accept-loop errors
/// and shutdown timeouts exit 9 so `Restart=on-failure` can recover a dead or
/// wedged IPC loop.
fn daemon_exit_event(report: &mxcat_runtime::DaemonExitReport) -> Result<(), ErrorEvent> {
    let status = mxcat_runtime::exit_code_for_daemon_exit(report);
    if status == EXIT_SUCCESS {
        return Ok(());
    }
    let detail = match (report.accept_error, report.shutdown_timed_out) {
        (true, true) => "accept loop failed and shutdown timed out",
        (true, false) => "accept loop failed",
        (false, true) => "shutdown timed out with tracked tasks still running",
        (false, false) => "daemon exit reported a failure",
    };
    let mut event = ErrorEvent::new(
        "DAEMON_FAILURE",
        format!("daemon exiting with failure: {detail}"),
    );
    event.exit_status = status;
    event.recovery = "Inspect the daemon logs and `mxcat doctor`; systemd `Restart=on-failure` restarts the daemon after a non-zero exit.".to_owned();
    Err(event)
}

/// Run a future unless the shared action cancellation token fires first.
async fn with_cancel<F: std::future::Future>(
    future: F,
    cancel: &CancellationToken,
) -> Option<F::Output> {
    if cancel.is_cancelled() {
        return None;
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        output = future => Some(output),
    }
}

async fn connect_or_start_cancellable(
    paths: &ProfilePaths,
    spawn_options: &DaemonSpawnOptions,
    cancel: &CancellationToken,
) -> Result<IpcClient, mxcat_runtime::IpcError> {
    match with_cancel(
        client::connect_or_start_daemon(paths, spawn_options, client::DEFAULT_DAEMON_START_TIMEOUT),
        cancel,
    )
    .await
    {
        Some(result) => result,
        None => Err(interrupted_ipc_error()),
    }
}

async fn connect_existing_cancellable(
    paths: &ProfilePaths,
    cancel: &CancellationToken,
) -> Result<Option<IpcClient>, mxcat_runtime::IpcError> {
    match with_cancel(client::connect_existing_daemon(paths), cancel).await {
        Some(result) => result,
        None => Err(interrupted_ipc_error()),
    }
}

async fn connect_client_cancellable(
    paths: &ProfilePaths,
    spawn_options: &DaemonSpawnOptions,
    cancel: &CancellationToken,
    auto_start: bool,
) -> Result<Option<IpcClient>, mxcat_runtime::IpcError> {
    if auto_start {
        connect_or_start_cancellable(paths, spawn_options, cancel)
            .await
            .map(Some)
    } else {
        connect_existing_cancellable(paths, cancel).await
    }
}

fn daemon_not_running_error() -> mxcat_runtime::IpcError {
    let mut error = mxcat_runtime::IpcError::daemon_failure(
        "profile daemon is not running and auto-start is disabled",
    );
    error.recovery =
        Some("Start the profile daemon or its systemd user unit, then retry.".to_owned());
    error
}

async fn call_or_interrupt(
    client: &mut IpcClient,
    request: IpcRequest,
    cancel: &CancellationToken,
) -> Result<IpcResult, mxcat_runtime::IpcError> {
    match with_cancel(client.call(request), cancel).await {
        Some(result) => result,
        None => Err(interrupted_ipc_error()),
    }
}

async fn ping_local_capability(
    client: &mut IpcClient,
    paths: &ProfilePaths,
    spawn_options: &DaemonSpawnOptions,
    cancel: &CancellationToken,
    auto_start: bool,
) -> Result<Vec<String>, mxcat_runtime::IpcError> {
    let mut ping = call_or_interrupt(client, IpcRequest::Ping, cancel).await;
    if matches!(&ping, Err(error) if error.code == "IPC_FAILURE") {
        // The daemon closes a connection after a protocol/feature rejection.
        // Reconnect once and re-probe capabilities before any local request.
        let reconnected = connect_client_cancellable(paths, spawn_options, cancel, auto_start)
            .await?
            .ok_or_else(daemon_not_running_error)?;
        *client = reconnected;
        ping = call_or_interrupt(client, IpcRequest::Ping, cancel).await;
    }
    match ping? {
        IpcResult::Pong {
            supported_features, ..
        } => Ok(supported_features),
        other => Err(mxcat_runtime::IpcError::daemon_failure(format!(
            "unexpected daemon health response: {other:?}"
        ))),
    }
}

fn action_needs_totp(action: &Action) -> bool {
    match action {
        Action::Twofa(_) | Action::Lock | Action::Unlock => true,
        Action::Listen(job) => job.totp.is_some(),
        Action::Connect(job) => job.totp.is_some() || job.totp_stdin,
        _ => false,
    }
}

fn action_needs_management_tty(action: &Action) -> bool {
    matches!(
        action,
        Action::Twofa(
            TotpAction::Init { .. }
                | TotpAction::Verify { .. }
                | TotpAction::Rotate { .. }
                | TotpAction::Remove { .. }
                | TotpAction::Bind { .. }
                | TotpAction::Unbind { .. }
        ) | Action::Unlock
    )
}

async fn ensure_totp_capability(
    client: &mut IpcClient,
    paths: &ProfilePaths,
    spawn_options: &DaemonSpawnOptions,
    cancel: &CancellationToken,
    auto_start: bool,
) -> Result<(), ErrorEvent> {
    let supported = ping_local_capability(client, paths, spawn_options, cancel, auto_start)
        .await
        .map_err(|error| render::error_event_from_ipc(&error))?;
    if supported
        .iter()
        .any(|feature| feature == FEATURE_AUTHZ_TOTP_V1)
    {
        return Ok(());
    }
    let mut event = ErrorEvent::new(
        "AUTH_UNSUPPORTED",
        format!(
            "daemon does not advertise the {FEATURE_AUTHZ_TOTP_V1} capability; rebuild the daemon with the `totp-v1` Cargo feature"
        ),
    );
    event.recovery =
        "Upgrade or rebuild the mxcat daemon with the `totp-v1` Cargo feature before using TOTP commands or `--2fa`/`--2fa-stdin`."
            .to_owned();
    Err(event)
}

async fn run_client_action(
    action: Action,
    settings: ResolvedSettings,
    signaling: SignalingConfig,
    output: Output,
) -> i32 {
    // Install the single action-scoped signal listener before any prompt or
    // IPC call so SIGINT/SIGTERM/SIGHUP cancel every stage with exit 130
    // instead of being deferred, swallowed or delivered as a raw signal.
    let action_signals = client::install_action_signals();
    let cancel = action_signals.token();
    let needs_totp = action_needs_totp(&action);
    if action_needs_management_tty(&action) && !client::controlling_tty_available() {
        let event = ErrorEvent::new(
            totp::AUTH_INPUT_REQUIRED,
            "a controlling terminal is required for local TOTP-QR, code, confirmation and passphrase input with echo disabled; for connections use `mxcat connect --2fa-stdin` with a protected pipe",
        );
        return write_stderr_error(&output, &event);
    }
    let spawn_options = DaemonSpawnOptions {
        profile: settings.profile.clone(),
        config_path: if settings.config_explicit {
            settings.config_path.clone()
        } else {
            None
        },
        log_level: Some(map_log_level(settings.log.level)),
        log_file: settings.log.log_file.clone(),
    };
    let paths = match client::profile_paths(&settings.profile) {
        Ok(paths) => paths,
        Err(error) => {
            let event = render::error_event_from_ipc(&error);
            return write_stderr_error(&output, &event);
        }
    };
    let is_stop_connect_only = matches!(
        &action,
        Action::Stop {
            connect_only: true,
            ..
        }
    );
    let auto_start = settings.auto_start_daemon && !is_stop_connect_only;
    let mut client =
        match connect_client_cancellable(&paths, &spawn_options, &cancel, auto_start).await {
            Ok(Some(client)) => client,
            Ok(None) if is_stop_connect_only => {
                return emit_outcome(
                    &output,
                    CommandOutcome::result("stop", "no running daemon; nothing to stop"),
                );
            }
            Ok(None) => {
                let event = render::error_event_from_ipc(&daemon_not_running_error());
                return write_stderr_error(&output, &event);
            }
            Err(error) => {
                let event = render::error_event_from_ipc(&error);
                return write_stderr_error(&output, &event);
            }
        };
    let local_mode = signaling.is_local();
    if local_mode {
        match ping_local_capability(&mut client, &paths, &spawn_options, &cancel, auto_start).await
        {
            Ok(supported_features)
                if supported_features
                    .iter()
                    .any(|feature| feature == FEATURE_LOCAL_SIGNALING_V1) => {}
            Ok(_) => {
                let event = ErrorEvent::new(
                    "LOCAL_SIGNALING_UNSUPPORTED",
                    format!(
                        "daemon does not advertise the {FEATURE_LOCAL_SIGNALING_V1} capability; rebuild the daemon with the `local-signaling` Cargo feature"
                    ),
                );
                return write_stderr_error(&output, &event);
            }
            Err(error) => {
                let event = render::error_event_from_ipc(&error);
                return write_stderr_error(&output, &event);
            }
        }
    }

    if needs_totp
        && let Err(event) =
            ensure_totp_capability(&mut client, &paths, &spawn_options, &cancel, auto_start).await
    {
        return write_stderr_error(&output, &event);
    }

    match action {
        Action::Login(spec) => {
            run_login(
                &mut client,
                &paths,
                spec.user,
                spec.homeserver,
                spec.strict_isolation,
                spec.device_name,
                &output,
                &cancel,
            )
            .await
        }
        Action::Devices => send_single(&mut client, IpcRequest::Devices, &output, &cancel).await,
        Action::Trust { device } => {
            if let Err(error) = emit_privacy_warning(&output) {
                return error.into_status(&output);
            }
            send_single(&mut client, IpcRequest::Trust { device }, &output, &cancel).await
        }
        Action::Revoke { device } => {
            send_single(&mut client, IpcRequest::Revoke { device }, &output, &cancel).await
        }
        Action::Verify { device } => {
            run_verify(&mut client, device, &output, settings.log.quiet, &cancel).await
        }
        Action::Discover(spec) => {
            if local_mode {
                let name = spec
                    .name
                    .as_ref()
                    .map(ServiceName::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let request = IpcRequest::LocalDiscover {
                    name,
                    signaling: local_signaling_wire(&signaling, LocalWireRole::Discover),
                };
                match call_or_interrupt(&mut client, request, &cancel).await {
                    Ok(result) => emit_outcome(
                        &output,
                        render::render_ipc_result_with_signaling(result, Some(&signaling)),
                    ),
                    Err(error) => {
                        let event = render::error_event_from_ipc(&error);
                        write_stderr_error(&output, &event)
                    }
                }
            } else {
                let request = IpcRequest::Discover {
                    name: spec
                        .name
                        .as_ref()
                        .map(ServiceName::as_str)
                        .map(str::to_owned),
                    discovery_timeout_ms: Some(spec.discovery_timeout.as_millis()),
                };
                send_single(&mut client, request, &output, &cancel).await
            }
        }
        Action::Listen(job) => {
            let local_hint = Some(format!("port {}", job.target.port.get()));
            let request = if local_mode {
                IpcRequest::LocalListen {
                    job: local_listen_request(&job, &signaling),
                }
            } else if let Some(factor) = job.totp.clone() {
                IpcRequest::ListenTotp {
                    job: listen_request(&job),
                    factor: Some(factor),
                }
            } else {
                IpcRequest::Listen {
                    job: listen_request(&job),
                }
            };
            run_foreground(
                &mut client,
                &paths,
                request,
                ForegroundKind::Listen { local_hint },
                &output,
                settings.log.quiet,
                settings.log.verbose,
                local_mode.then_some(&signaling),
                &cancel,
            )
            .await
        }
        Action::Connect(job) => {
            let totp_stdin = job.totp_stdin;
            let explicit_totp = job.totp.is_some() || totp_stdin;
            let request = if local_mode {
                IpcRequest::LocalConnect {
                    job: local_connect_request(&job, &signaling),
                }
            } else if explicit_totp {
                IpcRequest::ConnectTotp {
                    job: connect_request(&job),
                    stdin: totp_stdin,
                }
            } else {
                IpcRequest::Connect {
                    job: connect_request(&job),
                }
            };
            run_foreground(
                &mut client,
                &paths,
                request,
                ForegroundKind::Connect { totp_stdin },
                &output,
                settings.log.quiet,
                settings.log.verbose,
                local_mode.then_some(&signaling),
                &cancel,
            )
            .await
        }
        Action::Status => {
            send_single(
                &mut client,
                IpcRequest::Status { job: None },
                &output,
                &cancel,
            )
            .await
        }
        Action::Stop {
            selector,
            connect_only,
        } => {
            let selector = match selector {
                StopSelector::Name(name) => StopSelectorWire::Name {
                    name: name.as_str().to_owned(),
                },
                StopSelector::Job(job) => StopSelectorWire::Job { job },
            };
            if connect_only {
                stop_connect_only(&mut client, selector, &output, &cancel).await
            } else {
                send_single(&mut client, IpcRequest::Stop { selector }, &output, &cancel).await
            }
        }
        Action::Logout => send_single(&mut client, IpcRequest::Logout, &output, &cancel).await,
        Action::Twofa(action) => run_totp_management(&mut client, action, &output, &cancel).await,
        Action::Lock => match call_or_interrupt(&mut client, IpcRequest::Lock, &cancel).await {
            Ok(result) => emit_outcome(&output, render::render_ipc_result(result)),
            Err(error) => {
                let event = render::error_event_from_ipc(&error);
                write_stderr_error(&output, &event)
            }
        },
        Action::Unlock => run_unlock(&mut client, &output, &cancel).await,
        Action::Doctor { network } => {
            let config_path = if settings.config_explicit {
                match settings
                    .config_path
                    .as_deref()
                    .map(|path| {
                        let absolute = std::path::absolute(path).map_err(|error| {
                            mxcat_runtime::IpcError::invalid_request(format!(
                                "cannot resolve config path: {}",
                                error.kind()
                            ))
                        })?;
                        WirePath::from_path(&absolute)
                    })
                    .transpose()
                {
                    Ok(path) => path,
                    Err(error) => {
                        let event = render::error_event_from_ipc(&error);
                        return write_stderr_error(&output, &event);
                    }
                }
            } else {
                None
            };
            send_single(
                &mut client,
                IpcRequest::Doctor {
                    network,
                    config_path,
                },
                &output,
                &cancel,
            )
            .await
        }
        Action::Approver(action) => {
            let request = match action {
                ApproverAction::Add { device } => IpcRequest::ApproverAdd { device },
                ApproverAction::List => IpcRequest::ApproverList,
                ApproverAction::Remove { device } => IpcRequest::ApproverRemove { device },
            };
            send_single(&mut client, request, &output, &cancel).await
        }
        Action::RequestAccess { device } => {
            send_single(
                &mut client,
                IpcRequest::RequestAccess { device },
                &output,
                &cancel,
            )
            .await
        }
        Action::Approvals => {
            send_single(&mut client, IpcRequest::Approvals, &output, &cancel).await
        }
        Action::Approve { request } => {
            send_single(
                &mut client,
                IpcRequest::Approve { request },
                &output,
                &cancel,
            )
            .await
        }
        Action::Deny { request } => {
            send_single(&mut client, IpcRequest::Deny { request }, &output, &cancel).await
        }
        Action::Completions { .. } => unreachable!("completions are handled before the daemon"),
        Action::Daemon => unreachable!("daemon is handled separately"),
    }
}

async fn send_single(
    client: &mut IpcClient,
    request: IpcRequest,
    output: &Output,
    cancel: &CancellationToken,
) -> i32 {
    match call_with_unlock(client, request, cancel).await {
        Ok(result) => emit_outcome(output, render::render_ipc_result(result)),
        Err(error) => {
            let event = render::error_event_from_ipc(&error);
            write_stderr_error(output, &event)
        }
    }
}

async fn stop_connect_only(
    client: &mut IpcClient,
    selector: StopSelectorWire,
    output: &Output,
    cancel: &CancellationToken,
) -> i32 {
    match call_or_interrupt(client, IpcRequest::Stop { selector }, cancel).await {
        Ok(result) => emit_outcome(output, render::render_ipc_result(result)),
        Err(error) if error.code == "NOT_FOUND" => emit_outcome(
            output,
            CommandOutcome::result("stop", "no matching job; already stopped"),
        ),
        Err(error) => {
            let event = render::error_event_from_ipc(&error);
            write_stderr_error(output, &event)
        }
    }
}

async fn call_with_unlock(
    client: &mut IpcClient,
    request: IpcRequest,
    cancel: &CancellationToken,
) -> Result<IpcResult, mxcat_runtime::IpcError> {
    match call_or_interrupt(client, request.clone(), cancel).await {
        Err(error) if error.code == "STORE_LOCKED" => {
            unlock_locked_store(client, error, cancel).await?;
            call_or_interrupt(client, request, cancel).await
        }
        other => other,
    }
}

async fn unlock_locked_store(
    client: &mut IpcClient,
    locked_error: mxcat_runtime::IpcError,
    cancel: &CancellationToken,
) -> Result<(), mxcat_runtime::IpcError> {
    let passphrase =
        match prompt_passphrase_signal("Matrix profile store passphrase: ", cancel).await {
            Ok(Some(passphrase)) => passphrase,
            Ok(None) => return Err(locked_error),
            Err(event) if event.code == "INTERRUPTED" => {
                return Err(interrupted_ipc_error());
            }
            Err(event) if event.code == totp::INVALID_REQUEST => {
                return Err(mxcat_runtime::IpcError::invalid_request(event.message));
            }
            Err(_) => return Err(locked_error),
        };
    call_or_interrupt(client, IpcRequest::Unlock { passphrase }, cancel).await?;
    Ok(())
}

const MANAGEMENT_CODE_TIMEOUT: Duration = Duration::from_secs(300);

fn input_error_event(error: TotpInputError) -> ErrorEvent {
    ErrorEvent::new(error.code(), error.message())
}

fn interrupted_event(message: &str) -> ErrorEvent {
    ErrorEvent::new("INTERRUPTED", message)
}

fn interrupted_ipc_error() -> mxcat_runtime::IpcError {
    let mut error = mxcat_runtime::IpcError::new(
        "INTERRUPTED",
        "interrupted by signal",
        mxcat_core::ExitStatus::InvalidInput,
        false,
    );
    error.exit_status = EXIT_INTERRUPTED as u8;
    error
}

async fn prompt_passphrase_signal(
    prompt: &str,
    cancel: &CancellationToken,
) -> Result<Option<SecretText>, ErrorEvent> {
    let prompt = prompt.to_owned();
    match client::run_prompt_with_cancel(cancel.clone(), move |cancel| {
        client::prompt_passphrase_blocking(&prompt, &cancel)
    })
    .await
    {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => {
            let message = if error.kind() == io::ErrorKind::InvalidInput {
                error.to_string()
            } else {
                "failed to read the passphrase from the controlling terminal".to_owned()
            };
            Err(ErrorEvent::new(totp::INVALID_REQUEST, message))
        }
        Err(client::PromptInterrupted) => {
            Err(interrupted_event("interrupted; no input was accepted"))
        }
    }
}

/// Acquire a TOTP code and, after an on-demand unlocked retry, prompt for a
/// fresh code instead of replaying the pre-unlock one.
async fn call_with_unlock_and_fresh_code<F>(
    client: &mut IpcClient,
    prompt: &str,
    cancel: &CancellationToken,
    build: F,
) -> Result<IpcResult, ErrorEvent>
where
    F: Fn(SecretText) -> IpcRequest,
{
    let code = acquire_tty_code(prompt.to_owned(), MANAGEMENT_CODE_TIMEOUT, cancel).await?;
    match call_or_interrupt(client, build(code), cancel).await {
        Ok(result) => Ok(result),
        Err(error) if error.code == "STORE_LOCKED" => {
            unlock_locked_store(client, error, cancel)
                .await
                .map_err(|error| render::error_event_from_ipc(&error))?;
            let code = acquire_tty_code(prompt.to_owned(), MANAGEMENT_CODE_TIMEOUT, cancel).await?;
            call_or_interrupt(client, build(code), cancel)
                .await
                .map_err(|error| render::error_event_from_ipc(&error))
        }
        Err(error) => Err(render::error_event_from_ipc(&error)),
    }
}

async fn acquire_tty_code(
    prompt: String,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<SecretText, ErrorEvent> {
    let result = client::run_prompt_with_cancel(cancel.clone(), move |cancel| {
        totp::prompt_totp_code_tty_blocking(&prompt, timeout, &cancel)
    })
    .await
    .map_err(|client::PromptInterrupted| {
        interrupted_event("interrupted; no TOTP code was accepted")
    })?;
    match result {
        Ok(Some(code)) => Ok(code),
        Ok(None) => Err(input_error_event(TotpInputError::NoTerminal)),
        Err(error) => Err(input_error_event(error)),
    }
}

async fn prompt_required_passphrase(
    prompt: &str,
    cancel: &CancellationToken,
) -> Result<SecretText, ErrorEvent> {
    match prompt_passphrase_signal(prompt, cancel).await? {
        Some(passphrase) if !passphrase.is_empty() => Ok(passphrase),
        _ => Err(ErrorEvent::new(
            totp::AUTH_INPUT_REQUIRED,
            "a controlling terminal and a non-empty passphrase are required for local TOTP administration",
        )),
    }
}

enum AdminReauth {
    /// OS-keyring reauthentication used only for normal rotation, which still
    /// requires a current authenticator code. Administrative bind/unbind and
    /// recovery reject the keyring backend.
    Keyring,
    /// Passphrase-backed vault reauthentication requires a non-empty passphrase.
    Passphrase(SecretText),
}

async fn resolve_admin_reauth(
    client: &mut IpcClient,
    require_user_presence: bool,
    cancel: &CancellationToken,
) -> Result<AdminReauth, ErrorEvent> {
    let result = call_or_interrupt(client, IpcRequest::TotpList, cancel)
        .await
        .map_err(|error| render::error_event_from_ipc(&error))?;
    let IpcResult::TotpList { backend, .. } = result else {
        return Err(ErrorEvent::new(
            "INVALID_REQUEST",
            "daemon returned an unexpected TOTP list response while checking the vault backend",
        ));
    };
    match backend.as_str() {
        "keyring" if require_user_presence => Err(ErrorEvent::new(
            "AUTH_UNSUPPORTED",
            "OS user-presence reauthentication is unavailable for the keyring vault; local TOTP administration requires a passphrase-backed vault",
        )
        .with_recovery(
            "Use a passphrase-backed TOTP vault for local bind/unbind/recovery administration; a bare OS keyring read is not treated as user-presence reauthentication.",
        )),
        "keyring" => Ok(AdminReauth::Keyring),
        "passphrase" => {
            let passphrase = prompt_required_passphrase(
                "Vault passphrase for local TOTP administration: ",
                cancel,
            )
            .await?;
            Ok(AdminReauth::Passphrase(passphrase))
        }
        _ => Err(ErrorEvent::new(
            "AUTH_UNSUPPORTED",
            "daemon reported an unsupported TOTP vault backend",
        )),
    }
}

async fn call_admin<F>(
    client: &mut IpcClient,
    reauth: &AdminReauth,
    build: F,
    cancel: &CancellationToken,
) -> Result<IpcResult, mxcat_runtime::IpcError>
where
    F: Fn(Option<&SecretText>) -> IpcRequest,
{
    match reauth {
        AdminReauth::Passphrase(passphrase) => {
            call_with_admin_unlock(client, passphrase, |reauth| build(Some(reauth)), cancel).await
        }
        AdminReauth::Keyring => call_or_interrupt(client, build(None), cancel).await,
    }
}

fn confirmation_result(
    result: Result<io::Result<Option<bool>>, client::PromptInterrupted>,
    unchanged: &str,
) -> Result<(), ErrorEvent> {
    let result = result.map_err(|client::PromptInterrupted| {
        interrupted_event("interrupted; local confirmation was cancelled")
    })?;
    match result {
        Ok(Some(true)) => Ok(()),
        Ok(Some(false)) => Err(ErrorEvent::new(
            "AUTH_DENIED",
            format!("local confirmation was declined; {unchanged} was not changed"),
        )),
        Ok(None) => Err(ErrorEvent::new(
            totp::AUTH_INPUT_REQUIRED,
            "a controlling terminal is required for local administrative confirmation",
        )),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Err(interrupted_event(
            "interrupted; local confirmation was cancelled",
        )),
        Err(_) => Err(ErrorEvent::new(
            totp::INVALID_REQUEST,
            "failed to read local confirmation from the controlling terminal",
        )),
    }
}

async fn prompt_required_confirmation(
    prompt: &str,
    unchanged: &str,
    cancel: &CancellationToken,
) -> Result<(), ErrorEvent> {
    let result = client::prompt_local_confirmation_async(prompt, cancel.clone()).await;
    confirmation_result(result, unchanged)
}

async fn cancel_pending_enrollment(client: &mut IpcClient, enrollment_id: String, nonce: String) {
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        client.call(IpcRequest::TotpInitCancel {
            enrollment_id,
            nonce,
        }),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn finish_enrollment_flow(
    client: &mut IpcClient,
    enrollment_id: String,
    nonce: String,
    name: String,
    expires_in_ms: u64,
    rotate: bool,
    warning: Option<String>,
    output: &Output,
    cancel: &CancellationToken,
) -> i32 {
    let started = IpcResult::TotpEnrollmentStarted {
        enrollment_id: enrollment_id.clone(),
        nonce: String::new(),
        name: name.clone(),
        expires_in_ms,
        warning: None,
    };
    let (status, output_failed) = emit_outcome_detailed(output, render::render_ipc_result(started));
    if output_failed || status != 0 {
        cancel_pending_enrollment(client, enrollment_id, nonce).await;
        return status;
    }

    if let Some(warning) = warning
        && let Err(error) = totp::write_warning_tty(&warning)
    {
        cancel_pending_enrollment(client, enrollment_id, nonce).await;
        let event = if error.is_no_terminal() {
            ErrorEvent::new(totp::AUTH_INPUT_REQUIRED, error.message())
        } else {
            input_error_event(error)
        };
        return write_stderr_error(output, &event);
    }

    let qr = match with_cancel(
        client.call_with_private(IpcRequest::TotpEnrollmentQr {
            enrollment_id: enrollment_id.clone(),
            nonce: nonce.clone(),
        }),
        cancel,
    )
    .await
    {
        None => {
            cancel_pending_enrollment(client, enrollment_id, nonce).await;
            let event = interrupted_event("interrupted; TOTP enrollment was cancelled");
            return write_stderr_error(output, &event);
        }
        Some(Ok((result, private))) => {
            match totp::validate_private_enrollment_qr(result, private, &enrollment_id) {
                Ok(private) => private,
                Err(message) => {
                    cancel_pending_enrollment(client, enrollment_id, nonce).await;
                    let event = ErrorEvent::new(totp::INVALID_REQUEST, message);
                    return write_stderr_error(output, &event);
                }
            }
        }
        Some(Err(error)) => {
            cancel_pending_enrollment(client, enrollment_id, nonce).await;
            let event = render::error_event_from_ipc(&error);
            return write_stderr_error(output, &event);
        }
    };
    if let Err(error) = totp::write_enrollment_qr_tty(qr.payload()) {
        drop(qr);
        cancel_pending_enrollment(client, enrollment_id, nonce).await;
        let event = if error.is_no_terminal() {
            ErrorEvent::new(totp::AUTH_INPUT_REQUIRED, error.message())
        } else {
            input_error_event(error)
        };
        return write_stderr_error(output, &event);
    }
    drop(qr);

    let timeout = Duration::from_millis(expires_in_ms.clamp(1, 300_000));
    let code = match acquire_tty_code(
        format!("Authenticator code for {name} [input hidden]: "),
        timeout,
        cancel,
    )
    .await
    {
        Ok(code) => code,
        Err(event) => {
            cancel_pending_enrollment(client, enrollment_id, nonce).await;
            return write_stderr_error(output, &event);
        }
    };

    let request = if rotate {
        IpcRequest::TotpRotateConfirm {
            enrollment_id: enrollment_id.clone(),
            nonce: nonce.clone(),
            code,
        }
    } else {
        IpcRequest::TotpInitConfirm {
            enrollment_id: enrollment_id.clone(),
            nonce: nonce.clone(),
            code,
        }
    };
    match call_or_interrupt(client, request, cancel).await {
        Ok(result) => emit_outcome(output, render::render_ipc_result(result)),
        Err(error) => {
            cancel_pending_enrollment(client, enrollment_id, nonce).await;
            let event = render::error_event_from_ipc(&error);
            write_stderr_error(output, &event)
        }
    }
}

async fn run_totp_management(
    client: &mut IpcClient,
    action: TotpAction,
    output: &Output,
    cancel: &CancellationToken,
) -> i32 {
    match action {
        TotpAction::Init {
            name,
            issuer,
            account,
        } => {
            let started = match call_with_unlock(
                client,
                IpcRequest::TotpInit {
                    name,
                    issuer,
                    account,
                },
                cancel,
            )
            .await
            {
                Ok(result) => result,
                Err(error) => {
                    let event = render::error_event_from_ipc(&error);
                    return write_stderr_error(output, &event);
                }
            };
            match started {
                IpcResult::TotpEnrollmentStarted {
                    enrollment_id,
                    nonce,
                    name,
                    expires_in_ms,
                    warning,
                } => {
                    finish_enrollment_flow(
                        client,
                        enrollment_id,
                        nonce,
                        name,
                        expires_in_ms,
                        false,
                        warning,
                        output,
                        cancel,
                    )
                    .await
                }
                other => emit_outcome(output, render::render_ipc_result(other)),
            }
        }
        TotpAction::List => match call_or_interrupt(client, IpcRequest::TotpList, cancel).await {
            Ok(result) => {
                let warning = match &result {
                    IpcResult::TotpList {
                        clock_jump_warning, ..
                    } => clock_jump_warning.clone(),
                    _ => None,
                };
                let status = emit_outcome(output, render::render_ipc_result(result));
                if status == 0
                    && let Some(warning) = warning
                {
                    let event = ResultEvent::new("warning", render::escape_control(&warning));
                    let text = output.result_text(&event);
                    if let Err(error) = emit_stdout(output, &text) {
                        return error.into_status(output);
                    }
                }
                status
            }
            Err(error) => {
                let event = render::error_event_from_ipc(&error);
                write_stderr_error(output, &event)
            }
        },
        TotpAction::Verify { name } => {
            let prompt = format!("Authenticator code for {name} [input hidden]: ");
            let result = call_with_unlock_and_fresh_code(client, &prompt, cancel, |code| {
                IpcRequest::TotpVerify {
                    name: name.clone(),
                    code,
                }
            })
            .await;
            match result {
                Ok(result) => emit_outcome(output, render::render_ipc_result(result)),
                Err(event) => write_stderr_error(output, &event),
            }
        }
        TotpAction::Rotate {
            name,
            issuer,
            account,
            recovery,
        } => {
            let reauth = match resolve_admin_reauth(client, recovery, cancel).await {
                Ok(reauth) => reauth,
                Err(event) => return write_stderr_error(output, &event),
            };
            let current_code = if recovery {
                None
            } else {
                match acquire_tty_code(
                    format!("Current authenticator code for {name} [input hidden]: "),
                    MANAGEMENT_CODE_TIMEOUT,
                    cancel,
                )
                .await
                {
                    Ok(code) => Some(code),
                    Err(event) => return write_stderr_error(output, &event),
                }
            };
            let started = match call_admin(
                client,
                &reauth,
                |admin_reauth| {
                    totp::rotate_begin_request(
                        &name,
                        issuer.as_deref(),
                        account.as_deref(),
                        recovery,
                        current_code.as_ref(),
                        admin_reauth,
                    )
                },
                cancel,
            )
            .await
            {
                Ok(result) => result,
                Err(error) => {
                    let event = render::error_event_from_ipc(&error);
                    return write_stderr_error(output, &event);
                }
            };
            match started {
                IpcResult::TotpEnrollmentStarted {
                    enrollment_id,
                    nonce,
                    name,
                    expires_in_ms,
                    warning,
                } => {
                    finish_enrollment_flow(
                        client,
                        enrollment_id,
                        nonce,
                        name,
                        expires_in_ms,
                        true,
                        warning,
                        output,
                        cancel,
                    )
                    .await
                }
                other => emit_outcome(output, render::render_ipc_result(other)),
            }
        }
        TotpAction::Remove { name } => {
            if let Err(event) = prompt_required_confirmation(
                &format!("Remove TOTP profile {name}? [y/N] "),
                "TOTP profile",
                cancel,
            )
            .await
            {
                return write_stderr_error(output, &event);
            }
            let prompt = format!("Authenticator code for {name} [input hidden]: ");
            let result = call_with_unlock_and_fresh_code(client, &prompt, cancel, |code| {
                IpcRequest::TotpRemove {
                    name: name.clone(),
                    code,
                    confirmed: true,
                }
            })
            .await;
            match result {
                Ok(result) => emit_outcome(output, render::render_ipc_result(result)),
                Err(event) => write_stderr_error(output, &event),
            }
        }
        TotpAction::Bind { service, factor } => {
            let reauth = match resolve_admin_reauth(client, true, cancel).await {
                Ok(reauth) => reauth,
                Err(event) => return write_stderr_error(output, &event),
            };
            match call_admin(
                client,
                &reauth,
                |admin_reauth| IpcRequest::TotpBind {
                    service: service.as_str().to_owned(),
                    factor: factor.clone(),
                    reauth: admin_reauth.map(|value| SecretText::new(value.expose().to_owned())),
                },
                cancel,
            )
            .await
            {
                Ok(result) => emit_outcome(output, render::render_ipc_result(result)),
                Err(error) => {
                    let event = render::error_event_from_ipc(&error);
                    write_stderr_error(output, &event)
                }
            }
        }
        TotpAction::Unbind { service } => {
            if let Err(event) = prompt_required_confirmation(
                &format!("Unbind service {service} from its TOTP factor? [y/N] "),
                "service binding",
                cancel,
            )
            .await
            {
                return write_stderr_error(output, &event);
            }
            let reauth = match resolve_admin_reauth(client, true, cancel).await {
                Ok(reauth) => reauth,
                Err(event) => return write_stderr_error(output, &event),
            };
            match call_admin(
                client,
                &reauth,
                |admin_reauth| IpcRequest::TotpUnbind {
                    service: service.as_str().to_owned(),
                    reauth: admin_reauth.map(|value| SecretText::new(value.expose().to_owned())),
                    confirmed: true,
                },
                cancel,
            )
            .await
            {
                Ok(result) => emit_outcome(output, render::render_ipc_result(result)),
                Err(error) => {
                    let event = render::error_event_from_ipc(&error);
                    write_stderr_error(output, &event)
                }
            }
        }
    }
}

async fn run_unlock(client: &mut IpcClient, output: &Output, cancel: &CancellationToken) -> i32 {
    let passphrase = match prompt_passphrase_signal(
        "Profile store and TOTP vault passphrase: ",
        cancel,
    )
    .await
    {
        Ok(Some(passphrase)) if !passphrase.is_empty() => passphrase,
        Ok(_) => {
            let event = ErrorEvent::new(
                totp::AUTH_INPUT_REQUIRED,
                "a controlling terminal and a non-empty passphrase are required to unlock the profile and TOTP vault",
            );
            return write_stderr_error(output, &event);
        }
        Err(event) => return write_stderr_error(output, &event),
    };
    match call_or_interrupt(client, IpcRequest::Unlock { passphrase }, cancel).await {
        Ok(result) => emit_outcome(output, render::render_ipc_result(result)),
        Err(error) => {
            let event = render::error_event_from_ipc(&error);
            write_stderr_error(output, &event)
        }
    }
}

async fn call_with_admin_unlock<F>(
    client: &mut IpcClient,
    admin_passphrase: &SecretText,
    build: F,
    cancel: &CancellationToken,
) -> Result<IpcResult, mxcat_runtime::IpcError>
where
    F: Fn(&SecretText) -> IpcRequest,
{
    match call_or_interrupt(client, build(admin_passphrase), cancel).await {
        Err(error) if error.code == "STORE_LOCKED" => {
            let unlock_passphrase = SecretText::new(admin_passphrase.expose().to_owned());
            call_or_interrupt(
                client,
                IpcRequest::Unlock {
                    passphrase: unlock_passphrase,
                },
                cancel,
            )
            .await?;
            call_or_interrupt(client, build(admin_passphrase), cancel).await
        }
        other => other,
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn emit_privacy_warning(output: &Output) -> Result<(), StdoutError> {
    let event = ResultEvent::new("warning", SCOPE_WARNING);
    let text = output.result_text(&event);
    emit_stdout(output, &text)
}

const LOGIN_CANCEL_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoginCancelStatus {
    Cancelled,
    NotPending,
    Unacknowledged,
}

fn classify_login_cancel_result(
    result: Result<Result<IpcResult, mxcat_runtime::IpcError>, tokio::time::error::Elapsed>,
) -> LoginCancelStatus {
    match result {
        Ok(Ok(IpcResult::LoginCancelled { .. })) => LoginCancelStatus::Cancelled,
        Ok(Ok(IpcResult::LoginNotPending { .. })) => LoginCancelStatus::NotPending,
        Ok(Ok(_)) | Ok(Err(_)) | Err(_) => LoginCancelStatus::Unacknowledged,
    }
}

async fn login_cancel_bounded(client: &mut IpcClient, login_id: &str) -> LoginCancelStatus {
    let result = tokio::time::timeout(
        LOGIN_CANCEL_TIMEOUT,
        client.call(IpcRequest::LoginCancel {
            login_id: login_id.to_owned(),
        }),
    )
    .await;
    classify_login_cancel_result(result)
}

async fn login_cancel_bounded_fresh(paths: &ProfilePaths, login_id: &str) -> LoginCancelStatus {
    let result = tokio::time::timeout(LOGIN_CANCEL_TIMEOUT, async {
        let mut cancel_client = IpcClient::connect(&paths.socket_path).await?;
        cancel_client
            .call(IpcRequest::LoginCancel {
                login_id: login_id.to_owned(),
            })
            .await
    })
    .await;
    classify_login_cancel_result(result)
}

fn login_interrupted_status(output: &Output, status: LoginCancelStatus) -> i32 {
    let message = match status {
        LoginCancelStatus::Cancelled => "login cancelled; no session was stored",
        LoginCancelStatus::NotPending => {
            "login interrupted; no pending login flow was cancelled (the login may have completed)"
        }
        LoginCancelStatus::Unacknowledged => {
            "login interrupted; login cancellation was not acknowledged"
        }
    };
    let event = ErrorEvent::new("INTERRUPTED", message);
    write_stderr_error(output, &event)
}

#[allow(clippy::too_many_arguments)]
async fn run_login(
    client: &mut IpcClient,
    paths: &ProfilePaths,
    user: String,
    homeserver: Option<String>,
    strict_isolation: bool,
    device_name: Option<String>,
    output: &Output,
    cancel: &CancellationToken,
) -> i32 {
    if let Err(error) = emit_privacy_warning(output) {
        return error.into_status(output);
    }
    let passphrase =
        match prompt_passphrase_signal("Matrix profile store passphrase: ", cancel).await {
            Ok(passphrase) => passphrase,
            Err(event) => return write_stderr_error(output, &event),
        };
    let request = IpcRequest::Login {
        user,
        homeserver,
        passphrase,
        strict_isolation,
        device_name,
    };
    let result = match with_cancel(client.call(request), cancel).await {
        Some(Ok(result)) => result,
        Some(Err(error)) => {
            let event = render::error_event_from_ipc(&error);
            return write_stderr_error(output, &event);
        }
        None => {
            // No login_id has been received yet. Returning drops the IPC
            // connection; the daemon binds the pending flow to that connection
            // and cancels it on disconnect.
            let event = ErrorEvent::new(
                "INTERRUPTED",
                "login interrupted; pending login flow was closed",
            );
            return write_stderr_error(output, &event);
        }
    };
    let started_login_id = match &result {
        IpcResult::LoginStarted {
            login_id: Some(login_id),
            ..
        } => Some(login_id.clone()),
        _ => None,
    };
    let (status, output_failed) =
        emit_outcome_detailed(output, render::render_ipc_result(result.clone()));
    if output_failed {
        if let Some(login_id) = &started_login_id {
            let _ = login_cancel_bounded(client, login_id).await;
        }
        return status;
    }
    if status != 0 {
        if let Some(login_id) = &started_login_id {
            let _ = login_cancel_bounded(client, login_id).await;
        }
        return status;
    }
    let IpcResult::LoginStarted {
        login_id: Some(login_id),
        verification_uri: Some(_),
        interval_ms,
        expires_at_ms,
        ..
    } = &result
    else {
        if let Some(login_id) = &started_login_id {
            let _ = login_cancel_bounded(client, login_id).await;
        }
        return EXIT_SUCCESS;
    };
    let login_id = login_id.clone();
    let mut next_poll_ms = now_ms().saturating_add(interval_ms.unwrap_or(5_000));
    let mut expires_at_ms = expires_at_ms.unwrap_or_else(|| now_ms().saturating_add(600_000));
    loop {
        if cancel.is_cancelled() {
            let acknowledged = login_cancel_bounded(client, &login_id).await;
            return login_interrupted_status(output, acknowledged);
        }
        let now = now_ms();
        if now >= expires_at_ms {
            let _ = login_cancel_bounded(client, &login_id).await;
            let event = ErrorEvent::new("LOGIN_EXPIRED", "login expired before it was completed");
            return write_stderr_error(output, &event);
        }
        let wait_ms = next_poll_ms
            .saturating_sub(now)
            .max(10)
            .min(expires_at_ms.saturating_sub(now).max(1));
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                let acknowledged = login_cancel_bounded(client, &login_id).await;
                return login_interrupted_status(output, acknowledged);
            }
            _ = tokio::time::sleep_until(deadline) => {}
        }
        if now_ms() >= expires_at_ms {
            let _ = login_cancel_bounded(client, &login_id).await;
            let event = ErrorEvent::new("LOGIN_EXPIRED", "login expired before it was completed");
            return write_stderr_error(output, &event);
        }
        let poll_result = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                // The in-flight poll future is dropped, so the original
                // connection is no longer synchronized. Cancel the known flow
                // over a fresh bounded connection and let the original
                // connection close trigger daemon disconnect cleanup too.
                let acknowledged = login_cancel_bounded_fresh(paths, &login_id).await;
                return login_interrupted_status(output, acknowledged);
            }
            result = client.call(IpcRequest::LoginPoll {
                login_id: login_id.clone(),
            }) => result,
        };
        match poll_result {
            Ok(IpcResult::LoginPending {
                next_poll_at_ms,
                interval_ms,
                expires_at_ms: new_expires,
                ..
            }) => {
                next_poll_ms = next_poll_at_ms.max(now_ms().saturating_add(10));
                expires_at_ms = new_expires;
                let _ = interval_ms;
            }
            Ok(result @ IpcResult::LoginCompleted { .. }) => {
                return emit_outcome(output, render::render_ipc_result(result));
            }
            Ok(other) => {
                let _ = login_cancel_bounded(client, &login_id).await;
                return emit_outcome(output, render::render_ipc_result(other));
            }
            Err(error) => {
                let _ = login_cancel_bounded(client, &login_id).await;
                let event = render::error_event_from_ipc(&error);
                return write_stderr_error(output, &event);
            }
        }
    }
}

const VERIFY_POLL_INTERVAL_MS: u64 = 200;

fn verification_waiting_message(state: &str) -> String {
    match state {
        "requested" => {
            "waiting for verification request to be accepted on the other device".to_owned()
        }
        "accepted" => {
            "verification request accepted on the other device; waiting for SAS symbols".to_owned()
        }
        "confirmed" => {
            "SAS symbols confirmed; waiting for the other device to complete verification"
                .to_owned()
        }
        "done" => "verification completed".to_owned(),
        other => format!("verification state {other}"),
    }
}

async fn cancel_verification(client: &mut IpcClient, device: &str) {
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        client.call(IpcRequest::VerifyCancel {
            device: device.to_owned(),
        }),
    )
    .await;
}

fn interrupted_verification(output: &Output) -> i32 {
    let mut event = ErrorEvent::new("INTERRUPTED", "verification cancelled");
    event.exit_status = EXIT_INTERRUPTED;
    write_stderr_error(output, &event)
}

fn interactive_required(output: &Output, detail: &str) -> i32 {
    let event = ErrorEvent::new(
        "VERIFICATION_INTERACTIVE_REQUIRED",
        format!("{detail}; refusing to auto-confirm outside a controlling terminal"),
    );
    write_stderr_error(output, &event)
}

fn emit_verify_waiting(output: &Output, state: &str) -> Result<(), StdoutError> {
    let event = ResultEvent::new("verify_waiting", verification_waiting_message(state));
    let text = output.result_text(&event);
    emit_stdout(output, &text)
}

async fn run_verify(
    client: &mut IpcClient,
    device: String,
    output: &Output,
    quiet: bool,
    cancel: &CancellationToken,
) -> i32 {
    let start = match call_with_unlock(
        client,
        IpcRequest::Verify {
            device: device.clone(),
        },
        cancel,
    )
    .await
    {
        Ok(result) => result,
        Err(error) => {
            if error.code == "INTERRUPTED" {
                return interrupted_verification(output);
            }
            let event = render::error_event_from_ipc(&error);
            return write_stderr_error(output, &event);
        }
    };
    let mut last_state = match &start {
        IpcResult::VerifyWaiting { state, .. } => {
            if !quiet && let Err(error) = emit_verify_waiting(output, state) {
                return error.into_status(output);
            }
            Some(state.clone())
        }
        other => return emit_outcome(output, render::render_ipc_result((*other).clone())),
    };
    let has_tty = client::controlling_tty_available();
    let mut prompted = false;
    loop {
        if cancel.is_cancelled() {
            cancel_verification(client, &device).await;
            return interrupted_verification(output);
        }
        let poll_result = call_with_unlock(
            client,
            IpcRequest::VerifyPoll {
                device: device.clone(),
                include_symbols: has_tty,
            },
            cancel,
        )
        .await;
        let poll = match poll_result {
            Ok(result) => result,
            Err(error) => {
                if error.code == "INTERRUPTED" {
                    cancel_verification(client, &device).await;
                    return interrupted_verification(output);
                }
                let event = render::error_event_from_ipc(&error);
                return write_stderr_error(output, &event);
            }
        };
        match poll {
            IpcResult::VerifyWaiting { state, .. } => {
                if last_state.as_deref() != Some(state.as_str()) {
                    if !quiet && let Err(error) = emit_verify_waiting(output, &state) {
                        return error.into_status(output);
                    }
                    last_state = Some(state);
                }
            }
            IpcResult::VerifyPromptReady { .. } => {
                return interactive_required(
                    output,
                    "SAS symbols require interactive confirmation on the controlling terminal",
                );
            }
            IpcResult::VerifyPrompt {
                emojis, decimals, ..
            } => {
                if prompted {
                    cancel_verification(client, &device).await;
                    let event = ErrorEvent::new(
                        "VERIFICATION_UNSUPPORTED",
                        format!(
                            "daemon returned a repeated SAS verification prompt for device {device} after confirmation"
                        ),
                    );
                    return write_stderr_error(output, &event);
                }
                if !quiet {
                    let event = ResultEvent::new(
                        "verify_prompt",
                        format!(
                            "SAS symbols are ready for device {device}; compare them on the controlling terminal and confirm"
                        ),
                    );
                    let text = output.result_text(&event);
                    if let Err(error) = emit_stdout(output, &text) {
                        return error.into_status(output);
                    }
                }
                let Some(preamble) = render::format_sas_prompt(&emojis, &decimals) else {
                    let event = ErrorEvent::new(
                        "VERIFICATION_UNSUPPORTED",
                        "SAS symbols returned an unexpected number of values",
                    );
                    return write_stderr_error(output, &event);
                };
                let answer = client::prompt_verify_confirmation(&preamble, cancel.clone()).await;
                if cancel.is_cancelled()
                    || matches!(&answer, Err(error) if error.kind() == io::ErrorKind::Interrupted)
                {
                    cancel_verification(client, &device).await;
                    return interrupted_verification(output);
                }
                let confirm = match answer {
                    Ok(Some(answer)) => answer,
                    Ok(None) => {
                        return interactive_required(
                            output,
                            "a controlling terminal is required to compare SAS symbols",
                        );
                    }
                    Err(error) => {
                        return interactive_required(
                            output,
                            &format!("failed to read SAS confirmation: {}", error.kind()),
                        );
                    }
                };
                prompted = true;
                let response_result = call_with_unlock(
                    client,
                    IpcRequest::VerifyRespond {
                        device: device.clone(),
                        confirm,
                    },
                    cancel,
                )
                .await;
                let response = match response_result {
                    Ok(result) => result,
                    Err(error) => {
                        if error.code == "INTERRUPTED" {
                            cancel_verification(client, &device).await;
                            return interrupted_verification(output);
                        }
                        let event = render::error_event_from_ipc(&error);
                        return write_stderr_error(output, &event);
                    }
                };
                if let IpcResult::VerifyWaiting { state, .. } = &response {
                    if last_state.as_deref() != Some(state.as_str()) {
                        if !quiet && let Err(error) = emit_verify_waiting(output, state) {
                            return error.into_status(output);
                        }
                        last_state = Some(state.clone());
                    }
                } else {
                    return emit_outcome(output, render::render_ipc_result(response));
                }
            }
            IpcResult::VerifyCompleted { device } => {
                return emit_outcome(
                    output,
                    render::render_ipc_result(IpcResult::VerifyCompleted { device }),
                );
            }
            IpcResult::VerifyCancelled { device } => {
                return emit_outcome(
                    output,
                    render::render_ipc_result(IpcResult::VerifyCancelled { device }),
                );
            }
            other => return emit_outcome(output, render::render_ipc_result(other)),
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                cancel_verification(client, &device).await;
                return interrupted_verification(output);
            }
            () = tokio::time::sleep(Duration::from_millis(VERIFY_POLL_INTERVAL_MS)) => {}
        }
    }
}

const ACCEPTED_LISTENER_STOP_TIMEOUT: Duration = Duration::from_secs(1);

struct AcceptedJob {
    job: String,
    name: String,
    role: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptedListenerCleanup {
    Stopped,
    AlreadyGone,
    Unacknowledged,
}

impl AcceptedListenerCleanup {
    const fn state(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::AlreadyGone => "not_found",
            Self::Unacknowledged => "unacknowledged",
        }
    }
}

async fn stop_accepted_listener_bounded(
    paths: &ProfilePaths,
    job: &str,
) -> AcceptedListenerCleanup {
    let selector = StopSelectorWire::Job {
        job: job.to_owned(),
    };
    let result = tokio::time::timeout(ACCEPTED_LISTENER_STOP_TIMEOUT, async {
        let mut stop_client = IpcClient::connect(&paths.socket_path).await?;
        stop_client.call(IpcRequest::Stop { selector }).await
    })
    .await;
    match result {
        Ok(Ok(IpcResult::Stopped { .. })) => AcceptedListenerCleanup::Stopped,
        Ok(Err(error)) if error.code == "NOT_FOUND" => AcceptedListenerCleanup::AlreadyGone,
        _ => AcceptedListenerCleanup::Unacknowledged,
    }
}

async fn augment_listener_failure(
    paths: &ProfilePaths,
    accepted: &AcceptedJob,
    is_listener: bool,
    mut event: ErrorEvent,
) -> ErrorEvent {
    if !is_listener {
        return event;
    }
    let cleanup = stop_accepted_listener_bounded(paths, &accepted.job).await;
    let job = render::escape_control(&accepted.job);
    let name = render::escape_control(&accepted.name);
    let role = render::escape_control(&accepted.role);
    event.message.push_str(&format!(
        "; accepted listener job {job} name {name} role {role} cleanup state {}",
        cleanup.state()
    ));
    let cleanup_recovery = match cleanup {
        AcceptedListenerCleanup::Stopped => format!(
            "Accepted listener job {job} was stopped during cleanup; inspect `mxcat status` before retrying."
        ),
        AcceptedListenerCleanup::AlreadyGone => format!(
            "Accepted listener job {job} was no longer registered during cleanup; inspect `mxcat status` before retrying."
        ),
        AcceptedListenerCleanup::Unacknowledged => format!(
            "Accepted listener job {job} may still be active because cleanup was not acknowledged; stop it with `mxcat stop --job {job}` and inspect `mxcat status`."
        ),
    };
    if event.recovery.trim().is_empty() {
        event.recovery = cleanup_recovery;
    } else {
        event.recovery = format!("{} {cleanup_recovery}", event.recovery);
    }
    event
}

async fn finish_foreground_output_error(
    paths: &ProfilePaths,
    accepted: &AcceptedJob,
    is_listener: bool,
    error: StdoutError,
    output: &Output,
) -> i32 {
    match error {
        StdoutError::BrokenPipe if !is_listener => EXIT_SUCCESS,
        StdoutError::BrokenPipe => {
            let mut event = augment_listener_failure(
                paths,
                accepted,
                true,
                ErrorEvent::new("OUTPUT_FAILURE", "failed to write output: broken pipe"),
            )
            .await;
            event.exit_status = EXIT_SUCCESS;
            write_stderr_error(output, &event)
        }
        StdoutError::Failure(event) => {
            let event = augment_listener_failure(paths, accepted, is_listener, event).await;
            write_stderr_error(output, &event)
        }
    }
}

enum ForegroundKind {
    Listen { local_hint: Option<String> },
    Connect { totp_stdin: bool },
}

impl ForegroundKind {
    fn is_listener(&self) -> bool {
        matches!(self, Self::Listen { .. })
    }
}

fn set_network_consent(request: &mut IpcRequest, consent: bool) {
    match request {
        IpcRequest::Listen { job } => job.ice.network_consent = consent,
        IpcRequest::Connect { job } => job.ice.network_consent = consent,
        IpcRequest::ListenTotp { job, .. } => job.ice.network_consent = consent,
        IpcRequest::ConnectTotp { job, .. } => job.ice.network_consent = consent,
        _ => {}
    }
}

/// Run one foreground job request, handling the daemon's pre-gathering
/// STUN/TURN disclosure requirement through the supplied confirmation callback.
///
/// The daemon returns `NetworkDisclosureRequired` before any locked-store
/// unlock, Matrix restore, job creation, or engine start; only an explicit
/// affirmative answer resends the request with `network_consent = true`.
/// Refusal or a missing controlling terminal returns an error without unlocking
/// the store or starting a job, backend session, or network gathering.
pub async fn start_foreground_job<F, Fut>(
    client: &mut IpcClient,
    request: &mut IpcRequest,
    confirm: F,
) -> Result<mxcat_runtime::IpcResult, ErrorEvent>
where
    F: FnMut(mxcat_runtime::NetworkDisclosureInfo) -> Fut,
    Fut: std::future::Future<Output = io::Result<Option<bool>>>,
{
    let signals = client::install_action_signals();
    let cancel = signals.token();
    start_foreground_job_with_cancel(client, request, confirm, &cancel).await
}

const START_CANCEL_RESPONSE_TIMEOUT: Duration = Duration::from_secs(2);
const START_CANCEL_CLEANUP_TIMEOUT: Duration = Duration::from_secs(4);

enum ForegroundRequestCall {
    Completed(Result<IpcResult, mxcat_runtime::IpcError>),
    InterruptedBeforeSend,
    InterruptedAfterSend(Result<IpcResult, mxcat_runtime::IpcError>),
    InterruptedUnresponsive,
}

/// Send one foreground start request while tracking whether cancellation raced
/// with a request that may already have reached the daemon. Once the request is
/// polled, cancellation drains the in-flight response for a bounded grace
/// window instead of dropping it and claiming that no job started.
async fn call_foreground_request(
    client: &mut IpcClient,
    request: IpcRequest,
    cancel: &CancellationToken,
) -> ForegroundRequestCall {
    if cancel.is_cancelled() {
        return ForegroundRequestCall::InterruptedBeforeSend;
    }
    let polled = Arc::new(AtomicBool::new(false));
    let polled_inner = Arc::clone(&polled);
    let mut call = Box::pin(async move {
        polled_inner.store(true, Ordering::SeqCst);
        client.call(request).await
    });
    tokio::select! {
        biased;
        () = cancel.cancelled() => {
            if !polled.load(Ordering::SeqCst) {
                return ForegroundRequestCall::InterruptedBeforeSend;
            }
            match tokio::time::timeout(START_CANCEL_RESPONSE_TIMEOUT, &mut call).await {
                Ok(result) => ForegroundRequestCall::InterruptedAfterSend(result),
                Err(_) => ForegroundRequestCall::InterruptedUnresponsive,
            }
        }
        result = &mut call => ForegroundRequestCall::Completed(result),
    }
}

async fn call_foreground_with_unlock(
    client: &mut IpcClient,
    request: IpcRequest,
    cancel: &CancellationToken,
) -> ForegroundRequestCall {
    match call_foreground_request(client, request.clone(), cancel).await {
        ForegroundRequestCall::Completed(Err(error)) if error.code == "STORE_LOCKED" => {
            let passphrase =
                match prompt_passphrase_signal("Matrix profile store passphrase: ", cancel).await {
                    Ok(Some(passphrase)) => passphrase,
                    Ok(None) => return ForegroundRequestCall::Completed(Err(error)),
                    Err(event) if event.code == "INTERRUPTED" => {
                        return ForegroundRequestCall::InterruptedBeforeSend;
                    }
                    Err(event) if event.code == totp::INVALID_REQUEST => {
                        return ForegroundRequestCall::Completed(Err(
                            mxcat_runtime::IpcError::invalid_request(event.message),
                        ));
                    }
                    Err(_) => return ForegroundRequestCall::Completed(Err(error)),
                };
            match call_or_interrupt(client, IpcRequest::Unlock { passphrase }, cancel).await {
                Ok(_) => {}
                Err(error) if error.code == "INTERRUPTED" => {
                    return ForegroundRequestCall::InterruptedBeforeSend;
                }
                Err(error) => return ForegroundRequestCall::Completed(Err(error)),
            }
            call_foreground_request(client, request, cancel).await
        }
        other => other,
    }
}

fn start_request_label(request: &IpcRequest) -> &'static str {
    match request {
        IpcRequest::Listen { .. }
        | IpcRequest::ListenTotp { .. }
        | IpcRequest::LocalListen { .. } => "listener",
        IpcRequest::Connect { .. }
        | IpcRequest::ConnectTotp { .. }
        | IpcRequest::LocalConnect { .. } => "connector",
        _ => "foreground",
    }
}

fn start_request_name(request: &IpcRequest) -> Option<&str> {
    match request {
        IpcRequest::Listen { job } | IpcRequest::ListenTotp { job, .. } => Some(job.name.as_str()),
        IpcRequest::LocalListen { job } => Some(job.name.as_str()),
        IpcRequest::Connect { job } | IpcRequest::ConnectTotp { job, .. } => {
            Some(job.name.as_str())
        }
        IpcRequest::LocalConnect { job } => Some(job.name.as_str()),
        _ => None,
    }
}

fn interrupted_job_start_uncertain(request: &IpcRequest) -> ErrorEvent {
    let label = start_request_label(request);
    let message = match start_request_name(request) {
        Some(name) => format!(
            "interrupted; the daemon did not confirm {label} job {name} startup before exit, so it may still be active in the daemon; check `mxcat status`"
        ),
        None => format!(
            "interrupted; the daemon did not confirm {label} job startup before exit, so it may still be active in the daemon; check `mxcat status`"
        ),
    };
    interrupted_event(&message)
}

enum StopCleanupOutcome {
    Stopped,
    NotFound,
    Failed,
}

async fn stop_interrupted_start_job(client: &mut IpcClient, job: &str) -> StopCleanupOutcome {
    let request = IpcRequest::Stop {
        selector: StopSelectorWire::Job {
            job: job.to_owned(),
        },
    };
    match tokio::time::timeout(START_CANCEL_CLEANUP_TIMEOUT, client.call(request)).await {
        Ok(Ok(IpcResult::Stopped { .. })) => StopCleanupOutcome::Stopped,
        Ok(Err(error)) if error.code == "NOT_FOUND" => StopCleanupOutcome::NotFound,
        _ => StopCleanupOutcome::Failed,
    }
}

async fn interrupted_after_start_request(
    client: &mut IpcClient,
    request: &IpcRequest,
    result: Result<IpcResult, mxcat_runtime::IpcError>,
) -> ErrorEvent {
    match result {
        Ok(IpcResult::JobAccepted { job, name, role }) => {
            let label = if role == "listener" {
                "listener"
            } else {
                "connector"
            };
            match stop_interrupted_start_job(client, &job).await {
                StopCleanupOutcome::Stopped => interrupted_event(&format!(
                    "interrupted; {label} job {job} ({name}) started while cancelling and was stopped"
                )),
                StopCleanupOutcome::NotFound => interrupted_event(&format!(
                    "interrupted; {label} job {job} ({name}) started while cancelling and already ended"
                )),
                StopCleanupOutcome::Failed => interrupted_event(&format!(
                    "interrupted; {label} job {job} ({name}) started while cancelling and may still be active in the daemon; stop it with `mxcat stop --job {job}`"
                )),
            }
        }
        Ok(IpcResult::NetworkDisclosureRequired { .. }) => interrupted_event(
            "interrupted; STUN/TURN disclosure was not confirmed and no job or network gathering was started",
        ),
        Ok(_) => interrupted_event("interrupted; startup request completed without a job ID"),
        Err(error) if error.code == "INTERRUPTED" => {
            interrupted_event("interrupted; no job was started")
        }
        Err(error) if error.code != "IPC_FAILURE" => {
            interrupted_event("interrupted; no job was started")
        }
        Err(_) => interrupted_job_start_uncertain(request),
    }
}

async fn start_foreground_job_with_cancel<F, Fut>(
    client: &mut IpcClient,
    request: &mut IpcRequest,
    mut confirm: F,
    cancel: &CancellationToken,
) -> Result<mxcat_runtime::IpcResult, ErrorEvent>
where
    F: FnMut(mxcat_runtime::NetworkDisclosureInfo) -> Fut,
    Fut: std::future::Future<Output = io::Result<Option<bool>>>,
{
    let mut prompted = false;
    loop {
        if cancel.is_cancelled() {
            return Err(interrupted_event("interrupted; no job was started"));
        }
        let result = match call_foreground_with_unlock(client, request.clone(), cancel).await {
            ForegroundRequestCall::Completed(result) => result.map_err(|error| {
                if error.code == "INTERRUPTED" {
                    interrupted_event("interrupted; no job was started")
                } else {
                    render::error_event_from_ipc(&error)
                }
            })?,
            ForegroundRequestCall::InterruptedBeforeSend => {
                return Err(interrupted_event("interrupted; no job was started"));
            }
            ForegroundRequestCall::InterruptedAfterSend(result) => {
                return Err(interrupted_after_start_request(client, request, result).await);
            }
            ForegroundRequestCall::InterruptedUnresponsive => {
                return Err(interrupted_job_start_uncertain(request));
            }
        };
        if let mxcat_runtime::IpcResult::NetworkDisclosureRequired { disclosure } = result {
            if prompted {
                return Err(ErrorEvent::new(
                    "NETWORK_DISCLOSURE_REQUIRED",
                    "daemon still requires STUN/TURN disclosure confirmation after confirmation",
                ));
            }
            prompted = true;
            let detail = disclosure.render_text();
            let confirmation = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(interrupted_event(
                        "interrupted; STUN/TURN disclosure was not confirmed and no job or network gathering was started",
                    ));
                }
                answer = confirm(disclosure) => answer,
            };
            match confirmation {
                Ok(Some(true)) => {
                    set_network_consent(request, true);
                    continue;
                }
                Ok(Some(false)) => {
                    return Err(ErrorEvent::new(
                        "NETWORK_DISCLOSURE_DECLINED",
                        format!(
                            "STUN/TURN network disclosure was declined; no job or network gathering was started\n{}",
                            detail.trim_end()
                        ),
                    ));
                }
                Ok(None) => {
                    return Err(ErrorEvent::new(
                        "NETWORK_DISCLOSURE_REQUIRED",
                        format!(
                            "a controlling terminal is required to confirm the STUN/TURN network disclosure; no job or network gathering was started\n{}",
                            detail.trim_end()
                        ),
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    return Err(interrupted_event(
                        "interrupted; STUN/TURN disclosure was not confirmed and no job or network gathering was started",
                    ));
                }
                Err(error) => {
                    return Err(ErrorEvent::new(
                        "NETWORK_DISCLOSURE_REQUIRED",
                        format!(
                            "failed to read STUN/TURN disclosure confirmation ({}); no job or network gathering was started\n{}",
                            error.kind(),
                            detail.trim_end()
                        ),
                    ));
                }
            }
        }
        return Ok(result);
    }
}

async fn interrupt_foreground(
    client: &mut IpcClient,
    job: &str,
    attached: bool,
    kind: &ForegroundKind,
    output: &Output,
) -> i32 {
    if attached {
        let _ = tokio::time::timeout(Duration::from_secs(1), client::detach(client, job)).await;
    }
    let message = if kind.is_listener() {
        format!(
            "interrupted; detached from listener job {job}; the listener remains active in the daemon"
        )
    } else {
        format!("interrupted; connector job {job} was cancelled")
    };
    let mut event = ErrorEvent::new("INTERRUPTED", message);
    event.exit_status = EXIT_INTERRUPTED;
    write_stderr_error(output, &event)
}

#[allow(clippy::too_many_arguments)]
async fn run_foreground(
    client: &mut IpcClient,
    paths: &ProfilePaths,
    mut request: IpcRequest,
    kind: ForegroundKind,
    output: &Output,
    quiet: bool,
    verbose: u8,
    signaling: Option<&SignalingConfig>,
    cancel: &CancellationToken,
) -> i32 {
    let accepted = if signaling.is_some() {
        // Local signaling jobs never prompt for Matrix store unlock or
        // STUN/TURN disclosure consent; host-only local ICE needs no consent.
        match call_foreground_request(client, request.clone(), cancel).await {
            ForegroundRequestCall::Completed(Ok(result)) => result,
            ForegroundRequestCall::Completed(Err(error)) => {
                let event = render::error_event_from_ipc(&error);
                return write_stderr_error(output, &event);
            }
            ForegroundRequestCall::InterruptedBeforeSend => {
                return write_stderr_error(
                    output,
                    &interrupted_event("interrupted; no job was started"),
                );
            }
            ForegroundRequestCall::InterruptedAfterSend(result) => {
                let event = interrupted_after_start_request(client, &request, result).await;
                return write_stderr_error(output, &event);
            }
            ForegroundRequestCall::InterruptedUnresponsive => {
                let event = interrupted_job_start_uncertain(&request);
                return write_stderr_error(output, &event);
            }
        }
    } else {
        let disclosure_cancel = cancel.clone();
        match start_foreground_job_with_cancel(
            client,
            &mut request,
            |disclosure| {
                let text = disclosure.render_text();
                let prompt_cancel = disclosure_cancel.clone();
                async move { client::prompt_network_disclosure(&text, prompt_cancel).await }
            },
            cancel,
        )
        .await
        {
            Ok(result) => result,
            Err(event) => return write_stderr_error(output, &event),
        }
    };
    let (job, name, role) = match accepted {
        mxcat_runtime::IpcResult::JobAccepted { job, name, role } => (job, name, role),
        other => {
            return emit_outcome(
                output,
                render::render_ipc_result_with_signaling(other, signaling),
            );
        }
    };
    let accepted = AcceptedJob {
        job: job.clone(),
        name,
        role,
    };
    let is_listener = kind.is_listener() || accepted.role == "listener";

    let mut waiting_for_queued_terminal = false;
    let mut queued_terminal_deadline: Option<tokio::time::Instant> = None;
    let attached = match with_cancel(client::attach(client, &job), cancel).await {
        Some(Ok(_)) => true,
        Some(Err(error)) if error.code == "NOT_FOUND" => {
            // A fast-failing job can finish and leave the registry before
            // Attach; its terminal JobEnded event is already queued on this
            // owner connection. Wait briefly for that queued outcome instead
            // of hanging forever on a job that has truly disappeared.
            waiting_for_queued_terminal = true;
            queued_terminal_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(2));
            false
        }
        Some(Err(error)) => {
            let event = render::error_event_from_ipc(&error);
            let event = augment_listener_failure(paths, &accepted, is_listener, event).await;
            return write_stderr_error(output, &event);
        }
        None => {
            return interrupt_foreground(client, &job, false, &kind, output).await;
        }
    };

    let mut ready_seen = false;
    let mut lan_warning_seen = false;
    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return interrupt_foreground(client, &job, attached, &kind, output).await;
            }
            () = async {
                match queued_terminal_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                let event = ErrorEvent::new(
                    "DAEMON_FAILURE",
                    format!("job {job} ended before attach; terminal status is unavailable"),
                )
                .with_recovery(
                    "Inspect `mxcat status` or rerun the foreground command to observe a fresh job outcome.",
                );
                return write_stderr_error(output, &event);
            }
            event = client.next_event() => event,
        };
        if waiting_for_queued_terminal && let Ok(IpcEvent::JobEnded { .. }) = &next {
            waiting_for_queued_terminal = false;
            queued_terminal_deadline = None;
        }

        match next {
            Ok(IpcEvent::LanWarning {
                job: warning_job,
                effective_bind: _,
                warning,
            }) => {
                if warning_job != job || !matches!(kind, ForegroundKind::Connect { .. }) {
                    let event = ErrorEvent::new(
                        "INVALID_REQUEST",
                        "LAN-sharing warning does not belong to the active connector job",
                    );
                    let event =
                        augment_listener_failure(paths, &accepted, is_listener, event).await;
                    return write_stderr_error(output, &event);
                }
                if let Err(error) = emit_warning_text(&warning, output) {
                    return finish_foreground_output_error(
                        paths,
                        &accepted,
                        is_listener,
                        error,
                        output,
                    )
                    .await;
                }
                lan_warning_seen = true;
                match call_or_interrupt(
                    client,
                    IpcRequest::LanWarningAck { job: warning_job },
                    cancel,
                )
                .await
                {
                    Ok(IpcResult::LanWarningAcked { .. }) => {}
                    Ok(other) => {
                        return emit_outcome(output, render::render_ipc_result(other));
                    }
                    Err(error) if error.code == "INTERRUPTED" => {
                        return interrupt_foreground(client, &job, attached, &kind, output).await;
                    }
                    Err(error) => {
                        let event = render::error_event_from_ipc(&error);
                        let event =
                            augment_listener_failure(paths, &accepted, is_listener, event).await;
                        return write_stderr_error(output, &event);
                    }
                }
            }
            Ok(IpcEvent::Ready {
                job: event_job,
                name,
                role: _,
                local,
                peer,
                path,
            }) => {
                let local = local
                    .or_else(|| match &kind {
                        ForegroundKind::Listen { local_hint } => local_hint.clone(),
                        ForegroundKind::Connect { .. } => None,
                    })
                    .unwrap_or_else(|| "-".to_owned());
                let peer = peer.unwrap_or_else(|| "-".to_owned());
                let path = path.unwrap_or_else(|| "-".to_owned());
                let local_fields = match signaling {
                    Some(config) => {
                        Some(fetch_local_ready_fields(client, &event_job, config, cancel).await)
                    }
                    None => None,
                };
                let mut ready = ReadyEvent::new(event_job, name, local.clone(), peer, path);
                if let Some(fields) = local_fields {
                    ready = ready.with_local_fields(fields);
                }
                let text = output.ready_text(&ready);
                if let Err(error) = emit_stdout(output, &text) {
                    return finish_foreground_output_error(
                        paths,
                        &accepted,
                        is_listener,
                        error,
                        output,
                    )
                    .await;
                }
                if matches!(kind, ForegroundKind::Connect { .. })
                    && !lan_warning_seen
                    && let Err(error) = emit_lan_warning(&local, output)
                {
                    return finish_foreground_output_error(
                        paths,
                        &accepted,
                        is_listener,
                        error,
                        output,
                    )
                    .await;
                }
                ready_seen = true;
            }
            Ok(IpcEvent::JobState {
                job: state_job,
                name,
                role,
                state,
            }) => {
                if !quiet && verbose > 0 {
                    let mut message = format!("job {state_job} state {state}");
                    if let Some(name) = name {
                        message.push_str(&format!(" name {name}"));
                    }
                    if let Some(role) = role {
                        message.push_str(&format!(" role {role}"));
                    }
                    let event = ResultEvent::new("job_state", message);
                    let text = output.result_text(&event);
                    if let Err(error) = emit_stdout(output, &text) {
                        return finish_foreground_output_error(
                            paths,
                            &accepted,
                            is_listener,
                            error,
                            output,
                        )
                        .await;
                    }
                }
            }
            Ok(IpcEvent::Stats { .. }) => {
                if verbose >= 2 {
                    tracing::debug!("ignoring periodic foreground stats event; use `mxcat status`");
                }
            }
            Ok(IpcEvent::JobEnded {
                job: ended_job,
                status,
                error,
            }) => {
                if let Some(error) = error {
                    let event = render::error_event_from_ipc(&error);
                    return write_stderr_error(output, &event);
                }
                if ready_seen {
                    let event = ResultEvent::new(
                        "job_ended",
                        format!("job {ended_job} ended with status {status}"),
                    );
                    let text = output.result_text(&event);
                    if let Err(error) = emit_stdout(output, &text) {
                        return error.into_status(output);
                    }
                    return EXIT_SUCCESS;
                }
                let mut event = ErrorEvent::new(
                    "DAEMON_FAILURE",
                    format!("job {ended_job} ended before ready with status {status}"),
                );
                event.recovery = "Inspect `mxcat doctor` and retry the foreground command.".into();
                return write_stderr_error(output, &event);
            }
            Ok(IpcEvent::ApprovalPending {
                request,
                account,
                device_label,
                device,
                fingerprint,
                expires_in_ms,
            }) => {
                if !quiet {
                    let event = ResultEvent::new(
                        "approval_pending",
                        render::approval_pending_message(
                            &request,
                            account.as_deref(),
                            device_label.as_deref(),
                            &device,
                            fingerprint.as_deref(),
                            expires_in_ms,
                        ),
                    );
                    let text = output.result_text(&event);
                    if let Err(error) = emit_stdout(output, &text) {
                        return finish_foreground_output_error(
                            paths,
                            &accepted,
                            is_listener,
                            error,
                            output,
                        )
                        .await;
                    }
                }
            }
            Ok(IpcEvent::TotpChallenge {
                job: challenge_job,
                service,
                method,
                nonce,
                remaining_ms,
            }) => {
                if !matches!(kind, ForegroundKind::Connect { .. }) {
                    let event = ErrorEvent::new(
                        totp::INVALID_REQUEST,
                        "unexpected TOTP challenge for a non-connect job",
                    );
                    return write_stderr_error(output, &event);
                }
                if challenge_job != job {
                    let event = ErrorEvent::new(
                        "AUTH_DENIED",
                        "TOTP challenge does not belong to the active job",
                    );
                    return write_stderr_error(output, &event);
                }
                if method != TOTP_AUTH_METHOD {
                    let event = ErrorEvent::new(
                        "AUTH_UNSUPPORTED",
                        format!("unsupported TOTP challenge method; expected {TOTP_AUTH_METHOD}"),
                    );
                    return write_stderr_error(output, &event);
                }
                let use_stdin = matches!(kind, ForegroundKind::Connect { totp_stdin: true });
                let timeout = Duration::from_millis(remaining_ms.clamp(1, 60_000));
                let prompt_text = format!(
                    "Additional verification required for {service}\nAuthenticator code [input hidden]: "
                );
                let answer = client::run_prompt_with_cancel(cancel.clone(), move |prompt_cancel| {
                    if use_stdin {
                        totp::read_stdin_totp_blocking(timeout, &prompt_cancel).map(Some)
                    } else {
                        totp::prompt_totp_code_tty_blocking(&prompt_text, timeout, &prompt_cancel)
                    }
                })
                .await;
                let code = match answer {
                    Ok(Ok(Some(code))) => code,
                    Ok(Ok(None)) => {
                        let event = input_error_event(TotpInputError::NoTerminal);
                        return write_stderr_error(output, &event);
                    }
                    Ok(Err(TotpInputError::Canceled)) | Err(client::PromptInterrupted) => {
                        return interrupt_foreground(client, &job, attached, &kind, output).await;
                    }
                    Ok(Err(error)) => {
                        let event = input_error_event(error);
                        return write_stderr_error(output, &event);
                    }
                };
                match call_or_interrupt(
                    client,
                    IpcRequest::TotpRespond {
                        job: challenge_job,
                        nonce,
                        code,
                    },
                    cancel,
                )
                .await
                {
                    Ok(IpcResult::TotpResponded { .. }) => {}
                    Ok(other) => {
                        return emit_outcome(output, render::render_ipc_result(other));
                    }
                    Err(error) if error.code == "INTERRUPTED" => {
                        return interrupt_foreground(client, &job, attached, &kind, output).await;
                    }
                    Err(error) => {
                        let event = render::error_event_from_ipc(&error);
                        return write_stderr_error(output, &event);
                    }
                }
            }
            Ok(IpcEvent::DaemonShutdown) => {
                let event = ErrorEvent::new("DAEMON_FAILURE", "daemon is shutting down");
                return write_stderr_error(output, &event);
            }
            Err(error) => {
                let event = render::error_event_from_ipc(&error);
                let event = augment_listener_failure(paths, &accepted, is_listener, event).await;
                return write_stderr_error(output, &event);
            }
        }
    }
}

fn emit_lan_warning(local: &str, output: &Output) -> Result<(), StdoutError> {
    let Ok(addr) = local.parse::<SocketAddr>() else {
        return Ok(());
    };
    if addr.ip().is_loopback() {
        return Ok(());
    }
    let warning = format!(
        "LAN sharing warning: this connector socket is reachable from other devices on the local network. Those devices share this workstation's authorized mxcat session and are not individually authenticated by mxcat; rely on source filtering, host firewall rules, application authentication and application TLS. Effective bind: {addr}."
    );
    emit_warning_text(&warning, output)
}

fn emit_warning_text(warning: &str, output: &Output) -> Result<(), StdoutError> {
    if output.json() {
        let event = ResultEvent::new("warning", warning.to_owned());
        emit_stdout(output, &output.result_text(&event))
    } else {
        crate::output::write_prompt(warning).map_err(StdoutError::from_io)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalWireRole {
    Listen,
    Connect,
    Discover,
}

async fn fetch_local_ready_fields(
    client: &mut IpcClient,
    job: &str,
    config: &SignalingConfig,
    cancel: &CancellationToken,
) -> LocalJobFields {
    if let Ok(IpcResult::Status { jobs }) = call_or_interrupt(
        client,
        IpcRequest::Status {
            job: Some(job.to_owned()),
        },
        cancel,
    )
    .await
        && let Some(info) = jobs.into_iter().find(|info| info.job == job)
        && let Some(fields) = LocalJobFields::from_job_info(&info)
    {
        return fields;
    }
    let ice_interfaces = config
        .ice_interface
        .clone()
        .or_else(|| {
            (config.mode == SignalingMode::Mdns)
                .then(|| config.signal_interface.clone())
                .flatten()
        })
        .into_iter()
        .collect();
    LocalJobFields {
        backend: Some(config.mode.as_str().to_owned()),
        principal_kind: Some("local".to_owned()),
        signal_interface: config.signal_interface.clone(),
        ice_interfaces,
        ..LocalJobFields::default()
    }
}

fn local_ice_policy_wire(ice: &IcePolicy) -> IcePolicyWire {
    IcePolicyWire {
        stun: Vec::new(),
        no_stun: true,
        turn: TurnModeWire::Off,
        relay_only: false,
        ip_family: match ice.family {
            IceFamily::Auto => IpFamilyWire::Auto,
            IceFamily::Ipv4 => IpFamilyWire::Ipv4,
            IceFamily::Ipv6 => IpFamilyWire::Ipv6,
        },
        network_consent: false,
    }
}

fn local_signaling_wire(config: &SignalingConfig, role: LocalWireRole) -> LocalSignalingSpecWire {
    let startup_timeout_ms = match role {
        LocalWireRole::Listen => None,
        LocalWireRole::Connect | LocalWireRole::Discover => {
            config.startup_timeout.map(|timeout| timeout.as_millis())
        }
    };
    match config.mode {
        SignalingMode::Direct => LocalSignalingSpecWire::Direct {
            signal_bind: (role == LocalWireRole::Listen)
                .then(|| config.signal_bind.clone())
                .flatten(),
            peer: (role != LocalWireRole::Listen)
                .then(|| config.peer.clone())
                .flatten(),
            ice_interface: config.ice_interface.clone(),
            identity_dir: config.identity_dir.clone().unwrap_or_default(),
            startup_timeout_ms,
            local_subnets: Vec::new(),
            remote_subnets: Vec::new(),
        },
        SignalingMode::Mdns => LocalSignalingSpecWire::Mdns {
            signal_interface: config.signal_interface.clone().unwrap_or_default(),
            signal_port: (role == LocalWireRole::Listen)
                .then_some(config.signal_port)
                .flatten(),
            ice_interface: config.ice_interface.clone(),
            identity_dir: config.identity_dir.clone().unwrap_or_default(),
            startup_timeout_ms,
            lab_subnet: None,
            local_subnets: Vec::new(),
            remote_subnets: Vec::new(),
        },
        SignalingMode::Matrix => {
            unreachable!("local signaling wire requests require direct or mdns mode")
        }
    }
}

fn local_listen_request(job: &ListenerJob, config: &SignalingConfig) -> LocalListenRequest {
    LocalListenRequest {
        name: job.name.as_str().to_owned(),
        target: format_target(&job.target),
        mode: match job.mode {
            ListenerMode::Exclusive => ListenerModeWire::Exclusive,
            ListenerMode::Multi => ListenerModeWire::Multi,
        },
        max_clients: Some(u16::from(job.max_clients)),
        heartbeat_ms: job.heartbeat.as_millis(),
        timeout_ms: job.timeout.as_millis(),
        handshake_timeout_ms: job.handshake_timeout.as_millis(),
        ice: local_ice_policy_wire(&job.ice),
        signaling: local_signaling_wire(config, LocalWireRole::Listen),
        authorization_method: None,
    }
}

fn local_connect_request(job: &ConnectJob, config: &SignalingConfig) -> LocalConnectRequest {
    let (bind, interface, port) = match &job.bind {
        BindSpec::Loopback { port } => (None, None, *port),
        BindSpec::Socket(addr) => (Some(addr.to_string()), None, None),
        BindSpec::Interface { name, port } => (None, Some(name.clone()), *port),
    };
    LocalConnectRequest {
        name: job.name.as_str().to_owned(),
        bind,
        interface,
        port,
        allow_from: job
            .allow_from
            .iter()
            .map(|prefix| format!("{}/{}", prefix.addr, prefix.prefix_len))
            .collect(),
        device: job.device.clone(),
        wait_ms: job.wait.as_millis(),
        discovery_timeout_ms: job.discovery_timeout.as_millis(),
        ice: local_ice_policy_wire(&job.ice),
        signaling: local_signaling_wire(config, LocalWireRole::Connect),
        authorization_method: None,
    }
}

fn listen_request(job: &ListenerJob) -> mxcat_runtime::ListenRequest {
    mxcat_runtime::ListenRequest {
        name: job.name.as_str().to_owned(),
        target: format_target(&job.target),
        mode: match job.mode {
            ListenerMode::Exclusive => ListenerModeWire::Exclusive,
            ListenerMode::Multi => ListenerModeWire::Multi,
        },
        max_clients: Some(u16::from(job.max_clients)),
        heartbeat_ms: job.heartbeat.as_millis(),
        timeout_ms: job.timeout.as_millis(),
        handshake_timeout_ms: job.handshake_timeout.as_millis(),
        ice: ice_policy_wire(&job.ice),
    }
}

fn connect_request(job: &ConnectJob) -> ConnectRequest {
    let (bind, interface, port) = match &job.bind {
        BindSpec::Loopback { port } => (None, None, *port),
        BindSpec::Socket(addr) => (Some(addr.to_string()), None, None),
        BindSpec::Interface { name, port } => (None, Some(name.clone()), *port),
    };
    ConnectRequest {
        name: job.name.as_str().to_owned(),
        bind,
        interface,
        port,
        allow_from: job
            .allow_from
            .iter()
            .map(|prefix| format!("{}/{}", prefix.addr, prefix.prefix_len))
            .collect(),
        device: job.device.clone(),
        wait_ms: job.wait.as_millis(),
        discovery_timeout_ms: job.discovery_timeout.as_millis(),
        ice: ice_policy_wire(&job.ice),
    }
}

fn format_target(target: &TargetEndpoint) -> String {
    let host = match &target.host {
        TargetHost::Ip(IpAddr::V6(addr)) => format!("[{addr}]"),
        TargetHost::Ip(addr) => addr.to_string(),
        TargetHost::Dns(name) => name.clone(),
    };
    format!("{host}:{}", target.port)
}

fn format_stun(endpoint: &StunEndpoint) -> String {
    let scheme = match endpoint.scheme {
        StunScheme::Stun => "stun",
        StunScheme::Stuns => "stuns",
    };
    let host = match &endpoint.host {
        StunHost::Ip(IpAddr::V6(addr)) => format!("[{addr}]"),
        StunHost::Ip(addr) => addr.to_string(),
        StunHost::Dns(name) => name.clone(),
    };
    format!("{scheme}:{host}:{}", endpoint.port)
}

fn ice_policy_wire(ice: &IcePolicy) -> IcePolicyWire {
    IcePolicyWire {
        stun: ice.stun.iter().map(format_stun).collect(),
        no_stun: ice.stun.is_empty(),
        turn: match ice.turn {
            TurnMode::Off => TurnModeWire::Off,
            TurnMode::Matrix => TurnModeWire::Matrix,
        },
        relay_only: ice.relay_only,
        ip_family: match ice.family {
            IceFamily::Auto => IpFamilyWire::Auto,
            IceFamily::Ipv4 => IpFamilyWire::Ipv4,
            IceFamily::Ipv6 => IpFamilyWire::Ipv6,
        },
        network_consent: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mxcat_runtime::{DaemonExitReason, DaemonExitReport};

    fn report(
        reason: DaemonExitReason,
        accept_error: bool,
        shutdown_timed_out: bool,
    ) -> DaemonExitReport {
        DaemonExitReport {
            reason,
            remaining_tasks: if shutdown_timed_out { 1 } else { 0 },
            shutdown_timed_out,
            socket_removed: true,
            stopped_jobs: 0,
            accept_error,
        }
    }

    #[test]
    fn daemon_exit_report_maps_clean_exits_to_success() {
        for reason in [
            DaemonExitReason::IdleTimeout,
            DaemonExitReason::ShutdownRequested,
        ] {
            let clean = report(reason, false, false);
            assert_eq!(mxcat_runtime::exit_code_for_daemon_exit(&clean), 0);
            assert!(daemon_exit_event(&clean).is_ok());
        }
    }

    #[test]
    fn daemon_exit_report_maps_accept_error_and_shutdown_timeout_to_failure() {
        for (accept_error, shutdown_timed_out, text) in [
            (true, false, "accept loop failed"),
            (false, true, "shutdown timed out"),
            (true, true, "accept loop failed and shutdown timed out"),
        ] {
            let failed = report(
                DaemonExitReason::ShutdownRequested,
                accept_error,
                shutdown_timed_out,
            );
            assert_eq!(mxcat_runtime::exit_code_for_daemon_exit(&failed), 9);
            let event = daemon_exit_event(&failed).expect_err("failure event");
            assert_eq!(event.code, "DAEMON_FAILURE");
            assert_eq!(event.exit_status, 9);
            assert!(event.message.contains(text), "message: {}", event.message);
        }
    }

    #[test]
    fn required_confirmation_maps_interrupted_read_to_interrupted_exit_130() {
        let interrupted = confirmation_result(
            Ok(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "injected interrupted read",
            ))),
            "TOTP profile",
        )
        .expect_err("interrupted confirmation read must fail");
        assert_eq!(interrupted.code, "INTERRUPTED");
        assert_eq!(interrupted.exit_status, EXIT_INTERRUPTED);

        let cancelled = confirmation_result(Err(client::PromptInterrupted), "TOTP profile")
            .expect_err("cancelled confirmation must fail");
        assert_eq!(cancelled.code, "INTERRUPTED");
        assert_eq!(cancelled.exit_status, EXIT_INTERRUPTED);

        let other = confirmation_result(
            Ok(Err(io::Error::other("injected terminal read failure"))),
            "TOTP profile",
        )
        .expect_err("terminal read failure must fail");
        assert_eq!(other.code, totp::INVALID_REQUEST);
        assert_eq!(other.exit_status, 2);

        assert!(confirmation_result(Ok(Ok(Some(true))), "TOTP profile").is_ok());
        let declined = confirmation_result(Ok(Ok(Some(false))), "TOTP profile")
            .expect_err("declined confirmation must fail");
        assert_eq!(declined.code, "AUTH_DENIED");
        let missing = confirmation_result(Ok(Ok(None)), "TOTP profile")
            .expect_err("missing terminal must fail");
        assert_eq!(missing.code, totp::AUTH_INPUT_REQUIRED);
    }

    #[tokio::test]
    async fn pending_disclosure_confirmation_is_interrupted_by_cancel() {
        use mxcat_runtime::{
            IPC_PROTOCOL_VERSION, IpFamilyWire, IpcResponse, NetworkDisclosureInfo, ResponseFrame,
            TurnModeWire, decode_client_request_frame, read_frame_bytes, write_frame_body,
        };
        use tokio::net::UnixStream;

        let (client_stream, mut server_stream) = UnixStream::pair().expect("unix stream pair");
        let server = tokio::spawn(async move {
            let body = read_frame_bytes(&mut server_stream)
                .await
                .expect("read request frame");
            let frame = decode_client_request_frame(&body).expect("decode request frame");
            let response = ResponseFrame {
                protocol: IPC_PROTOCOL_VERSION,
                id: frame.id.clone(),
                response: IpcResponse::Ok {
                    result: IpcResult::NetworkDisclosureRequired {
                        disclosure: NetworkDisclosureInfo {
                            stun_hosts: vec!["stun:stun.example.org:3478".to_owned()],
                            turn_mode: TurnModeWire::Off,
                            relay_only: false,
                            ip_family: IpFamilyWire::Auto,
                            contacts_external: true,
                            observed_metadata: Vec::new(),
                        },
                    },
                },
            };
            let body = serde_json::to_vec(&response).expect("serialize response frame");
            write_frame_body(&mut server_stream, &body)
                .await
                .expect("write response frame");
        });

        let mut client = IpcClient::from_stream(client_stream);
        let mut request = IpcRequest::Status { job: None };
        let cancel = CancellationToken::new();
        let prompt_started = Arc::new(tokio::sync::Notify::new());
        let prompt_started_wait = Arc::clone(&prompt_started);
        let cancel_task = cancel.clone();
        let canceller = tokio::spawn(async move {
            prompt_started_wait.notified().await;
            cancel_task.cancel();
        });
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            start_foreground_job_with_cancel(
                &mut client,
                &mut request,
                move |_disclosure| {
                    let prompt_started = Arc::clone(&prompt_started);
                    async move {
                        prompt_started.notify_one();
                        std::future::pending::<io::Result<Option<bool>>>().await
                    }
                },
                &cancel,
            ),
        )
        .await
        .expect("pending confirmation must be interrupted promptly");
        let error = result.expect_err("cancelled confirmation must fail");
        assert_eq!(error.code, "INTERRUPTED");
        assert_eq!(error.exit_status, EXIT_INTERRUPTED);
        assert!(
            error
                .message
                .contains("STUN/TURN disclosure was not confirmed"),
            "message: {}",
            error.message
        );
        canceller.await.expect("cancel task");
        server.await.expect("server task");
    }

    #[test]
    fn clap_error_output_flags_respect_double_dash_and_option_values() {
        let args = |items: &[&str]| -> Vec<OsString> { items.iter().map(OsString::from).collect() };
        assert_eq!(
            error_output_flags(&args(&["mxcat", "--", "--json", "--no-color"])),
            (false, false)
        );
        assert_eq!(
            error_output_flags(&args(&["mxcat", "--json", "--", "foo"])),
            (true, false)
        );
        assert_eq!(
            error_output_flags(&args(&["mxcat", "--config", "--json", "status"])),
            (false, false)
        );
        assert_eq!(
            error_output_flags(&args(&["mxcat", "-c", "--no-color", "status"])),
            (false, false)
        );
        assert_eq!(
            error_output_flags(&args(&["mxcat", "--log-file=--json", "--json", "status"])),
            (true, false)
        );
        assert_eq!(
            error_output_flags(&args(&["mxcat", "-vc", "--no-color", "status"])),
            (false, false)
        );
        assert_eq!(
            error_output_flags(&args(&["mxcat", "connect", "foo", "-p", "--json"])),
            (false, false)
        );
        assert_eq!(
            error_output_flags(&args(&[
                "mxcat",
                "connect",
                "foo",
                "-p",
                "8080",
                "--json",
                "--no-color"
            ])),
            (true, true)
        );
        assert_eq!(
            error_output_flags(&args(&["mxcat", "-vq", "--json", "status"])),
            (true, false)
        );
        // Unknown options in one subcommand must not consume a following
        // global flag just because another subcommand defines that option as
        // value-taking.
        assert_eq!(
            error_output_flags(&args(&["mxcat", "status", "--bind", "--json"])),
            (true, false)
        );
        assert_eq!(
            error_output_flags(&args(&["mxcat", "status", "-p", "--json"])),
            (true, false)
        );
        assert_eq!(
            error_output_flags(&args(&["mxcat", "2fa", "list", "--name", "--json"])),
            (true, false)
        );
        assert_eq!(
            error_output_flags(&args(&["mxcat", "2fa", "verify", "--name", "--json"])),
            (false, false)
        );
        assert_eq!(
            error_output_flags(&args(&["mxcat", "status", "--json"])),
            (true, false)
        );
    }
}
