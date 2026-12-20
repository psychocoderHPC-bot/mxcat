// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! CLI library facade for the `mxcat` binary.
//!
//! This crate owns the clap command model (`args`), validation and
//! normalization into typed invocation values (`cli`), per-invocation
//! configuration/environment resolution (`config`), versioned output, error
//! mapping, completions and man page generation (`output`), and the IPC
//! client/daemon dispatch layers (`client`, `render`, `run`).

#![forbid(unsafe_code)]

pub mod args;
pub mod cli;
pub mod client;
pub mod config;
pub mod output;
pub mod render;
pub mod run;
pub mod totp;

/// Installed binary name.
pub const BINARY_NAME: &str = "mxcat";

pub use args::Cli;
pub use cli::{
    AUTH_UNSUPPORTED, Action, ApproverAction, BindSpec, CliError, ConnectJob,
    DEFAULT_STARTUP_TIMEOUT_MS, DiscoverSpec, DurationMs, ICE_INTERFACE_REQUIRED, INVALID_SPEC,
    IceFamily, IcePolicy, LOCAL_POLICY_UNSUPPORTED, LOCAL_SIGNALING_UNSUPPORTED, ListenerJob,
    ListenerMode, LogConfig, LogLevel, LoginSpec, MAX_STARTUP_TIMEOUT_MS, MIN_STARTUP_TIMEOUT_MS,
    ParseError, ParsedInvocation, ServiceName, Shell, SignalingConfig, SignalingMode, SourcePrefix,
    StopSelector, StunEndpoint, StunHost, StunScheme, TargetEndpoint, TargetHost, TotpAction,
    TurnMode, normalize, parse_invocation_from,
};
pub use config::{
    CONFIG_INVALID, CONFIG_NOT_FOUND, ConfigError, DEFAULT_CONFIG_RELATIVE_PATH, ENV_CONFIG,
    ENV_DEVICE_NAME, ENV_DISCOVERY_TIMEOUT, ENV_FORBIDDEN, ENV_HANDSHAKE_TIMEOUT, ENV_HEARTBEAT,
    ENV_INVALID, ENV_LOG_LEVEL, ENV_NO_AUTO_START, ENV_NO_COLOR, ENV_PROFILE, ENV_STUN,
    ENV_TIMEOUT, ENV_TURN, ENV_WAIT, INVALID_SETTINGS, MANDATORY_AUTH_METHOD, ResolvedInvocation,
    ResolvedLogConfig, ResolvedLoginConfig, ResolvedSettings, resolve_invocation,
    resolve_invocation_with_env,
};
pub use output::{
    EXIT_AMBIGUOUS_SELECTION, EXIT_AUTHORIZATION_DENIED, EXIT_BUSY_OR_DEADLINE,
    EXIT_DAEMON_OR_STORAGE, EXIT_INTERRUPTED, EXIT_INVALID_INPUT, EXIT_LOCAL_SOCKET,
    EXIT_LOGIN_OR_TRUST_REQUIRED, EXIT_NEGOTIATION_OR_NETWORK, EXIT_NO_LIVE_RESPONSE, EXIT_SUCCESS,
    ErrorEvent, ErrorMetadata, LocalJobFields, Output, PromptDestination, ReadyEvent, ResultEvent,
    StatusEvent, StatusJob, color_enabled, command, completion_script, completion_script_string,
    error_metadata, exit_status_for_error_code, man_page, prompt_destination,
    recovery_for_error_code, write_completion, write_man_page, write_prompt,
};

pub use run::entry as run_entry;
