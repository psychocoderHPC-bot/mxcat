// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Validation and normalization of parsed CLI input into typed invocation
//! values.
//!
//! The parser in [`crate::args`] is deliberately syntax-only. This module
//! enforces the cross-option rules and endpoint policy from the CLI contract
//! and produces [`ParsedInvocation`] values. Configuration, environment
//! overrides, output formatting and IPC still belong to later layers.

use std::ffi::OsString;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU16;
use std::path::PathBuf;

use clap::Parser;
use mxcat_matrix::identity::{ServerName, resolve_explicit_homeserver};
use mxcat_runtime::DeviceDisplayName;

use crate::args::{
    ActionCommand, ApproverCommand, Cli, ConnectArgs, DiscoverArgs, ListenArgs, LogLevelArg,
    ShellArg, SignalingModeArg, StopArgs, TurnModeArg, TwofaArgs, TwofaCommand,
};

/// Stable error code for malformed endpoint, bind, CIDR or port syntax.
pub const INVALID_ENDPOINT: &str = "INVALID_ENDPOINT";
/// Stable error code for a literal target address outside the v1 policy.
pub const TARGET_ADDRESS_DENIED: &str = "TARGET_ADDRESS_DENIED";
/// Stable error code for a non-loopback bind missing `--allow-from`.
pub const SOURCE_POLICY_REQUIRED: &str = "SOURCE_POLICY_REQUIRED";
/// Stable error code for a malformed CLI argument combination.
pub const INVALID_ARGUMENT: &str = "INVALID_ARGUMENT";
/// Stable error code for a malformed or out-of-range duration.
pub const INVALID_DURATION: &str = "INVALID_DURATION";
/// Stable error code for a local signaling specification rejected as unsupported.
pub const INVALID_SPEC: &str = "INVALID_SPEC";
/// Stable error code for local signaling policy rejection or substitution.
pub const LOCAL_POLICY_UNSUPPORTED: &str = "LOCAL_POLICY_UNSUPPORTED";
/// Stable error code when this binary lacks the local-signaling feature.
pub const LOCAL_SIGNALING_UNSUPPORTED: &str = "LOCAL_SIGNALING_UNSUPPORTED";
/// Stable error code when a local end-to-end session lacks an ICE interface.
pub const ICE_INTERFACE_REQUIRED: &str = "ICE_INTERFACE_REQUIRED";
/// Stable error code when TOTP/2FA support is unavailable or locally rejected.
pub const AUTH_UNSUPPORTED: &str = "AUTH_UNSUPPORTED";

/// Built-in profile name.
pub const DEFAULT_PROFILE: &str = "default";
/// Built-in public STUN URI.
pub const DEFAULT_STUN_URI: &str = "stun:stun.cloudflare.com:3478";
/// Built-in heartbeat interval in milliseconds.
pub const DEFAULT_HEARTBEAT_MS: u64 = 20_000;
/// Built-in lease timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 120_000;
/// Built-in handshake timeout in milliseconds.
pub const DEFAULT_HANDSHAKE_TIMEOUT_MS: u64 = 30_000;
/// Built-in busy wait budget in milliseconds.
pub const DEFAULT_WAIT_MS: u64 = 150_000;
/// Built-in discovery round timeout in milliseconds.
pub const DEFAULT_DISCOVERY_TIMEOUT_MS: u64 = 3_000;
/// Built-in multi-mode client capacity.
pub const DEFAULT_MAX_CLIENTS: u8 = 4;
/// Middleware-free exclusive-mode client capacity.
pub const EXCLUSIVE_MAX_CLIENTS: u8 = 1;
/// Default local connect/discover startup deadline in milliseconds.
pub const DEFAULT_STARTUP_TIMEOUT_MS: u64 = 15_000;
/// Minimum accepted local startup deadline in milliseconds.
pub const MIN_STARTUP_TIMEOUT_MS: u64 = 100;
/// Maximum accepted local startup deadline in milliseconds (one hour).
pub const MAX_STARTUP_TIMEOUT_MS: u64 = 3_600_000;
/// Maximum local identity directory path bytes.
const MAX_IDENTITY_DIR_BYTES: usize = 4096;

/// Selected signaling backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalingMode {
    /// Existing Matrix encrypted signaling backend.
    Matrix,
    /// Explicit authenticated direct local signaling.
    Direct,
    /// Interface-scoped mDNS discovery plus authenticated direct signaling.
    Mdns,
}

impl SignalingMode {
    /// Stable mode label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Matrix => "matrix",
            Self::Direct => "direct",
            Self::Mdns => "mdns",
        }
    }

    /// Whether this is an explicit local signaling mode.
    #[must_use]
    pub const fn is_local(self) -> bool {
        !matches!(self, Self::Matrix)
    }
}

impl fmt::Display for SignalingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalized signaling selection and local-only options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalingConfig {
    /// Selected signaling backend.
    pub mode: SignalingMode,
    /// Canonical direct listener signaling bind `IP:PORT`.
    pub signal_bind: Option<String>,
    /// Canonical direct connector or discover peer `IP:PORT`.
    pub peer: Option<String>,
    /// Validated mDNS multicast interface.
    pub signal_interface: Option<String>,
    /// Numeric mDNS listener signaling port (0 requests an ephemeral port).
    pub signal_port: Option<u16>,
    /// Optional selected local ICE interface.
    pub ice_interface: Option<String>,
    /// Validated local identity directory path reference.
    pub identity_dir: Option<String>,
    /// Local connect or discover startup deadline.
    pub startup_timeout: Option<DurationMs>,
}

impl SignalingConfig {
    /// Default Matrix signaling with no local options.
    #[must_use]
    pub fn matrix() -> Self {
        Self {
            mode: SignalingMode::Matrix,
            signal_bind: None,
            peer: None,
            signal_interface: None,
            signal_port: None,
            ice_interface: None,
            identity_dir: None,
            startup_timeout: None,
        }
    }

    /// Whether this invocation selects local signaling.
    #[must_use]
    pub const fn is_local(&self) -> bool {
        self.mode.is_local()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignalingRole {
    Listen,
    Connect,
    Discover,
}

fn convert_signaling_mode(value: SignalingModeArg) -> SignalingMode {
    match value {
        SignalingModeArg::Matrix => SignalingMode::Matrix,
        SignalingModeArg::Direct => SignalingMode::Direct,
        SignalingModeArg::Mdns => SignalingMode::Mdns,
    }
}

/// Checked duration in integer milliseconds, matching the wire contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DurationMs(u64);

impl DurationMs {
    /// Construct from an already validated millisecond count.
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    /// Return the duration in milliseconds.
    #[must_use]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Return whether the duration is zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for DurationMs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}ms", self.0)
    }
}

/// A validated, case-sensitive service name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceName(String);

impl ServiceName {
    /// Validate and wrap a service name.
    pub fn new(raw: &str) -> Result<Self, CliError> {
        if mxcat_core::auth::is_reserved_totp_identifier(raw) {
            return Err(CliError::new(
                INVALID_ARGUMENT,
                format!(
                    "service name {raw:?} is reserved for an unsupported authentication feature"
                ),
            ));
        }
        validate_service_name(raw, "service name").map(Self)
    }

    /// Return the service name text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ServiceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Host part of a listener target.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetHost {
    /// Canonical, policy-checked literal IP address.
    Ip(IpAddr),
    /// DNS name resolved and policy-checked by the listener daemon.
    Dns(String),
}

/// Validated listener target endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TargetEndpoint {
    /// Host literal or DNS name.
    pub host: TargetHost,
    /// Explicit non-zero TCP port.
    pub port: NonZeroU16,
}

impl TargetEndpoint {
    fn loopback_v4(port: u16) -> Result<Self, CliError> {
        let port = NonZeroU16::new(port)
            .ok_or_else(|| CliError::new(INVALID_ENDPOINT, "port must be in 1..=65535"))?;
        Ok(Self {
            host: TargetHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port,
        })
    }
}

/// Normalized local bind selector for `connect`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BindSpec {
    /// Loopback bind; `None` uses the offered service port.
    Loopback {
        /// Optional local port.
        port: Option<u16>,
    },
    /// Explicit non-loopback literal socket address.
    Socket(SocketAddr),
    /// Named interface selected in the connector daemon's namespace.
    Interface {
        /// Interface name.
        name: String,
        /// Optional local port; `None` uses the offered service port.
        port: Option<u16>,
    },
}

/// Validated private source network for `--allow-from`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourcePrefix {
    /// Network address with host bits cleared.
    pub addr: IpAddr,
    /// Prefix length in bits.
    pub prefix_len: u8,
}

impl SourcePrefix {
    /// Return whether this prefix uses IPv4.
    #[must_use]
    pub const fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }
}

/// ICE transport address-family restriction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IceFamily {
    /// Automatic family gathering.
    Auto,
    /// IPv4 only.
    Ipv4,
    /// IPv6 only.
    Ipv6,
}

/// TURN relay policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TurnMode {
    /// No TURN relay.
    Off,
    /// Authorized homeserver-provided Matrix TURN relays.
    Matrix,
}

/// STUN URI scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StunScheme {
    /// `stun:` plain STUN.
    Stun,
    /// `stuns:` STUN over TLS.
    Stuns,
}

/// Host part of a STUN URI.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StunHost {
    /// Canonical literal IP address.
    Ip(IpAddr),
    /// DNS host name.
    Dns(String),
}

/// Validated STUN endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StunEndpoint {
    /// URI scheme.
    pub scheme: StunScheme,
    /// Host literal or DNS name.
    pub host: StunHost,
    /// Explicit non-zero port.
    pub port: NonZeroU16,
}

/// Normalized ICE/network policy for `listen` and `connect`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IcePolicy {
    /// Replacement STUN list; empty disables standalone STUN.
    pub stun: Vec<StunEndpoint>,
    /// Whether the CLI explicitly selected a STUN policy (including
    /// `--no-stun` or a relay-only suppression). Later configuration/env
    /// resolution must not override an explicit CLI choice.
    pub stun_explicit: bool,
    /// Effective TURN mode at the CLI tier.
    pub turn: TurnMode,
    /// Whether `--turn` was given explicitly.
    pub turn_explicit: bool,
    /// Require a local TURN relay and forbid direct fallback.
    pub relay_only: bool,
    /// ICE transport family filter.
    pub family: IceFamily,
    /// Whether an ICE family flag was given explicitly.
    pub family_explicit: bool,
}

/// Listener admission mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ListenerMode {
    /// One client session at a time.
    Exclusive,
    /// Multiple independent client sessions up to `max_clients`.
    Multi,
}

/// Normalized `listen` job specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerJob {
    /// Service name.
    pub name: ServiceName,
    /// Fixed local service endpoint.
    pub target: TargetEndpoint,
    /// Exclusive or multi mode.
    pub mode: ListenerMode,
    /// Effective client capacity (1 exclusive, 1-16 multi).
    pub max_clients: u8,
    /// Whether `--multi` or `--exclusive` was given explicitly.
    pub mode_explicit: bool,
    /// Heartbeat interval.
    pub heartbeat: DurationMs,
    /// Whether `--heartbeat` was given explicitly.
    pub heartbeat_explicit: bool,
    /// Lease timeout.
    pub timeout: DurationMs,
    /// Whether `--timeout` was given explicitly.
    pub timeout_explicit: bool,
    /// Handshake timeout.
    pub handshake_timeout: DurationMs,
    /// Whether `--handshake-timeout` was given explicitly.
    pub handshake_timeout_explicit: bool,
    /// ICE and network policy.
    pub ice: IcePolicy,
    /// Resolved TOTP factor name when `--2fa[=NAME]` was requested.
    pub totp: Option<String>,
}

/// Normalized `connect` job specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectJob {
    /// Service name.
    pub name: ServiceName,
    /// Normalized local bind selector.
    pub bind: BindSpec,
    /// Normalized source restrictions for LAN sharing.
    pub allow_from: Vec<SourcePrefix>,
    /// Optional pinned remote device ID.
    pub device: Option<String>,
    /// Busy retry budget; `--no-wait` normalizes to zero.
    pub wait: DurationMs,
    /// Whether `--wait` or `--no-wait` was given explicitly.
    pub wait_explicit: bool,
    /// Discovery round timeout.
    pub discovery_timeout: DurationMs,
    /// Whether `--discovery-timeout` was given explicitly.
    pub discovery_timeout_explicit: bool,
    /// ICE and network policy.
    pub ice: IcePolicy,
    /// Resolved marker when bare `--2fa` was requested; explicit factor names
    /// are rejected for `connect` and never transmitted over IPC.
    pub totp: Option<String>,
    /// Whether `--2fa-stdin` was requested.
    pub totp_stdin: bool,
}

/// Normalized login arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginSpec {
    /// Validated full Matrix ID.
    pub user: String,
    /// Optional validated HTTPS homeserver URL.
    pub homeserver: Option<String>,
    /// Request strict server-enforced isolation and refuse broad-scope tokens.
    pub strict_isolation: bool,
    /// Optional validated Matrix device display name from the command line.
    pub device_name: Option<String>,
}

/// Normalized discovery arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoverSpec {
    /// Optional service name filter.
    pub name: Option<ServiceName>,
    /// Discovery round timeout.
    pub discovery_timeout: DurationMs,
    /// Whether `--discovery-timeout` was given explicitly.
    pub discovery_timeout_explicit: bool,
}

/// Selector for `stop`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopSelector {
    /// Select by local service name.
    Name(ServiceName),
    /// Select by unique local job ID.
    Job(String),
}

/// Nested `approver` action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApproverAction {
    /// Add an approver device.
    Add {
        /// Device ID.
        device: String,
    },
    /// List approvers.
    List,
    /// Remove an approver device.
    Remove {
        /// Device ID.
        device: String,
    },
}

/// Normalized `2fa` management action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TotpAction {
    /// Create a fresh TOTP profile.
    Init {
        /// Factor/profile name.
        name: String,
        /// Optional issuer label.
        issuer: Option<String>,
        /// Optional account label.
        account: Option<String>,
    },
    /// List profiles, bindings and vault state.
    List,
    /// Verify a profile with a current code.
    Verify {
        /// Factor/profile name.
        name: String,
    },
    /// Rotate or recover a profile.
    Rotate {
        /// Factor/profile name.
        name: String,
        /// Optional issuer label.
        issuer: Option<String>,
        /// Optional account label.
        account: Option<String>,
        /// Whether explicit local recovery is requested.
        recovery: bool,
    },
    /// Remove an unbound profile.
    Remove {
        /// Factor/profile name.
        name: String,
    },
    /// Bind or replace a service binding.
    Bind {
        /// Service name.
        service: ServiceName,
        /// Factor/profile name.
        factor: String,
    },
    /// Remove a service binding.
    Unbind {
        /// Service name.
        service: ServiceName,
    },
}

/// Supported completion shells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Shell {
    /// Bourne Again Shell.
    Bash,
    /// Z shell.
    Zsh,
    /// Friendly interactive shell.
    Fish,
}

/// Explicit log level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    /// Error only.
    Error,
    /// Warnings and errors.
    Warn,
    /// Informational messages.
    Info,
    /// Debug messages.
    Debug,
    /// Trace messages.
    Trace,
}

/// Normalized global logging and output configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    /// Verbose count (0-3).
    pub verbose: u8,
    /// Quiet mode flag.
    pub quiet: bool,
    /// Explicit log level from `--log-level`.
    pub level: Option<LogLevel>,
    /// Optional private log file path.
    pub log_file: Option<PathBuf>,
    /// Newline-delimited JSON output flag.
    pub json: bool,
    /// ANSI color suppression flag.
    pub no_color: bool,
}

/// Normalized action model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// `login`.
    Login(LoginSpec),
    /// `devices`.
    Devices,
    /// `trust`.
    Trust {
        /// Device ID.
        device: String,
    },
    /// `revoke`.
    Revoke {
        /// Device ID.
        device: String,
    },
    /// `verify`.
    Verify {
        /// Target device ID.
        device: String,
    },
    /// `discover`.
    Discover(DiscoverSpec),
    /// `listen`.
    Listen(ListenerJob),
    /// `connect`.
    Connect(ConnectJob),
    /// `status`.
    Status,
    /// `stop`.
    Stop {
        /// Unique selector.
        selector: StopSelector,
        /// Connect only; do not auto-start the daemon and treat an absent
        /// daemon or job as success.
        connect_only: bool,
    },
    /// `daemon`.
    Daemon,
    /// `logout`.
    Logout,
    /// `2fa` management command.
    Twofa(TotpAction),
    /// `lock`.
    Lock,
    /// `unlock`.
    Unlock,
    /// `doctor`.
    Doctor {
        /// Explicit network probe flag.
        network: bool,
    },
    /// `completions`.
    Completions {
        /// Target shell.
        shell: Shell,
    },
    /// `approver`.
    Approver(ApproverAction),
    /// `request-access`.
    RequestAccess {
        /// Device ID.
        device: String,
    },
    /// `approvals`.
    Approvals,
    /// `approve`.
    Approve {
        /// Request ID.
        request: String,
    },
    /// `deny`.
    Deny {
        /// Request ID.
        request: String,
    },
}

/// Fully parsed and validated invocation before config/env resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedInvocation {
    /// Normalized action and its job specification.
    pub action: Action,
    /// Normalized signaling backend and local-only options.
    pub signaling: SignalingConfig,
    /// Explicit `-c/--config` path, if supplied.
    pub config: Option<PathBuf>,
    /// Selected profile name, defaulting to `default`.
    pub profile: String,
    /// Whether `--profile` was supplied explicitly.
    pub profile_explicit: bool,
    /// Normalized log/output configuration.
    pub log: LogConfig,
}

/// Validation error carrying a stable code and an actionable message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    code: &'static str,
    message: String,
    exit_status: i32,
}

impl CliError {
    /// Construct an error with a stable code and the invalid-input exit status.
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            exit_status: 2,
        }
    }

    /// Construct a local policy rejection with authorization-denied exit status.
    #[must_use]
    pub fn policy_unsupported(message: impl Into<String>) -> Self {
        Self {
            code: LOCAL_POLICY_UNSUPPORTED,
            message: message.into(),
            exit_status: 10,
        }
    }

    /// Construct an unsupported-authorization rejection with exit status 10.
    #[must_use]
    pub fn auth_unsupported(message: impl Into<String>) -> Self {
        Self {
            code: AUTH_UNSUPPORTED,
            message: message.into(),
            exit_status: 10,
        }
    }

    /// Return the stable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Return the human-readable message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Return the CLI exit status for this validation error.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        self.exit_status
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CliError {}

/// Error from parsing and normalizing a command line.
#[derive(Debug)]
pub enum ParseError {
    /// Clap syntax/help/version error.
    Clap(clap::Error),
    /// Cross-option or semantic CLI validation error.
    Validation(CliError),
}

impl ParseError {
    /// Exit status compatible with the CLI contract.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Clap(error) => error.exit_code(),
            Self::Validation(error) => error.exit_code(),
        }
    }

    /// Return the validation code when this is a semantic error.
    #[must_use]
    pub fn validation_code(&self) -> Option<&'static str> {
        match self {
            Self::Clap(_) => None,
            Self::Validation(error) => Some(error.code()),
        }
    }

    /// Return whether this error is clap help or version output.
    #[must_use]
    pub fn is_help_or_version(&self) -> bool {
        match self {
            Self::Clap(error) => matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp
                    | clap::error::ErrorKind::DisplayVersion
                    | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            ),
            Self::Validation(_) => false,
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Clap(error) => error.fmt(f),
            Self::Validation(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Clap(error) => Some(error),
            Self::Validation(error) => Some(error),
        }
    }
}

/// Parse and normalize a command line in one step.
pub fn parse_invocation_from<I, T>(args: I) -> Result<ParsedInvocation, ParseError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = Cli::try_parse_from(args).map_err(ParseError::Clap)?;
    normalize(cli).map_err(ParseError::Validation)
}

impl Cli {
    /// Convert this raw CLI structure into a normalized invocation.
    pub fn into_invocation(self) -> Result<ParsedInvocation, CliError> {
        normalize(self)
    }
}

/// Validate and normalize a raw clap structure.
pub fn normalize(cli: Cli) -> Result<ParsedInvocation, CliError> {
    let Cli {
        action,
        verbose,
        quiet,
        log_level,
        log_file,
        config,
        profile,
        json,
        no_color,
    } = cli;

    if action_requires_totp(&action) && !cfg!(feature = "totp-v1") {
        return Err(CliError::auth_unsupported(
            "TOTP/2FA support is not enabled in this mxcat build; rebuild with the `totp-v1` Cargo feature",
        ));
    }
    if verbose > 3 {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`-v/--verbose` may be specified at most three times",
        ));
    }
    if quiet && verbose > 0 {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`-q/--quiet` and `-v/--verbose` cannot be used together",
        ));
    }
    if log_level.is_some() && (verbose > 0 || quiet) {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--log-level` cannot be combined with `-v/--verbose` or `-q/--quiet`",
        ));
    }

    let config = config
        .map(|path| validate_path(path, "`-c/--config`"))
        .transpose()?;
    let log_file = log_file
        .map(|path| validate_path(path, "`--log-file`"))
        .transpose()?;

    let (profile, profile_explicit) = match profile {
        Some(raw) => (validate_service_name(&raw, "profile")?, true),
        None => (DEFAULT_PROFILE.to_string(), false),
    };
    let level = log_level.map(convert_log_level);

    let log = LogConfig {
        verbose,
        quiet,
        level,
        log_file,
        json,
        no_color,
    };

    let (action, signaling) = match action {
        ActionCommand::Login(args) => {
            let user = validate_matrix_id(&args.user)?;
            let homeserver = args
                .homeserver
                .as_deref()
                .map(|raw| validate_login_homeserver(&user, raw))
                .transpose()?;
            let device_name = args
                .device_name
                .as_deref()
                .map(|raw| validate_device_display_name(raw, "`--device-name`"))
                .transpose()?;
            (
                Action::Login(LoginSpec {
                    user,
                    homeserver,
                    strict_isolation: args.strict_isolation,
                    device_name,
                }),
                SignalingConfig::matrix(),
            )
        }
        ActionCommand::Devices => (Action::Devices, SignalingConfig::matrix()),
        ActionCommand::Trust(args) => (
            Action::Trust {
                device: validate_device_id(&args.device, "device ID")?,
            },
            SignalingConfig::matrix(),
        ),
        ActionCommand::Revoke(args) => (
            Action::Revoke {
                device: validate_device_id(&args.device, "device ID")?,
            },
            SignalingConfig::matrix(),
        ),
        ActionCommand::Verify(args) => (
            Action::Verify {
                device: validate_device_id(&args.device, "device ID")?,
            },
            SignalingConfig::matrix(),
        ),
        ActionCommand::Discover(args) => {
            let (spec, signaling) = normalize_discover(args)?;
            (Action::Discover(spec), signaling)
        }
        ActionCommand::Listen(args) => {
            let (job, signaling) = normalize_listen(args)?;
            (Action::Listen(job), signaling)
        }
        ActionCommand::Connect(args) => {
            let (job, signaling) = normalize_connect(args)?;
            (Action::Connect(job), signaling)
        }
        ActionCommand::Status => (Action::Status, SignalingConfig::matrix()),
        ActionCommand::Stop(args) => {
            let connect_only = args.connect_only;
            (
                Action::Stop {
                    selector: normalize_stop(args)?,
                    connect_only,
                },
                SignalingConfig::matrix(),
            )
        }
        ActionCommand::Daemon => (Action::Daemon, SignalingConfig::matrix()),
        ActionCommand::Logout => (Action::Logout, SignalingConfig::matrix()),
        ActionCommand::Twofa(args) => (
            Action::Twofa(normalize_twofa(args)?),
            SignalingConfig::matrix(),
        ),
        ActionCommand::Lock => (Action::Lock, SignalingConfig::matrix()),
        ActionCommand::Unlock => (Action::Unlock, SignalingConfig::matrix()),
        ActionCommand::Doctor(args) => (
            Action::Doctor {
                network: args.network,
            },
            SignalingConfig::matrix(),
        ),
        ActionCommand::Completions(args) => (
            Action::Completions {
                shell: convert_shell(args.shell),
            },
            SignalingConfig::matrix(),
        ),
        ActionCommand::Approver(args) => {
            let action = match args.command {
                ApproverCommand::Add(args) => ApproverAction::Add {
                    device: validate_device_id(&args.device, "device ID")?,
                },
                ApproverCommand::List => ApproverAction::List,
                ApproverCommand::Remove(args) => ApproverAction::Remove {
                    device: validate_device_id(&args.device, "device ID")?,
                },
            };
            (Action::Approver(action), SignalingConfig::matrix())
        }
        ActionCommand::RequestAccess(args) => (
            Action::RequestAccess {
                device: validate_device_id(&args.device, "device ID")?,
            },
            SignalingConfig::matrix(),
        ),
        ActionCommand::Approvals => (Action::Approvals, SignalingConfig::matrix()),
        ActionCommand::Approve(args) => (
            Action::Approve {
                request: validate_request_id(&args.request)?,
            },
            SignalingConfig::matrix(),
        ),
        ActionCommand::Deny(args) => (
            Action::Deny {
                request: validate_request_id(&args.request)?,
            },
            SignalingConfig::matrix(),
        ),
    };

    Ok(ParsedInvocation {
        action,
        signaling,
        config,
        profile,
        profile_explicit,
        log,
    })
}

fn normalize_discover(args: DiscoverArgs) -> Result<(DiscoverSpec, SignalingConfig), CliError> {
    let DiscoverArgs {
        name_pos,
        name_opt,
        discovery_timeout,
        signaling,
        signal_bind,
        peer,
        signal_interface,
        signal_port,
        ice_interface,
        identity_dir,
        startup_timeout,
    } = args;
    let name = match (name_pos.as_deref(), name_opt.as_deref()) {
        (Some(_), Some(_)) => {
            return Err(CliError::new(
                INVALID_ARGUMENT,
                "use either the positional service name or `-n/--name`, not both",
            ));
        }
        (Some(name), None) | (None, Some(name)) => Some(ServiceName::new(name)?),
        (None, None) => None,
    };
    let signaling = normalize_signaling(
        signaling,
        signal_bind,
        peer,
        signal_interface,
        signal_port,
        ice_interface,
        identity_dir,
        startup_timeout,
        SignalingRole::Discover,
    )?;
    if signaling.is_local() {
        if name.is_none() {
            return Err(CliError::new(
                INVALID_ARGUMENT,
                "local `discover` requires an exact service name",
            ));
        }
        if discovery_timeout.is_some() {
            return Err(CliError::new(
                INVALID_ARGUMENT,
                "`--discovery-timeout` is only valid for Matrix discovery; use `--startup-timeout` for local signaling",
            ));
        }
    }
    let (discovery_timeout, discovery_timeout_explicit) = parse_duration_or_default(
        discovery_timeout.as_deref(),
        "--discovery-timeout",
        DEFAULT_DISCOVERY_TIMEOUT_MS,
        false,
    )?;
    Ok((
        DiscoverSpec {
            name,
            discovery_timeout,
            discovery_timeout_explicit,
        },
        signaling,
    ))
}

fn normalize_listen(args: ListenArgs) -> Result<(ListenerJob, SignalingConfig), CliError> {
    let ListenArgs {
        name_pos,
        name_opt,
        legacy,
        port,
        target,
        multi,
        exclusive,
        max_clients,
        heartbeat,
        timeout,
        handshake_timeout,
        stun,
        no_stun,
        turn,
        relay_only,
        ipv4,
        ipv6,
        signaling,
        signal_bind,
        peer,
        signal_interface,
        signal_port,
        ice_interface,
        identity_dir,
        startup_timeout,
        twofa,
    } = args;
    if legacy.is_some() {
        return Err(legacy_syntax_error("listen"));
    }
    let name = require_exactly_one_name(name_pos.as_deref(), name_opt.as_deref(), "listen")?;
    let totp = resolve_twofa_flag(twofa, name.as_str())?;
    if totp.is_some()
        && matches!(
            signaling,
            Some(SignalingModeArg::Direct | SignalingModeArg::Mdns)
        )
    {
        return Err(local_totp_rejected());
    }

    let target = match (target.as_deref(), port.as_deref()) {
        (Some(_), Some(_)) => {
            return Err(CliError::new(
                INVALID_ARGUMENT,
                "`--target` already includes a port and conflicts with `-p/--port`",
            ));
        }
        (Some(target), None) => parse_target(target)?,
        (None, Some(port)) => TargetEndpoint::loopback_v4(parse_port(port)?)?,
        (None, None) => {
            return Err(CliError::new(
                INVALID_ARGUMENT,
                "`listen` requires `--target HOST:PORT` or `-p/--port PORT`",
            ));
        }
    };

    if multi && exclusive {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--multi` and `--exclusive` cannot be used together",
        ));
    }
    let mode = if multi {
        ListenerMode::Multi
    } else {
        ListenerMode::Exclusive
    };
    let mode_explicit = multi || exclusive;
    let max_clients = match max_clients.as_deref() {
        Some(raw) => {
            if mode != ListenerMode::Multi {
                return Err(CliError::new(
                    INVALID_ARGUMENT,
                    "`--max-clients` is only valid in `--multi` mode",
                ));
            }
            parse_max_clients(raw)?
        }
        None => match mode {
            ListenerMode::Multi => DEFAULT_MAX_CLIENTS,
            ListenerMode::Exclusive => EXCLUSIVE_MAX_CLIENTS,
        },
    };

    let (heartbeat, heartbeat_explicit) = parse_duration_or_default(
        heartbeat.as_deref(),
        "--heartbeat",
        DEFAULT_HEARTBEAT_MS,
        false,
    )?;
    let (timeout, timeout_explicit) =
        parse_duration_or_default(timeout.as_deref(), "--timeout", DEFAULT_TIMEOUT_MS, false)?;
    let (handshake_timeout, handshake_timeout_explicit) = parse_duration_or_default(
        handshake_timeout.as_deref(),
        "--handshake-timeout",
        DEFAULT_HANDSHAKE_TIMEOUT_MS,
        false,
    )?;
    // One-sided CLI overrides may be completed by config/env tiers, so only
    // validate here when both timers are fixed by the CLI. The effective pair
    // is always validated during configuration resolution.
    if heartbeat_explicit && timeout_explicit {
        validate_timeout(timeout, heartbeat)?;
    }

    let signaling = normalize_signaling(
        signaling,
        signal_bind,
        peer,
        signal_interface,
        signal_port,
        ice_interface,
        identity_dir,
        startup_timeout,
        SignalingRole::Listen,
    )?;
    if totp.is_some() && signaling.is_local() {
        return Err(local_totp_rejected());
    }
    let ice = if signaling.is_local() {
        normalize_local_ice_policy(stun, no_stun, turn, relay_only, ipv4, ipv6)?
    } else {
        normalize_ice_policy(stun, no_stun, turn, relay_only, ipv4, ipv6)?
    };

    Ok((
        ListenerJob {
            name,
            target,
            mode,
            max_clients,
            mode_explicit,
            heartbeat,
            heartbeat_explicit,
            timeout,
            timeout_explicit,
            handshake_timeout,
            handshake_timeout_explicit,
            ice,
            totp,
        },
        signaling,
    ))
}

fn normalize_connect(args: ConnectArgs) -> Result<(ConnectJob, SignalingConfig), CliError> {
    let ConnectArgs {
        name_pos,
        name_opt,
        legacy,
        port,
        bind,
        interface,
        allow_from: allow_from_raw,
        device: device_raw,
        wait,
        no_wait,
        discovery_timeout,
        stun,
        no_stun,
        turn,
        relay_only,
        ipv4,
        ipv6,
        signaling,
        signal_bind,
        peer,
        signal_interface,
        signal_port,
        ice_interface,
        identity_dir,
        startup_timeout,
        twofa,
        twofa_stdin,
    } = args;
    if legacy.is_some() {
        return Err(legacy_syntax_error("connect"));
    }
    let name = require_exactly_one_name(name_pos.as_deref(), name_opt.as_deref(), "connect")?;
    let totp = resolve_connect_twofa_flag(twofa, name.as_str())?;
    if twofa_stdin && totp.is_some() {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--2fa` and `--2fa-stdin` cannot be used together; `--2fa-stdin` already selects TOTP input from stdin",
        ));
    }
    if (totp.is_some() || twofa_stdin)
        && matches!(
            signaling,
            Some(SignalingModeArg::Direct | SignalingModeArg::Mdns)
        )
    {
        return Err(local_totp_rejected());
    }

    if bind.is_some() && interface.is_some() {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--bind` and `--interface` cannot be used together",
        ));
    }
    if bind.is_some() && port.is_some() {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--bind` already includes a port and conflicts with `-p/--port`",
        ));
    }

    let allow_from = allow_from_raw
        .iter()
        .map(|raw| parse_source_prefix(raw))
        .collect::<Result<Vec<_>, _>>()?;

    let (bind_spec, bind_is_ipv4, bind_is_loopback) = if let Some(raw_bind) = bind.as_deref() {
        let parsed = parse_bind(raw_bind)?;
        (parsed.spec, parsed.is_ipv4, parsed.is_loopback)
    } else if let Some(raw_iface) = interface.as_deref() {
        let iface = validate_interface(raw_iface)?;
        let port = port.as_deref().map(parse_port).transpose()?;
        let is_loopback = iface == "lo";
        (BindSpec::Interface { name: iface, port }, true, is_loopback)
    } else if let Some(raw_port) = port.as_deref() {
        let port = parse_port(raw_port)?;
        (BindSpec::Loopback { port: Some(port) }, true, true)
    } else {
        (BindSpec::Loopback { port: None }, true, true)
    };

    if bind_is_loopback {
        if !allow_from.is_empty() {
            return Err(CliError::new(
                INVALID_ARGUMENT,
                "`--allow-from` is only valid for non-loopback binds",
            ));
        }
    } else if allow_from.is_empty() {
        return Err(CliError::new(
            SOURCE_POLICY_REQUIRED,
            "a non-loopback bind requires at least one `--allow-from CIDR` (for example `--allow-from 192.168.1.0/24`)",
        ));
    } else {
        for prefix in &allow_from {
            if prefix.is_ipv4() != bind_is_ipv4 {
                let expected = if bind_is_ipv4 { "IPv4" } else { "IPv6" };
                return Err(CliError::new(
                    INVALID_ENDPOINT,
                    format!(
                        "`--allow-from` entry {:?} must match the bind address family ({expected})",
                        prefix.addr
                    ),
                ));
            }
        }
    }

    let device = device_raw
        .as_deref()
        .map(|raw| validate_device_id(raw, "device ID"))
        .transpose()?;

    if no_wait && wait.is_some() {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--wait` and `--no-wait` cannot be used together",
        ));
    }
    let (wait, wait_explicit) = if no_wait {
        (DurationMs::from_millis(0), true)
    } else {
        parse_duration_or_default(wait.as_deref(), "--wait", DEFAULT_WAIT_MS, true)?
    };

    let signaling = normalize_signaling(
        signaling,
        signal_bind,
        peer,
        signal_interface,
        signal_port,
        ice_interface,
        identity_dir,
        startup_timeout,
        SignalingRole::Connect,
    )?;
    if signaling.is_local() && discovery_timeout.is_some() {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--discovery-timeout` is only valid for Matrix signaling; use `--startup-timeout` for local signaling",
        ));
    }
    let (discovery_timeout, discovery_timeout_explicit) = parse_duration_or_default(
        discovery_timeout.as_deref(),
        "--discovery-timeout",
        DEFAULT_DISCOVERY_TIMEOUT_MS,
        false,
    )?;
    if signaling.is_local() && device.is_some() {
        return Err(CliError::policy_unsupported(
            "local signaling does not use Matrix device trust; remove `--device`",
        ));
    }
    if (totp.is_some() || twofa_stdin) && signaling.is_local() {
        return Err(local_totp_rejected());
    }
    let ice = if signaling.is_local() {
        normalize_local_ice_policy(stun, no_stun, turn, relay_only, ipv4, ipv6)?
    } else {
        normalize_ice_policy(stun, no_stun, turn, relay_only, ipv4, ipv6)?
    };

    Ok((
        ConnectJob {
            name,
            bind: bind_spec,
            allow_from,
            device,
            wait,
            wait_explicit,
            discovery_timeout,
            discovery_timeout_explicit,
            ice,
            totp,
            totp_stdin: twofa_stdin,
        },
        signaling,
    ))
}

fn action_requires_totp(action: &ActionCommand) -> bool {
    match action {
        ActionCommand::Twofa(_) | ActionCommand::Lock | ActionCommand::Unlock => true,
        ActionCommand::Listen(args) => args.twofa.is_some(),
        ActionCommand::Connect(args) => args.twofa.is_some() || args.twofa_stdin,
        _ => false,
    }
}

fn local_totp_rejected() -> CliError {
    CliError::auth_unsupported(
        "local signaling does not support required TOTP; use Matrix signaling or remove `--2fa`/`--2fa-stdin`; local modes never weaken required TOTP to local-mtls-v1",
    )
}

fn resolve_twofa_flag(
    raw: Option<Option<String>>,
    service_name: &str,
) -> Result<Option<String>, CliError> {
    match raw {
        None => Ok(None),
        Some(None) => Ok(Some(service_name.to_owned())),
        Some(Some(value)) => {
            if value.is_empty() {
                return Err(CliError::new(
                    INVALID_ARGUMENT,
                    "`--2fa=` requires a non-empty factor name; omit the value to use the service name",
                ));
            }
            Ok(Some(validate_factor_name(&value)?))
        }
    }
}

fn resolve_connect_twofa_flag(
    raw: Option<Option<String>>,
    service_name: &str,
) -> Result<Option<String>, CliError> {
    match raw {
        None => Ok(None),
        Some(None) => Ok(Some(service_name.to_owned())),
        Some(Some(_)) => Err(CliError::new(
            INVALID_ARGUMENT,
            "`connect` accepts only bare `--2fa` or `--2fa-stdin`; TOTP factor names are listener-side bindings and cannot be selected on a connector",
        )),
    }
}

fn normalize_twofa(args: TwofaArgs) -> Result<TotpAction, CliError> {
    match args.command {
        TwofaCommand::Init(args) => Ok(TotpAction::Init {
            name: validate_factor_name(&args.name)?,
            issuer: validate_totp_label(args.issuer.as_deref(), "issuer", 128)?,
            account: validate_totp_label(args.account.as_deref(), "account", 256)?,
        }),
        TwofaCommand::List => Ok(TotpAction::List),
        TwofaCommand::Verify(args) => Ok(TotpAction::Verify {
            name: validate_factor_name(&args.name)?,
        }),
        TwofaCommand::Rotate(args) => Ok(TotpAction::Rotate {
            name: validate_factor_name(&args.name)?,
            issuer: validate_totp_label(args.issuer.as_deref(), "issuer", 128)?,
            account: validate_totp_label(args.account.as_deref(), "account", 256)?,
            recovery: args.recovery,
        }),
        TwofaCommand::Remove(args) => Ok(TotpAction::Remove {
            name: validate_factor_name(&args.name)?,
        }),
        TwofaCommand::Bind(args) => Ok(TotpAction::Bind {
            service: ServiceName::new(&args.name)?,
            factor: validate_factor_name(&args.factor)?,
        }),
        TwofaCommand::Unbind(args) => Ok(TotpAction::Unbind {
            service: ServiceName::new(&args.name)?,
        }),
    }
}

fn validate_factor_name(raw: &str) -> Result<String, CliError> {
    let bytes = raw.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            format!(
                "factor name {raw:?} is invalid; use 1-63 ASCII characters matching ^[A-Za-z0-9][A-Za-z0-9._-]{{0,62}}$"
            ),
        ));
    }
    Ok(raw.to_owned())
}

pub(crate) fn validate_device_display_name(raw: &str, field: &str) -> Result<String, CliError> {
    DeviceDisplayName::parse(raw)
        .map(|name| name.as_str().to_owned())
        .map_err(|_| {
            CliError::new(
                INVALID_ARGUMENT,
                format!(
                    "{field} must be 1-100 characters with no leading/trailing whitespace or control characters"
                ),
            )
        })
}

fn validate_totp_label(
    raw: Option<&str>,
    field: &str,
    max_bytes: usize,
) -> Result<Option<String>, CliError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.is_empty()
        || raw.len() > max_bytes
        || raw.contains(':')
        || raw.chars().any(char::is_control)
    {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            format!(
                "TOTP {field} label must be non-empty, at most {max_bytes} bytes, and contain no ':' or control characters"
            ),
        ));
    }
    Ok(Some(raw.to_owned()))
}

fn normalize_local_ice_policy(
    stun_raw: Vec<String>,
    _no_stun: bool,
    turn_raw: Option<TurnModeArg>,
    relay_only: bool,
    ipv4: bool,
    ipv6: bool,
) -> Result<IcePolicy, CliError> {
    if ipv4 && ipv6 {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`-4/--ipv4` and `-6/--ipv6` cannot be used together",
        ));
    }
    if relay_only {
        return Err(CliError::policy_unsupported(
            "local signaling rejects `--relay-only`",
        ));
    }
    if !stun_raw.is_empty() {
        return Err(CliError::policy_unsupported(
            "local signaling rejects explicit `--stun` URIs; local modes use host ICE only",
        ));
    }
    if matches!(turn_raw, Some(TurnModeArg::Matrix)) {
        return Err(CliError::policy_unsupported(
            "local signaling requires `--turn off`",
        ));
    }
    let family = if ipv4 {
        IceFamily::Ipv4
    } else if ipv6 {
        IceFamily::Ipv6
    } else {
        IceFamily::Auto
    };
    Ok(IcePolicy {
        stun: Vec::new(),
        stun_explicit: true,
        turn: TurnMode::Off,
        turn_explicit: true,
        relay_only: false,
        family,
        family_explicit: ipv4 || ipv6,
    })
}

#[allow(clippy::too_many_arguments)]
fn normalize_signaling(
    mode: Option<SignalingModeArg>,
    signal_bind: Option<String>,
    peer: Option<String>,
    signal_interface: Option<String>,
    signal_port: Option<String>,
    ice_interface: Option<String>,
    identity_dir: Option<String>,
    startup_timeout: Option<String>,
    role: SignalingRole,
) -> Result<SignalingConfig, CliError> {
    let mode = mode
        .map(convert_signaling_mode)
        .unwrap_or(SignalingMode::Matrix);
    if mode == SignalingMode::Matrix {
        let local_option = [
            ("--signal-bind", signal_bind.is_some()),
            ("--peer", peer.is_some()),
            ("--signal-interface", signal_interface.is_some()),
            ("--signal-port", signal_port.is_some()),
            ("--ice-interface", ice_interface.is_some()),
            ("--identity-dir", identity_dir.is_some()),
            ("--startup-timeout", startup_timeout.is_some()),
        ]
        .into_iter()
        .find_map(|(name, present)| present.then_some(name));
        if let Some(option) = local_option {
            return Err(CliError::new(
                INVALID_ARGUMENT,
                format!("`{option}` is only valid with `--signaling direct` or `--signaling mdns`"),
            ));
        }
        return Ok(SignalingConfig::matrix());
    }

    if role != SignalingRole::Listen && signal_bind.is_some() {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--signal-bind` is only valid for a direct listener",
        ));
    }
    if role == SignalingRole::Listen && peer.is_some() {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--peer` is only valid for direct connect or discover",
        ));
    }
    let m_dns_listener_port = mode == SignalingMode::Mdns && role == SignalingRole::Listen;
    if signal_port.is_some() && !m_dns_listener_port {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--signal-port` is only valid for an mDNS listener",
        ));
    }

    let signal_bind = match mode {
        SignalingMode::Direct if role == SignalingRole::Listen => {
            let raw = signal_bind.as_deref().ok_or_else(|| {
                CliError::new(
                    INVALID_ARGUMENT,
                    "`--signal-bind IP:PORT` is required for a direct listener",
                )
            })?;
            Some(parse_signal_bind(raw)?)
        }
        SignalingMode::Direct => None,
        SignalingMode::Mdns => {
            if signal_bind.is_some() {
                return Err(CliError::new(
                    INVALID_ARGUMENT,
                    "`--signal-bind` is only valid for a direct listener",
                ));
            }
            None
        }
        SignalingMode::Matrix => unreachable!("matrix returned above"),
    };

    let peer = match mode {
        SignalingMode::Direct if role != SignalingRole::Listen => {
            let raw = peer.as_deref().ok_or_else(|| {
                CliError::new(
                    INVALID_ARGUMENT,
                    "`--peer IP:PORT` is required for direct connect or discover",
                )
            })?;
            Some(parse_signal_peer(raw)?)
        }
        SignalingMode::Direct => None,
        SignalingMode::Mdns => {
            if peer.is_some() {
                return Err(CliError::new(
                    INVALID_ARGUMENT,
                    "`--peer` is only valid for direct connect or discover",
                ));
            }
            None
        }
        SignalingMode::Matrix => unreachable!("matrix returned above"),
    };

    let signal_interface = match mode {
        SignalingMode::Mdns => {
            let raw = signal_interface.as_deref().ok_or_else(|| {
                CliError::new(
                    INVALID_ARGUMENT,
                    "`--signal-interface IFNAME` is required for mDNS signaling",
                )
            })?;
            Some(validate_interface(raw)?)
        }
        SignalingMode::Direct => {
            if signal_interface.is_some() {
                return Err(CliError::new(
                    INVALID_ARGUMENT,
                    "`--signal-interface` is only valid with `--signaling mdns`",
                ));
            }
            None
        }
        SignalingMode::Matrix => unreachable!("matrix returned above"),
    };

    let signal_port = if m_dns_listener_port {
        match signal_port.as_deref() {
            Some(raw) => Some(parse_port_allow_zero(raw, "mDNS signal port")?),
            None => Some(0),
        }
    } else {
        None
    };

    let ice_interface = ice_interface
        .as_deref()
        .map(validate_interface)
        .transpose()?;

    let identity_dir = identity_dir
        .as_deref()
        .map(validate_identity_dir)
        .transpose()?
        .ok_or_else(|| {
            CliError::new(
                INVALID_ARGUMENT,
                "`--identity-dir DIR` is required for direct or mdns signaling",
            )
        })?;

    let startup_timeout = match role {
        SignalingRole::Listen => {
            if startup_timeout.is_some() {
                return Err(CliError::new(
                    INVALID_ARGUMENT,
                    "`--startup-timeout` is only valid for local connect or discover",
                ));
            }
            None
        }
        SignalingRole::Connect | SignalingRole::Discover => {
            Some(match startup_timeout.as_deref() {
                Some(raw) => {
                    let timeout = parse_duration(raw, "--startup-timeout", false)?;
                    validate_startup_timeout(timeout)?;
                    timeout
                }
                None => DurationMs::from_millis(DEFAULT_STARTUP_TIMEOUT_MS),
            })
        }
    };

    Ok(SignalingConfig {
        mode,
        signal_bind,
        peer,
        signal_interface,
        signal_port,
        ice_interface,
        identity_dir: Some(identity_dir),
        startup_timeout,
    })
}

fn validate_startup_timeout(timeout: DurationMs) -> Result<(), CliError> {
    let ms = timeout.as_millis();
    if !(MIN_STARTUP_TIMEOUT_MS..=MAX_STARTUP_TIMEOUT_MS).contains(&ms) {
        return Err(CliError::new(
            INVALID_DURATION,
            format!(
                "`--startup-timeout` must be between {MIN_STARTUP_TIMEOUT_MS}ms and {MAX_STARTUP_TIMEOUT_MS}ms"
            ),
        ));
    }
    Ok(())
}

fn validate_identity_dir(raw: &str) -> Result<String, CliError> {
    validate_identity_dir_text(raw)?;
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        return Ok(raw.to_owned());
    }
    let cwd = std::env::current_dir().map_err(|error| {
        CliError::new(
            INVALID_ARGUMENT,
            format!(
                "cannot resolve relative `--identity-dir` against the current directory: {}",
                error.kind()
            ),
        )
    })?;
    let absolute = cwd.join(path);
    let Some(absolute) = absolute.to_str() else {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--identity-dir` resolved path is not valid UTF-8",
        ));
    };
    validate_identity_dir_text(absolute)?;
    Ok(absolute.to_owned())
}

fn validate_identity_dir_text(raw: &str) -> Result<(), CliError> {
    if raw.is_empty()
        || raw.len() > MAX_IDENTITY_DIR_BYTES
        || raw.chars().any(|ch| ch == '\0' || ch.is_control())
        || raw.trim() != raw
    {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--identity-dir` must be a non-empty directory path of at most 4096 bytes without control characters or surrounding whitespace",
        ));
    }
    Ok(())
}

fn parse_signal_bind(raw: &str) -> Result<String, CliError> {
    let (host, port) = parse_host_and_port(raw, true, false, "signal bind", true)?;
    let port = port.ok_or_else(|| {
        CliError::new(
            INVALID_ENDPOINT,
            format!("signal bind {raw:?} requires an explicit :PORT"),
        )
    })?;
    if port == 0 {
        return Err(CliError::new(
            INVALID_SPEC,
            "signal bind port 0 is reserved for the daemon test harness and is not accepted by the production CLI; use an explicit nonzero port",
        ));
    }
    let ip = match host {
        ParsedHost::Ip(ip) => normalize_ip(ip),
        ParsedHost::Dns(_) => {
            return Err(CliError::new(
                INVALID_ENDPOINT,
                format!("signal bind {raw:?} requires a numeric IP address, not a host name"),
            ));
        }
    };
    if !signal_ip_is_permitted(ip) {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!(
                "signal bind address {ip} is not permitted; use a loopback, private RFC 1918, IPv6 unique-local or IPv4 link-local address (wildcards, multicast, broadcast, public and IPv6 link-local addresses are rejected)"
            ),
        ));
    }
    Ok(format_socket_text(ip, port))
}

fn parse_signal_peer(raw: &str) -> Result<String, CliError> {
    let (host, port) = parse_host_and_port(raw, true, false, "peer endpoint", false)?;
    let port = port.ok_or_else(|| {
        CliError::new(
            INVALID_ENDPOINT,
            format!("peer endpoint {raw:?} requires an explicit :PORT"),
        )
    })?;
    let ip = match host {
        ParsedHost::Ip(ip) => normalize_ip(ip),
        ParsedHost::Dns(_) => {
            return Err(CliError::new(
                INVALID_ENDPOINT,
                format!("peer endpoint {raw:?} requires a numeric IP address, not a host name"),
            ));
        }
    };
    if !signal_ip_is_permitted(ip) {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!(
                "peer endpoint address {ip} is not permitted; use a loopback, private RFC 1918, IPv6 unique-local or IPv4 link-local unicast address (wildcards, multicast, broadcast, public and IPv6 link-local addresses are rejected)"
            ),
        ));
    }
    Ok(format_socket_text(ip, port))
}

fn format_socket_text(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V6(addr) => format!("[{addr}]:{port}"),
        IpAddr::V4(addr) => format!("{addr}:{port}"),
    }
}

fn parse_port_allow_zero(raw: &str, what: &str) -> Result<u16, CliError> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("{what} {raw:?} must be a decimal integer in 0..=65535"),
        ));
    }
    let value: u32 = raw.parse().map_err(|_| {
        CliError::new(
            INVALID_ENDPOINT,
            format!("{what} {raw:?} must be a decimal integer in 0..=65535"),
        )
    })?;
    if value > 65535 {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("{what} {raw:?} must be a decimal integer in 0..=65535"),
        ));
    }
    Ok(value as u16)
}

fn normalize_ice_policy(
    stun_raw: Vec<String>,
    no_stun: bool,
    turn_raw: Option<TurnModeArg>,
    relay_only: bool,
    ipv4: bool,
    ipv6: bool,
) -> Result<IcePolicy, CliError> {
    if ipv4 && ipv6 {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`-4/--ipv4` and `-6/--ipv6` cannot be used together",
        ));
    }
    if no_stun && !stun_raw.is_empty() {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--stun` and `--no-stun` cannot be used together",
        ));
    }
    if relay_only && !stun_raw.is_empty() {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--relay-only` rejects explicit `--stun` URIs",
        ));
    }

    let turn = turn_raw.map(convert_turn_mode).unwrap_or(TurnMode::Off);
    let turn_explicit = turn_raw.is_some();
    if relay_only && turn_explicit && turn != TurnMode::Matrix {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "`--relay-only` conflicts with explicit `--turn off`; use `--turn matrix`",
        ));
    }

    let raw_stun_explicit = no_stun || !stun_raw.is_empty();
    let stun = if relay_only {
        // Relay-only suppresses standalone STUN gathering regardless of the
        // default list; an explicit `--stun` was rejected above.
        Vec::new()
    } else if no_stun {
        Vec::new()
    } else if stun_raw.is_empty() {
        vec![parse_stun_uri(DEFAULT_STUN_URI)?]
    } else {
        stun_raw
            .iter()
            .map(|raw| parse_stun_uri(raw))
            .collect::<Result<Vec<_>, _>>()?
    };

    let family = if ipv4 {
        IceFamily::Ipv4
    } else if ipv6 {
        IceFamily::Ipv6
    } else {
        IceFamily::Auto
    };

    Ok(IcePolicy {
        stun,
        stun_explicit: raw_stun_explicit || relay_only,
        turn,
        turn_explicit,
        relay_only,
        family,
        family_explicit: ipv4 || ipv6,
    })
}

fn normalize_stop(args: StopArgs) -> Result<StopSelector, CliError> {
    match (args.name.as_deref(), args.job.as_deref()) {
        (Some(_), Some(_)) => Err(CliError::new(
            INVALID_ARGUMENT,
            "`stop` accepts exactly one of `-n/--name` and `--job`",
        )),
        (None, None) => Err(CliError::new(
            INVALID_ARGUMENT,
            "`stop` requires either `-n/--name NAME` or `--job JOB`",
        )),
        (Some(name), None) => Ok(StopSelector::Name(ServiceName::new(name)?)),
        (None, Some(job)) => Ok(StopSelector::Job(validate_job_id(job)?)),
    }
}

fn require_exactly_one_name(
    positional: Option<&str>,
    named: Option<&str>,
    action: &str,
) -> Result<ServiceName, CliError> {
    match (positional, named) {
        (Some(_), Some(_)) => Err(CliError::new(
            INVALID_ARGUMENT,
            format!(
                "`{action}` accepts either the positional service name or `-n/--name`, not both"
            ),
        )),
        (None, None) => Err(CliError::new(
            INVALID_ARGUMENT,
            format!("`{action}` requires a service name as a positional argument or `-n/--name`"),
        )),
        (Some(name), None) | (None, Some(name)) => ServiceName::new(name),
    }
}

fn legacy_syntax_error(action: &str) -> CliError {
    let message = match action {
        "listen" => "the retired two-positional syntax is not supported; use `mxcat listen NAME --target HOST:PORT` (for example `mxcat listen foo --target 127.0.0.1:4096`) or `mxcat listen NAME -p PORT` (for example `mxcat listen foo -p 4096`)".to_string(),
        "connect" => "the retired two-positional syntax is not supported; use `mxcat connect NAME --bind IP:PORT` (for example `mxcat connect foo --bind 127.0.0.1:8080`) or `mxcat connect NAME -p PORT` (for example `mxcat connect foo -p 8080`)".to_string(),
        _ => "the retired two-positional syntax is not supported".to_string(),
    };
    CliError::new(INVALID_ARGUMENT, message)
}

fn validate_path(path: OsString, option: &str) -> Result<PathBuf, CliError> {
    if path.is_empty() {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            format!("{option} requires a non-empty path"),
        ));
    }
    let display = path.to_string_lossy();
    if display
        .chars()
        .any(|ch| ch.is_control() || crate::render::is_bidi_format_control(ch))
    {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            format!(
                "{option} path {} contains control characters",
                crate::render::escape_control(&display)
            ),
        ));
    }
    Ok(PathBuf::from(path))
}

pub(crate) fn validate_service_name(raw: &str, field: &str) -> Result<String, CliError> {
    let bytes = raw.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            format!(
                "{field} {raw:?} is invalid; use 1-63 ASCII characters matching ^[A-Za-z0-9][A-Za-z0-9._-]{{0,62}}$"
            ),
        ));
    }
    Ok(raw.to_string())
}

fn validate_device_id(raw: &str, field: &str) -> Result<String, CliError> {
    mxcat_core::DeviceId::new(raw)
        .map(|_| raw.to_owned())
        .map_err(|_| {
            CliError::new(
                INVALID_ARGUMENT,
                format!(
                    "{field} must be 1 to 255 printable ASCII characters without whitespace or control characters"
                ),
            )
        })
}

fn validate_job_id(raw: &str) -> Result<String, CliError> {
    mxcat_core::JobId::new(raw)
        .map(|_| raw.to_owned())
        .map_err(|_| {
            CliError::new(
                INVALID_ARGUMENT,
                "job ID must be 1 to 64 ASCII characters matching ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$",
            )
        })
}

fn validate_request_id(raw: &str) -> Result<String, CliError> {
    if raw.is_empty() || raw.len() > 128 || raw.chars().any(char::is_control) {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            "request ID must be 1 to 128 bytes without control characters",
        ));
    }
    Ok(raw.to_owned())
}

fn validate_matrix_id(raw: &str) -> Result<String, CliError> {
    let invalid = || {
        CliError::new(
            INVALID_ARGUMENT,
            format!("invalid Matrix ID {raw:?}; expected a full ID such as @rene:example.org"),
        )
    };
    if raw.is_empty() || raw.len() > 255 || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid());
    }
    let Some(rest) = raw.strip_prefix('@') else {
        return Err(invalid());
    };
    let Some((local, server)) = rest.split_once(':') else {
        return Err(invalid());
    };
    if local.is_empty()
        || server.is_empty()
        || local.contains(':')
        || local.contains('@')
        || server.contains('@')
    {
        return Err(invalid());
    }
    parse_host_and_port(server, false, true, "Matrix server name", false).map_err(|error| {
        CliError::new(
            INVALID_ARGUMENT,
            format!("{}: {}", invalid().message(), error.message()),
        )
    })?;
    Ok(raw.to_string())
}

fn validate_homeserver_url(raw: &str) -> Result<String, CliError> {
    let invalid = |detail: &str| {
        CliError::new(
            INVALID_ARGUMENT,
            format!("invalid homeserver URL: {detail}"),
        )
    };
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid("URL must be non-empty without whitespace"));
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(invalid("missing https:// scheme"));
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(invalid("scheme must be https"));
    }
    if rest.is_empty() || rest.starts_with('/') {
        return Err(invalid("missing host authority"));
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(invalid("query and fragment are not allowed"));
    }
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid(
            "missing host or embedded credentials are not allowed",
        ));
    }
    parse_host_and_port(authority, false, true, "homeserver URL", false).map_err(|error| {
        CliError::new(
            INVALID_ARGUMENT,
            format!(
                "{}: {}",
                invalid("bad authority").message(),
                error.message()
            ),
        )
    })?;
    Ok(raw.to_string())
}

fn validate_login_homeserver(user: &str, raw: &str) -> Result<String, CliError> {
    let homeserver = validate_homeserver_url(raw)?;
    let server_name = user
        .split_once(':')
        .map(|(_, server)| server)
        .ok_or_else(|| {
            CliError::new(
                INVALID_ARGUMENT,
                format!("invalid Matrix ID {user:?}; expected a full ID such as @rene:example.org"),
            )
        })?;
    let server = ServerName::parse(server_name).map_err(|error| {
        CliError::new(
            INVALID_ARGUMENT,
            format!("invalid Matrix ID {user:?}: {error}"),
        )
    })?;
    resolve_explicit_homeserver(&server, &homeserver).map_err(|error| {
        CliError::new(INVALID_ARGUMENT, format!("invalid homeserver URL: {error}"))
    })?;
    Ok(homeserver)
}

fn validate_interface(raw: &str) -> Result<String, CliError> {
    let valid = !raw.is_empty()
        && raw.len() <= 15
        && raw != "."
        && raw != ".."
        && raw.is_ascii()
        && raw
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte) && !matches!(byte, b'/' | b':' | b'\\'));
    if !valid {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("invalid interface name {raw:?}"),
        ));
    }
    Ok(raw.to_string())
}

fn convert_log_level(value: LogLevelArg) -> LogLevel {
    match value {
        LogLevelArg::Error => LogLevel::Error,
        LogLevelArg::Warn => LogLevel::Warn,
        LogLevelArg::Info => LogLevel::Info,
        LogLevelArg::Debug => LogLevel::Debug,
        LogLevelArg::Trace => LogLevel::Trace,
    }
}

fn convert_turn_mode(value: TurnModeArg) -> TurnMode {
    match value {
        TurnModeArg::Off => TurnMode::Off,
        TurnModeArg::Matrix => TurnMode::Matrix,
    }
}

fn convert_shell(value: ShellArg) -> Shell {
    match value {
        ShellArg::Bash => Shell::Bash,
        ShellArg::Zsh => Shell::Zsh,
        ShellArg::Fish => Shell::Fish,
    }
}

fn parse_port(raw: &str) -> Result<u16, CliError> {
    parse_port_with(raw, false)
}

fn parse_port_with(raw: &str, allow_zero: bool) -> Result<u16, CliError> {
    let range = if allow_zero { "0..=65535" } else { "1..=65535" };
    let invalid = || {
        CliError::new(
            INVALID_ENDPOINT,
            format!("port must be a decimal integer in {range}"),
        )
    };
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    let value: u32 = raw.parse().map_err(|_| invalid())?;
    let minimum = if allow_zero { 0 } else { 1 };
    if !(minimum..=65535).contains(&value) {
        return Err(invalid());
    }
    Ok(value as u16)
}

fn parse_max_clients(raw: &str) -> Result<u8, CliError> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            format!("--max-clients {raw:?} must be an integer in 1..=16"),
        ));
    }
    let value: u16 = raw.parse().map_err(|_| {
        CliError::new(
            INVALID_ARGUMENT,
            format!("--max-clients {raw:?} must be an integer in 1..=16"),
        )
    })?;
    if !(1..=16).contains(&value) {
        return Err(CliError::new(
            INVALID_ARGUMENT,
            format!("--max-clients {raw:?} must be an integer in 1..=16"),
        ));
    }
    Ok(value as u8)
}

fn parse_duration_or_default(
    raw: Option<&str>,
    option: &str,
    default_ms: u64,
    allow_zero: bool,
) -> Result<(DurationMs, bool), CliError> {
    match raw {
        Some(text) => Ok((parse_duration(text, option, allow_zero)?, true)),
        None => Ok((DurationMs::from_millis(default_ms), false)),
    }
}

pub(crate) fn parse_duration(
    raw: &str,
    option: &str,
    allow_zero: bool,
) -> Result<DurationMs, CliError> {
    let invalid = |detail: &str| {
        CliError::new(
            INVALID_DURATION,
            format!(
                "{option} {raw:?} must be an unsigned integer with one unit ms, s, m or h ({detail})"
            ),
        )
    };
    if raw.is_empty() {
        return Err(invalid("empty duration"));
    }
    let (digits, multiplier) = if let Some(digits) = raw.strip_suffix("ms") {
        (digits, 1u64)
    } else if let Some(digits) = raw.strip_suffix('s') {
        (digits, 1_000u64)
    } else if let Some(digits) = raw.strip_suffix('m') {
        (digits, 60_000u64)
    } else if let Some(digits) = raw.strip_suffix('h') {
        (digits, 3_600_000u64)
    } else {
        return Err(invalid("missing unit"));
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid("digits must be non-empty and unsigned"));
    }
    let value: u64 = digits.parse().map_err(|_| invalid("integer overflow"))?;
    let millis = value
        .checked_mul(multiplier)
        .ok_or_else(|| invalid("duration overflow"))?;
    if millis == 0 && !allow_zero {
        return Err(invalid("zero is not allowed"));
    }
    Ok(DurationMs::from_millis(millis))
}

pub(crate) fn validate_timeout(timeout: DurationMs, heartbeat: DurationMs) -> Result<(), CliError> {
    let minimum = heartbeat.as_millis().checked_mul(3).ok_or_else(|| {
        CliError::new(
            INVALID_DURATION,
            "--timeout minimum overflows checked milliseconds",
        )
    })?;
    if timeout.as_millis() < minimum {
        return Err(CliError::new(
            INVALID_DURATION,
            format!(
                "--timeout ({timeout}) must be at least three heartbeat intervals ({}ms)",
                heartbeat.as_millis().saturating_mul(3)
            ),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum ParsedHost {
    Ip(IpAddr),
    Dns(String),
}

#[derive(Debug, Clone)]
struct ParsedBind {
    spec: BindSpec,
    is_ipv4: bool,
    is_loopback: bool,
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Return whether an IPv4 or IPv6 address is permitted for application TCP
/// endpoints. IPv4-mapped IPv6 is normalized before the policy check.
#[must_use]
pub fn application_ip_is_permitted(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || octets[0] == 10
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168)
        }
        IpAddr::V6(v6) => v6.is_loopback() || (v6.octets()[0] & 0xfe) == 0xfc,
    }
}

/// Return whether an IPv4 or IPv6 address is permitted for local direct
/// signaling bind or peer endpoints. The local transport also permits IPv4
/// link-local unicast addresses in addition to application endpoint ranges;
/// IPv6 link-local is rejected because zone/scope IDs are unsupported.
/// IPv4-mapped IPv6 is normalized before the policy check.
#[must_use]
pub fn signal_ip_is_permitted(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && (application_ip_is_permitted(IpAddr::V4(v4)) || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_multicast()
                && application_ip_is_permitted(IpAddr::V6(v6))
        }
    }
}

fn parse_host_and_port(
    raw: &str,
    require_port: bool,
    allow_dns: bool,
    context: &str,
    allow_zero_port: bool,
) -> Result<(ParsedHost, Option<u16>), CliError> {
    if raw.is_empty() {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("{context} must not be empty"),
        ));
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("{context} must not contain whitespace or control characters"),
        ));
    }
    if raw.bytes().any(|byte| {
        matches!(
            byte,
            b'/' | b'\\' | b'?' | b'#' | b'@' | b'*' | b'%' | b'{' | b'}'
        )
    }) {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!(
                "{context} must not contain URLs, credentials, paths, CIDR prefixes, zone IDs or wildcards"
            ),
        ));
    }

    if let Some(after_open) = raw.strip_prefix('[') {
        let Some(close) = after_open.find(']') else {
            return Err(CliError::new(
                INVALID_ENDPOINT,
                format!("{context} has an unterminated bracketed IPv6 address"),
            ));
        };
        let inside = &after_open[..close];
        let after = &after_open[close + 1..];
        if inside.is_empty() || inside.contains('[') || inside.contains(']') {
            return Err(CliError::new(
                INVALID_ENDPOINT,
                format!("{context} has an invalid bracketed IPv6 address"),
            ));
        }
        let v6: Ipv6Addr = inside.parse().map_err(|_| {
            CliError::new(
                INVALID_ENDPOINT,
                format!("{context} does not contain a valid IPv6 address in brackets"),
            )
        })?;
        let host = ParsedHost::Ip(normalize_ip(IpAddr::V6(v6)));
        if after.is_empty() {
            if require_port {
                return Err(CliError::new(
                    INVALID_ENDPOINT,
                    format!("{context} requires an explicit :PORT"),
                ));
            }
            return Ok((host, None));
        }
        let Some(port_part) = after.strip_prefix(':') else {
            return Err(CliError::new(
                INVALID_ENDPOINT,
                format!("{context} has unexpected characters after the bracketed IPv6 address"),
            ));
        };
        if port_part.is_empty()
            || port_part.contains(':')
            || port_part.contains('[')
            || port_part.contains(']')
        {
            return Err(CliError::new(
                INVALID_ENDPOINT,
                format!("{context} has an invalid port after the bracketed IPv6 address"),
            ));
        }
        let port = parse_port_with(port_part, allow_zero_port)?;
        return Ok((host, Some(port)));
    }

    if raw.contains('[') || raw.contains(']') {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("{context} has misplaced brackets"),
        ));
    }

    let colon_count = raw.bytes().filter(|&byte| byte == b':').count();
    if colon_count > 1 {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("{context} has unbracketed IPv6 or extra separators; use [IPv6]:PORT for IPv6"),
        ));
    }

    let (host_part, port_part) = match raw.split_once(':') {
        Some((host, port)) => {
            if host.is_empty() {
                return Err(CliError::new(
                    INVALID_ENDPOINT,
                    format!("{context} is missing a host"),
                ));
            }
            (host, Some(port))
        }
        None => {
            if require_port {
                return Err(CliError::new(
                    INVALID_ENDPOINT,
                    format!("{context} requires an explicit :PORT"),
                ));
            }
            (raw, None)
        }
    };

    let port = match port_part {
        Some(port) => {
            if port.is_empty() {
                return Err(CliError::new(
                    INVALID_ENDPOINT,
                    format!("{context} is missing a port after ':'"),
                ));
            }
            Some(parse_port_with(port, allow_zero_port)?)
        }
        None => None,
    };

    let host = parse_unbracketed_host(host_part, allow_dns, context)?;
    Ok((host, port))
}

fn parse_unbracketed_host(
    host: &str,
    allow_dns: bool,
    context: &str,
) -> Result<ParsedHost, CliError> {
    if host.is_empty() || !host.is_ascii() {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("{context} contains invalid host {host:?}"),
        ));
    }
    if looks_numeric_host(host) {
        let v4 = parse_canonical_ipv4(host).ok_or_else(|| {
            CliError::new(
                INVALID_ENDPOINT,
                format!(
                    "invalid or abbreviated numeric IPv4 host {host:?}; use a canonical dotted quad such as 127.0.0.1"
                ),
            )
        })?;
        return Ok(ParsedHost::Ip(IpAddr::V4(v4)));
    }
    if !allow_dns {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("{context} requires a literal IP address, not host name {host:?}"),
        ));
    }
    validate_dns_name(host).map_err(|detail| {
        CliError::new(
            INVALID_ENDPOINT,
            format!("{context} contains invalid DNS name {host:?}: {detail}"),
        )
    })?;
    Ok(ParsedHost::Dns(host.to_string()))
}

fn looks_numeric_host(host: &str) -> bool {
    if host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return true;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && (label.bytes().all(|byte| byte.is_ascii_digit())
                || (label.len() > 2
                    && (label.starts_with("0x") || label.starts_with("0X"))
                    && label[2..].bytes().all(|byte| byte.is_ascii_hexdigit())))
    })
}

fn parse_canonical_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        let value: u16 = part.parse().ok()?;
        if value > 255 {
            return None;
        }
        octets[index] = value as u8;
    }
    Some(Ipv4Addr::from(octets))
}

fn validate_dns_name(host: &str) -> Result<(), &'static str> {
    if host.is_empty() || host.len() > 253 {
        return Err("total length must be 1..=253");
    }
    if !host.is_ascii() {
        return Err("ASCII host names are required");
    }
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err("each label must contain 1..=63 characters");
        }
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err("each label must start and end with an ASCII letter or digit");
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err("labels may contain only ASCII letters, digits, '-' and '_'");
        }
    }
    Ok(())
}

fn parse_target(raw: &str) -> Result<TargetEndpoint, CliError> {
    let (host, port) = parse_host_and_port(raw, true, true, "target", false)?;
    let port = port.ok_or_else(|| {
        CliError::new(
            INVALID_ENDPOINT,
            format!("target {raw:?} requires an explicit :PORT"),
        )
    })?;
    let port = NonZeroU16::new(port)
        .ok_or_else(|| CliError::new(INVALID_ENDPOINT, "port must be in 1..=65535"))?;
    let host = match host {
        ParsedHost::Ip(ip) => {
            let ip = normalize_ip(ip);
            if !application_ip_is_permitted(ip) {
                return Err(CliError::new(
                    TARGET_ADDRESS_DENIED,
                    format!(
                        "target address {ip} is not permitted; use loopback, RFC 1918 or IPv6 unique-local addresses"
                    ),
                ));
            }
            TargetHost::Ip(ip)
        }
        ParsedHost::Dns(name) => TargetHost::Dns(name),
    };
    Ok(TargetEndpoint { host, port })
}

fn parse_bind(raw: &str) -> Result<ParsedBind, CliError> {
    let (host, port) = parse_host_and_port(raw, true, false, "bind", false)?;
    let port = port.ok_or_else(|| {
        CliError::new(
            INVALID_ENDPOINT,
            format!("bind {raw:?} requires an explicit :PORT"),
        )
    })?;
    let port = NonZeroU16::new(port)
        .ok_or_else(|| CliError::new(INVALID_ENDPOINT, "port must be in 1..=65535"))?;
    let ip = match host {
        ParsedHost::Ip(ip) => normalize_ip(ip),
        ParsedHost::Dns(_) => {
            return Err(CliError::new(
                INVALID_ENDPOINT,
                format!("bind {raw:?} requires a literal IP address"),
            ));
        }
    };
    if !application_ip_is_permitted(ip) {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!(
                "bind address {ip} is not permitted; use loopback, RFC 1918 or IPv6 unique-local addresses"
            ),
        ));
    }
    let is_ipv4 = ip.is_ipv4();
    let is_loopback = match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    };
    let spec = if ip == IpAddr::V4(Ipv4Addr::LOCALHOST) {
        BindSpec::Loopback {
            port: Some(port.get()),
        }
    } else {
        BindSpec::Socket(SocketAddr::new(ip, port.get()))
    };
    Ok(ParsedBind {
        spec,
        is_ipv4,
        is_loopback,
    })
}

fn parse_source_prefix(raw: &str) -> Result<SourcePrefix, CliError> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("invalid --allow-from CIDR {raw:?}"),
        ));
    }
    if raw.contains('[') || raw.contains(']') || raw.contains('@') || raw.contains('%') {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("invalid --allow-from CIDR {raw:?}: expected ADDRESS/PREFIX"),
        ));
    }
    let mut sections = raw.split('/');
    let Some(address) = sections.next() else {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("invalid --allow-from CIDR {raw:?}"),
        ));
    };
    let Some(prefix) = sections.next() else {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("--allow-from {raw:?} must include an explicit /PREFIX"),
        ));
    };
    if sections.next().is_some() || address.is_empty() || prefix.is_empty() {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("invalid --allow-from CIDR {raw:?}: expected ADDRESS/PREFIX"),
        ));
    }

    if address.contains(':') {
        let v6: Ipv6Addr = address.parse().map_err(|_| {
            CliError::new(
                INVALID_ENDPOINT,
                format!("invalid IPv6 address in --allow-from CIDR {raw:?}"),
            )
        })?;
        let prefix_len = parse_prefix_len(prefix, 128, raw)?;
        if let Some(v4) = v6.to_ipv4_mapped() {
            if prefix_len < 96 {
                return Err(CliError::new(
                    INVALID_ENDPOINT,
                    format!(
                        "IPv4-mapped IPv6 --allow-from CIDR {raw:?} must use a prefix of at least /96"
                    ),
                ));
            }
            return build_source_prefix_v4(v4, prefix_len - 96);
        }
        build_source_prefix_v6(v6, prefix_len)
    } else {
        let v4 = parse_canonical_ipv4(address).ok_or_else(|| {
            CliError::new(
                INVALID_ENDPOINT,
                format!(
                    "invalid IPv4 address in --allow-from CIDR {raw:?}; use a canonical dotted quad"
                ),
            )
        })?;
        let prefix_len = parse_prefix_len(prefix, 32, raw)?;
        build_source_prefix_v4(v4, prefix_len)
    }
}

fn parse_prefix_len(raw: &str, maximum: u8, full: &str) -> Result<u8, CliError> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("invalid prefix length in --allow-from CIDR {full:?}"),
        ));
    }
    let value: u16 = raw.parse().map_err(|_| {
        CliError::new(
            INVALID_ENDPOINT,
            format!("invalid prefix length in --allow-from CIDR {full:?}"),
        )
    })?;
    if value > u16::from(maximum) {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!("prefix length in --allow-from CIDR {full:?} must be 0..={maximum}"),
        ));
    }
    Ok(value as u8)
}

fn build_source_prefix_v4(addr: Ipv4Addr, prefix_len: u8) -> Result<SourcePrefix, CliError> {
    if prefix_len == 0 {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            "catch-all --allow-from prefixes are not allowed",
        ));
    }
    let mask = u32::MAX << (32 - u32::from(prefix_len));
    let network = Ipv4Addr::from(u32::from(addr) & mask);
    let network_value = u32::from(network);
    let private_blocks = [
        (u32::from(Ipv4Addr::new(10, 0, 0, 0)), 8u8),
        (u32::from(Ipv4Addr::new(172, 16, 0, 0)), 12u8),
        (u32::from(Ipv4Addr::new(192, 168, 0, 0)), 16u8),
    ];
    let private = private_blocks.iter().any(|&(base, block_prefix)| {
        if prefix_len < block_prefix {
            return false;
        }
        let block_mask = u32::MAX << (32 - u32::from(block_prefix));
        (network_value & block_mask) == (base & block_mask)
    });
    if !private {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!(
                "--allow-from CIDR {} /{prefix_len} must be within RFC 1918 private ranges",
                network
            ),
        ));
    }
    Ok(SourcePrefix {
        addr: IpAddr::V4(network),
        prefix_len,
    })
}

fn build_source_prefix_v6(addr: Ipv6Addr, prefix_len: u8) -> Result<SourcePrefix, CliError> {
    if prefix_len == 0 {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            "catch-all --allow-from prefixes are not allowed",
        ));
    }
    let mask = u128::MAX << (128 - u32::from(prefix_len));
    let network = Ipv6Addr::from(u128::from(addr) & mask);
    let block = Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0);
    let block_mask = u128::MAX << (128 - 7);
    if prefix_len < 7 || (u128::from(network) & block_mask) != (u128::from(block) & block_mask) {
        return Err(CliError::new(
            INVALID_ENDPOINT,
            format!(
                "--allow-from CIDR {} /{prefix_len} must be within the IPv6 unique-local fc00::/7 range",
                network
            ),
        ));
    }
    Ok(SourcePrefix {
        addr: IpAddr::V6(network),
        prefix_len,
    })
}

pub(crate) fn parse_stun_uri(raw: &str) -> Result<StunEndpoint, CliError> {
    let invalid =
        |detail: &str| CliError::new(INVALID_ENDPOINT, format!("invalid STUN URI: {detail}"));
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid("URI must be non-empty without whitespace"));
    }
    let Some((scheme_text, rest)) = raw.split_once(':') else {
        return Err(invalid("expected stun:HOST:PORT or stuns:HOST:PORT"));
    };
    let scheme = if scheme_text.eq_ignore_ascii_case("stun") {
        StunScheme::Stun
    } else if scheme_text.eq_ignore_ascii_case("stuns") {
        StunScheme::Stuns
    } else {
        return Err(invalid("scheme must be stun or stuns"));
    };
    if rest.is_empty() {
        return Err(invalid("missing host and port"));
    }
    let (host, port) =
        parse_host_and_port(rest, true, true, "STUN URI", false).map_err(|error| {
            CliError::new(
                INVALID_ENDPOINT,
                format!(
                    "{}: {}",
                    invalid("bad host or port").message(),
                    error.message()
                ),
            )
        })?;
    let port = port.ok_or_else(|| invalid("missing port"))?;
    let port = NonZeroU16::new(port).ok_or_else(|| invalid("port must be in 1..=65535"))?;
    let host = match host {
        ParsedHost::Ip(ip) => StunHost::Ip(normalize_ip(ip)),
        ParsedHost::Dns(name) => StunHost::Dns(name),
    };
    Ok(StunEndpoint { scheme, host, port })
}
