// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Clap derive command model for the `mxcat` command-line contract.
//!
//! This module only describes syntax and the raw CLI-only structure. The
//! cross-option checks, endpoint validation and conversion into typed values
//! live in [`crate::cli`].

use std::ffi::OsString;

use clap::{ArgAction, ArgGroup, Args, Parser, Subcommand, ValueEnum};

/// Top-level `mxcat` parser.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "mxcat",
    version,
    about = "Reach a named TCP service on another computer through MXCAT",
    long_about = None,
    propagate_version = true,
    disable_help_subcommand = true,
    infer_long_args = false
)]
pub struct Cli {
    /// Selected action. Exactly one action is required.
    #[command(subcommand)]
    pub action: ActionCommand,

    /// Increase verbosity: -v info, -vv debug, -vvv trace.
    #[arg(
        short = 'v',
        long = "verbose",
        action = ArgAction::Count,
        global = true,
        conflicts_with_all = ["quiet", "log_level"]
    )]
    pub verbose: u8,

    /// Suppress informational chatter.
    #[arg(
        short = 'q',
        long = "quiet",
        action = ArgAction::SetTrue,
        global = true,
        conflicts_with_all = ["verbose", "log_level"]
    )]
    pub quiet: bool,

    /// Explicit log level: error, warn, info, debug or trace.
    #[arg(
        long = "log-level",
        value_name = "LEVEL",
        value_enum,
        global = true,
        conflicts_with_all = ["verbose", "quiet"]
    )]
    pub log_level: Option<LogLevelArg>,

    /// Append redacted diagnostics to a private file.
    #[arg(long = "log-file", value_name = "PATH", global = true)]
    pub log_file: Option<OsString>,

    /// Select a TOML configuration file.
    #[arg(short = 'c', long = "config", value_name = "PATH", global = true)]
    pub config: Option<OsString>,

    /// Select a Matrix installation profile (default: default).
    #[arg(long = "profile", value_name = "NAME", global = true)]
    pub profile: Option<String>,

    /// Emit versioned newline-delimited JSON on stdout.
    #[arg(long = "json", action = ArgAction::SetTrue, global = true)]
    pub json: bool,

    /// Disable ANSI formatting.
    #[arg(long = "no-color", action = ArgAction::SetTrue, global = true)]
    pub no_color: bool,
}

/// Raw command-line subcommand model.
#[derive(Debug, Clone, Subcommand)]
pub enum ActionCommand {
    /// Sign in to Matrix using OAuth device authorization or browser PKCE.
    Login(LoginArgs),
    /// List this account's Matrix devices and mxcat approvals.
    Devices,
    /// Trust and pin a verified peer device.
    Trust(DeviceSelectorArgs),
    /// Revoke local approval for a device.
    Revoke(DeviceSelectorArgs),
    /// Verify this device with an existing verified Matrix device.
    Verify(DeviceSelectorArgs),
    /// Ask trusted peers for available services.
    #[command(group(
        ArgGroup::new("discover_name")
            .required(false)
            .multiple(false)
            .args(["name_pos", "name_opt"])
    ))]
    Discover(DiscoverArgs),
    /// Offer a persistent named service to trusted clients.
    #[command(group(
        ArgGroup::new("listen_name")
            .required(true)
            .multiple(false)
            .args(["name_pos", "name_opt"])
    ))]
    Listen(ListenArgs),
    /// Open a local TCP socket backed by a remote service session.
    #[command(group(
        ArgGroup::new("connect_name")
            .required(true)
            .multiple(false)
            .args(["name_pos", "name_opt"])
    ))]
    Connect(ConnectArgs),
    /// Show local jobs and session statistics.
    Status,
    /// Stop one unique local job in this profile.
    #[command(group(
        ArgGroup::new("stop_selector")
            .required(true)
            .multiple(false)
            .args(["name", "job"])
    ))]
    Stop(StopArgs),
    /// Run the per-user engine in the foreground.
    Daemon,
    /// Cancel profile jobs and erase local Matrix credentials.
    Logout,
    /// Manage local TOTP two-factor authentication profiles and bindings.
    #[command(name = "2fa")]
    Twofa(TwofaArgs),
    /// Cancel profile jobs and drop unlocked Matrix and TOTP vault keys.
    Lock,
    /// Unlock a passphrase-backed profile and TOTP vault.
    Unlock,
    /// Run offline configuration, store and permission checks.
    Doctor(DoctorArgs),
    /// Generate shell completions to stdout.
    Completions(CompletionsArgs),
    /// Manage delegated enrollment approvers.
    Approver(ApproverArgs),
    /// Request delegated enrollment from an approver.
    RequestAccess(DeviceSelectorArgs),
    /// List outstanding enrollment requests.
    Approvals,
    /// Approve a pending enrollment request.
    Approve(RequestSelectorArgs),
    /// Decline a pending enrollment request.
    Deny(RequestSelectorArgs),
}

/// Raw arguments for `login`.
#[derive(Debug, Clone, Args)]
pub struct LoginArgs {
    /// Full Matrix ID, for example @rene:example.org.
    #[arg(short = 'u', long = "user", value_name = "MATRIX_ID")]
    pub user: String,

    /// Explicit HTTPS homeserver URL.
    #[arg(long = "homeserver", value_name = "HTTPS_URL")]
    pub homeserver: Option<String>,

    /// Request strict server-enforced isolation and refuse a general broad-scope token.
    #[arg(long = "strict-isolation", action = ArgAction::SetTrue)]
    pub strict_isolation: bool,

    /// Matrix device display name shown in Element and device lists (default: mxcat on HOSTNAME).
    #[arg(long = "device-name", value_name = "NAME")]
    pub device_name: Option<String>,
}

/// Raw `--device` selector shared by management commands.
#[derive(Debug, Clone, Args)]
pub struct DeviceSelectorArgs {
    /// Matrix device ID.
    #[arg(short = 'd', long = "device", value_name = "ID")]
    pub device: String,
}

/// Raw `--request` selector for approve/deny.
#[derive(Debug, Clone, Args)]
pub struct RequestSelectorArgs {
    /// Enrollment request ID.
    #[arg(long = "request", value_name = "REQUEST_ID")]
    pub request: String,
}

/// Raw arguments for `discover`.
#[derive(Debug, Clone, Args)]
pub struct DiscoverArgs {
    /// Optional service name as a positional convenience.
    #[arg(value_name = "NAME")]
    pub name_pos: Option<String>,

    /// Optional service name as an option.
    #[arg(short = 'n', long = "name", value_name = "NAME")]
    pub name_opt: Option<String>,

    /// Discovery round timeout (default: 3s).
    #[arg(long = "discovery-timeout", value_name = "DURATION")]
    pub discovery_timeout: Option<String>,

    /// Signaling backend: matrix (default), direct or mdns.
    #[arg(long = "signaling", value_name = "MODE", value_enum)]
    pub signaling: Option<SignalingModeArg>,

    /// Explicit direct listener signaling bind IP:PORT.
    #[arg(long = "signal-bind", value_name = "IP:PORT")]
    pub signal_bind: Option<String>,

    /// Explicit direct connector or discover peer IP:PORT.
    #[arg(long = "peer", value_name = "IP:PORT")]
    pub peer: Option<String>,

    /// Local multicast interface for mDNS signaling.
    #[arg(long = "signal-interface", value_name = "IFNAME")]
    pub signal_interface: Option<String>,

    /// mDNS listener signaling port (0 requests an ephemeral port).
    #[arg(long = "signal-port", value_name = "PORT")]
    pub signal_port: Option<String>,

    /// Restrict local ICE gathering and path selection to one interface.
    #[arg(long = "ice-interface", value_name = "IFNAME")]
    pub ice_interface: Option<String>,

    /// Private local identity directory (ca.pem, cert.pem, key.pem, peer-name).
    #[arg(long = "identity-dir", value_name = "DIR")]
    pub identity_dir: Option<String>,

    /// Local connect or discover startup deadline (default: 15s).
    #[arg(long = "startup-timeout", value_name = "DURATION")]
    pub startup_timeout: Option<String>,
}

/// Raw arguments for `listen`.
#[derive(Debug, Clone, Args)]
pub struct ListenArgs {
    /// Service name as a positional convenience.
    #[arg(value_name = "NAME")]
    pub name_pos: Option<String>,

    /// Service name as an option.
    #[arg(short = 'n', long = "name", value_name = "NAME")]
    pub name_opt: Option<String>,

    /// Hidden placeholder used to reject the retired two-positional syntax
    /// with an actionable error message.
    #[arg(value_name = "LEGACY", hide = true)]
    pub legacy: Option<String>,

    /// Port-only shorthand expanding to 127.0.0.1:PORT.
    #[arg(short = 'p', long = "port", value_name = "PORT")]
    pub port: Option<String>,

    /// Fixed service endpoint HOST:PORT.
    #[arg(short = 'T', long = "target", value_name = "HOST:PORT")]
    pub target: Option<String>,

    /// Admit multiple independent client sessions.
    #[arg(short = 'm', long = "multi", action = ArgAction::SetTrue, conflicts_with = "exclusive")]
    pub multi: bool,

    /// Admit only one client session (default).
    #[arg(long = "exclusive", action = ArgAction::SetTrue)]
    pub exclusive: bool,

    /// Maximum client sessions in multi mode (range 1-16, default 4).
    #[arg(long = "max-clients", value_name = "N")]
    pub max_clients: Option<String>,

    /// Heartbeat interval (default: 20s).
    #[arg(long = "heartbeat", value_name = "DURATION")]
    pub heartbeat: Option<String>,

    /// Lease timeout, at least three heartbeat intervals (default: 120s).
    #[arg(short = 't', long = "timeout", value_name = "DURATION")]
    pub timeout: Option<String>,

    /// Handshake deadline (default: 30s).
    #[arg(long = "handshake-timeout", value_name = "DURATION")]
    pub handshake_timeout: Option<String>,

    /// Replace the STUN list with an explicit URI; repeat for several.
    #[arg(short = 's', long = "stun", value_name = "URI")]
    pub stun: Vec<String>,

    /// Disable standalone STUN gathering.
    #[arg(long = "no-stun", action = ArgAction::SetTrue, conflicts_with = "stun")]
    pub no_stun: bool,

    /// TURN policy: off (default) or matrix.
    #[arg(long = "turn", value_name = "MODE", value_enum)]
    pub turn: Option<TurnModeArg>,

    /// Require a local TURN relay and forbid direct fallback.
    #[arg(
        long = "relay-only",
        action = ArgAction::SetTrue,
        conflicts_with = "stun"
    )]
    pub relay_only: bool,

    /// Restrict ICE transport to IPv4.
    #[arg(short = '4', long = "ipv4", action = ArgAction::SetTrue, conflicts_with = "ipv6")]
    pub ipv4: bool,

    /// Restrict ICE transport to IPv6.
    #[arg(short = '6', long = "ipv6", action = ArgAction::SetTrue)]
    pub ipv6: bool,

    /// Signaling backend: matrix (default), direct or mdns.
    #[arg(long = "signaling", value_name = "MODE", value_enum)]
    pub signaling: Option<SignalingModeArg>,

    /// Explicit direct listener signaling bind IP:PORT.
    #[arg(long = "signal-bind", value_name = "IP:PORT")]
    pub signal_bind: Option<String>,

    /// Explicit direct connector or discover peer IP:PORT.
    #[arg(long = "peer", value_name = "IP:PORT")]
    pub peer: Option<String>,

    /// Local multicast interface for mDNS signaling.
    #[arg(long = "signal-interface", value_name = "IFNAME")]
    pub signal_interface: Option<String>,

    /// mDNS listener signaling port (0 requests an ephemeral port).
    #[arg(long = "signal-port", value_name = "PORT")]
    pub signal_port: Option<String>,

    /// Restrict local ICE gathering and path selection to one interface.
    #[arg(long = "ice-interface", value_name = "IFNAME")]
    pub ice_interface: Option<String>,

    /// Private local identity directory (ca.pem, cert.pem, key.pem, peer-name).
    #[arg(long = "identity-dir", value_name = "DIR")]
    pub identity_dir: Option<String>,

    /// Local connect or discover startup deadline (default: 15s).
    #[arg(long = "startup-timeout", value_name = "DURATION")]
    pub startup_timeout: Option<String>,

    /// Require TOTP for this listener. Bare `--2fa` selects the service name;
    /// an explicit factor requires the equals form such as `--2fa=work`.
    #[arg(
        long = "2fa",
        value_name = "NAME",
        num_args = 0..=1,
        require_equals = true,
        action = ArgAction::Set
    )]
    pub twofa: Option<Option<String>>,
}

/// Raw arguments for `connect`.
#[derive(Debug, Clone, Args)]
pub struct ConnectArgs {
    /// Service name as a positional convenience.
    #[arg(value_name = "NAME")]
    pub name_pos: Option<String>,

    /// Service name as an option.
    #[arg(short = 'n', long = "name", value_name = "NAME")]
    pub name_opt: Option<String>,

    /// Hidden placeholder used to reject the retired two-positional syntax
    /// with an actionable error message.
    #[arg(value_name = "LEGACY", hide = true)]
    pub legacy: Option<String>,

    /// Local port on 127.0.0.1; omitted uses the offered port.
    #[arg(short = 'p', long = "port", value_name = "PORT")]
    pub port: Option<String>,

    /// Explicit local bind address IP:PORT.
    #[arg(
        short = 'b',
        long = "bind",
        value_name = "IP:PORT",
        conflicts_with_all = ["interface", "port"]
    )]
    pub bind: Option<String>,

    /// Select the local address of a named interface.
    #[arg(short = 'i', long = "interface", value_name = "IFNAME")]
    pub interface: Option<String>,

    /// Restrict accepted TCP peers to a private CIDR; repeat for several.
    #[arg(long = "allow-from", value_name = "CIDR")]
    pub allow_from: Vec<String>,

    /// Select one trusted remote device; ambiguity fails if omitted.
    #[arg(short = 'd', long = "device", value_name = "ID")]
    pub device: Option<String>,

    /// Busy retry budget (default: 150s; 0s is allowed).
    #[arg(short = 'w', long = "wait", value_name = "DURATION")]
    pub wait: Option<String>,

    /// Do not wait for a busy service; equivalent to --wait 0s.
    #[arg(long = "no-wait", action = ArgAction::SetTrue, conflicts_with = "wait")]
    pub no_wait: bool,

    /// Discovery round timeout (default: 3s).
    #[arg(long = "discovery-timeout", value_name = "DURATION")]
    pub discovery_timeout: Option<String>,

    /// Replace the STUN list with an explicit URI; repeat for several.
    #[arg(short = 's', long = "stun", value_name = "URI")]
    pub stun: Vec<String>,

    /// Disable standalone STUN gathering.
    #[arg(long = "no-stun", action = ArgAction::SetTrue, conflicts_with = "stun")]
    pub no_stun: bool,

    /// TURN policy: off (default) or matrix.
    #[arg(long = "turn", value_name = "MODE", value_enum)]
    pub turn: Option<TurnModeArg>,

    /// Require a local TURN relay and forbid direct fallback.
    #[arg(
        long = "relay-only",
        action = ArgAction::SetTrue,
        conflicts_with = "stun"
    )]
    pub relay_only: bool,

    /// Restrict ICE transport to IPv4.
    #[arg(short = '4', long = "ipv4", action = ArgAction::SetTrue, conflicts_with = "ipv6")]
    pub ipv4: bool,

    /// Restrict ICE transport to IPv6.
    #[arg(short = '6', long = "ipv6", action = ArgAction::SetTrue)]
    pub ipv6: bool,

    /// Signaling backend: matrix (default), direct or mdns.
    #[arg(long = "signaling", value_name = "MODE", value_enum)]
    pub signaling: Option<SignalingModeArg>,

    /// Explicit direct listener signaling bind IP:PORT.
    #[arg(long = "signal-bind", value_name = "IP:PORT")]
    pub signal_bind: Option<String>,

    /// Explicit direct connector or discover peer IP:PORT.
    #[arg(long = "peer", value_name = "IP:PORT")]
    pub peer: Option<String>,

    /// Local multicast interface for mDNS signaling.
    #[arg(long = "signal-interface", value_name = "IFNAME")]
    pub signal_interface: Option<String>,

    /// mDNS listener signaling port (0 requests an ephemeral port).
    #[arg(long = "signal-port", value_name = "PORT")]
    pub signal_port: Option<String>,

    /// Restrict local ICE gathering and path selection to one interface.
    #[arg(long = "ice-interface", value_name = "IFNAME")]
    pub ice_interface: Option<String>,

    /// Private local identity directory (ca.pem, cert.pem, key.pem, peer-name).
    #[arg(long = "identity-dir", value_name = "DIR")]
    pub identity_dir: Option<String>,

    /// Local connect or discover startup deadline (default: 15s).
    #[arg(long = "startup-timeout", value_name = "DURATION")]
    pub startup_timeout: Option<String>,

    /// Require TOTP verification. Bare `--2fa` uses the service name; an
    /// explicit factor requires the equals form such as `--2fa=work`.
    #[arg(
        long = "2fa",
        value_name = "NAME",
        num_args = 0..=1,
        require_equals = true,
        action = ArgAction::Set,
        conflicts_with = "twofa_stdin"
    )]
    pub twofa: Option<Option<String>>,

    /// Read one authenticator code from stdin only after a verified TOTP
    /// challenge; never reads stdin when the listener requires no code.
    #[arg(long = "2fa-stdin", action = ArgAction::SetTrue)]
    pub twofa_stdin: bool,
}

/// Raw selector for `stop`; the ArgGroup requires exactly one member.
#[derive(Debug, Clone, Args)]
pub struct StopArgs {
    /// Service name to stop.
    #[arg(short = 'n', long = "name", value_name = "NAME")]
    pub name: Option<String>,

    /// Local job ID to stop, for example c7.
    #[arg(long = "job", value_name = "JOB")]
    pub job: Option<String>,

    /// Do not auto-start the daemon; treat an absent daemon or job as success.
    #[arg(long = "connect-only", action = ArgAction::SetTrue)]
    pub connect_only: bool,
}

/// Raw arguments for `doctor`.
#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    /// Explicitly probe configured network infrastructure.
    #[arg(long = "network", action = ArgAction::SetTrue)]
    pub network: bool,
}

/// Raw arguments for `completions`.
#[derive(Debug, Clone, Args)]
pub struct CompletionsArgs {
    /// Target shell.
    #[arg(long = "shell", value_name = "SHELL", value_enum)]
    pub shell: ShellArg,
}

/// Raw arguments for `approver`.
#[derive(Debug, Clone, Args)]
pub struct ApproverArgs {
    /// Approver subcommand.
    #[command(subcommand)]
    pub command: ApproverCommand,
}

/// Raw approver subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum ApproverCommand {
    /// Authorize an existing trusted device as approver.
    Add(DeviceSelectorArgs),
    /// List configured approvers.
    List,
    /// Remove a configured approver.
    Remove(DeviceSelectorArgs),
}

/// Raw arguments for the `2fa` management group.
#[derive(Debug, Clone, Args)]
pub struct TwofaArgs {
    /// TOTP management subcommand.
    #[command(subcommand)]
    pub command: TwofaCommand,
}

/// Raw `2fa` subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum TwofaCommand {
    /// Create a fresh random TOTP profile and enroll it on a trusted terminal.
    Init(TotpInitArgs),
    /// List local TOTP profiles, bindings and vault state without secrets.
    List,
    /// Verify a local TOTP profile under replay and rate controls.
    Verify(TotpNameArgs),
    /// Rotate a TOTP profile to a new secret generation.
    Rotate(TotpRotateArgs),
    /// Remove an unbound TOTP profile after confirmation and a current code.
    Remove(TotpNameArgs),
    /// Bind a stopped service to a TOTP factor using local reauthentication.
    Bind(TotpBindArgs),
    /// Unbind a stopped service from its TOTP factor after confirmation.
    Unbind(TotpNameArgs),
}

/// Raw arguments for `2fa init`.
#[derive(Debug, Clone, Args)]
pub struct TotpInitArgs {
    /// TOTP profile/factor name.
    #[arg(short = 'n', long = "name", value_name = "NAME")]
    pub name: String,

    /// Optional authenticator issuer label.
    #[arg(long = "issuer", value_name = "LABEL")]
    pub issuer: Option<String>,

    /// Optional authenticator account label.
    #[arg(long = "account", value_name = "LABEL")]
    pub account: Option<String>,
}

/// Raw profile/factor selector for `2fa verify` and `2fa remove`.
#[derive(Debug, Clone, Args)]
pub struct TotpNameArgs {
    /// TOTP profile/factor name.
    #[arg(short = 'n', long = "name", value_name = "NAME")]
    pub name: String,
}

/// Raw arguments for `2fa rotate`.
#[derive(Debug, Clone, Args)]
pub struct TotpRotateArgs {
    /// TOTP profile/factor name.
    #[arg(short = 'n', long = "name", value_name = "NAME")]
    pub name: String,

    /// Optional authenticator issuer label for the new credential.
    #[arg(long = "issuer", value_name = "LABEL")]
    pub issuer: Option<String>,

    /// Optional authenticator account label for the new credential.
    #[arg(long = "account", value_name = "LABEL")]
    pub account: Option<String>,

    /// Explicit local loss-of-authenticator recovery with reauthentication.
    #[arg(long = "recovery", action = ArgAction::SetTrue)]
    pub recovery: bool,
}

/// Raw arguments for `2fa bind`.
#[derive(Debug, Clone, Args)]
pub struct TotpBindArgs {
    /// Service name to bind (must be stopped).
    #[arg(short = 'n', long = "name", value_name = "SERVICE")]
    pub name: String,

    /// TOTP factor/profile name.
    #[arg(long = "factor", value_name = "NAME")]
    pub factor: String,
}

/// Raw log-level option value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogLevelArg {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

/// Raw signaling backend option value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SignalingModeArg {
    /// Existing Matrix signaling backend (default).
    Matrix,
    /// Explicit authenticated direct local signaling.
    Direct,
    /// Interface-scoped mDNS discovery plus authenticated direct signaling.
    Mdns,
}

/// Raw TURN mode option value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TurnModeArg {
    Off,
    Matrix,
}

/// Raw shell selector for completions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ShellArg {
    Bash,
    Zsh,
    Fish,
}
