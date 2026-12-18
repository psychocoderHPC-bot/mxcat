// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Versioned JSON event output, human rendering, error mapping and offline
//! command documentation generation.
//!
//! Every JSON event is one newline-terminated object with `"schema":1` and an
//! `"event"` discriminator. Errors go to stderr, prompts go to the controlling
//! terminal when available, and command results go to stdout. Events never
//! carry secret material.

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write};

use clap::CommandFactory;
use mxcat_runtime::ObservedCandidateInfo;

use crate::BINARY_NAME;
use crate::args::Cli;
use crate::cli::Shell;
use crate::config::{
    CONFIG_INVALID, CONFIG_NOT_FOUND, ENV_FORBIDDEN, ENV_INVALID, INVALID_SETTINGS,
};

/// Version of the newline-delimited JSON event schema.
pub const JSON_SCHEMA_VERSION: u8 = 1;

/// Exit status for a clean stop.
pub const EXIT_SUCCESS: i32 = 0;
/// Exit status for invalid input or configuration.
pub const EXIT_INVALID_INPUT: i32 = 2;
/// Exit status when login or trust is required.
pub const EXIT_LOGIN_OR_TRUST_REQUIRED: i32 = 3;
/// Exit status when no live matching response arrived.
pub const EXIT_NO_LIVE_RESPONSE: i32 = 4;
/// Exit status for an ambiguous selection.
pub const EXIT_AMBIGUOUS_SELECTION: i32 = 5;
/// Exit status for a busy service or expired queue deadline.
pub const EXIT_BUSY_OR_DEADLINE: i32 = 6;
/// Exit status for a negotiation or network failure.
pub const EXIT_NEGOTIATION_OR_NETWORK: i32 = 7;
/// Exit status for a local socket failure.
pub const EXIT_LOCAL_SOCKET: i32 = 8;
/// Exit status for a daemon or storage failure.
pub const EXIT_DAEMON_OR_STORAGE: i32 = 9;
/// Exit status when session authorization is denied or unsupported.
pub const EXIT_AUTHORIZATION_DENIED: i32 = 10;
/// Exit status for an interrupted foreground command.
pub const EXIT_INTERRUPTED: i32 = 130;

const ANSI_RESET: &str = "\x1b[0m";

/// Error metadata mapped from a stable error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorMetadata {
    /// Process exit status for the error category.
    pub exit_status: i32,
    /// Concrete recovery action shown to the user.
    pub recovery: &'static str,
}

/// Return the stable exit status mapping for an error code.
///
/// Unknown codes fall back to [`EXIT_DAEMON_OR_STORAGE`] so callers still emit
/// a bounded, actionable failure.
#[must_use]
pub fn exit_status_for_error_code(code: &str) -> i32 {
    match code {
        "OK" | "SUCCESS" | "CLEAN_STOP" => EXIT_SUCCESS,
        "INVALID_ARGUMENT"
        | "INVALID_ENDPOINT"
        | "INVALID_DURATION"
        | "TARGET_ADDRESS_DENIED"
        | "SOURCE_POLICY_REQUIRED"
        | "UNIMPLEMENTED_AUTH_FLAG"
        | "INVALID_SELECTOR"
        | "NETWORK_DISCLOSURE_REQUIRED"
        | "NETWORK_DISCLOSURE_DECLINED"
        | CONFIG_NOT_FOUND
        | CONFIG_INVALID
        | ENV_INVALID
        | ENV_FORBIDDEN
        | INVALID_SETTINGS => EXIT_INVALID_INPUT,
        "LOGIN_REQUIRED"
        | "LOGIN_UNSUPPORTED"
        | "TRUST_REQUIRED"
        | "DEVICE_UNTRUSTED"
        | "VERIFICATION_REQUIRED"
        | "ENROLLMENT_REQUIRED" => EXIT_LOGIN_OR_TRUST_REQUIRED,
        "NO_LIVE_RESPONSE" | "NO_RESPONSE" | "PEER_UNREACHABLE" => EXIT_NO_LIVE_RESPONSE,
        "AMBIGUOUS" | "AMBIGUOUS_SELECTION" | "AMBIGUOUS_SERVICE" | "AMBIGUOUS_JOB" => {
            EXIT_AMBIGUOUS_SELECTION
        }
        "BUSY" | "BUSY_DEADLINE" | "QUEUE_DEADLINE" => EXIT_BUSY_OR_DEADLINE,
        "NO_ICE_PATH"
        | "NEGOTIATION_FAILED"
        | "NETWORK_FAILURE"
        | "TARGET_RESOLUTION_FAILED"
        | "TURN_UNAVAILABLE"
        | "ICE_FAILED"
        | "VERIFICATION_TIMEOUT" => EXIT_NEGOTIATION_OR_NETWORK,
        "ADDRESS_IN_USE" | "BIND_ADDRESS_REQUIRED" | "BIND_NOT_LOCAL" | "LOCAL_SOCKET_FAILURE" => {
            EXIT_LOCAL_SOCKET
        }
        "DAEMON_FAILURE" | "STORAGE_FAILURE" | "IPC_FAILURE" | "RUNTIME_FAILURE" => {
            EXIT_DAEMON_OR_STORAGE
        }
        "AUTHORIZATION_DENIED"
        | "SESSION_AUTHORIZATION_DENIED"
        | "AUTHORIZATION_METHOD_UNSUPPORTED"
        | "UNSUPPORTED_AUTH_METHOD"
        | "TOTP_UNSUPPORTED"
        | "VERIFICATION_DENIED"
        | "VERIFICATION_UNSUPPORTED"
        | "STRICT_ISOLATION_REFUSED"
        | "VERIFICATION_MISMATCH"
        | "VERIFICATION_CANCELLED"
        | "VERIFICATION_INTERACTIVE_REQUIRED" => EXIT_AUTHORIZATION_DENIED,
        "INTERRUPTED" | "CANCELLED" => EXIT_INTERRUPTED,
        _ => EXIT_DAEMON_OR_STORAGE,
    }
}

/// Return a concrete recovery action for an error code.
#[must_use]
pub fn recovery_for_error_code(code: &str) -> &'static str {
    match code {
        "OK" | "SUCCESS" | "CLEAN_STOP" => "No action required.",
        "INVALID_ARGUMENT" => {
            "Check the command syntax with `mxcat --help` or `mxcat <command> --help` and correct the invalid option combination."
        }
        "INVALID_ENDPOINT" => {
            "Use a canonical HOST:PORT or IP:PORT endpoint and remove conflicting port, target, bind or interface options."
        }
        "INVALID_DURATION" => {
            "Use an unsigned duration with one unit such as 500ms, 30s, 2m or 1h."
        }
        "TARGET_ADDRESS_DENIED" => {
            "Choose a loopback, RFC 1918 private or IPv6 unique-local target address."
        }
        "SOURCE_POLICY_REQUIRED" => {
            "Add one or more private CIDRs with `--allow-from CIDR` or switch the bind back to loopback."
        }
        "UNIMPLEMENTED_AUTH_FLAG" | "INVALID_SELECTOR" => {
            "Check `mxcat --help` and use only supported options and selectors."
        }
        "NETWORK_DISCLOSURE_REQUIRED" => {
            "Run `mxcat listen` or `mxcat connect` with a controlling terminal and confirm the STUN/TURN disclosure, or use `--no-stun --turn off` for host candidates only."
        }
        "NETWORK_DISCLOSURE_DECLINED" => {
            "No STUN/TURN gathering or job was started. Re-run and confirm the disclosure, or configure `--no-stun --turn off` / explicit `--stun` hosts."
        }
        CONFIG_NOT_FOUND => "Fix the explicit config path or create the configuration file.",
        CONFIG_INVALID => {
            "Fix the reported TOML field or remove unsupported configuration fields, then retry."
        }
        ENV_INVALID => "Fix or unset the malformed MXCAT_ environment variable.",
        ENV_FORBIDDEN => {
            "Remove secret-bearing MXCAT_ environment variables and use `mxcat login` or the local store."
        }
        INVALID_SETTINGS => {
            "Adjust the configuration so listener timeouts are at least three heartbeat intervals and conflicting policies agree."
        }
        "LOGIN_REQUIRED" => "Run `mxcat login --user @you:example.org` to sign in to Matrix.",
        "LOGIN_UNSUPPORTED" => {
            "Use a homeserver that supports OAuth device-code or browser PKCE login; mxcat does not scrape passwords or copy another client's token."
        }
        "TRUST_REQUIRED" | "DEVICE_UNTRUSTED" | "VERIFICATION_REQUIRED" | "ENROLLMENT_REQUIRED" => {
            "Verify the peer device in Element, compare fingerprints, and run `mxcat trust --device DEVICE_ID` on both sides."
        }
        "NO_LIVE_RESPONSE" | "NO_RESPONSE" | "PEER_UNREACHABLE" => {
            "Check that the peer is online, trusted and reachable, then retry; a missing reply does not identify which condition applies."
        }
        "AMBIGUOUS" | "AMBIGUOUS_SELECTION" | "AMBIGUOUS_SERVICE" => {
            "Run `mxcat discover NAME` and select one device with `mxcat connect NAME --device DEVICE_ID`."
        }
        "AMBIGUOUS_JOB" => {
            "Run `mxcat status` to list job IDs and select one with `mxcat stop --job JOB`."
        }
        "BUSY" => {
            "Wait with `--wait DURATION`, use `--multi` on the listener, or stop the existing job."
        }
        "BUSY_DEADLINE" | "QUEUE_DEADLINE" => {
            "Retry with a longer `--wait` budget, enable `--multi` on the listener, or stop the existing job."
        }
        "NO_ICE_PATH" => {
            "Allow configured UDP or TURN traffic, use `--turn matrix` on both peers, or test on a LAN with `--no-stun --turn off`."
        }
        "NEGOTIATION_FAILED" | "ICE_FAILED" => {
            "Retry with compatible settings on both peers and verify device trust and network access."
        }
        "NETWORK_FAILURE" => {
            "Check network connectivity and the configured STUN or TURN endpoints, then retry."
        }
        "VERIFICATION_DENIED" | "VERIFICATION_MISMATCH" | "VERIFICATION_CANCELLED" => {
            "Compare the SAS symbols locally with the existing verified device; retry `mxcat verify --device DEVICE_ID` and never approve an unexpected request."
        }
        "VERIFICATION_UNSUPPORTED" => {
            "Use an existing same-account device that supports Matrix SAS emoji or decimal verification."
        }
        "VERIFICATION_TIMEOUT" => {
            "Check that the existing verified device is online and retry `mxcat verify --device DEVICE_ID`."
        }
        "VERIFICATION_INTERACTIVE_REQUIRED" => {
            "Run `mxcat verify --device DEVICE_ID` with a controlling terminal so the SAS symbols can be compared and confirmed; mxcat never auto-confirms or prints SAS symbols in JSON events."
        }
        "STRICT_ISOLATION_REFUSED" => {
            "Use a dedicated Matrix account without personal rooms for account-level isolation; mxcat only obtains broad Client-Server login tokens and refuses them when strict server-enforced isolation is requested."
        }
        "TARGET_RESOLUTION_FAILED" => {
            "Fix the listener target name or network namespace and restart the listener."
        }
        "TURN_UNAVAILABLE" => {
            "Configure an authorized Matrix TURN relay on both peers or relax `--relay-only`."
        }
        "ADDRESS_IN_USE" => {
            "Choose another local port with `-p PORT`; mxcat never silently selects a port."
        }
        "BIND_ADDRESS_REQUIRED" => {
            "Pass an explicit `--bind IP:PORT` because the selected interface has zero or several eligible addresses."
        }
        "BIND_NOT_LOCAL" => {
            "Use an address assigned to the daemon's network namespace or select the correct interface."
        }
        "LOCAL_SOCKET_FAILURE" => "Check the local bind address, port and permissions, then retry.",
        "DAEMON_FAILURE" | "IPC_FAILURE" | "RUNTIME_FAILURE" => {
            "Run `mxcat doctor` and restart the per-user daemon."
        }
        "STORAGE_FAILURE" => {
            "Run `mxcat doctor`, fix ownership and permissions on the profile directory, and retry."
        }
        "AUTHORIZATION_DENIED" | "SESSION_AUTHORIZATION_DENIED" => {
            "Verify and approve the device locally and check that the peer approval was not revoked."
        }
        "AUTHORIZATION_METHOD_UNSUPPORTED" | "UNSUPPORTED_AUTH_METHOD" | "TOTP_UNSUPPORTED" => {
            "Use the supported `device-v1` authorization method; v1 does not support TOTP or unknown required methods."
        }
        "INTERRUPTED" | "CANCELLED" => {
            "The foreground command was interrupted; rerun it when ready."
        }
        _ => "Run `mxcat doctor`, inspect nearby diagnostics, and retry.",
    }
}

/// Return the exit status and recovery action for an error code.
#[must_use]
pub fn error_metadata(code: &str) -> ErrorMetadata {
    ErrorMetadata {
        exit_status: exit_status_for_error_code(code),
        recovery: recovery_for_error_code(code),
    }
}

fn json_string(value: &str) -> String {
    serde_json::to_string(value).expect("serializing a string cannot fail")
}

fn json_opt_string(value: Option<&str>) -> String {
    match value {
        Some(value) => json_string(value),
        None => "null".to_string(),
    }
}

fn json_opt_u16(value: Option<u16>) -> String {
    match value {
        Some(value) => value.to_string(),
        None => "null".to_string(),
    }
}

fn paint(color: bool, code: &str, text: &str) -> String {
    if color {
        format!("\x1b[{code}m{text}{ANSI_RESET}")
    } else {
        text.to_string()
    }
}

/// Return whether ANSI color output is enabled for a stream.
///
/// JSON output, `--no-color`, and redirected or non-terminal streams always
/// disable color.
#[must_use]
pub const fn color_enabled(json: bool, no_color: bool, is_tty: bool) -> bool {
    !json && !no_color && is_tty
}

/// Local ready event emitted after the bound local socket is ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyEvent {
    /// Local job identifier.
    pub job: String,
    /// Service name.
    pub name: String,
    /// Bound local socket address.
    pub local: String,
    /// Selected peer device ID.
    pub peer: String,
    /// Selected path: direct, relay or unknown.
    pub path: String,
}

impl ReadyEvent {
    /// Construct a ready event.
    #[must_use]
    pub fn new(
        job: impl Into<String>,
        name: impl Into<String>,
        local: impl Into<String>,
        peer: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Self {
            job: job.into(),
            name: name.into(),
            local: local.into(),
            peer: peer.into(),
            path: path.into(),
        }
    }

    /// Encode the exact v1 ready event as one newline-terminated JSON line.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        format!(
            r#"{{"schema":{JSON_SCHEMA_VERSION},"event":"ready","job":{},"name":{},"local":{},"peer":{},"path":{}}}"#,
            json_string(&self.job),
            json_string(&self.name),
            json_string(&self.local),
            json_string(&self.peer),
            json_string(&self.path),
        ) + "\n"
    }

    /// Render a human-readable ready message.
    #[must_use]
    pub fn render_human(&self, color: bool) -> String {
        let label = paint(color, "32", "ready");
        format!(
            "{label}: job {} name {} local {} peer {} path {}\n",
            self.job, self.name, self.local, self.peer, self.path
        )
    }
}

/// Error event carrying a stable code, message, recovery action and exit
/// status. Secret material is never placed in these fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorEvent {
    /// Stable error code.
    pub code: String,
    /// Safe human-readable message.
    pub message: String,
    /// Concrete recovery action.
    pub recovery: String,
    /// Process exit status for this error.
    pub exit_status: i32,
}

impl ErrorEvent {
    /// Construct an error event using the stable code metadata.
    #[must_use]
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        let metadata = error_metadata(code);
        Self {
            code: code.to_string(),
            message: message.into(),
            recovery: metadata.recovery.to_string(),
            exit_status: metadata.exit_status,
        }
    }

    /// Override the default recovery action with a context-specific one.
    #[must_use]
    pub fn with_recovery(mut self, recovery: impl Into<String>) -> Self {
        self.recovery = recovery.into();
        self
    }

    /// Encode the error event as one newline-terminated JSON line.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        format!(
            r#"{{"schema":{JSON_SCHEMA_VERSION},"event":"error","code":{},"message":{},"recovery":{},"exit_status":{}}}"#,
            json_string(&self.code),
            json_string(&self.message),
            json_string(&self.recovery),
            self.exit_status,
        ) + "\n"
    }

    /// Render a human-readable error message for stderr.
    #[must_use]
    pub fn render_human(&self, color: bool) -> String {
        let label = paint(color, "31", &format!("error [{}]", self.code));
        format!(
            "{label}: {}\nrecovery: {}\nexit status: {}\n",
            self.message, self.recovery, self.exit_status
        )
    }
}

/// One job row in a status event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusJob {
    /// Local job identifier.
    pub job: String,
    /// Role, listener or connector.
    pub role: String,
    /// Service name.
    pub name: String,
    /// Bound local port when a local socket exists.
    pub local_port: Option<u16>,
    /// Advertised or target service port.
    pub service_port: Option<u16>,
    /// Selected peer device ID when known.
    pub peer: Option<String>,
    /// Selected path: direct, relay or unknown.
    pub path: Option<String>,
    /// Current job state.
    pub state: String,
    /// Job age in seconds.
    pub age_seconds: u64,
    /// Open stream count.
    pub streams: u32,
    /// Total bytes received from the peer.
    pub bytes_in: u64,
    /// Total bytes sent to the peer.
    pub bytes_out: u64,
    /// Observed local ICE candidates for local diagnostics.
    pub observed_candidates: Vec<ObservedCandidateInfo>,
}

fn candidate_json(candidate: &ObservedCandidateInfo) -> String {
    let mut fields = vec![format!(
        "\"candidate_type\":{}",
        json_string(&candidate.candidate_type)
    )];
    if let Some(address) = &candidate.address {
        fields.push(format!("\"address\":{}", json_string(address)));
    }
    if let Some(port) = candidate.port {
        fields.push(format!("\"port\":{port}"));
    }
    if let Some(protocol) = &candidate.protocol {
        fields.push(format!("\"protocol\":{}", json_string(protocol)));
    }
    format!("{{{}}}", fields.join(","))
}

fn candidate_label(candidate: &ObservedCandidateInfo) -> String {
    let mut label = candidate.candidate_type.clone();
    if let Some(address) = &candidate.address {
        label.push(':');
        label.push_str(address);
        if let Some(port) = candidate.port {
            label.push(':');
            label.push_str(&port.to_string());
        }
    } else if let Some(port) = candidate.port {
        label.push(':');
        label.push_str(&port.to_string());
    }
    if let Some(protocol) = &candidate.protocol {
        label.push('/');
        label.push_str(protocol);
    }
    label
}

impl StatusJob {
    fn to_json_object(&self) -> String {
        let mut out = format!(
            r#"{{"job":{},"role":{},"name":{},"local_port":{},"service_port":{},"peer":{},"path":{},"state":{},"age_seconds":{},"streams":{},"bytes_in":{},"bytes_out":{}}}"#,
            json_string(&self.job),
            json_string(&self.role),
            json_string(&self.name),
            json_opt_u16(self.local_port),
            json_opt_u16(self.service_port),
            json_opt_string(self.peer.as_deref()),
            json_opt_string(self.path.as_deref()),
            json_string(&self.state),
            self.age_seconds,
            self.streams,
            self.bytes_in,
            self.bytes_out,
        );
        if !self.observed_candidates.is_empty() {
            let candidates = self
                .observed_candidates
                .iter()
                .map(candidate_json)
                .collect::<Vec<_>>()
                .join(",");
            out.pop();
            out.push_str(&format!(r#","observed_candidates":[{candidates}]}}"#));
        }
        out
    }
}

/// Status event listing local jobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusEvent {
    /// Local jobs in the selected profile.
    pub jobs: Vec<StatusJob>,
}

impl StatusEvent {
    /// Construct a status event.
    #[must_use]
    pub fn new(jobs: Vec<StatusJob>) -> Self {
        Self { jobs }
    }

    /// Encode the status event as one newline-terminated JSON line.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let mut out = String::new();
        write!(
            &mut out,
            r#"{{"schema":{JSON_SCHEMA_VERSION},"event":"status","jobs":["#
        )
        .expect("writing to String cannot fail");
        for (index, job) in self.jobs.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&job.to_json_object());
        }
        out.push_str("]}\n");
        out
    }

    /// Render a human-readable status table.
    #[must_use]
    pub fn render_human(&self, color: bool) -> String {
        if self.jobs.is_empty() {
            return "No active jobs.\n".to_string();
        }
        let header = paint(
            color,
            "1",
            "JOB  ROLE  NAME  LOCAL_PORT  SERVICE_PORT  PEER  PATH  STATE  AGE_S  STREAMS  BYTES_IN  BYTES_OUT  OBSERVED_CANDIDATES",
        );
        let mut out = format!("{header}\n");
        for job in &self.jobs {
            let local_port = job
                .local_port
                .map_or_else(|| "-".to_string(), |port| port.to_string());
            let service_port = job
                .service_port
                .map_or_else(|| "-".to_string(), |port| port.to_string());
            let peer = job.peer.as_deref().unwrap_or("-");
            let path = job.path.as_deref().unwrap_or("-");
            let candidates = if job.observed_candidates.is_empty() {
                "-".to_owned()
            } else {
                job.observed_candidates
                    .iter()
                    .map(candidate_label)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            writeln!(
                &mut out,
                "{}  {}  {}  {}  {}  {}  {}  {}  {}  {}  {}  {}  {}",
                job.job,
                job.role,
                job.name,
                local_port,
                service_port,
                peer,
                path,
                job.state,
                job.age_seconds,
                job.streams,
                job.bytes_in,
                job.bytes_out,
                candidates,
            )
            .expect("writing to String cannot fail");
        }
        out
    }
}

/// Successful command result event for user-visible results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultEvent {
    /// Action name, for example stop or trust.
    pub action: String,
    /// Safe result message.
    pub message: String,
}

impl ResultEvent {
    /// Construct a result event.
    #[must_use]
    pub fn new(action: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            message: message.into(),
        }
    }

    /// Encode the result event as one newline-terminated JSON line.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        format!(
            r#"{{"schema":{JSON_SCHEMA_VERSION},"event":"result","action":{},"message":{}}}"#,
            json_string(&self.action),
            json_string(&self.message),
        ) + "\n"
    }

    /// Render a human-readable result message.
    #[must_use]
    pub fn render_human(&self, color: bool) -> String {
        let label = paint(color, "32", &self.action);
        format!("{label}: {}\n", self.message)
    }
}

/// Output routing and rendering configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Output {
    json: bool,
    no_color: bool,
    stdout_tty: bool,
    stderr_tty: bool,
}

impl Output {
    /// Construct output routing with explicit terminal states.
    #[must_use]
    pub const fn new(json: bool, no_color: bool, stdout_tty: bool, stderr_tty: bool) -> Self {
        Self {
            json,
            no_color,
            stdout_tty,
            stderr_tty,
        }
    }

    /// Detect terminal state for stdout and stderr.
    #[must_use]
    pub fn detect(json: bool, no_color: bool) -> Self {
        Self::new(
            json,
            no_color,
            io::stdout().is_terminal(),
            io::stderr().is_terminal(),
        )
    }

    /// Return whether JSON output is enabled.
    #[must_use]
    pub const fn json(&self) -> bool {
        self.json
    }

    /// Return whether color is suppressed by policy.
    #[must_use]
    pub const fn no_color(&self) -> bool {
        self.no_color
    }

    /// Return whether stdout rendering may use ANSI color.
    #[must_use]
    pub const fn stdout_color(&self) -> bool {
        color_enabled(self.json, self.no_color, self.stdout_tty)
    }

    /// Return whether stderr rendering may use ANSI color.
    #[must_use]
    pub const fn stderr_color(&self) -> bool {
        color_enabled(self.json, self.no_color, self.stderr_tty)
    }

    /// Produce the stdout text for a ready event.
    #[must_use]
    pub fn ready_text(&self, event: &ReadyEvent) -> String {
        if self.json {
            event.to_json_line()
        } else {
            event.render_human(self.stdout_color())
        }
    }

    /// Produce the stdout text for a status event.
    #[must_use]
    pub fn status_text(&self, event: &StatusEvent) -> String {
        if self.json {
            event.to_json_line()
        } else {
            event.render_human(self.stdout_color())
        }
    }

    /// Produce the stdout text for a result event.
    #[must_use]
    pub fn result_text(&self, event: &ResultEvent) -> String {
        if self.json {
            event.to_json_line()
        } else {
            event.render_human(self.stdout_color())
        }
    }

    /// Produce the stderr text for an error event.
    #[must_use]
    pub fn error_text(&self, event: &ErrorEvent) -> String {
        if self.json {
            event.to_json_line()
        } else {
            event.render_human(self.stderr_color())
        }
    }

    /// Write a ready event to stdout.
    pub fn emit_ready<W: Write>(&self, out: &mut W, event: &ReadyEvent) -> io::Result<()> {
        out.write_all(self.ready_text(event).as_bytes())
    }

    /// Write a status event to stdout.
    pub fn emit_status<W: Write>(&self, out: &mut W, event: &StatusEvent) -> io::Result<()> {
        out.write_all(self.status_text(event).as_bytes())
    }

    /// Write a result event to stdout.
    pub fn emit_result<W: Write>(&self, out: &mut W, event: &ResultEvent) -> io::Result<()> {
        out.write_all(self.result_text(event).as_bytes())
    }

    /// Write an error event to stderr.
    pub fn emit_error<W: Write>(&self, err: &mut W, event: &ErrorEvent) -> io::Result<()> {
        err.write_all(self.error_text(event).as_bytes())
    }
}

/// Destination selected for an interactive prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptDestination {
    /// Controlling terminal device.
    ControllingTty,
    /// Fallback stderr stream when no controlling terminal exists.
    Stderr,
}

/// Choose the prompt destination without touching the filesystem.
#[must_use]
pub const fn prompt_destination(tty_available: bool) -> PromptDestination {
    if tty_available {
        PromptDestination::ControllingTty
    } else {
        PromptDestination::Stderr
    }
}

/// Write a prompt to the controlling terminal, falling back to stderr.
///
/// Prompts never go to stdout, so JSON event streams stay machine-readable.
pub fn write_prompt(text: &str) -> io::Result<()> {
    let mut payload = text.to_string();
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    match std::fs::OpenOptions::new().write(true).open("/dev/tty") {
        Ok(mut tty) => {
            tty.write_all(payload.as_bytes())?;
            tty.flush()
        }
        Err(_) => {
            let mut stderr = io::stderr().lock();
            stderr.write_all(payload.as_bytes())?;
            stderr.flush()
        }
    }
}

/// Build the shared clap command model used for help, completions and man
/// pages.
#[must_use]
pub fn command() -> clap::Command {
    Cli::command()
}

/// Generate a completion script for the selected shell.
#[must_use]
pub fn completion_script(shell: Shell) -> Vec<u8> {
    let mut cmd = Cli::command();
    let mut buffer = Vec::new();
    let generator = match shell {
        Shell::Bash => clap_complete::aot::Shell::Bash,
        Shell::Zsh => clap_complete::aot::Shell::Zsh,
        Shell::Fish => clap_complete::aot::Shell::Fish,
    };
    clap_complete::aot::generate(generator, &mut cmd, BINARY_NAME, &mut buffer);
    buffer
}

/// Generate a UTF-8 completion script for the selected shell.
#[must_use]
pub fn completion_script_string(shell: Shell) -> String {
    String::from_utf8(completion_script(shell)).expect("clap_complete emits UTF-8")
}

/// Write a completion script to a writer.
pub fn write_completion<W: Write>(out: &mut W, shell: Shell) -> io::Result<()> {
    out.write_all(&completion_script(shell))
}

/// Generate the top-level man page from the shared command model.
pub fn man_page() -> io::Result<Vec<u8>> {
    let cmd = Cli::command();
    let man = clap_mangen::Man::new(cmd);
    let mut buffer = Vec::new();
    man.render(&mut buffer)?;
    Ok(buffer)
}

/// Write the top-level man page to a writer.
pub fn write_man_page<W: Write>(out: &mut W) -> io::Result<()> {
    out.write_all(&man_page()?)
}
