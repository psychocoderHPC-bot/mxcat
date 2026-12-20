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
use mxcat_runtime::{JobInfo, ObservedCandidateInfo};

use crate::BINARY_NAME;
use crate::args::Cli;
use crate::cli::Shell;
use crate::config::{
    CONFIG_INVALID, CONFIG_NOT_FOUND, ENV_FORBIDDEN, ENV_INVALID, INVALID_SETTINGS,
};
use crate::render::escape_control;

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
        | "INVALID_SPEC"
        | "ICE_INTERFACE_REQUIRED"
        | "INVALID_REQUEST"
        | "NOT_FOUND"
        | "PROTOCOL_ERROR"
        | "NETWORK_DISCLOSURE_REQUIRED"
        | "NETWORK_DISCLOSURE_DECLINED"
        | CONFIG_NOT_FOUND
        | CONFIG_INVALID
        | ENV_INVALID
        | ENV_FORBIDDEN
        | INVALID_SETTINGS
        | "ACCOUNT_MISMATCH" => EXIT_INVALID_INPUT,
        "LOGIN_REQUIRED"
        | "LOGIN_UNSUPPORTED"
        | "TRUST_REQUIRED"
        | "DEVICE_UNTRUSTED"
        | "VERIFICATION_REQUIRED"
        | "ENROLLMENT_REQUIRED"
        | "STORE_LOCKED"
        | "STORE_UNLOCK_FAILED"
        | "LOGIN_EXPIRED" => EXIT_LOGIN_OR_TRUST_REQUIRED,
        "NO_LIVE_RESPONSE" | "NO_RESPONSE" | "PEER_UNREACHABLE" => EXIT_NO_LIVE_RESPONSE,
        "AMBIGUOUS" | "AMBIGUOUS_SELECTION" | "AMBIGUOUS_SERVICE" | "AMBIGUOUS_JOB" => {
            EXIT_AMBIGUOUS_SELECTION
        }
        "BUSY" | "BUSY_DEADLINE" | "QUEUE_DEADLINE" => EXIT_BUSY_OR_DEADLINE,
        "NO_ICE_PATH"
        | "NEGOTIATION_FAILED"
        | "NETWORK_FAILURE"
        | "TARGET_RESOLUTION_FAILED"
        | "MATRIX_BACKEND_UNAVAILABLE"
        | "MATRIX_BACKEND_FAILURE"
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
        | "AUTH_DENIED"
        | "LOGIN_DENIED"
        | "LOGIN_ACCOUNT_MISMATCH"
        | "AUTH_INPUT_REQUIRED"
        | "AUTHORIZATION_METHOD_UNSUPPORTED"
        | "UNSUPPORTED_AUTH_METHOD"
        | "AUTH_UNSUPPORTED"
        | "TOTP_UNSUPPORTED"
        | "LOCAL_POLICY_UNSUPPORTED"
        | "LOCAL_SIGNALING_UNSUPPORTED"
        | "LOCAL_POLICY_VIOLATION"
        | "UNSUPPORTED_FEATURE"
        | "MISSING_REQUIRED_FEATURE"
        | "UNAUTHORIZED_PEER"
        | "IPC_VERSION_MISMATCH"
        | "VERIFICATION_DENIED"
        | "VERIFICATION_UNSUPPORTED"
        | "STRICT_ISOLATION_REFUSED"
        | "VERIFICATION_MISMATCH"
        | "VERIFICATION_CANCELLED"
        | "VERIFICATION_INTERACTIVE_REQUIRED" => EXIT_AUTHORIZATION_DENIED,
        "INTERRUPTED" | "CANCELLED" | "LOGIN_CANCELLED" => EXIT_INTERRUPTED,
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
        "INVALID_REQUEST" => {
            "Correct the request or TOTP input (exactly six ASCII digits with LF, CRLF or EOF after the verified challenge) and retry."
        }
        "NOT_FOUND" => {
            "List local TOTP profiles and bindings with `mxcat 2fa list` and use an existing profile or binding name."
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
        "LOGIN_EXPIRED" => "The device code expired; run `mxcat login` again.",
        "LOGIN_DENIED" => {
            "The authorization request was denied and no session was stored; run `mxcat login` again."
        }
        "LOGIN_CANCELLED" => "The login was cancelled; run `mxcat login` again when ready.",
        "LOGIN_ACCOUNT_MISMATCH" => {
            "The authorization returned a different account or device and no session was stored; run `mxcat login` for the intended account."
        }
        "ACCOUNT_MISMATCH" => {
            "Use the account already bound to this profile or select a different profile."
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
        "MATRIX_BACKEND_UNAVAILABLE" => {
            "Attach a live Matrix session or run login before this operation."
        }
        "MATRIX_BACKEND_FAILURE" => "Check homeserver connectivity and retry.",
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
            "Use a client and listener whose authorization methods match (`device-v1` or `totp-v1` with the `totp-v1` Cargo feature); never downgrade a protected service."
        }
        "AUTH_UNSUPPORTED" => {
            "Rebuild mxcat with the `totp-v1` Cargo feature for TOTP commands and flags, or use Matrix signaling; local signaling only supports `local-mtls-v1` and never weakens required TOTP."
        }
        "AUTH_DENIED" => {
            "Check the local confirmation, administrative reauthentication, TOTP code/replay/rate limits and local owner authorization; loss-of-authenticator recovery requires passphrase-vault reauthentication (the OS-keyring backend is not accepted)."
        }
        "AUTH_INPUT_REQUIRED" => {
            "Run with a controlling terminal, or for `mxcat connect` use `--2fa-stdin` with a protected pipe; never pass codes in arguments, environment variables, logs or shell history."
        }
        "STORE_LOCKED" => {
            "Unlock the profile and TOTP vault with `mxcat unlock` or a command that prompts for the passphrase."
        }
        "STORE_UNLOCK_FAILED" => {
            "Enter the correct profile/vault passphrase and retry; the store remains locked on failure."
        }
        "LOCAL_POLICY_UNSUPPORTED" => {
            "Local signaling modes use host ICE only: remove `--stun`, use `--turn off`, remove `--relay-only` and Matrix device/policy options."
        }
        "LOCAL_SIGNALING_UNSUPPORTED" => {
            "Rebuild mxcat with the `local-signaling` Cargo feature to use direct or mdns signaling."
        }
        "LOCAL_POLICY_VIOLATION" => {
            "Use one selected private interface, host-only candidates and permitted local/remote subnets; no raw TCP bridge fallback exists."
        }
        "ICE_INTERFACE_REQUIRED" => "Pass `--ice-interface IFNAME` for a local end-to-end session.",
        "UNSUPPORTED_FEATURE" | "MISSING_REQUIRED_FEATURE" => {
            "Upgrade or rebuild the mxcat daemon with the required capability feature (for local signaling, `signaling.local.v1`)."
        }
        "INVALID_SPEC" => "Correct the invalid option or value and retry.",
        "PROTOCOL_ERROR" => {
            "Retry the command; recreate the disposable local fixture if the peer or frame is malformed."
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

fn escape_human_lines(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == '\n' {
            escaped.push(ch);
        } else if ch.is_control() {
            let code = ch as u32;
            if code <= 0x7f {
                escaped.push_str(&format!("\\x{code:02x}"));
            } else {
                escaped.push_str(&format!("\\u{{{code:x}}}"));
            }
        } else {
            escaped.push(ch);
        }
    }
    escaped
}

/// Return whether ANSI color output is enabled for a stream.
///
/// JSON output, `--no-color`, and redirected or non-terminal streams always
/// disable color.
#[must_use]
pub const fn color_enabled(json: bool, no_color: bool, is_tty: bool) -> bool {
    !json && !no_color && is_tty
}

/// Optional local-signaling metadata extracted from runtime job status.
///
/// Every field corresponds to an existing optional local signaling job field.
/// Matrix jobs leave all fields unset, and serializers omit the entire set so
/// the schema-1 Matrix job/ready shapes stay unchanged. Address-bearing fields
/// are already redacted by the runtime for non-owner status connections.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalJobFields {
    /// Signaling backend (`direct` or `mdns`).
    pub backend: Option<String>,
    /// Authenticated principal kind (`local`).
    pub principal_kind: Option<String>,
    /// Bound or peer signaling endpoint (owner-only).
    pub signaling_endpoint: Option<String>,
    /// Signaling port without address details.
    pub signaling_port: Option<u16>,
    /// Selected multicast interface for mDNS jobs.
    pub signal_interface: Option<String>,
    /// Selected ICE interfaces.
    pub ice_interfaces: Vec<String>,
    /// Selected ICE pair local candidate type.
    pub selected_pair_local_type: Option<String>,
    /// Selected ICE pair remote candidate type.
    pub selected_pair_remote_type: Option<String>,
    /// Selected ICE pair local interface.
    pub selected_pair_local_interface: Option<String>,
    /// Selected ICE pair local address (owner-only).
    pub selected_pair_local_address: Option<String>,
    /// Selected ICE pair remote address (owner-only).
    pub selected_pair_remote_address: Option<String>,
    /// Effective downstream TCP bind address (owner-only).
    pub effective_tcp_bind: Option<String>,
    /// Active local sessions.
    pub sessions: Option<u32>,
    /// Accepted local sessions or accepted local TCP sources.
    pub accepted: Option<u64>,
    /// Denied local sessions or denied local TCP sources.
    pub denied: Option<u64>,
    /// Listener OPEN requests.
    pub open_requests: Option<u64>,
    /// Listener target dial attempts.
    pub target_dials: Option<u64>,
    /// Stable last local error code, if any.
    pub last_error_code: Option<String>,
}

impl LocalJobFields {
    /// Build local fields from runtime job status, or `None` for Matrix jobs.
    #[must_use]
    pub fn from_job_info(job: &JobInfo) -> Option<Self> {
        let fields = Self {
            backend: job.backend.clone(),
            principal_kind: job.principal_kind.clone(),
            signaling_endpoint: job.signaling_endpoint.clone(),
            signaling_port: job.signaling_port,
            signal_interface: job.signal_interface.clone(),
            ice_interfaces: job.ice_interfaces.clone(),
            selected_pair_local_type: job.selected_pair_local_type.clone(),
            selected_pair_remote_type: job.selected_pair_remote_type.clone(),
            selected_pair_local_interface: job.selected_pair_local_interface.clone(),
            selected_pair_local_address: job.selected_pair_local_address.clone(),
            selected_pair_remote_address: job.selected_pair_remote_address.clone(),
            effective_tcp_bind: job.effective_tcp_bind.clone(),
            sessions: job.sessions,
            accepted: job.accepted,
            denied: job.denied,
            open_requests: job.open_requests,
            target_dials: job.target_dials,
            last_error_code: job.last_error_code.clone(),
        };
        (!fields.is_empty()).then_some(fields)
    }

    /// Whether no local field is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.backend.is_none()
            && self.principal_kind.is_none()
            && self.signaling_endpoint.is_none()
            && self.signaling_port.is_none()
            && self.signal_interface.is_none()
            && self.ice_interfaces.is_empty()
            && self.selected_pair_local_type.is_none()
            && self.selected_pair_remote_type.is_none()
            && self.selected_pair_local_interface.is_none()
            && self.selected_pair_local_address.is_none()
            && self.selected_pair_remote_address.is_none()
            && self.effective_tcp_bind.is_none()
            && self.sessions.is_none()
            && self.accepted.is_none()
            && self.denied.is_none()
            && self.open_requests.is_none()
            && self.target_dials.is_none()
            && self.last_error_code.is_none()
    }

    fn append_json_fields(&self, out: &mut String) {
        append_opt_str_field(out, "backend", &self.backend);
        append_opt_str_field(out, "principal_kind", &self.principal_kind);
        append_opt_str_field(out, "signaling_endpoint", &self.signaling_endpoint);
        append_opt_num_field(out, "signaling_port", self.signaling_port);
        append_opt_str_field(out, "signal_interface", &self.signal_interface);
        if !self.ice_interfaces.is_empty() {
            let items = self
                .ice_interfaces
                .iter()
                .map(|name| json_string(name))
                .collect::<Vec<_>>()
                .join(",");
            out.push_str(&format!(r#","ice_interfaces":[{items}]"#));
        }
        append_opt_str_field(
            out,
            "selected_pair_local_type",
            &self.selected_pair_local_type,
        );
        append_opt_str_field(
            out,
            "selected_pair_remote_type",
            &self.selected_pair_remote_type,
        );
        append_opt_str_field(
            out,
            "selected_pair_local_interface",
            &self.selected_pair_local_interface,
        );
        append_opt_str_field(
            out,
            "selected_pair_local_address",
            &self.selected_pair_local_address,
        );
        append_opt_str_field(
            out,
            "selected_pair_remote_address",
            &self.selected_pair_remote_address,
        );
        append_opt_str_field(out, "effective_tcp_bind", &self.effective_tcp_bind);
        append_opt_num_field(out, "sessions", self.sessions);
        append_opt_num_field(out, "accepted", self.accepted);
        append_opt_num_field(out, "denied", self.denied);
        append_opt_num_field(out, "open_requests", self.open_requests);
        append_opt_num_field(out, "target_dials", self.target_dials);
        append_opt_str_field(out, "last_error_code", &self.last_error_code);
    }

    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(value) = &self.backend {
            parts.push(format!("backend={}", escape_control(value)));
        }
        if let Some(value) = &self.principal_kind {
            parts.push(format!("principal_kind={}", escape_control(value)));
        }
        if let Some(value) = &self.signaling_endpoint {
            parts.push(format!("signaling_endpoint={}", escape_control(value)));
        } else if let Some(port) = self.signaling_port {
            parts.push(format!("signaling_port={port}"));
        }
        if let Some(value) = &self.signal_interface {
            parts.push(format!("signal_interface={}", escape_control(value)));
        }
        if !self.ice_interfaces.is_empty() {
            parts.push(format!(
                "ice_interfaces={}",
                self.ice_interfaces
                    .iter()
                    .map(|value| escape_control(value))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        if let Some(value) = &self.selected_pair_local_type {
            parts.push(format!(
                "selected_pair_local_type={}",
                escape_control(value)
            ));
        }
        if let Some(value) = &self.selected_pair_remote_type {
            parts.push(format!(
                "selected_pair_remote_type={}",
                escape_control(value)
            ));
        }
        if let Some(value) = &self.selected_pair_local_interface {
            parts.push(format!(
                "selected_pair_local_interface={}",
                escape_control(value)
            ));
        }
        if let Some(value) = &self.selected_pair_local_address {
            parts.push(format!(
                "selected_pair_local_address={}",
                escape_control(value)
            ));
        }
        if let Some(value) = &self.selected_pair_remote_address {
            parts.push(format!(
                "selected_pair_remote_address={}",
                escape_control(value)
            ));
        }
        if let Some(value) = &self.effective_tcp_bind {
            parts.push(format!("effective_tcp_bind={}", escape_control(value)));
        }
        if let Some(value) = self.sessions {
            parts.push(format!("sessions={value}"));
        }
        if let Some(value) = self.accepted {
            parts.push(format!("accepted={value}"));
        }
        if let Some(value) = self.denied {
            parts.push(format!("denied={value}"));
        }
        if let Some(value) = self.open_requests {
            parts.push(format!("open_requests={value}"));
        }
        if let Some(value) = self.target_dials {
            parts.push(format!("target_dials={value}"));
        }
        if let Some(value) = &self.last_error_code {
            parts.push(format!("last_error_code={}", escape_control(value)));
        }
        parts.join(" ")
    }
}

fn append_opt_str_field(out: &mut String, name: &str, value: &Option<String>) {
    if let Some(value) = value {
        out.push_str(&format!(",\"{name}\":{}", json_string(value)));
    }
}

fn append_opt_num_field<T: std::fmt::Display>(out: &mut String, name: &str, value: Option<T>) {
    if let Some(value) = value {
        out.push_str(&format!(",\"{name}\":{value}"));
    }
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
    /// Optional local signaling fields; omitted for Matrix jobs.
    pub local_fields: Option<Box<LocalJobFields>>,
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
            local_fields: None,
        }
    }

    /// Attach optional local signaling fields, omitting empty metadata.
    #[must_use]
    pub fn with_local_fields(mut self, fields: LocalJobFields) -> Self {
        self.local_fields = (!fields.is_empty()).then(|| Box::new(fields));
        self
    }

    /// Encode the exact v1 ready event as one newline-terminated JSON line.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let mut out = format!(
            r#"{{"schema":{JSON_SCHEMA_VERSION},"event":"ready","job":{},"name":{},"local":{},"peer":{},"path":{}}}"#,
            json_string(&self.job),
            json_string(&self.name),
            json_string(&self.local),
            json_string(&self.peer),
            json_string(&self.path),
        );
        if let Some(local) = &self.local_fields
            && !local.is_empty()
        {
            out.pop();
            local.append_json_fields(&mut out);
            out.push('}');
        }
        out.push('\n');
        out
    }

    /// Render a human-readable ready message.
    #[must_use]
    pub fn render_human(&self, color: bool) -> String {
        let label = paint(color, "32", "ready");
        let mut out = format!(
            "{label}: job {} name {} local {} peer {} path {}",
            escape_control(&self.job),
            escape_control(&self.name),
            escape_control(&self.local),
            escape_control(&self.peer),
            escape_control(&self.path)
        );
        if let Some(local) = &self.local_fields {
            let detail = local.describe();
            if !detail.is_empty() {
                out.push(' ');
                out.push_str(&detail);
            }
        }
        out.push('\n');
        out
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
        let label = paint(
            color,
            "31",
            &format!("error [{}]", escape_control(&self.code)),
        );
        format!(
            "{label}: {}\nrecovery: {}\nexit status: {}\n",
            escape_human_lines(&self.message),
            escape_human_lines(&self.recovery),
            self.exit_status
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
    let mut label = escape_control(&candidate.candidate_type);
    if let Some(address) = &candidate.address {
        label.push(':');
        label.push_str(&escape_control(address));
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
        label.push_str(&escape_control(protocol));
    }
    label
}

impl StatusJob {
    fn to_json_object(&self, local: Option<&LocalJobFields>) -> String {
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
        if let Some(local) = local
            && !local.is_empty()
        {
            out.pop();
            local.append_json_fields(&mut out);
            out.push('}');
        }
        out
    }
}

/// Status event listing local jobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusEvent {
    /// Local jobs in the selected profile.
    pub jobs: Vec<StatusJob>,
    local: Vec<Option<LocalJobFields>>,
}

impl StatusEvent {
    /// Construct a status event without local signaling fields.
    #[must_use]
    pub fn new(jobs: Vec<StatusJob>) -> Self {
        let local = vec![None; jobs.len()];
        Self { jobs, local }
    }

    /// Construct a status event with per-job optional local signaling fields.
    #[must_use]
    pub fn with_local(jobs: Vec<StatusJob>, local: Vec<Option<LocalJobFields>>) -> Self {
        assert_eq!(
            jobs.len(),
            local.len(),
            "local fields must match the status job count"
        );
        Self { jobs, local }
    }

    /// Borrow optional local signaling fields for one job index.
    #[must_use]
    pub fn local_fields(&self, index: usize) -> Option<&LocalJobFields> {
        self.local.get(index).and_then(Option::as_ref)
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
            out.push_str(&job.to_json_object(self.local_fields(index)));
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
        let has_local = self
            .local
            .iter()
            .any(|fields| fields.as_ref().is_some_and(|fields| !fields.is_empty()));
        let base_header = "JOB  ROLE  NAME  LOCAL_PORT  SERVICE_PORT  PEER  PATH  STATE  AGE_S  STREAMS  BYTES_IN  BYTES_OUT  OBSERVED_CANDIDATES";
        let header_text = if has_local {
            format!(
                "{base_header}  BACKEND  PRINCIPAL  SIGNALING  ICE  BIND  SESSIONS  ACCEPTED  DENIED  OPEN  DIALS  LAST_ERROR"
            )
        } else {
            base_header.to_owned()
        };
        let header = paint(color, "1", &header_text);
        let mut out = format!("{header}\n");
        for (index, job) in self.jobs.iter().enumerate() {
            let local_port = job
                .local_port
                .map_or_else(|| "-".to_string(), |port| port.to_string());
            let service_port = job
                .service_port
                .map_or_else(|| "-".to_string(), |port| port.to_string());
            let peer = escape_control(job.peer.as_deref().unwrap_or("-"));
            let path = escape_control(job.path.as_deref().unwrap_or("-"));
            let candidates = if job.observed_candidates.is_empty() {
                "-".to_owned()
            } else {
                job.observed_candidates
                    .iter()
                    .map(candidate_label)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let mut row = format!(
                "{}  {}  {}  {}  {}  {}  {}  {}  {}  {}  {}  {}  {}",
                escape_control(&job.job),
                escape_control(&job.role),
                escape_control(&job.name),
                local_port,
                service_port,
                peer,
                path,
                escape_control(&job.state),
                job.age_seconds,
                job.streams,
                job.bytes_in,
                job.bytes_out,
                candidates,
            );
            if has_local {
                let fields = self.local_fields(index);
                let backend =
                    escape_control(fields.and_then(|f| f.backend.as_deref()).unwrap_or("-"));
                let principal = escape_control(
                    fields
                        .and_then(|f| f.principal_kind.as_deref())
                        .unwrap_or("-"),
                );
                let signaling = escape_control(
                    &fields
                        .and_then(|f| {
                            f.signaling_endpoint
                                .as_deref()
                                .map(str::to_owned)
                                .or_else(|| f.signaling_port.map(|port| port.to_string()))
                        })
                        .unwrap_or_else(|| "-".to_owned()),
                );
                let ice = escape_control(
                    &fields
                        .map(|f| {
                            if f.ice_interfaces.is_empty() {
                                "-".to_owned()
                            } else {
                                f.ice_interfaces.join(",")
                            }
                        })
                        .unwrap_or_else(|| "-".to_owned()),
                );
                let bind = escape_control(
                    fields
                        .and_then(|f| f.effective_tcp_bind.as_deref())
                        .unwrap_or("-"),
                );
                let sessions = opt_display(fields.and_then(|f| f.sessions));
                let accepted = opt_display(fields.and_then(|f| f.accepted));
                let denied = opt_display(fields.and_then(|f| f.denied));
                let open = opt_display(fields.and_then(|f| f.open_requests));
                let dials = opt_display(fields.and_then(|f| f.target_dials));
                let last_error = escape_control(
                    fields
                        .and_then(|f| f.last_error_code.as_deref())
                        .unwrap_or("-"),
                );
                row.push_str(&format!(
                    "  {backend}  {principal}  {signaling}  {ice}  {bind}  {sessions}  {accepted}  {denied}  {open}  {dials}  {last_error}"
                ));
            }
            writeln!(&mut out, "{row}").expect("writing to String cannot fail");
        }
        out
    }
}

fn opt_display<T: std::fmt::Display>(value: Option<T>) -> String {
    value.map_or_else(|| "-".to_owned(), |value| value.to_string())
}

/// Successful command result event for user-visible results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultEvent {
    /// Action name, for example stop or trust.
    pub action: String,
    /// Safe result message.
    pub message: String,
    /// Optional signaling backend for local signaling results.
    pub backend: Option<String>,
    /// Optional authenticated principal kind for local signaling results.
    pub principal_kind: Option<String>,
}

impl ResultEvent {
    /// Construct a result event.
    #[must_use]
    pub fn new(action: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            message: message.into(),
            backend: None,
            principal_kind: None,
        }
    }

    /// Attach optional local signaling backend and principal metadata.
    #[must_use]
    pub fn with_local(
        mut self,
        backend: impl Into<String>,
        principal_kind: impl Into<String>,
    ) -> Self {
        self.backend = Some(backend.into());
        self.principal_kind = Some(principal_kind.into());
        self
    }

    /// Encode the result event as one newline-terminated JSON line.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let mut out = format!(
            r#"{{"schema":{JSON_SCHEMA_VERSION},"event":"result","action":{},"message":{}}}"#,
            json_string(&self.action),
            json_string(&self.message),
        );
        if self.backend.is_some() || self.principal_kind.is_some() {
            out.pop();
            append_opt_str_field(&mut out, "backend", &self.backend);
            append_opt_str_field(&mut out, "principal_kind", &self.principal_kind);
            out.push('}');
        }
        out.push('\n');
        out
    }

    /// Render a human-readable result message.
    #[must_use]
    pub fn render_human(&self, color: bool) -> String {
        let label = paint(color, "32", &escape_control(&self.action));
        format!("{label}: {}\n", escape_human_lines(&self.message))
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
///
/// The page includes the top-level options and subcommands plus each visible
/// subcommand and nested subcommand options section so local signaling and
/// TOTP flags appear in `mxcat.1`.
pub fn man_page() -> io::Result<Vec<u8>> {
    let cmd = Cli::command();
    let man = clap_mangen::Man::new(cmd.clone());
    let mut buffer = Vec::new();
    man.render(&mut buffer)?;
    append_subcommand_sections(&cmd, "", &mut buffer)?;
    Ok(buffer)
}

fn append_subcommand_sections(
    cmd: &clap::Command,
    prefix: &str,
    buffer: &mut Vec<u8>,
) -> io::Result<()> {
    for sub in cmd.get_subcommands().filter(|sub| !sub.is_hide_set()) {
        let name = sub.get_name();
        let full = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix} {name}")
        };
        let has_nested = sub.get_subcommands().any(|child| !child.is_hide_set());
        if has_nested {
            let mut rendered = Vec::new();
            clap_mangen::Man::new(sub.clone()).render_subcommands_section(&mut rendered)?;
            let text = String::from_utf8_lossy(&rendered).into_owned();
            let body = text
                .strip_prefix(".SH \"SUBCOMMANDS\"\n")
                .or_else(|| text.strip_prefix(".SH SUBCOMMANDS\n"))
                .unwrap_or(&text);
            if !body.trim().is_empty() {
                buffer.extend_from_slice(format!(".SS \"{full}\" subcommands\n").as_bytes());
                buffer.extend_from_slice(body.as_bytes());
                if !body.ends_with('\n') {
                    buffer.push(b'\n');
                }
            }
        }
        let mut options = Vec::new();
        clap_mangen::Man::new(sub.clone()).render_options_section(&mut options)?;
        if !options.is_empty() {
            let text = String::from_utf8_lossy(&options).into_owned();
            let body = text
                .strip_prefix(".SH \"OPTIONS\"\n")
                .or_else(|| text.strip_prefix(".SH OPTIONS\n"))
                .unwrap_or(&text);
            if !body.trim().is_empty() {
                buffer.extend_from_slice(format!(".SS \"{full}\" options\n").as_bytes());
                buffer.extend_from_slice(body.as_bytes());
                if !body.ends_with('\n') {
                    buffer.push(b'\n');
                }
            }
        }
        append_subcommand_sections(sub, &full, buffer)?;
    }
    Ok(())
}

/// Write the top-level man page to a writer.
pub fn write_man_page<W: Write>(out: &mut W) -> io::Result<()> {
    out.write_all(&man_page()?)
}
