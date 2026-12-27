// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Bounded length-prefixed JSON IPC for the per-user daemon.
//!
//! Every frame is a 4-byte big-endian payload length followed by JSON. Payloads
//! are rejected above 64 KiB before allocation. Requests carry a protocol
//! version, request ID, required capability features and a typed request;
//! responses and events are separately typed. Unknown fields, unknown required
//! features and protocol major mismatches fail closed.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use mxcat_core::{BindSpec, CoreError, DeviceId, ExitStatus, Port, ServiceName, StunUri};
use mxcat_tcp::{
    TcpError, parse_allow_from, parse_bind_endpoint, parse_target_endpoint, validate_source_policy,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::local_signaling::{
    FEATURE_LOCAL_SIGNALING_V1, LocalConnectRequest, LocalListenRequest, LocalSignalingSpecWire,
    validate_local_discover_with_test_harness,
};
use crate::store::{SecretText, StoreError};
use crate::totp::{self, TotpBindingInfo, TotpProfileSummary};

pub use mxcat_protocol::MAX_IPC_FRAME_BYTES;
use mxcat_protocol::{MAX_HANDSHAKE_LIMIT_MS, MAX_HEARTBEAT_MS, MAX_LEASE_TIMEOUT_MS};

/// Current IPC protocol version. A daemon rejects other protocol values.
pub const IPC_PROTOCOL_VERSION: u16 = 1;
/// Four-byte big-endian frame length header.
pub const IPC_HEADER_BYTES: usize = 4;
/// Maximum request IDs remembered per connection for duplicate detection.
pub const MAX_SEEN_REQUEST_IDS: usize = 1024;
/// Maximum buffered events on a client while waiting for a response.
pub const MAX_PENDING_CLIENT_EVENTS: usize = 1024;
/// Maximum accepted discovery collection window in milliseconds.
pub const MAX_DISCOVERY_TIMEOUT_MS: u64 = 300_000;
/// Maximum concurrent pending discovery requests in the engine actor.
pub const MAX_PENDING_DISCOVERIES: usize = 16;
/// Bounded outbound connection event queue.
pub const CONNECTION_EVENT_BUFFER: usize = 64;
/// Mandatory capability for protected listener/connect jobs.
pub const FEATURE_FORWARDING_V1: &str = "forwarding.v1";
/// Mandatory capability indicating the `device-v1` authorization policy is enforced.
pub const FEATURE_AUTHZ_DEVICE_V1: &str = "authz.device-v1";
/// Mandatory capability for delegated enrollment approval operations.
pub const FEATURE_ENROLLMENT_V1: &str = "enrollment.v1";
/// Mandatory capability for job attach/detach subscriptions.
pub const FEATURE_ATTACH_V1: &str = "attach.v1";
/// Mandatory capability for interactive device-code login, polling and unlock.
pub const FEATURE_LOGIN_DEVICE_CODE_V1: &str = "login.device-code.v1";
/// Broad Matrix OAuth scope warning disclosed before login/trust authorization.
pub const SCOPE_WARNING: &str = mxcat_matrix::privacy::SCOPE_WARNING;
/// Mandatory capability for interactive SAS device verification commands.
pub const FEATURE_VERIFY_SAS_V1: &str = "verify.sas.v1";

/// Default features supported by the runtime daemon.
pub const DEFAULT_SUPPORTED_FEATURES: &[&str] = &[
    FEATURE_FORWARDING_V1,
    FEATURE_AUTHZ_DEVICE_V1,
    FEATURE_ENROLLMENT_V1,
    FEATURE_ATTACH_V1,
    FEATURE_LOGIN_DEVICE_CODE_V1,
    FEATURE_VERIFY_SAS_V1,
];

/// Validate a capability feature token.
pub fn validate_feature_id(feature: &str) -> bool {
    let bytes = feature.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validated request identifier.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct RequestId(String);

impl RequestId {
    /// Validate a request identifier (1-64 safe ASCII characters).
    pub fn new(value: &str) -> Result<Self, IpcError> {
        let bytes = value.as_bytes();
        if bytes.is_empty() || bytes.len() > 64 {
            return Err(IpcError::invalid_request(
                "request id must be 1 to 64 bytes",
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(IpcError::invalid_request(
                "request id contains an unsupported character",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// Generate a process-unique request identifier.
    pub fn generate() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let counter = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos() as u64)
            .unwrap_or(0);
        Self(format!(
            "req-{:x}-{:x}-{:x}",
            std::process::id(),
            nanos,
            counter
        ))
    }

    /// Borrow the identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RequestId").field(&self.0).finish()
    }
}

impl<'de> Deserialize<'de> for RequestId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::new(&value).map_err(serde::de::Error::custom)
    }
}

/// Protocol path encoding. UTF-8 paths use `text`. Non-UTF-8 paths are
/// explicitly represented with a lossy display text plus `raw_hex` bytes; the
/// daemon only uses the raw form where the operation permits a filesystem path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WirePath {
    /// Display or exact UTF-8 text.
    pub text: String,
    /// Explicit raw Unix bytes as lowercase hexadecimal when not UTF-8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
}

/// Maximum accepted wire path bytes.
pub const MAX_WIRE_PATH_BYTES: usize = 4096;

impl WirePath {
    /// Encode a platform path, explicitly preserving non-UTF-8 bytes.
    pub fn from_path(path: &Path) -> Result<Self, IpcError> {
        #[cfg(unix)]
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_WIRE_PATH_BYTES || bytes.contains(&0) {
            return Err(IpcError::invalid_request("invalid wire path"));
        }
        let text = path.to_string_lossy().into_owned();
        let raw_hex = if path.to_str().is_some() {
            None
        } else {
            Some(hex::encode(bytes))
        };
        Ok(Self { text, raw_hex })
    }

    /// Decode back into a platform path. Lossless UTF-8 and explicit raw
    /// bytes are accepted; invalid raw encodings are rejected.
    pub fn to_path_buf(&self) -> Result<PathBuf, IpcError> {
        if self.text.contains('\0') {
            return Err(IpcError::invalid_request("invalid wire path"));
        }
        if let Some(raw) = &self.raw_hex {
            // `text` is a lossy display string for raw byte paths: each
            // invalid input byte may expand to three UTF-8 bytes, so the
            // display bound is separate from the raw path byte bound.
            if self.text.len() > MAX_WIRE_PATH_BYTES * 3
                || raw.len() > MAX_WIRE_PATH_BYTES * 2
                || raw.len() % 2 != 0
            {
                return Err(IpcError::invalid_request("invalid wire path encoding"));
            }
            let bytes = hex::decode(raw)
                .map_err(|_| IpcError::invalid_request("invalid wire path encoding"))?;
            if bytes.is_empty() || bytes.len() > MAX_WIRE_PATH_BYTES || bytes.contains(&0) {
                return Err(IpcError::invalid_request("invalid wire path"));
            }
            #[cfg(unix)]
            {
                use std::ffi::OsString;
                use std::os::unix::ffi::OsStringExt;
                return Ok(PathBuf::from(OsString::from_vec(bytes)));
            }
            #[cfg(not(unix))]
            {
                return Err(IpcError::invalid_request(
                    "raw non-UTF-8 paths are unsupported on this platform",
                ));
            }
        }
        if self.text.len() > MAX_WIRE_PATH_BYTES {
            return Err(IpcError::invalid_request("invalid wire path"));
        }
        Ok(PathBuf::from(&self.text))
    }

    /// Whether this path requires explicit raw byte decoding.
    pub fn is_lossy_encoded(&self) -> bool {
        self.raw_hex.is_some()
    }
}

/// Listener capacity mode wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerModeWire {
    /// One client session at a time.
    Exclusive,
    /// Multiple concurrent client sessions.
    Multi,
}

/// TURN mode wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnModeWire {
    /// Disabled.
    Off,
    /// Authorized Matrix TURN.
    Matrix,
}

/// ICE transport family wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFamilyWire {
    /// Automatic.
    Auto,
    /// IPv4 only.
    Ipv4,
    /// IPv6 only.
    Ipv6,
}

/// ICE/network policy carried by job requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IcePolicyWire {
    /// Replacement STUN URI list; empty with `no_stun` false selects defaults.
    pub stun: Vec<String>,
    /// Disable standalone STUN.
    pub no_stun: bool,
    /// TURN mode.
    pub turn: TurnModeWire,
    /// Require a relay and forbid direct fallback.
    pub relay_only: bool,
    /// Transport family restriction.
    pub ip_family: IpFamilyWire,
    /// Explicit confirmation of the pre-gathering STUN/TURN disclosure.
    #[serde(default, skip_serializing_if = "is_false")]
    pub network_consent: bool,
}

impl Default for IcePolicyWire {
    fn default() -> Self {
        Self {
            stun: Vec::new(),
            no_stun: false,
            turn: TurnModeWire::Off,
            relay_only: false,
            ip_family: IpFamilyWire::Auto,
            network_consent: false,
        }
    }
}

/// Safe pre-gathering STUN/TURN disclosure returned to the local job owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkDisclosureInfo {
    /// Configured STUN URIs (scheme, host and explicit port).
    pub stun_hosts: Vec<String>,
    /// Configured TURN mode.
    pub turn_mode: TurnModeWire,
    /// Whether direct transport is forbidden.
    pub relay_only: bool,
    /// ICE transport family restriction.
    pub ip_family: IpFamilyWire,
    /// Whether an external STUN or TURN service will be contacted.
    pub contacts_external: bool,
    /// Network metadata observed or contacted during candidate gathering.
    pub observed_metadata: Vec<String>,
}

impl NetworkDisclosureInfo {
    /// Whether explicit confirmation is required before gathering candidates.
    #[must_use]
    pub const fn requires_confirmation(&self) -> bool {
        self.contacts_external
    }

    /// Render the disclosure shown to the local user before gathering.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out =
            String::from("STUN/TURN network disclosure before ICE candidate gathering:\n");
        if self.stun_hosts.is_empty() {
            out.push_str("- Configured STUN hosts: none (standalone STUN disabled)\n");
        } else {
            for host in &self.stun_hosts {
                out.push_str(&format!("- Configured STUN host: {host}\n"));
            }
        }
        match self.turn_mode {
            TurnModeWire::Off => {
                out.push_str("- Configured TURN hosts: none (turn off)\n");
            }
            TurnModeWire::Matrix => {
                if self.relay_only {
                    out.push_str(
                        "- Configured TURN hosts: homeserver-provided Matrix relay (relay-only; standalone STUN suppressed); actual relay URI(s) are fetched from the homeserver through authenticated GET /_matrix/client/v3/voip/turnServer and contacted after consent\n",
                    );
                } else {
                    out.push_str(
                        "- Configured TURN hosts: homeserver-provided Matrix relay; actual relay URI(s) are fetched from the homeserver through authenticated GET /_matrix/client/v3/voip/turnServer and contacted after consent\n",
                    );
                }
            }
        }
        out.push_str(&format!(
            "- ICE transport family: {}; relay-only: {}\n",
            match self.ip_family {
                IpFamilyWire::Auto => "automatic",
                IpFamilyWire::Ipv4 => "IPv4 only",
                IpFamilyWire::Ipv6 => "IPv6 only",
            },
            if self.relay_only { "yes" } else { "no" }
        ));
        out.push_str("Network metadata observed or contacted when gathering candidates:\n");
        for item in &self.observed_metadata {
            out.push_str(&format!("- {item}\n"));
        }
        if self.contacts_external {
            out.push_str(
                "Confirmation allows mxcat to contact these configured STUN/TURN services and gather ICE candidates; refusal starts no network gathering.\n",
            );
        } else {
            out.push_str(
                "No external STUN/TURN host is configured; only local host candidates are gathered and shared with the peer.\n",
            );
        }
        out
    }
}

impl IcePolicyWire {
    fn validate(&self) -> Result<(), IpcError> {
        if self.no_stun && !self.stun.is_empty() {
            return Err(IpcError::invalid_request(
                "no_stun conflicts with an explicit stun list",
            ));
        }
        if self.stun.len() > 16 {
            return Err(IpcError::invalid_request("too many stun entries"));
        }
        for uri in &self.stun {
            if uri.len() > 256 {
                return Err(IpcError::invalid_request("stun URI too long"));
            }
            StunUri::parse(uri).map_err(|_| IpcError::invalid_request("invalid stun URI"))?;
        }
        if self.relay_only && self.turn != TurnModeWire::Matrix {
            return Err(IpcError::invalid_request("relay_only requires turn matrix"));
        }
        if self.relay_only && !self.stun.is_empty() {
            return Err(IpcError::invalid_request(
                "relay_only rejects an explicit stun list",
            ));
        }
        Ok(())
    }
}

/// Wire listen job specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenRequest {
    /// Service name.
    pub name: String,
    /// Fixed target `HOST:PORT`.
    pub target: String,
    /// Exclusive or multi mode.
    pub mode: ListenerModeWire,
    /// Multi capacity; `None` uses the CLI default of four.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_clients: Option<u16>,
    /// Heartbeat interval in milliseconds.
    pub heartbeat_ms: u64,
    /// Lease timeout in milliseconds.
    pub timeout_ms: u64,
    /// Handshake deadline in milliseconds.
    pub handshake_timeout_ms: u64,
    /// ICE/network policy.
    pub ice: IcePolicyWire,
}

impl ListenRequest {
    /// Validate service name, target, timings and mode.
    pub fn validate(&self) -> Result<(), IpcError> {
        ServiceName::new(&self.name)
            .map_err(|_| IpcError::invalid_request("invalid service name"))?;
        if self.target.is_empty() || self.target.len() > 1024 {
            return Err(IpcError::invalid_request("invalid target endpoint"));
        }
        parse_target_endpoint(&self.target).map_err(|err| IpcError::from_tcp(&err))?;
        match self.mode {
            ListenerModeWire::Exclusive => {
                if self.max_clients.is_some_and(|limit| limit != 1) {
                    return Err(IpcError::invalid_request(
                        "max_clients is invalid in exclusive mode",
                    ));
                }
            }
            ListenerModeWire::Multi => {
                if let Some(limit) = self.max_clients
                    && !(1..=16).contains(&limit)
                {
                    return Err(IpcError::invalid_request("max_clients out of range"));
                }
            }
        }
        if self.heartbeat_ms == 0 || self.timeout_ms == 0 || self.handshake_timeout_ms == 0 {
            return Err(IpcError::invalid_request("durations must be positive"));
        }
        if self
            .heartbeat_ms
            .checked_mul(3)
            .is_none_or(|min| self.timeout_ms < min)
        {
            return Err(IpcError::invalid_request(
                "timeout must be at least three heartbeat intervals",
            ));
        }
        if self.heartbeat_ms > MAX_HEARTBEAT_MS {
            return Err(IpcError::invalid_request(
                "heartbeat interval exceeds the protocol maximum",
            ));
        }
        if self.timeout_ms > MAX_LEASE_TIMEOUT_MS {
            return Err(IpcError::invalid_request(
                "lease timeout exceeds the protocol maximum",
            ));
        }
        if self.handshake_timeout_ms > MAX_HANDSHAKE_LIMIT_MS {
            return Err(IpcError::invalid_request(
                "handshake timeout exceeds the protocol maximum",
            ));
        }
        self.ice.validate()?;
        Ok(())
    }
}

/// Wire connect job specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectRequest {
    /// Service name.
    pub name: String,
    /// Optional literal bind `IP:PORT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /// Optional interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Optional port-only selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Repeatable source restrictions.
    pub allow_from: Vec<String>,
    /// Optional remote device pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Busy wait budget in milliseconds (zero allowed).
    pub wait_ms: u64,
    /// Discovery timeout in milliseconds.
    pub discovery_timeout_ms: u64,
    /// ICE/network policy.
    pub ice: IcePolicyWire,
}

impl ConnectRequest {
    /// Validate service name, bind selectors, source restrictions and timings.
    pub fn validate(&self) -> Result<(), IpcError> {
        ServiceName::new(&self.name)
            .map_err(|_| IpcError::invalid_request("invalid service name"))?;
        if self.bind.is_some() && (self.interface.is_some() || self.port.is_some()) {
            return Err(IpcError::invalid_request(
                "bind cannot be combined with interface or port",
            ));
        }
        let port = match self.port {
            Some(port) => {
                Some(Port::new(port).map_err(|_| IpcError::invalid_request("invalid port"))?)
            }
            None => None,
        };
        if let Some(interface) = &self.interface
            && (interface.is_empty() || interface.len() > 64)
        {
            return Err(IpcError::invalid_request("invalid interface name"));
        }
        if self.allow_from.len() > 32 {
            return Err(IpcError::invalid_request("too many allow_from entries"));
        }
        let bind_spec = if let Some(bind) = &self.bind {
            if bind.len() > 1024 {
                return Err(IpcError::invalid_request("bind too long"));
            }
            parse_bind_endpoint(bind).map_err(|err| IpcError::from_tcp(&err))?
        } else if let Some(interface) = &self.interface {
            BindSpec::interface(interface, port).map_err(|error| {
                IpcError::from_tcp(&TcpError::InvalidEndpoint(format!(
                    "invalid interface name: {}",
                    error.detail().unwrap_or("rejected")
                )))
            })?
        } else {
            BindSpec::loopback(port)
        };
        let sources = parse_allow_from(self.allow_from.iter().map(String::as_str))
            .map_err(|err| IpcError::from_tcp(&err))?;
        validate_source_policy(&bind_spec, &sources).map_err(|err| IpcError::from_tcp(&err))?;
        if let Some(device) = &self.device {
            DeviceId::new(device).map_err(|_| IpcError::invalid_request("invalid device id"))?;
        }
        if self.discovery_timeout_ms == 0 {
            return Err(IpcError::invalid_request(
                "discovery timeout must be positive",
            ));
        }
        if self.discovery_timeout_ms > MAX_DISCOVERY_TIMEOUT_MS {
            return Err(IpcError::invalid_request(format!(
                "discovery timeout must be at most {MAX_DISCOVERY_TIMEOUT_MS} ms"
            )));
        }
        self.ice.validate()?;
        Ok(())
    }
}

/// Stop selector wire value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "selector", rename_all = "snake_case", deny_unknown_fields)]
pub enum StopSelectorWire {
    /// Select a unique local job by service name.
    Name {
        /// Service name.
        name: String,
    },
    /// Select an exact local job ID.
    Job {
        /// Job ID.
        job: String,
    },
}

/// Typed IPC request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpcRequest {
    /// Liveness and capability probe.
    Ping,
    /// Start Matrix login/device approval.
    Login {
        /// Full Matrix identifier.
        user: String,
        /// Optional HTTPS homeserver URL.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        homeserver: Option<String>,
        /// Optional profile store passphrase; transported only in the private
        /// non-JSON client request frame, never in JSON.
        #[serde(skip)]
        passphrase: Option<SecretText>,
        /// Request strict server-enforced isolation; refuse a general broad-scope token.
        #[serde(default, skip_serializing_if = "is_false")]
        strict_isolation: bool,
        /// Optional Matrix device display name applied after login confirms the
        /// new device. Older frames that omit it use the profile default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_name: Option<String>,
    },
    /// Poll one pending device-code login flow.
    LoginPoll {
        /// Opaque login flow id from `LoginStarted`.
        login_id: String,
    },
    /// Cancel one pending device-code login flow.
    LoginCancel {
        /// Opaque login flow id from `LoginStarted`.
        login_id: String,
    },
    /// Unlock a locked profile store and restore the stored session.
    Unlock {
        /// Profile store passphrase; transported only in the private non-JSON
        /// client request frame, never in JSON.
        #[serde(skip)]
        passphrase: SecretText,
    },
    /// List own devices and approval state.
    Devices,
    /// Approve a verified remote device.
    Trust {
        /// Remote device ID.
        device: String,
    },
    /// Revoke local device approval and close active sessions.
    Revoke {
        /// Remote device ID.
        device: String,
    },
    /// Start Matrix SAS verification with an existing same-account device.
    Verify {
        /// Target Matrix device ID.
        device: String,
    },
    /// Poll one active SAS verification flow.
    VerifyPoll {
        /// Target Matrix device ID.
        device: String,
        /// Include SAS symbols in the result for local terminal display.
        #[serde(default, skip_serializing_if = "is_false")]
        include_symbols: bool,
    },
    /// Submit the explicit local SAS confirmation or mismatch decision.
    VerifyRespond {
        /// Target Matrix device ID.
        device: String,
        /// True confirms matching symbols; false reports a mismatch/cancel.
        confirm: bool,
    },
    /// Cancel one active SAS verification flow.
    VerifyCancel {
        /// Target Matrix device ID.
        device: String,
    },
    /// Discover available services.
    Discover {
        /// Optional service filter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// Optional discovery timeout in milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        discovery_timeout_ms: Option<u64>,
    },
    /// Register a persistent listener job.
    Listen {
        /// Listener specification.
        job: ListenRequest,
    },
    /// Register a foreground connector job.
    Connect {
        /// Connector specification.
        job: ConnectRequest,
    },
    /// Discover one exact service through explicit local signaling.
    LocalDiscover {
        /// Exact service name.
        name: String,
        /// Explicit direct or mDNS signaling specification.
        signaling: LocalSignalingSpecWire,
    },
    /// Register a persistent explicit local listener job.
    LocalListen {
        /// Local listener specification.
        job: LocalListenRequest,
    },
    /// Register a foreground explicit local connector job.
    LocalConnect {
        /// Local connector specification.
        job: LocalConnectRequest,
    },
    /// Show job status.
    Status {
        /// Optional exact job filter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        job: Option<String>,
    },
    /// Stop exactly one job by name or job ID.
    Stop {
        /// Selector.
        selector: StopSelectorWire,
    },
    /// Query daemon metadata and capabilities.
    Daemon,
    /// Cancel profile jobs, attempt server logout and erase credentials.
    Logout,
    /// Offline daemon/store/permission checks.
    Doctor {
        /// Explicit network probe opt-in.
        network: bool,
        /// Optional client config path for diagnostics.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config_path: Option<WirePath>,
    },
    /// Generate shell completions (resolved offline by the CLI; rejected here).
    Completions {
        /// Shell name.
        shell: String,
    },
    /// Add a delegated approver.
    ApproverAdd {
        /// Approver device ID.
        device: String,
    },
    /// List delegated approvers.
    ApproverList,
    /// Remove a delegated approver.
    ApproverRemove {
        /// Approver device ID.
        device: String,
    },
    /// Request access from an approver.
    RequestAccess {
        /// Approver device ID.
        device: String,
    },
    /// List pending approval requests.
    Approvals,
    /// Approve a pending request.
    Approve {
        /// Request ID.
        request: String,
    },
    /// Deny a pending request.
    Deny {
        /// Request ID.
        request: String,
    },
    /// Start a listener job that explicitly selects TOTP (`--2fa`).
    ListenTotp {
        /// Listener specification.
        job: ListenRequest,
        /// Requested factor/profile name; `None` preserves sticky resolution.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        factor: Option<String>,
    },
    /// Start a connector job with explicit `--2fa-stdin` policy.
    ConnectTotp {
        /// Connector specification.
        job: ConnectRequest,
        /// Whether the client reads one code from stdin after a challenge.
        #[serde(default, skip_serializing_if = "is_false")]
        stdin: bool,
    },
    /// Begin enrollment of a fresh listener TOTP profile.
    TotpInit {
        /// Profile/factor name.
        name: String,
        /// Optional authenticator issuer label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issuer: Option<String>,
        /// Optional authenticator account label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
    /// Fetch the pending enrollment QR over a nonce-scoped private response.
    TotpEnrollmentQr {
        /// Opaque enrollment flow identifier.
        enrollment_id: String,
        /// Single-flow nonce from `TotpInit`.
        nonce: String,
    },
    /// Cancel a pending TOTP enrollment or rotation.
    TotpInitCancel {
        /// Opaque enrollment flow identifier.
        enrollment_id: String,
        /// Single-flow nonce.
        nonce: String,
    },
    /// Confirm a pending TOTP enrollment with one current code.
    TotpInitConfirm {
        /// Opaque enrollment flow identifier.
        enrollment_id: String,
        /// Single-flow nonce.
        nonce: String,
        /// Six-digit code from the trusted terminal input path; private frame only.
        #[serde(skip)]
        code: SecretText,
    },
    /// List local TOTP profiles, bindings and vault state.
    TotpList,
    /// Perform a local verification test under replay and rate controls.
    TotpVerify {
        /// Profile/factor name.
        name: String,
        /// Six-digit code; private frame only.
        #[serde(skip)]
        code: SecretText,
    },
    /// Stage a rotation or explicit local loss-of-authenticator recovery.
    TotpRotateBegin {
        /// Profile/factor name.
        name: String,
        /// Optional authenticator issuer label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issuer: Option<String>,
        /// Optional authenticator account label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        /// Current authenticator code required for normal rotation; private frame only.
        #[serde(skip)]
        current_code: Option<SecretText>,
        /// Whether this is explicit local recovery requiring reauthentication.
        #[serde(default, skip_serializing_if = "is_false")]
        recovery: bool,
        /// Explicit acknowledgement of the loss-of-authenticator recovery warning.
        #[serde(default, skip_serializing_if = "is_false")]
        confirm_recovery: bool,
        /// Vault passphrase reauthentication for local administration; private frame only.
        #[serde(skip)]
        reauth: Option<SecretText>,
    },
    /// Confirm a staged rotation with a code from the new credential.
    TotpRotateConfirm {
        /// Opaque enrollment flow identifier.
        enrollment_id: String,
        /// Single-flow nonce.
        nonce: String,
        /// Six-digit code from the new credential; private frame only.
        #[serde(skip)]
        code: SecretText,
    },
    /// Remove an unbound profile with a current code and confirmation.
    TotpRemove {
        /// Profile/factor name.
        name: String,
        /// Current six-digit code; private frame only.
        #[serde(skip)]
        code: SecretText,
        /// Explicit local confirmation.
        confirmed: bool,
    },
    /// Explicitly bind a service to a factor on a stopped service.
    TotpBind {
        /// Service name.
        service: String,
        /// Factor/profile name.
        factor: String,
        /// Optional vault passphrase reauthentication for local administration;
        /// private frame only.
        #[serde(skip)]
        reauth: Option<SecretText>,
    },
    /// Explicitly unbind a service policy on a stopped service.
    TotpUnbind {
        /// Service name.
        service: String,
        /// Optional vault passphrase reauthentication for local administration;
        /// private frame only.
        #[serde(skip)]
        reauth: Option<SecretText>,
        /// Explicit local confirmation.
        confirmed: bool,
    },
    /// Submit one connector TOTP code for the current nonce-scoped prompt.
    TotpRespond {
        /// Connector job ID.
        job: String,
        /// Single prompt nonce from the `totp_challenge` event.
        nonce: String,
        /// Six-digit code from TTY or explicit stdin; private frame only.
        #[serde(skip)]
        code: SecretText,
    },
    /// Cancel all profile jobs and drop unlocked vault keys.
    Lock,
    /// Acknowledge a pre-start LAN-sharing warning for a connector job.
    LanWarningAck {
        /// Connector job ID.
        job: String,
    },
    /// Attach the current connection to a job event stream.
    Attach {
        /// Job ID.
        job: String,
    },
    /// Detach the current connection from a job event stream.
    Detach {
        /// Job ID.
        job: String,
    },
}

impl IpcRequest {
    /// Whether this request carries a secret (passphrase, TOTP code or
    /// reauthentication value) and therefore must travel only in the private
    /// non-JSON client request frame.
    pub fn requires_private_transport(&self) -> bool {
        matches!(
            self,
            Self::Login { .. }
                | Self::Unlock { .. }
                | Self::TotpInitConfirm { .. }
                | Self::TotpVerify { .. }
                | Self::TotpRotateBegin { .. }
                | Self::TotpRotateConfirm { .. }
                | Self::TotpRemove { .. }
                | Self::TotpBind { .. }
                | Self::TotpUnbind { .. }
                | Self::TotpRespond { .. }
        )
    }

    /// Capability features the sender must list for this request to execute.
    pub fn mandatory_features(&self) -> Vec<String> {
        match self {
            Self::Listen { .. } | Self::Connect { .. } => vec![
                FEATURE_FORWARDING_V1.to_owned(),
                FEATURE_AUTHZ_DEVICE_V1.to_owned(),
            ],
            Self::LocalListen { .. } | Self::LocalConnect { .. } => vec![
                FEATURE_FORWARDING_V1.to_owned(),
                FEATURE_LOCAL_SIGNALING_V1.to_owned(),
            ],
            Self::LocalDiscover { .. } => vec![FEATURE_LOCAL_SIGNALING_V1.to_owned()],
            Self::ApproverAdd { .. }
            | Self::ApproverList
            | Self::ApproverRemove { .. }
            | Self::RequestAccess { .. }
            | Self::Approvals
            | Self::Approve { .. }
            | Self::Deny { .. } => vec![FEATURE_ENROLLMENT_V1.to_owned()],
            Self::Attach { .. } | Self::Detach { .. } | Self::LanWarningAck { .. } => {
                vec![FEATURE_ATTACH_V1.to_owned()]
            }
            Self::Login { .. }
            | Self::LoginPoll { .. }
            | Self::LoginCancel { .. }
            | Self::Unlock { .. } => vec![FEATURE_LOGIN_DEVICE_CODE_V1.to_owned()],
            Self::Verify { .. }
            | Self::VerifyPoll { .. }
            | Self::VerifyRespond { .. }
            | Self::VerifyCancel { .. } => vec![FEATURE_VERIFY_SAS_V1.to_owned()],
            Self::ListenTotp { .. } | Self::ConnectTotp { .. } => vec![
                FEATURE_FORWARDING_V1.to_owned(),
                FEATURE_AUTHZ_DEVICE_V1.to_owned(),
                totp::FEATURE_AUTHZ_TOTP_V1.to_owned(),
            ],
            Self::TotpInit { .. }
            | Self::TotpEnrollmentQr { .. }
            | Self::TotpInitCancel { .. }
            | Self::TotpInitConfirm { .. }
            | Self::TotpList
            | Self::TotpVerify { .. }
            | Self::TotpRotateBegin { .. }
            | Self::TotpRotateConfirm { .. }
            | Self::TotpRemove { .. }
            | Self::TotpBind { .. }
            | Self::TotpUnbind { .. }
            | Self::TotpRespond { .. } => vec![totp::FEATURE_AUTHZ_TOTP_V1.to_owned()],
            _ => Vec::new(),
        }
    }

    /// Validate fields before engine dispatch with the production policy.
    pub fn validate(&self) -> Result<(), IpcError> {
        self.validate_with_local_test_harness(false)
    }

    /// Validate fields with the daemon's internal local test-harness policy.
    pub(crate) fn validate_with_local_test_harness(
        &self,
        local_test_harness: bool,
    ) -> Result<(), IpcError> {
        match self {
            Self::Login {
                user,
                homeserver,
                passphrase,
                strict_isolation: _,
                device_name,
            } => {
                validate_short_text(user, 255, "user")?;
                if let Some(server) = homeserver {
                    validate_short_text(server, 512, "homeserver")?;
                }
                if let Some(passphrase) = passphrase
                    && (passphrase.is_empty() || passphrase.expose().len() > 1024)
                {
                    return Err(IpcError::invalid_request("invalid passphrase"));
                }
                if let Some(device_name) = device_name {
                    mxcat_matrix::identity::DeviceDisplayName::parse(device_name)
                        .map_err(|_| IpcError::invalid_request("invalid device name"))?;
                }
            }
            Self::LoginPoll { login_id } | Self::LoginCancel { login_id } => {
                validate_login_id(login_id)?;
            }
            Self::Unlock { passphrase } => {
                if passphrase.is_empty() || passphrase.expose().len() > 1024 {
                    return Err(IpcError::invalid_request("invalid passphrase"));
                }
            }
            Self::Trust { device }
            | Self::Revoke { device }
            | Self::Verify { device }
            | Self::VerifyPoll { device, .. }
            | Self::VerifyRespond { device, .. }
            | Self::VerifyCancel { device }
            | Self::ApproverAdd { device }
            | Self::ApproverRemove { device }
            | Self::RequestAccess { device } => {
                validate_device(device)?;
            }
            Self::Discover {
                name,
                discovery_timeout_ms,
            } => {
                if let Some(name) = name {
                    ServiceName::new(name)
                        .map_err(|_| IpcError::invalid_request("invalid service name"))?;
                }
                if let Some(value) = discovery_timeout_ms
                    && (*value == 0 || *value > MAX_DISCOVERY_TIMEOUT_MS)
                {
                    return Err(IpcError::invalid_request(format!(
                        "discovery timeout must be between 1 and {MAX_DISCOVERY_TIMEOUT_MS} ms"
                    )));
                }
            }
            Self::Listen { job } => job.validate()?,
            Self::Connect { job } => job.validate()?,
            Self::LocalDiscover { name, signaling } => {
                validate_local_discover_with_test_harness(name, signaling, local_test_harness)?;
            }
            Self::LocalListen { job } => {
                job.validate_with_test_harness(local_test_harness)?;
            }
            Self::LocalConnect { job } => {
                job.validate_with_test_harness(local_test_harness)?;
            }
            Self::Status { job } => {
                if let Some(job) = job {
                    validate_job_id(job)?;
                }
            }
            Self::Stop { selector } => match selector {
                StopSelectorWire::Name { name } => {
                    ServiceName::new(name)
                        .map_err(|_| IpcError::invalid_request("invalid service name"))?;
                }
                StopSelectorWire::Job { job } => validate_job_id(job)?,
            },
            Self::Doctor { config_path, .. } => {
                if let Some(path) = config_path {
                    let decoded = path.to_path_buf()?;
                    if !decoded.is_absolute() {
                        return Err(IpcError::invalid_request(
                            "doctor config_path must be absolute",
                        ));
                    }
                }
            }
            Self::Completions { shell } => {
                validate_short_text(shell, 32, "shell")?;
            }
            Self::Approve { request } | Self::Deny { request } => {
                validate_short_text(request, 128, "request id")?;
            }
            Self::Attach { job } | Self::Detach { job } | Self::LanWarningAck { job } => {
                validate_job_id(job)?
            }
            Self::ListenTotp { job, factor } => {
                job.validate()?;
                if let Some(factor) = factor {
                    totp::validate_factor_name(factor)
                        .map_err(|_| IpcError::invalid_request("invalid TOTP factor name"))?;
                }
            }
            Self::ConnectTotp { job, .. } => job.validate()?,
            Self::TotpInit {
                name,
                issuer,
                account,
            } => {
                totp::validate_factor_name(name)
                    .map_err(|_| IpcError::invalid_request("invalid TOTP factor name"))?;
                if let Some(issuer) = issuer {
                    totp::validate_label(issuer, 128)
                        .map_err(|_| IpcError::invalid_request("invalid TOTP issuer"))?;
                }
                if let Some(account) = account {
                    totp::validate_label(account, 256)
                        .map_err(|_| IpcError::invalid_request("invalid TOTP account label"))?;
                }
            }
            Self::TotpEnrollmentQr {
                enrollment_id,
                nonce,
            }
            | Self::TotpInitCancel {
                enrollment_id,
                nonce,
            } => {
                totp::validate_hex_id(enrollment_id)
                    .map_err(|_| IpcError::invalid_request("invalid enrollment id"))?;
                totp::validate_hex_id(nonce)
                    .map_err(|_| IpcError::invalid_request("invalid enrollment nonce"))?;
            }
            Self::TotpInitConfirm {
                enrollment_id,
                nonce,
                code,
            }
            | Self::TotpRotateConfirm {
                enrollment_id,
                nonce,
                code,
            } => {
                totp::validate_hex_id(enrollment_id)
                    .map_err(|_| IpcError::invalid_request("invalid enrollment id"))?;
                totp::validate_hex_id(nonce)
                    .map_err(|_| IpcError::invalid_request("invalid enrollment nonce"))?;
                totp::validate_code_secret(code)
                    .map_err(|_| IpcError::invalid_request("invalid TOTP code"))?;
            }
            Self::TotpVerify { name, code } => {
                totp::validate_factor_name(name)
                    .map_err(|_| IpcError::invalid_request("invalid TOTP factor name"))?;
                totp::validate_code_secret(code)
                    .map_err(|_| IpcError::invalid_request("invalid TOTP code"))?;
            }
            Self::TotpRotateBegin {
                name,
                issuer,
                account,
                current_code,
                recovery,
                confirm_recovery,
                reauth,
            } => {
                totp::validate_factor_name(name)
                    .map_err(|_| IpcError::invalid_request("invalid TOTP factor name"))?;
                if let Some(issuer) = issuer {
                    totp::validate_label(issuer, 128)
                        .map_err(|_| IpcError::invalid_request("invalid TOTP issuer"))?;
                }
                if let Some(account) = account {
                    totp::validate_label(account, 256)
                        .map_err(|_| IpcError::invalid_request("invalid TOTP account label"))?;
                }
                if *recovery {
                    if current_code.is_some() || !*confirm_recovery {
                        return Err(IpcError::invalid_request(
                            "recovery requires explicit confirmation and no current code",
                        ));
                    }
                } else {
                    if *confirm_recovery {
                        return Err(IpcError::invalid_request(
                            "confirm_recovery is only valid for explicit recovery",
                        ));
                    }
                    let Some(current_code) = current_code else {
                        return Err(IpcError::invalid_request(
                            "normal rotation requires the current authenticator code",
                        ));
                    };
                    totp::validate_code_secret(current_code)
                        .map_err(|_| IpcError::invalid_request("invalid current TOTP code"))?;
                }
                if let Some(reauth) = reauth {
                    totp::validate_passphrase(reauth)
                        .map_err(|_| IpcError::invalid_request("invalid passphrase"))?;
                }
            }
            Self::TotpRemove {
                name,
                code,
                confirmed: _,
            } => {
                totp::validate_factor_name(name)
                    .map_err(|_| IpcError::invalid_request("invalid TOTP factor name"))?;
                totp::validate_code_secret(code)
                    .map_err(|_| IpcError::invalid_request("invalid TOTP code"))?;
            }
            Self::TotpBind {
                service,
                factor,
                reauth,
            } => {
                totp::validate_service_name(service)
                    .map_err(|_| IpcError::invalid_request("invalid service name"))?;
                totp::validate_factor_name(factor)
                    .map_err(|_| IpcError::invalid_request("invalid TOTP factor name"))?;
                if let Some(reauth) = reauth {
                    totp::validate_passphrase(reauth)
                        .map_err(|_| IpcError::invalid_request("invalid passphrase"))?;
                }
            }
            Self::TotpUnbind {
                service,
                reauth,
                confirmed: _,
            } => {
                totp::validate_service_name(service)
                    .map_err(|_| IpcError::invalid_request("invalid service name"))?;
                if let Some(reauth) = reauth {
                    totp::validate_passphrase(reauth)
                        .map_err(|_| IpcError::invalid_request("invalid passphrase"))?;
                }
            }
            Self::TotpRespond { job, nonce, code } => {
                validate_job_id(job)?;
                totp::validate_hex_id(nonce)
                    .map_err(|_| IpcError::invalid_request("invalid prompt nonce"))?;
                totp::validate_code_secret(code)
                    .map_err(|_| IpcError::invalid_request("invalid TOTP code"))?;
            }
            Self::Ping
            | Self::Devices
            | Self::Daemon
            | Self::Logout
            | Self::Lock
            | Self::TotpList
            | Self::ApproverList
            | Self::Approvals => {}
        }
        Ok(())
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn validate_short_text(value: &str, max: usize, what: &'static str) -> Result<(), IpcError> {
    if value.is_empty() || value.len() > max || value.chars().any(|c| c.is_control()) {
        return Err(IpcError::invalid_request(format!("invalid {what}")));
    }
    Ok(())
}

fn validate_device(device: &str) -> Result<(), IpcError> {
    DeviceId::new(device).map_err(|_| IpcError::invalid_request("invalid device id"))?;
    Ok(())
}

fn validate_job_id(job: &str) -> Result<(), IpcError> {
    mxcat_core::JobId::new(job).map_err(|_| IpcError::invalid_request("invalid job id"))?;
    Ok(())
}

fn validate_login_id(login_id: &str) -> Result<(), IpcError> {
    let bytes = login_id.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 128
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(IpcError::invalid_request("invalid login id"));
    }
    Ok(())
}

/// Magic prefix identifying a non-JSON private client request frame body.
pub const PRIVATE_REQUEST_MAGIC: &[u8; 8] = b"MXCATCV1";
const PRIVATE_REQUEST_KIND_SECRET: u8 = 1;

/// Non-JSON private client request carrying passphrases and TOTP codes.
///
/// The encoded body uses the normal 4-byte length prefix and this crate's
/// binary layout. Secret bytes never pass through JSON, `Serialize` output,
/// logs or `Debug`. The request ID binds the frame to one IPC call on this
/// connection; nonce/job metadata is retained in the request and validated by
/// the runtime against the owning connection and pending flow.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateRequestFrame {
    request_id: RequestId,
    request: IpcRequest,
}

impl fmt::Debug for PrivateRequestFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateRequestFrame")
            .field("request_id", &self.request_id)
            .field("request", &self.request)
            .finish()
    }
}

impl PrivateRequestFrame {
    /// Build a private request frame bound to one request ID.
    ///
    /// # Errors
    ///
    /// Rejects requests that do not require private secret transport.
    pub fn new(request_id: RequestId, request: IpcRequest) -> Result<Self, IpcError> {
        if !request.requires_private_transport() {
            return Err(IpcError::invalid_request(
                "request does not require the private client frame",
            ));
        }
        Ok(Self {
            request_id,
            request,
        })
    }

    /// Request ID bound to this frame.
    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// Secret-bearing request carried by this frame.
    pub fn request(&self) -> &IpcRequest {
        &self.request
    }

    /// Consume the frame into its parts.
    pub fn into_parts(self) -> (RequestId, IpcRequest) {
        (self.request_id, self.request)
    }

    fn encoded_body_len(&self) -> Result<usize, IpcError> {
        let request_id = self.request_id.as_str().as_bytes();
        u16::try_from(request_id.len())
            .map_err(|_| IpcError::invalid_request("private frame request id too long"))?;
        let mut len = PRIVATE_REQUEST_MAGIC
            .len()
            .checked_add(2 + 1 + 2 + request_id.len() + 1)
            .ok_or_else(|| IpcError::oversized("private client request frame exceeds IPC limit"))?;
        let mut add = |size: usize| -> Result<(), IpcError> {
            len = len.checked_add(size).ok_or_else(|| {
                IpcError::oversized("private client request frame exceeds IPC limit")
            })?;
            Ok(())
        };
        match &self.request {
            IpcRequest::Login {
                user,
                homeserver,
                passphrase,
                strict_isolation: _,
                device_name,
            } => {
                add(encoded_str_len(user, 512)?)?;
                add(encoded_opt_str_len(homeserver.as_deref(), 1024)?)?;
                add(encoded_opt_secret_len(passphrase.as_ref(), 1024)?)?;
                add(1)?;
                if let Some(device_name) = device_name {
                    add(encoded_opt_str_len(Some(device_name.as_str()), 400)?)?;
                }
            }
            IpcRequest::Unlock { passphrase } => {
                add(encoded_secret_len(passphrase, 1024)?)?;
            }
            IpcRequest::TotpInitConfirm {
                enrollment_id,
                nonce,
                code,
            } => {
                add(encoded_str_len(enrollment_id, 64)?)?;
                add(encoded_str_len(nonce, 64)?)?;
                add(encoded_secret_len(code, 16)?)?;
            }
            IpcRequest::TotpVerify { name, code } => {
                add(encoded_str_len(name, 256)?)?;
                add(encoded_secret_len(code, 16)?)?;
            }
            IpcRequest::TotpRotateBegin {
                name,
                issuer,
                account,
                current_code,
                recovery: _,
                confirm_recovery: _,
                reauth,
            } => {
                add(encoded_str_len(name, 256)?)?;
                add(encoded_opt_str_len(issuer.as_deref(), 256)?)?;
                add(encoded_opt_str_len(account.as_deref(), 512)?)?;
                add(encoded_opt_secret_len(current_code.as_ref(), 16)?)?;
                add(2)?;
                add(encoded_opt_secret_len(reauth.as_ref(), 1024)?)?;
            }
            IpcRequest::TotpRotateConfirm {
                enrollment_id,
                nonce,
                code,
            } => {
                add(encoded_str_len(enrollment_id, 64)?)?;
                add(encoded_str_len(nonce, 64)?)?;
                add(encoded_secret_len(code, 16)?)?;
            }
            IpcRequest::TotpRemove {
                name,
                code,
                confirmed: _,
            } => {
                add(encoded_str_len(name, 256)?)?;
                add(encoded_secret_len(code, 16)?)?;
                add(1)?;
            }
            IpcRequest::TotpBind {
                service,
                factor,
                reauth,
            } => {
                add(encoded_str_len(service, 256)?)?;
                add(encoded_str_len(factor, 256)?)?;
                add(encoded_opt_secret_len(reauth.as_ref(), 1024)?)?;
            }
            IpcRequest::TotpUnbind {
                service,
                reauth,
                confirmed: _,
            } => {
                add(encoded_str_len(service, 256)?)?;
                add(encoded_opt_secret_len(reauth.as_ref(), 1024)?)?;
                add(1)?;
            }
            IpcRequest::TotpRespond { job, nonce, code } => {
                add(encoded_str_len(job, 256)?)?;
                add(encoded_str_len(nonce, 64)?)?;
                add(encoded_secret_len(code, 16)?)?;
            }
            _ => {
                return Err(IpcError::invalid_request(
                    "request does not require the private client frame",
                ));
            }
        }
        Ok(len)
    }

    /// Encode the binary body with zeroizing storage.
    pub fn encode_body(&self) -> Result<Zeroizing<Vec<u8>>, IpcError> {
        let total = self.encoded_body_len()?;
        if total > MAX_IPC_FRAME_BYTES {
            return Err(IpcError::oversized(
                "private client request frame exceeds IPC limit",
            ));
        }
        let request_id = self.request_id.as_str().as_bytes();
        let request_len = u16::try_from(request_id.len())
            .map_err(|_| IpcError::invalid_request("private frame request id too long"))?;
        let mut body = Zeroizing::new(Vec::with_capacity(total));
        body.extend_from_slice(PRIVATE_REQUEST_MAGIC);
        body.extend_from_slice(&IPC_PROTOCOL_VERSION.to_be_bytes());
        body.push(PRIVATE_REQUEST_KIND_SECRET);
        body.extend_from_slice(&request_len.to_be_bytes());
        body.extend_from_slice(request_id);
        match &self.request {
            IpcRequest::Login {
                user,
                homeserver,
                passphrase,
                strict_isolation,
                device_name,
            } => {
                body.push(1);
                put_str(&mut body, user, 512)?;
                put_opt_str(&mut body, homeserver.as_deref(), 1024)?;
                put_opt_secret(&mut body, passphrase.as_ref(), 1024)?;
                body.push(u8::from(*strict_isolation));
                if let Some(device_name) = device_name {
                    put_opt_str(&mut body, Some(device_name.as_str()), 400)?;
                }
            }
            IpcRequest::Unlock { passphrase } => {
                body.push(2);
                put_secret(&mut body, passphrase, 1024)?;
            }
            IpcRequest::TotpInitConfirm {
                enrollment_id,
                nonce,
                code,
            } => {
                body.push(3);
                put_str(&mut body, enrollment_id, 64)?;
                put_str(&mut body, nonce, 64)?;
                put_secret(&mut body, code, 16)?;
            }
            IpcRequest::TotpVerify { name, code } => {
                body.push(4);
                put_str(&mut body, name, 256)?;
                put_secret(&mut body, code, 16)?;
            }
            IpcRequest::TotpRotateBegin {
                name,
                issuer,
                account,
                current_code,
                recovery,
                confirm_recovery,
                reauth,
            } => {
                body.push(5);
                put_str(&mut body, name, 256)?;
                put_opt_str(&mut body, issuer.as_deref(), 256)?;
                put_opt_str(&mut body, account.as_deref(), 512)?;
                put_opt_secret(&mut body, current_code.as_ref(), 16)?;
                body.push(u8::from(*recovery));
                body.push(u8::from(*confirm_recovery));
                put_opt_secret(&mut body, reauth.as_ref(), 1024)?;
            }
            IpcRequest::TotpRotateConfirm {
                enrollment_id,
                nonce,
                code,
            } => {
                body.push(6);
                put_str(&mut body, enrollment_id, 64)?;
                put_str(&mut body, nonce, 64)?;
                put_secret(&mut body, code, 16)?;
            }
            IpcRequest::TotpRemove {
                name,
                code,
                confirmed,
            } => {
                body.push(7);
                put_str(&mut body, name, 256)?;
                put_secret(&mut body, code, 16)?;
                body.push(u8::from(*confirmed));
            }
            IpcRequest::TotpBind {
                service,
                factor,
                reauth,
            } => {
                body.push(8);
                put_str(&mut body, service, 256)?;
                put_str(&mut body, factor, 256)?;
                put_opt_secret(&mut body, reauth.as_ref(), 1024)?;
            }
            IpcRequest::TotpUnbind {
                service,
                reauth,
                confirmed,
            } => {
                body.push(9);
                put_str(&mut body, service, 256)?;
                put_opt_secret(&mut body, reauth.as_ref(), 1024)?;
                body.push(u8::from(*confirmed));
            }
            IpcRequest::TotpRespond { job, nonce, code } => {
                body.push(10);
                put_str(&mut body, job, 256)?;
                put_str(&mut body, nonce, 64)?;
                put_secret(&mut body, code, 16)?;
            }
            _ => {
                return Err(IpcError::invalid_request(
                    "request does not require the private client frame",
                ));
            }
        }
        if body.len() != total {
            return Err(IpcError::invalid_request(
                "private client request frame length mismatch",
            ));
        }
        if body.len() > MAX_IPC_FRAME_BYTES {
            return Err(IpcError::oversized(
                "private client request frame exceeds IPC limit",
            ));
        }
        Ok(body)
    }

    /// Decode a binary private client request body.
    pub fn decode_body(body: &[u8]) -> Result<Self, IpcError> {
        if body.is_empty() || body.len() > MAX_IPC_FRAME_BYTES {
            return Err(IpcError::malformed(
                "malformed private client request frame",
            ));
        }
        if !body.starts_with(PRIVATE_REQUEST_MAGIC) {
            return Err(IpcError::malformed(
                "malformed private client request frame",
            ));
        }
        let mut offset = PRIVATE_REQUEST_MAGIC.len();
        let version = read_u16(body, &mut offset)?;
        if version != IPC_PROTOCOL_VERSION {
            return Err(IpcError::version_mismatch());
        }
        let kind = take_u8(body, &mut offset)?;
        if kind != PRIVATE_REQUEST_KIND_SECRET {
            return Err(IpcError::malformed("unknown private client frame kind"));
        }
        let request_len = usize::from(read_u16(body, &mut offset)?);
        let request_bytes = take_slice(body, &mut offset, request_len)?;
        let request_text = std::str::from_utf8(request_bytes)
            .map_err(|_| IpcError::malformed("invalid private client request id"))?;
        let request_id = RequestId::new(request_text)
            .map_err(|_| IpcError::malformed("invalid private client request id"))?;
        let tag = take_u8(body, &mut offset)?;
        let request = match tag {
            1 => {
                let user = take_str(body, &mut offset, 512)?;
                let homeserver = take_opt_str(body, &mut offset, 1024)?;
                let passphrase = take_opt_secret(body, &mut offset, 1024)?;
                let strict_isolation = take_bool(body, &mut offset)?;
                let device_name = if offset < body.len() {
                    if take_u8(body, &mut offset)? != 1 {
                        return Err(IpcError::malformed(
                            "invalid private frame device name option",
                        ));
                    }
                    Some(take_str(body, &mut offset, 400)?)
                } else {
                    None
                };
                IpcRequest::Login {
                    user,
                    homeserver,
                    passphrase,
                    strict_isolation,
                    device_name,
                }
            }
            2 => {
                let passphrase = take_secret(body, &mut offset, 1024)?;
                IpcRequest::Unlock { passphrase }
            }
            3 => IpcRequest::TotpInitConfirm {
                enrollment_id: take_str(body, &mut offset, 64)?,
                nonce: take_str(body, &mut offset, 64)?,
                code: take_secret(body, &mut offset, 16)?,
            },
            4 => IpcRequest::TotpVerify {
                name: take_str(body, &mut offset, 256)?,
                code: take_secret(body, &mut offset, 16)?,
            },
            5 => IpcRequest::TotpRotateBegin {
                name: take_str(body, &mut offset, 256)?,
                issuer: take_opt_str(body, &mut offset, 256)?,
                account: take_opt_str(body, &mut offset, 512)?,
                current_code: take_opt_secret(body, &mut offset, 16)?,
                recovery: take_bool(body, &mut offset)?,
                confirm_recovery: take_bool(body, &mut offset)?,
                reauth: take_opt_secret(body, &mut offset, 1024)?,
            },
            6 => IpcRequest::TotpRotateConfirm {
                enrollment_id: take_str(body, &mut offset, 64)?,
                nonce: take_str(body, &mut offset, 64)?,
                code: take_secret(body, &mut offset, 16)?,
            },
            7 => IpcRequest::TotpRemove {
                name: take_str(body, &mut offset, 256)?,
                code: take_secret(body, &mut offset, 16)?,
                confirmed: take_bool(body, &mut offset)?,
            },
            8 => IpcRequest::TotpBind {
                service: take_str(body, &mut offset, 256)?,
                factor: take_str(body, &mut offset, 256)?,
                reauth: take_opt_secret(body, &mut offset, 1024)?,
            },
            9 => IpcRequest::TotpUnbind {
                service: take_str(body, &mut offset, 256)?,
                reauth: take_opt_secret(body, &mut offset, 1024)?,
                confirmed: take_bool(body, &mut offset)?,
            },
            10 => IpcRequest::TotpRespond {
                job: take_str(body, &mut offset, 256)?,
                nonce: take_str(body, &mut offset, 64)?,
                code: take_secret(body, &mut offset, 16)?,
            },
            _ => return Err(IpcError::malformed("unknown private client request kind")),
        };
        if offset != body.len() {
            return Err(IpcError::malformed(
                "trailing bytes in private client request frame",
            ));
        }
        Ok(Self {
            request_id,
            request,
        })
    }
}

fn encoded_str_len(value: &str, max: usize) -> Result<usize, IpcError> {
    if value.len() > max {
        return Err(IpcError::invalid_request("private frame field too long"));
    }
    u16::try_from(value.len())
        .map_err(|_| IpcError::invalid_request("private frame field too long"))?;
    Ok(2 + value.len())
}

fn encoded_opt_str_len(value: Option<&str>, max: usize) -> Result<usize, IpcError> {
    match value {
        Some(value) => Ok(1 + encoded_str_len(value, max)?),
        None => Ok(1),
    }
}

fn encoded_secret_len(value: &SecretText, max: usize) -> Result<usize, IpcError> {
    let bytes = value.expose().as_bytes();
    if bytes.len() > max {
        return Err(IpcError::invalid_request("private frame secret too long"));
    }
    u16::try_from(bytes.len())
        .map_err(|_| IpcError::invalid_request("private frame secret too long"))?;
    Ok(2 + bytes.len())
}

fn encoded_opt_secret_len(value: Option<&SecretText>, max: usize) -> Result<usize, IpcError> {
    match value {
        Some(value) => Ok(1 + encoded_secret_len(value, max)?),
        None => Ok(1),
    }
}

fn put_u16(body: &mut Vec<u8>, value: usize) -> Result<(), IpcError> {
    let value = u16::try_from(value)
        .map_err(|_| IpcError::invalid_request("private frame field too long"))?;
    body.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

fn put_str(body: &mut Vec<u8>, value: &str, max: usize) -> Result<(), IpcError> {
    if value.len() > max {
        return Err(IpcError::invalid_request("private frame field too long"));
    }
    put_u16(body, value.len())?;
    body.extend_from_slice(value.as_bytes());
    Ok(())
}

fn put_opt_str(body: &mut Vec<u8>, value: Option<&str>, max: usize) -> Result<(), IpcError> {
    match value {
        Some(value) => {
            body.push(1);
            put_str(body, value, max)
        }
        None => {
            body.push(0);
            Ok(())
        }
    }
}

fn put_secret(body: &mut Vec<u8>, value: &SecretText, max: usize) -> Result<(), IpcError> {
    let bytes = value.expose().as_bytes();
    if bytes.len() > max {
        return Err(IpcError::invalid_request("private frame secret too long"));
    }
    put_u16(body, bytes.len())?;
    body.extend_from_slice(bytes);
    Ok(())
}

fn put_opt_secret(
    body: &mut Vec<u8>,
    value: Option<&SecretText>,
    max: usize,
) -> Result<(), IpcError> {
    match value {
        Some(value) => {
            body.push(1);
            put_secret(body, value, max)
        }
        None => {
            body.push(0);
            Ok(())
        }
    }
}

fn take_u8(body: &[u8], offset: &mut usize) -> Result<u8, IpcError> {
    let bytes = take_slice(body, offset, 1)?;
    Ok(bytes[0])
}

fn take_bool(body: &[u8], offset: &mut usize) -> Result<bool, IpcError> {
    match take_u8(body, offset)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(IpcError::malformed("invalid private frame boolean")),
    }
}

fn take_str(body: &[u8], offset: &mut usize, max: usize) -> Result<String, IpcError> {
    let len = usize::from(read_u16(body, offset)?);
    if len > max {
        return Err(IpcError::malformed("private frame string too long"));
    }
    let bytes = take_slice(body, offset, len)?;
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| IpcError::malformed("invalid private frame string"))
}

fn take_opt_str(body: &[u8], offset: &mut usize, max: usize) -> Result<Option<String>, IpcError> {
    match take_u8(body, offset)? {
        0 => Ok(None),
        1 => take_str(body, offset, max).map(Some),
        _ => Err(IpcError::malformed("invalid private frame option")),
    }
}

fn take_secret(body: &[u8], offset: &mut usize, max: usize) -> Result<SecretText, IpcError> {
    let len = usize::from(read_u16(body, offset)?);
    if len > max {
        return Err(IpcError::malformed("private frame secret too long"));
    }
    let bytes = take_slice(body, offset, len)?;
    if std::str::from_utf8(bytes).is_err() {
        return Err(IpcError::malformed("invalid private frame secret"));
    }
    SecretText::from_bytes(bytes.to_vec())
        .ok_or_else(|| IpcError::malformed("invalid private frame secret"))
}

fn take_opt_secret(
    body: &[u8],
    offset: &mut usize,
    max: usize,
) -> Result<Option<SecretText>, IpcError> {
    match take_u8(body, offset)? {
        0 => Ok(None),
        1 => take_secret(body, offset, max).map(Some),
        _ => Err(IpcError::malformed("invalid private frame option")),
    }
}

/// Request frame envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestFrame {
    /// Protocol version.
    pub protocol: u16,
    /// Request correlator.
    pub id: RequestId,
    /// Capability features the daemon must support and enforce.
    pub required_features: Vec<String>,
    /// Request payload.
    pub request: IpcRequest,
}

impl RequestFrame {
    /// Build a request frame with the protocol version and mandatory features.
    pub fn new(id: RequestId, request: IpcRequest) -> Self {
        let required_features = request.mandatory_features();
        Self {
            protocol: IPC_PROTOCOL_VERSION,
            id,
            required_features,
            request,
        }
    }

    /// Validate protocol major and capability requirements against a daemon.
    pub fn validate_protocol(&self, supported_features: &[String]) -> Result<(), IpcError> {
        if self.protocol != IPC_PROTOCOL_VERSION {
            return Err(IpcError::version_mismatch());
        }
        for feature in &self.required_features {
            if !validate_feature_id(feature) {
                return Err(IpcError::invalid_request("invalid capability feature"));
            }
            if !supported_features.iter().any(|item| item == feature) {
                return Err(IpcError::unsupported_feature(feature));
            }
        }
        for mandatory in self.request.mandatory_features() {
            if !self.required_features.contains(&mandatory) {
                return Err(IpcError::missing_feature(&mandatory));
            }
        }
        Ok(())
    }

    fn validate_private_envelope(&self) -> Result<(), IpcError> {
        if self.protocol != IPC_PROTOCOL_VERSION {
            return Err(IpcError::version_mismatch());
        }
        let mandatory = self.request.mandatory_features();
        for feature in &self.required_features {
            if !validate_feature_id(feature) {
                return Err(IpcError::invalid_request("invalid capability feature"));
            }
        }
        for feature in &mandatory {
            if !self.required_features.contains(feature) {
                return Err(IpcError::missing_feature(feature));
            }
        }
        if self.required_features.len() != mandatory.len()
            || self
                .required_features
                .iter()
                .any(|feature| !mandatory.contains(feature))
        {
            return Err(IpcError::invalid_request(
                "private client frame cannot carry non-mandatory required features",
            ));
        }
        Ok(())
    }
}

/// Response frame envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseFrame {
    /// Protocol version.
    pub protocol: u16,
    /// Matching request ID.
    pub id: RequestId,
    /// Typed response.
    pub response: IpcResponse,
}

/// Server response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpcResponse {
    /// Successful result.
    Ok {
        /// Typed result.
        result: IpcResult,
    },
    /// Structured error with exit status mapping.
    Error {
        /// Error payload.
        error: IpcError,
    },
}

/// Structured IPC/core/tcp error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcError {
    /// Stable uppercase error code.
    pub code: String,
    /// Bounded, non-secret message.
    pub message: String,
    /// Process exit status.
    pub exit_status: u8,
    /// Whether retry may succeed unchanged.
    pub retryable: bool,
    /// Optional concrete recovery text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<String>,
}

impl IpcError {
    /// Build an error with explicit fields.
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        status: ExitStatus,
        retryable: bool,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            exit_status: status.code(),
            retryable,
            recovery: None,
        }
    }

    /// Map a core error preserving its stable code and exit status.
    pub fn from_core(error: &CoreError) -> Self {
        Self {
            code: error.code_str().to_owned(),
            message: error.to_string(),
            exit_status: error.exit_code(),
            retryable: error.is_retryable(),
            recovery: Some(error.recovery().action.to_owned()),
        }
    }

    /// Map a TCP adapter error preserving its specific code and exit status.
    pub fn from_tcp(error: &TcpError) -> Self {
        let core = error.to_core_error();
        Self {
            code: error.code_str().to_owned(),
            message: error.to_string(),
            exit_status: error.exit_status().code(),
            retryable: core.is_retryable(),
            recovery: Some(core.recovery().action.to_owned()),
        }
    }

    /// Map a store error to daemon/storage exit status. Locked and failed
    /// unlock states use dedicated login-required codes.
    pub fn from_store(error: &StoreError) -> Self {
        match error {
            StoreError::Locked => {
                let mut err = Self::new(
                    "STORE_LOCKED",
                    error.to_string(),
                    ExitStatus::LoginOrTrustRequired,
                    false,
                );
                err.recovery =
                    Some("Run `mxcat login` or unlock the profile with its passphrase.".into());
                err
            }
            StoreError::UnlockFailed => {
                let mut err = Self::new(
                    "STORE_UNLOCK_FAILED",
                    error.to_string(),
                    ExitStatus::LoginOrTrustRequired,
                    false,
                );
                err.recovery = Some("Enter the correct profile store passphrase and retry.".into());
                err
            }
            StoreError::ApprovalStatePoisoned(_) => {
                let mut err = Self::new(
                    "STORAGE_FAILURE",
                    error.to_string(),
                    ExitStatus::DaemonOrStorage,
                    false,
                );
                err.recovery = Some(
                    "Discard the profile state and log in with a fresh store; do not reuse the poisoned approval state."
                        .into(),
                );
                err
            }
            StoreError::CredentialsRevoked(_) => {
                let mut err = Self::new(
                    "STORAGE_FAILURE",
                    error.to_string(),
                    ExitStatus::DaemonOrStorage,
                    false,
                );
                err.recovery = Some(
                    "Remove or replace the profile store and log in again; stale credentials are revoked."
                        .into(),
                );
                err
            }
            _ => Self::new(
                "STORAGE_FAILURE",
                error.to_string(),
                ExitStatus::DaemonOrStorage,
                true,
            ),
        }
    }

    /// Malformed or invalid request (exit 2).
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new("INVALID_REQUEST", message, ExitStatus::InvalidInput, false)
    }

    /// Malformed frame or JSON (exit 2).
    pub fn malformed(message: impl Into<String>) -> Self {
        Self::new("MALFORMED_FRAME", message, ExitStatus::InvalidInput, false)
    }

    /// Oversized frame (exit 2).
    pub fn oversized(message: impl Into<String>) -> Self {
        Self::new("OVERSIZED_FRAME", message, ExitStatus::InvalidInput, false)
    }

    /// Protocol major mismatch (exit 10, fail closed).
    pub fn version_mismatch() -> Self {
        Self::new(
            "IPC_VERSION_MISMATCH",
            format!("unsupported IPC protocol version; daemon requires {IPC_PROTOCOL_VERSION}"),
            ExitStatus::AuthorizationDenied,
            false,
        )
    }

    /// Required capability not supported by daemon (exit 10, fail closed).
    pub fn unsupported_feature(feature: &str) -> Self {
        Self::new(
            "UNSUPPORTED_FEATURE",
            format!("daemon does not support required feature {feature}"),
            ExitStatus::AuthorizationDenied,
            false,
        )
    }

    /// Request omitted a mandatory capability declaration (exit 10).
    pub fn missing_feature(feature: &str) -> Self {
        Self::new(
            "MISSING_REQUIRED_FEATURE",
            format!("request must declare required feature {feature}"),
            ExitStatus::AuthorizationDenied,
            false,
        )
    }

    /// Duplicate request identifier on one connection (exit 2).
    pub fn duplicate_request() -> Self {
        Self::new(
            "DUPLICATE_REQUEST_ID",
            "request id was already used on this connection",
            ExitStatus::InvalidInput,
            false,
        )
    }

    /// Peer uid mismatch (exit 10).
    pub fn unauthorized_peer() -> Self {
        Self::new(
            "UNAUTHORIZED_PEER",
            "peer uid is not permitted to access this profile daemon",
            ExitStatus::AuthorizationDenied,
            false,
        )
    }

    /// Job/object not found (exit 2).
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new("NOT_FOUND", message, ExitStatus::InvalidInput, false)
    }

    /// Ambiguous job selector (exit 5) with sorted job IDs.
    pub fn ambiguous_job(name: &str, job_ids: &[String]) -> Self {
        let mut err = Self::new(
            "AMBIGUOUS_JOB",
            format!(
                "multiple jobs match name {name}; select one with stop --job: {}",
                job_ids.join(", ")
            ),
            ExitStatus::Ambiguous,
            false,
        );
        err.recovery = Some(format!(
            "Run `mxcat stop --job JOB` with one of: {}",
            job_ids.join(", ")
        ));
        err
    }

    /// Daemon failure (exit 9).
    pub fn daemon_failure(message: impl Into<String>) -> Self {
        Self::new("DAEMON_FAILURE", message, ExitStatus::DaemonOrStorage, true)
    }

    /// IPC transport failure (exit 9).
    pub fn ipc_failure(message: impl Into<String>) -> Self {
        Self::new("IPC_FAILURE", message, ExitStatus::DaemonOrStorage, true)
    }

    /// Permanent IPC path or peer-identity failure (exit 9); retrying unchanged
    /// cannot succeed.
    pub fn ipc_failure_permanent(message: impl Into<String>) -> Self {
        Self::new("IPC_FAILURE", message, ExitStatus::DaemonOrStorage, false)
    }

    /// Numeric process exit code.
    pub fn exit_code(&self) -> i32 {
        i32::from(self.exit_status)
    }

    /// Parsed exit status when known.
    pub fn exit_status_enum(&self) -> Option<ExitStatus> {
        ExitStatus::from_code(self.exit_status)
    }
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for IpcError {}

/// Device summary for `devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceInfo {
    /// Device ID.
    pub device_id: String,
    /// Optional display label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Matrix verification state.
    pub verified: bool,
    /// Local mxcat approval state.
    pub approved: bool,
    /// Optional short fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

/// Discovery match summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryOffer {
    /// Service name.
    pub service: String,
    /// Legacy owning device or local listener SAN display name.
    ///
    /// For local signaling this carries the authenticated listener SAN for
    /// schema compatibility; use `principal_kind` and `principal_fingerprint`
    /// for local principal semantics.
    pub device: String,
    /// Local principal kind (`local`) when the offer is local-signaling scoped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_kind: Option<String>,
    /// Verified local listener certificate fingerprint (hex) when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_fingerprint: Option<String>,
    /// Offered service port.
    pub port: u16,
    /// Mode name.
    pub mode: String,
    /// Availability state.
    pub availability: String,
}

/// One doctor check result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorCheck {
    /// Check name.
    pub name: String,
    /// Whether the check passed.
    pub ok: bool,
    /// Bounded detail without secrets or private addresses.
    pub detail: String,
}

/// Pending approval request summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRequestInfo {
    /// Request ID.
    pub request: String,
    /// Matrix account that owns the approval prompt (display only, never logged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Requester/listener device display label from the local directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    /// Requester/target device ID.
    pub device: String,
    /// Short device key fingerprint displayed with the prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Optional remaining lifetime in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_ms: Option<u64>,
    /// Optional short confirmation phrase shown on requester and approver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_phrase: Option<String>,
}

/// One observed local ICE candidate summary for status/diagnostics.
///
/// Address, port, and protocol are returned only to the IPC connection that
/// owns the job; other same-UID daemon connections receive the candidate type
/// with those optional network-detail fields omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedCandidateInfo {
    /// Candidate type (`host`, `srflx`, `prflx`, `relay` or `unknown`).
    pub candidate_type: String,
    /// Observed address, when available to the job owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Observed port, when available to the job owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Transport protocol (`udp` or `tcp`), when available to the job owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

/// Job status row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobInfo {
    /// Job ID.
    pub job: String,
    /// Service name.
    pub name: String,
    /// Role (`listener` or `connect`).
    pub role: String,
    /// State label.
    pub state: String,
    /// Local listening port, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
    /// Service port, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_port: Option<u16>,
    /// Selected peer device, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// Path classification, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Job age in seconds.
    pub age_seconds: u64,
    /// Active stream count.
    pub streams: u32,
    /// Bytes received.
    pub bytes_in: u64,
    /// Bytes sent.
    pub bytes_out: u64,
    /// Observed local ICE candidates; network details are owner-connection only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_candidates: Vec<ObservedCandidateInfo>,
    /// Signaling backend for explicit local jobs (`direct` or `mdns`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// Authenticated principal kind (`local`); Matrix jobs omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_kind: Option<String>,
    /// Bound or peer signaling endpoint; owner-connection only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signaling_endpoint: Option<String>,
    /// Signaling port without address details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signaling_port: Option<u16>,
    /// Selected multicast interface for mDNS jobs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_interface: Option<String>,
    /// Selected ICE interfaces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ice_interfaces: Vec<String>,
    /// Selected ICE pair local candidate type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_pair_local_type: Option<String>,
    /// Selected ICE pair remote candidate type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_pair_remote_type: Option<String>,
    /// Selected ICE pair local interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_pair_local_interface: Option<String>,
    /// Selected ICE pair local address; owner-connection only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_pair_local_address: Option<String>,
    /// Selected ICE pair remote address; owner-connection only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_pair_remote_address: Option<String>,
    /// Effective downstream TCP bind address; owner-connection only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_tcp_bind: Option<String>,
    /// Active local sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions: Option<u32>,
    /// Accepted local sessions or accepted local TCP sources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<u64>,
    /// Denied local sessions or denied local TCP sources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied: Option<u64>,
    /// Listener OPEN requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_requests: Option<u64>,
    /// Listener target dial attempts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_dials: Option<u64>,
    /// Stable local error code, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<String>,
}

/// One SAS emoji symbol in a verification prompt result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SasEmojiInfo {
    /// Emoji glyph.
    pub symbol: String,
    /// Human description.
    pub description: String,
}

/// Successful typed result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpcResult {
    /// Liveness result.
    Pong {
        /// Package version.
        server_version: String,
        /// Protocol version.
        protocol: u16,
        /// Supported capability features.
        supported_features: Vec<String>,
    },
    /// Login flow started.
    LoginStarted {
        /// Broad OAuth scope warning disclosed before authorization.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope_warning: Option<String>,
        /// Matrix user.
        user: String,
        /// Optional homeserver.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        homeserver: Option<String>,
        /// Flow state label.
        state: String,
        /// Safe login method label (`device_code` or `browser_pkce`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        method: Option<String>,
        /// Opaque flow identifier for polling and cancellation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        login_id: Option<String>,
        /// User-safe verification URL to display.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verification_uri: Option<String>,
        /// Optional complete verification URL.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verification_uri_complete: Option<String>,
        /// User-safe verification code to display.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_code: Option<String>,
        /// Current RFC 8628 polling interval in milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interval_ms: Option<u64>,
        /// Wall-clock expiry timestamp in milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at_ms: Option<u64>,
    },
    /// Device-code login is still pending.
    LoginPending {
        /// Opaque flow identifier.
        login_id: String,
        /// Matrix user.
        user: String,
        /// Flow state label.
        state: String,
        /// Wall-clock time of the next permitted poll.
        next_poll_at_ms: u64,
        /// Current polling interval in milliseconds.
        interval_ms: u64,
        /// Wall-clock expiry timestamp in milliseconds.
        expires_at_ms: u64,
    },
    /// Device-code login completed and credentials were stored atomically.
    LoginCompleted {
        /// Opaque flow identifier.
        login_id: String,
        /// Confirmed Matrix user.
        user: String,
        /// Confirmed device identifier.
        device: String,
        /// Confirmed homeserver base URL.
        homeserver: String,
        /// Flow state label.
        state: String,
    },
    /// Pending login was cancelled.
    LoginCancelled {
        /// Opaque flow identifier.
        login_id: String,
    },
    /// Login cancellation found no pending flow (already completed or absent).
    LoginNotPending {
        /// Opaque flow identifier from the cancel request.
        login_id: String,
    },
    /// Profile store unlocked; stored session restored when present.
    Unlocked {
        /// Stored account, when one was restored.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        /// Stored device, when one was restored.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        /// Stored homeserver, when one was restored.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        homeserver: Option<String>,
    },
    /// Own devices list.
    Devices {
        /// Device rows.
        devices: Vec<DeviceInfo>,
    },
    /// Device approved.
    Trusted {
        /// Device ID.
        device: String,
    },
    /// Device approval revoked.
    Revoked {
        /// Device ID.
        device: String,
    },
    /// SAS verification is waiting for the peer or SAS key exchange.
    VerifyWaiting {
        /// Target device ID.
        device: String,
        /// Safe state label: requested, accepted, or confirmed.
        state: String,
    },
    /// SAS symbols are ready and included for local terminal display.
    VerifyPrompt {
        /// Target device ID.
        device: String,
        /// Seven emoji symbols when supported.
        emojis: Vec<SasEmojiInfo>,
        /// Three decimal numbers.
        decimals: Vec<u16>,
    },
    /// SAS symbols are ready but omitted from the wire result.
    VerifyPromptReady {
        /// Target device ID.
        device: String,
    },
    /// SAS verification completed and device state was refreshed.
    VerifyCompleted {
        /// Target device ID.
        device: String,
    },
    /// SAS verification was cancelled.
    VerifyCancelled {
        /// Target device ID.
        device: String,
    },
    /// Discovery matches.
    Discovered {
        /// Offers.
        services: Vec<DiscoveryOffer>,
    },
    /// Job registered by the daemon.
    JobAccepted {
        /// Job ID.
        job: String,
        /// Service name.
        name: String,
        /// Role label.
        role: String,
    },
    /// Pre-gathering STUN/TURN disclosure confirmation is required.
    NetworkDisclosureRequired {
        /// Safe disclosure of configured hosts and observed metadata.
        disclosure: NetworkDisclosureInfo,
    },
    /// Job status snapshot.
    Status {
        /// Job rows.
        jobs: Vec<JobInfo>,
    },
    /// Named job stopped.
    Stopped {
        /// Stopped job ID.
        job: String,
    },
    /// Daemon metadata.
    DaemonInfo {
        /// Process ID.
        pid: u32,
        /// Profile name.
        profile: String,
        /// Protocol version.
        protocol: u16,
        /// Supported capability features.
        supported_features: Vec<String>,
        /// Active job count.
        active_jobs: usize,
        /// Idle exit timeout in milliseconds.
        idle_exit_ms: u64,
    },
    /// Logout completed locally.
    LoggedOut {
        /// Whether remote server invalidation could not be confirmed.
        remote_invalidation_incomplete: bool,
    },
    /// Doctor checks.
    Doctor {
        /// Check results.
        checks: Vec<DoctorCheck>,
        /// Effective Matrix account when readable, else `None`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        effective_account: Option<String>,
        /// Effective sync privacy mode label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        privacy_mode: Option<String>,
        /// Effective isolation mode label and strict-isolation policy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        isolation_mode: Option<String>,
        /// Effective Matrix token mode label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_mode: Option<String>,
    },
    /// Delegated approver list.
    ApproverList {
        /// Approver device IDs.
        approvers: Vec<String>,
    },
    /// Delegated approver added.
    ApproverAdded {
        /// Device ID.
        device: String,
    },
    /// Delegated approver removed.
    ApproverRemoved {
        /// Device ID.
        device: String,
    },
    /// Access request created.
    AccessRequested {
        /// Request ID.
        request: String,
        /// Requested approver device.
        device: String,
    },
    /// Pending approval requests.
    Approvals {
        /// Request summaries.
        requests: Vec<ApprovalRequestInfo>,
    },
    /// Request approved.
    Approved {
        /// Request ID.
        request: String,
    },
    /// Request denied.
    Denied {
        /// Request ID.
        request: String,
    },
    /// Pending TOTP enrollment or rotation started.
    TotpEnrollmentStarted {
        /// Opaque enrollment flow identifier.
        enrollment_id: String,
        /// Single-flow nonce required by private follow-up requests.
        nonce: String,
        /// Target profile/factor name.
        name: String,
        /// Remaining pending-seed lifetime in milliseconds.
        expires_in_ms: u64,
        /// Distinct local warning for explicit loss-of-authenticator recovery.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        warning: Option<String>,
    },
    /// Acknowledgement that a private non-JSON enrollment QR frame was sent.
    TotpEnrollmentQr {
        /// Opaque enrollment flow identifier.
        enrollment_id: String,
    },
    /// Pending TOTP enrollment or rotation was cancelled.
    TotpEnrollmentCancelled {
        /// Opaque enrollment flow identifier.
        enrollment_id: String,
    },
    /// Activated TOTP profile metadata.
    TotpProfile {
        /// Profile/factor name.
        name: String,
        /// Active secret generation.
        generation: u64,
        /// Services currently bound to this factor.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        bound_services: Vec<String>,
        /// Safe state label.
        state: String,
    },
    /// Local TOTP profiles, bindings and vault state.
    TotpList {
        /// Vault state label.
        vault_state: String,
        /// Selected backend label.
        backend: String,
        /// Listener installation identifier when readable.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        installation_id: Option<String>,
        /// Profile summaries.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        profiles: Vec<TotpProfileSummary>,
        /// Binding summaries.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        bindings: Vec<TotpBindingInfo>,
        /// Local wall-clock jump warning for TOTP step calculation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clock_jump_warning: Option<String>,
    },
    /// Local TOTP verification succeeded and consumed a step.
    TotpVerified {
        /// Profile/factor name.
        name: String,
    },
    /// TOTP rotation switched to a new generation.
    TotpRotated {
        /// Profile/factor name.
        name: String,
        /// New secret generation.
        generation: u64,
        /// Services whose binding or active sessions were invalidated.
        invalidated_services: Vec<String>,
    },
    /// TOTP profile removed.
    TotpRemoved {
        /// Profile/factor name.
        name: String,
    },
    /// Service binding created or replaced.
    TotpBound {
        /// Bound service name.
        service: String,
        /// Bound factor/profile name.
        factor: String,
        /// Bound factor generation.
        factor_generation: u64,
        /// Bound policy generation.
        policy_generation: u64,
    },
    /// Service binding removed.
    TotpUnbound {
        /// Service name.
        service: String,
    },
    /// Connector prompt response accepted for one job nonce.
    TotpResponded {
        /// Job ID.
        job: String,
    },
    /// All jobs cancelled and unlocked profile keys dropped.
    Locked,
    /// Connection attached to a job.
    Attached {
        /// Job ID.
        job: String,
    },
    /// Connection detached from a job.
    Detached {
        /// Job ID.
        job: String,
    },
    /// Pre-start LAN-sharing warning acknowledged for one connector job.
    LanWarningAcked {
        /// Job ID.
        job: String,
    },
}

/// Event frame sent asynchronously by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventFrame {
    /// Protocol version.
    pub protocol: u16,
    /// Event payload.
    pub event: IpcEvent,
}

/// Typed event; contains no credentials, SDP, raw payloads or target
/// endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpcEvent {
    /// Job lifecycle state changed.
    JobState {
        /// Job ID.
        job: String,
        /// Optional service name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// Optional role.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<String>,
        /// State label.
        state: String,
    },
    /// Connector or listener ready for use.
    Ready {
        /// Job ID.
        job: String,
        /// Service name.
        name: String,
        /// Role.
        role: String,
        /// Local socket/URL, if applicable.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local: Option<String>,
        /// Selected peer device, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer: Option<String>,
        /// Path classification, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    /// Job ended with optional structured error.
    JobEnded {
        /// Job ID.
        job: String,
        /// Terminal status label.
        status: String,
        /// Optional error.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<IpcError>,
    },
    /// Job stream/byte counters updated.
    Stats {
        /// Job ID.
        job: String,
        /// Active streams.
        streams: u32,
        /// Bytes received.
        bytes_in: u64,
        /// Bytes sent.
        bytes_out: u64,
    },
    /// A delegated enrollment request is pending approval.
    ApprovalPending {
        /// Request ID.
        request: String,
        /// Matrix account label for local display (never logged).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        /// Device display label from the local directory.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_label: Option<String>,
        /// Requester device ID.
        device: String,
        /// Device key fingerprint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<String>,
        /// Optional remaining lifetime.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_in_ms: Option<u64>,
    },
    /// Pre-start LAN-sharing warning for one connector job (owner only).
    LanWarning {
        /// Job ID.
        job: String,
        /// Effective local TCP bind description for local display.
        effective_bind: String,
        /// Safe LAN-sharing warning text for local display.
        warning: String,
    },
    /// TOTP input is required for one connector job (owner connection only).
    TotpChallenge {
        /// Job ID.
        job: String,
        /// Service name.
        service: String,
        /// Required method (`totp-v1`).
        method: String,
        /// Single prompt nonce required by `TotpRespond`.
        nonce: String,
        /// Remaining authorization milliseconds.
        remaining_ms: u64,
    },
    /// Daemon is shutting down.
    DaemonShutdown,
}

/// Any frame sent from daemon to client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ServerFrame {
    /// Request response.
    Response(ResponseFrame),
    /// Asynchronous event.
    Event(EventFrame),
}

/// Frame read failure.
#[derive(Debug)]
pub enum FrameReadError {
    /// Underlying I/O error or EOF.
    Io(io::Error),
    /// Zero-length frame.
    EmptyFrame,
    /// Declared payload length above the IPC limit.
    Oversized {
        /// Declared length.
        len: usize,
    },
    /// Payload was syntactically valid JSON but violated the strict wire schema.
    Malformed(&'static str),
}

impl fmt::Display for FrameReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "IPC I/O error: {}", error.kind()),
            Self::EmptyFrame => f.write_str("empty IPC frame"),
            Self::Oversized { len } => write!(f, "IPC frame of {len} bytes exceeds limit"),
            Self::Malformed(reason) => write!(f, "malformed IPC frame: {reason}"),
        }
    }
}

impl std::error::Error for FrameReadError {}

/// Magic prefix identifying a non-JSON private server frame body.
pub const PRIVATE_FRAME_MAGIC: &[u8; 8] = b"MXCATPV1";
const PRIVATE_KIND_TOTP_QR: u8 = 1;

/// Non-JSON private server frame carrying secret bytes for one request.
///
/// Private frames use the same 4-byte length prefix but a binary body with
/// [`PRIVATE_FRAME_MAGIC`]. Secret payload bytes never appear in JSON results,
/// events, logs or Debug output. The request ID binds the frame to one call and
/// the daemon only sends it to the requesting connection after nonce validation.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateFrame {
    request_id: RequestId,
    enrollment_id: String,
    payload: SecretText,
}

impl fmt::Debug for PrivateFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateFrame")
            .field("request_id", &self.request_id)
            .field("enrollment_id", &self.enrollment_id)
            .field("payload", &self.payload)
            .finish()
    }
}

impl PrivateFrame {
    /// Build a private enrollment QR frame bound to a request and enrollment ID.
    pub fn totp_enrollment_qr(
        request_id: RequestId,
        enrollment_id: impl Into<String>,
        payload: SecretText,
    ) -> Result<Self, IpcError> {
        let enrollment_id = enrollment_id.into();
        totp::validate_hex_id(&enrollment_id)
            .map_err(|_| IpcError::invalid_request("invalid enrollment id"))?;
        Ok(Self {
            request_id,
            enrollment_id,
            payload,
        })
    }

    /// Stable kind label (`totp_enrollment_qr`).
    pub const fn kind(&self) -> &'static str {
        "totp_enrollment_qr"
    }

    /// Request ID this frame answers.
    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// Enrollment flow identifier.
    pub fn enrollment_id(&self) -> &str {
        &self.enrollment_id
    }

    /// Secret payload for a trusted terminal consumer only.
    pub fn payload(&self) -> &SecretText {
        &self.payload
    }

    fn encode_body(&self) -> Result<Zeroizing<Vec<u8>>, IpcError> {
        let request = self.request_id.as_str().as_bytes();
        let enrollment = self.enrollment_id.as_bytes();
        let payload = self.payload.expose().as_bytes();
        let request_len = u16::try_from(request.len())
            .map_err(|_| IpcError::invalid_request("private frame request id too long"))?;
        let enrollment_len = u16::try_from(enrollment.len())
            .map_err(|_| IpcError::invalid_request("private frame enrollment id too long"))?;
        let payload_len = u32::try_from(payload.len())
            .map_err(|_| IpcError::oversized("private frame payload too large"))?;
        let total = PRIVATE_FRAME_MAGIC
            .len()
            .saturating_add(1)
            .saturating_add(2 + request.len())
            .saturating_add(2 + enrollment.len())
            .saturating_add(4)
            .saturating_add(payload.len());
        if total > MAX_IPC_FRAME_BYTES {
            return Err(IpcError::oversized("private frame exceeds IPC limit"));
        }
        let mut body = Zeroizing::new(Vec::with_capacity(total));
        body.extend_from_slice(PRIVATE_FRAME_MAGIC);
        body.push(PRIVATE_KIND_TOTP_QR);
        body.extend_from_slice(&request_len.to_be_bytes());
        body.extend_from_slice(request);
        body.extend_from_slice(&enrollment_len.to_be_bytes());
        body.extend_from_slice(enrollment);
        body.extend_from_slice(&payload_len.to_be_bytes());
        body.extend_from_slice(payload);
        Ok(body)
    }

    /// Decode a private server frame body that starts with the magic prefix.
    pub fn decode_body(body: &[u8]) -> Result<Self, IpcError> {
        if body.len() > MAX_IPC_FRAME_BYTES || !body.starts_with(PRIVATE_FRAME_MAGIC) {
            return Err(IpcError::malformed("malformed private IPC frame"));
        }
        let mut offset = PRIVATE_FRAME_MAGIC.len();
        let kind = *body
            .get(offset)
            .ok_or_else(|| IpcError::malformed("short private IPC frame"))?;
        offset += 1;
        if kind != PRIVATE_KIND_TOTP_QR {
            return Err(IpcError::malformed("unknown private IPC frame kind"));
        }
        let request_len = usize::from(read_u16(body, &mut offset)?);
        let request_bytes = take_slice(body, &mut offset, request_len)?;
        let request_text = std::str::from_utf8(request_bytes)
            .map_err(|_| IpcError::malformed("invalid private frame request id"))?;
        let request_id = RequestId::new(request_text)
            .map_err(|_| IpcError::malformed("invalid private frame request id"))?;
        let enrollment_len = usize::from(read_u16(body, &mut offset)?);
        let enrollment_bytes = take_slice(body, &mut offset, enrollment_len)?;
        let enrollment_id = std::str::from_utf8(enrollment_bytes)
            .map_err(|_| IpcError::malformed("invalid private frame enrollment id"))?
            .to_owned();
        totp::validate_hex_id(&enrollment_id)
            .map_err(|_| IpcError::malformed("invalid private frame enrollment id"))?;
        let payload_len = usize::try_from(read_u32(body, &mut offset)?)
            .map_err(|_| IpcError::malformed("invalid private frame payload length"))?;
        let payload_bytes = take_slice(body, &mut offset, payload_len)?;
        if offset != body.len() {
            return Err(IpcError::malformed("trailing private IPC frame bytes"));
        }
        if std::str::from_utf8(payload_bytes).is_err() {
            return Err(IpcError::malformed("invalid private frame payload"));
        }
        let payload = SecretText::from_bytes(payload_bytes.to_vec())
            .ok_or_else(|| IpcError::malformed("invalid private frame payload"))?;
        Ok(Self {
            request_id,
            enrollment_id,
            payload,
        })
    }
}

fn read_u16(body: &[u8], offset: &mut usize) -> Result<u16, IpcError> {
    let bytes = take_slice(body, offset, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(body: &[u8], offset: &mut usize) -> Result<u32, IpcError> {
    let bytes = take_slice(body, offset, 4)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn take_slice<'a>(body: &'a [u8], offset: &mut usize, len: usize) -> Result<&'a [u8], IpcError> {
    let end = offset
        .checked_add(len)
        .filter(|end| *end <= body.len())
        .ok_or_else(|| IpcError::malformed("truncated private IPC frame"))?;
    let slice = &body[*offset..end];
    *offset = end;
    Ok(slice)
}

async fn write_private_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &PrivateFrame,
) -> Result<(), IpcError> {
    let body = frame.encode_body()?;
    write_frame_body(writer, &body).await
}

/// Encode a JSON payload with the length header, rejecting sizes above the
/// 64 KiB limit before returning a buffer.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, IpcError> {
    let body =
        serde_json::to_vec(value).map_err(|_| IpcError::malformed("failed to encode IPC frame"))?;
    if body.is_empty() {
        return Err(IpcError::malformed("empty IPC frame"));
    }
    if body.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::oversized(format!(
            "IPC frame of {} bytes exceeds limit {MAX_IPC_FRAME_BYTES}",
            body.len()
        )));
    }
    let mut frame = Vec::with_capacity(IPC_HEADER_BYTES + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Decode strictly: parse JSON, deserialize, then re-serialize and compare so
/// unknown fields (including inside internally tagged enum variants) and
/// non-canonical optional nulls fail closed.
pub fn parse_strict<T: Serialize + DeserializeOwned>(body: &[u8]) -> Result<T, IpcError> {
    crate::strict_json::reject_duplicate_keys(body)
        .map_err(|()| IpcError::malformed("duplicate or malformed IPC JSON"))?;
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| IpcError::malformed("malformed IPC JSON"))?;
    let parsed: T = serde_json::from_value(value.clone())
        .map_err(|_| IpcError::malformed("malformed IPC JSON"))?;
    let canonical = serde_json::to_value(&parsed)
        .map_err(|_| IpcError::malformed("failed to canonicalize IPC frame"))?;
    if canonical != value {
        return Err(IpcError::malformed(
            "unknown or non-canonical field in IPC frame",
        ));
    }
    Ok(parsed)
}

/// Decode a complete wire frame, validating the length prefix before parsing.
pub fn decode_frame<T: Serialize + DeserializeOwned>(frame: &[u8]) -> Result<T, IpcError> {
    if frame.len() < IPC_HEADER_BYTES {
        return Err(IpcError::malformed("short IPC frame header"));
    }
    let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if len == 0 {
        return Err(IpcError::malformed("empty IPC frame"));
    }
    if len > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::oversized(format!(
            "IPC frame of {len} bytes exceeds limit {MAX_IPC_FRAME_BYTES}"
        )));
    }
    if frame.len() != IPC_HEADER_BYTES + len {
        return Err(IpcError::malformed("IPC frame length mismatch"));
    }
    parse_strict(&frame[IPC_HEADER_BYTES..])
}

async fn read_frame_body_zeroizing<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Zeroizing<Vec<u8>>, FrameReadError> {
    let mut header = [0u8; IPC_HEADER_BYTES];
    reader
        .read_exact(&mut header)
        .await
        .map_err(FrameReadError::Io)?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(FrameReadError::EmptyFrame);
    }
    if len > MAX_IPC_FRAME_BYTES {
        return Err(FrameReadError::Oversized { len });
    }
    let mut body = Zeroizing::new(vec![0u8; len]);
    reader
        .read_exact(&mut body)
        .await
        .map_err(FrameReadError::Io)?;
    Ok(body)
}

/// Read one bounded length-prefixed frame into zeroizing storage.
pub async fn read_frame_bytes<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Zeroizing<Vec<u8>>, FrameReadError> {
    read_frame_body_zeroizing(reader).await
}

/// Decode a client request body from either the ordinary strict JSON frame or
/// the private non-JSON secret-bearing request frame.
///
/// Generic JSON frames for secret-bearing requests are rejected fail-closed.
pub fn decode_client_request_frame(body: &[u8]) -> Result<RequestFrame, IpcError> {
    if body.starts_with(PRIVATE_REQUEST_MAGIC) {
        let (id, request) = PrivateRequestFrame::decode_body(body)?.into_parts();
        return Ok(RequestFrame {
            protocol: IPC_PROTOCOL_VERSION,
            required_features: request.mandatory_features(),
            id,
            request,
        });
    }
    let frame: RequestFrame = parse_strict(body)?;
    if frame.request.requires_private_transport() {
        return Err(IpcError::invalid_request(
            "secret-bearing requests must use the private client request frame",
        ));
    }
    Ok(frame)
}

/// Write one bounded length-prefixed frame.
pub async fn write_frame_body<W: AsyncWrite + Unpin>(
    writer: &mut W,
    body: &[u8],
) -> Result<(), IpcError> {
    if body.is_empty() {
        return Err(IpcError::malformed("empty IPC frame"));
    }
    if body.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::oversized(format!(
            "IPC frame of {} bytes exceeds limit {MAX_IPC_FRAME_BYTES}",
            body.len()
        )));
    }
    writer
        .write_all(&(body.len() as u32).to_be_bytes())
        .await
        .map_err(|err| IpcError::ipc_failure(format!("IPC write failed: {}", err.kind())))?;
    writer
        .write_all(body)
        .await
        .map_err(|err| IpcError::ipc_failure(format!("IPC write failed: {}", err.kind())))?;
    writer
        .flush()
        .await
        .map_err(|err| IpcError::ipc_failure(format!("IPC flush failed: {}", err.kind())))?;
    Ok(())
}

async fn write_serialized<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), IpcError> {
    let body = Zeroizing::new(
        serde_json::to_vec(value).map_err(|_| IpcError::malformed("failed to encode IPC frame"))?,
    );
    write_frame_body(writer, &body).await
}

/// Peer credential source abstraction for testable UID enforcement.
pub trait PeerUidSource: Send + Sync + 'static {
    /// Return the peer UID of a connected Unix socket.
    fn peer_uid(&self, stream: &UnixStream) -> Result<u32, String>;
}

/// Linux/Android `SO_PEERCRED` implementation using safe `nix` wrappers.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxPeerUid;

impl PeerUidSource for LinuxPeerUid {
    fn peer_uid(&self, stream: &UnixStream) -> Result<u32, String> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let credentials =
                nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials)
                    .map_err(|err| err.to_string())?;
            Ok(credentials.uid())
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = stream;
            Err("peer credentials are unsupported on this platform".into())
        }
    }
}

/// Injected fixed credential source for tests and restricted environments.
#[derive(Debug, Clone, Copy)]
pub struct FixedPeerUid(pub u32);

impl PeerUidSource for FixedPeerUid {
    fn peer_uid(&self, _stream: &UnixStream) -> Result<u32, String> {
        Ok(self.0)
    }
}

/// Outcome of one non-blocking event offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventSendOutcome {
    /// Event was queued for delivery.
    Sent,
    /// The bounded queue is full; the receiver is still alive.
    Full,
    /// The receiving connection has closed.
    Closed,
}

/// Bounded event sender given to handlers and job executors.
#[derive(Debug, Clone)]
pub struct EventSink {
    sender: mpsc::Sender<IpcEvent>,
    critical: Option<mpsc::Sender<IpcEvent>>,
}

impl EventSink {
    /// Wrap a bounded channel sender.
    pub fn new(sender: mpsc::Sender<IpcEvent>) -> Self {
        Self {
            sender,
            critical: None,
        }
    }

    /// Wrap a bounded sender plus a bounded priority path for critical events
    /// when the primary queue is full. Used by the daemon connection loop.
    pub(crate) fn new_with_critical(
        sender: mpsc::Sender<IpcEvent>,
        critical: mpsc::Sender<IpcEvent>,
    ) -> Self {
        Self {
            sender,
            critical: Some(critical),
        }
    }

    /// Try to enqueue an event without blocking. Returns false when the
    /// bounded buffer is full or the connection is gone.
    pub fn try_send(&self, event: IpcEvent) -> bool {
        self.sender.try_send(event).is_ok()
    }

    /// Await capacity and enqueue an event. Returns false if the connection
    /// has closed.
    pub async fn send(&self, event: IpcEvent) -> bool {
        self.sender.send(event).await.is_ok()
    }

    /// Whether the receiving connection is still open.
    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    /// Offer one event to the bounded queue. Droppable events (`Stats`) are
    /// discarded under backpressure and never use the priority path. Important
    /// events fall back to the bounded priority path when the primary queue is
    /// full; if both bounded queues are full the caller observes `Full` and the
    /// event is dropped rather than growing either queue without bound. Never
    /// blocks and never evicts a live subscriber merely because its queue is
    /// full.
    pub(crate) fn offer(&self, event: IpcEvent, droppable: bool) -> EventSendOutcome {
        match self.sender.try_send(event) {
            Ok(()) => EventSendOutcome::Sent,
            Err(mpsc::error::TrySendError::Closed(_)) => EventSendOutcome::Closed,
            Err(mpsc::error::TrySendError::Full(event)) => {
                if droppable {
                    EventSendOutcome::Full
                } else if let Some(critical) = &self.critical {
                    match critical.try_send(event) {
                        Ok(()) => EventSendOutcome::Sent,
                        Err(mpsc::error::TrySendError::Full(_)) => EventSendOutcome::Full,
                        Err(mpsc::error::TrySendError::Closed(_)) => EventSendOutcome::Closed,
                    }
                } else {
                    EventSendOutcome::Full
                }
            }
        }
    }
}

/// Per-connection context passed to request handlers.
#[derive(Debug, Clone)]
pub struct ConnectionContext {
    /// Monotonic connection identifier within the daemon.
    pub connection_id: u64,
    /// Verified peer UID.
    pub peer_uid: u32,
    /// Profile name served by this daemon.
    pub profile: String,
    /// Bounded event sink for this connection.
    pub events: EventSink,
    /// Cancelled when the connection ends.
    pub disconnect: CancellationToken,
}

/// Reply from one request handler: a generic JSON response plus an optional
/// private non-JSON frame written before the response.
pub struct HandlerReply {
    /// Generic response.
    pub response: IpcResponse,
    /// Optional private frame for the requesting connection only.
    pub private: Option<PrivateFrame>,
}

impl HandlerReply {
    /// Wrap a JSON response without a private frame.
    pub fn json(response: IpcResponse) -> Self {
        Self {
            response,
            private: None,
        }
    }
}

type HandlerFuture<'a> = Pin<Box<dyn Future<Output = HandlerReply> + Send + 'a>>;
type DisconnectFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Abstract request dispatcher used by one IPC connection.
pub trait IpcConnectionHandler: Send + Sync + 'static {
    /// Handle one validated request frame.
    fn handle_request<'a>(
        &'a self,
        ctx: &'a ConnectionContext,
        frame: RequestFrame,
    ) -> HandlerFuture<'a>;

    /// Called after a response frame has been written to the client. Default
    /// is a no-op.
    fn response_delivered<'a>(
        &'a self,
        _ctx: &'a ConnectionContext,
        _response: &'a IpcResponse,
    ) -> DisconnectFuture<'a> {
        Box::pin(async {})
    }

    /// Called once when the connection ends. Default is a no-op.
    fn on_disconnect<'a>(&'a self, _ctx: &'a ConnectionContext) -> DisconnectFuture<'a> {
        Box::pin(async {})
    }
}

/// IPC server binding error.
#[derive(Debug, thiserror::Error)]
pub enum IpcServerError {
    /// Socket directory failed private path validation.
    #[error("unsafe socket directory: {0}")]
    UnsafeDirectory(StoreError),
    /// Socket path is a symlink.
    #[error("refusing symlink at socket path")]
    Symlink,
    /// Socket path exists and is not a replaceable stale Unix socket.
    #[error("socket path already exists")]
    ExistingPath,
    /// Socket filesystem operation failed.
    #[error("socket I/O error: {0}")]
    Io(String),
    /// Socket owner or permission validation failed.
    #[error("unsafe socket ownership or permissions")]
    UnsafeSocket,
}

/// Unix socket IPC server with peer UID verification.
pub struct IpcServer {
    listener: UnixListener,
    socket_path: PathBuf,
    expected_uid: u32,
    peer_uid_source: Arc<dyn PeerUidSource>,
}

impl fmt::Debug for IpcServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcServer")
            .field("socket_path", &self.socket_path)
            .field("expected_uid", &self.expected_uid)
            .finish()
    }
}

impl IpcServer {
    /// Bind a private Unix socket. Refuses symlinks, non-socket existing files,
    /// unsafe directory permissions and foreign ownership; sets mode 0600.
    pub async fn bind(
        socket_path: &Path,
        expected_uid: u32,
        peer_uid_source: Arc<dyn PeerUidSource>,
    ) -> Result<Self, IpcServerError> {
        #[cfg(unix)]
        use std::os::unix::fs::FileTypeExt;
        let parent = socket_path.parent().ok_or(IpcServerError::ExistingPath)?;
        let parent_meta = std::fs::symlink_metadata(parent)
            .map_err(|_| IpcServerError::UnsafeDirectory(StoreError::NotDirectory))?;
        if parent_meta.file_type().is_symlink() {
            return Err(IpcServerError::Symlink);
        }
        if !parent_meta.is_dir() {
            return Err(IpcServerError::UnsafeDirectory(StoreError::NotDirectory));
        }
        crate::store::ensure_private_dir(parent).map_err(IpcServerError::UnsafeDirectory)?;
        if socket_path.file_name() == Some(std::ffi::OsStr::new("daemon.sock"))
            && let Some(runtime_root) = parent.parent()
            && runtime_root.file_name() == Some(std::ffi::OsStr::new("mxcat"))
            && let Some(runtime_base) = runtime_root.parent()
        {
            for dir in [runtime_root, runtime_base] {
                crate::store::validate_private_dir(dir).map_err(IpcServerError::UnsafeDirectory)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let meta = std::fs::symlink_metadata(dir)
                        .map_err(|err| IpcServerError::UnsafeDirectory(StoreError::from(err)))?;
                    if meta.uid() != expected_uid {
                        return Err(IpcServerError::UnsafeDirectory(StoreError::UnsafeOwner));
                    }
                }
            }
        }
        match std::fs::symlink_metadata(socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(IpcServerError::Symlink);
                }
                if !meta.file_type().is_socket() {
                    return Err(IpcServerError::ExistingPath);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let uid =
                        crate::store::current_uid().map_err(IpcServerError::UnsafeDirectory)?;
                    if meta.uid() != uid {
                        return Err(IpcServerError::UnsafeSocket);
                    }
                }
                // A same-UID socket may still be served by a live daemon. Probe
                // it and fail closed instead of unlinking a live endpoint. Only
                // a socket that refuses connections is treated as stale.
                let probe = tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    UnixStream::connect(socket_path),
                )
                .await;
                match probe {
                    Ok(Ok(stream)) => {
                        drop(stream);
                        return Err(IpcServerError::ExistingPath);
                    }
                    Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused => {}
                    Ok(Err(err)) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Ok(Err(err)) => {
                        return Err(IpcServerError::Io(err.kind().to_string()));
                    }
                    Err(_) => return Err(IpcServerError::ExistingPath),
                }
                match std::fs::remove_file(socket_path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(IpcServerError::Io(err.kind().to_string())),
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(IpcServerError::Io(err.kind().to_string())),
        }
        static NEXT_TEMP_SOCKET: AtomicU64 = AtomicU64::new(0);
        let temp_path = parent.join(format!(
            ".s{:x}-{:x}",
            std::process::id(),
            NEXT_TEMP_SOCKET.fetch_add(1, Ordering::Relaxed)
        ));
        let listener = UnixListener::bind(&temp_path)
            .map_err(|err| IpcServerError::Io(err.kind().to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let prepare = || -> Result<(), IpcServerError> {
                std::fs::set_permissions(&temp_path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|err| IpcServerError::Io(err.kind().to_string()))?;
                let meta = std::fs::symlink_metadata(&temp_path)
                    .map_err(|err| IpcServerError::Io(err.kind().to_string()))?;
                if meta.file_type().is_symlink() || meta.uid() != expected_uid {
                    return Err(IpcServerError::UnsafeSocket);
                }
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(IpcServerError::UnsafeSocket);
                }
                Ok(())
            };
            if let Err(error) = prepare() {
                drop(listener);
                let _ = std::fs::remove_file(&temp_path);
                return Err(error);
            }
        }
        if let Err(err) = std::fs::rename(&temp_path, socket_path) {
            drop(listener);
            let _ = std::fs::remove_file(&temp_path);
            return Err(IpcServerError::Io(err.kind().to_string()));
        }
        Ok(Self {
            listener,
            socket_path: socket_path.to_path_buf(),
            expected_uid,
            peer_uid_source,
        })
    }

    /// Socket path bound by this server.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Accept the next connection from the expected UID. Untrusted peers are
    /// dropped without reading requests or sending data.
    pub async fn accept_verified(&self) -> io::Result<UnixStream> {
        let cancel = CancellationToken::new();
        match self.accept_verified_cancellable(&cancel).await? {
            Some(stream) => Ok(stream),
            None => unreachable!("uncancellable token never cancels"),
        }
    }

    /// Accept the next connection from the expected UID while honoring
    /// cancellation. Untrusted peers are dropped without reading requests or
    /// sending data. Returns `Ok(None)` when cancellation is observed.
    pub(crate) async fn accept_verified_cancellable(
        &self,
        cancel: &CancellationToken,
    ) -> io::Result<Option<UnixStream>> {
        loop {
            if cancel.is_cancelled() {
                return Ok(None);
            }
            let (stream, _addr) = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(None),
                accepted = self.listener.accept() => accepted?,
            };
            match self.peer_uid_source.peer_uid(&stream) {
                Ok(uid) if uid == self.expected_uid => return Ok(Some(stream)),
                Ok(uid) => {
                    tracing::warn!(
                        peer_uid = uid,
                        expected_uid = self.expected_uid,
                        "denied IPC peer with foreign uid"
                    );
                    drop(stream);
                }
                Err(reason) => {
                    tracing::warn!(reason = %reason, "denied IPC peer without verified credentials");
                    drop(stream);
                }
            }
        }
    }
}

#[derive(Debug, Default)]
struct SeenRequests {
    seen: BTreeSet<RequestId>,
    order: VecDeque<RequestId>,
}

impl SeenRequests {
    /// Insert a new ID; returns false for a duplicate.
    fn insert(&mut self, id: RequestId) -> bool {
        if self.seen.contains(&id) {
            return false;
        }
        if self.order.len() >= MAX_SEEN_REQUEST_IDS
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.seen.insert(id.clone());
        self.order.push_back(id);
        true
    }
}

/// Configuration for one daemon connection.
#[derive(Debug, Clone)]
pub struct IpcConnectionConfig {
    /// Supported capability features.
    pub supported_features: Vec<String>,
    /// Event queue capacity for this connection.
    pub event_buffer: usize,
    /// Daemon-internal local test-harness policy (never controlled by IPC).
    #[doc(hidden)]
    pub local_test_harness: bool,
}

impl Default for IpcConnectionConfig {
    fn default() -> Self {
        Self {
            supported_features: DEFAULT_SUPPORTED_FEATURES
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect(),
            event_buffer: CONNECTION_EVENT_BUFFER,
            local_test_harness: false,
        }
    }
}

fn invalid_request_id() -> RequestId {
    RequestId("invalid".to_owned())
}

fn best_effort_request_id(body: &[u8]) -> RequestId {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value.get("id")?.as_str().map(str::to_owned))
        .and_then(|id| RequestId::new(&id).ok())
        .unwrap_or_else(invalid_request_id)
}

fn best_effort_private_request_id(body: &[u8]) -> RequestId {
    if !body.starts_with(PRIVATE_REQUEST_MAGIC) {
        return invalid_request_id();
    }
    let mut offset = PRIVATE_REQUEST_MAGIC.len();
    // magic + version(2) + kind(1) + request_len(2)
    if body.len() < offset + 5 {
        return invalid_request_id();
    }
    offset += 2; // Ignore version so a version mismatch can still echo the ID.
    if body[offset] != PRIVATE_REQUEST_KIND_SECRET {
        return invalid_request_id();
    }
    offset += 1;
    let request_len = usize::from(u16::from_be_bytes([body[offset], body[offset + 1]]));
    offset += 2;
    let Some(end) = offset.checked_add(request_len) else {
        return invalid_request_id();
    };
    let Some(bytes) = body.get(offset..end) else {
        return invalid_request_id();
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return invalid_request_id();
    };
    RequestId::new(text).unwrap_or_else(|_| invalid_request_id())
}

async fn write_ipc_event<W: AsyncWrite + Unpin>(
    writer: &mut W,
    event: IpcEvent,
) -> Result<(), IpcError> {
    write_serialized(
        writer,
        &EventFrame {
            protocol: IPC_PROTOCOL_VERSION,
            event,
        },
    )
    .await
}

fn is_local_frame_error(error: &IpcError) -> bool {
    matches!(error.code.as_str(), "OVERSIZED_FRAME" | "MALFORMED_FRAME")
}

/// Deliver one asynchronous event without tearing down the connection when
/// the event cannot be encoded within the IPC frame bound. Transport failures
/// still close the connection.
async fn deliver_ipc_event<W: AsyncWrite + Unpin>(writer: &mut W, event: IpcEvent) -> bool {
    match write_ipc_event(writer, event).await {
        Ok(()) => true,
        Err(error) if is_local_frame_error(&error) => {
            tracing::warn!(
                code = %error.code,
                "dropping oversized or unencodable IPC event without closing the connection"
            );
            true
        }
        Err(_) => false,
    }
}

enum ResponseWriteOutcome {
    Delivered(Box<IpcResponse>),
    Failed,
}

/// Write one response frame. Serialization and frame-bound failures happen
/// before any header is written, so they are converted into a bounded
/// structured error response with the same request ID and keep the
/// connection usable. Transport failures end the connection.
async fn deliver_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: ResponseFrame,
) -> ResponseWriteOutcome {
    match write_serialized(writer, &response).await {
        Ok(()) => ResponseWriteOutcome::Delivered(Box::new(response.response)),
        Err(error) if is_local_frame_error(&error) => {
            let error_response = ResponseFrame {
                protocol: IPC_PROTOCOL_VERSION,
                id: response.id,
                response: IpcResponse::Error { error },
            };
            match write_serialized(writer, &error_response).await {
                Ok(()) => ResponseWriteOutcome::Delivered(Box::new(error_response.response)),
                Err(_) => ResponseWriteOutcome::Failed,
            }
        }
        Err(_) => ResponseWriteOutcome::Failed,
    }
}

async fn recv_critical(rx: &mut Option<mpsc::Receiver<IpcEvent>>) -> Option<IpcEvent> {
    match rx {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}

/// Serve one verified connection until the client disconnects, the protocol
/// fails closed, or shutdown is requested. Events are written through the same
/// bounded writer as responses.
pub async fn serve_connection<H: IpcConnectionHandler>(
    stream: UnixStream,
    ctx: ConnectionContext,
    event_rx: mpsc::Receiver<IpcEvent>,
    handler: Arc<H>,
    config: IpcConnectionConfig,
    shutdown: CancellationToken,
) {
    serve_connection_inner(stream, ctx, event_rx, None, handler, config, shutdown).await;
}

/// Serve one connection with an additional bounded priority event receiver
/// for critical events that could not enter the primary bounded queue.
pub(crate) async fn serve_connection_with_priority<H: IpcConnectionHandler>(
    stream: UnixStream,
    ctx: ConnectionContext,
    event_rx: mpsc::Receiver<IpcEvent>,
    priority_rx: mpsc::Receiver<IpcEvent>,
    handler: Arc<H>,
    config: IpcConnectionConfig,
    shutdown: CancellationToken,
) {
    serve_connection_inner(
        stream,
        ctx,
        event_rx,
        Some(priority_rx),
        handler,
        config,
        shutdown,
    )
    .await;
}

async fn serve_connection_inner<H: IpcConnectionHandler>(
    stream: UnixStream,
    ctx: ConnectionContext,
    event_rx: mpsc::Receiver<IpcEvent>,
    mut priority_rx: Option<mpsc::Receiver<IpcEvent>>,
    handler: Arc<H>,
    config: IpcConnectionConfig,
    shutdown: CancellationToken,
) {
    let (mut reader, mut writer) = stream.into_split();
    let (frame_tx, mut frame_rx) = mpsc::channel::<Result<Zeroizing<Vec<u8>>, FrameReadError>>(4);
    let reader_disconnect = ctx.disconnect.clone();
    let reader_task = tokio::spawn(async move {
        loop {
            let result = read_frame_body_zeroizing(&mut reader).await;
            let stop = result.is_err();
            if matches!(result, Err(FrameReadError::Io(_))) {
                reader_disconnect.cancel();
            }
            match frame_tx.try_send(result) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    reader_disconnect.cancel();
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    reader_disconnect.cancel();
                    break;
                }
            }
            if stop {
                break;
            }
        }
    });
    let mut seen = SeenRequests::default();
    let mut events_closed = false;
    let mut event_rx = event_rx;

    'connection: loop {
        let events_open = !events_closed;
        let priority_open = priority_rx.is_some();
        let maybe_frame = tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                let _ = write_ipc_event(&mut writer, IpcEvent::DaemonShutdown).await;
                break 'connection;
            }
            _ = ctx.disconnect.cancelled() => break 'connection,
            maybe_critical = recv_critical(&mut priority_rx), if priority_open => {
                match maybe_critical {
                    Some(event) => {
                        if !deliver_ipc_event(&mut writer, event).await {
                            break 'connection;
                        }
                    }
                    None => priority_rx = None,
                }
                continue 'connection;
            }
            maybe_event = event_rx.recv(), if events_open => {
                match maybe_event {
                    Some(event) => {
                        if !deliver_ipc_event(&mut writer, event).await {
                            break 'connection;
                        }
                    }
                    None => events_closed = true,
                }
                continue 'connection;
            }
            maybe_frame = frame_rx.recv() => maybe_frame,
        };
        let Some(frame) = maybe_frame else {
            break;
        };
        let body = match frame {
            Ok(body) => body,
            Err(FrameReadError::Io(_)) => break,
            Err(FrameReadError::Oversized { len }) => {
                let response = ResponseFrame {
                    protocol: IPC_PROTOCOL_VERSION,
                    id: invalid_request_id(),
                    response: IpcResponse::Error {
                        error: IpcError::oversized(format!(
                            "IPC frame of {len} bytes exceeds limit {MAX_IPC_FRAME_BYTES}"
                        )),
                    },
                };
                let _ = write_serialized(&mut writer, &response).await;
                break;
            }
            Err(FrameReadError::EmptyFrame) => {
                let response = ResponseFrame {
                    protocol: IPC_PROTOCOL_VERSION,
                    id: invalid_request_id(),
                    response: IpcResponse::Error {
                        error: IpcError::malformed("empty IPC frame"),
                    },
                };
                let _ = write_serialized(&mut writer, &response).await;
                break;
            }
            Err(FrameReadError::Malformed(reason)) => {
                let response = ResponseFrame {
                    protocol: IPC_PROTOCOL_VERSION,
                    id: invalid_request_id(),
                    response: IpcResponse::Error {
                        error: IpcError::malformed(reason),
                    },
                };
                let _ = write_serialized(&mut writer, &response).await;
                break;
            }
        };
        let frame: RequestFrame = match decode_client_request_frame(&body) {
            Ok(frame) => frame,
            Err(error) => {
                let id = if body.starts_with(PRIVATE_REQUEST_MAGIC) {
                    best_effort_private_request_id(&body)
                } else {
                    best_effort_request_id(&body)
                };
                let error = if matches!(
                    error.code.as_str(),
                    "INVALID_REQUEST" | "IPC_VERSION_MISMATCH" | "OVERSIZED_FRAME"
                ) {
                    error
                } else {
                    IpcError::malformed("malformed IPC request or unknown field")
                };
                let response = ResponseFrame {
                    protocol: IPC_PROTOCOL_VERSION,
                    id,
                    response: IpcResponse::Error { error },
                };
                let _ = write_serialized(&mut writer, &response).await;
                break;
            }
        };
        if let Err(error) = frame.validate_protocol(&config.supported_features) {
            let response = ResponseFrame {
                protocol: IPC_PROTOCOL_VERSION,
                id: frame.id.clone(),
                response: IpcResponse::Error { error },
            };
            let _ = write_serialized(&mut writer, &response).await;
            break;
        }
        if !seen.insert(frame.id.clone()) {
            let response = ResponseFrame {
                protocol: IPC_PROTOCOL_VERSION,
                id: frame.id.clone(),
                response: IpcResponse::Error {
                    error: IpcError::duplicate_request(),
                },
            };
            if write_serialized(&mut writer, &response).await.is_err() {
                break;
            }
            continue;
        }
        if let Err(error) = frame
            .request
            .validate_with_local_test_harness(config.local_test_harness)
        {
            let response = ResponseFrame {
                protocol: IPC_PROTOCOL_VERSION,
                id: frame.id.clone(),
                response: IpcResponse::Error { error },
            };
            if write_serialized(&mut writer, &response).await.is_err() {
                break;
            }
            continue;
        }
        let id = frame.id.clone();
        let reply = {
            let mut handler_future = handler.handle_request(&ctx, frame);
            loop {
                let events_open = !events_closed;
                let priority_open = priority_rx.is_some();
                tokio::select! {
                    biased;
                    reply = &mut handler_future => break Some(reply),
                    _ = ctx.disconnect.cancelled() => break None,
                    _ = shutdown.cancelled() => break None,
                    maybe_critical = recv_critical(&mut priority_rx), if priority_open => {
                        match maybe_critical {
                            Some(event) => {
                                if !deliver_ipc_event(&mut writer, event).await {
                                    break None;
                                }
                            }
                            None => priority_rx = None,
                        }
                    }
                    maybe_event = event_rx.recv(), if events_open => {
                        match maybe_event {
                            Some(event) => {
                                if !deliver_ipc_event(&mut writer, event).await {
                                    break None;
                                }
                            }
                            None => events_closed = true,
                        }
                    }
                }
            }
        };
        let Some(reply) = reply else {
            break 'connection;
        };
        if let Some(private) = reply.private {
            if private.request_id() != &id {
                break;
            }
            match write_private_frame(&mut writer, &private).await {
                Ok(()) => {}
                Err(error) if is_local_frame_error(&error) => {
                    let error_response = ResponseFrame {
                        protocol: IPC_PROTOCOL_VERSION,
                        id,
                        response: IpcResponse::Error { error },
                    };
                    if write_serialized(&mut writer, &error_response)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    handler
                        .response_delivered(&ctx, &error_response.response)
                        .await;
                    continue 'connection;
                }
                Err(_) => break,
            }
        }
        let response = ResponseFrame {
            protocol: IPC_PROTOCOL_VERSION,
            id,
            response: reply.response,
        };
        match deliver_response(&mut writer, response).await {
            ResponseWriteOutcome::Delivered(delivered) => {
                handler.response_delivered(&ctx, delivered.as_ref()).await;
            }
            ResponseWriteOutcome::Failed => break,
        }
    }
    ctx.disconnect.cancel();
    handler.on_disconnect(&ctx).await;
    reader_task.abort();
    let _ = reader_task.await;
}

enum RawServerFrame {
    Json(Box<ServerFrame>),
    Private(PrivateFrame),
}

/// IPC client for the per-user daemon.
pub struct IpcClient {
    stream: UnixStream,
    pending_events: VecDeque<IpcEvent>,
}

impl fmt::Debug for IpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcClient")
            .field("pending_events", &self.pending_events.len())
            .finish()
    }
}

#[cfg(unix)]
fn validate_client_private_dir(path: &Path, expected_uid: u32) -> Result<(), IpcError> {
    use std::os::unix::fs::MetadataExt;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(IpcError::ipc_failure(format!(
                "IPC runtime directory unavailable: {}",
                err.kind()
            )));
        }
        Err(err) => {
            return Err(IpcError::ipc_failure_permanent(format!(
                "IPC runtime directory unavailable: {}",
                err.kind()
            )));
        }
    };
    crate::store::validate_private_dir(path).map_err(|error| {
        IpcError::ipc_failure_permanent(format!("unsafe IPC runtime directory: {error}"))
    })?;
    if meta.uid() != expected_uid {
        return Err(IpcError::ipc_failure_permanent(
            "IPC runtime directory is owned by another user",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_client_socket_path(path: &Path, expected_uid: u32) -> Result<(), IpcError> {
    use std::ffi::OsStr;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    crate::store::validate_safe_absolute_path(path)
        .map_err(|_| IpcError::ipc_failure_permanent("unsafe IPC socket path"))?;
    if path.as_os_str().is_empty() {
        return Err(IpcError::ipc_failure_permanent("unsafe IPC socket path"));
    }
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        let message = format!("IPC socket unavailable: {}", err.kind());
        if err.kind() == io::ErrorKind::NotFound {
            IpcError::ipc_failure(message)
        } else {
            IpcError::ipc_failure_permanent(message)
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(IpcError::ipc_failure_permanent(
            "refusing symlink at IPC socket path",
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(IpcError::ipc_failure_permanent("IPC path is not a socket"));
    }
    if meta.uid() != expected_uid {
        return Err(IpcError::ipc_failure_permanent(
            "IPC socket is owned by another user",
        ));
    }
    if meta.permissions().mode() & 0o777 != 0o600 {
        // A stale socket may briefly exist before a starting daemon replaces
        // it with a private socket, so wait_for_ready must keep polling.
        return Err(IpcError::ipc_failure(
            "IPC socket permissions are not private",
        ));
    }
    let parent = path.parent().ok_or_else(|| {
        IpcError::ipc_failure_permanent("IPC socket path has no parent directory")
    })?;
    validate_client_private_dir(parent, expected_uid)?;
    // Profile layout is <runtime_base>/mxcat/<profile>/daemon.sock. Validate
    // the profile and mxcat directories and the shared XDG runtime base so a
    // permissive or symlinked base is refused before connecting.
    if path.file_name() == Some(OsStr::new("daemon.sock"))
        && let Some(runtime_root) = parent.parent()
        && runtime_root.file_name() == Some(OsStr::new("mxcat"))
        && let Some(runtime_base) = runtime_root.parent()
    {
        validate_client_private_dir(runtime_root, expected_uid)?;
        validate_client_private_dir(runtime_base, expected_uid)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_client_socket_path(_path: &Path, _expected_uid: u32) -> Result<(), IpcError> {
    Err(IpcError::ipc_failure_permanent(
        "IPC socket identity validation is unsupported on this platform",
    ))
}

impl IpcClient {
    /// Connect to a Unix socket after validating the private runtime layout,
    /// socket ownership and mode, and the connected peer UID before any frame
    /// can be written.
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self, IpcError> {
        let expected_uid = crate::store::current_uid().map_err(|error| {
            IpcError::ipc_failure_permanent(format!("cannot determine current user: {error}"))
        })?;
        Self::connect_with_security(path.as_ref(), expected_uid, Arc::new(LinuxPeerUid)).await
    }

    /// Connect with an injected expected UID and peer credential source.
    /// Used to exercise owner and peer identity rejection in tests.
    #[doc(hidden)]
    pub async fn connect_with_security(
        path: &Path,
        expected_uid: u32,
        peer_uid_source: Arc<dyn PeerUidSource>,
    ) -> Result<Self, IpcError> {
        validate_client_socket_path(path, expected_uid)?;
        let stream = UnixStream::connect(path).await.map_err(|err| {
            let message = format!("daemon connection failed: {}", err.kind());
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::Interrupted
                    | io::ErrorKind::WouldBlock
            ) {
                IpcError::ipc_failure(message)
            } else {
                IpcError::ipc_failure_permanent(message)
            }
        })?;
        let peer_uid = peer_uid_source.peer_uid(&stream).map_err(|reason| {
            IpcError::ipc_failure_permanent(format!("cannot verify IPC peer identity: {reason}"))
        })?;
        if peer_uid != expected_uid {
            return Err(IpcError::ipc_failure_permanent(
                "IPC peer identity does not match the expected user",
            ));
        }
        Ok(Self::from_stream(stream))
    }

    /// Connect only to an already-running profile daemon.
    ///
    /// Returns `Ok(None)` when the socket path is absent or nothing is
    /// accepting connections (for example a stale socket after a crash), so
    /// cleanup commands can be idempotent without spawning a daemon. Unsafe
    /// socket paths, ownership, permissions and peer-identity mismatches stay
    /// fail-closed errors.
    pub async fn connect_if_running(path: impl AsRef<Path>) -> Result<Option<Self>, IpcError> {
        let path = path.as_ref();
        let expected_uid = crate::store::current_uid().map_err(|error| {
            IpcError::ipc_failure_permanent(format!("cannot determine current user: {error}"))
        })?;
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(IpcError::ipc_failure_permanent(format!(
                    "IPC socket unavailable: {}",
                    err.kind()
                )));
            }
        }
        if let Err(error) = validate_client_socket_path(path, expected_uid) {
            if std::fs::symlink_metadata(path)
                .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
            {
                return Ok(None);
            }
            return Err(error);
        }
        let stream = match UnixStream::connect(path).await {
            Ok(stream) => stream,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                return Ok(None);
            }
            Err(err) => {
                let message = format!("daemon connection failed: {}", err.kind());
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    return Err(IpcError::ipc_failure(message));
                }
                return Err(IpcError::ipc_failure_permanent(message));
            }
        };
        let peer_uid = LinuxPeerUid.peer_uid(&stream).map_err(|reason| {
            IpcError::ipc_failure_permanent(format!("cannot verify IPC peer identity: {reason}"))
        })?;
        if peer_uid != expected_uid {
            return Err(IpcError::ipc_failure_permanent(
                "IPC peer identity does not match the expected user",
            ));
        }
        Ok(Some(Self::from_stream(stream)))
    }

    /// Wrap an existing stream (tests or inherited descriptors).
    pub fn from_stream(stream: UnixStream) -> Self {
        Self {
            stream,
            pending_events: VecDeque::new(),
        }
    }

    /// Send a request with a fresh request ID and mandatory features.
    pub async fn call(&mut self, request: IpcRequest) -> Result<IpcResult, IpcError> {
        let id = RequestId::generate();
        self.call_with_id(id, request).await
    }

    /// Send a request that may receive one non-JSON private frame before its
    /// generic response. Returns the response result and any private frame.
    pub async fn call_with_private(
        &mut self,
        request: IpcRequest,
    ) -> Result<(IpcResult, Option<PrivateFrame>), IpcError> {
        let id = RequestId::generate();
        self.call_inner(id, request, true).await
    }

    /// Send a request with an explicit ID. Duplicate IDs are rejected by the
    /// daemon, so callers must use a new ID per logical request.
    pub async fn call_with_id(
        &mut self,
        id: RequestId,
        request: IpcRequest,
    ) -> Result<IpcResult, IpcError> {
        self.call_inner(id, request, false)
            .await
            .map(|(result, _)| result)
    }

    async fn call_inner(
        &mut self,
        id: RequestId,
        request: IpcRequest,
        allow_private: bool,
    ) -> Result<(IpcResult, Option<PrivateFrame>), IpcError> {
        if request.requires_private_transport() {
            let frame = PrivateRequestFrame::new(id.clone(), request)?;
            self.send_private_request(&frame).await?;
        } else {
            let frame = RequestFrame::new(id.clone(), request);
            self.send_request(&frame).await?;
        }
        let mut private = None;
        loop {
            match self.recv_raw_server_frame().await? {
                RawServerFrame::Private(frame) => {
                    if !allow_private {
                        return Err(IpcError::ipc_failure("unexpected private IPC frame"));
                    }
                    if frame.request_id() != &id {
                        return Err(IpcError::ipc_failure(
                            "private IPC frame request id does not match request id",
                        ));
                    }
                    if private.is_some() {
                        return Err(IpcError::ipc_failure("duplicate private IPC frame"));
                    }
                    private = Some(frame);
                }
                RawServerFrame::Json(boxed) => match *boxed {
                    ServerFrame::Event(event) => {
                        validate_event_protocol(&event)?;
                        if self.pending_events.len() >= MAX_PENDING_CLIENT_EVENTS {
                            return Err(IpcError::ipc_failure("pending IPC event buffer full"));
                        }
                        self.pending_events.push_back(event.event);
                    }
                    ServerFrame::Response(response) => {
                        if response.protocol != IPC_PROTOCOL_VERSION {
                            return Err(IpcError::version_mismatch());
                        }
                        if response.id != id {
                            if let IpcResponse::Error { error } = &response.response
                                && error.code == "IPC_VERSION_MISMATCH"
                            {
                                return Err(error.clone());
                            }
                            return Err(IpcError::ipc_failure(
                                "daemon response id does not match request id",
                            ));
                        }
                        return match response.response {
                            IpcResponse::Ok { result } => Ok((result, private)),
                            IpcResponse::Error { error } => Err(error),
                        };
                    }
                },
            }
        }
    }

    /// Send a pre-built request frame. Secret-bearing requests are routed
    /// through the private non-JSON client frame and never serialized as JSON.
    pub async fn send_request(&mut self, frame: &RequestFrame) -> Result<(), IpcError> {
        if frame.request.requires_private_transport() {
            frame.validate_private_envelope()?;
            let private = PrivateRequestFrame::new(frame.id.clone(), frame.request.clone())?;
            return self.send_private_request(&private).await;
        }
        write_serialized(&mut self.stream, frame).await
    }

    /// Send a private non-JSON secret-bearing request frame.
    pub async fn send_private_request(
        &mut self,
        frame: &PrivateRequestFrame,
    ) -> Result<(), IpcError> {
        let body = frame.encode_body()?;
        write_frame_body(&mut self.stream, &body).await
    }

    async fn recv_raw_server_frame(&mut self) -> Result<RawServerFrame, IpcError> {
        let body = match read_frame_body_zeroizing(&mut self.stream).await {
            Ok(body) => body,
            Err(FrameReadError::Oversized { .. }) => {
                return Err(IpcError::oversized("daemon sent oversized IPC frame"));
            }
            Err(FrameReadError::EmptyFrame) => {
                return Err(IpcError::malformed("daemon sent empty frame"));
            }
            Err(FrameReadError::Malformed(reason)) => {
                return Err(IpcError::malformed(format!(
                    "daemon sent malformed frame: {reason}"
                )));
            }
            Err(FrameReadError::Io(err)) => {
                return Err(IpcError::ipc_failure(format!(
                    "daemon connection closed: {}",
                    err.kind()
                )));
            }
        };
        if body.starts_with(PRIVATE_FRAME_MAGIC) {
            return PrivateFrame::decode_body(&body)
                .map(RawServerFrame::Private)
                .map_err(|_| IpcError::malformed("daemon sent malformed private frame"));
        }
        let frame: ServerFrame = parse_strict(&body[..]).map_err(|_| {
            IpcError::malformed("daemon sent malformed frame: strict IPC schema mismatch")
        })?;
        Ok(RawServerFrame::Json(Box::new(frame)))
    }

    /// Read one response or event frame. A private frame is rejected here;
    /// callers that request private delivery must use [`Self::call_with_private`].
    pub async fn recv_server_frame(&mut self) -> Result<ServerFrame, IpcError> {
        match self.recv_raw_server_frame().await? {
            RawServerFrame::Json(frame) => Ok(*frame),
            RawServerFrame::Private(_) => Err(IpcError::ipc_failure(
                "unexpected private IPC frame while waiting for a JSON frame",
            )),
        }
    }

    /// Return the next queued event or wait for one. A response arriving while
    /// waiting for an event is a protocol error.
    pub async fn next_event(&mut self) -> Result<IpcEvent, IpcError> {
        if let Some(event) = self.pending_events.pop_front() {
            return Ok(event);
        }
        match self.recv_raw_server_frame().await? {
            RawServerFrame::Json(boxed) => match *boxed {
                ServerFrame::Event(event) => {
                    validate_event_protocol(&event)?;
                    Ok(event.event)
                }
                ServerFrame::Response(_) => Err(IpcError::ipc_failure(
                    "unexpected response while waiting for an event",
                )),
            },
            RawServerFrame::Private(_) => Err(IpcError::ipc_failure(
                "unexpected private IPC frame while waiting for an event",
            )),
        }
    }

    /// Number of events buffered while waiting for responses.
    pub fn pending_event_count(&self) -> usize {
        self.pending_events.len()
    }

    /// Poll for a queued event without reading from the socket.
    pub fn try_next_pending_event(&mut self) -> Option<IpcEvent> {
        self.pending_events.pop_front()
    }
}

fn validate_event_protocol(frame: &EventFrame) -> Result<(), IpcError> {
    if frame.protocol != IPC_PROTOCOL_VERSION {
        Err(IpcError::version_mismatch())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SignalingForeignPeer {
        rejected: Arc<tokio::sync::Notify>,
    }

    impl PeerUidSource for SignalingForeignPeer {
        fn peer_uid(&self, _stream: &UnixStream) -> Result<u32, String> {
            self.rejected.notify_one();
            Ok(2000)
        }
    }

    #[tokio::test]
    async fn accept_verified_cancellable_cancels_after_rejected_peer() {
        let path = std::env::temp_dir().join(format!("mxcat-ipc-cancel-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind listener");
        let rejected = Arc::new(tokio::sync::Notify::new());
        let server = IpcServer {
            listener,
            socket_path: path.clone(),
            expected_uid: 1000,
            peer_uid_source: Arc::new(SignalingForeignPeer {
                rejected: rejected.clone(),
            }),
        };
        let client = UnixStream::connect(&path).await.expect("connect");
        let cancel = CancellationToken::new();
        let accept_cancel = cancel.clone();
        let accept =
            tokio::spawn(async move { server.accept_verified_cancellable(&accept_cancel).await });
        tokio::time::timeout(std::time::Duration::from_secs(1), rejected.notified())
            .await
            .expect("rejected peer must be observed");
        let started = tokio::time::Instant::now();
        cancel.cancel();
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), accept)
            .await
            .expect("cancelled accept must return promptly")
            .expect("accept task join")
            .expect("cancelled accept");
        assert!(result.is_none());
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        drop(client);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn private_frame_is_non_json_bounded_and_debug_redacted() {
        let request_id = RequestId::new("req-private-1").expect("id");
        let secret = "SECRET-QR-PAYLOAD-MUST-NOT-APPEAR";
        let frame = PrivateFrame::totp_enrollment_qr(
            request_id.clone(),
            "0123456789abcdef0123456789abcdef",
            SecretText::new(secret),
        )
        .expect("frame");
        let body = frame.encode_body().expect("encode");
        assert!(body.starts_with(PRIVATE_FRAME_MAGIC));
        assert_ne!(body.first(), Some(&b'{'));
        assert!(!String::from_utf8_lossy(&body).contains("\"type\""));
        let debug = format!("{frame:?}");
        assert!(!debug.contains(secret));
        assert!(debug.contains("<redacted>"));
        let decoded = PrivateFrame::decode_body(&body).expect("decode");
        assert_eq!(decoded.request_id(), &request_id);
        assert_eq!(decoded.enrollment_id(), "0123456789abcdef0123456789abcdef");
        assert_eq!(decoded.kind(), "totp_enrollment_qr");
        assert_eq!(decoded.payload().expose(), secret);
        assert!(PrivateFrame::decode_body(b"{}").is_err());
        let mut trailing = body.to_vec();
        trailing.push(0);
        assert!(PrivateFrame::decode_body(&trailing).is_err());
    }

    #[test]
    fn recovery_confirmation_flag_is_invalid_for_normal_rotation() {
        let request = IpcRequest::TotpRotateBegin {
            name: "work".into(),
            issuer: None,
            account: None,
            current_code: Some(SecretText::new("012345")),
            recovery: false,
            confirm_recovery: true,
            reauth: Some(SecretText::new("SECRET-PASSPHRASE")),
        };
        let error = request
            .validate()
            .expect_err("invalid recovery combination");
        assert_eq!(error.code, "INVALID_REQUEST");
        assert_eq!(
            IpcRequest::TotpRotateBegin {
                name: "work".into(),
                issuer: None,
                account: None,
                current_code: None,
                recovery: true,
                confirm_recovery: false,
                reauth: None,
            }
            .validate()
            .expect_err("unconfirmed recovery")
            .code,
            "INVALID_REQUEST"
        );
    }

    fn secret_requests() -> Vec<IpcRequest> {
        vec![
            IpcRequest::Login {
                user: "@alice:example.org".into(),
                homeserver: Some("https://matrix.example.org".into()),
                passphrase: Some(SecretText::new("SECRET-PASSPHRASE")),
                strict_isolation: true,
                device_name: Some("mxcat on my-laptop".into()),
            },
            IpcRequest::Unlock {
                passphrase: SecretText::new("SECRET-PASSPHRASE"),
            },
            IpcRequest::TotpInitConfirm {
                enrollment_id: "a".repeat(32),
                nonce: "b".repeat(32),
                code: SecretText::new("012345"),
            },
            IpcRequest::TotpVerify {
                name: "work".into(),
                code: SecretText::new("012345"),
            },
            IpcRequest::TotpRotateBegin {
                name: "work".into(),
                issuer: Some("mxcat".into()),
                account: Some("laptop".into()),
                current_code: Some(SecretText::new("012345")),
                recovery: false,
                confirm_recovery: false,
                reauth: Some(SecretText::new("SECRET-PASSPHRASE")),
            },
            IpcRequest::TotpRotateConfirm {
                enrollment_id: "a".repeat(32),
                nonce: "b".repeat(32),
                code: SecretText::new("012345"),
            },
            IpcRequest::TotpRemove {
                name: "work".into(),
                code: SecretText::new("012345"),
                confirmed: true,
            },
            IpcRequest::TotpBind {
                service: "foo".into(),
                factor: "work".into(),
                reauth: Some(SecretText::new("SECRET-PASSPHRASE")),
            },
            IpcRequest::TotpUnbind {
                service: "foo".into(),
                reauth: Some(SecretText::new("SECRET-PASSPHRASE")),
                confirmed: true,
            },
            IpcRequest::TotpRespond {
                job: "job-1".into(),
                nonce: "c".repeat(32),
                code: SecretText::new("012345"),
            },
        ]
    }

    #[test]
    fn private_client_frames_transport_secrets_without_json_and_fail_closed() {
        for (index, request) in secret_requests().into_iter().enumerate() {
            assert!(request.requires_private_transport());
            let id = RequestId::new(&format!("req-private-{index}")).expect("id");
            let frame = PrivateRequestFrame::new(id.clone(), request.clone()).expect("frame");
            let debug = format!("{frame:?}");
            assert!(
                !debug.contains("012345") && !debug.contains("SECRET-PASSPHRASE"),
                "private request Debug leaked: {debug}"
            );
            let body = frame.encode_body().expect("encode");
            assert!(body.starts_with(PRIVATE_REQUEST_MAGIC));
            assert!(!String::from_utf8_lossy(&body).contains("\"op\""));
            let decoded = PrivateRequestFrame::decode_body(&body).expect("decode");
            assert_eq!(decoded.request_id(), &id);
            assert_eq!(decoded.request(), &request);
            // JSON serialization of the same request omits every secret field.
            let json = serde_json::to_string(&RequestFrame::new(id.clone(), request.clone()))
                .expect("json metadata");
            assert!(
                !json.contains("012345") && !json.contains("SECRET-PASSPHRASE"),
                "JSON leaked secret: {json}"
            );
            // Generic JSON reception is rejected for every secret-bearing kind.
            let wire = encode_frame(&RequestFrame::new(id, request)).expect("json frame");
            let decoded_json = decode_frame::<RequestFrame>(&wire);
            if let Ok(frame) = decoded_json {
                // A secret-bearing kind without optional fields may parse, but
                // the daemon request decoder must reject it.
                assert!(decode_client_request_frame(&wire[4..]).is_err());
                assert!(frame.request.requires_private_transport());
            } else {
                // Optional secret fields omitted from JSON can mismatch the
                // canonical form; both paths fail closed.
            }
            let mut truncated = body.to_vec();
            truncated.pop();
            assert!(PrivateRequestFrame::decode_body(&truncated).is_err());
            let mut trailing = body.to_vec();
            trailing.push(0);
            assert!(PrivateRequestFrame::decode_body(&trailing).is_err());
            let mut wrong_magic = body.to_vec();
            wrong_magic[0] ^= 0xff;
            assert!(PrivateRequestFrame::decode_body(&wrong_magic).is_err());
        }
        // Non-secret requests cannot use the private client frame.
        assert!(PrivateRequestFrame::new(RequestId::new("x").unwrap(), IpcRequest::Ping).is_err());
        // Version and kind bytes are strict.
        let mut body = PrivateRequestFrame::new(
            RequestId::new("version").unwrap(),
            IpcRequest::Unlock {
                passphrase: SecretText::new("x"),
            },
        )
        .unwrap()
        .encode_body()
        .unwrap()
        .to_vec();
        let version_offset = PRIVATE_REQUEST_MAGIC.len();
        body[version_offset] = 2;
        body[version_offset + 1] = 0;
        assert_eq!(
            PrivateRequestFrame::decode_body(&body).unwrap_err().code,
            "IPC_VERSION_MISMATCH"
        );
    }

    #[test]
    fn private_login_preserves_optional_device_name_and_accepts_legacy_frames() {
        let base = IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: Some(SecretText::new("SECRET-PASSPHRASE")),
            strict_isolation: false,
            device_name: None,
        };
        let body = PrivateRequestFrame::new(RequestId::new("legacy-login").unwrap(), base.clone())
            .unwrap()
            .encode_body()
            .unwrap();
        let decoded = PrivateRequestFrame::decode_body(&body).expect("legacy private login");
        assert_eq!(decoded.request(), &base);

        let named = IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: Some(SecretText::new("SECRET-PASSPHRASE")),
            strict_isolation: false,
            device_name: Some("mxcat on my-laptop".into()),
        };
        let body = PrivateRequestFrame::new(RequestId::new("named-login").unwrap(), named.clone())
            .unwrap()
            .encode_body()
            .unwrap();
        let decoded = PrivateRequestFrame::decode_body(&body).expect("named private login");
        assert_eq!(decoded.request(), &named);
        let IpcRequest::Login { device_name, .. } = decoded.request() else {
            panic!("expected login");
        };
        assert_eq!(device_name.as_deref(), Some("mxcat on my-laptop"));
    }

    #[test]
    fn private_login_rejects_ambiguous_device_name_markers_and_trailing_bytes() {
        let login = IpcRequest::Login {
            user: "@alice:example.org".into(),
            homeserver: None,
            passphrase: Some(SecretText::new("SECRET-PASSPHRASE")),
            strict_isolation: true,
            device_name: None,
        };
        let body = PrivateRequestFrame::new(RequestId::new("trailing-login").unwrap(), login)
            .unwrap()
            .encode_body()
            .unwrap();
        for trailing in [0x00u8, 0x01u8] {
            let mut malformed = (*body).clone();
            malformed.push(trailing);
            let error = PrivateRequestFrame::decode_body(&malformed)
                .expect_err("ambiguous login trailer must be rejected");
            assert_eq!(error.code, "MALFORMED_FRAME");
        }
    }

    #[test]
    fn private_frames_reserve_exact_capacity_before_secret_fields() {
        let login = IpcRequest::Login {
            user: "u".repeat(512),
            homeserver: Some("h".repeat(1024)),
            passphrase: Some(SecretText::new("p".repeat(1024))),
            strict_isolation: true,
            device_name: Some("d".repeat(400)),
        };
        let rotate = IpcRequest::TotpRotateBegin {
            name: "n".repeat(256),
            issuer: Some("i".repeat(256)),
            account: Some("a".repeat(512)),
            current_code: Some(SecretText::new("7".repeat(16))),
            recovery: true,
            confirm_recovery: true,
            reauth: Some(SecretText::new("r".repeat(1024))),
        };
        for (label, request) in [("login", login), ("rotate", rotate)] {
            let id = RequestId::new(&format!("max-{label}")).unwrap();
            let frame = PrivateRequestFrame::new(id, request.clone()).unwrap();
            let body = frame.encode_body().expect("encode max private frame");
            assert_eq!(
                body.capacity(),
                body.len(),
                "private frame must reserve its exact encoded size before secrets"
            );
            let decoded = PrivateRequestFrame::decode_body(&body).expect("decode max frame");
            assert_eq!(decoded.request(), &request);
        }
    }

    struct OversizedThenPongHandler {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl IpcConnectionHandler for OversizedThenPongHandler {
        fn handle_request<'a>(
            &'a self,
            _ctx: &'a ConnectionContext,
            _frame: RequestFrame,
        ) -> HandlerFuture<'a> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let server_version = if call == 0 {
                    "x".repeat(MAX_IPC_FRAME_BYTES + 1024)
                } else {
                    "alive".to_owned()
                };
                HandlerReply::json(IpcResponse::Ok {
                    result: IpcResult::Pong {
                        server_version,
                        protocol: IPC_PROTOCOL_VERSION,
                        supported_features: Vec::new(),
                    },
                })
            })
        }
    }

    struct AlwaysPongHandler;

    impl IpcConnectionHandler for AlwaysPongHandler {
        fn handle_request<'a>(
            &'a self,
            _ctx: &'a ConnectionContext,
            _frame: RequestFrame,
        ) -> HandlerFuture<'a> {
            Box::pin(async {
                HandlerReply::json(IpcResponse::Ok {
                    result: IpcResult::Pong {
                        server_version: "alive".to_owned(),
                        protocol: IPC_PROTOCOL_VERSION,
                        supported_features: Vec::new(),
                    },
                })
            })
        }
    }

    fn test_connection_context(
        connection_id: u64,
    ) -> (ConnectionContext, mpsc::Receiver<IpcEvent>) {
        let (event_tx, event_rx) = mpsc::channel(4);
        (
            ConnectionContext {
                connection_id,
                peer_uid: 0,
                profile: "test".into(),
                events: EventSink::new(event_tx),
                disconnect: CancellationToken::new(),
            },
            event_rx,
        )
    }

    #[tokio::test]
    async fn oversized_handler_response_returns_structured_error_and_keeps_connection_alive() {
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let (ctx, event_rx) = test_connection_context(1);
        let handler = Arc::new(OversizedThenPongHandler {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let serve = tokio::spawn(serve_connection(
            server_stream,
            ctx,
            event_rx,
            handler,
            IpcConnectionConfig::default(),
            CancellationToken::new(),
        ));
        let mut client = IpcClient::from_stream(client_stream);
        let first = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.call_with_id(
                RequestId::new("oversized-response").unwrap(),
                IpcRequest::Ping,
            ),
        )
        .await
        .expect("response timeout")
        .expect_err("oversized response must produce a structured error");
        assert_eq!(first.code, "OVERSIZED_FRAME");
        let second = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.call(IpcRequest::Ping),
        )
        .await
        .expect("follow-up timeout")
        .expect("follow-up ping succeeds on the same connection");
        assert!(
            matches!(second, IpcResult::Pong { server_version, .. } if server_version == "alive")
        );
        drop(client);
        tokio::time::timeout(std::time::Duration::from_secs(2), serve)
            .await
            .expect("serve shutdown timeout")
            .expect("serve join");
    }

    #[tokio::test]
    async fn oversized_event_is_dropped_without_closing_connection() {
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let (ctx, event_rx) = test_connection_context(2);
        assert!(ctx.events.try_send(IpcEvent::JobEnded {
            job: "j".repeat(MAX_IPC_FRAME_BYTES + 1024),
            status: "failed".into(),
            error: None,
        }));
        let serve = tokio::spawn(serve_connection(
            server_stream,
            ctx,
            event_rx,
            Arc::new(AlwaysPongHandler),
            IpcConnectionConfig::default(),
            CancellationToken::new(),
        ));
        let mut client = IpcClient::from_stream(client_stream);
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.call(IpcRequest::Ping),
        )
        .await
        .expect("response timeout after oversized event")
        .expect("connection survives oversized event");
        assert!(
            matches!(response, IpcResult::Pong { server_version, .. } if server_version == "alive")
        );
        drop(client);
        tokio::time::timeout(std::time::Duration::from_secs(2), serve)
            .await
            .expect("serve shutdown timeout")
            .expect("serve join");
    }

    struct PendingHandler {
        started: Arc<tokio::sync::Notify>,
        disconnected: Arc<std::sync::atomic::AtomicBool>,
    }

    impl IpcConnectionHandler for PendingHandler {
        fn handle_request<'a>(
            &'a self,
            _ctx: &'a ConnectionContext,
            _frame: RequestFrame,
        ) -> HandlerFuture<'a> {
            let started = self.started.clone();
            Box::pin(async move {
                started.notify_one();
                std::future::pending::<HandlerReply>().await
            })
        }

        fn on_disconnect<'a>(&'a self, _ctx: &'a ConnectionContext) -> DisconnectFuture<'a> {
            let disconnected = self.disconnected.clone();
            Box::pin(async move {
                disconnected.store(true, Ordering::SeqCst);
            })
        }
    }

    #[tokio::test]
    async fn handler_events_drain_and_peer_disconnect_cancels_in_flight_work() {
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let (event_tx, event_rx) = mpsc::channel(4);
        let disconnect = CancellationToken::new();
        let ctx = ConnectionContext {
            connection_id: 1,
            peer_uid: 0,
            profile: "test".into(),
            events: EventSink::new(event_tx),
            disconnect: disconnect.clone(),
        };
        let events = ctx.events.clone();
        let started = Arc::new(tokio::sync::Notify::new());
        let disconnected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handler = Arc::new(PendingHandler {
            started: started.clone(),
            disconnected: disconnected.clone(),
        });
        let serve = tokio::spawn(serve_connection(
            server_stream,
            ctx,
            event_rx,
            handler,
            IpcConnectionConfig::default(),
            CancellationToken::new(),
        ));
        let mut client = IpcClient::from_stream(client_stream);
        let frame = RequestFrame::new(RequestId::new("slow-handler").unwrap(), IpcRequest::Ping);
        client.send_request(&frame).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), started.notified())
            .await
            .expect("handler started");
        assert!(events.try_send(IpcEvent::JobState {
            job: "l1".into(),
            name: Some("w".into()),
            role: Some("listener".into()),
            state: "active".into(),
        }));
        let event = tokio::time::timeout(std::time::Duration::from_secs(2), client.next_event())
            .await
            .expect("event timeout while handler is running")
            .expect("event delivered during handler");
        assert!(matches!(event, IpcEvent::JobState { state, .. } if state == "active"));
        drop(client);
        tokio::time::timeout(std::time::Duration::from_secs(2), serve)
            .await
            .expect("disconnect cleanup timeout")
            .expect("serve connection task");
        assert!(disconnect.is_cancelled());
        assert!(disconnected.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn pipelined_frames_do_not_block_peer_disconnect_while_handler_pending() {
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let (event_tx, event_rx) = mpsc::channel(4);
        let disconnect = CancellationToken::new();
        let ctx = ConnectionContext {
            connection_id: 1,
            peer_uid: 0,
            profile: "test".into(),
            events: EventSink::new(event_tx),
            disconnect: disconnect.clone(),
        };
        let started = Arc::new(tokio::sync::Notify::new());
        let disconnected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handler = Arc::new(PendingHandler {
            started: started.clone(),
            disconnected: disconnected.clone(),
        });
        let serve = tokio::spawn(serve_connection(
            server_stream,
            ctx,
            event_rx,
            handler,
            IpcConnectionConfig::default(),
            CancellationToken::new(),
        ));
        let mut client = IpcClient::from_stream(client_stream);
        let first = RequestFrame::new(RequestId::new("slow-handler").unwrap(), IpcRequest::Ping);
        client.send_request(&first).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), started.notified())
            .await
            .expect("handler started");
        // One request is held by the pending handler; the next four fill the
        // bounded frame queue and the sixth must not block EOF detection.
        for index in 2..=6 {
            let frame = RequestFrame::new(
                RequestId::new(&format!("pipelined-{index}")).unwrap(),
                IpcRequest::Ping,
            );
            client.send_request(&frame).await.unwrap();
        }
        drop(client);
        tokio::time::timeout(std::time::Duration::from_secs(2), serve)
            .await
            .expect("serve exit timeout after peer disconnect")
            .expect("serve connection task");
        assert!(disconnect.is_cancelled());
        assert!(
            disconnected.load(Ordering::SeqCst),
            "on_disconnect must run after peer closes"
        );
    }

    #[test]
    fn strict_json_rejects_duplicate_keys_and_secret_json() {
        let duplicate = br#"{"protocol":1,"id":"dup","required_features":[],"request":{"op":"ping","op":"ping"}}"#;
        assert!(parse_strict::<RequestFrame>(duplicate).is_err());
        let secret_json = br#"{"protocol":1,"id":"sec","required_features":["login.device-code.v1"],"request":{"op":"login","user":"@a:b"}}"#;
        assert_eq!(
            decode_client_request_frame(secret_json).unwrap_err().code,
            "INVALID_REQUEST"
        );
        let inline_secret = br#"{"protocol":1,"id":"sec2","required_features":["login.device-code.v1"],"request":{"op":"login","user":"@a:b","passphrase":"SECRET-PASSPHRASE"}}"#;
        assert!(decode_client_request_frame(inline_secret).is_err());
        assert!(
            !format!(
                "{:?}",
                IpcRequest::Login {
                    user: "@a:b".into(),
                    homeserver: None,
                    passphrase: Some(SecretText::new("SECRET-PASSPHRASE")),
                    strict_isolation: false,
                    device_name: None,
                }
            )
            .contains("SECRET-PASSPHRASE")
        );
    }

    fn minimal_listen_wire() -> ListenRequest {
        ListenRequest {
            name: "foo".into(),
            target: "127.0.0.1:18080".into(),
            mode: ListenerModeWire::Exclusive,
            max_clients: None,
            heartbeat_ms: 20_000,
            timeout_ms: 120_000,
            handshake_timeout_ms: 30_000,
            ice: IcePolicyWire {
                no_stun: true,
                ..IcePolicyWire::default()
            },
        }
    }

    #[test]
    fn matrix_listen_wire_rejects_timing_above_protocol_maxima() {
        let base = minimal_listen_wire();
        base.validate().expect("baseline request is valid");

        let mut heartbeat = base.clone();
        heartbeat.heartbeat_ms = MAX_HEARTBEAT_MS + 1;
        heartbeat.timeout_ms = MAX_LEASE_TIMEOUT_MS;
        assert_eq!(heartbeat.validate().unwrap_err().code, "INVALID_REQUEST");

        let mut lease = base.clone();
        lease.timeout_ms = MAX_LEASE_TIMEOUT_MS + 1;
        assert_eq!(lease.validate().unwrap_err().code, "INVALID_REQUEST");

        let mut handshake = base;
        handshake.handshake_timeout_ms = MAX_HANDSHAKE_LIMIT_MS + 1;
        assert_eq!(handshake.validate().unwrap_err().code, "INVALID_REQUEST");
    }

    #[test]
    fn doctor_wire_requires_absolute_config_path() {
        let relative = IpcRequest::Doctor {
            network: false,
            config_path: Some(WirePath {
                text: "relative/config.toml".into(),
                raw_hex: None,
            }),
        };
        let error = relative.validate().expect_err("relative path must fail");
        assert_eq!(error.code, "INVALID_REQUEST");

        let absolute = IpcRequest::Doctor {
            network: false,
            config_path: Some(WirePath {
                text: "/tmp/mxcat/config.toml".into(),
                raw_hex: None,
            }),
        };
        absolute.validate().expect("absolute path is accepted");
    }

    #[test]
    fn connect_wire_caps_discovery_timeout_at_protocol_maximum() {
        let base = ConnectRequest {
            name: "foo".into(),
            bind: None,
            interface: None,
            port: None,
            allow_from: Vec::new(),
            device: None,
            wait_ms: 0,
            discovery_timeout_ms: MAX_DISCOVERY_TIMEOUT_MS,
            ice: IcePolicyWire {
                no_stun: true,
                ..IcePolicyWire::default()
            },
        };
        base.validate()
            .expect("maximum discovery timeout must be accepted");

        let mut over = base.clone();
        over.discovery_timeout_ms = MAX_DISCOVERY_TIMEOUT_MS + 1;
        assert_eq!(over.validate().unwrap_err().code, "INVALID_REQUEST");

        let mut zero = base;
        zero.discovery_timeout_ms = 0;
        assert_eq!(zero.validate().unwrap_err().code, "INVALID_REQUEST");
    }

    #[test]
    fn ice_wire_rejects_relay_only_with_explicit_stun() {
        let mut relay = IcePolicyWire {
            stun: Vec::new(),
            no_stun: true,
            turn: TurnModeWire::Matrix,
            relay_only: true,
            ..IcePolicyWire::default()
        };
        relay.validate().expect("relay-only without STUN is valid");

        relay.stun = vec!["stun:stun.internal.example:3478".into()];
        relay.no_stun = false;
        let error = relay
            .validate()
            .expect_err("relay-only with explicit STUN list must fail");
        assert_eq!(error.code, "INVALID_REQUEST");
        assert!(error.message.contains("explicit stun"));
    }

    fn job_state_event(job: &str, state: &str) -> IpcEvent {
        IpcEvent::JobState {
            job: job.to_owned(),
            name: None,
            role: None,
            state: state.to_owned(),
        }
    }

    fn stats_event(job: &str) -> IpcEvent {
        IpcEvent::Stats {
            job: job.to_owned(),
            streams: 0,
            bytes_in: 0,
            bytes_out: 0,
        }
    }

    #[test]
    fn event_sink_priority_fallback_is_bounded_and_preserves_droppable_full() {
        let (normal_tx, mut normal_rx) = mpsc::channel(1);
        let (priority_tx, mut priority_rx) = mpsc::channel(1);
        let sink = EventSink::new_with_critical(normal_tx, priority_tx);

        assert_eq!(
            sink.offer(job_state_event("normal", "one"), false),
            EventSendOutcome::Sent
        );
        assert_eq!(
            sink.offer(stats_event("normal"), true),
            EventSendOutcome::Full,
            "droppable events must not use the priority fallback"
        );
        assert!(
            priority_rx.try_recv().is_err(),
            "droppable event leaked into priority queue"
        );
        assert_eq!(
            sink.offer(job_state_event("priority", "one"), false),
            EventSendOutcome::Sent
        );
        assert_eq!(
            sink.offer(job_state_event("priority", "two"), false),
            EventSendOutcome::Full,
            "priority fallback must stay bounded"
        );

        assert!(matches!(
            normal_rx.try_recv().unwrap(),
            IpcEvent::JobState { job, .. } if job == "normal"
        ));
        assert!(matches!(
            priority_rx.try_recv().unwrap(),
            IpcEvent::JobState { job, state, .. } if job == "priority" && state == "one"
        ));
        assert!(priority_rx.try_recv().is_err());

        assert_eq!(
            sink.offer(job_state_event("normal", "two"), false),
            EventSendOutcome::Sent
        );
        drop(priority_rx);
        assert_eq!(
            sink.offer(job_state_event("priority", "three"), false),
            EventSendOutcome::Closed
        );
    }

    #[tokio::test]
    async fn priority_events_are_written_before_buffered_events() {
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let (normal_tx, normal_rx) = mpsc::channel(4);
        let (priority_tx, priority_rx) = mpsc::channel(4);
        normal_tx
            .try_send(job_state_event("normal", "first"))
            .unwrap();
        normal_tx
            .try_send(job_state_event("normal", "second"))
            .unwrap();
        priority_tx
            .try_send(job_state_event("priority", "first"))
            .unwrap();
        priority_tx
            .try_send(job_state_event("priority", "second"))
            .unwrap();
        let disconnect = CancellationToken::new();
        let ctx = ConnectionContext {
            connection_id: 1,
            peer_uid: 0,
            profile: "test".into(),
            events: EventSink::new_with_critical(normal_tx, priority_tx),
            disconnect,
        };
        let started = Arc::new(tokio::sync::Notify::new());
        let disconnected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handler = Arc::new(PendingHandler {
            started,
            disconnected,
        });
        let shutdown = CancellationToken::new();
        let serve = tokio::spawn(serve_connection_with_priority(
            server_stream,
            ctx,
            normal_rx,
            priority_rx,
            handler,
            IpcConnectionConfig::default(),
            shutdown.clone(),
        ));
        let mut client = IpcClient::from_stream(client_stream);
        for (expected_job, expected_state) in [
            ("priority", "first"),
            ("priority", "second"),
            ("normal", "first"),
            ("normal", "second"),
        ] {
            let event =
                tokio::time::timeout(std::time::Duration::from_secs(2), client.next_event())
                    .await
                    .expect("event timeout")
                    .expect("event delivered");
            match event {
                IpcEvent::JobState { job, state, .. } => {
                    assert_eq!(job, expected_job);
                    assert_eq!(state, expected_state);
                }
                other => panic!("unexpected event: {other:?}"),
            }
        }
        drop(client);
        shutdown.cancel();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), serve).await;
    }
}
