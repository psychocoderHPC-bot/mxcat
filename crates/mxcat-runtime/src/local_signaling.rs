// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Feature-gated local signaling runtime contract.
//!
//! This module contains the IPC wire specifications, validation and status
//! types for explicit `direct`/`mdns` local signaling jobs and discovery. The
//! transport, mutual-TLS identity, WebRTC policy and mDNS drivers live in the
//! `runtime` submodule and are compiled only with the `local-signaling` Cargo
//! feature. Wire validation always runs so a feature-off daemon rejects local
//! commands with a stable typed error instead of falling back to Matrix.

use std::fmt;

use mxcat_core::model::InterfaceName;
use mxcat_core::{
    self as core, CoreError, CoreResult, IdentityDir, IpFamily, MdnsSignalPort, PeerEndpoint,
    SignalBind, SignalingMode, SignalingRole, SignalingSpec, SourcePrefix, StunPolicy, TurnMode,
};
use mxcat_protocol::{MAX_HANDSHAKE_LIMIT_MS, MAX_HEARTBEAT_MS, MAX_LEASE_TIMEOUT_MS};
use serde::{Deserialize, Serialize};

use crate::ipc::{
    ConnectRequest, IcePolicyWire, IpFamilyWire, IpcError, ListenRequest, ListenerModeWire,
    TurnModeWire,
};

/// Capability feature advertised when local signaling is compiled in.
pub const FEATURE_LOCAL_SIGNALING_V1: &str = "signaling.local.v1";
/// Stable error code returned when the daemon lacks the local-signaling feature.
pub const LOCAL_SIGNALING_UNSUPPORTED_CODE: &str = "LOCAL_SIGNALING_UNSUPPORTED";
/// Fixed local grant handshake deadline.
pub const LOCAL_HANDSHAKE_TIMEOUT_MS: u64 = 30_000;
/// Fixed local control heartbeat interval.
pub const LOCAL_HEARTBEAT_MS: u64 = 20_000;
/// Fixed local session lease timeout.
pub const LOCAL_LEASE_TIMEOUT_MS: u64 = 120_000;

/// Explicit signaling mode wire selector for local requests.
///
/// `matrix` is represented so shared clients can reject it explicitly for
/// local requests; local commands never fall back to Matrix signaling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum LocalSignalingSpecWire {
    /// Matrix signaling is not valid for a local request.
    Matrix,
    /// Explicit authenticated direct signaling endpoint.
    Direct {
        /// Direct listener signaling bind `IP:PORT`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal_bind: Option<String>,
        /// Direct connector/discover peer `IP:PORT`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer: Option<String>,
        /// Optional selected ICE interface.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ice_interface: Option<String>,
        /// Local identity directory path.
        identity_dir: String,
        /// Startup deadline for connect/discover.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        startup_timeout_ms: Option<u64>,
        /// Optional local candidate subnets.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        local_subnets: Vec<String>,
        /// Optional remote candidate subnets.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        remote_subnets: Vec<String>,
    },
    /// DNS-SD discovery plus authenticated direct signaling.
    Mdns {
        /// Selected multicast interface.
        signal_interface: String,
        /// Optional mDNS listener signaling port (0 requests ephemeral).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal_port: Option<u16>,
        /// Optional selected ICE interface (defaults to signal interface).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ice_interface: Option<String>,
        /// Local identity directory path.
        identity_dir: String,
        /// Startup deadline for connect/discover.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        startup_timeout_ms: Option<u64>,
        /// Optional configured lab subnet.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lab_subnet: Option<String>,
        /// Optional local candidate subnets.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        local_subnets: Vec<String>,
        /// Optional remote candidate subnets.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        remote_subnets: Vec<String>,
    },
}

/// Wire listen request for explicit local signaling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalListenRequest {
    /// Service name.
    pub name: String,
    /// Fixed local target `HOST:PORT`.
    pub target: String,
    /// Exclusive or multi mode.
    pub mode: ListenerModeWire,
    /// Multi capacity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_clients: Option<u16>,
    /// Heartbeat interval in milliseconds.
    pub heartbeat_ms: u64,
    /// Lease timeout in milliseconds.
    pub timeout_ms: u64,
    /// Handshake deadline in milliseconds.
    pub handshake_timeout_ms: u64,
    /// ICE/network policy requested by the client (local policy rejects STUN/TURN/relay).
    pub ice: IcePolicyWire,
    /// Explicit local signaling specification.
    pub signaling: LocalSignalingSpecWire,
    /// Optional requested authorization method (only `local-mtls-v1` is valid).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_method: Option<String>,
}

/// Wire connect request for explicit local signaling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConnectRequest {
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
    /// Optional Matrix device pin (rejected for local signaling).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Busy wait budget in milliseconds (zero allowed).
    pub wait_ms: u64,
    /// Discovery timeout in milliseconds.
    pub discovery_timeout_ms: u64,
    /// ICE/network policy requested by the client (local policy rejects STUN/TURN/relay).
    pub ice: IcePolicyWire,
    /// Explicit local signaling specification.
    pub signaling: LocalSignalingSpecWire,
    /// Optional requested authorization method (only `local-mtls-v1` is valid).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_method: Option<String>,
}

/// Resolved local signaling specification used by the runtime driver.
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "local-signaling"), allow(dead_code))]
pub(crate) struct ResolvedLocalSpec {
    pub spec: SignalingSpec,
    pub mode: SignalingMode,
    pub ice: core::IcePolicy,
    pub identity_dir: IdentityDir,
    pub ice_interface: Option<InterfaceName>,
    pub bind: Option<SignalBind>,
    pub peer: Option<PeerEndpoint>,
    pub signal_interface: Option<InterfaceName>,
    pub signal_port: Option<MdnsSignalPort>,
    pub lab_subnet: Option<SourcePrefix>,
    pub local_subnets: Vec<String>,
    pub remote_subnets: Vec<String>,
    pub test_loopback: bool,
}

/// Runtime-local status snapshot reported by a local signaling job.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalJobStatus {
    /// Backend label (`direct` or `mdns`).
    pub backend: String,
    /// Authenticated principal kind (`local`).
    pub principal_kind: String,
    /// Owner-only bound or peer signaling endpoint.
    pub signaling_endpoint: Option<String>,
    /// Signaling port (non-address metadata).
    pub signaling_port: Option<u16>,
    /// Selected multicast interface for mDNS.
    pub signal_interface: Option<String>,
    /// Selected ICE interface.
    pub ice_interface: Option<String>,
    /// Selected pair local candidate type.
    pub selected_pair_local_type: Option<String>,
    /// Selected pair remote candidate type.
    pub selected_pair_remote_type: Option<String>,
    /// Selected pair local interface.
    pub selected_pair_local_interface: Option<String>,
    /// Selected pair local address (owner-only).
    pub selected_pair_local_address: Option<String>,
    /// Selected pair remote address (owner-only).
    pub selected_pair_remote_address: Option<String>,
    /// Effective downstream TCP bind address (owner-only).
    pub effective_tcp_bind: Option<String>,
    /// Active local sessions.
    pub sessions: u32,
    /// Accepted local sessions or accepted local TCP sources.
    pub accepted: u64,
    /// Denied local sessions or denied local TCP sources.
    pub denied: u64,
    /// Listener OPEN requests.
    pub open_requests: u64,
    /// Listener target dial attempts.
    pub target_dials: u64,
    /// Stable last error code, if any.
    pub last_error_code: Option<String>,
}

impl LocalJobStatus {
    /// Initial status for a local job with no endpoint yet.
    pub fn new(mode: SignalingMode) -> Self {
        Self {
            backend: mode.as_str().to_owned(),
            principal_kind: core::PrincipalKind::Local.as_str().to_owned(),
            ..Self::default()
        }
    }
}

/// Local engine command request handled without Matrix store access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalEngineRequest {
    /// Discovery-only query for one exact local service.
    Discover {
        /// Service name to query.
        name: String,
        /// Explicit local signaling specification.
        signaling: LocalSignalingSpecWire,
    },
}

/// Local job specification passed to the engine outside Matrix `JobSpec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalJobSpec {
    /// Persistent local listener job.
    Listen(LocalListenRequest),
    /// Foreground local connector job.
    Connect(LocalConnectRequest),
}

impl LocalJobSpec {
    /// Service name.
    pub fn name(&self) -> &str {
        match self {
            Self::Listen(request) => &request.name,
            Self::Connect(request) => &request.name,
        }
    }

    /// Signaling mode for this local job.
    pub fn mode(&self) -> Result<SignalingMode, IpcError> {
        let signaling = match self {
            Self::Listen(request) => &request.signaling,
            Self::Connect(request) => &request.signaling,
        };
        Ok(match signaling {
            LocalSignalingSpecWire::Direct { .. } => SignalingMode::Direct,
            LocalSignalingSpecWire::Mdns { .. } => SignalingMode::Mdns,
            LocalSignalingSpecWire::Matrix => SignalingMode::Matrix,
        })
    }

    /// Revalidate the entire local request with the production policy.
    pub fn validate(&self) -> Result<(), IpcError> {
        self.validate_with_test_harness(false)
    }

    /// Revalidate with daemon-internal test-harness policy.
    pub(crate) fn validate_with_test_harness(&self, test_harness: bool) -> Result<(), IpcError> {
        match self {
            Self::Listen(request) => request.validate_with_test_harness(test_harness),
            Self::Connect(request) => request.validate_with_test_harness(test_harness),
        }
    }
}

/// Typed error for a build without the local-signaling feature.
pub fn unsupported_ipc_error() -> IpcError {
    let mut error = IpcError::new(
        LOCAL_SIGNALING_UNSUPPORTED_CODE,
        "local signaling is not enabled in this mxcat build",
        core::ExitStatus::AuthorizationDenied,
        false,
    );
    error.recovery = Some(
        "Rebuild mxcat with the `local-signaling` Cargo feature to use direct or mdns mode.".into(),
    );
    error
}

fn core_ipc(error: CoreError) -> IpcError {
    IpcError::from_core(&error)
}

fn wire_family(family: IpFamilyWire) -> IpFamily {
    match family {
        IpFamilyWire::Auto => IpFamily::Any,
        IpFamilyWire::Ipv4 => IpFamily::V4,
        IpFamilyWire::Ipv6 => IpFamily::V6,
    }
}

/// Validate local ICE policy: no explicit STUN, no TURN, no relay-only and
/// local modes default to STUN disabled.
pub fn local_ice_policy(policy: &IcePolicyWire) -> CoreResult<core::IcePolicy> {
    if policy.no_stun && !policy.stun.is_empty() {
        return Err(CoreError::invalid_spec(
            "no_stun conflicts with an explicit stun list",
        ));
    }
    if policy.stun.len() > 16 {
        return Err(CoreError::invalid_spec("too many stun entries"));
    }
    for uri in &policy.stun {
        if uri.len() > 256 {
            return Err(CoreError::invalid_spec("stun URI too long"));
        }
        core::StunUri::parse(uri)?;
    }
    if policy.relay_only {
        return Err(CoreError::local_policy_unsupported(
            "local signaling rejects --relay-only",
        ));
    }
    if !matches!(policy.turn, TurnModeWire::Off) {
        return Err(CoreError::local_policy_unsupported(
            "local signaling requires --turn off",
        ));
    }
    if !policy.stun.is_empty() {
        return Err(CoreError::local_policy_unsupported(
            "local signaling rejects explicit --stun URIs",
        ));
    }
    core::IcePolicy::new(
        StunPolicy::Disabled,
        TurnMode::Off,
        false,
        wire_family(policy.ip_family),
    )
}

fn validate_authorization_method(method: Option<&str>) -> CoreResult<()> {
    if let Some(method) = method {
        let parsed = core::LocalAuthorizationMethod::parse(method)?;
        if parsed != core::LocalAuthorizationMethod::LocalMtlsV1 {
            return Err(CoreError::local_policy_unsupported(
                "local listener policy only supports local-mtls-v1",
            ));
        }
    }
    Ok(())
}

fn validate_subnets(subnets: &[String]) -> CoreResult<()> {
    if subnets.len() > 16 {
        return Err(CoreError::invalid_spec("too many local subnet entries"));
    }
    for subnet in subnets {
        if subnet.len() > 128 {
            return Err(CoreError::invalid_spec("local subnet entry too long"));
        }
        mxcat_rtc::IpSubnet::parse(subnet)
            .map_err(|err| CoreError::local_policy_unsupported(err.to_string()))?;
    }
    Ok(())
}

fn parse_identity_dir(value: &str) -> CoreResult<IdentityDir> {
    let dir = IdentityDir::new(value)?;
    dir.validate()?;
    Ok(dir)
}

fn parse_interface(value: &Option<String>) -> CoreResult<Option<InterfaceName>> {
    value.as_deref().map(InterfaceName::new).transpose()
}

fn parse_signal_bind(text: &str, test_harness: bool) -> CoreResult<SignalBind> {
    if test_harness {
        SignalBind::parse_for_test_harness(text)
    } else {
        SignalBind::parse(text)
    }
}

#[cfg(feature = "local-signaling")]
pub(crate) fn resolve_local_spec(
    signaling: &LocalSignalingSpecWire,
    role: SignalingRole,
    ice: &core::IcePolicy,
    test_harness: bool,
) -> CoreResult<ResolvedLocalSpec> {
    match signaling {
        LocalSignalingSpecWire::Matrix => Err(CoreError::local_policy_unsupported(
            "local signaling requires direct or mdns mode; explicit Matrix requests use the Matrix commands",
        )),
        LocalSignalingSpecWire::Direct {
            signal_bind,
            peer,
            ice_interface,
            identity_dir,
            startup_timeout_ms,
            local_subnets,
            remote_subnets,
        } => {
            validate_subnets(local_subnets)?;
            validate_subnets(remote_subnets)?;
            let identity_dir = parse_identity_dir(identity_dir)?;
            let ice_interface = parse_interface(ice_interface)?;
            let timeout = startup_timeout_ms.map(core::DurationMs::from_millis);
            let (spec, bind) = match role {
                SignalingRole::Listen => {
                    if peer.is_some() {
                        return Err(CoreError::invalid_spec(
                            "--peer is only valid for direct connect or discover",
                        ));
                    }
                    if timeout.is_some() {
                        return Err(CoreError::invalid_spec(
                            "--startup-timeout is only valid for local connect or discover",
                        ));
                    }
                    let bind_text = signal_bind.as_deref().ok_or_else(|| {
                        CoreError::invalid_spec("--signal-bind is required for a direct listener")
                    })?;
                    let bind = parse_signal_bind(bind_text, test_harness)?;
                    let spec = SignalingSpec::Direct(core::DirectSpec::listener(
                        bind.clone(),
                        identity_dir.clone(),
                        ice_interface.clone(),
                    )?);
                    (spec, Some(bind))
                }
                SignalingRole::Connect | SignalingRole::Discover => {
                    if signal_bind.is_some() {
                        return Err(CoreError::invalid_spec(
                            "--signal-bind is only valid for a direct listener",
                        ));
                    }
                    let peer_text = peer.as_deref().ok_or_else(|| {
                        CoreError::invalid_spec("--peer is required for direct connect or discover")
                    })?;
                    let peer = PeerEndpoint::parse(peer_text)?;
                    let spec = if role == SignalingRole::Connect {
                        core::DirectSpec::connector(
                            peer,
                            identity_dir.clone(),
                            ice_interface.clone(),
                            timeout,
                        )?
                    } else {
                        core::DirectSpec::discover(
                            peer,
                            identity_dir.clone(),
                            ice_interface.clone(),
                            timeout,
                        )?
                    };
                    (SignalingSpec::Direct(spec), None)
                }
            };
            Ok(ResolvedLocalSpec {
                spec,
                mode: SignalingMode::Direct,
                ice: ice.clone(),
                identity_dir,
                ice_interface,
                bind,
                peer: peer.as_deref().map(PeerEndpoint::parse).transpose()?,
                signal_interface: None,
                signal_port: None,
                lab_subnet: None,
                local_subnets: local_subnets.clone(),
                remote_subnets: remote_subnets.clone(),
                test_loopback: test_harness,
            })
        }
        LocalSignalingSpecWire::Mdns {
            signal_interface,
            signal_port,
            ice_interface,
            identity_dir,
            startup_timeout_ms,
            lab_subnet,
            local_subnets,
            remote_subnets,
        } => {
            validate_subnets(local_subnets)?;
            validate_subnets(remote_subnets)?;
            let identity_dir = parse_identity_dir(identity_dir)?;
            let signal_interface = InterfaceName::new(signal_interface)?;
            let ice_interface = parse_interface(ice_interface)?;
            let timeout = startup_timeout_ms.map(core::DurationMs::from_millis);
            let lab_subnet = lab_subnet.as_deref().map(SourcePrefix::parse).transpose()?;
            let spec = match role {
                SignalingRole::Listen => {
                    if timeout.is_some() {
                        return Err(CoreError::invalid_spec(
                            "--startup-timeout is only valid for local connect or discover",
                        ));
                    }
                    let port = signal_port.map(MdnsSignalPort::new);
                    let mut spec = core::MdnsSpec::listener(
                        signal_interface.clone(),
                        port,
                        ice_interface.clone(),
                        identity_dir.clone(),
                    )?;
                    if let Some(subnet) = lab_subnet {
                        spec = spec.with_lab_subnet(subnet)?;
                    }
                    SignalingSpec::Mdns(spec)
                }
                SignalingRole::Connect | SignalingRole::Discover => {
                    if signal_port.is_some() {
                        return Err(CoreError::invalid_spec(
                            "--signal-port is only valid for an mDNS listener",
                        ));
                    }
                    let mut spec = if role == SignalingRole::Connect {
                        core::MdnsSpec::connector(
                            signal_interface.clone(),
                            ice_interface.clone(),
                            identity_dir.clone(),
                            timeout,
                        )?
                    } else {
                        core::MdnsSpec::discover(
                            signal_interface.clone(),
                            ice_interface.clone(),
                            identity_dir.clone(),
                            timeout,
                        )?
                    };
                    if let Some(subnet) = lab_subnet {
                        spec = spec.with_lab_subnet(subnet)?;
                    }
                    SignalingSpec::Mdns(spec)
                }
            };
            Ok(ResolvedLocalSpec {
                spec,
                mode: SignalingMode::Mdns,
                ice: ice.clone(),
                identity_dir,
                ice_interface,
                bind: None,
                peer: None,
                signal_interface: Some(signal_interface),
                signal_port: signal_port.map(MdnsSignalPort::new),
                lab_subnet,
                local_subnets: local_subnets.clone(),
                remote_subnets: remote_subnets.clone(),
                test_loopback: test_harness,
            })
        }
    }
}

/// Validate and resolve a local listener request.
#[cfg(feature = "local-signaling")]
pub(crate) fn resolve_local_listen(
    request: &LocalListenRequest,
    test_harness: bool,
) -> Result<(ListenRequest, ResolvedLocalSpec), IpcError> {
    validate_local_listen_wire(request).map_err(core_ipc)?;
    let ice = local_ice_policy(&request.ice).map_err(core_ipc)?;
    let mut resolved = resolve_local_spec(
        &request.signaling,
        SignalingRole::Listen,
        &ice,
        test_harness,
    )
    .map_err(core_ipc)?;
    // Local mode ignores inherited Matrix STUN defaults and rejects unsupported
    // policies through SignalingSpec::effective_ice_policy as a second guard.
    resolved.ice = resolved.spec.effective_ice_policy(&ice).map_err(core_ipc)?;
    let base = base_listen_request(request);
    base.validate()?;
    Ok((base, resolved))
}

/// Validate and resolve a local connect request.
#[cfg(feature = "local-signaling")]
pub(crate) fn resolve_local_connect(
    request: &LocalConnectRequest,
    test_harness: bool,
) -> Result<(ConnectRequest, ResolvedLocalSpec), IpcError> {
    validate_local_connect_wire(request).map_err(core_ipc)?;
    let ice = local_ice_policy(&request.ice).map_err(core_ipc)?;
    let mut resolved = resolve_local_spec(
        &request.signaling,
        SignalingRole::Connect,
        &ice,
        test_harness,
    )
    .map_err(core_ipc)?;
    resolved.ice = resolved.spec.effective_ice_policy(&ice).map_err(core_ipc)?;
    resolved
        .spec
        .local_ice_interface_for_session()
        .map_err(core_ipc)?;
    let base = base_connect_request(request);
    base.validate()?;
    Ok((base, resolved))
}

/// Validate and resolve a local discovery request.
#[cfg(feature = "local-signaling")]
pub(crate) fn resolve_local_discover(
    name: &str,
    signaling: &LocalSignalingSpecWire,
    ice: &IcePolicyWire,
    test_harness: bool,
) -> Result<ResolvedLocalSpec, IpcError> {
    core::ServiceName::new(name).map_err(core_ipc)?;
    let ice = local_ice_policy(ice).map_err(core_ipc)?;
    let mut resolved = resolve_local_spec(signaling, SignalingRole::Discover, &ice, test_harness)
        .map_err(core_ipc)?;
    resolved.ice = resolved.spec.effective_ice_policy(&ice).map_err(core_ipc)?;
    Ok(resolved)
}

fn base_listen_request(request: &LocalListenRequest) -> ListenRequest {
    ListenRequest {
        name: request.name.clone(),
        target: request.target.clone(),
        mode: request.mode,
        max_clients: request.max_clients,
        heartbeat_ms: request.heartbeat_ms,
        timeout_ms: request.timeout_ms,
        handshake_timeout_ms: request.handshake_timeout_ms,
        ice: request.ice.clone(),
    }
}

fn base_connect_request(request: &LocalConnectRequest) -> ConnectRequest {
    ConnectRequest {
        name: request.name.clone(),
        bind: request.bind.clone(),
        interface: request.interface.clone(),
        port: request.port,
        allow_from: request.allow_from.clone(),
        device: request.device.clone(),
        wait_ms: request.wait_ms,
        discovery_timeout_ms: request.discovery_timeout_ms,
        ice: request.ice.clone(),
    }
}

fn validate_local_listen_wire(request: &LocalListenRequest) -> CoreResult<()> {
    validate_authorization_method(request.authorization_method.as_deref())?;
    local_ice_policy(&request.ice)?;
    if request.heartbeat_ms > MAX_HEARTBEAT_MS {
        return Err(CoreError::invalid_spec(
            "heartbeat interval exceeds the local protocol maximum",
        ));
    }
    if request.timeout_ms > MAX_LEASE_TIMEOUT_MS {
        return Err(CoreError::invalid_spec(
            "lease timeout exceeds the local protocol maximum",
        ));
    }
    if request.handshake_timeout_ms > MAX_HANDSHAKE_LIMIT_MS {
        return Err(CoreError::invalid_spec(
            "handshake timeout exceeds the local protocol maximum",
        ));
    }
    // Validate base fields with a normalized host-only policy so service,
    // target, mode and timing checks still apply before signaling resolution.
    let base = base_listen_request(request);
    base.validate()
        .map_err(|error| CoreError::invalid_spec(error.message))?;
    Ok(())
}

fn validate_local_connect_wire(request: &LocalConnectRequest) -> CoreResult<()> {
    validate_authorization_method(request.authorization_method.as_deref())?;
    if request.device.is_some() {
        return Err(CoreError::local_policy_unsupported(
            "local signaling does not use Matrix device trust; remove --device",
        ));
    }
    local_ice_policy(&request.ice)?;
    let base = base_connect_request(request);
    base.validate()
        .map_err(|error| CoreError::invalid_spec(error.message))?;
    Ok(())
}

impl LocalListenRequest {
    /// Validate the local listener request with the production policy.
    pub fn validate(&self) -> Result<(), IpcError> {
        self.validate_with_test_harness(false)
    }

    /// Validate the request with daemon-internal test-harness policy.
    ///
    /// The test-harness allowance is deliberately not part of the IPC wire;
    /// only an explicitly configured test daemon can enable it.
    pub(crate) fn validate_with_test_harness(&self, test_harness: bool) -> Result<(), IpcError> {
        validate_local_listen_wire(self).map_err(core_ipc)?;
        let ice = local_ice_policy(&self.ice).map_err(core_ipc)?;
        #[cfg(feature = "local-signaling")]
        {
            resolve_local_spec(&self.signaling, SignalingRole::Listen, &ice, test_harness)
                .map_err(core_ipc)?;
        }
        #[cfg(not(feature = "local-signaling"))]
        {
            resolve_local_spec_validation_only(
                &self.signaling,
                SignalingRole::Listen,
                &ice,
                test_harness,
            )
            .map_err(core_ipc)?;
        }
        Ok(())
    }
}

impl LocalConnectRequest {
    /// Validate the local connect request with the production policy.
    pub fn validate(&self) -> Result<(), IpcError> {
        self.validate_with_test_harness(false)
    }

    /// Validate the request with daemon-internal test-harness policy.
    ///
    /// The test-harness allowance is deliberately not part of the IPC wire;
    /// only an explicitly configured test daemon can enable it.
    pub(crate) fn validate_with_test_harness(&self, test_harness: bool) -> Result<(), IpcError> {
        validate_local_connect_wire(self).map_err(core_ipc)?;
        let ice = local_ice_policy(&self.ice).map_err(core_ipc)?;
        #[cfg(feature = "local-signaling")]
        {
            let resolved =
                resolve_local_spec(&self.signaling, SignalingRole::Connect, &ice, test_harness)
                    .map_err(core_ipc)?;
            resolved
                .spec
                .local_ice_interface_for_session()
                .map_err(core_ipc)?;
        }
        #[cfg(not(feature = "local-signaling"))]
        {
            let resolved = resolve_local_spec_validation_only(
                &self.signaling,
                SignalingRole::Connect,
                &ice,
                test_harness,
            )
            .map_err(core_ipc)?;
            resolved
                .spec
                .local_ice_interface_for_session()
                .map_err(core_ipc)?;
        }
        Ok(())
    }
}

/// Validate a local discover request without requiring the transport feature.
pub fn validate_local_discover(
    name: &str,
    signaling: &LocalSignalingSpecWire,
) -> Result<(), IpcError> {
    validate_local_discover_with_test_harness(name, signaling, false)
}

pub(crate) fn validate_local_discover_with_test_harness(
    name: &str,
    signaling: &LocalSignalingSpecWire,
    test_harness: bool,
) -> Result<(), IpcError> {
    core::ServiceName::new(name).map_err(core_ipc)?;
    let ice = local_ice_policy(&IcePolicyWire {
        no_stun: true,
        turn: TurnModeWire::Off,
        relay_only: false,
        ..IcePolicyWire::default()
    })
    .map_err(core_ipc)?;
    resolve_local_spec_validation_only(signaling, SignalingRole::Discover, &ice, test_harness)
        .map_err(core_ipc)?;
    Ok(())
}

/// Resolve and validate the core specification without the transport crate.
///
/// This keeps feature-off and feature-on validation identical.
pub(crate) fn resolve_local_spec_validation_only(
    signaling: &LocalSignalingSpecWire,
    role: SignalingRole,
    ice: &core::IcePolicy,
    test_harness: bool,
) -> CoreResult<crate::local_signaling::ResolvedLocalSpec> {
    match signaling {
        LocalSignalingSpecWire::Matrix => Err(CoreError::local_policy_unsupported(
            "local signaling requires direct or mdns mode; explicit Matrix requests use the Matrix commands",
        )),
        LocalSignalingSpecWire::Direct {
            signal_bind,
            peer,
            ice_interface,
            identity_dir,
            startup_timeout_ms,
            local_subnets,
            remote_subnets,
        } => {
            validate_subnets(local_subnets)?;
            validate_subnets(remote_subnets)?;
            let identity_dir = parse_identity_dir(identity_dir)?;
            let ice_interface = parse_interface(ice_interface)?;
            let timeout = startup_timeout_ms.map(core::DurationMs::from_millis);
            let (spec, bind) = match role {
                SignalingRole::Listen => {
                    if peer.is_some() {
                        return Err(CoreError::invalid_spec(
                            "--peer is only valid for direct connect or discover",
                        ));
                    }
                    if timeout.is_some() {
                        return Err(CoreError::invalid_spec(
                            "--startup-timeout is only valid for local connect or discover",
                        ));
                    }
                    let bind_text = signal_bind.as_deref().ok_or_else(|| {
                        CoreError::invalid_spec("--signal-bind is required for a direct listener")
                    })?;
                    let bind = parse_signal_bind(bind_text, test_harness)?;
                    let spec = SignalingSpec::Direct(core::DirectSpec::listener(
                        bind.clone(),
                        identity_dir.clone(),
                        ice_interface.clone(),
                    )?);
                    (spec, Some(bind))
                }
                SignalingRole::Connect | SignalingRole::Discover => {
                    if signal_bind.is_some() {
                        return Err(CoreError::invalid_spec(
                            "--signal-bind is only valid for a direct listener",
                        ));
                    }
                    let peer_text = peer.as_deref().ok_or_else(|| {
                        CoreError::invalid_spec("--peer is required for direct connect or discover")
                    })?;
                    let peer = PeerEndpoint::parse(peer_text)?;
                    let spec = if role == SignalingRole::Connect {
                        core::DirectSpec::connector(
                            peer,
                            identity_dir.clone(),
                            ice_interface.clone(),
                            timeout,
                        )?
                    } else {
                        core::DirectSpec::discover(
                            peer,
                            identity_dir.clone(),
                            ice_interface.clone(),
                            timeout,
                        )?
                    };
                    (SignalingSpec::Direct(spec), None)
                }
            };
            Ok(ResolvedLocalSpec {
                spec,
                mode: SignalingMode::Direct,
                ice: ice.clone(),
                identity_dir,
                ice_interface,
                bind,
                peer: peer.as_deref().map(PeerEndpoint::parse).transpose()?,
                signal_interface: None,
                signal_port: None,
                lab_subnet: None,
                local_subnets: local_subnets.clone(),
                remote_subnets: remote_subnets.clone(),
                test_loopback: test_harness,
            })
        }
        LocalSignalingSpecWire::Mdns {
            signal_interface,
            signal_port,
            ice_interface,
            identity_dir,
            startup_timeout_ms,
            lab_subnet,
            local_subnets,
            remote_subnets,
        } => {
            validate_subnets(local_subnets)?;
            validate_subnets(remote_subnets)?;
            let identity_dir = parse_identity_dir(identity_dir)?;
            let signal_interface = InterfaceName::new(signal_interface)?;
            let ice_interface = parse_interface(ice_interface)?;
            let timeout = startup_timeout_ms.map(core::DurationMs::from_millis);
            let lab_subnet = lab_subnet.as_deref().map(SourcePrefix::parse).transpose()?;
            let spec = match role {
                SignalingRole::Listen => {
                    if timeout.is_some() {
                        return Err(CoreError::invalid_spec(
                            "--startup-timeout is only valid for local connect or discover",
                        ));
                    }
                    let port = signal_port.map(MdnsSignalPort::new);
                    let mut spec = core::MdnsSpec::listener(
                        signal_interface.clone(),
                        port,
                        ice_interface.clone(),
                        identity_dir.clone(),
                    )?;
                    if let Some(subnet) = lab_subnet {
                        spec = spec.with_lab_subnet(subnet)?;
                    }
                    SignalingSpec::Mdns(spec)
                }
                SignalingRole::Connect | SignalingRole::Discover => {
                    if signal_port.is_some() {
                        return Err(CoreError::invalid_spec(
                            "--signal-port is only valid for an mDNS listener",
                        ));
                    }
                    let mut spec = if role == SignalingRole::Connect {
                        core::MdnsSpec::connector(
                            signal_interface.clone(),
                            ice_interface.clone(),
                            identity_dir.clone(),
                            timeout,
                        )?
                    } else {
                        core::MdnsSpec::discover(
                            signal_interface.clone(),
                            ice_interface.clone(),
                            identity_dir.clone(),
                            timeout,
                        )?
                    };
                    if let Some(subnet) = lab_subnet {
                        spec = spec.with_lab_subnet(subnet)?;
                    }
                    SignalingSpec::Mdns(spec)
                }
            };
            Ok(ResolvedLocalSpec {
                spec,
                mode: SignalingMode::Mdns,
                ice: ice.clone(),
                identity_dir,
                ice_interface,
                bind: None,
                peer: None,
                signal_interface: Some(signal_interface),
                signal_port: signal_port.map(MdnsSignalPort::new),
                lab_subnet,
                local_subnets: local_subnets.clone(),
                remote_subnets: remote_subnets.clone(),
                test_loopback: test_harness,
            })
        }
    }
}

impl fmt::Display for LocalJobSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}",
            self.mode().map(|m| m.as_str()).unwrap_or("local"),
            self.name()
        )
    }
}

#[cfg(feature = "local-signaling")]
mod runtime;

#[cfg(feature = "local-signaling")]
pub(crate) async fn handle_local_discover(
    ctx: &crate::daemon::EngineContext,
    request: LocalEngineRequest,
) -> Result<crate::ipc::IpcResult, crate::ipc::IpcError> {
    runtime::handle_discover(ctx, request).await
}

#[cfg(not(feature = "local-signaling"))]
pub(crate) async fn handle_local_discover(
    _ctx: &crate::daemon::EngineContext,
    _request: LocalEngineRequest,
) -> Result<crate::ipc::IpcResult, crate::ipc::IpcError> {
    Err(unsupported_ipc_error())
}

#[cfg(feature = "local-signaling")]
pub(crate) fn validate_local_job_admission(
    ctx: &crate::daemon::EngineContext,
    spec: &LocalJobSpec,
) -> Result<(), crate::engine::EngineError> {
    runtime::validate_job_admission(ctx, spec)
}

#[cfg(not(feature = "local-signaling"))]
pub(crate) fn validate_local_job_admission(
    _ctx: &crate::daemon::EngineContext,
    _spec: &LocalJobSpec,
) -> Result<(), crate::engine::EngineError> {
    Err(crate::engine::EngineError::LocalSignalingUnsupported(
        "local signaling is not enabled in this mxcat build".into(),
    ))
}

#[cfg(feature = "local-signaling")]
pub(crate) async fn run_local_job(
    ctx: &crate::daemon::EngineContext,
    job: crate::daemon::JobContext,
    spec: LocalJobSpec,
    cancel: tokio_util::sync::CancellationToken,
    events: crate::daemon::JobEventSender,
    daemon_budget: std::sync::Arc<mxcat_tcp::DaemonQueueBudget>,
) -> Result<(), crate::ipc::IpcError> {
    runtime::run_job(ctx, job, spec, cancel, events, daemon_budget).await
}

#[cfg(not(feature = "local-signaling"))]
pub(crate) async fn run_local_job(
    _ctx: &crate::daemon::EngineContext,
    _job: crate::daemon::JobContext,
    _spec: LocalJobSpec,
    _cancel: tokio_util::sync::CancellationToken,
    _events: crate::daemon::JobEventSender,
    _daemon_budget: std::sync::Arc<mxcat_tcp::DaemonQueueBudget>,
) -> Result<(), crate::ipc::IpcError> {
    Err(unsupported_ipc_error())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listen_request(signaling: LocalSignalingSpecWire, ice: IcePolicyWire) -> LocalListenRequest {
        LocalListenRequest {
            name: "foo".into(),
            target: "127.0.0.1:18080".into(),
            mode: ListenerModeWire::Exclusive,
            max_clients: None,
            heartbeat_ms: 20_000,
            timeout_ms: 120_000,
            handshake_timeout_ms: 30_000,
            ice,
            signaling,
            authorization_method: None,
        }
    }

    fn direct(mode: SignalingRole) -> LocalSignalingSpecWire {
        LocalSignalingSpecWire::Direct {
            signal_bind: (mode == SignalingRole::Listen).then(|| "127.0.0.1:19000".into()),
            peer: (mode != SignalingRole::Listen).then(|| "127.0.0.1:19000".into()),
            ice_interface: Some("lo".into()),
            identity_dir: "/tmp/mxcat-local-test-identity".into(),
            startup_timeout_ms: (mode != SignalingRole::Listen).then_some(5_000),
            local_subnets: Vec::new(),
            remote_subnets: Vec::new(),
        }
    }

    fn host_only() -> IcePolicyWire {
        IcePolicyWire {
            no_stun: true,
            turn: TurnModeWire::Off,
            ..IcePolicyWire::default()
        }
    }

    #[test]
    fn local_validation_rejects_matrix_stun_turn_relay_and_totp() {
        let matrix = listen_request(LocalSignalingSpecWire::Matrix, host_only());
        assert_eq!(
            matrix.validate().unwrap_err().code,
            "LOCAL_POLICY_UNSUPPORTED"
        );

        let mut explicit_stun = host_only();
        explicit_stun.no_stun = false;
        explicit_stun.stun = vec!["stun:127.0.0.1:3478".into()];
        assert_eq!(
            listen_request(direct(SignalingRole::Listen), explicit_stun)
                .validate()
                .unwrap_err()
                .code,
            "LOCAL_POLICY_UNSUPPORTED"
        );

        let mut turn = host_only();
        turn.turn = TurnModeWire::Matrix;
        assert_eq!(
            listen_request(direct(SignalingRole::Listen), turn)
                .validate()
                .unwrap_err()
                .code,
            "LOCAL_POLICY_UNSUPPORTED"
        );

        let mut relay = host_only();
        relay.turn = TurnModeWire::Matrix;
        relay.relay_only = true;
        assert_eq!(
            listen_request(direct(SignalingRole::Listen), relay)
                .validate()
                .unwrap_err()
                .code,
            "LOCAL_POLICY_UNSUPPORTED"
        );

        let mut totp = listen_request(direct(SignalingRole::Listen), host_only());
        totp.authorization_method = Some("totp-v1".into());
        let totp_error = totp.validate().unwrap_err();
        assert_eq!(totp_error.code, "AUTH_UNSUPPORTED");
        let recovery = totp_error.recovery.as_deref().unwrap_or_default();
        assert!(
            recovery.contains("local-mtls-v1"),
            "local TOTP recovery must mention local-mtls-v1: {recovery}"
        );

        let mut substitution = listen_request(direct(SignalingRole::Listen), host_only());
        substitution.authorization_method = Some("device-v1".into());
        assert_eq!(
            substitution.validate().unwrap_err().code,
            "LOCAL_POLICY_UNSUPPORTED"
        );
    }

    #[test]
    fn local_validation_requires_ice_interface_for_full_session_but_not_discovery() {
        let mut missing = direct(SignalingRole::Connect);
        if let LocalSignalingSpecWire::Direct { ice_interface, .. } = &mut missing {
            *ice_interface = None;
        }
        validate_local_discover("foo", &missing).expect("direct discovery needs no ICE interface");
        // Direct discovery has no full WebRTC session; a discovery-only listener
        // may omit the interface and validate fine.
        let mut listener = direct(SignalingRole::Listen);
        if let LocalSignalingSpecWire::Direct { ice_interface, .. } = &mut listener {
            *ice_interface = None;
        }
        let request = listen_request(listener, host_only());
        request
            .validate()
            .expect("discovery-only listener validates");

        let mut connect = LocalConnectRequest {
            name: "foo".into(),
            bind: Some("127.0.0.1:28080".into()),
            interface: None,
            port: None,
            allow_from: Vec::new(),
            device: None,
            wait_ms: 0,
            discovery_timeout_ms: 1_000,
            ice: host_only(),
            signaling: direct(SignalingRole::Connect),
            authorization_method: None,
        };
        if let LocalSignalingSpecWire::Direct { ice_interface, .. } = &mut connect.signaling {
            *ice_interface = None;
        }
        assert_eq!(
            connect.validate().unwrap_err().code,
            "ICE_INTERFACE_REQUIRED"
        );
    }

    #[test]
    fn local_connect_rejects_matrix_device_pin_substitution() {
        let connect = LocalConnectRequest {
            name: "foo".into(),
            bind: Some("127.0.0.1:28080".into()),
            interface: None,
            port: None,
            allow_from: Vec::new(),
            device: Some("DEVICE1".into()),
            wait_ms: 0,
            discovery_timeout_ms: 1_000,
            ice: host_only(),
            signaling: direct(SignalingRole::Connect),
            authorization_method: None,
        };
        assert_eq!(
            connect.validate().unwrap_err().code,
            "LOCAL_POLICY_UNSUPPORTED"
        );
    }

    #[test]
    fn production_wire_has_no_test_harness_fields_and_rejects_unknown_ones() {
        let mut signaling = direct(SignalingRole::Listen);
        let serialized = serde_json::to_value(&signaling).expect("serialize local spec");
        assert!(serialized.get("test_loopback").is_none());
        assert!(serialized.get("test_harness").is_none());
        let mut with_test_fields = serialized;
        with_test_fields["test_loopback"] = serde_json::Value::Bool(true);
        with_test_fields["test_harness"] = serde_json::Value::Bool(true);
        assert!(
            serde_json::from_value::<LocalSignalingSpecWire>(with_test_fields).is_err(),
            "production wire must reject client test harness fields"
        );
        if let LocalSignalingSpecWire::Direct { signal_bind, .. } = &mut signaling {
            *signal_bind = Some("127.0.0.1:0".into());
        }
        let port_zero = listen_request(signaling, host_only());
        let error = port_zero.validate().unwrap_err();
        assert_eq!(error.code, "INVALID_SPEC");
        assert!(error.message.contains("port 0"));
    }

    #[test]
    fn test_harness_policy_is_internal_and_allows_ephemeral_port() {
        let mut signaling = direct(SignalingRole::Listen);
        if let LocalSignalingSpecWire::Direct { signal_bind, .. } = &mut signaling {
            *signal_bind = Some("127.0.0.1:0".into());
        }
        let request = listen_request(signaling, host_only());
        request
            .validate_with_test_harness(true)
            .expect("daemon test harness allows ephemeral bind");
        assert_eq!(request.validate().unwrap_err().code, "INVALID_SPEC");
    }

    #[test]
    fn listener_timing_bounds_are_enforced_before_runtime() {
        let mut heartbeat = listen_request(direct(SignalingRole::Listen), host_only());
        heartbeat.heartbeat_ms = MAX_HEARTBEAT_MS + 1;
        heartbeat.timeout_ms = MAX_LEASE_TIMEOUT_MS;
        assert_eq!(heartbeat.validate().unwrap_err().code, "INVALID_SPEC");

        let mut lease = listen_request(direct(SignalingRole::Listen), host_only());
        lease.timeout_ms = MAX_LEASE_TIMEOUT_MS + 1;
        assert_eq!(lease.validate().unwrap_err().code, "INVALID_SPEC");

        let mut handshake = listen_request(direct(SignalingRole::Listen), host_only());
        handshake.handshake_timeout_ms = MAX_HANDSHAKE_LIMIT_MS + 1;
        assert_eq!(handshake.validate().unwrap_err().code, "INVALID_SPEC");
    }
}
