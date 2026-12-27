// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Local signaling runtime: authenticated direct and mDNS signaling over
//! `mxcat-local`, local certificate authorization through `mxcat-core`
//! `LocalAuthorizer`/`AuthorizedSession`, strict local WebRTC policy, and the
//! existing TCP forwarding engine. No Matrix store, credentials, SDK, sync,
//! account lookup or TURN access occurs on these paths.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mxcat_core::{
    self as core, AuthorizedSession, CoreError, ExpectedPeerNames, Generation, IdentityDir,
    LocalAuthorizationMethod, LocalAuthorizer, LocalCertificateEvidence, LocalChannelProof,
    LocalListenerPolicy, LocalPeerName, LocalRole, LocalSessionContext, SessionAuthorizer,
    SignalingMode, SignalingSpec,
};
use mxcat_local::direct::{DirectClient, DirectListener, ListenerConfig, ServiceConfig, Session};
use mxcat_local::envelope::{Envelope, EnvelopeKind, EnvelopeRole, fresh_instance_id};
use mxcat_local::{FrameError, Identity, LocalError};
use mxcat_protocol::sdp::{SdpReassembler, SdpText};
use mxcat_protocol::{
    Availability, IceCandidate, IceGeneration, Port as ProtoPort, RefusalReason, RequestId,
    ServiceMode as ProtoMode, ServiceName as ProtoService, TimestampMs, TransferId,
};
use mxcat_rtc::{LocalRtcPolicy, NetworkPolicy, SessionLimits};
use mxcat_tcp::{
    ConnectorListener, ConnectorOptions, ConnectorSession, DaemonQueueBudget, EffectiveBind,
    ListenerSession, ListenerTargetPin, OsInterfaceLookup, OsTargetResolver, PinnedTarget,
    SessionConfig, SessionExpiry, StreamConfig, TargetPinConfig, bind_tcp_listener, prepare_bind,
};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use super::{
    LocalEngineRequest, LocalJobSpec, LocalJobStatus, LocalSignalingSpecWire, ResolvedLocalSpec,
    resolve_local_connect, resolve_local_discover, resolve_local_listen, unsupported_ipc_error,
};
use crate::clock::{SuspendAwareClock, SystemSuspendClock};
use crate::daemon::{EngineContext, JobContext, JobEventSender};
use crate::engine::EngineError;
use crate::engine::control::{ControlMessage, validate_binding};
use crate::engine::proto;
use crate::engine::rtc::{
    RTC_MAX_DATA_PAYLOAD_BYTES, RtcChannel, RtcPeer, RtcRole, RtcSessionRequest,
    RtcStreamTransport, SharedRtcBackend, StreamByteStats, WebrtcBackend,
};
use crate::ipc::{DiscoveryOffer as IpcDiscoveryOffer, IpcError, IpcResult, ObservedCandidateInfo};

trait StatusSink: Send + Sync {
    fn publish_local_status(&self, status: LocalJobStatus);
}

struct EventStatusSink {
    events: JobEventSender,
}

impl StatusSink for EventStatusSink {
    fn publish_local_status(&self, status: LocalJobStatus) {
        self.events.local_status(status);
    }
}

#[derive(Clone)]
struct StatusReporter {
    sink: Arc<dyn StatusSink>,
    state: Arc<Mutex<LocalJobStatus>>,
}

impl StatusReporter {
    fn new(events: JobEventSender, mode: SignalingMode) -> Self {
        let state = Arc::new(Mutex::new(LocalJobStatus::new(mode)));
        Self {
            sink: Arc::new(EventStatusSink { events }),
            state,
        }
    }

    fn update<F>(&self, change: F)
    where
        F: FnOnce(&mut LocalJobStatus),
    {
        // Keep the status mutex held across publication so concurrent updates
        // publish snapshots in the same order they mutate the shared state.
        // Releasing the lock before publishing lets an older snapshot overwrite
        // a newer one in the daemon registry.
        let mut guard = self.state.lock().expect("local status mutex poisoned");
        change(&mut guard);
        self.sink.publish_local_status(guard.clone());
    }

    fn set_error(&self, error: &EngineError) {
        let code = error.to_ipc_error().code;
        self.update(|status| status.last_error_code = Some(code));
    }
}

const LOCAL_SESSION_SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

/// Cancels and tracks local listener connection/session tasks. Dropping the
/// scope (including future cancellation) cancels every child token and aborts
/// all tasks, so no orphaned tasks keep serving connections after Stop.
struct SessionTaskScope {
    cancel: CancellationToken,
    tasks: JoinSet<()>,
}

impl SessionTaskScope {
    fn new(cancel: CancellationToken) -> Self {
        Self {
            cancel,
            tasks: JoinSet::new(),
        }
    }

    fn child_token(&self) -> CancellationToken {
        self.cancel.child_token()
    }

    fn spawn<F>(&mut self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.tasks.spawn(future);
    }

    fn reap(&mut self) {
        while self.tasks.try_join_next().is_some() {}
    }

    #[cfg(test)]
    fn tracked_tasks(&self) -> usize {
        self.tasks.len()
    }

    fn cancel(&self) {
        self.cancel.cancel();
    }

    async fn shutdown(mut self) {
        self.cancel.cancel();
        let drained = tokio::time::timeout(LOCAL_SESSION_SHUTDOWN_GRACE, async {
            while self.tasks.join_next().await.is_some() {}
        })
        .await
        .is_ok();
        if !drained {
            self.tasks.abort_all();
            while self.tasks.join_next().await.is_some() {}
        }
    }
}

impl Drop for SessionTaskScope {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.tasks.abort_all();
    }
}

struct LocalLeaseGuard {
    lease: Mutex<core::Lease>,
}

impl LocalLeaseGuard {
    fn new(
        session_id: &core::SessionId,
        generation: Generation,
        heartbeat_ms: u64,
        lease_timeout_ms: u64,
    ) -> Result<Self, EngineError> {
        let config = core::LeaseConfig::new(
            core::DurationMs::from_millis(heartbeat_ms),
            core::DurationMs::from_millis(lease_timeout_ms),
        )
        .map_err(EngineError::Core)?;
        let now = Self::now();
        let lease = core::Lease::activate(session_id.clone(), generation, config, now);
        Ok(Self {
            lease: Mutex::new(lease),
        })
    }

    fn now() -> core::MonotonicMs {
        core::MonotonicMs::from_millis(SystemSuspendClock.now_millis())
    }

    fn issue_ping(&self) -> Result<String, EngineError> {
        let nonce = proto::random_hex_16()?;
        let ping_nonce = core::PingNonce::parse(&nonce).map_err(EngineError::Core)?;
        let mut lease = self.lease.lock().expect("local lease mutex poisoned");
        let now = Self::now();
        match lease.issue_ping(now, ping_nonce) {
            Ok(Some(_)) => Ok(nonce),
            Ok(None) => Err(EngineError::Negotiation(
                "local session lease expired".into(),
            )),
            Err(error) => Err(EngineError::Core(error)),
        }
    }

    /// Advance the lease only for an outstanding, unexpired nonce bound to the
    /// active local session and generation. Duplicate, stale and cross-session
    /// replies are ignored.
    fn receive_pong(&self, session: &str, instance: &str, nonce: &str) -> bool {
        let mut lease = self.lease.lock().expect("local lease mutex poisoned");
        let expected_session = lease.session_id().clone();
        let generation = lease.generation();
        if expected_session.as_str() != session
            || proto::generation_instance(generation).as_str() != instance
        {
            return false;
        }
        let Ok(ping_nonce) = core::PingNonce::parse(nonce) else {
            return false;
        };
        let pong = core::Pong::new(expected_session, generation, ping_nonce);
        let now = Self::now();
        matches!(
            lease.receive_pong(now, &pong),
            core::PongOutcome::Accepted { .. }
        )
    }

    fn expired(&self) -> bool {
        let mut lease = self.lease.lock().expect("local lease mutex poisoned");
        let now = Self::now();
        lease.refresh(now) == core::LeaseState::Closed
    }
}

impl SessionExpiry for LocalLeaseGuard {
    fn is_expired(&self) -> bool {
        self.expired()
    }
}

fn core_session_id(session: &Session) -> Result<core::SessionId, EngineError> {
    core::SessionId::new(session.session_id().as_str()).map_err(EngineError::Core)
}

fn derive_generation(instance: &mxcat_protocol::InstanceId) -> Result<Generation, EngineError> {
    let raw = hex::decode(instance.as_str())
        .map_err(|_| EngineError::Protocol("invalid local instance id".into()))?;
    if raw.len() != 16 {
        return Err(EngineError::Protocol("invalid local instance id".into()));
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&raw[8..]);
    let value = u64::from_be_bytes(bytes);
    Generation::new(value.max(1)).map_err(EngineError::Core)
}

fn map_identity_error(error: mxcat_local::IdentityError) -> EngineError {
    EngineError::AuthDenied(format!("local identity validation failed: {error}"))
}

fn map_listen_io_kind(kind: std::io::ErrorKind) -> EngineError {
    match kind {
        std::io::ErrorKind::AddrInUse => {
            EngineError::LocalSocket("local signaling bind failed: address already in use".into())
        }
        std::io::ErrorKind::PermissionDenied => {
            EngineError::LocalSocket("local signaling bind failed: permission denied".into())
        }
        kind => EngineError::Network(format!("local signaling bind failed: {kind:?}")),
    }
}

fn map_local_error(error: LocalError, context: &str) -> EngineError {
    match error {
        LocalError::Identity(error) => map_identity_error(error),
        LocalError::Tls(_) => {
            EngineError::AuthDenied("local mutual TLS authentication failed".into())
        }
        LocalError::PeerRejected(reason) => {
            EngineError::AuthDenied(format!("local peer authentication failed: {reason}"))
        }
        LocalError::Revoked => EngineError::AuthDenied("local peer fingerprint was revoked".into()),
        LocalError::Timeout("startup") if context == "connect" || context == "discover" => {
            EngineError::Core(CoreError::local_discovery_timeout(format!(
                "local {context} did not complete before the startup deadline"
            )))
        }
        LocalError::Timeout(what) => {
            EngineError::Negotiation(format!("local signaling timed out during {what}"))
        }
        LocalError::Connect(kind) if context == "listen" => map_listen_io_kind(kind),
        LocalError::Connect(kind) => {
            EngineError::Network(format!("local signaling connect failed: {kind:?}"))
        }
        LocalError::ConnectionClosed => {
            EngineError::Negotiation("local signaling connection closed".into())
        }
        LocalError::PendingHandshakeLimit => {
            EngineError::Busy("local listener pending handshake limit reached".into())
        }
        LocalError::SessionLimit => {
            EngineError::Busy("local listener session limit reached".into())
        }
        LocalError::NoSuchService => EngineError::NotFound("local service was not found".into()),
        LocalError::StaleInstance => {
            EngineError::Negotiation("local listener generation is stale".into())
        }
        LocalError::Busy { retry_after_ms } => EngineError::Busy(format!(
            "local listener is busy; retry after {retry_after_ms} ms"
        )),
        LocalError::Refused { reason, .. } => match reason {
            RefusalReason::Unsupported => EngineError::IceInterfaceRequired(
                "local listener is discovery-only and requires an ICE interface".into(),
            ),
            RefusalReason::NoSuchService => {
                EngineError::NotFound("local service was not found".into())
            }
            RefusalReason::StaleInstance => {
                EngineError::Negotiation("local listener generation is stale".into())
            }
            other => EngineError::Negotiation(format!("local request refused: {other:?}")),
        },
        LocalError::UnexpectedEnvelope(detail) => {
            EngineError::Protocol(format!("unexpected local signaling envelope: {detail}"))
        }
        LocalError::EndpointRejected(detail) => {
            EngineError::LocalPolicyUnsupported(detail.to_owned())
        }
        LocalError::Ambiguous => EngineError::Core(CoreError::local_ambiguous(
            "multiple trusted local listeners matched; select explicit direct mode",
        )),
        LocalError::NoTrustedListener => EngineError::Core(CoreError::local_discovery_timeout(
            "no trusted local listener matched before the startup deadline",
        )),
        LocalError::Randomness => EngineError::Daemon("system randomness failed".into()),
        LocalError::Shutdown => EngineError::Core(CoreError::new(
            core::ErrorCode::Interrupted,
            "local listener shut down",
        )),
        LocalError::Mdns(message) => EngineError::LocalPolicyUnsupported(message),
        LocalError::Protocol(error) => EngineError::Protocol(error.to_string()),
        LocalError::Frame(FrameError::Io(
            std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe,
        )) => EngineError::Negotiation("local signaling connection closed".into()),
        LocalError::Frame(error) => EngineError::Protocol(error.to_string()),
    }
}

#[cfg(target_os = "linux")]
fn map_mdns_error(error: mxcat_local::mdns::MdnsError) -> EngineError {
    use mxcat_local::mdns::MdnsError;
    match error {
        MdnsError::Interface(error) => EngineError::LocalPolicyUnsupported(format!(
            "mDNS interface error: {error}; use explicit direct signaling mode"
        )),
        MdnsError::Unavailable(detail) => EngineError::LocalPolicyUnsupported(format!(
            "mDNS unavailable: {detail}; use explicit direct signaling mode"
        )),
        MdnsError::ScopeUnavailable(detail) => EngineError::LocalPolicyUnsupported(format!(
            "mDNS interface scope or socket sharing is unavailable ({detail}); use explicit direct signaling mode with --peer IP:PORT"
        )),
        MdnsError::InvalidMetadata => {
            EngineError::Protocol("invalid mDNS announcement metadata".into())
        }
        MdnsError::CandidateLimitExceeded => {
            EngineError::Protocol("mDNS candidate limit exceeded".into())
        }
        MdnsError::SubnetMismatch => EngineError::LocalPolicyUnsupported(
            "configured mDNS subnet does not contain selected interface IPv4 address".into(),
        ),
        MdnsError::Cancelled => EngineError::Core(CoreError::new(
            core::ErrorCode::Interrupted,
            "mDNS discovery cancelled",
        )),
        MdnsError::NoTrustedListener => EngineError::Core(CoreError::local_discovery_timeout(
            "no trusted mDNS listener matched before the startup deadline",
        )),
        MdnsError::Ambiguous => EngineError::Core(CoreError::local_ambiguous(
            "multiple trusted mDNS listeners matched; use explicit direct signaling mode",
        )),
        MdnsError::Local(error) => map_local_error(error, "mdns"),
    }
}

fn identity_for(
    dir: &IdentityDir,
    role: LocalRole,
) -> Result<(Identity, ExpectedPeerNames), EngineError> {
    let identity = Identity::load(dir.as_path()).map_err(map_identity_error)?;
    let names = match role {
        LocalRole::Listener => identity
            .peer_names()
            .iter()
            .map(|name| LocalPeerName::new(name).map_err(EngineError::Core))
            .collect::<Result<Vec<_>, _>>()?,
        LocalRole::Connector => {
            let name = identity
                .expected_server_name()
                .map_err(map_identity_error)?;
            vec![LocalPeerName::new(name).map_err(EngineError::Core)?]
        }
    };
    let expected = ExpectedPeerNames::new(names).map_err(EngineError::Core)?;
    Ok((identity, expected))
}

fn listener_policy(
    identity: &Identity,
    expected: &ExpectedPeerNames,
) -> Result<LocalListenerPolicy, EngineError> {
    let _local_role_names = identity.peer_names();
    LocalListenerPolicy::new(expected.clone()).map_err(EngineError::Core)
}

fn local_authorizer(
    policy: &LocalListenerPolicy,
    local_role: LocalRole,
) -> Result<LocalAuthorizer, EngineError> {
    LocalAuthorizer::new_for_local_role(policy.clone(), local_role).map_err(EngineError::Core)
}

fn verified_certificate(
    session: &Session,
    expected: &ExpectedPeerNames,
    local_role: LocalRole,
) -> Result<core::VerifiedCertificate, EngineError> {
    let peer = session.peer();
    let fingerprint =
        core::CertificateFingerprint::new(&peer.fingerprint.to_hex()).map_err(EngineError::Core)?;
    let binding = core::ChannelBinding::from_bytes(*session.channel_binding());
    let proof = LocalChannelProof::new(mxcat_core::SIGNALING_ALPN, fingerprint.clone(), binding)
        .map_err(EngineError::Core)?;
    let evidence = LocalCertificateEvidence::new(
        local_role,
        vec![LocalPeerName::new(&peer.name).map_err(EngineError::Core)?],
        fingerprint,
        proof,
    )
    .map_err(EngineError::Core)?;
    evidence.verify(expected).map_err(EngineError::Core)
}

fn authorize_local_session(
    authorizer: &mut LocalAuthorizer,
    session: &Session,
    expected: &ExpectedPeerNames,
    core_session_id: &core::SessionId,
    generation: Generation,
    local_role: LocalRole,
) -> Result<AuthorizedSession, EngineError> {
    let principal = verified_certificate(session, expected, local_role)?;
    let context = LocalSessionContext::new(
        core_session_id.clone(),
        generation,
        principal,
        true,
        LocalAuthorizationMethod::LocalMtlsV1,
    )
    .map_err(EngineError::Core)?;
    match authorizer.begin_local(context) {
        core::Admission::Granted(capability) => Ok(capability),
        core::Admission::Denied(code) => {
            if code.is_unsupported() {
                Err(EngineError::AuthUnsupported(
                    code.into_core_error().to_string(),
                ))
            } else {
                Err(EngineError::AuthDenied(format!(
                    "local authorization denied: {}",
                    code.as_str()
                )))
            }
        }
        core::Admission::Pending(_) => Err(EngineError::AuthDenied(
            "local authorization unexpectedly pending".into(),
        )),
    }
}

fn default_subnet_text(prefix: &mxcat_local::InterfaceIpv4Prefix) -> String {
    format!("{}/{}", prefix.network, prefix.prefix_len)
}

fn parse_subnet_list(
    values: &[String],
    default_text: &str,
) -> Result<Vec<mxcat_rtc::IpSubnet>, EngineError> {
    let list: Vec<String> = if values.is_empty() {
        vec![default_text.to_owned()]
    } else {
        values.to_vec()
    };
    list.into_iter()
        .map(|text| {
            mxcat_rtc::IpSubnet::parse(&text)
                .map_err(|error| EngineError::LocalPolicyUnsupported(error.to_string()))
        })
        .collect()
}

fn resolve_effective_subnets(
    interface_ip: Ipv4Addr,
    interface_prefix: &mxcat_local::InterfaceIpv4Prefix,
    lab_subnet: Option<core::SourcePrefix>,
    local_subnets: &[String],
    remote_subnets: &[String],
) -> Result<(Vec<mxcat_rtc::IpSubnet>, Vec<mxcat_rtc::IpSubnet>), EngineError> {
    if interface_prefix.address != interface_ip || !interface_prefix.contains(interface_ip) {
        return Err(EngineError::LocalPolicyUnsupported(
            "selected interface prefix does not contain its IPv4 address".into(),
        ));
    }
    if let Some(subnet) = lab_subnet
        && !subnet.contains(IpAddr::V4(interface_ip))
    {
        return Err(EngineError::LocalPolicyUnsupported(format!(
            "configured mDNS lab subnet {} does not contain selected interface address",
            subnet
        )));
    }
    let default_local = lab_subnet
        .map(|s| format!("{}/{}", s.network(), s.prefix_len()))
        .unwrap_or_else(|| default_subnet_text(interface_prefix));
    let local = parse_subnet_list(local_subnets, &default_local)?;
    let remote = parse_subnet_list(remote_subnets, &default_local)?;
    Ok((local, remote))
}

fn validate_mdns_signal_subnet(
    interface_ip: Ipv4Addr,
    lab_subnet: Option<core::SourcePrefix>,
) -> Result<(), EngineError> {
    if let Some(subnet) = lab_subnet
        && !subnet.contains(IpAddr::V4(interface_ip))
    {
        return Err(EngineError::LocalPolicyUnsupported(format!(
            "configured mDNS lab subnet {} does not contain selected signal interface address {}",
            subnet, interface_ip
        )));
    }
    Ok(())
}

fn mdns_signal_interface_ipv4(interface: &str) -> Result<Ipv4Addr, EngineError> {
    mxcat_local::interface_ipv4(interface).map_err(|error| {
        EngineError::LocalPolicyUnsupported(format!(
            "mDNS interface `{interface}` is not usable: {error}; use explicit direct signaling mode"
        ))
    })
}

fn build_rtc_policy(
    resolved: &ResolvedLocalSpec,
) -> Result<(LocalRtcPolicy, NetworkPolicy), EngineError> {
    let requested_family = resolved.ice.ip_family();
    if requested_family == core::IpFamily::V6 {
        return Err(EngineError::LocalPolicyUnsupported(
            "local signaling v1 requires an eligible private IPv4 interface".into(),
        ));
    }
    let interface = resolved
        .spec
        .local_ice_interface_for_session()
        .map_err(EngineError::Core)?
        .ok_or_else(|| {
            EngineError::IceInterfaceRequired(
                "local end-to-end session requires --ice-interface IFNAME".into(),
            )
        })?;
    let (interface_ip, interface_prefix, interface_name, loopback_policy) = if resolved
        .test_loopback
    {
        // Test harness injection is daemon-side only. Even then validate the
        // selected interface: loopback interfaces use the explicit loopback test
        // policy, while private interfaces still use the production policy.
        match mxcat_local::interface_loopback_ipv4_prefix_for_tests(interface.as_str()) {
            Ok(prefix) => (
                prefix.address,
                prefix,
                Some(interface.as_str().to_owned()),
                true,
            ),
            Err(_) => {
                let prefix = mxcat_local::interface_ipv4_prefix(interface.as_str()).map_err(
                    |error| {
                        EngineError::LocalPolicyUnsupported(format!(
                            "ICE interface `{}` is not an eligible private IPv4 or loopback interface: {error}",
                            interface.as_str()
                        ))
                    },
                )?;
                (
                    prefix.address,
                    prefix,
                    Some(interface.as_str().to_owned()),
                    false,
                )
            }
        }
    } else {
        let prefix = mxcat_local::interface_ipv4_prefix(interface.as_str()).map_err(|error| {
            EngineError::LocalPolicyUnsupported(format!(
                "ICE interface `{}` is not an eligible private IPv4 interface: {error}",
                interface.as_str()
            ))
        })?;
        (
            prefix.address,
            prefix,
            Some(interface.as_str().to_owned()),
            false,
        )
    };
    let (local_subnets, remote_subnets) = resolve_effective_subnets(
        interface_ip,
        &interface_prefix,
        resolved.lab_subnet,
        &resolved.local_subnets,
        &resolved.remote_subnets,
    )?;
    let local = if loopback_policy {
        LocalRtcPolicy::loopback_for_tests(
            IpAddr::V4(interface_ip),
            interface_name,
            local_subnets,
            remote_subnets,
        )
    } else {
        LocalRtcPolicy::new(
            IpAddr::V4(interface_ip),
            interface_name,
            local_subnets,
            remote_subnets,
        )
    }
    .map_err(|error| EngineError::LocalPolicyUnsupported(error.to_string()))?;
    let network = NetworkPolicy::local(local.clone())
        .map_err(|error| EngineError::LocalPolicyUnsupported(error.to_string()))?;
    Ok((local, network))
}

fn require_webrtc_backend() -> Result<(), EngineError> {
    if cfg!(feature = "webrtc-backend") {
        Ok(())
    } else {
        Err(EngineError::LocalSignalingUnsupported(
            "local signaling sessions require the webrtc-backend Cargo feature".into(),
        ))
    }
}

async fn create_local_rtc_peer(
    role: RtcRole,
    session_id: &core::SessionId,
    generation: Generation,
    network_policy: NetworkPolicy,
) -> Result<Arc<dyn RtcPeer>, EngineError> {
    require_webrtc_backend()?;
    let backend: SharedRtcBackend = Arc::new(WebrtcBackend::new());
    backend
        .create_session(RtcSessionRequest {
            role,
            session_id: session_id.to_string(),
            generation,
            network_policy,
            network_consent: false,
            limits: SessionLimits::default(),
            turn_credentials: None,
            turn_provider: None,
        })
        .await
}

fn observed_candidate_info(event: &mxcat_rtc::LocalCandidateEvent) -> ObservedCandidateInfo {
    let candidate_type = match event.candidate_type {
        mxcat_rtc::CandidateKind::Host => "host",
        mxcat_rtc::CandidateKind::ServerReflexive => "srflx",
        mxcat_rtc::CandidateKind::PeerReflexive => "prflx",
        mxcat_rtc::CandidateKind::Relay => "relay",
        mxcat_rtc::CandidateKind::Unknown => "unknown",
    };
    ObservedCandidateInfo {
        candidate_type: candidate_type.to_owned(),
        address: event.observed_address(),
        port: event.observed_port(),
        protocol: event.observed_protocol(),
    }
}

async fn apply_selected_path(
    peer: &Arc<dyn RtcPeer>,
    status: &StatusReporter,
    fallback_interface: Option<&str>,
) -> Result<String, EngineError> {
    let path = peer.path_kind().await?;
    let evidence = peer.selected_path_evidence().await?;
    status.update(|state| {
        if let Some(evidence) = evidence.clone() {
            state.selected_pair_local_type = evidence.local_type;
            state.selected_pair_remote_type = evidence.remote_type;
            state.selected_pair_local_interface = evidence
                .local_interface
                .or_else(|| fallback_interface.map(str::to_owned));
            state.selected_pair_local_address = evidence.local_address;
            state.selected_pair_remote_address = evidence.remote_address;
        }
    });
    Ok(path)
}

async fn send_control(
    channel: &Arc<dyn crate::engine::RtcChannel>,
    message: &ControlMessage,
) -> Result<(), EngineError> {
    let bytes = message
        .encode()
        .map_err(|error| EngineError::Protocol(error.to_string()))?;
    channel.send(bytes).await
}

fn build_rtc_description_envelopes(
    service: ProtoService,
    session_id: mxcat_protocol::SessionId,
    attempt: mxcat_protocol::AttemptId,
    kind: EnvelopeKind,
    description: &mxcat_rtc::LocalDescriptionSignal,
) -> Result<Vec<Envelope>, EngineError> {
    let sdp = SdpText::new(description.sdp.clone())
        .map_err(|error| EngineError::Protocol(error.to_string()))?;
    let fingerprint = proto::proto_fingerprint(&description.fingerprint)?;
    if !sdp.needs_fragmentation() {
        let mut envelope =
            Envelope::new(kind, service.clone()).map_err(|error| map_local_error(error, "send"))?;
        envelope.session = Some(session_id.clone());
        envelope.attempt = Some(attempt.clone());
        envelope.sdp = Some(sdp.clone());
        envelope.dtls_fingerprints = Some(vec![fingerprint.clone()]);
        match envelope.validate() {
            Ok(()) => return Ok(vec![envelope]),
            Err(mxcat_protocol::ProtocolError::Oversized { .. }) => {}
            Err(error) => return Err(EngineError::Protocol(error.to_string())),
        }
    }
    let transfer_hex = proto::random_hex_16()?;
    let transfer =
        TransferId::new(&transfer_hex).map_err(|error| EngineError::Protocol(error.to_string()))?;
    let fragments = mxcat_protocol::sdp::fragment_sdp(transfer, &sdp)
        .map_err(|error| EngineError::Protocol(error.to_string()))?;
    let mut envelopes = Vec::with_capacity(fragments.len());
    for fragment in fragments {
        let mut envelope =
            Envelope::new(kind, service.clone()).map_err(|error| map_local_error(error, "send"))?;
        envelope.session = Some(session_id.clone());
        envelope.attempt = Some(attempt.clone());
        envelope.sdp_fragment = Some(fragment);
        envelope.dtls_fingerprints = Some(vec![fingerprint.clone()]);
        envelope
            .validate()
            .map_err(|error| EngineError::Protocol(error.to_string()))?;
        envelopes.push(envelope);
    }
    Ok(envelopes)
}

async fn send_rtc_description(
    session: &mut Session,
    kind: EnvelopeKind,
    description: &mxcat_rtc::LocalDescriptionSignal,
) -> Result<(), EngineError> {
    let envelopes = build_rtc_description_envelopes(
        session.service().clone(),
        session.session_id().clone(),
        session.attempt_id().clone(),
        kind,
        description,
    )?;
    for envelope in envelopes {
        session
            .send(&envelope)
            .await
            .map_err(|error| map_local_error(error, "send"))?;
    }
    Ok(())
}

async fn send_ice_candidate(
    session: &mut Session,
    candidate: &str,
    rtc_generation: u64,
) -> Result<(), EngineError> {
    let service = session.service().clone();
    let candidate =
        IceCandidate::new(candidate).map_err(|error| EngineError::Protocol(error.to_string()))?;
    let mut envelope = Envelope::new(EnvelopeKind::Ice, service)
        .map_err(|error| map_local_error(error, "send"))?;
    envelope.session = Some(session.session_id().clone());
    envelope.attempt = Some(session.attempt_id().clone());
    envelope.ice_generation = Some(IceGeneration::new(rtc_generation));
    envelope.candidates = Some(vec![candidate]);
    session
        .send(&envelope)
        .await
        .map_err(|error| map_local_error(error, "send"))?;
    Ok(())
}

async fn send_ice_done(session: &mut Session, rtc_generation: u64) -> Result<(), EngineError> {
    let service = session.service().clone();
    let mut envelope = Envelope::new(EnvelopeKind::IceDone, service)
        .map_err(|error| map_local_error(error, "send"))?;
    envelope.session = Some(session.session_id().clone());
    envelope.attempt = Some(session.attempt_id().clone());
    envelope.ice_generation = Some(IceGeneration::new(rtc_generation));
    session
        .send(&envelope)
        .await
        .map_err(|error| map_local_error(error, "send"))?;
    Ok(())
}

fn remote_candidates_from_envelope(
    envelope: &Envelope,
    rtc_generation: mxcat_rtc::Generation,
) -> Vec<mxcat_rtc::RemoteCandidate> {
    envelope
        .candidates
        .as_ref()
        .map(|candidates| {
            candidates
                .iter()
                .map(|candidate| mxcat_rtc::RemoteCandidate {
                    version: mxcat_rtc::SIGNAL_VERSION,
                    generation: rtc_generation,
                    candidate: mxcat_rtc::CandidateInit {
                        candidate: candidate.as_str().to_owned(),
                        ..mxcat_rtc::CandidateInit::default()
                    },
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn apply_remote_candidates(
    peer: &Arc<dyn RtcPeer>,
    candidates: Vec<mxcat_rtc::RemoteCandidate>,
) -> Result<(), EngineError> {
    for candidate in candidates {
        match peer.add_remote_candidate(&candidate).await {
            Ok(mxcat_rtc::CandidateOutcome::DroppedPolicy) => {
                return Err(EngineError::LocalPolicyViolation(
                    "remote ICE candidate is outside the strict local policy".into(),
                ));
            }
            Ok(mxcat_rtc::CandidateOutcome::DroppedStaleGeneration) => {}
            Ok(mxcat_rtc::CandidateOutcome::Applied) | Ok(mxcat_rtc::CandidateOutcome::Queued) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

struct EnvelopeSdp {
    reassembler: Option<SdpReassembler>,
    inline_seen: bool,
    deadline_ms: u64,
    clock: Arc<dyn SuspendAwareClock>,
}

impl EnvelopeSdp {
    fn new(handshake_timeout_ms: u64) -> Self {
        Self::with_clock(handshake_timeout_ms, Arc::new(SystemSuspendClock))
    }

    fn with_clock(handshake_timeout_ms: u64, clock: Arc<dyn SuspendAwareClock>) -> Self {
        let now = clock.now_millis();
        Self {
            reassembler: None,
            inline_seen: false,
            deadline_ms: now.saturating_add(handshake_timeout_ms),
            clock,
        }
    }

    fn extract(
        &mut self,
        envelope: &Envelope,
        protocol_session: &mxcat_protocol::SessionId,
    ) -> Result<Option<String>, EngineError> {
        if let Some(sdp) = &envelope.sdp {
            if self.inline_seen || self.reassembler.is_some() {
                return Err(EngineError::Protocol(
                    "mixed or duplicate local SDP descriptions".into(),
                ));
            }
            self.inline_seen = true;
            return Ok(Some(sdp.as_str().to_owned()));
        }
        let Some(fragment) = envelope.sdp_fragment.as_ref() else {
            return Err(EngineError::Protocol("missing local SDP".into()));
        };
        if self.inline_seen {
            return Err(EngineError::Protocol(
                "mixed or duplicate local SDP descriptions".into(),
            ));
        }
        let now = self.clock.now_millis();
        let reassembler = self.reassembler.get_or_insert_with(|| {
            SdpReassembler::new(
                protocol_session.clone(),
                TimestampMs::from_millis(self.deadline_ms),
            )
        });
        match reassembler.accept_fragment(TimestampMs::from_millis(now), fragment) {
            Ok(Some(sdp)) => Ok(Some(sdp.as_str().to_owned())),
            Ok(None) => Ok(None),
            Err(error) => Err(EngineError::Protocol(format!(
                "invalid local SDP fragment: {error}"
            ))),
        }
    }
}

fn first_envelope_fingerprint(
    envelope: &Envelope,
) -> Result<mxcat_rtc::DtlsFingerprint, EngineError> {
    let fingerprints = envelope
        .dtls_fingerprints
        .as_ref()
        .ok_or_else(|| EngineError::Protocol("missing local DTLS fingerprint".into()))?;
    let first = fingerprints
        .first()
        .ok_or_else(|| EngineError::Protocol("missing local DTLS fingerprint".into()))?;
    proto::rtc_fingerprint(first)
}

const DISCOVERY_ONLY_MAX_PENDING_HANDSHAKES: usize = 16;
const DISCOVERY_ONLY_MAX_ACTIVE_CONNECTIONS: usize = 32;
const DISCOVERY_ACCEPT_INITIAL_BACKOFF: Duration = Duration::from_millis(25);
const DISCOVERY_ACCEPT_MAX_BACKOFF: Duration = Duration::from_secs(1);

fn should_retry_accept(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = error.raw_os_error() {
        return code == nix::errno::Errno::EMFILE as i32
            || code == nix::errno::Errno::ENFILE as i32
            || code == nix::errno::Errno::ENOBUFS as i32
            || code == nix::errno::Errno::ENOMEM as i32;
    }
    false
}

async fn accept_with_backoff<F, Fut>(
    mut accept: F,
    cancel: &CancellationToken,
    backoff: &mut Duration,
    status: &StatusReporter,
) -> Result<Option<(tokio::net::TcpStream, SocketAddr)>, EngineError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<(tokio::net::TcpStream, SocketAddr)>>,
{
    loop {
        if cancel.is_cancelled() {
            return Ok(None);
        }
        let accepted = tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(None),
            result = accept() => result,
        };
        match accepted {
            Ok(connection) => {
                *backoff = DISCOVERY_ACCEPT_INITIAL_BACKOFF;
                return Ok(Some(connection));
            }
            Err(error) if should_retry_accept(&error) => {
                tracing::debug!(
                    error = %error,
                    "transient discovery-only listener accept error; retrying"
                );
                let delay = *backoff;
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Ok(None),
                    () = tokio::time::sleep(delay) => {}
                }
                *backoff = (*backoff * 2).min(DISCOVERY_ACCEPT_MAX_BACKOFF);
            }
            Err(error) => {
                let mapped = map_listen_io_kind(error.kind());
                status.set_error(&mapped);
                return Err(mapped);
            }
        }
    }
}

async fn run_discover_only_listener(
    base: crate::ipc::ListenRequest,
    resolved: ResolvedLocalSpec,
    cancel: CancellationToken,
    status: StatusReporter,
    events: JobEventSender,
) -> Result<(), EngineError> {
    let identity = Identity::load(resolved.identity_dir.as_path()).map_err(map_identity_error)?;
    let acceptor = mxcat_local::tls::build_server_tls(&identity)
        .map_err(|error| map_local_error(error, "listen"))?;
    let allowed_names = identity.peer_names().to_vec();
    let service =
        ProtoService::new(&base.name).map_err(|error| EngineError::Protocol(error.to_string()))?;
    let bind = resolved
        .bind
        .as_ref()
        .ok_or_else(|| EngineError::InvalidRequest("direct listener bind missing".into()))?
        .socket_addr();
    let handshake_timeout = Duration::from_millis(base.handshake_timeout_ms);
    let idle_timeout = Duration::from_millis(base.timeout_ms);
    let tcp = TcpListener::bind(bind)
        .await
        .map_err(|error| map_listen_io_kind(error.kind()))?;
    let local_addr = tcp
        .local_addr()
        .map_err(|error| map_listen_io_kind(error.kind()))?;
    let port = ProtoPort::new(
        base.target
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .ok_or_else(|| EngineError::InvalidRequest("invalid target port".into()))?,
    )
    .map_err(|error| EngineError::Protocol(error.to_string()))?;
    let mode = match base.mode {
        crate::ipc::ListenerModeWire::Exclusive => ProtoMode::Exclusive,
        crate::ipc::ListenerModeWire::Multi => ProtoMode::Multi,
    };
    let instance = fresh_instance_id().map_err(|error| map_local_error(error, "listen"))?;
    status.update(|state| {
        state.signaling_endpoint = Some(local_addr.to_string());
        state.signaling_port = Some(local_addr.port());
        state.ice_interface = Some("discovery-only".into());
    });
    events.ready(None, None, None);
    events.state("listening");
    let pending_handshakes = Arc::new(tokio::sync::Semaphore::new(
        DISCOVERY_ONLY_MAX_PENDING_HANDSHAKES,
    ));
    let active_connections = Arc::new(tokio::sync::Semaphore::new(
        DISCOVERY_ONLY_MAX_ACTIVE_CONNECTIONS,
    ));
    let mut scope = SessionTaskScope::new(CancellationToken::new());
    let mut accept_backoff = DISCOVERY_ACCEPT_INITIAL_BACKOFF;
    let loop_result: Result<(), EngineError> = loop {
        scope.reap();
        let accepted =
            match accept_with_backoff(|| tcp.accept(), &cancel, &mut accept_backoff, &status).await
            {
                Ok(Some(accepted)) => accepted,
                Ok(None) => break Ok(()),
                Err(error) => break Err(error),
            };
        let (stream, _peer) = accepted;
        {
            let Ok(active_permit) = active_connections.clone().try_acquire_owned() else {
                status.update(|state| {
                    state.denied = state.denied.saturating_add(1);
                });
                drop(stream);
                continue;
            };
            let Ok(pending_permit) = pending_handshakes.clone().try_acquire_owned() else {
                status.update(|state| {
                    state.denied = state.denied.saturating_add(1);
                });
                drop(active_permit);
                drop(stream);
                continue;
            };
            let acceptor = acceptor.clone();
            let names = allowed_names.clone();
            let service = service.clone();
            let instance = instance.clone();
            let child_cancel = scope.child_token();
            let task_status = status.clone();
            scope.spawn(async move {
                    let _active_permit = active_permit;
                    let handshake = tokio::select! {
                        biased;
                        () = child_cancel.cancelled() => return,
                        result = tokio::time::timeout(
                            handshake_timeout,
                            mxcat_local::tls::accept_tls(&acceptor, stream, &names),
                        ) => result,
                    };
                    drop(pending_permit);
                    let Ok(Ok((tls, peer))) = handshake else {
                        task_status.update(|state| {
                            state.denied = state.denied.saturating_add(1);
                        });
                        return;
                    };
                    let Ok(mut channel) = mxcat_local::SignalChannel::new(tls, peer) else {
                        task_status.update(|state| {
                            state.denied = state.denied.saturating_add(1);
                        });
                        return;
                    };
                    let mut seen = std::collections::HashSet::new();
                    let mut idle_deadline = tokio::time::Instant::now() + idle_timeout;
                    loop {
                        let envelope = tokio::select! {
                            biased;
                            () = child_cancel.cancelled() => break,
                            () = tokio::time::sleep_until(idle_deadline) => break,
                            received = channel.recv() => match received {
                                Ok(envelope) => envelope,
                                Err(_) => break,
                            },
                        };
                        idle_deadline = tokio::time::Instant::now() + idle_timeout;
                        if envelope.validate_for_role(EnvelopeRole::Connector).is_err()
                            || !seen.insert(envelope.id.clone())
                            || seen.len() > 512
                        {
                            break;
                        }
                        if envelope.service != service {
                            let Ok(mut reject) =
                                Envelope::new(EnvelopeKind::Reject, envelope.service.clone())
                            else {
                                break;
                            };
                            reject.request_id = Some(RequestId::from(envelope.id.clone()));
                            reject.instance = Some(instance.clone());
                            reject.reason = Some(RefusalReason::NoSuchService);
                            let sent = tokio::select! {
                                biased;
                                () = child_cancel.cancelled() => false,
                                result = tokio::time::timeout(idle_timeout, channel.send(&reject)) => matches!(result, Ok(Ok(()))),
                            };
                            if !sent {
                                break;
                            }
                            break;
                        }
                        match envelope.kind {
                            EnvelopeKind::Discover => {
                                let Ok(mut offer) = Envelope::new(EnvelopeKind::Offer, service.clone())
                                else {
                                    break;
                                };
                                offer.request_id = Some(RequestId::from(envelope.id.clone()));
                                offer.instance = Some(instance.clone());
                                offer.port = Some(port);
                                offer.mode = Some(mode);
                                offer.availability = Some(Availability::Available);
                                let sent = tokio::select! {
                                    biased;
                                    () = child_cancel.cancelled() => false,
                                    result = tokio::time::timeout(idle_timeout, channel.send(&offer)) => matches!(result, Ok(Ok(()))),
                                };
                                if !sent {
                                    break;
                                }
                            }
                            EnvelopeKind::Reserve => {
                                let Ok(mut reject) = Envelope::new(EnvelopeKind::Reject, service.clone())
                                else {
                                    break;
                                };
                                reject.request_id = Some(RequestId::from(envelope.id.clone()));
                                reject.instance = Some(instance.clone());
                                reject.reason = Some(RefusalReason::Unsupported);
                                let sent = tokio::select! {
                                    biased;
                                    () = child_cancel.cancelled() => false,
                                    result = tokio::time::timeout(idle_timeout, channel.send(&reject)) => matches!(result, Ok(Ok(()))),
                                };
                                if !sent {
                                    break;
                                }
                                break;
                            }
                            EnvelopeKind::Close | EnvelopeKind::Cancel => break,
                            _ => break,
                        }
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(1), channel.shutdown()).await;
                });
        }
    };
    drop(tcp);
    scope.shutdown().await;
    loop_result
}

fn session_config() -> SessionConfig {
    SessionConfig {
        stream: StreamConfig {
            max_data_payload: RTC_MAX_DATA_PAYLOAD_BYTES,
            ..StreamConfig::default()
        },
        open_deadline: Duration::from_secs(5),
        monitor_interval: Duration::from_millis(20),
    }
}

fn fallback_ice_interface(resolved: &ResolvedLocalSpec) -> Option<String> {
    resolved
        .spec
        .local_ice_interface_for_session()
        .ok()
        .flatten()
        .or(resolved.ice_interface.as_ref())
        .or(resolved.signal_interface.as_ref())
        .map(|name| name.as_str().to_owned())
}

fn should_retry_bind(kind: std::io::ErrorKind, attempt: u32) -> bool {
    attempt < 2
        && matches!(
            kind,
            std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::TimedOut
        )
}

async fn bind_direct_with_retry(config: ListenerConfig) -> Result<DirectListener, EngineError> {
    let mut delay = Duration::from_millis(100);
    let mut last = None;
    for attempt in 0..3 {
        match DirectListener::bind(config.clone()).await {
            Ok(listener) => return Ok(listener),
            Err(LocalError::Connect(kind)) if should_retry_bind(kind, attempt) => {
                last = Some(LocalError::Connect(kind));
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_millis(400));
            }
            Err(error) => return Err(map_local_error(error, "listen")),
        }
    }
    Err(map_local_error(
        last.unwrap_or(LocalError::Timeout("listen")),
        "listen",
    ))
}

#[cfg(target_os = "linux")]
async fn start_mdns_advertiser(
    interface: &str,
    interface_ipv4: Ipv4Addr,
    port: u16,
    cancel: &CancellationToken,
) -> Result<mxcat_local::mdns::MdnsAdvertiser, EngineError> {
    use mxcat_local::mdns::{MdnsAdvertiser, MdnsError};
    let port = ProtoPort::new(port).map_err(|error| EngineError::Protocol(error.to_string()))?;
    let mut delay = Duration::from_millis(100);
    let mut last = None;
    for attempt in 0..3 {
        if cancel.is_cancelled() {
            return Err(map_mdns_error(MdnsError::Cancelled));
        }
        match MdnsAdvertiser::start_with_ipv4_async(interface, interface_ipv4, port, cancel).await {
            Ok(advertiser) => return Ok(advertiser),
            Err(error @ MdnsError::Unavailable(_)) if attempt < 2 => {
                last = Some(error);
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(map_mdns_error(MdnsError::Cancelled));
                    }
                    () = tokio::time::sleep(delay) => {}
                }
                delay = (delay * 2).min(Duration::from_millis(400));
            }
            Err(error) => return Err(map_mdns_error(error)),
        }
    }
    Err(map_mdns_error(
        last.unwrap_or(MdnsError::Unavailable("advertise failed")),
    ))
}

#[cfg(not(target_os = "linux"))]
async fn start_mdns_advertiser(
    _interface: &str,
    _interface_ipv4: Ipv4Addr,
    _port: u16,
) -> Result<(), EngineError> {
    Err(EngineError::LocalSignalingUnsupported(
        "mDNS discovery is supported only on Linux".into(),
    ))
}

#[derive(Clone)]
struct ListenerSessionEnv {
    daemon_budget: Arc<DaemonQueueBudget>,
    core_service: core::ServiceName,
    expected: ExpectedPeerNames,
    policy: LocalListenerPolicy,
    generation: Generation,
    pin: PinnedTarget,
    bind: EffectiveBind,
    network_policy: NetworkPolicy,
    ice_interface: Option<String>,
    handshake_timeout_ms: u64,
    heartbeat_ms: u64,
    lease_timeout_ms: u64,
    status: StatusReporter,
    events: JobEventSender,
}

struct ListenerCountGuard {
    status: StatusReporter,
    active: bool,
    denied: bool,
}

impl ListenerCountGuard {
    fn new(status: StatusReporter) -> Self {
        Self {
            status,
            active: false,
            denied: false,
        }
    }

    fn mark_active(&mut self) {
        self.active = true;
        self.status.update(|state| {
            state.sessions = state.sessions.saturating_add(1);
            state.accepted = state.accepted.saturating_add(1);
            state.last_error_code = None;
        });
    }

    fn mark_denied(&mut self) {
        self.denied = true;
    }
}

impl Drop for ListenerCountGuard {
    fn drop(&mut self) {
        self.status.update(|state| {
            if self.active {
                state.sessions = state.sessions.saturating_sub(1);
                if state.sessions == 0 {
                    state.selected_pair_local_type = None;
                    state.selected_pair_remote_type = None;
                    state.selected_pair_local_interface = None;
                    state.selected_pair_local_address = None;
                    state.selected_pair_remote_address = None;
                }
            }
            if self.denied {
                state.denied = state.denied.saturating_add(1);
            }
        });
    }
}

async fn close_signal(sig: &mut Option<Session>) {
    if let Some(session) = sig.take() {
        let _ = session.close().await;
    }
}

async fn close_signal_bounded(sig: &mut Option<Session>, grace: Duration) {
    let _ = tokio::time::timeout(grace, close_signal(sig)).await;
}

/// Bound a best-effort session close so a stalled TLS/signaling close cannot
/// keep a connector job alive past the cleanup grace period.
async fn close_with_grace<F>(close: F, grace: Duration)
where
    F: std::future::Future<Output = mxcat_local::LocalResult<()>>,
{
    let _ = tokio::time::timeout(grace, close).await;
}

/// Reject a session whose authenticated mDNS identity no longer matches while
/// bounding the best-effort close of the already established connection.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
async fn reject_mdns_mismatch_session<F>(
    error: EngineError,
    close: F,
    grace: Duration,
) -> Result<(), EngineError>
where
    F: std::future::Future<Output = mxcat_local::LocalResult<()>>,
{
    close_with_grace(close, grace).await;
    Err(error)
}

async fn send_peer_event(
    event: mxcat_rtc::SignalingEvent,
    sig: &mut Option<Session>,
    events: &JobEventSender,
    rtc_generation: u64,
    gathering_complete: &mut bool,
) -> Result<(), EngineError> {
    match event {
        mxcat_rtc::SignalingEvent::LocalCandidate(candidate) => {
            if candidate.candidate.candidate.is_empty() {
                return Ok(());
            }
            events.observed_candidate(observed_candidate_info(&candidate));
            let session = sig
                .as_mut()
                .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
            send_ice_candidate(session, &candidate.candidate.candidate, rtc_generation).await?;
        }
        mxcat_rtc::SignalingEvent::IceGatheringComplete { .. } => {
            let session = sig
                .as_mut()
                .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
            send_ice_done(session, rtc_generation).await?;
            *gathering_complete = true;
        }
        mxcat_rtc::SignalingEvent::IceCandidateError { error_text, .. } => {
            return Err(EngineError::Negotiation(format!(
                "ICE candidate gathering error: {error_text}"
            )));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cleanup_listener_session(
    peer: Option<&Arc<dyn RtcPeer>>,
    control: Option<&Arc<dyn RtcChannel>>,
    sig: &mut Option<Session>,
    authorizer: Option<&mut LocalAuthorizer>,
    capability: Option<&AuthorizedSession>,
    tcp_session: Option<&ListenerSession>,
    cancel: &CancellationToken,
    core_session: &core::SessionId,
    generation: Generation,
    shutdown_grace: Duration,
) {
    // Revoke authorization before any cleanup await can block so a cancelled
    // or stuck peer cannot keep the capability live or the session issued.
    if let Some(authorizer) = authorizer {
        authorizer.invalidate_session(core_session);
    }
    if let Some(capability) = capability {
        capability.invalidate();
    }
    let cleanup_start = tokio::time::Instant::now();
    let cleanup_deadline = cleanup_start + shutdown_grace;
    if let Some(tcp_session) = tcp_session {
        let tcp_deadline = (cleanup_start + Duration::from_millis(500)).min(cleanup_deadline);
        let _ = tokio::time::timeout_at(tcp_deadline, tcp_session.shutdown()).await;
    }
    if let Some(control) = control
        && !cancel.is_cancelled()
    {
        let send_deadline = (cleanup_start + Duration::from_millis(750)).min(cleanup_deadline);
        let _ = tokio::time::timeout_at(
            send_deadline,
            send_control(
                control,
                &ControlMessage::close(core_session, generation).unwrap_or(ControlMessage::Close {
                    v: 1,
                    session: core_session.to_string(),
                    instance: proto::generation_instance(generation).to_string(),
                }),
            ),
        )
        .await;
    }
    let close_control = async {
        if let Some(control) = control {
            let _ = control.close().await;
        }
    };
    let close_peer = async {
        if let Some(peer) = peer {
            let _ = peer.close().await;
        }
    };
    let _ = tokio::join!(
        tokio::time::timeout_at(cleanup_deadline, close_control),
        tokio::time::timeout_at(cleanup_deadline, close_peer),
        tokio::time::timeout_at(cleanup_deadline, close_signal(sig)),
    );
}

async fn run_listener_session(
    session: Session,
    env: ListenerSessionEnv,
    cancel: CancellationToken,
) {
    let mut guard = ListenerCountGuard::new(env.status.clone());
    let result = run_listener_session_inner(session, &env, &cancel, &mut guard).await;
    if let Err(error) = result {
        if matches!(
            error,
            EngineError::AuthDenied(_)
                | EngineError::AuthUnsupported(_)
                | EngineError::LocalPolicyViolation(_)
                | EngineError::LocalPolicyUnsupported(_)
        ) {
            guard.mark_denied();
        }
        env.status.set_error(&error);
        tracing::debug!(
            service = %env.core_service,
            code = %error.to_ipc_error().code,
            "local listener session ended with error"
        );
    }
}

async fn run_listener_session_inner(
    session: Session,
    env: &ListenerSessionEnv,
    cancel: &CancellationToken,
    guard: &mut ListenerCountGuard,
) -> Result<(), EngineError> {
    let mut sig = Some(session);
    let core_session = match core_session_id(sig.as_ref().expect("session present")) {
        Ok(core_session) => core_session,
        Err(error) => {
            close_signal_bounded(&mut sig, LOCAL_SESSION_SHUTDOWN_GRACE).await;
            return Err(error);
        }
    };
    let generation = match derive_generation(sig.as_ref().expect("session present").instance_id()) {
        Ok(generation) => generation,
        Err(error) => {
            close_signal_bounded(&mut sig, LOCAL_SESSION_SHUTDOWN_GRACE).await;
            return Err(error);
        }
    };
    if generation != env.generation {
        cleanup_listener_session(
            None,
            None,
            &mut sig,
            None,
            None,
            None,
            cancel,
            &core_session,
            generation,
            LOCAL_SESSION_SHUTDOWN_GRACE,
        )
        .await;
        return Err(EngineError::Protocol(
            "local session generation does not match listener generation".into(),
        ));
    }
    let rtc_generation = mxcat_rtc::Generation::new(generation.get());
    let peer = match cancellable(
        cancel,
        create_local_rtc_peer(
            RtcRole::Listener,
            &core_session,
            generation,
            env.network_policy.clone(),
        ),
    )
    .await
    {
        Ok(Some(peer)) => peer,
        Ok(None) => {
            cleanup_listener_session(
                None,
                None,
                &mut sig,
                None,
                None,
                None,
                cancel,
                &core_session,
                generation,
                LOCAL_SESSION_SHUTDOWN_GRACE,
            )
            .await;
            return Ok(());
        }
        Err(error) => {
            cleanup_listener_session(
                None,
                None,
                &mut sig,
                None,
                None,
                None,
                cancel,
                &core_session,
                generation,
                LOCAL_SESSION_SHUTDOWN_GRACE,
            )
            .await;
            return Err(error);
        }
    };
    let protocol_session = sig.as_ref().expect("session present").session_id().clone();
    let mut control: Option<Arc<dyn RtcChannel>> = None;
    let mut authorizer: Option<LocalAuthorizer> = None;
    let mut capability: Option<AuthorizedSession> = None;
    let mut tcp_session: Option<Arc<ListenerSession>> = None;
    let mut active = false;
    let result: Result<(), EngineError> = async {
    let mut sdp = EnvelopeSdp::new(env.handshake_timeout_ms);
    let deadline = tokio::time::Instant::now() + Duration::from_millis(env.handshake_timeout_ms);
    let (offer, offer_sdp) = loop {
        let received = {
            let session = sig
                .as_mut()
                .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(()),
                () = tokio::time::sleep_until(deadline) => {
                    return Err(EngineError::Negotiation("timed out waiting for local RTC offer".into()));
                }
                received = session.recv() => received,
            }
        };
        let envelope = match received {
            Ok(envelope) => envelope,
            Err(error) => return Err(map_local_error(error, "listen")),
        };
        match envelope.kind {
            EnvelopeKind::RtcOffer => {
                if let Some(offer_sdp) = sdp.extract(&envelope, &protocol_session)? {
                    break (envelope, offer_sdp);
                }
            }
            EnvelopeKind::Ice => {
                let candidates = remote_candidates_from_envelope(&envelope, rtc_generation);
                let Some(()) =
                    cancellable(cancel, apply_remote_candidates(&peer, candidates)).await?
                else {
                    return Ok(());
                };
            }
            EnvelopeKind::IceDone => {}
            EnvelopeKind::Cancel | EnvelopeKind::Close => return Ok(()),
            _ => {
                return Err(EngineError::Protocol(
                    "unexpected local signaling envelope before RTC offer".into(),
                ));
            }
        }
    };
    let expected_fingerprint = first_envelope_fingerprint(&offer)?;
    let remote = mxcat_rtc::RemoteDescription {
        version: mxcat_rtc::SIGNAL_VERSION,
        generation: rtc_generation,
        sdp_type: mxcat_rtc::SdpType::Offer,
        sdp: offer_sdp,
    };
    let Some(answer) = cancellable(
        cancel,
        peer.accept_remote_description(&remote, &expected_fingerprint),
    )
    .await?
    else {
        return Ok(());
    };
    let answer = answer
        .ok_or_else(|| EngineError::Negotiation("local RTC listener produced no answer".into()))?;
    {
        let session = sig
            .as_mut()
            .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
        let Some(()) =
            cancellable(cancel, send_rtc_description(session, EnvelopeKind::RtcAnswer, &answer))
                .await?
        else {
            return Ok(());
        };
    }
    // Wait for transport connection while exchanging candidates/signaling.
    let mut gathering_complete = false;
    let connected = {
        let wait = peer.wait_connected();
        tokio::pin!(wait);
        loop {
            let session = sig
                .as_mut()
                .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(()),
                () = tokio::time::sleep_until(deadline) => {
                    return Err(EngineError::Negotiation("local handshake timed out".into()));
                }
                result = &mut wait => break result,
                event = peer.next_signaling_event(), if !gathering_complete => {
                    let event = event?;
                    let Some(()) = cancellable(
                        cancel,
                        send_peer_event(
                            event,
                            &mut sig,
                            &env.events,
                            generation.get(),
                            &mut gathering_complete,
                        ),
                    )
                    .await?
                    else {
                        return Ok(());
                    };
                }
                received = session.recv() => {
                    let envelope = match received {
                        Ok(envelope) => envelope,
                        Err(error) => return Err(map_local_error(error, "listen")),
                    };
                    match envelope.kind {
                        EnvelopeKind::Ice => {
                            let candidates = remote_candidates_from_envelope(&envelope, rtc_generation);
                            let Some(()) =
                                cancellable(cancel, apply_remote_candidates(&peer, candidates)).await?
                            else {
                                return Ok(());
                            };
                        }
                        EnvelopeKind::IceDone => {}
                        EnvelopeKind::Cancel | EnvelopeKind::Close => return Ok(()),
                        _ => {
                            return Err(EngineError::Protocol(
                                "unexpected local signaling envelope during RTC connection".into(),
                            ));
                        }
                    }
                }
            }
        }
    };
    connected?;
    if !peer.fingerprint_verified() {
        return Err(EngineError::Negotiation(
            "local remote DTLS fingerprint is not verified".into(),
        ));
    }
    let Some(path) =
        cancellable(cancel, apply_selected_path(&peer, &env.status, env.ice_interface.as_deref()))
            .await?
    else {
        return Ok(());
    };
    // Open control channel while continuing signaling/candidate exchange.
    let control_channel = {
        let fut = peer.control_channel();
        tokio::pin!(fut);
        loop {
            let session = sig
                .as_mut()
                .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(()),
                () = tokio::time::sleep_until(deadline) => {
                    return Err(EngineError::Negotiation("local control channel timed out".into()));
                }
                result = &mut fut => break result?,
                event = peer.next_signaling_event(), if !gathering_complete => {
                    let event = event?;
                    let Some(()) = cancellable(
                        cancel,
                        send_peer_event(
                            event,
                            &mut sig,
                            &env.events,
                            generation.get(),
                            &mut gathering_complete,
                        ),
                    )
                    .await?
                    else {
                        return Ok(());
                    };
                }
                received = session.recv() => {
                    let envelope = match received {
                        Ok(envelope) => envelope,
                        Err(error) => return Err(map_local_error(error, "listen")),
                    };
                    match envelope.kind {
                        EnvelopeKind::Ice => {
                            let candidates = remote_candidates_from_envelope(&envelope, rtc_generation);
                            let Some(()) =
                                cancellable(cancel, apply_remote_candidates(&peer, candidates)).await?
                            else {
                                return Ok(());
                            };
                        }
                        EnvelopeKind::IceDone => {}
                        EnvelopeKind::Cancel | EnvelopeKind::Close => return Ok(()),
                        _ => {}
                    }
                }
            }
        }
    };
    control = Some(control_channel.clone());
    let control = control_channel;
    let hello_method = loop {
        let session = sig
            .as_mut()
            .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(()),
            () = tokio::time::sleep_until(deadline) => {
                return Err(EngineError::Negotiation("timed out waiting for local HELLO".into()));
            }
            event = peer.next_signaling_event(), if !gathering_complete => {
                let event = event?;
                let Some(()) = cancellable(
                    cancel,
                    send_peer_event(
                        event,
                        &mut sig,
                        &env.events,
                        generation.get(),
                        &mut gathering_complete,
                    ),
                )
                .await?
                else {
                    return Ok(());
                };
            }
            received = session.recv() => {
                let envelope = match received {
                    Ok(envelope) => envelope,
                    Err(error) => return Err(map_local_error(error, "listen")),
                };
                match envelope.kind {
                    EnvelopeKind::Ice => {
                        let candidates = remote_candidates_from_envelope(&envelope, rtc_generation);
                        let Some(()) =
                            cancellable(cancel, apply_remote_candidates(&peer, candidates)).await?
                        else {
                            return Ok(());
                        };
                    }
                    EnvelopeKind::IceDone => {}
                    EnvelopeKind::Cancel | EnvelopeKind::Close => return Ok(()),
                    _ => {}
                }
            }
            received = control.recv() => {
                let bytes = match received {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => return Ok(()),
                    Err(error) => return Err(EngineError::Negotiation(error.to_string())),
                };
                let message = ControlMessage::decode(&bytes)
                    .map_err(|error| EngineError::Protocol(error.to_string()))?;
                if validate_binding(&message, &core_session, generation).is_err() {
                    return Err(EngineError::Protocol("local control binding mismatch".into()));
                }
                match message {
                    ControlMessage::Hello { method, .. } => break method,
                    ControlMessage::Close { .. } => return Ok(()),
                    _ => {
                        return Err(EngineError::Protocol(
                            "expected local HELLO on control channel".into(),
                        ));
                    }
                }
            }
        }
    };
    match core::LocalAuthorizationMethod::parse(&hello_method) {
        Ok(core::LocalAuthorizationMethod::LocalMtlsV1) => {}
        Ok(core::LocalAuthorizationMethod::Unsupported(_)) => {
            return Err(EngineError::LocalPolicyUnsupported(
                "local listener only accepts local-mtls-v1".into(),
            ));
        }
        Err(error) => return Err(EngineError::Core(error)),
    }
    authorizer = Some(local_authorizer(&env.policy, LocalRole::Listener)?);
    let authorized = authorize_local_session(
        authorizer.as_mut().expect("local authorizer initialized"),
        sig.as_ref().expect("session present"),
        &env.expected,
        &core_session,
        generation,
        LocalRole::Listener,
    )?;
    capability = Some(authorized.clone());
    let ready = ControlMessage::ready(
        &core_session,
        generation,
        core::MAX_STREAMS_PER_SESSION as u32,
        core::INITIAL_RECEIVE_CREDIT_BYTES,
    )
    .map_err(|error| EngineError::Protocol(error.to_string()))?;
    let Some(()) = cancellable(cancel, send_control(&control, &ready)).await? else {
        return Ok(());
    };
    let Some(()) = cancellable(cancel, peer.admit_streams()).await? else {
        return Ok(());
    };
    let expiry = Arc::new(LocalLeaseGuard::new(
        &core_session,
        generation,
        env.heartbeat_ms,
        env.lease_timeout_ms,
    )?);
    let stats = Arc::new(StreamByteStats::default());
    let transport: Arc<dyn mxcat_tcp::StreamTransport> =
        Arc::new(RtcStreamTransport::new(peer.clone(), stats.clone()));
    let tcp_session_value = Arc::new(
        ListenerSession::new_with_expiry_and_daemon_budget(
            transport,
            authorized.clone(),
            generation,
            env.bind.clone(),
            env.pin.clone(),
            "127.0.0.1".parse().expect("loopback"),
            session_config(),
            Some(Arc::clone(&expiry) as Arc<dyn SessionExpiry>),
            Some(Arc::clone(&env.daemon_budget)),
        )
        .map_err(|error| EngineError::Negotiation(error.to_string()))?,
    );
    tcp_session = Some(Arc::clone(&tcp_session_value));
    let tcp_session = tcp_session_value;
    guard.mark_active();
    active = true;
    let peer_name = sig
        .as_ref()
        .map(|session| session.peer().name.clone())
        .unwrap_or_default();
    env.events.ready(None, Some(peer_name), Some(path.clone()));
    env.events.state("active");
    let mut heartbeat = tokio::time::interval(Duration::from_millis(env.heartbeat_ms));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut stats_interval = tokio::time::interval(Duration::from_millis(40));
    stats_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let loop_result: Result<(), EngineError> = loop {
        let session = sig
            .as_mut()
            .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
        tokio::select! {
            biased;
            () = cancel.cancelled() => break Ok(()),
            event = peer.next_signaling_event(), if !gathering_complete => {
                let event = match event {
                    Ok(event) => event,
                    Err(error) => break Err(error),
                };
                match cancellable(
                    cancel,
                    send_peer_event(
                        event,
                        &mut sig,
                        &env.events,
                        generation.get(),
                        &mut gathering_complete,
                    ),
                )
                .await
                {
                    Ok(Some(())) => {}
                    Ok(None) => break Ok(()),
                    Err(error) => break Err(error),
                }
            }
            received = session.recv() => {
                let envelope = match received {
                    Ok(envelope) => envelope,
                    Err(error) => break Err(map_local_error(error, "listen")),
                };
                match envelope.kind {
                    EnvelopeKind::Ice => {
                        let candidates = remote_candidates_from_envelope(&envelope, rtc_generation);
                        match cancellable(cancel, apply_remote_candidates(&peer, candidates)).await {
                            Ok(Some(())) => {}
                            Ok(None) => break Ok(()),
                            Err(error) => break Err(error),
                        }
                    }
                    EnvelopeKind::IceDone => {}
                    EnvelopeKind::Close | EnvelopeKind::Cancel => break Ok(()),
                    _ => {}
                }
            }
            received = control.recv() => {
                let bytes = match received {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => break Ok(()),
                    Err(error) => break Err(EngineError::Negotiation(error.to_string())),
                };
                let message = match ControlMessage::decode(&bytes) {
                    Ok(message) => message,
                    Err(error) => break Err(EngineError::Protocol(error.to_string())),
                };
                if let ControlMessage::Pong {
                    session: message_session,
                    instance: message_instance,
                    nonce,
                    ..
                } = &message
                {
                    // Cross-session, duplicate, stale and expired PONG replies
                    // are ignored without advancing this session's lease.
                    let _ = expiry.receive_pong(message_session, message_instance, nonce);
                } else {
                    if validate_binding(&message, &core_session, generation).is_err() {
                        break Err(EngineError::Protocol("local control binding mismatch".into()));
                    }
                    match message {
                        ControlMessage::Ping { nonce, .. } => {
                            // Answering a peer PING never advances our lease;
                            // only a matching outstanding PONG does.
                            if let Ok(reply) = ControlMessage::heartbeat(true, &core_session, generation, &nonce) {
                                match cancellable(cancel, send_control(&control, &reply)).await {
                                    Ok(Some(())) | Err(_) => {}
                                    Ok(None) => break Ok(()),
                                }
                            }
                        }
                        ControlMessage::Close { .. } => break Ok(()),
                        _ => break Err(EngineError::Protocol("unexpected local control message".into())),
                    }
                }
            }
            _ = heartbeat.tick() => {
                if expiry.expired() {
                    break Err(EngineError::Negotiation("local session lease expired".into()));
                }
                let nonce = match expiry.issue_ping() {
                    Ok(nonce) => nonce,
                    Err(error) => break Err(error),
                };
                if let Ok(message) = ControlMessage::heartbeat(false, &core_session, generation, &nonce) {
                    match cancellable(cancel, send_control(&control, &message)).await {
                        Ok(Some(())) => {}
                        Ok(None) => break Ok(()),
                        Err(_) => {
                            break Err(EngineError::Negotiation("local control send failed".into()));
                        }
                    }
                }
            }
            _ = stats_interval.tick() => {
                if tcp_session.is_stopped() {
                    break Ok(());
                }
                env.events.stats(
                    tcp_session.active_streams() as u32,
                    stats.bytes_in(),
                    stats.bytes_out(),
                );
                env.status.update(|state| {
                    state.open_requests = tcp_session.open_requests();
                    state.target_dials = tcp_session.target_dials();
                });
            }
        }
    };
    loop_result
    }.await;
    cleanup_listener_session(
        Some(&peer),
        control.as_ref(),
        &mut sig,
        authorizer.as_mut(),
        capability.as_ref(),
        tcp_session.as_deref(),
        cancel,
        &core_session,
        generation,
        LOCAL_SESSION_SHUTDOWN_GRACE,
    )
    .await;
    if active {
        env.events.state("listening");
    }
    result
}

async fn run_listener_job(
    base: crate::ipc::ListenRequest,
    resolved: ResolvedLocalSpec,
    cancel: CancellationToken,
    status: StatusReporter,
    events: JobEventSender,
    daemon_budget: Arc<DaemonQueueBudget>,
) -> Result<(), EngineError> {
    let discovery_only = resolved.mode == SignalingMode::Direct && resolved.ice_interface.is_none();
    if discovery_only {
        return run_discover_only_listener(base.clone(), resolved, cancel, status, events).await;
    }
    require_webrtc_backend()?;
    let (_local_policy, network_policy) = build_rtc_policy(&resolved)?;
    let spec = proto::listen_request_to_spec(&base)?;
    let spec = ListenSpecBuilder::with_ice(spec, resolved.ice.clone())?;
    let core_service = spec.name.clone();
    let proto_service = ProtoService::new(core_service.as_str())
        .map_err(|error| EngineError::Protocol(error.to_string()))?;
    let target_port = spec.target.port();
    let proto_port = ProtoPort::new(target_port.get())
        .map_err(|error| EngineError::Protocol(error.to_string()))?;
    let mut service_config = ServiceConfig::new(
        proto_service.clone(),
        proto_port,
        match base.mode {
            crate::ipc::ListenerModeWire::Exclusive => ProtoMode::Exclusive,
            crate::ipc::ListenerModeWire::Multi => ProtoMode::Multi,
        },
    );
    if matches!(base.mode, crate::ipc::ListenerModeWire::Multi) {
        service_config.max_clients = base.max_clients.unwrap_or(4) as usize;
    }
    let bind = match resolved.mode {
        SignalingMode::Direct => resolved
            .bind
            .as_ref()
            .ok_or_else(|| EngineError::InvalidRequest("direct listener bind missing".into()))?
            .socket_addr(),
        SignalingMode::Mdns => {
            let interface = resolved.signal_interface.as_ref().ok_or_else(|| {
                EngineError::LocalPolicyUnsupported("mDNS interface missing".into())
            })?;
            let ip = mdns_signal_interface_ipv4(interface.as_str())?;
            validate_mdns_signal_subnet(ip, resolved.lab_subnet)?;
            let port = resolved.signal_port.map(|port| port.get()).unwrap_or(0);
            SocketAddr::new(IpAddr::V4(ip), port)
        }
        SignalingMode::Matrix => {
            return Err(EngineError::LocalSignalingUnsupported(
                "Matrix mode is not a local listener mode".into(),
            ));
        }
    };
    let (identity, expected) = identity_for(&resolved.identity_dir, LocalRole::Listener)?;
    let policy = listener_policy(&identity, &expected)?;
    let handshake_timeout_ms = base.handshake_timeout_ms;
    let heartbeat_ms = base.heartbeat_ms;
    let lease_timeout_ms = base.timeout_ms;
    let mut config = ListenerConfig::new(resolved.identity_dir.as_path(), bind, service_config);
    config.handshake_limit_ms = handshake_timeout_ms;
    config.heartbeat_ms = heartbeat_ms;
    config.lease_timeout_ms = lease_timeout_ms;
    let listener = bind_direct_with_retry(config).await?;
    let local_addr = listener.local_addr();
    let instance = listener.instance_id().clone();
    let generation = derive_generation(&instance)?;
    let pin = ListenerTargetPin::establish(
        spec.target.clone(),
        &OsTargetResolver,
        generation,
        &TargetPinConfig::new(),
    )
    .map_err(EngineError::Tcp)?;
    let pinned = pin.pinned().clone();
    let target_bind = prepare_bind(
        &core::BindSpec::loopback(None),
        &[],
        Some(target_port),
        &OsInterfaceLookup,
    )
    .map_err(EngineError::Tcp)?;
    #[cfg(target_os = "linux")]
    let mut advertiser = if resolved.mode == SignalingMode::Mdns {
        let interface = resolved
            .signal_interface
            .as_ref()
            .ok_or_else(|| EngineError::LocalPolicyUnsupported("mDNS interface missing".into()))?;
        let bound_ipv4 = match local_addr.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => {
                listener.shutdown().await;
                return Err(EngineError::LocalPolicyUnsupported(
                    "mDNS listener bound a non-IPv4 address".into(),
                ));
            }
        };
        match start_mdns_advertiser(interface.as_str(), bound_ipv4, local_addr.port(), &cancel)
            .await
        {
            Ok(advertiser) => Some(advertiser),
            Err(error) => {
                listener.shutdown().await;
                return Err(error);
            }
        }
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let mut advertiser: Option<()> = if resolved.mode == SignalingMode::Mdns {
        listener.shutdown().await;
        return Err(EngineError::LocalSignalingUnsupported(
            "mDNS discovery is supported only on Linux".into(),
        ));
    } else {
        None
    };
    let ice_interface = fallback_ice_interface(&resolved);
    let signal_interface = resolved
        .signal_interface
        .as_ref()
        .map(|name| name.as_str().to_owned());
    status.update(|state| {
        state.signaling_endpoint = Some(local_addr.to_string());
        state.signaling_port = Some(local_addr.port());
        state.signal_interface = signal_interface.clone();
        state.ice_interface = ice_interface.clone();
    });
    events.ready(None, None, None);
    events.state("listening");
    let mut listener = listener;
    let mut scope = SessionTaskScope::new(cancel.child_token());
    let env = ListenerSessionEnv {
        daemon_budget,
        core_service: core_service.clone(),
        expected,
        policy,
        generation,
        pin: pinned,
        bind: target_bind,
        network_policy,
        ice_interface,
        handshake_timeout_ms,
        heartbeat_ms,
        lease_timeout_ms,
        status: status.clone(),
        events: events.clone(),
    };
    let loop_result: Result<(), EngineError> = loop {
        scope.reap();
        let accepted = tokio::select! {
            biased;
            () = cancel.cancelled() => break Ok(()),
            result = listener.accept_session() => result,
        };
        match accepted {
            Ok(session) => {
                let env = env.clone();
                let child_cancel = scope.child_token();
                scope.spawn(async move {
                    run_listener_session(session, env, child_cancel).await;
                });
            }
            Err(LocalError::Shutdown) => break Ok(()),
            Err(error) => break Err(map_local_error(error, "listen")),
        }
    };
    scope.cancel();
    listener.shutdown().await;
    scope.shutdown().await;
    #[cfg(target_os = "linux")]
    if let Some(advertiser) = advertiser.take() {
        let _ = advertiser.shutdown().await;
    }
    status.update(|state| state.sessions = 0);
    let _ = (identity, spec, instance);
    loop_result
}

struct ListenSpecBuilder;
impl ListenSpecBuilder {
    fn with_ice(
        spec: core::ListenSpec,
        ice: core::IcePolicy,
    ) -> Result<core::ListenSpec, EngineError> {
        spec.with_ice(ice).map_err(EngineError::Core)
    }
}

// Connector job and session are implemented below.

struct ConnectorSessionEnv {
    daemon_budget: Arc<DaemonQueueBudget>,
    expected: ExpectedPeerNames,
    policy: LocalListenerPolicy,
    connect_bind: core::BindSpec,
    allowed_sources: Vec<core::SourcePrefix>,
    offered_port: Option<core::Port>,
    network_policy: NetworkPolicy,
    ice_interface: Option<String>,
    handshake_timeout_ms: u64,
    heartbeat_ms: u64,
    lease_timeout_ms: u64,
    status: StatusReporter,
    events: JobEventSender,
    peer_name: String,
}

struct ConnectorStatusGuard {
    status: StatusReporter,
}

impl ConnectorStatusGuard {
    fn new(status: StatusReporter) -> Self {
        Self { status }
    }
    fn mark_active(&self) {
        self.status.update(|state| state.sessions = 1);
    }
}

impl Drop for ConnectorStatusGuard {
    fn drop(&mut self) {
        self.status.update(|state| state.sessions = 0);
    }
}

#[allow(clippy::too_many_arguments)]
async fn cleanup_connector_session(
    peer: Option<&Arc<dyn RtcPeer>>,
    control: Option<&Arc<dyn RtcChannel>>,
    sig: &mut Option<Session>,
    authorizer: Option<&mut LocalAuthorizer>,
    capability: Option<&AuthorizedSession>,
    tcp_session: Option<&ConnectorSession>,
    cancel: &CancellationToken,
    core_session: &core::SessionId,
    generation: Generation,
    shutdown_grace: Duration,
) {
    if let Some(authorizer) = authorizer {
        authorizer.invalidate_session(core_session);
    }
    if let Some(capability) = capability {
        capability.invalidate();
    }
    let cleanup_start = tokio::time::Instant::now();
    let cleanup_deadline = cleanup_start + shutdown_grace;
    if let Some(tcp_session) = tcp_session {
        let tcp_deadline = (cleanup_start + Duration::from_millis(500)).min(cleanup_deadline);
        let _ = tokio::time::timeout_at(tcp_deadline, tcp_session.shutdown()).await;
    }
    if let Some(control) = control
        && !cancel.is_cancelled()
    {
        let send_deadline = (cleanup_start + Duration::from_millis(750)).min(cleanup_deadline);
        let _ = tokio::time::timeout_at(
            send_deadline,
            send_control(
                control,
                &ControlMessage::close(core_session, generation).unwrap_or(ControlMessage::Close {
                    v: 1,
                    session: core_session.to_string(),
                    instance: proto::generation_instance(generation).to_string(),
                }),
            ),
        )
        .await;
    }
    let close_control = async {
        if let Some(control) = control {
            let _ = control.close().await;
        }
    };
    let close_peer = async {
        if let Some(peer) = peer {
            let _ = peer.close().await;
        }
    };
    let _ = tokio::join!(
        tokio::time::timeout_at(cleanup_deadline, close_control),
        tokio::time::timeout_at(cleanup_deadline, close_peer),
        tokio::time::timeout_at(cleanup_deadline, close_signal(sig)),
    );
}

async fn run_connector_session(
    session: Session,
    env: ConnectorSessionEnv,
    cancel: CancellationToken,
) -> Result<(), EngineError> {
    let guard = ConnectorStatusGuard::new(env.status.clone());
    let result = run_connector_session_inner(session, &env, cancel, &guard).await;
    if let Err(error) = &result {
        env.status.set_error(error);
    }
    result
}

async fn run_connector_session_inner(
    session: Session,
    env: &ConnectorSessionEnv,
    cancel: CancellationToken,
    guard: &ConnectorStatusGuard,
) -> Result<(), EngineError> {
    let core_session = core_session_id(&session)?;
    let generation = derive_generation(session.instance_id())?;
    let rtc_generation = mxcat_rtc::Generation::new(generation.get());
    let deadline = tokio::time::Instant::now() + Duration::from_millis(env.handshake_timeout_ms);
    let mut sig = Some(session);
    let peer = match cancellable(
        &cancel,
        create_local_rtc_peer(
            RtcRole::Connector,
            &core_session,
            generation,
            env.network_policy.clone(),
        ),
    )
    .await
    {
        Ok(Some(peer)) => peer,
        Ok(None) => {
            cleanup_connector_session(
                None,
                None,
                &mut sig,
                None,
                None,
                None,
                &cancel,
                &core_session,
                generation,
                LOCAL_SESSION_SHUTDOWN_GRACE,
            )
            .await;
            return Ok(());
        }
        Err(error) => {
            cleanup_connector_session(
                None,
                None,
                &mut sig,
                None,
                None,
                None,
                &cancel,
                &core_session,
                generation,
                LOCAL_SESSION_SHUTDOWN_GRACE,
            )
            .await;
            return Err(error);
        }
    };
    let mut control: Option<Arc<dyn RtcChannel>> = None;
    let mut authorizer: Option<LocalAuthorizer> = None;
    let mut capability: Option<AuthorizedSession> = None;
    let mut tcp_session: Option<Arc<ConnectorSession>> = None;
    // Every exit from the work future below, including early Ok returns after
    // capability creation, converges on the single bounded cleanup path.
    let result: Result<(), EngineError> = async {
    let Some(offer) = cancellable(&cancel, peer.create_offer()).await? else {
        return Ok(());
    };
    {
        let Some(()) = cancellable(&cancel, async {
            let session = sig
                .as_mut()
                .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
            send_rtc_description(session, EnvelopeKind::RtcOffer, &offer).await
        })
        .await?
        else {
            return Ok(());
        };
    }
    let mut sdp = EnvelopeSdp::new(env.handshake_timeout_ms);
    let mut gathering_complete = false;
    loop {
        let session = sig
            .as_mut()
            .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Ok(());
            }
            () = tokio::time::sleep_until(deadline) => {
                return Err(EngineError::Negotiation("timed out waiting for local RTC answer".into()));
            }
            event = peer.next_signaling_event(), if !gathering_complete => {
                let event = event?;
                let Some(()) = cancellable(
                    &cancel,
                    send_peer_event(
                        event,
                        &mut sig,
                        &env.events,
                        generation.get(),
                        &mut gathering_complete,
                    ),
                )
                .await?
                else {
                    return Ok(());
                };
            }
            received = session.recv() => {
                let envelope = match received {
                    Ok(envelope) => envelope,
                    Err(error) => {
                        return Err(map_local_error(error, "connect"));
                    }
                };
                match envelope.kind {
                    EnvelopeKind::RtcAnswer => {
                        let protocol_session = sig.as_ref().expect("session present").session_id().clone();
                        let Some(sdp_text) = sdp.extract(&envelope, &protocol_session)? else {
                            continue;
                        };
                        let expected_fingerprint = first_envelope_fingerprint(&envelope)?;
                        let remote = mxcat_rtc::RemoteDescription {
                            version: mxcat_rtc::SIGNAL_VERSION,
                            generation: rtc_generation,
                            sdp_type: mxcat_rtc::SdpType::Answer,
                            sdp: sdp_text,
                        };
                        let Some(_) = cancellable(
                            &cancel,
                            peer.accept_remote_description(&remote, &expected_fingerprint),
                        )
                        .await?
                        else {
                            return Ok(());
                        };
                        break;
                    }
                    EnvelopeKind::Ice => {
                        let candidates = remote_candidates_from_envelope(&envelope, rtc_generation);
                        let Some(()) = cancellable(&cancel, apply_remote_candidates(&peer, candidates)).await?
                            else {
                                return Ok(());
                            };
                    }
                    EnvelopeKind::IceDone => {}
                    EnvelopeKind::Cancel | EnvelopeKind::Close => {
                        return Ok(());
                    }
                    _ => {
                        return Err(EngineError::Protocol(
                            "unexpected local signaling envelope while awaiting answer".into(),
                        ));
                    }
                }
            }
        }
    }
    let connected = {
        let wait = peer.wait_connected();
        tokio::pin!(wait);
        loop {
            let session = sig
                .as_mut()
                .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Ok(());
                }
                () = tokio::time::sleep_until(deadline) => {
                    return Err(EngineError::Negotiation("local handshake timed out".into()));
                }
                result = &mut wait => break result,
                event = peer.next_signaling_event(), if !gathering_complete => {
                    let event = event?;
                    let Some(()) = cancellable(
                        &cancel,
                        send_peer_event(
                            event,
                            &mut sig,
                            &env.events,
                            generation.get(),
                            &mut gathering_complete,
                        ),
                    )
                    .await?
                    else {
                        return Ok(());
                    };
                }
                received = session.recv() => {
                    let envelope = match received {
                        Ok(envelope) => envelope,
                        Err(error) => {
                            return Err(map_local_error(error, "connect"));
                        }
                    };
                    match envelope.kind {
                        EnvelopeKind::Ice => {
                            let candidates = remote_candidates_from_envelope(&envelope, rtc_generation);
                            let Some(()) = cancellable(&cancel, apply_remote_candidates(&peer, candidates)).await?
                            else {
                                return Ok(());
                            };
                        }
                        EnvelopeKind::IceDone => {}
                        EnvelopeKind::Cancel | EnvelopeKind::Close => {
                            return Ok(());
                        }
                        _ => {}
                    }
                }
            }
        }
    };
    connected?;
    if !peer.fingerprint_verified() {
        return Err(EngineError::Negotiation(
            "local remote DTLS fingerprint is not verified".into(),
        ));
    }
    let Some(path) =
        cancellable(&cancel, apply_selected_path(&peer, &env.status, env.ice_interface.as_deref()))
            .await?
    else {
        return Ok(());
    };
    authorizer = Some(local_authorizer(&env.policy, LocalRole::Connector)?);
    let authorized = authorize_local_session(
        authorizer.as_mut().expect("local authorizer initialized"),
        sig.as_ref().expect("session present"),
        &env.expected,
        &core_session,
        generation,
        LocalRole::Connector,
    )?;
    capability = Some(authorized.clone());
    let control_channel = {
        let fut = peer.control_channel();
        tokio::pin!(fut);
        loop {
            let session = sig
                .as_mut()
                .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Ok(());
                }
                () = tokio::time::sleep_until(deadline) => {
                    return Err(EngineError::Negotiation("local control channel timed out".into()));
                }
                result = &mut fut => break result?,
                event = peer.next_signaling_event(), if !gathering_complete => {
                    let event = event?;
                    let Some(()) = cancellable(
                        &cancel,
                        send_peer_event(
                            event,
                            &mut sig,
                            &env.events,
                            generation.get(),
                            &mut gathering_complete,
                        ),
                    )
                    .await?
                    else {
                        return Ok(());
                    };
                }
                received = session.recv() => {
                    let envelope = match received {
                        Ok(envelope) => envelope,
                        Err(error) => {
                            return Err(map_local_error(error, "connect"));
                        }
                    };
                    match envelope.kind {
                        EnvelopeKind::Ice => {
                            let candidates = remote_candidates_from_envelope(&envelope, rtc_generation);
                            let Some(()) = cancellable(&cancel, apply_remote_candidates(&peer, candidates)).await?
                            else {
                                return Ok(());
                            };
                        }
                        EnvelopeKind::IceDone => {}
                        EnvelopeKind::Cancel | EnvelopeKind::Close => {
                            return Ok(());
                        }
                        _ => {}
                    }
                }
            }
        }
    };
    control = Some(control_channel.clone());
    let control = control_channel;
    let hello = ControlMessage::hello(
        &core_session,
        generation,
        core::LOCAL_AUTH_METHOD,
        core::MAX_STREAMS_PER_SESSION as u32,
        core::INITIAL_RECEIVE_CREDIT_BYTES,
    )
    .map_err(|error| EngineError::Protocol(error.to_string()))?;
    let Some(()) = cancellable(&cancel, send_control(&control, &hello)).await? else {
        return Ok(());
    };
    loop {
        let session = sig
            .as_mut()
            .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Ok(());
            }
            () = tokio::time::sleep_until(deadline) => {
                return Err(EngineError::Negotiation("timed out waiting for local READY".into()));
            }
            event = peer.next_signaling_event(), if !gathering_complete => {
                let event = event?;
                let Some(()) = cancellable(
                    &cancel,
                    send_peer_event(
                        event,
                        &mut sig,
                        &env.events,
                        generation.get(),
                        &mut gathering_complete,
                    ),
                )
                .await?
                else {
                    return Ok(());
                };
            }
            received = session.recv() => {
                let envelope = match received {
                    Ok(envelope) => envelope,
                    Err(error) => {
                        return Err(map_local_error(error, "connect"));
                    }
                };
                match envelope.kind {
                    EnvelopeKind::Ice => {
                        let candidates = remote_candidates_from_envelope(&envelope, rtc_generation);
                        let Some(()) = cancellable(&cancel, apply_remote_candidates(&peer, candidates)).await?
                            else {
                                return Ok(());
                            };
                    }
                    EnvelopeKind::IceDone => {}
                    EnvelopeKind::Cancel | EnvelopeKind::Close => {
                        return Ok(());
                    }
                    _ => {}
                }
            }
            received = control.recv() => {
                let bytes = match received {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => {
                        return Err(EngineError::Negotiation("local control channel closed before READY".into()));
                    }
                    Err(error) => return Err(EngineError::Negotiation(error.to_string())),
                };
                let message = ControlMessage::decode(&bytes)
                    .map_err(|error| EngineError::Protocol(error.to_string()))?;
                if validate_binding(&message, &core_session, generation).is_err() {
                    return Err(EngineError::Protocol("local control binding mismatch".into()));
                }
                match message {
                    ControlMessage::Ready { .. } => break,
                    ControlMessage::Ping { nonce, .. } => {
                        if let Ok(reply) = ControlMessage::heartbeat(true, &core_session, generation, &nonce) {
                            match cancellable(&cancel, send_control(&control, &reply)).await {
                                Ok(Some(())) | Err(_) => {}
                                Ok(None) => {
                                    return Ok(());
                                }
                            }
                        }
                    }
                    ControlMessage::Close { .. } => {
                        return Ok(());
                    }
                    _ => {
                        return Err(EngineError::Protocol(
                            "unexpected local control message before READY".into(),
                        ));
                    }
                }
            }
        }
    }
    let Some(()) = cancellable(&cancel, peer.admit_streams()).await? else {
        return Ok(());
    };
    let effective = prepare_bind(
        &env.connect_bind,
        &env.allowed_sources,
        env.offered_port,
        &OsInterfaceLookup,
    )
    .map_err(EngineError::Tcp)?;
    if let Some(warning) = effective.lan_sharing_warning() {
        let mut warning_rx = env
            .events
            .lan_warning(&effective.effective_bind_description(), &warning)
            .map_err(EngineError::Negotiation)?;
        let acknowledged = loop {
            let session = sig
                .as_mut()
                .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Ok(());
                }
                received = session.recv() => {
                    let envelope = match received {
                        Ok(envelope) => envelope,
                        Err(error) => {
                            let _ = peer.close().await;
                            return Err(map_local_error(error, "connect"));
                        }
                    };
                    match envelope.kind {
                        EnvelopeKind::Ice => {
                            let candidates = remote_candidates_from_envelope(&envelope, rtc_generation);
                            apply_remote_candidates(&peer, candidates).await?;
                        }
                        EnvelopeKind::IceDone | EnvelopeKind::Cancel => {}
                        EnvelopeKind::Close => {
                            let _ = peer.close().await;
                            return Ok(());
                        }
                        _ => {}
                    }
                }
                received = control.recv() => {
                    let bytes = match received {
                        Ok(Some(bytes)) => bytes,
                        Ok(None) => {
                            let _ = peer.close().await;
                            return Ok(());
                        }
                        Err(error) => {
                            return Err(EngineError::Negotiation(error.to_string()));
                        }
                    };
                    let message = ControlMessage::decode(&bytes)
                        .map_err(|error| EngineError::Protocol(error.to_string()))?;
                    if let ControlMessage::Pong { .. } = &message {
                        // The connector lease is not active until after local bind.
                    } else {
                        if validate_binding(&message, &core_session, generation).is_err() {
                            return Err(EngineError::Protocol("local control binding mismatch".into()));
                        }
                        match message {
                            ControlMessage::Ping { nonce, .. } => {
                                // Keep answering listener PINGs while the local
                                // owner is still deciding on the LAN warning, so
                                // the listener session lease stays alive.
                                if let Ok(reply) = ControlMessage::heartbeat(true, &core_session, generation, &nonce)
                                    && send_control(&control, &reply).await.is_err()
                                {
                                    let _ = peer.close().await;
                                    return Err(EngineError::Negotiation("local control send failed".into()));
                                }
                            }
                            ControlMessage::Close { .. } => {
                                let _ = peer.close().await;
                                return Ok(());
                            }
                            _ => {
                                return Err(EngineError::Protocol(
                                    "unexpected local control message before LAN warning acknowledgement".into(),
                                ));
                            }
                        }
                    }
                }
                result = &mut warning_rx => break result.is_ok(),
                event = peer.next_signaling_event(), if !gathering_complete => {
                    let event = event?;
                    send_peer_event(event, &mut sig, &env.events, generation.get(), &mut gathering_complete).await?;
                }
            }
        };
        if !acknowledged {
            return Err(EngineError::Negotiation(
                "LAN-sharing warning was not acknowledged before local bind".into(),
            ));
        }
    }
    let bound = bind_tcp_listener(&effective).map_err(EngineError::Tcp)?;
    let listener = ConnectorListener::from_bound(bound).map_err(EngineError::Tcp)?;
    let expiry = Arc::new(LocalLeaseGuard::new(
        &core_session,
        generation,
        env.heartbeat_ms,
        env.lease_timeout_ms,
    )?);
    let stats = Arc::new(StreamByteStats::default());
    let transport: Arc<dyn mxcat_tcp::StreamTransport> =
        Arc::new(RtcStreamTransport::new(peer.clone(), stats.clone()));
    let options = ConnectorOptions::new(session_config())
        .with_expiry_guard(Arc::clone(&expiry) as Arc<dyn SessionExpiry>)
        .with_daemon_budget(Arc::clone(&env.daemon_budget));
    let tcp_session_value = Arc::new(
        ConnectorSession::new(transport, listener, authorized.clone(), generation, options)
            .map_err(|error| EngineError::Negotiation(error.to_string()))?,
    );
    tcp_session = Some(Arc::clone(&tcp_session_value));
    let tcp_session = tcp_session_value;
    let local_addr = tcp_session.local_addr();
    guard.mark_active();
    env.status.update(|state| {
        state.effective_tcp_bind = Some(local_addr.to_string());
    });
    env.events.ready(
        Some(local_addr.to_string()),
        Some(env.peer_name.clone()),
        Some(path.clone()),
    );
    env.events.state("active");
    let mut heartbeat = tokio::time::interval(Duration::from_millis(env.heartbeat_ms));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut stats_interval = tokio::time::interval(Duration::from_millis(40));
    stats_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let loop_result: Result<(), EngineError> = loop {
        let session = sig
            .as_mut()
            .ok_or_else(|| EngineError::Negotiation("local signaling closed".into()))?;
        tokio::select! {
            biased;
            () = cancel.cancelled() => break Ok(()),
            event = peer.next_signaling_event(), if !gathering_complete => {
                let event = match event {
                    Ok(event) => event,
                    Err(error) => break Err(error),
                };
                match cancellable(
                    &cancel,
                    send_peer_event(
                        event,
                        &mut sig,
                        &env.events,
                        generation.get(),
                        &mut gathering_complete,
                    ),
                )
                .await
                {
                    Ok(Some(())) => {}
                    Ok(None) => break Ok(()),
                    Err(error) => break Err(error),
                }
            }
            received = session.recv() => {
                let envelope = match received {
                    Ok(envelope) => envelope,
                    Err(error) => break Err(map_local_error(error, "connect")),
                };
                match envelope.kind {
                    EnvelopeKind::Ice => {
                        let candidates = remote_candidates_from_envelope(&envelope, rtc_generation);
                        match cancellable(&cancel, apply_remote_candidates(&peer, candidates)).await {
                            Ok(Some(())) => {}
                            Ok(None) => break Ok(()),
                            Err(error) => break Err(error),
                        }
                    }
                    EnvelopeKind::IceDone => {}
                    EnvelopeKind::Close | EnvelopeKind::Cancel => break Ok(()),
                    _ => {}
                }
            }
            received = control.recv() => {
                let bytes = match received {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => break Ok(()),
                    Err(error) => break Err(EngineError::Negotiation(error.to_string())),
                };
                let message = match ControlMessage::decode(&bytes) {
                    Ok(message) => message,
                    Err(error) => break Err(EngineError::Protocol(error.to_string())),
                };
                if let ControlMessage::Pong {
                    session: message_session,
                    instance: message_instance,
                    nonce,
                    ..
                } = &message
                {
                    // Cross-session, duplicate, stale and expired PONG replies
                    // are ignored without advancing this session's lease.
                    let _ = expiry.receive_pong(message_session, message_instance, nonce);
                } else {
                    if validate_binding(&message, &core_session, generation).is_err() {
                        break Err(EngineError::Protocol("local control binding mismatch".into()));
                    }
                    match message {
                        ControlMessage::Ping { nonce, .. } => {
                            // Answering a peer PING never advances our lease;
                            // only a matching outstanding PONG does.
                            if let Ok(reply) = ControlMessage::heartbeat(true, &core_session, generation, &nonce) {
                                match cancellable(&cancel, send_control(&control, &reply)).await {
                                    Ok(Some(())) => {}
                                    Ok(None) => break Ok(()),
                                    Err(_) => {}
                                }
                            }
                        }
                        ControlMessage::Close { .. } => break Ok(()),
                        _ => break Err(EngineError::Protocol("unexpected local control message".into())),
                    }
                }
            }
            _ = heartbeat.tick() => {
                if expiry.expired() {
                    break Err(EngineError::Negotiation("local session lease expired".into()));
                }
                let nonce = match expiry.issue_ping() {
                    Ok(nonce) => nonce,
                    Err(error) => break Err(error),
                };
                if let Ok(message) = ControlMessage::heartbeat(false, &core_session, generation, &nonce) {
                    match cancellable(&cancel, send_control(&control, &message)).await {
                        Ok(Some(())) => {}
                        Ok(None) => break Ok(()),
                        Err(_) => {
                            break Err(EngineError::Negotiation("local control send failed".into()));
                        }
                    }
                }
            }
            _ = stats_interval.tick() => {
                if tcp_session.is_stopped() {
                    break Ok(());
                }
                env.events.stats(
                    tcp_session.active_streams() as u32,
                    stats.bytes_in(),
                    stats.bytes_out(),
                );
                env.status.update(|state| {
                    state.accepted = tcp_session.accepted_sources();
                    state.denied = tcp_session.denied_sources();
                });
            }
        }
    };
    loop_result
    }.await;
    cleanup_connector_session(
        Some(&peer),
        control.as_ref(),
        &mut sig,
        authorizer.as_mut(),
        capability.as_ref(),
        tcp_session.as_deref(),
        &cancel,
        &core_session,
        generation,
        LOCAL_SESSION_SHUTDOWN_GRACE,
    )
    .await;
    result
}

#[cfg(target_os = "linux")]
fn map_mdns_discovery_result(
    result: Result<mxcat_local::mdns::MdnsMatch, mxcat_local::mdns::MdnsError>,
) -> Result<Option<mxcat_local::mdns::MdnsMatch>, EngineError> {
    match result {
        Ok(found) => Ok(Some(found)),
        Err(mxcat_local::mdns::MdnsError::Cancelled) => Ok(None),
        Err(error) => Err(map_mdns_error(error)),
    }
}

#[cfg(target_os = "linux")]
async fn mdns_discover_one(
    resolved: &ResolvedLocalSpec,
    service: &core::ServiceName,
    deadline: tokio::time::Instant,
    cancel: &CancellationToken,
) -> Result<Option<mxcat_local::mdns::MdnsMatch>, EngineError> {
    use mxcat_local::mdns::{
        MdnsDiscoveryConfig, MdnsIpv4Subnet, discover_mdns_scoped_cancellable,
    };
    let interface = resolved
        .signal_interface
        .as_ref()
        .ok_or_else(|| EngineError::LocalPolicyUnsupported("mDNS interface missing".into()))?;
    let interface_ip = mdns_signal_interface_ipv4(interface.as_str())?;
    validate_mdns_signal_subnet(interface_ip, resolved.lab_subnet)?;
    let config = MdnsDiscoveryConfig::new(
        interface.as_str(),
        resolved.identity_dir.as_path(),
        ProtoService::new(service.as_str())
            .map_err(|error| EngineError::Protocol(error.to_string()))?,
        deadline,
    );
    let effective_subnet = match resolved.lab_subnet {
        Some(subnet) => match subnet.network() {
            IpAddr::V4(network) => {
                MdnsIpv4Subnet::new(network, subnet.prefix_len()).ok_or_else(|| {
                    EngineError::LocalPolicyUnsupported(
                        "configured mDNS lab subnet prefix is invalid".into(),
                    )
                })?
            }
            IpAddr::V6(_) => {
                return Err(EngineError::LocalPolicyUnsupported(
                    "mDNS v1 lab subnet must be IPv4".into(),
                ));
            }
        },
        None => MdnsIpv4Subnet::for_interface(interface.as_str()).map_err(map_mdns_error)?,
    };
    let Some(found) = map_mdns_discovery_result(
        discover_mdns_scoped_cancellable(&config, Some(effective_subnet), cancel).await,
    )?
    else {
        return Ok(None);
    };
    match found.endpoint.ip() {
        IpAddr::V4(address) if effective_subnet.contains(address) => {}
        _ => {
            return Err(EngineError::LocalPolicyUnsupported(
                "resolved mDNS endpoint is outside the selected interface subnet or configured lab subnet".into(),
            ));
        }
    }
    Ok(Some(found))
}

async fn cancellable<F, T>(cancel: &CancellationToken, future: F) -> Result<Option<T>, EngineError>
where
    F: std::future::Future<Output = Result<T, EngineError>>,
{
    tokio::select! {
        biased;
        () = cancel.cancelled() => Ok(None),
        result = future => result.map(Some),
    }
}

async fn retry_connect_with_busy_wait<F, Fut, T>(
    startup_deadline: tokio::time::Instant,
    wait_ms: u64,
    cancel: &CancellationToken,
    mut connect: F,
) -> Result<Option<T>, EngineError>
where
    F: FnMut(tokio::time::Instant) -> Fut,
    Fut: std::future::Future<Output = Result<T, LocalError>>,
{
    // The busy wait budget starts when the listener is first observed busy.
    // Startup endpoint appearance and busy waiting are independent windows.
    let mut busy_deadline: Option<tokio::time::Instant> = None;
    loop {
        if cancel.is_cancelled() {
            return Ok(None);
        }
        let now = tokio::time::Instant::now();
        let attempt_deadline = busy_deadline.unwrap_or(startup_deadline);
        if now >= attempt_deadline {
            if busy_deadline.is_some() {
                return Err(EngineError::Busy("local busy wait budget elapsed".into()));
            }
            return Err(EngineError::Core(CoreError::local_discovery_timeout(
                "local endpoint did not appear before the startup deadline",
            )));
        }
        let connect_result = tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(None),
            result = connect(attempt_deadline) => result,
        };
        match connect_result {
            Ok(session) => return Ok(Some(session)),
            Err(LocalError::Busy { retry_after_ms }) => {
                let deadline = *busy_deadline.get_or_insert_with(|| {
                    tokio::time::Instant::now() + Duration::from_millis(wait_ms)
                });
                if wait_ms == 0 || tokio::time::Instant::now() >= deadline {
                    return Err(EngineError::Busy(format!(
                        "local listener is busy; retry after {retry_after_ms} ms"
                    )));
                }
                let delay = Duration::from_millis(retry_after_ms.max(1))
                    .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
                if delay.is_zero() {
                    return Err(EngineError::Busy("local busy wait budget elapsed".into()));
                }
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Ok(None),
                    () = tokio::time::sleep(delay) => {}
                }
            }
            Err(LocalError::Timeout("startup")) if busy_deadline.is_some() => {
                return Err(EngineError::Busy("local busy wait budget elapsed".into()));
            }
            Err(error) => return Err(map_local_error(error, "connect")),
        }
    }
}

async fn connect_with_busy_wait(
    client: &DirectClient,
    peer: SocketAddr,
    service: &ProtoService,
    startup_deadline: tokio::time::Instant,
    wait_ms: u64,
    expected_peer: Option<&mxcat_local::VerifiedPeer>,
    cancel: &CancellationToken,
) -> Result<Option<Session>, EngineError> {
    retry_connect_with_busy_wait(
        startup_deadline,
        wait_ms,
        cancel,
        |attempt_deadline| async move {
            match expected_peer {
                Some(expected) => {
                    client
                        .connect_pinned(peer, service, attempt_deadline, expected)
                        .await
                }
                None => client.connect(peer, service, attempt_deadline).await,
            }
        },
    )
    .await
}

fn check_mdns_generation(
    session_instance: &mxcat_protocol::InstanceId,
    offer_instance: &mxcat_protocol::InstanceId,
) -> Result<(), EngineError> {
    if session_instance != offer_instance {
        return Err(EngineError::Negotiation(
            "mDNS listener generation changed after discovery; retry discovery".into(),
        ));
    }
    Ok(())
}

fn check_mdns_identity(
    session_instance: &mxcat_protocol::InstanceId,
    offer_instance: &mxcat_protocol::InstanceId,
    session_peer: &mxcat_local::VerifiedPeer,
    discovered_peer: &mxcat_local::VerifiedPeer,
) -> Result<(), EngineError> {
    check_mdns_generation(session_instance, offer_instance)?;
    if session_peer.fingerprint != discovered_peer.fingerprint
        || session_peer.name != discovered_peer.name
    {
        return Err(EngineError::Negotiation(
            "mDNS listener certificate changed after discovery; retry discovery".into(),
        ));
    }
    Ok(())
}

async fn run_connector_job(
    base: crate::ipc::ConnectRequest,
    resolved: ResolvedLocalSpec,
    cancel: CancellationToken,
    status: StatusReporter,
    events: JobEventSender,
    daemon_budget: Arc<DaemonQueueBudget>,
) -> Result<(), EngineError> {
    if cancel.is_cancelled() {
        return Ok(());
    }
    require_webrtc_backend()?;
    let (_local_policy, network_policy) = build_rtc_policy(&resolved)?;
    let base_spec = proto::connect_request_to_spec(&base)?;
    let connect_spec = base_spec
        .clone()
        .with_ice(resolved.ice.clone())
        .map_err(EngineError::Core)?;
    let core_service = connect_spec.name.clone();
    let proto_service = ProtoService::new(core_service.as_str())
        .map_err(|error| EngineError::Protocol(error.to_string()))?;
    let (identity, expected) = identity_for(&resolved.identity_dir, LocalRole::Connector)?;
    let policy = listener_policy(&identity, &expected)?;
    let startup = match &resolved.spec {
        SignalingSpec::Direct(spec) => spec
            .startup_timeout()
            .map(|timeout| Duration::from_millis(timeout.as_millis()))
            .unwrap_or(Duration::from_millis(
                core::DEFAULT_LOCAL_STARTUP_TIMEOUT.as_millis(),
            )),
        SignalingSpec::Mdns(spec) => spec
            .startup_timeout()
            .map(|timeout| Duration::from_millis(timeout.as_millis()))
            .unwrap_or(Duration::from_millis(
                core::DEFAULT_LOCAL_STARTUP_TIMEOUT.as_millis(),
            )),
        SignalingSpec::Matrix(_) => {
            return Err(EngineError::LocalSignalingUnsupported(
                "Matrix mode is not a local connector mode".into(),
            ));
        }
    };
    let startup_deadline = tokio::time::Instant::now() + startup;
    status.update(|state| {
        state.signaling_endpoint = resolved
            .peer
            .as_ref()
            .map(|peer| peer.socket_addr().to_string());
        state.signal_interface = resolved
            .signal_interface
            .as_ref()
            .map(|name| name.as_str().to_owned());
        state.ice_interface = fallback_ice_interface(&resolved);
    });
    events.state("discovering");
    let client = DirectClient::from_identity_dir(resolved.identity_dir.as_path())
        .map_err(|error| map_local_error(error, "connect"))?;
    let session = match resolved.mode {
        SignalingMode::Direct => {
            let peer = resolved
                .peer
                .as_ref()
                .ok_or_else(|| EngineError::InvalidRequest("direct peer endpoint missing".into()))?
                .socket_addr();
            let Some(session) = connect_with_busy_wait(
                &client,
                peer,
                &proto_service,
                startup_deadline,
                base.wait_ms,
                None,
                &cancel,
            )
            .await?
            else {
                return Ok(());
            };
            session
        }
        SignalingMode::Mdns => {
            #[cfg(target_os = "linux")]
            {
                // Discovery and endpoint appearance use the full configured
                // startup deadline. The authenticated connection/handshake
                // has an independent deadline so a listener appearing near the
                // end of the discovery window can still be reached.
                let discovery_deadline = startup_deadline;
                let Some(found) =
                    mdns_discover_one(&resolved, &core_service, discovery_deadline, &cancel)
                        .await?
                else {
                    return Ok(());
                };
                if cancel.is_cancelled() {
                    return Ok(());
                }
                status.update(|state| {
                    state.signaling_endpoint = Some(found.endpoint.to_string());
                    state.signaling_port = Some(found.endpoint.port());
                });
                let handshake_deadline = tokio::time::Instant::now()
                    + Duration::from_millis(core::LOCAL_TLS_HANDSHAKE_TIMEOUT.as_millis());
                let Some(session) = connect_with_busy_wait(
                    &client,
                    found.endpoint,
                    &proto_service,
                    handshake_deadline,
                    base.wait_ms,
                    Some(&found.peer),
                    &cancel,
                )
                .await?
                else {
                    return Ok(());
                };
                if let Err(error) = check_mdns_identity(
                    session.instance_id(),
                    &found.offer.instance,
                    session.peer(),
                    &found.peer,
                ) {
                    return reject_mdns_mismatch_session(
                        error,
                        session.close(),
                        LOCAL_SESSION_SHUTDOWN_GRACE,
                    )
                    .await;
                }
                session
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(EngineError::LocalSignalingUnsupported(
                    "mDNS discovery is supported only on Linux".into(),
                ));
            }
        }
        SignalingMode::Matrix => {
            return Err(EngineError::LocalSignalingUnsupported(
                "Matrix mode is not a local connector mode".into(),
            ));
        }
    };
    if cancel.is_cancelled() {
        close_with_grace(session.close(), LOCAL_SESSION_SHUTDOWN_GRACE).await;
        return Ok(());
    }
    let _instance = session.instance_id().clone();
    let timing = session.timing();
    let peer_name = session.peer().name.clone();
    let offered_port = session
        .port()
        .map(|port| core::Port::new(port.get()))
        .transpose()
        .map_err(EngineError::Core)?;
    status.update(|state| {
        let endpoint = resolved
            .peer
            .as_ref()
            .map(|peer| peer.socket_addr().to_string());
        if state.signaling_endpoint.is_none() {
            state.signaling_endpoint = endpoint;
        }
        state.signaling_port = state
            .signaling_endpoint
            .as_ref()
            .and_then(|endpoint| endpoint.parse::<SocketAddr>().ok())
            .map(|addr| addr.port());
    });
    let env = ConnectorSessionEnv {
        daemon_budget,
        expected,
        policy,
        connect_bind: connect_spec.bind.clone(),
        allowed_sources: connect_spec.allowed_sources.clone(),
        offered_port,
        network_policy,
        ice_interface: fallback_ice_interface(&resolved),
        handshake_timeout_ms: timing.handshake_limit_ms,
        heartbeat_ms: timing.heartbeat_ms,
        lease_timeout_ms: timing.lease_timeout_ms,
        status,
        events,
        peer_name,
    };
    let _ = identity;
    run_connector_session(session, env, cancel).await
}

pub(crate) async fn handle_discover(
    ctx: &EngineContext,
    request: LocalEngineRequest,
) -> Result<IpcResult, IpcError> {
    let LocalEngineRequest::Discover { name, signaling } = request;
    let service = core::ServiceName::new(&name).map_err(|error| IpcError::from_core(&error))?;
    let resolved = resolve_local_discover(
        &name,
        &signaling,
        &crate::ipc::IcePolicyWire {
            no_stun: true,
            turn: crate::ipc::TurnModeWire::Off,
            relay_only: false,
            ..crate::ipc::IcePolicyWire::default()
        },
        ctx.local_test_harness,
    )?;
    let proto_service = ProtoService::new(service.as_str()).map_err(|error| {
        IpcError::new(
            "PROTOCOL_ERROR",
            error.to_string(),
            core::ExitStatus::InvalidInput,
            false,
        )
    })?;
    let startup = match &resolved.spec {
        SignalingSpec::Direct(spec) => spec
            .startup_timeout()
            .map(|timeout| Duration::from_millis(timeout.as_millis()))
            .unwrap_or(Duration::from_millis(
                core::DEFAULT_LOCAL_STARTUP_TIMEOUT.as_millis(),
            )),
        SignalingSpec::Mdns(spec) => spec
            .startup_timeout()
            .map(|timeout| Duration::from_millis(timeout.as_millis()))
            .unwrap_or(Duration::from_millis(
                core::DEFAULT_LOCAL_STARTUP_TIMEOUT.as_millis(),
            )),
        SignalingSpec::Matrix(_) => {
            return Err(unsupported_ipc_error());
        }
    };
    let deadline = tokio::time::Instant::now() + startup;
    let client = DirectClient::from_identity_dir(resolved.identity_dir.as_path())
        .map_err(|error| map_local_error(error, "discover").to_ipc_error())?;
    let (offer, listener_name, principal_fingerprint) = match resolved.mode {
        SignalingMode::Direct => {
            let peer = resolved
                .peer
                .as_ref()
                .ok_or_else(|| {
                    EngineError::InvalidRequest("direct peer endpoint missing".into())
                        .to_ipc_error()
                })?
                .socket_addr();
            let (offer, peer_identity) = client
                .discover_with_peer(peer, &proto_service, deadline)
                .await
                .map_err(|error| map_local_error(error, "discover").to_ipc_error())?;
            (
                offer,
                peer_identity.name,
                peer_identity.fingerprint.to_hex(),
            )
        }
        SignalingMode::Mdns => {
            #[cfg(target_os = "linux")]
            {
                let cancel = CancellationToken::new();
                let Some(found) = mdns_discover_one(&resolved, &service, deadline, &cancel)
                    .await
                    .map_err(|error| error.to_ipc_error())?
                else {
                    return Err(
                        map_mdns_error(mxcat_local::mdns::MdnsError::Cancelled).to_ipc_error()
                    );
                };
                (
                    found.offer,
                    found.peer.name,
                    found.peer.fingerprint.to_hex(),
                )
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(EngineError::LocalSignalingUnsupported(
                    "mDNS discovery is supported only on Linux".into(),
                )
                .to_ipc_error());
            }
        }
        SignalingMode::Matrix => return Err(unsupported_ipc_error()),
    };
    Ok(IpcResult::Discovered {
        services: vec![IpcDiscoveryOffer {
            service: offer.service.as_str().to_owned(),
            device: listener_name,
            principal_kind: Some(core::PrincipalKind::Local.as_str().to_owned()),
            principal_fingerprint: Some(principal_fingerprint),
            port: offer.port.get(),
            mode: match offer.mode {
                ProtoMode::Exclusive => "exclusive".to_owned(),
                ProtoMode::Multi => "multi".to_owned(),
            },
            availability: match offer.availability {
                Availability::Available => "available".to_owned(),
                Availability::Busy => "busy".to_owned(),
            },
        }],
    })
}

fn requires_rtc_session(spec: &LocalJobSpec) -> bool {
    match spec {
        LocalJobSpec::Connect(_) => true,
        LocalJobSpec::Listen(request) => !matches!(
            &request.signaling,
            LocalSignalingSpecWire::Direct {
                ice_interface: None,
                ..
            }
        ),
    }
}

pub(crate) fn validate_job_admission(
    ctx: &EngineContext,
    spec: &LocalJobSpec,
) -> Result<(), EngineError> {
    validate_service_admission(ctx, spec.name(), matches!(spec, LocalJobSpec::Listen(_)))?;
    if requires_rtc_session(spec) {
        require_webrtc_backend()?;
    }
    Ok(())
}

pub(crate) fn validate_service_admission(
    ctx: &EngineContext,
    service: &str,
    listener: bool,
) -> Result<(), EngineError> {
    let policies = match ctx.store.load_service_policies() {
        Ok(policies) => policies,
        Err(crate::store::StoreError::UnsupportedPolicy) => {
            return Err(EngineError::AuthUnsupported(
                "stored service policy uses an unsupported TOTP or unknown method".into(),
            ));
        }
        Err(error) => return Err(EngineError::Storage(error)),
    };
    if let Some(record) = policies
        .policies
        .iter()
        .find(|record| record.service == service)
    {
        return Err(EngineError::LocalPolicyUnsupported(format!(
            "service `{service}` has an existing Matrix policy `{}`; local signaling does not substitute or weaken it and requires a separate local profile",
            record.required_method
        )));
    }
    if listener {
        crate::totp::guard_listener_metadata(&ctx.paths, service).map_err(|_| {
            EngineError::LocalPolicyUnsupported(format!(
                "service `{service}` has protected TOTP metadata; local signaling refuses to substitute or weaken policy and requires a separate local profile"
            ))
        })?;
    }
    Ok(())
}

pub(crate) async fn run_job(
    ctx: &EngineContext,
    job: JobContext,
    spec: LocalJobSpec,
    cancel: CancellationToken,
    events: JobEventSender,
    daemon_budget: Arc<DaemonQueueBudget>,
) -> Result<(), IpcError> {
    let status = StatusReporter::new(events.clone(), spec.mode()?);
    let result = match spec {
        LocalJobSpec::Listen(request) => {
            validate_service_admission(ctx, &request.name, true).map_err(|error| {
                status.set_error(&error);
                error.to_ipc_error()
            })?;
            let (base, resolved) = resolve_local_listen(&request, ctx.local_test_harness)?;
            let mode = resolved.mode;
            let result = run_listener_job(
                base,
                resolved,
                cancel,
                status.clone(),
                events,
                daemon_budget,
            )
            .await;
            if let Err(error) = &result {
                status.set_error(error);
            }
            result.map_err(|error| error.to_ipc_error()).map(|()| {
                let _ = mode;
            })
        }
        LocalJobSpec::Connect(request) => {
            validate_service_admission(ctx, &request.name, false).map_err(|error| {
                status.set_error(&error);
                error.to_ipc_error()
            })?;
            let (base, resolved) = resolve_local_connect(&request, ctx.local_test_harness)?;
            let result = run_connector_job(
                base,
                resolved,
                cancel,
                status.clone(),
                events,
                daemon_budget,
            )
            .await;
            if let Err(error) = &result {
                status.set_error(error);
            }
            result.map_err(|error| error.to_ipc_error())
        }
    };
    let _ = job;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaped_inline_sdp_builds_bounded_local_fragments() {
        let escaped = "\n".repeat(12 * 1024);
        let sdp = SdpText::new(escaped.clone()).expect("valid sdp");
        assert!(sdp.needs_fragmentation());
        let fingerprint = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
        let description = mxcat_rtc::LocalDescriptionSignal {
            version: mxcat_rtc::SIGNAL_VERSION,
            generation: mxcat_rtc::Generation::new(1),
            sdp_type: mxcat_rtc::SdpType::Offer,
            sdp: escaped.clone(),
            fingerprint: mxcat_rtc::DtlsFingerprint::new("sha-256", fingerprint)
                .expect("valid fingerprint"),
        };
        let service = ProtoService::new("foo").expect("service");
        let session_id =
            mxcat_protocol::SessionId::new("11111111111111111111111111111111").expect("session");
        let attempt =
            mxcat_protocol::AttemptId::new("22222222222222222222222222222222").expect("attempt");
        let envelopes = build_rtc_description_envelopes(
            service,
            session_id,
            attempt,
            EnvelopeKind::RtcOffer,
            &description,
        )
        .expect("fragment envelopes");
        assert!(envelopes.len() >= 2);
        let mut fragments = Vec::new();
        for envelope in &envelopes {
            envelope.validate().expect("valid fragment envelope");
            let bytes = envelope.to_json_bytes().expect("encodes");
            assert!(bytes.len() <= mxcat_protocol::MAX_CONTROL_PAYLOAD_BYTES);
            assert!(envelope.sdp.is_none());
            fragments.push(envelope.sdp_fragment.clone().expect("fragment"));
        }
        assert_eq!(
            mxcat_protocol::reassemble_sdp(&fragments)
                .expect("reassembles")
                .as_str(),
            escaped
        );
    }

    #[test]
    fn fragmented_rtc_description_reassembles_through_envelope_sdp() {
        let mut sdp_text = String::from("v=0\r\ns=mxcat\r\nt=0 0\r\n");
        while sdp_text.len() <= 12 * 1024 {
            sdp_text.push_str("a=x-padding:000000000000000000000000000000000000000000000000\r\n");
        }
        let sdp = SdpText::new(sdp_text).expect("valid sdp");
        assert!(sdp.needs_fragmentation());
        let fingerprint = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
        let description = mxcat_rtc::LocalDescriptionSignal {
            version: mxcat_rtc::SIGNAL_VERSION,
            generation: mxcat_rtc::Generation::new(1),
            sdp_type: mxcat_rtc::SdpType::Offer,
            sdp: sdp.as_str().to_owned(),
            fingerprint: mxcat_rtc::DtlsFingerprint::new("sha-256", fingerprint)
                .expect("valid fingerprint"),
        };
        let service = ProtoService::new("foo").expect("service");
        let session_id =
            mxcat_protocol::SessionId::new("11111111111111111111111111111111").expect("session");
        let attempt =
            mxcat_protocol::AttemptId::new("22222222222222222222222222222222").expect("attempt");
        let envelopes = build_rtc_description_envelopes(
            service,
            session_id.clone(),
            attempt,
            EnvelopeKind::RtcOffer,
            &description,
        )
        .expect("fragment envelopes");
        assert!(envelopes.len() >= 2);
        let mut reassembler = EnvelopeSdp::new(30_000);
        for (index, envelope) in envelopes.iter().enumerate() {
            envelope.validate().expect("valid fragment envelope");
            assert!(envelope.sdp.is_none());
            assert!(envelope.sdp_fragment.is_some());
            let extracted = reassembler
                .extract(envelope, &session_id)
                .expect("fragment accepted");
            if index + 1 < envelopes.len() {
                assert!(
                    extracted.is_none(),
                    "fragment {index} must not complete the handshake early"
                );
            } else {
                assert_eq!(
                    extracted
                        .expect("final fragment completes the handshake")
                        .as_str(),
                    sdp.as_str()
                );
            }
        }
        let expected = first_envelope_fingerprint(envelopes.last().expect("envelopes"))
            .expect("final fragment carries the handshake fingerprint");
        assert_eq!(expected, description.fingerprint);
    }

    struct ReassemblyTestClock {
        monotonic_ms: std::sync::atomic::AtomicU64,
        wall_ms: std::sync::atomic::AtomicU64,
    }

    impl ReassemblyTestClock {
        fn new(monotonic_ms: u64, wall_ms: u64) -> Self {
            Self {
                monotonic_ms: std::sync::atomic::AtomicU64::new(monotonic_ms),
                wall_ms: std::sync::atomic::AtomicU64::new(wall_ms),
            }
        }

        fn advance_monotonic(&self, delta_ms: u64) {
            self.monotonic_ms
                .fetch_add(delta_ms, std::sync::atomic::Ordering::SeqCst);
        }

        fn jump_wall_forward(&self, delta_ms: u64) {
            self.wall_ms
                .fetch_add(delta_ms, std::sync::atomic::Ordering::SeqCst);
        }

        fn wall_ms(&self) -> u64 {
            self.wall_ms.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl SuspendAwareClock for ReassemblyTestClock {
        fn now_millis(&self) -> u64 {
            self.monotonic_ms.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[test]
    fn envelope_sdp_reassembly_uses_monotonic_deadline_and_ignores_wall_jump() {
        let mut sdp_text = String::from("v=0\r\ns=mxcat\r\nt=0 0\r\n");
        while sdp_text.len() <= 12 * 1024 {
            sdp_text.push_str("a=x-padding:000000000000000000000000000000000000000000000000\r\n");
        }
        let sdp = SdpText::new(sdp_text).expect("valid sdp");
        assert!(sdp.needs_fragmentation());
        let fingerprint = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
        let description = mxcat_rtc::LocalDescriptionSignal {
            version: mxcat_rtc::SIGNAL_VERSION,
            generation: mxcat_rtc::Generation::new(1),
            sdp_type: mxcat_rtc::SdpType::Offer,
            sdp: sdp.as_str().to_owned(),
            fingerprint: mxcat_rtc::DtlsFingerprint::new("sha-256", fingerprint)
                .expect("valid fingerprint"),
        };
        let service = ProtoService::new("foo").expect("service");
        let session_id =
            mxcat_protocol::SessionId::new("11111111111111111111111111111111").expect("session");
        let attempt =
            mxcat_protocol::AttemptId::new("22222222222222222222222222222222").expect("attempt");
        let envelopes = build_rtc_description_envelopes(
            service,
            session_id.clone(),
            attempt,
            EnvelopeKind::RtcOffer,
            &description,
        )
        .expect("fragment envelopes");
        assert!(envelopes.len() >= 2);

        let clock = Arc::new(ReassemblyTestClock::new(5_000, 1_700_000_000_000));
        let mut reassembler = EnvelopeSdp::with_clock(500, clock.clone());
        assert!(
            reassembler
                .extract(&envelopes[0], &session_id)
                .expect("first fragment accepted")
                .is_none()
        );
        let wall_before = clock.wall_ms();
        clock.jump_wall_forward(3_600_000);
        clock.advance_monotonic(25);
        assert_eq!(clock.wall_ms(), wall_before + 3_600_000);
        for (index, envelope) in envelopes.iter().enumerate().skip(1) {
            let extracted = reassembler
                .extract(envelope, &session_id)
                .expect("forward wall jump must not expire reassembly");
            if index + 1 < envelopes.len() {
                assert!(extracted.is_none());
            } else {
                assert_eq!(
                    extracted
                        .expect("final fragment completes after wall jump")
                        .as_str(),
                    sdp.as_str()
                );
            }
        }

        let expired_clock = Arc::new(ReassemblyTestClock::new(5_000, 1_700_000_000_000));
        let mut expired = EnvelopeSdp::with_clock(500, expired_clock.clone());
        assert!(
            expired
                .extract(&envelopes[0], &session_id)
                .expect("first fragment accepted")
                .is_none()
        );
        expired_clock.advance_monotonic(501);
        let error = expired
            .extract(&envelopes[1], &session_id)
            .expect_err("monotonic expiry must reject a fragment");
        match error {
            EngineError::Protocol(message) => {
                assert!(
                    message.contains("deadline exceeded"),
                    "unexpected error: {message}"
                );
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn session_task_scope_reaps_completed_tasks() {
        const CAP: usize = 4;
        let mut scope = SessionTaskScope::new(CancellationToken::new());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        for _ in 0..64 {
            let tx = tx.clone();
            scope.spawn(async move {
                let _ = tx.send(());
            });
            rx.recv().await.expect("task completed");
            tokio::task::yield_now().await;
            scope.reap();
            assert!(
                scope.tracked_tasks() <= CAP,
                "completed tasks accumulated in JoinSet: {}",
                scope.tracked_tasks()
            );
        }
        assert_eq!(scope.tracked_tasks(), 0);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn mdns_errors_map_to_typed_policy_and_ambiguity_errors() {
        #[cfg(target_os = "linux")]
        {
            use mxcat_local::mdns::MdnsError;
            let scope = map_mdns_error(MdnsError::ScopeUnavailable(
                "avahi_detected=true ipv4_bind_error=address in use join_error=no such device"
                    .into(),
            ));
            let ipc = scope.to_ipc_error();
            assert_eq!(ipc.code, "LOCAL_POLICY_UNSUPPORTED");
            assert!(ipc.message.contains("direct"));
            assert!(ipc.message.contains("avahi_detected=true"));
            assert!(ipc.message.contains("address in use"));
            assert!(ipc.message.contains("no such device"));

            let ambiguous = map_mdns_error(MdnsError::Ambiguous);
            let ipc = ambiguous.to_ipc_error();
            assert_eq!(ipc.code, "AMBIGUOUS");
            assert_eq!(ipc.exit_status, core::ExitStatus::Ambiguous.code());

            let none = map_mdns_error(MdnsError::NoTrustedListener);
            let ipc = none.to_ipc_error();
            assert_eq!(ipc.code, "NO_RESPONSE");
            assert_eq!(ipc.exit_status, core::ExitStatus::NoResponse.code());

            let invalid = map_mdns_error(MdnsError::InvalidMetadata);
            assert_eq!(invalid.to_ipc_error().code, "PROTOCOL_ERROR");
        }
    }

    #[test]
    fn local_error_mapping_uses_typed_policy_ice_and_auth_codes() {
        let refused = map_local_error(
            LocalError::Refused {
                reason: RefusalReason::Unsupported,
                retry_after_ms: None,
            },
            "connect",
        );
        assert_eq!(refused.to_ipc_error().code, "ICE_INTERFACE_REQUIRED");
        let timeout = map_local_error(LocalError::Timeout("startup"), "connect");
        assert_eq!(timeout.to_ipc_error().code, "NO_RESPONSE");
        let ambiguous = map_local_error(LocalError::Ambiguous, "mdns");
        assert_eq!(ambiguous.to_ipc_error().code, "AMBIGUOUS");
        let auth = map_local_error(LocalError::PeerRejected("SAN"), "connect");
        assert_eq!(auth.to_ipc_error().code, "AUTH_DENIED");

        let closed = map_local_error(LocalError::ConnectionClosed, "connect");
        assert_eq!(closed.to_ipc_error().code, "NEGOTIATION_FAILED");
        for kind in [
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::BrokenPipe,
        ] {
            let reset = map_local_error(LocalError::Frame(FrameError::Io(kind)), "connect");
            assert_eq!(
                reset.to_ipc_error().code,
                "NEGOTIATION_FAILED",
                "connection-close I/O kind {kind:?} must not be a protocol error"
            );
        }
        let corrupt = map_local_error(LocalError::Frame(FrameError::InvalidUtf8), "connect");
        assert_eq!(corrupt.to_ipc_error().code, "PROTOCOL_ERROR");
        let malformed = map_local_error(LocalError::Frame(FrameError::ZeroLength), "connect");
        assert_eq!(malformed.to_ipc_error().code, "PROTOCOL_ERROR");
    }

    fn lease_test_binding() -> (core::SessionId, Generation) {
        let session = core::SessionId::new(&"11".repeat(16)).expect("test session id");
        let generation = Generation::new(7).expect("test generation");
        (session, generation)
    }

    #[tokio::test]
    async fn lease_guard_accepts_only_outstanding_unexpired_matching_pongs() {
        let (session, generation) = lease_test_binding();
        let instance = proto::generation_instance(generation);
        let guard = LocalLeaseGuard::new(&session, generation, 150, 450).expect("lease guard");
        assert!(!guard.expired());

        // Unsolicited, cross-session and wrong-generation PONGs are ignored.
        let bogus = "22".repeat(16);
        assert!(!guard.receive_pong(session.as_str(), instance.as_str(), &bogus));
        let nonce = guard.issue_ping().expect("ping nonce");
        assert!(!guard.receive_pong(&"33".repeat(16), instance.as_str(), &nonce));
        assert!(!guard.receive_pong(session.as_str(), &"0".repeat(32), &nonce));

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            guard.receive_pong(session.as_str(), instance.as_str(), &nonce),
            "outstanding matching PONG must advance the lease"
        );
        assert!(
            !guard.receive_pong(session.as_str(), instance.as_str(), &nonce),
            "duplicate PONG must be ignored"
        );

        // Past the original 300 ms deadline but within 300 ms of the accepted
        // PONG. A duplicate/stale reply here must not extend the lease again.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!guard.expired(), "valid PONG must have extended the lease");
        assert!(
            !guard.receive_pong(session.as_str(), instance.as_str(), &nonce),
            "stale duplicate PONG must be ignored"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            guard.expired(),
            "lease must expire at its deadline without a fresh valid PONG"
        );
    }

    #[tokio::test]
    async fn lease_guard_rejects_expired_nonce_and_issuing_pings_does_not_refresh() {
        let (session, generation) = lease_test_binding();
        let instance = proto::generation_instance(generation);
        let guard = LocalLeaseGuard::new(&session, generation, 150, 450).expect("lease guard");
        let first = guard.issue_ping().expect("first ping");
        tokio::time::sleep(Duration::from_millis(280)).await;
        let second = guard.issue_ping().expect("second ping");
        assert!(
            guard.receive_pong(session.as_str(), instance.as_str(), &second),
            "fresh nonce must advance the lease"
        );
        // The first nonce has expired (issued at t0, lifetime 300 ms) while the
        // lease itself is still live due to the second PONG.
        tokio::time::sleep(Duration::from_millis(240)).await;
        assert!(!guard.expired());
        assert!(
            !guard.receive_pong(session.as_str(), instance.as_str(), &first),
            "expired nonce must be ignored"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            guard.expired(),
            "expired nonce must not have extended the lease"
        );

        // A fresh lease where only PINGs are issued expires on schedule:
        // sending/issuing PINGs is not a lease refresh.
        let (session, generation) = lease_test_binding();
        let guard = LocalLeaseGuard::new(&session, generation, 150, 450).expect("lease guard");
        let _ = guard.issue_ping().expect("ping");
        tokio::time::sleep(Duration::from_millis(650)).await;
        assert!(
            guard.expired(),
            "issuing PINGs alone must not refresh the lease"
        );
    }

    #[test]
    fn default_subnets_use_interface_prefix_for_16_and_30() {
        let wide_prefix = mxcat_local::InterfaceIpv4Prefix {
            address: Ipv4Addr::new(10, 77, 0, 5),
            network: Ipv4Addr::new(10, 77, 0, 0),
            prefix_len: 16,
        };
        let (local, remote) =
            resolve_effective_subnets(wide_prefix.address, &wide_prefix, None, &[], &[])
                .expect("wide defaults");
        assert_eq!(local.len(), 1);
        assert_eq!(remote.len(), 1);
        assert_eq!(local[0].to_string(), "10.77.0.0/16");
        assert!(local[0].contains("10.77.200.9".parse().unwrap()));
        assert!(!local[0].contains("10.78.0.1".parse().unwrap()));
        assert!(remote[0].contains("10.77.200.9".parse().unwrap()));

        let narrow_prefix = mxcat_local::InterfaceIpv4Prefix {
            address: Ipv4Addr::new(10, 77, 1, 2),
            network: Ipv4Addr::new(10, 77, 1, 0),
            prefix_len: 30,
        };
        let (local, remote) =
            resolve_effective_subnets(narrow_prefix.address, &narrow_prefix, None, &[], &[])
                .expect("narrow defaults");
        assert_eq!(local[0].to_string(), "10.77.1.0/30");
        assert!(local[0].contains("10.77.1.1".parse().unwrap()));
        assert!(!local[0].contains("10.77.1.4".parse().unwrap()));
        assert!(remote[0].contains("10.77.1.1".parse().unwrap()));

        let outside_lab = core::SourcePrefix::parse("10.99.0.0/24").expect("outside lab");
        let error = resolve_effective_subnets(
            narrow_prefix.address,
            &narrow_prefix,
            Some(outside_lab),
            &[],
            &[],
        )
        .expect_err("outside lab subnet must be rejected");
        assert!(error.to_ipc_error().message.contains("does not contain"));
    }

    #[test]
    fn mdns_stale_generation_is_rejected_before_session_use() {
        let first = mxcat_protocol::InstanceId::new(&"1".repeat(32)).expect("instance");
        let second = mxcat_protocol::InstanceId::new(&"2".repeat(32)).expect("instance");
        assert!(check_mdns_generation(&first, &first).is_ok());
        let error = check_mdns_generation(&first, &second).expect_err("stale generation");
        assert_eq!(error.to_ipc_error().code, "NEGOTIATION_FAILED");
        assert!(error.to_ipc_error().message.contains("generation changed"));
    }

    #[test]
    fn mdns_lab_subnet_must_contain_signal_interface_address() {
        let interface_ip = Ipv4Addr::new(10, 77, 1, 2);
        assert!(validate_mdns_signal_subnet(interface_ip, None).is_ok());
        let inside = core::SourcePrefix::parse("10.77.0.0/16").expect("inside prefix");
        assert!(validate_mdns_signal_subnet(interface_ip, Some(inside)).is_ok());
        let outside = core::SourcePrefix::parse("10.99.0.0/24").expect("outside prefix");
        let error = validate_mdns_signal_subnet(interface_ip, Some(outside))
            .expect_err("outside lab subnet must be rejected");
        let ipc = error.to_ipc_error();
        assert_eq!(ipc.code, "LOCAL_POLICY_UNSUPPORTED");
        assert!(ipc.message.contains("does not contain"));
    }

    #[test]
    fn mdns_identity_change_is_rejected_before_session_use() {
        let first = mxcat_protocol::InstanceId::new(&"1".repeat(32)).expect("instance");
        let second = mxcat_protocol::InstanceId::new(&"2".repeat(32)).expect("instance");
        let discovered = mxcat_local::VerifiedPeer {
            name: "listener.mxcat.test".to_owned(),
            fingerprint: mxcat_local::Fingerprint::from_bytes([1u8; 32]),
        };
        let same = discovered.clone();
        assert!(check_mdns_identity(&first, &first, &same, &discovered).is_ok());

        let other_key = mxcat_local::VerifiedPeer {
            name: "listener.mxcat.test".to_owned(),
            fingerprint: mxcat_local::Fingerprint::from_bytes([2u8; 32]),
        };
        let error = check_mdns_identity(&first, &first, &other_key, &discovered)
            .expect_err("different certificate fingerprint must be rejected");
        assert_eq!(error.to_ipc_error().code, "NEGOTIATION_FAILED");
        assert!(error.to_ipc_error().message.contains("certificate changed"));

        let other_name = mxcat_local::VerifiedPeer {
            name: "other.mxcat.test".to_owned(),
            fingerprint: discovered.fingerprint,
        };
        let error = check_mdns_identity(&first, &first, &other_name, &discovered)
            .expect_err("different peer name must be rejected");
        assert_eq!(error.to_ipc_error().code, "NEGOTIATION_FAILED");

        let stale = check_mdns_identity(&second, &first, &discovered, &discovered)
            .expect_err("stale generation must be rejected");
        assert_eq!(stale.to_ipc_error().code, "NEGOTIATION_FAILED");
    }

    fn runtime_test_principal(
        local_role: LocalRole,
        name: &str,
        fp_byte: u8,
    ) -> core::VerifiedCertificate {
        let fp = core::CertificateFingerprint::from_bytes([fp_byte; 32]);
        let binding = core::ChannelBinding::from_bytes([0x22; 32]);
        let proof =
            LocalChannelProof::new(core::SIGNALING_ALPN, fp.clone(), binding).expect("test proof");
        let peer_name = LocalPeerName::new(name).expect("test peer name");
        let expected = ExpectedPeerNames::new([peer_name.clone()]).expect("test expected");
        LocalCertificateEvidence::new(local_role, vec![peer_name], fp, proof)
            .expect("test evidence")
            .verify(&expected)
            .expect("test verified principal")
    }

    fn runtime_test_context(
        session_byte: u8,
        principal: core::VerifiedCertificate,
    ) -> LocalSessionContext {
        LocalSessionContext::new(
            core::SessionId::from_bytes([session_byte; 16]),
            Generation::new(1).expect("test generation"),
            principal,
            true,
            LocalAuthorizationMethod::LocalMtlsV1,
        )
        .expect("test context")
    }

    #[test]
    fn local_authorizer_enforces_expected_peer_role_per_local_role() {
        // Listener side expects connector principals.
        let connector_name = LocalPeerName::new("connector.mxcat.test").expect("name");
        let policy =
            LocalListenerPolicy::new(ExpectedPeerNames::new([connector_name]).expect("expected"))
                .expect("policy");
        let mut listener_side = local_authorizer(&policy, LocalRole::Listener).expect("authorizer");
        assert_eq!(listener_side.expected_peer_role(), LocalRole::Connector);
        let wrong_listener =
            runtime_test_principal(LocalRole::Connector, "connector.mxcat.test", 0x11);
        assert!(matches!(
            listener_side.authorize_local(runtime_test_context(0x31, wrong_listener)),
            core::Admission::Denied(core::DenialCode::UnapprovedPeer)
        ));
        let connector = runtime_test_principal(LocalRole::Listener, "connector.mxcat.test", 0x12);
        assert!(matches!(
            listener_side.authorize_local(runtime_test_context(0x32, connector)),
            core::Admission::Granted(_)
        ));

        // Connector side expects listener principals.
        let listener_name = LocalPeerName::new("listener.mxcat.test").expect("name");
        let policy =
            LocalListenerPolicy::new(ExpectedPeerNames::new([listener_name]).expect("expected"))
                .expect("policy");
        let mut connector_side =
            local_authorizer(&policy, LocalRole::Connector).expect("authorizer");
        assert_eq!(connector_side.expected_peer_role(), LocalRole::Listener);
        let wrong_connector =
            runtime_test_principal(LocalRole::Listener, "listener.mxcat.test", 0x13);
        assert!(matches!(
            connector_side.authorize_local(runtime_test_context(0x33, wrong_connector)),
            core::Admission::Denied(core::DenialCode::UnapprovedPeer)
        ));
        let listener = runtime_test_principal(LocalRole::Connector, "listener.mxcat.test", 0x14);
        assert!(matches!(
            connector_side.authorize_local(runtime_test_context(0x34, listener)),
            core::Admission::Granted(_)
        ));
    }

    #[test]
    fn bind_retry_policy_is_bounded_to_transient_errors() {
        assert!(should_retry_bind(std::io::ErrorKind::Interrupted, 0));
        assert!(should_retry_bind(std::io::ErrorKind::WouldBlock, 1));
        assert!(should_retry_bind(std::io::ErrorKind::TimedOut, 1));
        assert!(!should_retry_bind(std::io::ErrorKind::TimedOut, 2));
        assert!(!should_retry_bind(std::io::ErrorKind::AddrInUse, 0));
        assert!(!should_retry_bind(std::io::ErrorKind::PermissionDenied, 0));
    }

    struct RecordingStatusSink {
        published: Mutex<Vec<LocalJobStatus>>,
    }

    impl StatusSink for RecordingStatusSink {
        fn publish_local_status(&self, status: LocalJobStatus) {
            self.published.lock().expect("published mutex").push(status);
        }
    }

    fn recording_reporter() -> (StatusReporter, Arc<RecordingStatusSink>) {
        let sink = Arc::new(RecordingStatusSink {
            published: Mutex::new(Vec::new()),
        });
        let reporter = StatusReporter {
            sink: sink.clone(),
            state: Arc::new(Mutex::new(LocalJobStatus::new(SignalingMode::Direct))),
        };
        (reporter, sink)
    }

    struct GatedStatusSink {
        published: Mutex<Vec<u32>>,
        entered: Mutex<std::sync::mpsc::Sender<()>>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
        gate_first: std::sync::atomic::AtomicBool,
    }

    impl StatusSink for GatedStatusSink {
        fn publish_local_status(&self, status: LocalJobStatus) {
            let first = {
                let mut published = self.published.lock().expect("published mutex");
                let first = published.is_empty();
                published.push(status.accepted as u32);
                first
            };
            if first
                && self
                    .gate_first
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                let _ = self.entered.lock().expect("entered mutex").send(());
                let _ = self.release.lock().expect("release mutex").recv();
            }
        }
    }

    #[test]
    fn status_update_publishes_snapshots_in_mutation_order() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let sink = Arc::new(GatedStatusSink {
            published: Mutex::new(Vec::new()),
            entered: Mutex::new(entered_tx),
            release: Mutex::new(release_rx),
            gate_first: std::sync::atomic::AtomicBool::new(true),
        });
        let reporter = StatusReporter {
            sink: sink.clone(),
            state: Arc::new(Mutex::new(LocalJobStatus::new(SignalingMode::Direct))),
        };

        let first_reporter = reporter.clone();
        let first = std::thread::spawn(move || {
            first_reporter.update(|state| state.accepted = 1);
        });
        entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("first publication must start");

        let second_reporter = reporter.clone();
        let (second_done_tx, second_done_rx) = std::sync::mpsc::channel();
        let second = std::thread::spawn(move || {
            second_reporter.update(|state| state.accepted = 2);
            let _ = second_done_tx.send(());
        });
        assert!(
            second_done_rx
                .recv_timeout(Duration::from_millis(150))
                .is_err(),
            "a concurrent update must not publish while an older snapshot is publishing"
        );

        release_tx.send(()).expect("release first publication");
        first.join().expect("first update join");
        second.join().expect("second update join");
        assert_eq!(*sink.published.lock().expect("published mutex"), vec![1, 2]);
        assert_eq!(
            reporter.state.lock().expect("status mutex").accepted,
            2,
            "final published snapshot must match final status state"
        );
    }

    #[test]
    fn accept_retry_policy_retries_only_transient_errors() {
        for kind in [
            std::io::ErrorKind::Interrupted,
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::ConnectionReset,
        ] {
            assert!(should_retry_accept(&std::io::Error::new(kind, "transient")));
        }
        #[cfg(unix)]
        assert!(should_retry_accept(&std::io::Error::from_raw_os_error(
            nix::errno::Errno::EMFILE as i32
        )));
        assert!(!should_retry_accept(&std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "fatal"
        )));
    }

    #[tokio::test]
    async fn discovery_only_accept_retries_transient_error_and_serves_next_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (reporter, _) = recording_reporter();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let address = listener.local_addr().expect("test listener addr");
        let _client = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect test client");
        let (server_stream, peer) = listener.accept().await.expect("accept test client");
        let server_stream = Mutex::new(Some(server_stream));
        let attempts = AtomicUsize::new(0);
        let cancel = CancellationToken::new();
        let mut backoff = DISCOVERY_ACCEPT_INITIAL_BACKOFF;

        let accepted = accept_with_backoff(
            || {
                let attempt = attempts.fetch_add(1, Ordering::SeqCst);
                let result = if attempt == 0 {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "transient accept failure",
                    ))
                } else {
                    Ok((
                        server_stream
                            .lock()
                            .expect("server stream mutex")
                            .take()
                            .expect("single accepted stream"),
                        peer,
                    ))
                };
                async move { result }
            },
            &cancel,
            &mut backoff,
            &reporter,
        )
        .await
        .expect("transient accept error must not end listener");
        let (stream, accepted_peer) = accepted.expect("next connection must be served");
        assert_eq!(accepted_peer, peer);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(
            reporter
                .state
                .lock()
                .expect("status mutex")
                .last_error_code
                .is_none()
        );
        drop(stream);
    }

    #[tokio::test]
    async fn discovery_only_accept_fatal_error_is_typed_and_recorded() {
        let (reporter, sink) = recording_reporter();
        let cancel = CancellationToken::new();
        let mut backoff = DISCOVERY_ACCEPT_INITIAL_BACKOFF;
        let error = accept_with_backoff(
            || {
                std::future::ready(Err::<(tokio::net::TcpStream, SocketAddr), std::io::Error>(
                    std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"),
                ))
            },
            &cancel,
            &mut backoff,
            &reporter,
        )
        .await
        .expect_err("fatal accept error must end listener");
        assert_eq!(error.to_ipc_error().code, "LOCAL_SOCKET_FAILURE");
        assert_eq!(
            reporter
                .state
                .lock()
                .expect("status mutex")
                .last_error_code
                .as_deref(),
            Some("LOCAL_SOCKET_FAILURE")
        );
        assert_eq!(sink.published.lock().expect("published mutex").len(), 1);
    }

    #[tokio::test]
    async fn direct_connect_busy_wait_cancels_pending_attempt_promptly() {
        let cancel = CancellationToken::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let token = cancel.clone();
        let task = tokio::spawn(async move {
            retry_connect_with_busy_wait(deadline, 30_000, &token, |_| {
                std::future::pending::<Result<(), LocalError>>()
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_millis(200), task)
            .await
            .expect("cancellation must interrupt a pending connect attempt")
            .expect("connect task join");
        assert!(matches!(result, Ok(None)));
    }

    #[tokio::test]
    async fn direct_connect_busy_wait_cancels_backoff_sleep_promptly() {
        let cancel = CancellationToken::new();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let started = Mutex::new(Some(started_tx));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let token = cancel.clone();
        let task = tokio::spawn(async move {
            retry_connect_with_busy_wait(deadline, 60_000, &token, |_| {
                if let Some(sender) = started.lock().expect("started mutex").take() {
                    let _ = sender.send(());
                }
                std::future::ready(Err::<(), LocalError>(LocalError::Busy {
                    retry_after_ms: 60_000,
                }))
            })
            .await
        });
        started_rx.await.expect("busy connect attempt must start");
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_millis(200), task)
            .await
            .expect("cancellation must interrupt a busy-wait backoff sleep")
            .expect("connect task join");
        assert!(matches!(result, Ok(None)));
    }

    struct BlockingSendChannel;

    impl crate::engine::rtc::RtcChannel for BlockingSendChannel {
        fn label(&self) -> &str {
            "mxcat.v1.control"
        }

        fn send<'a>(&'a self, _data: Vec<u8>) -> crate::engine::rtc::RtcFuture<'a, ()> {
            Box::pin(std::future::pending::<Result<(), EngineError>>())
        }

        fn recv<'a>(&'a self) -> crate::engine::rtc::RtcFuture<'a, Option<Vec<u8>>> {
            Box::pin(std::future::pending::<Result<Option<Vec<u8>>, EngineError>>())
        }

        fn close<'a>(&'a self) -> crate::engine::rtc::RtcFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn blocked_control_send_observes_cancellation_promptly() {
        let (session, generation) = lease_test_binding();
        let nonce = proto::random_hex_16().expect("nonce");
        let message =
            ControlMessage::heartbeat(false, &session, generation, &nonce).expect("heartbeat");
        let channel: Arc<dyn crate::engine::rtc::RtcChannel> = Arc::new(BlockingSendChannel);
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let task = tokio::spawn(async move {
            cancellable(&token, send_control(&channel, &message))
                .await
                .map(|result| result.is_some())
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_millis(200), task)
            .await
            .expect("cancellation must interrupt a blocked control send")
            .expect("send task join");
        assert!(matches!(result, Ok(false)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mdns_discovery_cancellation_is_a_clean_no_match() {
        let cancelled: Result<mxcat_local::mdns::MdnsMatch, mxcat_local::mdns::MdnsError> =
            Err(mxcat_local::mdns::MdnsError::Cancelled);
        assert!(matches!(map_mdns_discovery_result(cancelled), Ok(None)));
        let failed: Result<mxcat_local::mdns::MdnsMatch, mxcat_local::mdns::MdnsError> =
            Err(mxcat_local::mdns::MdnsError::InvalidMetadata);
        let error = map_mdns_discovery_result(failed).expect_err("invalid metadata must fail");
        assert_eq!(error.to_ipc_error().code, "PROTOCOL_ERROR");
    }

    struct HungClosePeer {
        close_started: std::sync::atomic::AtomicBool,
    }

    impl RtcPeer for HungClosePeer {
        fn create_offer<'a>(
            &'a self,
        ) -> crate::engine::rtc::RtcFuture<'a, mxcat_rtc::LocalDescriptionSignal> {
            Box::pin(async { Err(EngineError::Backend("unused in cleanup test".into())) })
        }

        fn accept_remote_description<'a>(
            &'a self,
            _remote: &'a mxcat_rtc::RemoteDescription,
            _expected_fingerprint: &'a mxcat_rtc::DtlsFingerprint,
        ) -> crate::engine::rtc::RtcFuture<'a, Option<mxcat_rtc::LocalDescriptionSignal>> {
            Box::pin(async { Err(EngineError::Backend("unused in cleanup test".into())) })
        }

        fn add_remote_candidate<'a>(
            &'a self,
            _candidate: &'a mxcat_rtc::RemoteCandidate,
        ) -> crate::engine::rtc::RtcFuture<'a, mxcat_rtc::CandidateOutcome> {
            Box::pin(async { Err(EngineError::Backend("unused in cleanup test".into())) })
        }

        fn next_signaling_event<'a>(
            &'a self,
        ) -> crate::engine::rtc::RtcFuture<'a, mxcat_rtc::SignalingEvent> {
            Box::pin(async { Err(EngineError::Backend("unused in cleanup test".into())) })
        }

        fn control_channel<'a>(&'a self) -> crate::engine::rtc::RtcFuture<'a, Arc<dyn RtcChannel>> {
            Box::pin(async { Err(EngineError::Backend("unused in cleanup test".into())) })
        }

        fn wait_connected<'a>(&'a self) -> crate::engine::rtc::RtcFuture<'a, ()> {
            Box::pin(async { Err(EngineError::Backend("unused in cleanup test".into())) })
        }

        fn fingerprint_verified(&self) -> bool {
            false
        }

        fn admit_streams<'a>(&'a self) -> crate::engine::rtc::RtcFuture<'a, ()> {
            Box::pin(async { Err(EngineError::Backend("unused in cleanup test".into())) })
        }

        fn create_stream_channel<'a>(
            &'a self,
            _id: u64,
        ) -> crate::engine::rtc::RtcFuture<'a, Arc<dyn RtcChannel>> {
            Box::pin(async { Err(EngineError::Backend("unused in cleanup test".into())) })
        }

        fn next_stream_channel<'a>(
            &'a self,
        ) -> crate::engine::rtc::RtcFuture<'a, Option<Arc<dyn RtcChannel>>> {
            Box::pin(async { Ok(None) })
        }

        fn path_kind<'a>(&'a self) -> crate::engine::rtc::RtcFuture<'a, String> {
            Box::pin(async { Err(EngineError::Backend("unused in cleanup test".into())) })
        }

        fn close<'a>(&'a self) -> crate::engine::rtc::RtcFuture<'a, ()> {
            self.close_started
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { std::future::pending::<Result<(), EngineError>>().await })
        }
    }

    struct HungCloseChannel {
        send_started: std::sync::atomic::AtomicBool,
        close_started: std::sync::atomic::AtomicBool,
    }

    impl crate::engine::rtc::RtcChannel for HungCloseChannel {
        fn label(&self) -> &str {
            "mxcat.v1.control"
        }

        fn send<'a>(&'a self, _data: Vec<u8>) -> crate::engine::rtc::RtcFuture<'a, ()> {
            self.send_started
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::pending::<Result<(), EngineError>>())
        }

        fn recv<'a>(&'a self) -> crate::engine::rtc::RtcFuture<'a, Option<Vec<u8>>> {
            Box::pin(std::future::pending::<Result<Option<Vec<u8>>, EngineError>>())
        }

        fn close<'a>(&'a self) -> crate::engine::rtc::RtcFuture<'a, ()> {
            self.close_started
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::pending::<Result<(), EngineError>>())
        }
    }

    #[tokio::test]
    async fn listener_cleanup_bounds_hung_peer_close() {
        let hung = Arc::new(HungClosePeer {
            close_started: std::sync::atomic::AtomicBool::new(false),
        });
        let peer: Arc<dyn RtcPeer> = hung.clone();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut sig = None;
        let (core_session, generation) = lease_test_binding();
        let started = tokio::time::Instant::now();
        tokio::time::timeout(
            Duration::from_millis(500),
            cleanup_listener_session(
                Some(&peer),
                None,
                &mut sig,
                None,
                None,
                None,
                &cancel,
                &core_session,
                generation,
                Duration::from_millis(40),
            ),
        )
        .await
        .expect("listener cleanup must not hang on a stuck peer.close");
        assert!(
            hung.close_started.load(std::sync::atomic::Ordering::SeqCst),
            "cleanup must attempt to close the peer"
        );
        assert!(started.elapsed() < Duration::from_millis(400));
    }

    #[tokio::test]
    async fn listener_cleanup_invalidates_authorization_before_cancellation_awaits() {
        let connector_name = LocalPeerName::new("connector.mxcat.test").expect("name");
        let policy =
            LocalListenerPolicy::new(ExpectedPeerNames::new([connector_name]).expect("expected"))
                .expect("policy");
        let mut authorizer = local_authorizer(&policy, LocalRole::Listener).expect("authorizer");
        let connector = runtime_test_principal(LocalRole::Listener, "connector.mxcat.test", 0x15);
        let context = runtime_test_context(0x35, connector);
        let core_session = context.session_id().clone();
        let generation = context.generation();
        let core::Admission::Granted(capability) = authorizer.begin_local(context) else {
            panic!("expected local authorization grant");
        };
        assert!(capability.is_live());
        assert_eq!(authorizer.live_session_count(), 1);

        let hung = Arc::new(HungClosePeer {
            close_started: std::sync::atomic::AtomicBool::new(false),
        });
        let peer: Arc<dyn RtcPeer> = hung.clone();
        let hung_control = Arc::new(HungCloseChannel {
            send_started: std::sync::atomic::AtomicBool::new(false),
            close_started: std::sync::atomic::AtomicBool::new(false),
        });
        let control: Arc<dyn RtcChannel> = hung_control.clone();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut sig = None;
        let mut cleanup = Box::pin(cleanup_listener_session(
            Some(&peer),
            Some(&control),
            &mut sig,
            Some(&mut authorizer),
            Some(&capability),
            None,
            &cancel,
            &core_session,
            generation,
            Duration::from_millis(40),
        ));
        tokio::select! {
            biased;
            _ = &mut cleanup => panic!("cleanup must wait for bounded close attempts"),
            () = tokio::time::sleep(Duration::from_millis(10)) => {
                assert!(
                    !capability.is_live(),
                    "capability must be invalidated before cleanup awaits"
                );
            }
        }
        tokio::time::timeout(Duration::from_millis(500), &mut cleanup)
            .await
            .expect("cancelled listener cleanup must be bounded for stuck closes");
        drop(cleanup);
        assert!(
            hung.close_started.load(std::sync::atomic::Ordering::SeqCst),
            "cleanup must attempt to close the peer"
        );
        assert!(
            hung_control
                .close_started
                .load(std::sync::atomic::Ordering::SeqCst),
            "cleanup must attempt to close the control channel"
        );
        assert!(
            !hung_control
                .send_started
                .load(std::sync::atomic::Ordering::SeqCst),
            "cancelled cleanup must skip sending a control close envelope"
        );
        assert!(!capability.is_live(), "capability must be invalidated");
        assert_eq!(authorizer.live_session_count(), 0);
        assert!(
            !authorizer.invalidate_session(&core_session),
            "cleanup must remove the issued session from the authorizer"
        );
    }

    #[tokio::test]
    async fn connector_cleanup_bounds_hung_peer_close() {
        let hung = Arc::new(HungClosePeer {
            close_started: std::sync::atomic::AtomicBool::new(false),
        });
        let peer: Arc<dyn RtcPeer> = hung.clone();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut sig = None;
        let (core_session, generation) = lease_test_binding();
        let started = tokio::time::Instant::now();
        tokio::time::timeout(
            Duration::from_millis(500),
            cleanup_connector_session(
                Some(&peer),
                None,
                &mut sig,
                None,
                None,
                None,
                &cancel,
                &core_session,
                generation,
                Duration::from_millis(40),
            ),
        )
        .await
        .expect("cleanup must not hang on a stuck peer.close");
        assert!(
            hung.close_started.load(std::sync::atomic::Ordering::SeqCst),
            "cleanup must attempt to close the peer"
        );
        assert!(started.elapsed() < Duration::from_millis(400));
    }

    #[tokio::test]
    async fn connector_cleanup_invalidates_authorization_on_early_exit() {
        let listener_name = LocalPeerName::new("listener.mxcat.test").expect("name");
        let policy =
            LocalListenerPolicy::new(ExpectedPeerNames::new([listener_name]).expect("expected"))
                .expect("policy");
        let mut authorizer = local_authorizer(&policy, LocalRole::Connector).expect("authorizer");
        let listener = runtime_test_principal(LocalRole::Connector, "listener.mxcat.test", 0x14);
        let context = runtime_test_context(0x34, listener);
        let core_session = context.session_id().clone();
        let generation = context.generation();
        let core::Admission::Granted(capability) = authorizer.begin_local(context) else {
            panic!("expected local authorization grant");
        };
        assert!(capability.is_live());

        let hung = Arc::new(HungClosePeer {
            close_started: std::sync::atomic::AtomicBool::new(false),
        });
        let peer: Arc<dyn RtcPeer> = hung.clone();
        let cancel = CancellationToken::new();
        let mut sig = None;
        tokio::time::timeout(
            Duration::from_millis(500),
            cleanup_connector_session(
                Some(&peer),
                None,
                &mut sig,
                Some(&mut authorizer),
                Some(&capability),
                None,
                &cancel,
                &core_session,
                generation,
                Duration::from_millis(40),
            ),
        )
        .await
        .expect("early-exit cleanup must be bounded for a stuck peer.close");
        assert!(
            hung.close_started.load(std::sync::atomic::Ordering::SeqCst),
            "cleanup must attempt to close the peer"
        );
        assert!(!capability.is_live(), "capability must be invalidated");
        assert!(
            !authorizer.invalidate_session(&core_session),
            "cleanup must remove the issued session from the authorizer"
        );
    }

    struct HungCloseControlChannel {
        close_started: std::sync::atomic::AtomicBool,
    }

    impl crate::engine::rtc::RtcChannel for HungCloseControlChannel {
        fn label(&self) -> &str {
            "mxcat.v1.control"
        }

        fn send<'a>(&'a self, _data: Vec<u8>) -> crate::engine::rtc::RtcFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn recv<'a>(&'a self) -> crate::engine::rtc::RtcFuture<'a, Option<Vec<u8>>> {
            Box::pin(std::future::pending::<Result<Option<Vec<u8>>, EngineError>>())
        }

        fn close<'a>(&'a self) -> crate::engine::rtc::RtcFuture<'a, ()> {
            self.close_started
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { std::future::pending::<Result<(), EngineError>>().await })
        }
    }

    #[tokio::test]
    async fn connector_ready_cancel_cleanup_bounds_hung_control_and_peer_close() {
        let listener_name = LocalPeerName::new("listener.mxcat.test").expect("name");
        let policy =
            LocalListenerPolicy::new(ExpectedPeerNames::new([listener_name]).expect("expected"))
                .expect("policy");
        let mut authorizer = local_authorizer(&policy, LocalRole::Connector).expect("authorizer");
        let listener = runtime_test_principal(LocalRole::Connector, "listener.mxcat.test", 0x15);
        let context = runtime_test_context(0x35, listener);
        let core_session = context.session_id().clone();
        let generation = context.generation();
        let core::Admission::Granted(capability) = authorizer.begin_local(context) else {
            panic!("expected local authorization grant");
        };
        assert!(capability.is_live());

        let hung_peer = Arc::new(HungClosePeer {
            close_started: std::sync::atomic::AtomicBool::new(false),
        });
        let hung_control = Arc::new(HungCloseControlChannel {
            close_started: std::sync::atomic::AtomicBool::new(false),
        });
        let peer: Arc<dyn RtcPeer> = hung_peer.clone();
        let control: Arc<dyn RtcChannel> = hung_control.clone();
        let cancel = CancellationToken::new();
        let mut sig = None;
        let started = tokio::time::Instant::now();
        tokio::time::timeout(
            Duration::from_millis(500),
            cleanup_connector_session(
                Some(&peer),
                Some(&control),
                &mut sig,
                Some(&mut authorizer),
                Some(&capability),
                None,
                &cancel,
                &core_session,
                generation,
                Duration::from_millis(40),
            ),
        )
        .await
        .expect("READY-phase Cancel cleanup must not hang on stuck closes");
        assert!(
            hung_peer
                .close_started
                .load(std::sync::atomic::Ordering::SeqCst),
            "cleanup must attempt to close the peer after READY Cancel"
        );
        assert!(
            hung_control
                .close_started
                .load(std::sync::atomic::Ordering::SeqCst),
            "cleanup must attempt to close the control channel after READY Cancel"
        );
        assert!(!capability.is_live(), "capability must be invalidated");
        assert!(
            !authorizer.invalidate_session(&core_session),
            "cleanup must remove the issued session from the authorizer"
        );
        assert!(started.elapsed() < Duration::from_millis(400));
    }

    #[tokio::test]
    async fn connector_control_channel_cancel_close_is_bounded_task_exit() {
        let listener_name = LocalPeerName::new("listener.mxcat.test").expect("name");
        let policy =
            LocalListenerPolicy::new(ExpectedPeerNames::new([listener_name]).expect("expected"))
                .expect("policy");
        let mut authorizer = local_authorizer(&policy, LocalRole::Connector).expect("authorizer");
        let listener = runtime_test_principal(LocalRole::Connector, "listener.mxcat.test", 0x16);
        let context = runtime_test_context(0x36, listener);
        let core_session = context.session_id().clone();
        let generation = context.generation();
        let core::Admission::Granted(capability) = authorizer.begin_local(context) else {
            panic!("expected local authorization grant");
        };

        let hung_peer = Arc::new(HungClosePeer {
            close_started: std::sync::atomic::AtomicBool::new(false),
        });
        let peer: Arc<dyn RtcPeer> = hung_peer.clone();
        let cancel = CancellationToken::new();
        let started = tokio::time::Instant::now();
        let task = tokio::spawn(async move {
            let mut sig = None;
            cleanup_connector_session(
                Some(&peer),
                None,
                &mut sig,
                Some(&mut authorizer),
                Some(&capability),
                None,
                &cancel,
                &core_session,
                generation,
                Duration::from_millis(40),
            )
            .await;
            assert!(!capability.is_live(), "capability must be invalidated");
            assert!(
                !authorizer.invalidate_session(&core_session),
                "cleanup must remove the issued session from the authorizer"
            );
        });
        tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .expect("control-channel Cancel/Close cleanup task must exit bounded")
            .expect("cleanup task join");
        assert!(
            hung_peer
                .close_started
                .load(std::sync::atomic::Ordering::SeqCst),
            "cleanup must attempt to close the peer after control-channel Cancel/Close"
        );
        assert!(started.elapsed() < Duration::from_millis(400));
    }

    #[tokio::test]
    async fn mdns_mismatch_close_is_bounded_and_preserves_error() {
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_millis(500),
            reject_mdns_mismatch_session(
                EngineError::Negotiation(
                    "mDNS listener certificate changed after discovery; retry discovery".into(),
                ),
                std::future::pending::<mxcat_local::LocalResult<()>>(),
                Duration::from_millis(40),
            ),
        )
        .await
        .expect("mDNS mismatch close must not hang past cleanup grace");
        let error = result.expect_err("mDNS mismatch must still be reported");
        assert!(
            error
                .to_ipc_error()
                .message
                .contains("certificate changed after discovery")
        );
        assert!(started.elapsed() < Duration::from_millis(400));
    }

    #[tokio::test]
    async fn cancelled_connector_session_close_is_bounded_by_cleanup_grace() {
        let started = tokio::time::Instant::now();
        tokio::time::timeout(
            Duration::from_millis(500),
            close_with_grace(
                std::future::pending::<mxcat_local::LocalResult<()>>(),
                Duration::from_millis(40),
            ),
        )
        .await
        .expect("cancelled connector session close must not hang");
        assert!(started.elapsed() < Duration::from_millis(400));
    }
}
