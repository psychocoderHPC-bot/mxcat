// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Narrow WebRTC adapter boundary.
//!
//! Neutral signaling/configuration types compile without the WebRTC stack.
//! `RtcSession` and `Channel` transport operations require the non-default
//! `webrtc-backend` feature. This crate imports no protocol or core crate types.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::channels::{ConfigError, SessionLimits};
use crate::network::{
    LocalPolicyViolation, LocalRtcPolicy, NetworkPolicy, PolicyError, TurnCredentialProvider,
};
use crate::stats::{CandidateKind, RelayProtocol};

/// Signaling SDP/candidate envelope version understood by this adapter.
pub const SIGNAL_VERSION: u8 = 1;

/// Maximum accepted remote DTLS fingerprint verification timeout (one hour).
///
/// Validation rejects zero and durations above this bound, and also rejects
/// any value that would overflow the monotonic clock when added to `Instant::now()`.
pub const MAX_FINGERPRINT_VERIFY_TIMEOUT: Duration = Duration::from_secs(3_600);

/// Which side of one WebRTC session this endpoint owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionRole {
    /// Client side; always the SDP offerer and stream-channel creator.
    Connector,
    /// Service side; always the SDP answerer and stream-channel acceptor.
    Listener,
}

/// Signaling generation; mismatched generations are dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Generation(pub u64);

impl Generation {
    /// Construct a generation.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Return the raw generation value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// SDP description type accepted by this adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdpType {
    /// Connector offer.
    Offer,
    /// Listener answer.
    Answer,
}

/// DTLS certificate fingerprint bound from authenticated signaling.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DtlsFingerprint {
    /// Hash algorithm; only `sha-256` is accepted.
    pub algorithm: String,
    /// Normalized uppercase colon-separated hexadecimal value.
    pub value: String,
}

impl DtlsFingerprint {
    /// Construct and validate a fingerprint.
    pub fn new(algorithm: impl Into<String>, value: impl Into<String>) -> Result<Self, RtcError> {
        let algorithm = algorithm.into().to_ascii_lowercase();
        if algorithm != "sha-256" {
            return Err(RtcError::InvalidFingerprint(format!(
                "unsupported algorithm {algorithm:?}"
            )));
        }
        let raw = value.into();
        let parts: Vec<&str> = raw.split(':').collect();
        if parts.len() != 32
            || parts
                .iter()
                .any(|part| part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(RtcError::InvalidFingerprint(
                "sha-256 value must contain 32 colon-separated hex bytes".to_owned(),
            ));
        }
        let value = parts
            .iter()
            .map(|part| part.to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(":");
        Ok(Self { algorithm, value })
    }

    /// Extract the single consistent DTLS fingerprint from SDP.
    pub fn parse_sdp(sdp: &str) -> Result<Self, RtcError> {
        let mut parsed: Option<Self> = None;
        for line in sdp.lines() {
            let Some(attribute) = sdp_attribute(line) else {
                continue;
            };
            let Some(rest) = attribute.strip_prefix("fingerprint:") else {
                continue;
            };
            let mut fields = rest.split_whitespace();
            let (Some(algorithm), Some(value), None) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err(RtcError::InvalidFingerprint(
                    "malformed a=fingerprint line".to_owned(),
                ));
            };
            let fingerprint = Self::new(algorithm, value)?;
            if let Some(existing) = &parsed {
                if existing != &fingerprint {
                    return Err(RtcError::InvalidFingerprint(
                        "conflicting DTLS fingerprints in SDP".to_owned(),
                    ));
                }
            } else {
                parsed = Some(fingerprint);
            }
        }
        parsed.ok_or_else(|| RtcError::InvalidFingerprint("SDP has no DTLS fingerprint".to_owned()))
    }

    /// Fingerprint from raw statistics text, assumed SHA-256.
    pub fn from_stat_value(value: &str) -> Result<Self, RtcError> {
        Self::new("sha-256", value)
    }
}

/// Remote SDP envelope exchanged through authenticated signaling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteDescription {
    /// Signaling envelope version.
    pub version: u8,
    /// Session generation.
    pub generation: Generation,
    /// Description type.
    pub sdp_type: SdpType,
    /// Raw SDP text.
    pub sdp: String,
}

/// Local SDP envelope returned for signaling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDescriptionSignal {
    /// Signaling envelope version.
    pub version: u8,
    /// Session generation.
    pub generation: Generation,
    /// Description type.
    pub sdp_type: SdpType,
    /// Sanitized SDP text.
    pub sdp: String,
    /// Local DTLS fingerprint to bind in signaling.
    pub fingerprint: DtlsFingerprint,
}

/// Candidate initialization data exchanged through signaling.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateInit {
    /// Candidate attribute string.
    pub candidate: String,
    /// Media section identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sdp_mid: Option<String>,
    /// Media section index.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "sdpMLineIndex")]
    pub sdp_mline_index: Option<u16>,
    /// ICE username fragment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username_fragment: Option<String>,
    /// ICE server URL for derived candidates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Remote candidate signaling envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCandidate {
    /// Signaling envelope version.
    pub version: u8,
    /// Session generation.
    pub generation: Generation,
    /// Candidate initialization data.
    pub candidate: CandidateInit,
}

/// Outcome of accepting one remote candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateOutcome {
    /// Candidate was passed to the WebRTC stack.
    Applied,
    /// Candidate was buffered until the remote description arrives.
    Queued,
    /// Candidate belonged to a stale generation and was dropped.
    DroppedStaleGeneration,
    /// Candidate violated the configured family/relay policy and was dropped.
    DroppedPolicy,
}

/// Local ICE candidate event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCandidateEvent {
    /// Session generation.
    pub generation: Generation,
    /// Candidate initialization data.
    pub candidate: CandidateInit,
    /// Candidate type.
    pub candidate_type: CandidateKind,
    /// Candidate address, when available.
    pub address: Option<String>,
    /// Candidate port, when available.
    pub port: Option<u16>,
    /// Transport protocol.
    pub protocol: Option<String>,
    /// Relay protocol for relay candidates.
    pub relay_protocol: Option<RelayProtocol>,
    /// ICE server URL that produced the candidate.
    pub url: Option<String>,
}

impl LocalCandidateEvent {
    /// Candidate address (explicit field, falling back to the candidate line).
    pub fn observed_address(&self) -> Option<String> {
        self.address
            .clone()
            .or_else(|| candidate_address(&self.candidate.candidate).map(str::to_owned))
    }

    /// Candidate port (explicit field, falling back to the candidate line).
    pub fn observed_port(&self) -> Option<u16> {
        if self.port.is_some() {
            return self.port;
        }
        let value = self
            .candidate
            .candidate
            .strip_prefix("candidate:")
            .unwrap_or(&self.candidate.candidate);
        let fields: Vec<&str> = value.split_whitespace().collect();
        if fields.len() < 8 || fields[6] != "typ" {
            return None;
        }
        fields[5].parse::<u16>().ok()
    }

    /// Transport protocol label from the explicit field or candidate line.
    pub fn observed_protocol(&self) -> Option<String> {
        if self.protocol.is_some() {
            return self.protocol.clone();
        }
        let value = self
            .candidate
            .candidate
            .strip_prefix("candidate:")
            .unwrap_or(&self.candidate.candidate);
        let fields: Vec<&str> = value.split_whitespace().collect();
        if fields.len() < 8 || fields[6] != "typ" {
            return None;
        }
        (!fields[2].is_empty()).then(|| fields[2].to_ascii_lowercase())
    }
}

/// Signaling events emitted by the adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SignalingEvent {
    /// Local candidate to send to the peer.
    LocalCandidate(LocalCandidateEvent),
    /// A complete local header is ready; no more candidates will be gathered.
    IceGatheringComplete {
        /// Session generation.
        generation: Generation,
    },
    /// ICE gatherer reported an error.
    IceCandidateError {
        /// Session generation.
        generation: Generation,
        /// Numeric STUN/TURN error code.
        error_code: Option<u16>,
        /// Human-readable error text.
        error_text: String,
        /// Server URL involved, if any.
        url: String,
    },
}

/// Peer connection state exposed by the adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RtcConnectionState {
    /// Freshly built peer.
    New,
    /// ICE/DTLS negotiation underway.
    Connecting,
    /// Transport connected and DTLS established.
    Connected,
    /// Transport temporarily disconnected.
    Disconnected,
    /// Terminal failure.
    Failed,
    /// Session closed locally.
    Closed,
}

/// Remote DTLS fingerprint verification state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "message", rename_all = "snake_case")]
pub enum FingerprintState {
    /// Handshake complete but fingerprint comparison not yet finished.
    Pending,
    /// Remote certificate matches the fingerprint bound from signaling.
    Verified,
    /// Verification failed closed.
    Failed(String),
}

/// Adapter errors.
#[derive(Debug, Error)]
pub enum RtcError {
    /// No usable ICE path exists.
    #[error("NO_ICE_PATH: {0}")]
    NoIcePath(String),
    /// The WebRTC backend feature is not linked.
    #[error("WebRTC backend is not linked; enable the webrtc-backend feature")]
    BackendUnavailable,
    /// Network policy validation failed.
    #[error(transparent)]
    Policy(#[from] PolicyError),
    /// Channel/session limit validation failed.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// Adapter configuration is invalid.
    #[error("invalid adapter configuration: {0}")]
    InvalidConfig(String),
    /// Channel operation failed.
    #[error(transparent)]
    Channel(#[from] crate::channels::ChannelError),
    /// Signaling envelope version is unsupported.
    #[error("unsupported signaling version {found}; expected {expected}")]
    UnsupportedVersion { found: u8, expected: u8 },
    /// Signaling generation does not match the live session.
    #[error("stale signaling generation {found:?}; current generation is {expected:?}")]
    StaleGeneration {
        found: Generation,
        expected: Generation,
    },
    /// Peer attempted to renegotiate an established description.
    #[error("unsolicited or duplicate SDP reoffer")]
    UnsolicitedReoffer,
    /// Answer arrived before an offer was created.
    #[error("remote answer arrived before the connector created an offer")]
    OfferNotCreated,
    /// SDP type does not match the endpoint role/state.
    #[error("unexpected SDP type {found:?} for role {role:?}")]
    UnexpectedSdpType { role: SessionRole, found: SdpType },
    /// Invalid SDP text.
    #[error("invalid SDP: {0}")]
    InvalidSdp(String),
    /// SDP contains non-data media sections.
    #[error("SDP is not data-only")]
    NonDataSdp,
    /// Fingerprint is missing or malformed.
    #[error("missing or invalid DTLS fingerprint: {0}")]
    InvalidFingerprint(String),
    /// SDP fingerprint differs from the fingerprint bound by signaling.
    #[error("DTLS fingerprint from signaling does not match the negotiated SDP")]
    FingerprintMismatch,
    /// Remote fingerprint has not been verified yet.
    #[error("remote DTLS fingerprint is not verified yet")]
    FingerprintNotVerified,
    /// Remote fingerprint verification failed.
    #[error("remote DTLS fingerprint verification failed: {0}")]
    FingerprintVerificationFailed(String),
    /// Remote candidate was rejected by the stack.
    #[error("remote candidate is invalid: {0}")]
    InvalidRemoteCandidate(String),
    /// Early candidate buffer bound reached.
    #[error("early remote candidate limit ({limit}) reached")]
    EarlyCandidateLimit { limit: usize },
    /// Stream channels are not admitted yet.
    #[error(
        "stream channels are not admitted until control confirmation and fingerprint verification"
    )]
    StreamsNotAdmitted,
    /// Only the connector may open stream channels.
    #[error("only the connector may create stream channels")]
    ConnectorOnly,
    /// Action is invalid for the endpoint role.
    #[error("role violation: {0}")]
    RoleViolation(&'static str),
    /// Stream ID was zero, malformed or already used.
    #[error("stream ID {0} is invalid or was already used")]
    InvalidStreamId(u64),
    /// Session stream count limit reached.
    #[error("stream limit ({limit}) reached")]
    StreamLimit { limit: usize },
    /// Session application queue budget exhausted.
    #[error("session application queue budget exhausted")]
    QueueBudgetExhausted,
    /// Relay-only selected path is not relayed.
    #[error("relay-only property lost: selected path is not relayed")]
    RelayPropertyLost,
    /// Relay is required but unavailable.
    #[error("relay-only requires an effective TURN relay: {0}")]
    RelayRequired(String),
    /// Refreshed TURN configuration cannot be applied safely to the active stack.
    #[error("TURN configuration refresh cannot be applied to the active WebRTC stack: {0}")]
    TurnRefreshUnsupported(String),
    /// STUN/TURN gathering was requested without the required pre-use disclosure confirmation.
    #[error("STUN/TURN network disclosure confirmation is required before gathering candidates")]
    NetworkDisclosureRequired,
    /// Strict local signaling policy violation.
    #[error("LOCAL_POLICY_VIOLATION: {0}")]
    LocalPolicy(#[from] LocalPolicyViolation),
    /// Strict local enforcement cannot be guaranteed preventively by the backend.
    #[error("LOCAL_POLICY_UNSUPPORTED: {0}")]
    LocalPolicyUnsupported(String),
    /// Transport/session closed.
    #[error("remote transport closed")]
    Closed,
    /// Underlying WebRTC stack error.
    #[error("WebRTC error: {0}")]
    Webrtc(String),
}

/// Adapter configuration shared by connector and listener sessions.
#[derive(Clone)]
pub struct AdapterConfig {
    /// Session generation bound into signaling envelopes.
    pub generation: Generation,
    /// Local ICE/STUN/TURN policy.
    pub policy: NetworkPolicy,
    /// Explicit confirmation of the pre-gathering STUN/TURN disclosure.
    pub network_consent: bool,
    /// Session/channel limits.
    pub limits: SessionLimits,
    /// Matrix TURN credential source, when `--turn matrix` is selected.
    pub turn_provider: Option<Arc<dyn TurnCredentialProvider>>,
    /// Optional explicit UDP bind addresses (tests/LAN overrides).
    pub udp_bind_addrs: Option<Vec<String>>,
    /// Allow loopback host candidates (needed by in-process loopback tests).
    pub allow_loopback_candidate: bool,
    /// Timeout for matching the actual DTLS certificate to signaling.
    pub fingerprint_verify_timeout: Duration,
    /// Optional ICE timeout overrides.
    pub ice_disconnected_timeout: Option<Duration>,
    /// Optional ICE failed timeout override.
    pub ice_failed_timeout: Option<Duration>,
    /// Optional ICE keepalive interval override.
    pub ice_keepalive_interval: Option<Duration>,
}

impl fmt::Debug for AdapterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdapterConfig")
            .field("generation", &self.generation)
            .field("policy", &self.policy)
            .field("network_consent", &self.network_consent)
            .field("limits", &self.limits)
            .field("turn_provider", &self.turn_provider.is_some())
            .field("udp_bind_addrs", &self.udp_bind_addrs)
            .field("allow_loopback_candidate", &self.allow_loopback_candidate)
            .field(
                "fingerprint_verify_timeout",
                &self.fingerprint_verify_timeout,
            )
            .finish_non_exhaustive()
    }
}

impl AdapterConfig {
    /// Default adapter configuration for one generation.
    pub fn new(generation: Generation, policy: NetworkPolicy) -> Self {
        Self {
            generation,
            policy,
            network_consent: false,
            limits: SessionLimits::default(),
            turn_provider: None,
            udp_bind_addrs: None,
            allow_loopback_candidate: false,
            fingerprint_verify_timeout: Duration::from_secs(5),
            ice_disconnected_timeout: None,
            ice_failed_timeout: None,
            ice_keepalive_interval: None,
        }
    }

    /// Configuration suitable for an in-process loopback test using host candidates only.
    pub fn loopback_for_tests(generation: Generation, policy: NetworkPolicy) -> Self {
        Self::new(generation, policy)
            .with_udp_bind_addrs(vec!["127.0.0.1:0".to_owned()])
            .with_allow_loopback_candidate(true)
            .with_ice_timeouts(
                Some(Duration::from_secs(2)),
                Some(Duration::from_secs(4)),
                Some(Duration::from_secs(1)),
            )
    }

    /// Replace session limits.
    pub fn with_limits(mut self, limits: SessionLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Record explicit confirmation of the pre-gathering STUN/TURN disclosure.
    pub fn with_network_consent(mut self, confirmed: bool) -> Self {
        self.network_consent = confirmed;
        self
    }

    /// Set the Matrix TURN credential provider.
    pub fn with_turn_provider(mut self, provider: Arc<dyn TurnCredentialProvider>) -> Self {
        self.turn_provider = Some(provider);
        self
    }

    /// Override UDP bind addresses; production uses the policy IP family.
    pub fn with_udp_bind_addrs(mut self, addresses: Vec<String>) -> Self {
        self.udp_bind_addrs = Some(addresses);
        self
    }

    /// Attach a strict local signaling RTC policy.
    ///
    /// The policy must be host-only with STUN disabled and TURN off; the
    /// selected interface address, allowed subnets, families, loopback test
    /// mode and strict flag travel with [`NetworkPolicy`].
    pub fn with_local_policy(mut self, local: LocalRtcPolicy) -> Result<Self, RtcError> {
        self.policy = self.policy.clone().with_local_policy(local)?;
        Ok(self)
    }

    /// Strict local signaling RTC policy, if configured.
    pub fn local_policy(&self) -> Option<&LocalRtcPolicy> {
        self.policy.local_policy()
    }

    /// Selected local signaling interface IP address, if configured.
    pub fn selected_interface_ip(&self) -> Option<std::net::IpAddr> {
        self.policy.local_policy().map(LocalRtcPolicy::interface_ip)
    }

    /// Selected local signaling interface name, if configured.
    pub fn selected_interface_name(&self) -> Option<&str> {
        self.policy
            .local_policy()
            .and_then(LocalRtcPolicy::interface_name)
    }

    /// Enable loopback host candidates.
    pub fn with_allow_loopback_candidate(mut self, allow: bool) -> Self {
        self.allow_loopback_candidate = allow;
        self
    }

    /// Override fingerprint verification timeout.
    pub fn with_fingerprint_verify_timeout(mut self, timeout: Duration) -> Self {
        self.fingerprint_verify_timeout = timeout;
        self
    }

    /// Override ICE timers (tests use shorter failure timeouts).
    pub fn with_ice_timeouts(
        mut self,
        disconnected: Option<Duration>,
        failed: Option<Duration>,
        keepalive: Option<Duration>,
    ) -> Self {
        self.ice_disconnected_timeout = disconnected;
        self.ice_failed_timeout = failed;
        self.ice_keepalive_interval = keepalive;
        self
    }

    /// Validate limits, pre-gathering disclosure consent, fingerprint timeout and optional bind configuration.
    pub fn validate(&self) -> Result<(), RtcError> {
        if self.policy.contacts_external_ice_services() && !self.network_consent {
            return Err(RtcError::NetworkDisclosureRequired);
        }
        if self.fingerprint_verify_timeout.is_zero() {
            return Err(RtcError::InvalidConfig(
                "fingerprint verification timeout must be positive".to_owned(),
            ));
        }
        if self.fingerprint_verify_timeout > MAX_FINGERPRINT_VERIFY_TIMEOUT {
            return Err(RtcError::InvalidConfig(format!(
                "fingerprint verification timeout {:?} exceeds maximum {:?}",
                self.fingerprint_verify_timeout, MAX_FINGERPRINT_VERIFY_TIMEOUT
            )));
        }
        if Instant::now()
            .checked_add(self.fingerprint_verify_timeout)
            .is_none()
        {
            return Err(RtcError::InvalidConfig(format!(
                "fingerprint verification timeout {:?} overflows the monotonic clock",
                self.fingerprint_verify_timeout
            )));
        }
        self.limits.validate()?;
        for (name, timeout) in [
            ("ice_disconnected_timeout", self.ice_disconnected_timeout),
            ("ice_failed_timeout", self.ice_failed_timeout),
            ("ice_keepalive_interval", self.ice_keepalive_interval),
        ] {
            if let Some(timeout) = timeout
                && std::time::Instant::now().checked_add(timeout).is_none()
            {
                return Err(RtcError::InvalidConfig(format!(
                    "{name} {timeout:?} exceeds the maximum representable instant"
                )));
            }
        }
        if let (Some(disconnected), Some(failed)) =
            (self.ice_disconnected_timeout, self.ice_failed_timeout)
            && disconnected.checked_add(failed).is_none()
        {
            return Err(RtcError::InvalidConfig(
                "ice_disconnected_timeout + ice_failed_timeout overflows Duration".to_owned(),
            ));
        }
        let mut parsed_bind_addrs = Vec::new();
        if let Some(addrs) = &self.udp_bind_addrs {
            if addrs.is_empty() {
                return Err(RtcError::InvalidConfig(
                    "udp_bind_addrs must not be empty".to_owned(),
                ));
            }
            for addr in addrs {
                match addr.parse::<std::net::SocketAddr>() {
                    Ok(socket) => parsed_bind_addrs.push(socket),
                    Err(_) => {
                        return Err(RtcError::InvalidConfig(format!(
                            "invalid UDP bind address {addr:?}"
                        )));
                    }
                }
            }
        }
        if let Some(local) = self.policy.local_policy() {
            if !self.policy.host_candidates_only() {
                return Err(RtcError::Policy(PolicyError::LocalRequiresHostOnly));
            }
            if !local.strict() {
                return Err(RtcError::LocalPolicyUnsupported(
                    "strict local RTC policy requires strict enforcement mode".to_owned(),
                ));
            }
            if local.interface_ip().is_loopback() && !local.is_loopback_test() {
                return Err(RtcError::Policy(
                    PolicyError::LocalLoopbackRequiresTestMode(local.interface_ip()),
                ));
            }
            if !local.is_loopback_test() && self.allow_loopback_candidate {
                return Err(RtcError::Policy(
                    PolicyError::LocalLoopbackCandidateNotAllowed,
                ));
            }
            if local.allowed_local_family() != local.interface_family()
                || local.allowed_remote_family() != local.interface_family()
            {
                return Err(RtcError::LocalPolicyUnsupported(
                    "strict local RTC policy requires local and remote family filters to match the selected interface family".to_owned(),
                ));
            }
            if let Some(addrs) = &self.udp_bind_addrs {
                if addrs.len() != 1 {
                    return Err(RtcError::LocalPolicyUnsupported(
                        "strict local RTC policy requires exactly one selected-interface UDP bind address".to_owned(),
                    ));
                }
                let Some(socket) = parsed_bind_addrs.first() else {
                    return Err(RtcError::LocalPolicyUnsupported(
                        "missing local UDP bind address".to_owned(),
                    ));
                };
                let bind_ip = match socket.ip() {
                    std::net::IpAddr::V6(value) => value
                        .to_ipv4_mapped()
                        .map(std::net::IpAddr::V4)
                        .unwrap_or(std::net::IpAddr::V6(value)),
                    other => other,
                };
                if bind_ip != local.interface_ip() || bind_ip.is_unspecified() {
                    return Err(RtcError::LocalPolicyUnsupported(format!(
                        "local UDP bind {socket} must equal selected interface address {}",
                        local.interface_ip()
                    )));
                }
            }
        }
        Ok(())
    }
}

fn sdp_attribute(line: &str) -> Option<&str> {
    line.trim().strip_prefix("a=").map(str::trim_start)
}

#[cfg(feature = "webrtc-backend")]
fn validate_data_only_sdp(sdp: &str) -> Result<(), RtcError> {
    let mut has_version = false;
    let mut application_sections = 0usize;
    let mut has_ufrag = false;
    let mut has_pwd = false;
    for raw in sdp.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(version) = line.strip_prefix("v=") {
            if version != "0" {
                return Err(RtcError::InvalidSdp(format!(
                    "unsupported SDP version {version:?}"
                )));
            }
            has_version = true;
        } else if let Some(media) = line.strip_prefix("m=") {
            if !media.starts_with("application ") {
                return Err(RtcError::NonDataSdp);
            }
            application_sections += 1;
        } else if let Some(attribute) = sdp_attribute(line) {
            if let Some(value) = attribute.strip_prefix("ice-ufrag:")
                && !value.trim().is_empty()
            {
                has_ufrag = true;
            } else if let Some(value) = attribute.strip_prefix("ice-pwd:")
                && !value.trim().is_empty()
            {
                has_pwd = true;
            }
        }
    }
    if !has_version {
        return Err(RtcError::InvalidSdp("missing v=0 line".to_owned()));
    }
    if application_sections == 0 {
        return Err(RtcError::NonDataSdp);
    }
    if !has_ufrag || !has_pwd {
        return Err(RtcError::InvalidSdp("missing ICE credentials".to_owned()));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct ParsedCandidateLine<'a> {
    address: &'a str,
    protocol: &'a str,
    candidate_type: &'a str,
}

fn parse_candidate_line(candidate: &str) -> Option<ParsedCandidateLine<'_>> {
    let value = candidate.strip_prefix("candidate:").unwrap_or(candidate);
    let fields: Vec<&str> = value.split_whitespace().collect();
    if fields.len() < 8 || fields[6] != "typ" {
        return None;
    }
    Some(ParsedCandidateLine {
        address: fields[4],
        protocol: fields[2],
        candidate_type: fields[7],
    })
}

fn candidate_protocol_is_udp(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("udp")
}

#[cfg(feature = "webrtc-backend")]
fn candidate_kind_from_ice_type(candidate_type: &str) -> CandidateKind {
    match candidate_type.to_ascii_lowercase().as_str() {
        "host" => CandidateKind::Host,
        "srflx" => CandidateKind::ServerReflexive,
        "prflx" => CandidateKind::PeerReflexive,
        "relay" => CandidateKind::Relay,
        _ => CandidateKind::Unknown,
    }
}

#[cfg(feature = "webrtc-backend")]
fn sanitize_sdp(sdp: &str, policy: &NetworkPolicy, local: bool) -> Result<String, RtcError> {
    validate_data_only_sdp(sdp)?;
    let mut out = String::with_capacity(sdp.len());
    for line in sdp.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let Some(attribute) = sdp_attribute(trimmed) else {
            out.push_str(line);
            continue;
        };
        let Some(rest) = attribute.strip_prefix("candidate:") else {
            out.push_str(line);
            continue;
        };
        // Local candidates are emitted as filtered signaling events. Keeping
        // them out of local SDP avoids duplicate candidate registration on the
        // remote peer and lets the stack associate selected-pair ids with the
        // signaled remote candidates.
        if local {
            continue;
        }
        if policy.is_local_only() {
            let Some(parsed) = parse_candidate_line(rest) else {
                return Err(RtcError::LocalPolicy(
                    LocalPolicyViolation::MalformedCandidateLine,
                ));
            };
            let kind = candidate_kind_from_ice_type(parsed.candidate_type);
            policy.check_remote_candidate(kind, Some(parsed.address))?;
            if !candidate_protocol_is_udp(parsed.protocol) {
                return Err(RtcError::LocalPolicy(
                    LocalPolicyViolation::ProtocolNotUdp {
                        side: "remote",
                        protocol: Some(parsed.protocol.to_owned()),
                    },
                ));
            }
            out.push_str(line);
            continue;
        }
        let allowed = match parse_candidate_line(rest) {
            Some(parsed) => policy.allows_address_family(Some(parsed.address)),
            None => policy.ip_family() == crate::network::IpFamily::Any,
        };
        if allowed {
            out.push_str(line);
        }
    }
    Ok(out)
}

fn candidate_address(candidate: &str) -> Option<&str> {
    parse_candidate_line(candidate).map(|parsed| parsed.address)
}

impl FromStr for SessionRole {
    type Err = RtcError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "connector" => Ok(Self::Connector),
            "listener" => Ok(Self::Listener),
            _other => Err(RtcError::RoleViolation("unknown session role")),
        }
    }
}

#[cfg(feature = "webrtc-backend")]
mod backend {
    use std::collections::HashSet;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, Weak};
    use std::time::{Duration, Instant};

    use rtc::ice::mdns::MulticastDnsMode;
    use rtc::ice::network_type::NetworkType;
    use tokio::sync::{Notify, mpsc, watch};
    use tokio_util::sync::CancellationToken;
    use webrtc::data_channel::{DataChannel, RTCDataChannelInit};
    use webrtc::peer_connection::{
        PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
        RTCIceCandidateInit, RTCIceCandidateType, RTCIceGatheringState, RTCIceServer,
        RTCIceTransportPolicy, RTCPeerConnectionIceErrorEvent, RTCPeerConnectionIceEvent,
        RTCPeerConnectionState, RTCSessionDescription, SettingEngineBuilder, StatsSelector,
    };

    use super::{
        AdapterConfig, CandidateInit, CandidateOutcome, DtlsFingerprint, FingerprintState,
        Generation, LocalCandidateEvent, LocalDescriptionSignal, RemoteCandidate,
        RemoteDescription, RtcConnectionState, RtcError, SIGNAL_VERSION, SdpType, SessionRole,
        SignalingEvent, candidate_address, candidate_kind_from_ice_type, candidate_protocol_is_udp,
        parse_candidate_line, sanitize_sdp, validate_data_only_sdp,
    };
    use crate::channels::{
        CONTROL_LABEL, Channel, ChannelKind, MAX_STREAM_ID, parse_channel_label, stream_label,
    };
    use crate::network::{
        IpFamily, LocalPolicyViolation, LocalRtcPolicy, NetworkPolicy, ResolvedIceServers, TurnMode,
    };
    use crate::stats::{
        CandidateKind, PathStats, RelayOnlyViolation, SelectedPairSnapshot,
        path_stats_from_report_with_selected, relay_protocol_from_debug,
        remote_certificate_fingerprint,
    };

    struct BudgetState {
        active_streams: usize,
        queued_bytes: usize,
    }

    struct BudgetLease {
        budget: Arc<Mutex<BudgetState>>,
        bytes: usize,
        active: AtomicBool,
    }

    impl BudgetLease {
        fn reserve(
            budget: &Arc<Mutex<BudgetState>>,
            limits: &crate::channels::SessionLimits,
        ) -> Result<Self, RtcError> {
            let mut state = budget.lock().expect("budget mutex poisoned");
            if state.active_streams >= limits.max_open_streams {
                return Err(RtcError::StreamLimit {
                    limit: limits.max_open_streams,
                });
            }
            let reservation = limits
                .stream_queue_reservation_bytes()
                .ok_or(RtcError::QueueBudgetExhausted)?;
            let next = state
                .queued_bytes
                .checked_add(reservation)
                .ok_or(RtcError::QueueBudgetExhausted)?;
            if next > limits.per_session_queue_bytes {
                return Err(RtcError::QueueBudgetExhausted);
            }
            state.active_streams += 1;
            state.queued_bytes = next;
            Ok(Self {
                budget: Arc::clone(budget),
                bytes: reservation,
                active: AtomicBool::new(true),
            })
        }
    }

    impl Drop for BudgetLease {
        fn drop(&mut self) {
            if self.active.swap(false, Ordering::AcqRel) {
                let mut state = self.budget.lock().expect("budget mutex poisoned");
                state.active_streams = state.active_streams.saturating_sub(1);
                state.queued_bytes = state.queued_bytes.saturating_sub(self.bytes);
            }
        }
    }

    struct OfferCreationGuard {
        inner: Arc<RtcSessionInner>,
        mutating: bool,
        committed: bool,
    }

    impl OfferCreationGuard {
        fn reserve(inner: &Arc<RtcSessionInner>) -> Result<Self, RtcError> {
            if inner.offer_created.load(Ordering::Acquire) {
                return Err(RtcError::UnsolicitedReoffer);
            }
            inner
                .offer_reserved
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| RtcError::UnsolicitedReoffer)?;
            Ok(Self {
                inner: Arc::clone(inner),
                mutating: false,
                committed: false,
            })
        }

        fn enter_mutating(&mut self) {
            self.mutating = true;
        }

        fn commit(mut self) {
            self.committed = true;
            self.inner.offer_created.store(true, Ordering::Release);
        }

        fn abandon(mut self) {
            self.committed = true;
        }
    }

    impl Drop for OfferCreationGuard {
        fn drop(&mut self) {
            if self.committed {
                return;
            }
            // A cancelled future that has not reached stack mutation can be
            // retried. Once local-description application starts, the stack may
            // be partially mutated, so fail closed like a dropped remote
            // description instead of only holding the offer reservation.
            if self.mutating {
                self.inner.fail_closed_offer_creation_drop();
            } else {
                self.inner.offer_reserved.store(false, Ordering::Release);
            }
        }
    }

    struct RemoteDescriptionGuard {
        inner: Arc<RtcSessionInner>,
        expected_fingerprint: DtlsFingerprint,
        mutating: bool,
        committed: bool,
    }

    impl RemoteDescriptionGuard {
        fn reserve(
            inner: &Arc<RtcSessionInner>,
            expected_fingerprint: &DtlsFingerprint,
        ) -> Result<Self, RtcError> {
            inner.begin_remote_description(expected_fingerprint)?;
            Ok(Self {
                inner: Arc::clone(inner),
                expected_fingerprint: expected_fingerprint.clone(),
                mutating: false,
                committed: false,
            })
        }

        fn enter_mutating(&mut self) {
            self.mutating = true;
        }

        fn commit(mut self) {
            self.committed = true;
        }
    }

    impl Drop for RemoteDescriptionGuard {
        fn drop(&mut self) {
            if self.committed {
                return;
            }
            if self.mutating {
                self.inner
                    .fail_closed_remote_description_drop(&self.expected_fingerprint);
            } else {
                self.inner
                    .abort_remote_description(&self.expected_fingerprint);
            }
        }
    }

    const MAX_TRACKED_STREAM_IDS: usize = 4096;

    struct RemoteDescriptionState {
        installed: bool,
        expected_fingerprint: Option<DtlsFingerprint>,
        early_candidates: Vec<CandidateInit>,
    }

    struct StreamBookkeeping {
        used_ids: HashSet<u64>,
        channels: Vec<crate::channels::ChannelWeak>,
    }

    impl StreamBookkeeping {
        fn new() -> Self {
            Self {
                used_ids: HashSet::new(),
                channels: Vec::new(),
            }
        }

        fn prune_dead(&mut self) {
            self.channels.retain(crate::channels::ChannelWeak::is_alive);
        }

        fn track_id(&mut self, id: u64) -> Result<(), RtcError> {
            if self.used_ids.contains(&id) {
                return Err(RtcError::InvalidStreamId(id));
            }
            if self.used_ids.len() >= MAX_TRACKED_STREAM_IDS {
                return Err(RtcError::StreamLimit {
                    limit: MAX_TRACKED_STREAM_IDS,
                });
            }
            self.used_ids.insert(id);
            Ok(())
        }

        fn remove_id(&mut self, id: u64) {
            self.used_ids.remove(&id);
        }
    }

    /// Reserves an outgoing stream identifier until channel registration commits.
    ///
    /// Dropping the guard before [`commit`](Self::commit) releases the identifier
    /// and closes any channel already attached to the reservation, so a
    /// cancelled or failed open does not burn an ID or leak a backend channel.
    struct StreamIdReservation {
        inner: Arc<RtcSessionInner>,
        id: u64,
        committed: bool,
        channel: Option<Channel>,
    }

    impl StreamIdReservation {
        fn reserve(inner: &Arc<RtcSessionInner>, id: u64) -> Result<Self, RtcError> {
            let mut streams = inner
                .streams
                .lock()
                .expect("stream bookkeeping mutex poisoned");
            streams.prune_dead();
            streams.track_id(id)?;
            Ok(Self {
                inner: Arc::clone(inner),
                id,
                committed: false,
                channel: None,
            })
        }

        fn attach_channel(&mut self, channel: &Channel) {
            self.channel = Some(channel.clone());
        }

        async fn close_channel(&mut self) {
            if let Some(channel) = self.channel.take() {
                let _ = channel.close().await;
            }
        }

        fn commit(mut self) {
            self.committed = true;
            self.channel = None;
        }
    }

    impl Drop for StreamIdReservation {
        fn drop(&mut self) {
            if self.committed {
                return;
            }
            self.inner
                .streams
                .lock()
                .expect("stream bookkeeping mutex poisoned")
                .remove_id(self.id);
            if let Some(channel) = self.channel.take()
                && let Ok(handle) = tokio::runtime::Handle::try_current()
            {
                handle.spawn(async move {
                    let _ = channel.close().await;
                });
            }
        }
    }

    #[cfg(test)]
    struct StreamCreatePause {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    #[cfg(test)]
    async fn pause_at_slot(slot: &Mutex<Option<Arc<StreamCreatePause>>>) {
        let pause = slot.lock().expect("test pause mutex poisoned").clone();
        if let Some(pause) = pause {
            pause.entered.notify_one();
            pause.release.notified().await;
        }
    }

    #[cfg(test)]
    struct ShutdownPause {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    #[cfg(test)]
    struct TestGate {
        reached: tokio::sync::Barrier,
        release: tokio::sync::Barrier,
    }

    #[cfg(test)]
    impl TestGate {
        fn new() -> Self {
            Self {
                reached: tokio::sync::Barrier::new(2),
                release: tokio::sync::Barrier::new(2),
            }
        }

        async fn pass(&self) {
            self.reached.wait().await;
            self.release.wait().await;
        }
    }

    struct GatheringTracker {
        relay_candidates: usize,
        allowed_candidates: usize,
        gathering_completed: bool,
        complete_signaled: bool,
    }

    impl GatheringTracker {
        fn new() -> Self {
            Self {
                relay_candidates: 0,
                allowed_candidates: 0,
                gathering_completed: false,
                complete_signaled: false,
            }
        }

        fn begin(&mut self) {
            self.relay_candidates = 0;
            self.allowed_candidates = 0;
            self.gathering_completed = false;
            self.complete_signaled = false;
        }
    }

    struct RtcSessionInner {
        role: SessionRole,
        generation: Generation,
        policy: NetworkPolicy,
        limits: crate::channels::SessionLimits,
        turn_provider: Option<Arc<dyn crate::network::TurnCredentialProvider>>,
        fingerprint_verify_timeout: Duration,
        cancel: CancellationToken,
        closed: AtomicBool,
        shutdown_started: AtomicBool,
        shutdown_done: watch::Sender<bool>,
        #[cfg(test)]
        shutdown_test_gate: Mutex<Option<Arc<TestGate>>>,
        #[cfg(test)]
        candidate_pre_lock_gate: Mutex<Option<Arc<TestGate>>>,
        pc: Mutex<Option<Arc<dyn PeerConnection>>>,
        state_guard: Mutex<()>,
        state_tx: watch::Sender<RtcConnectionState>,
        fingerprint_tx: watch::Sender<FingerprintState>,
        verification_started: AtomicBool,
        offer_reserved: AtomicBool,
        offer_created: AtomicBool,
        streams_admitted: AtomicBool,
        signaling_tx: mpsc::Sender<SignalingEvent>,
        signaling_rx: tokio::sync::Mutex<mpsc::Receiver<SignalingEvent>>,
        incoming_stream_tx: mpsc::Sender<Channel>,
        incoming_stream_rx: tokio::sync::Mutex<mpsc::Receiver<Channel>>,
        control: Mutex<Option<Channel>>,
        control_notify: Notify,
        streams: Mutex<StreamBookkeeping>,
        budget: Arc<Mutex<BudgetState>>,
        remote: Mutex<RemoteDescriptionState>,
        gathering: Mutex<GatheringTracker>,
        local_policy_error: Mutex<Option<LocalPolicyViolation>>,
        local_path_validated: AtomicBool,
        local_monitor_started: AtomicBool,
        #[cfg(test)]
        fingerprint_verify_timeout_for_test: Mutex<Option<Duration>>,
        #[cfg(test)]
        stream_create_pause: Mutex<Option<Arc<StreamCreatePause>>>,
        #[cfg(test)]
        create_offer_pause: Mutex<Option<Arc<StreamCreatePause>>>,
        #[cfg(test)]
        accept_remote_description_pause: Mutex<Option<Arc<StreamCreatePause>>>,
        #[cfg(test)]
        shutdown_pause: Mutex<Option<Arc<ShutdownPause>>>,
    }

    impl RtcSessionInner {
        fn pc(&self) -> Result<Arc<dyn PeerConnection>, RtcError> {
            self.pc
                .lock()
                .expect("peer connection mutex poisoned")
                .clone()
                .ok_or(RtcError::Closed)
        }

        fn is_shutting_down(&self) -> bool {
            self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled()
        }

        fn state(&self) -> RtcConnectionState {
            *self.state_tx.borrow()
        }

        fn fingerprint_state(&self) -> FingerprintState {
            self.fingerprint_tx.borrow().clone()
        }

        fn active_stream_count(&self) -> usize {
            self.budget
                .lock()
                .expect("budget mutex poisoned")
                .active_streams
        }

        fn reserved_stream_bytes(&self) -> usize {
            self.budget
                .lock()
                .expect("budget mutex poisoned")
                .queued_bytes
        }

        fn local_policy(&self) -> Option<&LocalRtcPolicy> {
            self.policy.local_policy()
        }

        #[cfg(test)]
        fn set_fingerprint_verify_timeout_for_test(&self, timeout: Duration) {
            *self
                .fingerprint_verify_timeout_for_test
                .lock()
                .expect("fingerprint timeout override mutex poisoned") = Some(timeout);
        }

        #[cfg(test)]
        async fn pause_stream_creation_if_requested(&self) {
            pause_at_slot(&self.stream_create_pause).await;
        }

        #[cfg(test)]
        async fn pause_create_offer_if_requested(&self) {
            pause_at_slot(&self.create_offer_pause).await;
        }

        #[cfg(test)]
        async fn pause_accept_remote_description_if_requested(&self) {
            pause_at_slot(&self.accept_remote_description_pause).await;
        }

        fn terminal_error(&self) -> Option<RtcError> {
            if self.closed.load(Ordering::Acquire) {
                return Some(self.local_policy_or(RtcError::Closed));
            }
            self.local_policy_error().map(RtcError::LocalPolicy)
        }

        fn ensure_active(&self) -> Result<(), RtcError> {
            match self.terminal_error() {
                Some(err) => Err(err),
                None => Ok(()),
            }
        }

        #[cfg(test)]
        async fn pause_shutdown_if_requested(&self) {
            let pause = self
                .shutdown_pause
                .lock()
                .expect("shutdown pause mutex poisoned")
                .clone();
            if let Some(pause) = pause {
                pause.entered.notify_one();
                pause.release.notified().await;
            }
        }

        fn record_local_violation(&self, violation: LocalPolicyViolation) {
            let _state_guard = self.state_guard.lock().expect("state mutex poisoned");
            let state = *self.state_tx.borrow();
            if self.closed.load(Ordering::Acquire) || state == RtcConnectionState::Closed {
                return;
            }
            tracing::error!(
                role = ?self.role,
                generation = self.generation.get(),
                violation = %violation,
                "strict local RTC policy violation"
            );
            let mut slot = self
                .local_policy_error
                .lock()
                .expect("local policy mutex poisoned");
            if slot.is_none() {
                *slot = Some(violation);
            }
            // Strict local violations are terminal. Publish Failed before the
            // violation becomes observable so waiters that surface the typed
            // policy error also observe the terminal connection state.
            if !matches!(
                state,
                RtcConnectionState::Failed | RtcConnectionState::Closed
            ) {
                self.state_tx.send_replace(RtcConnectionState::Failed);
            }
        }

        fn local_policy_error(&self) -> Option<LocalPolicyViolation> {
            self.local_policy_error
                .lock()
                .expect("local policy mutex poisoned")
                .clone()
        }

        fn local_policy_or(&self, fallback: RtcError) -> RtcError {
            match self.local_policy_error() {
                Some(violation) => RtcError::LocalPolicy(violation),
                None => fallback,
            }
        }

        fn begin_remote_description(
            &self,
            expected_fingerprint: &DtlsFingerprint,
        ) -> Result<(), RtcError> {
            let mut remote_state = self
                .remote
                .lock()
                .expect("remote description mutex poisoned");
            // Shutdown sets `closed` before releasing the in-progress
            // reservation on failure. Recheck under the remote mutex so an
            // accept that passed the early closed check cannot install a new
            // reservation after the session already turned terminal.
            if self.closed.load(Ordering::Acquire) {
                return Err(self.local_policy_or(RtcError::Closed));
            }
            if let Some(violation) = self.local_policy_error() {
                return Err(RtcError::LocalPolicy(violation));
            }
            if remote_state.installed || remote_state.expected_fingerprint.is_some() {
                return Err(RtcError::UnsolicitedReoffer);
            }
            // Install the expected fingerprint before the stack can observe the
            // remote description and start DTLS verification.
            remote_state.expected_fingerprint = Some(expected_fingerprint.clone());
            Ok(())
        }

        fn abort_remote_description(&self, expected_fingerprint: &DtlsFingerprint) {
            let mut remote_state = self
                .remote
                .lock()
                .expect("remote description mutex poisoned");
            if remote_state.expected_fingerprint.as_ref() == Some(expected_fingerprint) {
                remote_state.expected_fingerprint = None;
                remote_state.installed = false;
            }
        }

        fn finish_remote_description(&self) -> Vec<CandidateInit> {
            let mut remote_state = self
                .remote
                .lock()
                .expect("remote description mutex poisoned");
            remote_state.installed = true;
            std::mem::take(&mut remote_state.early_candidates)
        }

        async fn local_selected_violation(
            self: &Arc<Self>,
        ) -> Result<Option<LocalPolicyViolation>, RtcError> {
            if self.local_policy().is_none() {
                return Ok(None);
            }
            let pc = self.pc()?;
            let Some(selected) = transport_selected_pair(&pc, &self.policy).await else {
                return Ok(Some(LocalPolicyViolation::MissingSelectedPair));
            };
            match self.policy.validate_selected_pair(
                selected.local_candidate_type,
                selected.local_address.as_deref(),
                selected.local_protocol.as_deref(),
                selected.remote_candidate_type,
                selected.remote_address.as_deref(),
                selected.remote_protocol.as_deref(),
            ) {
                Ok(()) => Ok(None),
                Err(violation) => Ok(Some(violation)),
            }
        }

        async fn enforce_local_path(self: &Arc<Self>) -> Result<(), RtcError> {
            if self.local_policy().is_none() {
                return Ok(());
            }
            match self.local_selected_violation().await {
                Ok(None) => {
                    self.local_path_validated.store(true, Ordering::Release);
                    self.start_local_monitor();
                    Ok(())
                }
                Ok(Some(violation)) => {
                    if self.closed.load(Ordering::Acquire) {
                        return Err(self.local_policy_or(RtcError::Closed));
                    }
                    self.record_local_violation(violation);
                    let Some(violation) = self.local_policy_error() else {
                        return Err(self.local_policy_or(RtcError::Closed));
                    };
                    if self.closed.load(Ordering::Acquire) {
                        return Err(self.local_policy_or(RtcError::Closed));
                    }
                    let _ = self.shutdown_with_state(RtcConnectionState::Failed).await;
                    Err(RtcError::LocalPolicy(violation))
                }
                Err(err) => Err(self.local_policy_or(err)),
            }
        }

        async fn enforce_selected_path_stats(
            self: &Arc<Self>,
            stats: PathStats,
        ) -> Result<PathStats, RtcError> {
            if self.local_policy().is_some() {
                if let Some(violation) = self.local_selected_violation().await? {
                    self.record_local_violation(violation.clone());
                    let _ = self.shutdown_with_state(RtcConnectionState::Failed).await;
                    return Err(RtcError::LocalPolicy(violation));
                }
                if !stats.verified || stats.path != crate::stats::PathKind::Direct {
                    let violation = LocalPolicyViolation::UnverifiedSelectedPair;
                    self.record_local_violation(violation.clone());
                    let _ = self.shutdown_with_state(RtcConnectionState::Failed).await;
                    return Err(RtcError::LocalPolicy(violation));
                }
            }
            if self.policy.relay_only()
                && let Err(violation) = stats.enforce_relay_only()
            {
                let _ = self.shutdown_with_state(RtcConnectionState::Failed).await;
                return Err(match violation {
                    RelayOnlyViolation::Unverified => RtcError::NoIcePath(
                        "relay-only requires a verified selected relayed candidate pair".to_owned(),
                    ),
                    RelayOnlyViolation::NotRelayed => RtcError::RelayPropertyLost,
                });
            }
            Ok(stats)
        }

        /// Validate that a newly opened listener stream channel may be admitted.
        ///
        /// Rejects terminal shutdown, recorded local-policy failure, missing
        /// admission/fingerprint verification, and revalidates the selected
        /// local path before accepting another stream.
        async fn validate_incoming_stream_admission(self: &Arc<Self>) -> Result<(), RtcError> {
            if self.closed.load(Ordering::Acquire) {
                return Err(self.local_policy_or(RtcError::Closed));
            }
            if let Some(violation) = self.local_policy_error() {
                return Err(RtcError::LocalPolicy(violation));
            }
            if !self.streams_admitted.load(Ordering::Acquire) {
                return Err(RtcError::StreamsNotAdmitted);
            }
            match self.fingerprint_state() {
                FingerprintState::Verified => {}
                FingerprintState::Failed(message) => {
                    return Err(RtcError::FingerprintVerificationFailed(message));
                }
                FingerprintState::Pending => return Err(RtcError::FingerprintNotVerified),
            }
            if self.local_policy().is_some() {
                self.enforce_local_path().await?;
            }
            if self.closed.load(Ordering::Acquire) {
                return Err(self.local_policy_or(RtcError::Closed));
            }
            if let Some(violation) = self.local_policy_error() {
                return Err(RtcError::LocalPolicy(violation));
            }
            Ok(())
        }

        fn start_local_monitor(self: &Arc<Self>) {
            if self.local_policy().is_none()
                || self.local_monitor_started.swap(true, Ordering::AcqRel)
            {
                return;
            }
            // The monitor holds only a weak reference so dropping the last
            // RtcSession handle releases the session and its peer connection;
            // RtcSessionInner::drop cancels the token to stop this task.
            let weak = Arc::downgrade(self);
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(50));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => return,
                        _ = interval.tick() => {}
                    }
                    let Some(inner) = weak.upgrade() else {
                        return;
                    };
                    if inner.closed.load(Ordering::Acquire) {
                        return;
                    }
                    match inner.local_selected_violation().await {
                        Ok(None) => {}
                        Ok(Some(violation)) => {
                            inner.record_local_violation(violation);
                            let _ = inner.shutdown_with_state(RtcConnectionState::Failed).await;
                            return;
                        }
                        Err(RtcError::Closed) => return,
                        Err(err) => {
                            tracing::debug!("strict local RTC policy monitor ended: {err}");
                            return;
                        }
                    }
                }
            });
        }

        fn fail_closed(self: &Arc<Self>, reason: &'static str) {
            if self.closed.load(Ordering::Acquire)
                || *self.state_tx.borrow() == RtcConnectionState::Closed
            {
                return;
            }
            tracing::error!("{reason}");
            let inner = Arc::clone(self);
            tokio::spawn(async move {
                let _ = inner.shutdown_with_state(RtcConnectionState::Failed).await;
            });
        }

        fn take_shutdown_resources(
            &self,
        ) -> (
            Option<Channel>,
            Vec<crate::channels::ChannelWeak>,
            Option<Arc<dyn PeerConnection>>,
        ) {
            let control = self.control.lock().expect("control mutex poisoned").take();
            let channels = {
                let mut streams = self
                    .streams
                    .lock()
                    .expect("stream bookkeeping mutex poisoned");
                std::mem::take(&mut streams.channels)
            };
            let pc = self
                .pc
                .lock()
                .expect("peer connection mutex poisoned")
                .take();
            (control, channels, pc)
        }

        async fn finish_shutdown(self: &Arc<Self>, state: RtcConnectionState) {
            // The single shutdown owner claims every resource before any await
            // and runs in its own task, so cancelling a shutdown caller cannot
            // orphan taken channels or the peer connection.
            let (control, channels, pc) = self.take_shutdown_resources();
            #[cfg(test)]
            self.pause_shutdown_if_requested().await;
            #[cfg(test)]
            {
                let gate = self
                    .shutdown_test_gate
                    .lock()
                    .expect("shutdown test gate mutex poisoned")
                    .clone();
                if let Some(gate) = gate {
                    gate.pass().await;
                }
            }
            if let Some(channel) = control {
                let _ = channel.close().await;
            }
            for channel in channels {
                channel.close_if_present().await;
            }
            if let Some(pc) = pc {
                let _ = pc.close().await;
            }
            self.remote
                .lock()
                .expect("remote description mutex poisoned")
                .early_candidates
                .clear();
            {
                let _state_guard = self.state_guard.lock().expect("state mutex poisoned");
                // Concurrent shutdown callers (peer close, peer loss, local
                // policy failure, explicit close) must preserve the first
                // terminal state instead of overwriting Failed with Closed or
                // vice versa. Publish the terminal state before cancellation so
                // every cancel-woken waiter observes the terminal connection
                // state.
                if !matches!(
                    *self.state_tx.borrow(),
                    RtcConnectionState::Failed | RtcConnectionState::Closed
                ) {
                    self.state_tx.send_replace(state);
                }
            }
            self.cancel.cancel();
        }

        async fn shutdown_with_state(
            self: &Arc<Self>,
            state: RtcConnectionState,
        ) -> Result<(), RtcError> {
            self.closed.store(true, Ordering::Release);
            let mut done = self.shutdown_done.subscribe();
            if self
                .shutdown_started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let inner = Arc::clone(self);
                tokio::spawn(async move {
                    inner.finish_shutdown(state).await;
                    inner.shutdown_done.send_replace(true);
                });
            }
            let _ = done.wait_for(|done| *done).await;
            Ok(())
        }

        fn start_verification(self: &Arc<Self>) {
            if self.verification_started.swap(true, Ordering::AcqRel) {
                return;
            }
            // Verification holds only a weak reference and upgrades per poll
            // iteration so dropping the last RtcSession handle releases the
            // session and its peer connection instead of pinning them until
            // the fingerprint timeout expires.
            let weak = Arc::downgrade(self);
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                let _ = Self::verify_fingerprint_impl(weak, cancel).await;
            });
        }

        async fn verify_fingerprint_impl(
            weak: Weak<Self>,
            cancel: CancellationToken,
        ) -> Result<(), RtcError> {
            let (expected, pc, deadline) = {
                let Some(inner) = weak.upgrade() else {
                    return Err(RtcError::Closed);
                };
                let expected = inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned")
                    .expected_fingerprint
                    .clone();
                let Some(expected) = expected else {
                    let message = "no expected remote DTLS fingerprint installed".to_owned();
                    inner
                        .fingerprint_tx
                        .send_replace(FingerprintState::Failed(message.clone()));
                    let _ = inner.shutdown_with_state(RtcConnectionState::Failed).await;
                    return Err(RtcError::FingerprintVerificationFailed(message));
                };
                let pc = match inner.pc() {
                    Ok(pc) => pc,
                    Err(err) => return Err(err),
                };
                if inner.local_policy().is_some()
                    && let Err(err) = inner.enforce_local_path().await
                {
                    inner
                        .fingerprint_tx
                        .send_replace(FingerprintState::Failed(err.to_string()));
                    return Err(err);
                }
                let timeout = {
                    #[cfg(test)]
                    {
                        inner
                            .fingerprint_verify_timeout_for_test
                            .lock()
                            .expect("fingerprint timeout override mutex poisoned")
                            .unwrap_or(inner.fingerprint_verify_timeout)
                    }
                    #[cfg(not(test))]
                    {
                        inner.fingerprint_verify_timeout
                    }
                };
                let Some(deadline) = Instant::now().checked_add(timeout) else {
                    let message =
                        "remote DTLS fingerprint verification timeout overflows the monotonic clock"
                            .to_owned();
                    inner
                        .fingerprint_tx
                        .send_replace(FingerprintState::Failed(message.clone()));
                    let _ = inner.shutdown_with_state(RtcConnectionState::Failed).await;
                    return Err(RtcError::FingerprintVerificationFailed(message));
                };
                (expected, pc, deadline)
            };
            loop {
                let Some(inner) = weak.upgrade() else {
                    return Err(RtcError::Closed);
                };
                if inner.closed.load(Ordering::Acquire) {
                    return Err(RtcError::Closed);
                }
                drop(inner);
                let report = tokio::select! {
                    _ = cancel.cancelled() => return Err(RtcError::Closed),
                    report = pc.get_stats(Instant::now(), StatsSelector::None) => report,
                };
                let Some(inner) = weak.upgrade() else {
                    return Err(RtcError::Closed);
                };
                if inner.closed.load(Ordering::Acquire) {
                    return Err(RtcError::Closed);
                }
                if let Some(raw) = remote_certificate_fingerprint(&report) {
                    let actual = match DtlsFingerprint::from_stat_value(&raw) {
                        Ok(actual) => actual,
                        Err(err) => {
                            let message = err.to_string();
                            inner
                                .fingerprint_tx
                                .send_replace(FingerprintState::Failed(message.clone()));
                            let _ = inner.shutdown_with_state(RtcConnectionState::Failed).await;
                            return Err(RtcError::FingerprintVerificationFailed(message));
                        }
                    };
                    if actual == expected {
                        if inner.local_policy().is_some()
                            && let Err(err) = inner.enforce_local_path().await
                        {
                            inner
                                .fingerprint_tx
                                .send_replace(FingerprintState::Failed(err.to_string()));
                            return Err(err);
                        }
                        tracing::debug!(
                            role = ?inner.role,
                            generation = inner.generation.get(),
                            "remote DTLS fingerprint verified"
                        );
                        inner
                            .fingerprint_tx
                            .send_replace(FingerprintState::Verified);
                        return Ok(());
                    }
                    tracing::debug!(
                        role = ?inner.role,
                        generation = inner.generation.get(),
                        "remote DTLS fingerprint mismatch"
                    );
                    let message = "negotiated remote DTLS fingerprint mismatch".to_owned();
                    inner
                        .fingerprint_tx
                        .send_replace(FingerprintState::Failed(message.clone()));
                    let _ = inner.shutdown_with_state(RtcConnectionState::Failed).await;
                    return Err(RtcError::FingerprintMismatch);
                }
                if Instant::now() >= deadline {
                    tracing::debug!(
                        role = ?inner.role,
                        generation = inner.generation.get(),
                        "remote DTLS fingerprint verification timed out"
                    );
                    let message = "remote DTLS certificate fingerprint unavailable".to_owned();
                    inner
                        .fingerprint_tx
                        .send_replace(FingerprintState::Failed(message.clone()));
                    let _ = inner.shutdown_with_state(RtcConnectionState::Failed).await;
                    return Err(RtcError::FingerprintVerificationFailed(message));
                }
                drop(inner);
                tokio::select! {
                    _ = cancel.cancelled() => return Err(RtcError::Closed),
                    _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
            }
        }

        fn handle_connection_state(self: &Arc<Self>, state: RTCPeerConnectionState) {
            let mapped = map_connection_state(state);
            // Shutdown owns the terminal state; a late peer-connection Closed
            // callback from pc.close() must not overwrite Failed. The guard
            // and terminal check also stop a callback racing shutdown from
            // resurrecting a non-terminal state after a local policy failure.
            {
                let _state_guard = self.state_guard.lock().expect("state mutex poisoned");
                if self.closed.load(Ordering::Acquire)
                    || matches!(
                        *self.state_tx.borrow(),
                        RtcConnectionState::Failed | RtcConnectionState::Closed
                    )
                {
                    tracing::debug!(
                        role = ?self.role,
                        generation = self.generation.get(),
                        state = ?mapped,
                        "ignoring peer connection state change after shutdown"
                    );
                    return;
                }
                tracing::debug!(
                    role = ?self.role,
                    generation = self.generation.get(),
                    state = ?mapped,
                    "peer connection state changed"
                );
                self.state_tx.send_replace(mapped);
            }
            match mapped {
                RtcConnectionState::Connected => self.start_verification(),
                RtcConnectionState::Failed => {
                    let inner = Arc::clone(self);
                    tokio::spawn(async move {
                        let _ = inner.shutdown_with_state(RtcConnectionState::Failed).await;
                    });
                }
                RtcConnectionState::Closed => {
                    let inner = Arc::clone(self);
                    tokio::spawn(async move {
                        let _ = inner.shutdown_with_state(RtcConnectionState::Closed).await;
                    });
                }
                _ => {}
            }
        }

        fn emit_signaling(self: &Arc<Self>, event: SignalingEvent) {
            if let Err(err) = self.signaling_tx.try_send(event) {
                tracing::error!("signaling event queue failure: {err}");
                self.fail_closed("signaling queue exhausted; failing closed");
            }
        }

        fn begin_gathering_cycle(&self) {
            let mut gathering = self.gathering.lock().expect("gathering mutex poisoned");
            gathering.begin();
        }

        fn handle_gathering_state(self: &Arc<Self>, state: RTCIceGatheringState) {
            if self.closed.load(Ordering::Acquire) || self.local_policy_error().is_some() {
                return;
            }
            let (relay_candidates, allowed_candidates) = {
                let mut gathering = self.gathering.lock().expect("gathering mutex poisoned");
                match state {
                    RTCIceGatheringState::New | RTCIceGatheringState::Gathering => {
                        gathering.begin();
                        tracing::debug!(
                            role = ?self.role,
                            generation = self.generation.get(),
                            state = ?state,
                            "ICE gathering restarted; per-gathering counters reset"
                        );
                        return;
                    }
                    RTCIceGatheringState::Complete => {}
                    _ => return,
                }
                gathering.gathering_completed = true;
                (gathering.relay_candidates, gathering.allowed_candidates)
            };
            tracing::debug!(
                role = ?self.role,
                generation = self.generation.get(),
                state = ?state,
                local_relay_candidates = relay_candidates,
                local_allowed_candidates = allowed_candidates,
                "ICE gathering state changed"
            );
            if self.policy.relay_only() && relay_candidates == 0 {
                self.fail_closed(
                    "relay-only gathering completed without a relay candidate; failing closed",
                );
                return;
            }
            if self.local_policy().is_some() && allowed_candidates == 0 {
                self.record_local_violation(LocalPolicyViolation::NoAllowedLocalCandidate);
                self.fail_closed(
                    "strict local policy gathered no allowed local host candidate; failing closed",
                );
                return;
            }
            let first_complete = {
                let mut gathering = self.gathering.lock().expect("gathering mutex poisoned");
                if gathering.complete_signaled {
                    false
                } else {
                    gathering.complete_signaled = true;
                    true
                }
            };
            if first_complete {
                self.emit_signaling(SignalingEvent::IceGatheringComplete {
                    generation: self.generation,
                });
            }
        }

        fn handle_local_candidate(self: &Arc<Self>, event: RTCPeerConnectionIceEvent) {
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            let candidate = &event.candidate;
            let kind = map_candidate_kind(candidate.typ);
            let is_relay = kind.is_relay();
            if let Some(local_policy) = self.local_policy() {
                if let Err(violation) =
                    local_policy.check_local_candidate(kind, Some(&candidate.address))
                {
                    self.record_local_violation(violation);
                    self.fail_closed(
                        "strict local policy rejected a local ICE candidate; failing closed",
                    );
                    return;
                }
                let protocol = candidate.protocol.to_string();
                if !candidate_protocol_is_udp(&protocol) {
                    self.record_local_violation(LocalPolicyViolation::ProtocolNotUdp {
                        side: "local",
                        protocol: Some(protocol),
                    });
                    self.fail_closed(
                        "strict local policy rejected a non-UDP local ICE candidate; failing closed",
                    );
                    return;
                }
            } else if !self
                .policy
                .allows_local_candidate(is_relay, Some(&candidate.address))
            {
                tracing::debug!("dropping local ICE candidate rejected by local policy");
                return;
            }
            let relay_candidates = {
                let mut gathering = self.gathering.lock().expect("gathering mutex poisoned");
                gathering.allowed_candidates += 1;
                if is_relay {
                    gathering.relay_candidates += 1;
                }
                gathering.relay_candidates
            };
            tracing::debug!(
                role = ?self.role,
                generation = self.generation.get(),
                candidate_type = ?kind,
                relay_candidates,
                "local ICE candidate gathered"
            );
            let json = match candidate.to_json() {
                Ok(json) => json,
                Err(err) => {
                    tracing::warn!("could not serialize local candidate: {err}");
                    return;
                }
            };
            let url = if event.url.is_empty() {
                candidate.url.clone()
            } else {
                Some(event.url.clone())
            };
            let local = LocalCandidateEvent {
                generation: self.generation,
                candidate: CandidateInit {
                    candidate: json.candidate,
                    sdp_mid: json.sdp_mid,
                    sdp_mline_index: json.sdp_mline_index,
                    username_fragment: json.username_fragment,
                    url: json.url.or_else(|| url.clone()),
                },
                candidate_type: kind,
                address: Some(candidate.address.clone()),
                port: Some(candidate.port),
                protocol: Some(candidate.protocol.to_string()),
                relay_protocol: relay_protocol_from_debug(
                    &format!("{:?}", candidate.relay_protocol),
                    url.as_deref(),
                ),
                url,
            };
            self.emit_signaling(SignalingEvent::LocalCandidate(local));
        }

        fn handle_candidate_error(self: &Arc<Self>, event: RTCPeerConnectionIceErrorEvent) {
            if self.closed.load(Ordering::Acquire) || self.local_policy_error().is_some() {
                return;
            }
            self.emit_signaling(SignalingEvent::IceCandidateError {
                generation: self.generation,
                error_code: Some(event.error_code),
                error_text: event.error_text,
                url: event.url,
            });
            let relay_lost_after_complete = {
                let gathering = self.gathering.lock().expect("gathering mutex poisoned");
                gathering.gathering_completed && gathering.relay_candidates == 0
            };
            if self.policy.relay_only() && relay_lost_after_complete {
                self.fail_closed("relay-only lost its relay candidate; failing closed");
            }
        }

        async fn register_control(&self, dc: Arc<dyn DataChannel>) -> Result<(), RtcError> {
            let channel = Channel::from_webrtc(
                ChannelKind::Control,
                dc,
                self.limits.control_channel_config(),
            )?;
            let outcome = {
                let mut slot = self.control.lock().expect("control mutex poisoned");
                if self.closed.load(Ordering::Acquire) || self.local_policy_error().is_some() {
                    Err(self.local_policy_or(RtcError::Closed))
                } else if slot.is_some() {
                    Ok(false)
                } else {
                    *slot = Some(channel.clone());
                    Ok(true)
                }
            };
            match outcome {
                Ok(true) => {
                    self.control_notify.notify_waiters();
                    Ok(())
                }
                Ok(false) => {
                    let _ = channel.close().await;
                    Ok(())
                }
                Err(err) => {
                    let _ = channel.close().await;
                    Err(err)
                }
            }
        }

        async fn handle_incoming_data_channel(self: &Arc<Self>, dc: Arc<dyn DataChannel>) {
            let label = match dc.label().await {
                Ok(label) => label,
                Err(err) => {
                    tracing::warn!("rejecting incoming channel without a readable label: {err}");
                    let _ = dc.close().await;
                    return;
                }
            };
            let Some(kind) = parse_channel_label(&label) else {
                tracing::warn!(%label, "rejecting data channel with unrecognized label");
                let _ = dc.close().await;
                return;
            };
            let ordered = match dc.ordered().await {
                Ok(ordered) => ordered,
                Err(err) => {
                    tracing::warn!(
                        %label,
                        "rejecting incoming channel without readable ordering: {err}"
                    );
                    let _ = dc.close().await;
                    return;
                }
            };
            let max_retransmits = match dc.max_retransmits().await {
                Ok(max_retransmits) => max_retransmits,
                Err(err) => {
                    tracing::warn!(
                        %label,
                        "rejecting incoming channel without readable retransmit limit: {err}"
                    );
                    let _ = dc.close().await;
                    return;
                }
            };
            let max_packet_life_time = match dc.max_packet_life_time().await {
                Ok(max_packet_life_time) => max_packet_life_time,
                Err(err) => {
                    tracing::warn!(
                        %label,
                        "rejecting incoming channel without readable packet lifetime: {err}"
                    );
                    let _ = dc.close().await;
                    return;
                }
            };
            if !ordered || max_retransmits.is_some() || max_packet_life_time.is_some() {
                tracing::warn!(
                    %label,
                    ordered,
                    ?max_retransmits,
                    ?max_packet_life_time,
                    "rejecting incoming channel that is not ordered and reliable"
                );
                let _ = dc.close().await;
                return;
            }
            if self.role != SessionRole::Listener {
                tracing::warn!("connector rejects remotely created data channels");
                let _ = dc.close().await;
                return;
            }
            match kind {
                ChannelKind::Control => {
                    if self.closed.load(Ordering::Acquire) || self.local_policy_error().is_some() {
                        let _ = dc.close().await;
                        return;
                    }
                    if let Err(err) = self.register_control(dc).await {
                        tracing::warn!("failed to register control channel: {err}");
                    }
                }
                ChannelKind::Stream { id } => {
                    if let Err(err) = self.validate_incoming_stream_admission().await {
                        tracing::warn!(%err, "rejecting stream channel: admission state invalid");
                        let _ = dc.close().await;
                        return;
                    }
                    if let Err(err) = {
                        let mut streams = self
                            .streams
                            .lock()
                            .expect("stream bookkeeping mutex poisoned");
                        streams.prune_dead();
                        streams.track_id(id)
                    } {
                        tracing::warn!("rejecting stream channel id {id}: {err}");
                        let _ = dc.close().await;
                        return;
                    }
                    let lease = match BudgetLease::reserve(&self.budget, &self.limits) {
                        Ok(lease) => lease,
                        Err(err) => {
                            self.streams
                                .lock()
                                .expect("stream bookkeeping mutex poisoned")
                                .remove_id(id);
                            tracing::warn!("rejecting stream channel: {err}");
                            let _ = dc.close().await;
                            return;
                        }
                    };
                    let channel = match Channel::from_webrtc_with_lease(
                        kind,
                        dc,
                        self.limits.stream_channel_config(),
                        Some(Arc::new(lease)),
                    ) {
                        Ok(channel) => channel,
                        Err(err) => {
                            self.streams
                                .lock()
                                .expect("stream bookkeeping mutex poisoned")
                                .remove_id(id);
                            tracing::warn!("failed to wrap incoming stream channel: {err}");
                            return;
                        }
                    };
                    // Serialize the final closed/policy check and queue insert with
                    // shutdown's stream drain so a channel cannot register after
                    // shutdown has already closed the session list.
                    let (rejected, queue_full) = {
                        let mut streams = self
                            .streams
                            .lock()
                            .expect("stream bookkeeping mutex poisoned");
                        streams.prune_dead();
                        if self.closed.load(Ordering::Acquire)
                            || self.local_policy_error().is_some()
                        {
                            streams.remove_id(id);
                            (true, false)
                        } else {
                            streams.channels.push(channel.downgrade());
                            let queue_full =
                                self.incoming_stream_tx.try_send(channel.clone()).is_err();
                            (false, queue_full)
                        }
                    };
                    if rejected {
                        tracing::warn!("rejecting stream channel after admission state changed");
                        let _ = channel.close().await;
                        return;
                    }
                    if queue_full {
                        tracing::warn!("incoming stream channel queue full or closed; closing");
                        let _ = channel.close().await;
                    }
                }
            }
        }

        async fn ensure_control_channel(
            self: &Arc<Self>,
            pc: &Arc<dyn PeerConnection>,
        ) -> Result<(), RtcError> {
            if self.role != SessionRole::Connector {
                return Err(RtcError::ConnectorOnly);
            }
            {
                let slot = self.control.lock().expect("control mutex poisoned");
                if self.closed.load(Ordering::Acquire) || self.local_policy_error().is_some() {
                    return Err(self.local_policy_or(RtcError::Closed));
                }
                if slot.is_some() {
                    return Ok(());
                }
            }
            let dc = pc
                .create_data_channel(
                    CONTROL_LABEL,
                    Some(RTCDataChannelInit {
                        ordered: true,
                        ..Default::default()
                    }),
                )
                .await
                .map_err(|err| RtcError::Webrtc(err.to_string()))?;
            let channel = Channel::from_webrtc(
                ChannelKind::Control,
                dc,
                self.limits.control_channel_config(),
            )?;
            let outcome = {
                let mut slot = self.control.lock().expect("control mutex poisoned");
                if self.closed.load(Ordering::Acquire) || self.local_policy_error().is_some() {
                    Err(self.local_policy_or(RtcError::Closed))
                } else if slot.is_some() {
                    Ok(false)
                } else {
                    *slot = Some(channel.clone());
                    Ok(true)
                }
            };
            match outcome {
                Ok(true) => {
                    self.control_notify.notify_waiters();
                    Ok(())
                }
                Ok(false) => {
                    let _ = channel.close().await;
                    Ok(())
                }
                Err(err) => {
                    let _ = channel.close().await;
                    Err(err)
                }
            }
        }

        /// Fail closed after a remote-description or listener answer/local
        /// description setup error once the stack call started.
        ///
        /// The pinned stack can fail after partially applying the description
        /// and starting media/transports; its SDP rollback does not undo that
        /// state, so retry is not safe. Transition to terminal shutdown (which
        /// publishes `closed` before clearing anything) before releasing the
        /// in-progress fingerprint reservation so a concurrent accept cannot
        /// slip into the gap. Shutdown also clears queued early candidates.
        async fn fail_remote_description_setup(
            self: &Arc<Self>,
            expected_fingerprint: &DtlsFingerprint,
            error: RtcError,
        ) -> RtcError {
            tracing::error!(
                "remote description setup failed after stack install; failing closed: {error}"
            );
            let _ = self.shutdown_with_state(RtcConnectionState::Failed).await;
            self.abort_remote_description(expected_fingerprint);
            error
        }

        fn fail_closed_offer_creation_drop(self: &Arc<Self>) {
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            tracing::error!("offer creation future dropped after stack mutation; failing closed");
            self.closed.store(true, Ordering::Release);
            self.cancel.cancel();
            self.remote
                .lock()
                .expect("remote description mutex poisoned")
                .early_candidates
                .clear();
            {
                let _state_guard = self.state_guard.lock().expect("state mutex poisoned");
                if !matches!(
                    *self.state_tx.borrow(),
                    RtcConnectionState::Failed | RtcConnectionState::Closed
                ) {
                    self.state_tx.send_replace(RtcConnectionState::Failed);
                }
            }
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let inner = Arc::clone(self);
                handle.spawn(async move {
                    let _ = inner.shutdown_with_state(RtcConnectionState::Failed).await;
                });
            }
        }

        fn fail_closed_remote_description_drop(
            self: &Arc<Self>,
            expected_fingerprint: &DtlsFingerprint,
        ) {
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            tracing::error!(
                "remote description future dropped after stack mutation; failing closed"
            );
            self.closed.store(true, Ordering::Release);
            self.cancel.cancel();
            {
                let mut remote_state = self
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned");
                if remote_state.expected_fingerprint.as_ref() == Some(expected_fingerprint) {
                    remote_state.expected_fingerprint = None;
                }
                remote_state.early_candidates.clear();
            }
            {
                let _state_guard = self.state_guard.lock().expect("state mutex poisoned");
                if !matches!(
                    *self.state_tx.borrow(),
                    RtcConnectionState::Failed | RtcConnectionState::Closed
                ) {
                    self.state_tx.send_replace(RtcConnectionState::Failed);
                }
            }
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let inner = Arc::clone(self);
                handle.spawn(async move {
                    let _ = inner.shutdown_with_state(RtcConnectionState::Failed).await;
                });
            }
        }
    }

    impl Drop for RtcSessionInner {
        fn drop(&mut self) {
            self.cancel.cancel();
        }
    }

    struct SessionHandler {
        weak: Weak<RtcSessionInner>,
    }

    impl PeerConnectionEventHandler for SessionHandler {
        fn on_ice_candidate<'life0, 'async_trait>(
            &'life0 self,
            event: RTCPeerConnectionIceEvent,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let weak = self.weak.clone();
            Box::pin(async move {
                if let Some(inner) = weak.upgrade() {
                    inner.handle_local_candidate(event);
                }
            })
        }

        fn on_ice_candidate_error<'life0, 'async_trait>(
            &'life0 self,
            event: RTCPeerConnectionIceErrorEvent,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let weak = self.weak.clone();
            Box::pin(async move {
                if let Some(inner) = weak.upgrade() {
                    inner.handle_candidate_error(event);
                }
            })
        }

        fn on_ice_gathering_state_change<'life0, 'async_trait>(
            &'life0 self,
            state: RTCIceGatheringState,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let weak = self.weak.clone();
            Box::pin(async move {
                if let Some(inner) = weak.upgrade() {
                    inner.handle_gathering_state(state);
                }
            })
        }

        fn on_connection_state_change<'life0, 'async_trait>(
            &'life0 self,
            state: RTCPeerConnectionState,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let weak = self.weak.clone();
            Box::pin(async move {
                if let Some(inner) = weak.upgrade() {
                    inner.handle_connection_state(state);
                }
            })
        }

        fn on_data_channel<'life0, 'async_trait>(
            &'life0 self,
            data_channel: Arc<dyn DataChannel>,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let weak = self.weak.clone();
            tokio::spawn(async move {
                if let Some(inner) = weak.upgrade() {
                    inner.handle_incoming_data_channel(data_channel).await;
                }
            });
            Box::pin(async {})
        }
    }

    fn map_connection_state(state: RTCPeerConnectionState) -> RtcConnectionState {
        match state {
            RTCPeerConnectionState::New => RtcConnectionState::New,
            RTCPeerConnectionState::Connecting => RtcConnectionState::Connecting,
            RTCPeerConnectionState::Connected => RtcConnectionState::Connected,
            RTCPeerConnectionState::Disconnected => RtcConnectionState::Disconnected,
            RTCPeerConnectionState::Failed => RtcConnectionState::Failed,
            RTCPeerConnectionState::Closed => RtcConnectionState::Closed,
            _ => RtcConnectionState::New,
        }
    }

    fn map_candidate_kind(kind: RTCIceCandidateType) -> CandidateKind {
        match kind {
            RTCIceCandidateType::Host => CandidateKind::Host,
            RTCIceCandidateType::Srflx => CandidateKind::ServerReflexive,
            RTCIceCandidateType::Prflx => CandidateKind::PeerReflexive,
            RTCIceCandidateType::Relay => CandidateKind::Relay,
            _ => CandidateKind::Unknown,
        }
    }

    fn bind_addresses(config: &AdapterConfig) -> Vec<String> {
        if let Some(local) = config.policy.local_policy() {
            if let Some(addresses) = &config.udp_bind_addrs {
                return addresses.clone();
            }
            return vec![std::net::SocketAddr::new(local.interface_ip(), 0).to_string()];
        }
        if let Some(addresses) = &config.udp_bind_addrs {
            return addresses.clone();
        }
        match config.policy.ip_family() {
            IpFamily::Any => vec!["0.0.0.0:0".to_owned(), "[::]:0".to_owned()],
            IpFamily::V4 => vec!["0.0.0.0:0".to_owned()],
            IpFamily::V6 => vec!["[::]:0".to_owned()],
        }
    }

    fn webrtc_ice_servers(resolved: &ResolvedIceServers) -> Vec<RTCIceServer> {
        resolved
            .servers
            .iter()
            .map(|server| RTCIceServer {
                urls: server.urls.clone(),
                username: server.username.clone(),
                credential: server.credential.clone(),
            })
            .collect()
    }

    fn ice_servers_equal(left: &[RTCIceServer], right: &[RTCIceServer]) -> bool {
        left == right
    }

    fn rtc_configuration(
        policy: &NetworkPolicy,
        resolved: &ResolvedIceServers,
    ) -> webrtc::peer_connection::RTCConfiguration {
        RTCConfigurationBuilder::new()
            .with_ice_servers(webrtc_ice_servers(resolved))
            .with_ice_transport_policy(if policy.relay_only() {
                RTCIceTransportPolicy::Relay
            } else {
                RTCIceTransportPolicy::All
            })
            .build()
    }

    fn to_webrtc_candidate(candidate: &CandidateInit) -> RTCIceCandidateInit {
        RTCIceCandidateInit {
            candidate: candidate.candidate.clone(),
            sdp_mid: candidate.sdp_mid.clone(),
            sdp_mline_index: candidate.sdp_mline_index,
            username_fragment: candidate.username_fragment.clone(),
            url: candidate.url.clone(),
        }
    }

    fn normalize_selected_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
        match ip {
            std::net::IpAddr::V6(value) => value
                .to_ipv4_mapped()
                .map(std::net::IpAddr::V4)
                .unwrap_or(std::net::IpAddr::V6(value)),
            other => other,
        }
    }

    async fn transport_selected_pair(
        pc: &Arc<dyn PeerConnection>,
        policy: &NetworkPolicy,
    ) -> Option<SelectedPairSnapshot> {
        let sctp = pc.sctp().await?;
        let dtls = sctp.transport();
        let ice = dtls.ice_transport();
        let pair = ice.get_selected_candidate_pair().await.ok().flatten()?;
        let local = pair.local();
        let remote = pair.remote();
        let local_type = map_candidate_kind(local.typ);
        let remote_type = map_candidate_kind(remote.typ);
        let relay_protocol = if local_type.is_relay() {
            relay_protocol_from_debug(&format!("{:?}", local.relay_protocol), local.url.as_deref())
        } else if remote_type.is_relay() {
            relay_protocol_from_debug(
                &format!("{:?}", remote.relay_protocol),
                remote.url.as_deref(),
            )
        } else {
            None
        };
        let local_address = local.address.clone();
        let remote_address = remote.address.clone();
        let (local_interface, local_interface_address) = match policy.local_policy() {
            Some(local_policy)
                if local_address
                    .parse::<std::net::IpAddr>()
                    .ok()
                    .map(normalize_selected_ip)
                    == Some(local_policy.interface_ip()) =>
            {
                (
                    local_policy.interface_name().map(str::to_owned),
                    Some(local_policy.interface_ip().to_string()),
                )
            }
            _ => (None, None),
        };
        Some(SelectedPairSnapshot {
            local_candidate_id: local.id.clone(),
            remote_candidate_id: remote.id.clone(),
            local_candidate_type: local_type,
            remote_candidate_type: remote_type,
            relay_protocol,
            local_address: Some(local_address),
            local_port: Some(local.port),
            local_protocol: Some(local.protocol.to_string()),
            remote_address: Some(remote_address),
            remote_port: Some(remote.port),
            remote_protocol: Some(remote.protocol.to_string()),
            local_interface,
            local_interface_address,
        })
    }

    /// Peer session backed by the pinned `webrtc` crate.
    #[derive(Clone)]
    pub struct RtcSession {
        inner: Arc<RtcSessionInner>,
    }

    impl RtcSession {
        /// Build a connector. The connector is always the offerer.
        pub async fn new_connector(config: AdapterConfig) -> Result<Self, RtcError> {
            Self::build(SessionRole::Connector, config).await
        }

        /// Build a listener. The listener is always the answerer.
        pub async fn new_listener(config: AdapterConfig) -> Result<Self, RtcError> {
            Self::build(SessionRole::Listener, config).await
        }

        async fn build(role: SessionRole, config: AdapterConfig) -> Result<Self, RtcError> {
            config.validate()?;
            let resolved = config
                .policy
                .resolve_ice_servers(config.turn_provider.as_deref())?;
            for warning in &resolved.warnings {
                tracing::warn!("{warning}");
            }
            let (signaling_tx, signaling_rx) =
                mpsc::channel(config.limits.signaling_queue_capacity);
            let (incoming_stream_tx, incoming_stream_rx) =
                mpsc::channel(config.limits.incoming_channel_queue_capacity);
            let (state_tx, _state_rx) = watch::channel(RtcConnectionState::New);
            let (fingerprint_tx, _fp_rx) = watch::channel(FingerprintState::Pending);
            let (shutdown_done, _shutdown_rx) = watch::channel(false);

            let inner = Arc::new(RtcSessionInner {
                role,
                generation: config.generation,
                policy: config.policy.clone(),
                limits: config.limits.clone(),
                turn_provider: config.turn_provider.clone(),
                fingerprint_verify_timeout: config.fingerprint_verify_timeout,
                cancel: CancellationToken::new(),
                closed: AtomicBool::new(false),
                shutdown_started: AtomicBool::new(false),
                shutdown_done,
                #[cfg(test)]
                shutdown_test_gate: Mutex::new(None),
                #[cfg(test)]
                candidate_pre_lock_gate: Mutex::new(None),
                pc: Mutex::new(None),
                state_guard: Mutex::new(()),
                state_tx,
                fingerprint_tx,
                verification_started: AtomicBool::new(false),
                offer_reserved: AtomicBool::new(false),
                offer_created: AtomicBool::new(false),
                streams_admitted: AtomicBool::new(false),
                signaling_tx,
                signaling_rx: tokio::sync::Mutex::new(signaling_rx),
                incoming_stream_tx,
                incoming_stream_rx: tokio::sync::Mutex::new(incoming_stream_rx),
                control: Mutex::new(None),
                control_notify: Notify::new(),
                streams: Mutex::new(StreamBookkeeping::new()),
                budget: Arc::new(Mutex::new(BudgetState {
                    active_streams: 0,
                    queued_bytes: 0,
                })),
                remote: Mutex::new(RemoteDescriptionState {
                    installed: false,
                    expected_fingerprint: None,
                    early_candidates: Vec::new(),
                }),
                gathering: Mutex::new(GatheringTracker::new()),
                local_policy_error: Mutex::new(None),
                local_path_validated: AtomicBool::new(false),
                local_monitor_started: AtomicBool::new(false),
                #[cfg(test)]
                fingerprint_verify_timeout_for_test: Mutex::new(None),
                #[cfg(test)]
                stream_create_pause: Mutex::new(None),
                #[cfg(test)]
                create_offer_pause: Mutex::new(None),
                #[cfg(test)]
                accept_remote_description_pause: Mutex::new(None),
                #[cfg(test)]
                shutdown_pause: Mutex::new(None),
            });

            let handler = Arc::new(SessionHandler {
                weak: Arc::downgrade(&inner),
            });
            let local_policy = config.policy.local_policy().cloned();
            let mut setting_engine_builder = SettingEngineBuilder::new()
                .with_disable_certificate_fingerprint_verification(false)
                .with_include_loopback_candidate(
                    config.allow_loopback_candidate
                        || local_policy
                            .as_ref()
                            .is_some_and(LocalRtcPolicy::is_loopback_test),
                )
                .with_sctp_max_receive_buffer_size(config.limits.sctp_receive_buffer_bytes)
                .with_ice_timeouts(
                    config.ice_disconnected_timeout,
                    config.ice_failed_timeout,
                    config.ice_keepalive_interval,
                );
            if let Some(local) = &local_policy {
                let network_type = match local.interface_family() {
                    IpFamily::V4 => NetworkType::Udp4,
                    IpFamily::V6 => NetworkType::Udp6,
                    IpFamily::Any => NetworkType::Udp4,
                };
                setting_engine_builder = setting_engine_builder
                    .with_network_types(vec![network_type])
                    .with_multicast_dns_mode(MulticastDnsMode::Disabled);
            }
            let setting_engine = setting_engine_builder.build();
            let pc = PeerConnectionBuilder::new()
                .with_configuration(rtc_configuration(&config.policy, &resolved))
                .with_setting_engine(setting_engine)
                .with_handler(handler)
                .with_data_channel_send_buffer_limit(config.limits.send_buffer_limit_bytes)
                .with_udp_addrs(bind_addresses(&config))
                .build()
                .await
                .map_err(|err| RtcError::Webrtc(err.to_string()))?;
            let pc: Arc<dyn PeerConnection> = Arc::new(pc);
            *inner.pc.lock().expect("peer connection mutex poisoned") = Some(Arc::clone(&pc));

            if role == SessionRole::Connector {
                inner.ensure_control_channel(&pc).await?;
            }

            Ok(Self { inner })
        }

        /// Session role.
        pub fn role(&self) -> SessionRole {
            self.inner.role
        }

        /// Session generation.
        pub fn generation(&self) -> Generation {
            self.inner.generation
        }

        /// Current peer connection state.
        pub fn connection_state(&self) -> RtcConnectionState {
            self.inner.state()
        }

        /// Current remote fingerprint verification state.
        pub fn fingerprint_state(&self) -> FingerprintState {
            self.inner.fingerprint_state()
        }

        /// Current number of active stream slots.
        pub fn active_stream_count(&self) -> usize {
            self.inner.active_stream_count()
        }

        /// Current reserved stream application-queue bytes.
        pub fn reserved_stream_bytes(&self) -> usize {
            self.inner.reserved_stream_bytes()
        }

        /// Connector: create the data-only offer after creating the control channel.
        pub async fn create_offer(&self) -> Result<LocalDescriptionSignal, RtcError> {
            if self.inner.role != SessionRole::Connector {
                return Err(RtcError::RoleViolation("only the connector creates offers"));
            }
            self.inner.ensure_active()?;
            let mut guard = OfferCreationGuard::reserve(&self.inner)?;
            let pc = self.inner.pc()?;
            if let Err(err) = self.inner.ensure_control_channel(&pc).await {
                if matches!(err, RtcError::LocalPolicy(_)) {
                    let _ = self
                        .inner
                        .shutdown_with_state(RtcConnectionState::Failed)
                        .await;
                }
                return Err(err);
            }
            if let Err(err) = self.inner.ensure_active() {
                if !matches!(err, RtcError::Closed) {
                    let _ = self
                        .inner
                        .shutdown_with_state(RtcConnectionState::Failed)
                        .await;
                }
                return Err(err);
            }
            let offer = match pc.create_offer(None).await {
                Ok(offer) => offer,
                Err(err) => {
                    if let Err(terminal) = self.inner.ensure_active() {
                        if !matches!(terminal, RtcError::Closed) {
                            let _ = self
                                .inner
                                .shutdown_with_state(RtcConnectionState::Failed)
                                .await;
                        }
                        return Err(terminal);
                    }
                    return Err(RtcError::Webrtc(err.to_string()));
                }
            };
            #[cfg(test)]
            self.inner.pause_create_offer_if_requested().await;
            if let Err(err) = self.inner.ensure_active() {
                if !matches!(err, RtcError::Closed) {
                    let _ = self
                        .inner
                        .shutdown_with_state(RtcConnectionState::Failed)
                        .await;
                }
                return Err(err);
            }
            validate_data_only_sdp(&offer.sdp)?;
            let _ = DtlsFingerprint::parse_sdp(&offer.sdp)?;
            let sdp = sanitize_sdp(&offer.sdp, &self.inner.policy, true)?;
            let fingerprint = DtlsFingerprint::parse_sdp(&sdp)?;
            let signal = LocalDescriptionSignal {
                version: SIGNAL_VERSION,
                generation: self.inner.generation,
                sdp_type: SdpType::Offer,
                sdp,
                fingerprint,
            };
            if let Err(err) = self.inner.ensure_active() {
                if !matches!(err, RtcError::Closed) {
                    let _ = self
                        .inner
                        .shutdown_with_state(RtcConnectionState::Failed)
                        .await;
                }
                return Err(err);
            }
            // Applying the local description can mutate the peer connection.
            // Any error from here onward fails closed instead of resetting the
            // one-offer reservation for an unsafe retry.
            guard.enter_mutating();
            if let Err(err) = pc.set_local_description(offer).await {
                let message = err.to_string();
                tracing::error!("failed to apply local offer: {message}; failing closed");
                let _ = self
                    .inner
                    .shutdown_with_state(RtcConnectionState::Failed)
                    .await;
                guard.abandon();
                return Err(RtcError::Webrtc(message));
            }
            if let Err(err) = self.inner.ensure_active() {
                let _ = self
                    .inner
                    .shutdown_with_state(RtcConnectionState::Failed)
                    .await;
                guard.abandon();
                return Err(err);
            }
            guard.commit();
            Ok(signal)
        }

        /// Accept a remote offer (listener) or answer (connector).
        ///
        /// The expected fingerprint comes from authenticated signaling and is
        /// bound to both the SDP and the actual DTLS transport. A listener
        /// answer/local-description setup failure after the remote description
        /// is installed fails closed and makes the session non-retryable.
        pub async fn accept_remote_description(
            &self,
            remote: &RemoteDescription,
            expected_fingerprint: &DtlsFingerprint,
        ) -> Result<Option<LocalDescriptionSignal>, RtcError> {
            if remote.version != SIGNAL_VERSION {
                return Err(RtcError::UnsupportedVersion {
                    found: remote.version,
                    expected: SIGNAL_VERSION,
                });
            }
            if remote.generation != self.inner.generation {
                return Err(RtcError::StaleGeneration {
                    found: remote.generation,
                    expected: self.inner.generation,
                });
            }
            self.inner.ensure_active()?;
            match (self.inner.role, remote.sdp_type) {
                (SessionRole::Connector, SdpType::Offer) => {
                    return Err(RtcError::UnsolicitedReoffer);
                }
                (SessionRole::Connector, SdpType::Answer) => {
                    if !self.inner.offer_created.load(Ordering::Acquire) {
                        return Err(RtcError::OfferNotCreated);
                    }
                }
                (SessionRole::Listener, SdpType::Answer) => {
                    return Err(RtcError::UnexpectedSdpType {
                        role: self.inner.role,
                        found: remote.sdp_type,
                    });
                }
                (SessionRole::Listener, SdpType::Offer) => {}
            }
            {
                let remote_state = self
                    .inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned");
                if remote_state.installed || remote_state.expected_fingerprint.is_some() {
                    return Err(RtcError::UnsolicitedReoffer);
                }
            }

            validate_data_only_sdp(&remote.sdp)?;
            let sdp_fingerprint = DtlsFingerprint::parse_sdp(&remote.sdp)?;
            if &sdp_fingerprint != expected_fingerprint {
                return Err(RtcError::FingerprintMismatch);
            }
            let sanitized = sanitize_sdp(&remote.sdp, &self.inner.policy, false)?;
            let pc = self.inner.pc()?;
            let description = match remote.sdp_type {
                SdpType::Offer => RTCSessionDescription::offer(sanitized)
                    .map_err(|err| RtcError::InvalidSdp(err.to_string()))?,
                SdpType::Answer => RTCSessionDescription::answer(sanitized)
                    .map_err(|err| RtcError::InvalidSdp(err.to_string()))?,
            };
            // Install the expected fingerprint before the stack can observe the
            // remote description and start DTLS verification. Otherwise the first
            // connection callback can race the post-install store and report
            // "no expected remote DTLS fingerprint installed".
            let mut guard = RemoteDescriptionGuard::reserve(&self.inner, expected_fingerprint)?;
            guard.enter_mutating();
            if let Err(err) = pc.set_remote_description(description).await {
                // The stack can fail after partially applying the description
                // and starting media/candidate processing, so the session must
                // fail closed instead of releasing the reservation for retry.
                let err = RtcError::InvalidSdp(err.to_string());
                let err = self
                    .inner
                    .fail_remote_description_setup(expected_fingerprint, err)
                    .await;
                guard.commit();
                return Err(err);
            }
            #[cfg(test)]
            self.inner
                .pause_accept_remote_description_if_requested()
                .await;
            if let Err(err) = self.inner.ensure_active() {
                let err = self
                    .inner
                    .fail_remote_description_setup(expected_fingerprint, err)
                    .await;
                guard.commit();
                return Err(err);
            }
            // Prepare the listener answer and local description before marking
            // the remote description installed. A failure here leaves the
            // stack's transports already started by set_remote_description, so
            // the session becomes terminally Failed and cannot be retried.
            let prepared = async {
                if self.inner.role == SessionRole::Listener {
                    let answer = pc
                        .create_answer(None)
                        .await
                        .map_err(|err| RtcError::Webrtc(err.to_string()))?;
                    validate_data_only_sdp(&answer.sdp)?;
                    let _ = DtlsFingerprint::parse_sdp(&answer.sdp)?;
                    let sdp = sanitize_sdp(&answer.sdp, &self.inner.policy, true)?;
                    let fingerprint = DtlsFingerprint::parse_sdp(&sdp)?;
                    let signal = LocalDescriptionSignal {
                        version: SIGNAL_VERSION,
                        generation: self.inner.generation,
                        sdp_type: SdpType::Answer,
                        sdp,
                        fingerprint,
                    };
                    pc.set_local_description(answer)
                        .await
                        .map_err(|err| RtcError::Webrtc(err.to_string()))?;
                    Ok(Some(signal))
                } else {
                    Ok(None)
                }
            }
            .await;
            let signal = match prepared {
                Ok(signal) => signal,
                Err(err) => {
                    let err = self
                        .inner
                        .fail_remote_description_setup(expected_fingerprint, err)
                        .await;
                    guard.commit();
                    return Err(err);
                }
            };
            if let Err(err) = self.inner.ensure_active() {
                let err = self
                    .inner
                    .fail_remote_description_setup(expected_fingerprint, err)
                    .await;
                guard.commit();
                return Err(err);
            }
            // Mark the remote description installed and drain queued early
            // candidates under the same mutex that add_remote_candidate uses to
            // queue them, so a candidate cannot slip in after the drain.
            let early = self.inner.finish_remote_description();
            for candidate in early {
                let allowed = if self.inner.policy.is_local_only() {
                    match parse_candidate_line(&candidate.candidate) {
                        Some(parsed) => {
                            candidate_protocol_is_udp(parsed.protocol)
                                && self.inner.policy.allows_remote_candidate_kind(
                                    candidate_kind_from_ice_type(parsed.candidate_type),
                                    Some(parsed.address),
                                )
                        }
                        None => false,
                    }
                } else {
                    self.inner
                        .policy
                        .allows_address_family(candidate_address(&candidate.candidate))
                };
                if !allowed {
                    continue;
                }
                if let Err(err) = pc.add_ice_candidate(to_webrtc_candidate(&candidate)).await {
                    tracing::error!("early remote candidate rejected by stack: {err}");
                    let _ = self
                        .inner
                        .shutdown_with_state(RtcConnectionState::Failed)
                        .await;
                    guard.commit();
                    return Err(RtcError::InvalidRemoteCandidate(err.to_string()));
                }
            }
            if let Err(err) = self.inner.ensure_active() {
                let err = self
                    .inner
                    .fail_remote_description_setup(expected_fingerprint, err)
                    .await;
                guard.commit();
                return Err(err);
            }
            guard.commit();
            Ok(signal)
        }

        /// Buffer or apply a remote ICE candidate through the stack.
        pub async fn add_remote_candidate(
            &self,
            candidate: &RemoteCandidate,
        ) -> Result<CandidateOutcome, RtcError> {
            if candidate.version != SIGNAL_VERSION {
                return Err(RtcError::UnsupportedVersion {
                    found: candidate.version,
                    expected: SIGNAL_VERSION,
                });
            }
            if candidate.generation != self.inner.generation {
                tracing::debug!(
                    role = ?self.inner.role,
                    generation = self.inner.generation.get(),
                    candidate_generation = candidate.generation.get(),
                    outcome = "dropped_stale_generation",
                    "remote ICE candidate"
                );
                return Ok(CandidateOutcome::DroppedStaleGeneration);
            }
            if self.inner.closed.load(Ordering::Acquire) {
                return Err(RtcError::Closed);
            }
            let allowed = if self.inner.policy.is_local_only() {
                match parse_candidate_line(&candidate.candidate.candidate) {
                    Some(parsed) => {
                        candidate_protocol_is_udp(parsed.protocol)
                            && self.inner.policy.allows_remote_candidate_kind(
                                candidate_kind_from_ice_type(parsed.candidate_type),
                                Some(parsed.address),
                            )
                    }
                    None => false,
                }
            } else {
                self.inner
                    .policy
                    .allows_address_family(candidate_address(&candidate.candidate.candidate))
            };
            if !allowed {
                tracing::debug!(
                    role = ?self.inner.role,
                    generation = self.inner.generation.get(),
                    outcome = "dropped_policy",
                    "remote ICE candidate"
                );
                return Ok(CandidateOutcome::DroppedPolicy);
            }
            #[cfg(test)]
            {
                let gate = self
                    .inner
                    .candidate_pre_lock_gate
                    .lock()
                    .expect("candidate test gate mutex poisoned")
                    .clone();
                if let Some(gate) = gate {
                    gate.pass().await;
                }
            }
            {
                let mut remote_state = self
                    .inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned");
                // Shutdown sets `closed` before clearing queued early
                // candidates. Recheck under the remote mutex so a candidate
                // that passed the early closed check cannot be queued after
                // shutdown already cleared the buffer.
                if self.inner.closed.load(Ordering::Acquire) {
                    return Err(RtcError::Closed);
                }
                if !remote_state.installed {
                    let limit = self.inner.limits.max_early_candidates;
                    if remote_state.early_candidates.len() >= limit {
                        return Err(RtcError::EarlyCandidateLimit { limit });
                    }
                    remote_state
                        .early_candidates
                        .push(candidate.candidate.clone());
                    tracing::debug!(
                        role = ?self.inner.role,
                        generation = self.inner.generation.get(),
                        early_candidates = remote_state.early_candidates.len(),
                        outcome = "queued_early",
                        "remote ICE candidate"
                    );
                    return Ok(CandidateOutcome::Queued);
                }
            }
            let pc = self.inner.pc()?;
            if let Err(err) = pc
                .add_ice_candidate(to_webrtc_candidate(&candidate.candidate))
                .await
            {
                tracing::debug!(
                    role = ?self.inner.role,
                    generation = self.inner.generation.get(),
                    %err,
                    outcome = "rejected_by_stack",
                    "remote ICE candidate"
                );
                return Err(RtcError::InvalidRemoteCandidate(err.to_string()));
            }
            tracing::debug!(
                role = ?self.inner.role,
                generation = self.inner.generation.get(),
                outcome = "applied",
                "remote ICE candidate"
            );
            Ok(CandidateOutcome::Applied)
        }

        /// Wait for the next local signaling event.
        pub async fn next_signaling_event(&self) -> Result<SignalingEvent, RtcError> {
            let mut rx = self.inner.signaling_rx.lock().await;
            tokio::select! {
                _ = self.inner.cancel.cancelled() => Err(RtcError::Closed),
                event = rx.recv() => event.ok_or(RtcError::Closed),
            }
        }

        /// Obtain the control channel, waiting for listener-side acceptance.
        pub async fn control_channel(&self) -> Result<Channel, RtcError> {
            loop {
                let notified = self.inner.control_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let (channel, terminal) = {
                    let slot = self.inner.control.lock().expect("control mutex poisoned");
                    let violation = self.inner.local_policy_error();
                    let terminal =
                        if self.inner.closed.load(Ordering::Acquire) || violation.is_some() {
                            Some(
                                violation
                                    .map(RtcError::LocalPolicy)
                                    .unwrap_or(RtcError::Closed),
                            )
                        } else {
                            None
                        };
                    (slot.clone(), terminal)
                };
                if let Some(err) = terminal {
                    return Err(err);
                }
                if let Some(channel) = channel {
                    return Ok(channel);
                }
                tokio::select! {
                    _ = self.inner.cancel.cancelled() => {
                        return Err(self.inner.local_policy_or(RtcError::Closed));
                    }
                    _ = &mut notified => {}
                }
            }
        }

        /// Admit stream channels after control confirmation and fingerprint verification.
        pub async fn admit_streams(&self) -> Result<(), RtcError> {
            if self.inner.closed.load(Ordering::Acquire) {
                return Err(RtcError::Closed);
            }
            if let Some(violation) = self.inner.local_policy_error() {
                return Err(RtcError::LocalPolicy(violation));
            }
            if self.inner.local_policy().is_some() {
                self.inner.enforce_local_path().await?;
            }
            match self.inner.fingerprint_state() {
                FingerprintState::Verified => {
                    self.inner.streams_admitted.store(true, Ordering::Release);
                    Ok(())
                }
                FingerprintState::Failed(message) => {
                    Err(RtcError::FingerprintVerificationFailed(message))
                }
                FingerprintState::Pending => Err(RtcError::FingerprintNotVerified),
            }
        }

        /// Connector: open one ordered reliable stream channel.
        pub async fn create_stream_channel(&self, id: u64) -> Result<Channel, RtcError> {
            if self.inner.role != SessionRole::Connector {
                return Err(RtcError::ConnectorOnly);
            }
            if self.inner.closed.load(Ordering::Acquire) {
                return Err(RtcError::Closed);
            }
            if id == 0 || id > MAX_STREAM_ID {
                return Err(RtcError::InvalidStreamId(id));
            }
            if let Some(violation) = self.inner.local_policy_error() {
                return Err(RtcError::LocalPolicy(violation));
            }
            if self.inner.local_policy().is_some() {
                self.inner.enforce_local_path().await?;
            }
            if !self.inner.streams_admitted.load(Ordering::Acquire) {
                return Err(RtcError::StreamsNotAdmitted);
            }
            if !matches!(self.inner.fingerprint_state(), FingerprintState::Verified) {
                return Err(RtcError::FingerprintNotVerified);
            }
            let mut reservation = StreamIdReservation::reserve(&self.inner, id)?;
            let lease = BudgetLease::reserve(&self.inner.budget, &self.inner.limits)?;
            let pc = self.inner.pc()?;
            #[cfg(test)]
            self.inner.pause_stream_creation_if_requested().await;
            let dc = pc
                .create_data_channel(
                    &stream_label(id),
                    Some(RTCDataChannelInit {
                        ordered: true,
                        ..Default::default()
                    }),
                )
                .await
                .map_err(|err| RtcError::Webrtc(err.to_string()))?;
            let channel = match Channel::from_webrtc_with_lease(
                ChannelKind::Stream { id },
                Arc::clone(&dc),
                self.inner.limits.stream_channel_config(),
                Some(Arc::new(lease)),
            ) {
                Ok(channel) => channel,
                Err(err) => {
                    let _ = dc.close().await;
                    return Err(err.into());
                }
            };
            reservation.attach_channel(&channel);
            let registered = {
                let mut streams = self
                    .inner
                    .streams
                    .lock()
                    .expect("stream bookkeeping mutex poisoned");
                streams.prune_dead();
                if self.inner.closed.load(Ordering::Acquire)
                    || self.inner.local_policy_error().is_some()
                {
                    false
                } else {
                    streams.channels.push(channel.downgrade());
                    true
                }
            };
            if !registered {
                let err = self.inner.local_policy_or(RtcError::Closed);
                reservation.close_channel().await;
                return Err(err);
            }
            reservation.commit();
            Ok(channel)
        }

        /// Listener: wait for the next admitted stream channel.
        pub async fn next_stream_channel(&self) -> Result<Channel, RtcError> {
            let mut rx = self.inner.incoming_stream_rx.lock().await;
            tokio::select! {
                _ = self.inner.cancel.cancelled() => Err(RtcError::Closed),
                channel = rx.recv() => channel.ok_or(RtcError::Closed),
            }
        }

        /// Wait until the transport connects and the remote fingerprint verifies.
        pub async fn wait_connected(&self) -> Result<(), RtcError> {
            let mut state_rx = self.inner.state_tx.subscribe();
            let mut fp_rx = self.inner.fingerprint_tx.subscribe();
            loop {
                if let Some(violation) = self.inner.local_policy_error() {
                    return Err(RtcError::LocalPolicy(violation));
                }
                let state = *state_rx.borrow_and_update();
                match state {
                    RtcConnectionState::Failed => {
                        if let Some(violation) = self.inner.local_policy_error() {
                            return Err(RtcError::LocalPolicy(violation));
                        }
                        return Err(RtcError::NoIcePath(
                            "ICE connection failed before a verified path was selected".to_owned(),
                        ));
                    }
                    RtcConnectionState::Closed => {
                        return Err(self.inner.local_policy_or(RtcError::Closed));
                    }
                    _ => {}
                }
                if self.inner.is_shutting_down() {
                    return Err(self.inner.local_policy_or(RtcError::Closed));
                }
                if state == RtcConnectionState::Connected {
                    if self.inner.local_policy().is_some() {
                        self.inner.enforce_local_path().await?;
                    }
                    let fp_state = fp_rx.borrow_and_update().clone();
                    match fp_state {
                        FingerprintState::Verified => {
                            if self.inner.local_policy().is_some() {
                                self.inner.enforce_local_path().await?;
                            }
                            if self.inner.is_shutting_down() {
                                return Err(self.inner.local_policy_or(RtcError::Closed));
                            }
                            return Ok(());
                        }
                        FingerprintState::Failed(message) => {
                            if let Some(violation) = self.inner.local_policy_error() {
                                return Err(RtcError::LocalPolicy(violation));
                            }
                            return Err(RtcError::FingerprintVerificationFailed(message));
                        }
                        FingerprintState::Pending => {
                            self.inner.start_verification();
                        }
                    }
                }
                if self.inner.is_shutting_down() {
                    return Err(self.inner.local_policy_or(RtcError::Closed));
                }
                tokio::select! {
                    _ = self.inner.cancel.cancelled() => {
                        return Err(self.inner.local_policy_or(RtcError::Closed));
                    }
                    result = state_rx.changed() => {
                        if result.is_err() {
                            return Err(self.inner.local_policy_or(RtcError::Closed));
                        }
                    }
                    result = fp_rx.changed() => {
                        if result.is_err() {
                            return Err(self.inner.local_policy_or(RtcError::Closed));
                        }
                    }
                }
            }
        }

        /// Wait until the remote fingerprint is verified.
        pub async fn wait_fingerprint_verified(&self) -> Result<(), RtcError> {
            let mut fp_rx = self.inner.fingerprint_tx.subscribe();
            loop {
                if let Some(violation) = self.inner.local_policy_error() {
                    return Err(RtcError::LocalPolicy(violation));
                }
                let fp_state = fp_rx.borrow_and_update().clone();
                if self.inner.is_shutting_down()
                    && !matches!(&fp_state, FingerprintState::Failed(_))
                {
                    return Err(self.inner.local_policy_or(RtcError::Closed));
                }
                match fp_state {
                    FingerprintState::Verified => {
                        if self.inner.local_policy().is_some() {
                            self.inner.enforce_local_path().await?;
                        }
                        if self.inner.is_shutting_down() {
                            return Err(self.inner.local_policy_or(RtcError::Closed));
                        }
                        return Ok(());
                    }
                    FingerprintState::Failed(message) => {
                        if let Some(violation) = self.inner.local_policy_error() {
                            return Err(RtcError::LocalPolicy(violation));
                        }
                        return Err(RtcError::FingerprintVerificationFailed(message));
                    }
                    FingerprintState::Pending => {
                        if self.inner.state() == RtcConnectionState::Connected {
                            self.inner.start_verification();
                        }
                    }
                }
                if self.inner.is_shutting_down() {
                    return Err(self.inner.local_policy_or(RtcError::Closed));
                }
                tokio::select! {
                    _ = self.inner.cancel.cancelled() => {
                        return Err(self.inner.local_policy_or(RtcError::Closed));
                    }
                    result = fp_rx.changed() => {
                        if result.is_err() {
                            return Err(self.inner.local_policy_or(RtcError::Closed));
                        }
                    }
                }
            }
        }

        /// Query actual selected-path statistics.
        ///
        /// In relay-only mode unverified statistics fail closed with
        /// [`RtcError::NoIcePath`], and a verified non-relay selected path fails
        /// closed with [`RtcError::RelayPropertyLost`].
        pub async fn path_stats(&self) -> Result<PathStats, RtcError> {
            if let Some(violation) = self.inner.local_policy_error() {
                return Err(RtcError::LocalPolicy(violation));
            }
            let pc = self.inner.pc()?;
            let report = pc.get_stats(Instant::now(), StatsSelector::None).await;
            let selected = transport_selected_pair(&pc, &self.inner.policy).await;
            let stats = path_stats_from_report_with_selected(&report, selected.as_ref());
            tracing::debug!(
                role = ?self.inner.role,
                generation = self.inner.generation.get(),
                path = ?stats.path,
                verified = stats.verified,
                local_candidate_type = ?stats.local_candidate_type,
                remote_candidate_type = ?stats.remote_candidate_type,
                relay_protocol = ?stats.relay_protocol,
                "selected RTC path"
            );
            self.inner.enforce_selected_path_stats(stats).await
        }

        /// Require a verified selected path, reporting `NO_ICE_PATH` otherwise.
        pub async fn require_selected_path(&self) -> Result<PathStats, RtcError> {
            let stats = self.path_stats().await?;
            if stats.verified {
                Ok(stats)
            } else {
                Err(RtcError::NoIcePath(
                    "no verified selected candidate pair is available".to_owned(),
                ))
            }
        }

        /// Refresh Matrix TURN credentials and update the peer configuration.
        ///
        /// Ordinary Matrix mode warns and keeps direct candidates when credential
        /// fetch fails with a usable refreshed configuration. Refreshed
        /// configurations that cannot be applied or cannot restart ICE fail
        /// closed and close the session. Relay-only mode fails closed on any
        /// refresh failure.
        pub async fn refresh_turn_credentials(&self) -> Result<(), RtcError> {
            if self.inner.policy.turn_mode() != TurnMode::Matrix {
                return Ok(());
            }
            let resolved = match self
                .inner
                .policy
                .resolve_ice_servers(self.inner.turn_provider.as_deref())
            {
                Ok(resolved) => resolved,
                Err(err) => {
                    if self.inner.policy.relay_only() {
                        tracing::error!("relay-only TURN refresh failed: {err}");
                        let _ = self
                            .inner
                            .shutdown_with_state(RtcConnectionState::Failed)
                            .await;
                        return Err(RtcError::RelayRequired(err.to_string()));
                    }
                    tracing::warn!(
                        "Matrix TURN refresh failed; continuing with configured direct candidates: {err}"
                    );
                    return Ok(());
                }
            };
            if self.inner.policy.relay_only() && !resolved.uses_relay() {
                let message = "refreshed Matrix credentials did not provide a relay".to_owned();
                tracing::error!("relay-only property lost: {message}");
                let _ = self
                    .inner
                    .shutdown_with_state(RtcConnectionState::Failed)
                    .await;
                return Err(RtcError::RelayRequired(message));
            }
            for warning in &resolved.warnings {
                tracing::warn!("{warning}");
            }
            let pc = self.inner.pc()?;
            let current = pc.get_configuration().await;
            let expected_servers = webrtc_ice_servers(&resolved);
            let expected_policy = if self.inner.policy.relay_only() {
                RTCIceTransportPolicy::Relay
            } else {
                RTCIceTransportPolicy::All
            };
            // rtc 0.21.4 ignores an empty ice_servers list in set_configuration,
            // so the pinned stack cannot clear previously configured servers.
            if expected_servers.is_empty() && !current.ice_servers().is_empty() {
                let message = "refreshed server list is empty but the pinned WebRTC stack cannot clear active ICE servers"
                    .to_owned();
                tracing::error!("{message}; failing closed");
                let _ = self
                    .inner
                    .shutdown_with_state(RtcConnectionState::Failed)
                    .await;
                return Err(RtcError::TurnRefreshUnsupported(message));
            }
            let configuration = rtc_configuration(&self.inner.policy, &resolved);
            if let Err(err) = pc.set_configuration(configuration).await {
                let message = format!("failed to apply refreshed ICE configuration: {err}");
                tracing::error!("{message}; failing closed");
                let _ = self
                    .inner
                    .shutdown_with_state(RtcConnectionState::Failed)
                    .await;
                return Err(RtcError::TurnRefreshUnsupported(message));
            }
            let applied = pc.get_configuration().await;
            if applied.ice_transport_policy() != expected_policy
                || !ice_servers_equal(applied.ice_servers(), &expected_servers)
            {
                let message =
                    "pinned WebRTC stack did not apply the refreshed ICE configuration".to_owned();
                tracing::error!("{message}; failing closed");
                let _ = self
                    .inner
                    .shutdown_with_state(RtcConnectionState::Failed)
                    .await;
                return Err(RtcError::TurnRefreshUnsupported(message));
            }
            // set_configuration only queues the driver update; rtc applies the
            // pending ICE configuration on the next gathering event. Trigger a
            // restart gathering on an active session so the driver/gatherers
            // consume the refreshed servers immediately. A same-URL credential
            // rotation is applied for future allocations while an existing
            // RFC 8656 allocation is intentionally retained by the stack.
            if pc.local_description().await.is_some() {
                // The restarted gathering gets its own candidate counters so
                // per-gathering relay/local-policy validation is not hidden by
                // candidates from the previous batch.
                self.inner.begin_gathering_cycle();
                if let Err(err) = pc.restart_ice().await {
                    let message = format!("failed to restart ICE gathering after refresh: {err}");
                    tracing::error!("{message}; failing closed");
                    let _ = self
                        .inner
                        .shutdown_with_state(RtcConnectionState::Failed)
                        .await;
                    return Err(RtcError::TurnRefreshUnsupported(message));
                }
            }
            Ok(())
        }

        /// Tear down the transport because the peer was lost or stopped responding.
        pub async fn mark_peer_lost(&self) -> Result<(), RtcError> {
            self.inner
                .shutdown_with_state(RtcConnectionState::Failed)
                .await
        }

        /// Close the session, cancel waiters and release all reservations.
        pub async fn close(&self) -> Result<(), RtcError> {
            self.inner
                .shutdown_with_state(RtcConnectionState::Closed)
                .await
        }
    }

    #[cfg(test)]
    mod admission_tests {
        use super::*;
        use crate::network::{
            IpSubnet, StunOption, TurnCredentialProvider, TurnCredentials, TurnProviderError,
        };
        use crate::stats::{
            CandidatePairSnapshot, CandidateSnapshot, PairState, PathKind, PathSnapshot,
            RelayProtocol,
        };
        use webrtc::peer_connection::{RTCIceCandidate, RTCIceProtocol};

        struct StaticTurnProvider;

        impl TurnCredentialProvider for StaticTurnProvider {
            fn credentials(&self) -> Result<TurnCredentials, TurnProviderError> {
                Ok(TurnCredentials::new(
                    ["turn:127.0.0.1:3478?transport=udp"],
                    "turn-user",
                    "turn-secret",
                    Duration::from_secs(600),
                ))
            }
        }

        fn ice_candidate_event(
            typ: RTCIceCandidateType,
            address: &str,
            port: u16,
            related_address: &str,
            related_port: u16,
        ) -> RTCPeerConnectionIceEvent {
            RTCPeerConnectionIceEvent {
                candidate: RTCIceCandidate {
                    id: "1".to_owned(),
                    foundation: "1".to_owned(),
                    priority: 1,
                    address: address.to_owned(),
                    protocol: RTCIceProtocol::Udp,
                    port,
                    typ,
                    component: 1,
                    related_address: related_address.to_owned(),
                    related_port,
                    url: (typ == RTCIceCandidateType::Relay)
                        .then(|| "turn:127.0.0.1:3478?transport=udp".to_owned()),
                    ..Default::default()
                },
                url: String::new(),
            }
        }

        async fn wait_failed_closed(session: &RtcSession) {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if session.inner.closed.load(Ordering::Acquire)
                        && matches!(
                            session.connection_state(),
                            RtcConnectionState::Failed | RtcConnectionState::Closed
                        )
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("session did not fail closed");
        }

        async fn host_only_session(generation: u64, role: SessionRole) -> RtcSession {
            let policy =
                NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::Any)
                    .unwrap();
            let config = AdapterConfig::loopback_for_tests(Generation::new(generation), policy);
            match role {
                SessionRole::Connector => RtcSession::new_connector(config)
                    .await
                    .expect("host-only connector"),
                SessionRole::Listener => RtcSession::new_listener(config)
                    .await
                    .expect("host-only listener"),
            }
        }

        async fn local_loopback_session(generation: u64) -> RtcSession {
            let subnet = IpSubnet::parse("127.0.0.1/32").unwrap();
            let local = LocalRtcPolicy::loopback_for_tests(
                "127.0.0.1".parse().unwrap(),
                Some("lo".to_owned()),
                [subnet],
                [subnet],
            )
            .unwrap();
            let policy = NetworkPolicy::local(local).unwrap();
            RtcSession::new_listener(AdapterConfig::loopback_for_tests(
                Generation::new(generation),
                policy,
            ))
            .await
            .expect("local loopback listener")
        }

        fn fake_verified_admission(session: &RtcSession) {
            session
                .inner
                .streams_admitted
                .store(true, Ordering::Release);
            session
                .inner
                .local_path_validated
                .store(true, Ordering::Release);
            session
                .inner
                .fingerprint_tx
                .send_replace(FingerprintState::Verified);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn incoming_stream_admission_revalidates_selected_pair_before_accepting() {
            let session = local_loopback_session(501).await;
            fake_verified_admission(&session);
            let error = session
                .inner
                .validate_incoming_stream_admission()
                .await
                .expect_err("missing selected pair must reject stream admission");
            assert!(
                matches!(
                    error,
                    RtcError::LocalPolicy(LocalPolicyViolation::MissingSelectedPair)
                ),
                "{error}"
            );
            assert_eq!(session.connection_state(), RtcConnectionState::Failed);
            assert!(session.inner.local_policy_error().is_some());
            assert!(session.inner.closed.load(Ordering::Acquire));
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn shutdown_preserves_terminal_state_and_concurrent_shutdowns_do_not_overwrite() {
            let failed = local_loopback_session(601).await;
            failed
                .inner
                .record_local_violation(LocalPolicyViolation::PeerReflexiveLocalPath);
            assert_eq!(failed.connection_state(), RtcConnectionState::Failed);
            failed
                .inner
                .shutdown_with_state(RtcConnectionState::Closed)
                .await
                .expect("shutdown");
            assert_eq!(
                failed.connection_state(),
                RtcConnectionState::Failed,
                "Closed shutdown must preserve an earlier Failed terminal state"
            );
            failed.close().await.expect("close");
            assert_eq!(failed.connection_state(), RtcConnectionState::Failed);

            for round in 0..8 {
                let session = local_loopback_session(610 + round).await;
                let barrier = Arc::new(tokio::sync::Barrier::new(2));
                let peer_lost = {
                    let session = session.clone();
                    let barrier = Arc::clone(&barrier);
                    tokio::spawn(async move {
                        barrier.wait().await;
                        session.mark_peer_lost().await
                    })
                };
                let closed = {
                    let session = session.clone();
                    let barrier = Arc::clone(&barrier);
                    tokio::spawn(async move {
                        barrier.wait().await;
                        session.close().await
                    })
                };
                peer_lost.await.unwrap().expect("peer lost");
                closed.await.unwrap().expect("close");
                let terminal = session.connection_state();
                match terminal {
                    RtcConnectionState::Failed => {
                        session.close().await.expect("late close");
                        assert_eq!(session.connection_state(), RtcConnectionState::Failed);
                    }
                    RtcConnectionState::Closed => {
                        session.mark_peer_lost().await.expect("late peer loss");
                        assert_eq!(session.connection_state(), RtcConnectionState::Closed);
                    }
                    other => panic!("unexpected terminal state {other:?} in round {round}"),
                }
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn shutdown_gates_connected_and_verified_waiters_before_terminal_state() {
            let session = host_only_session(821, SessionRole::Connector).await;
            fake_verified_admission(&session);
            session
                .inner
                .state_tx
                .send_replace(RtcConnectionState::Connected);
            let pause = Arc::new(ShutdownPause {
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            });
            *session
                .inner
                .shutdown_pause
                .lock()
                .expect("shutdown pause mutex poisoned") = Some(Arc::clone(&pause));
            let close = {
                let session = session.clone();
                tokio::spawn(async move { session.close().await })
            };
            tokio::time::timeout(Duration::from_secs(2), pause.entered.notified())
                .await
                .expect("shutdown did not reach its gate");
            assert!(session.inner.closed.load(Ordering::Acquire));
            assert!(!session.inner.cancel.is_cancelled());
            let connected = tokio::time::timeout(Duration::from_secs(2), session.wait_connected())
                .await
                .expect("wait_connected must not hang during shutdown");
            assert!(
                matches!(connected, Err(RtcError::Closed)),
                "concurrent wait_connected returned {connected:?}"
            );
            let verified =
                tokio::time::timeout(Duration::from_secs(2), session.wait_fingerprint_verified())
                    .await
                    .expect("wait_fingerprint_verified must not hang during shutdown");
            assert!(
                matches!(verified, Err(RtcError::Closed)),
                "concurrent wait_fingerprint_verified returned {verified:?}"
            );
            pause.release.notify_one();
            close.await.unwrap().expect("close");
            assert_eq!(session.connection_state(), RtcConnectionState::Closed);
            assert!(session.inner.cancel.is_cancelled());
            assert!(matches!(
                session.wait_connected().await,
                Err(RtcError::Closed)
            ));
            assert!(matches!(
                session.wait_fingerprint_verified().await,
                Err(RtcError::Closed)
            ));
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn local_relay_candidate_derives_relay_protocol_from_turn_url() {
            let policy =
                NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, false, IpFamily::Any)
                    .unwrap();
            let session = RtcSession::new_listener(
                AdapterConfig::loopback_for_tests(Generation::new(705), policy)
                    .with_network_consent(true)
                    .with_turn_provider(Arc::new(StaticTurnProvider)),
            )
            .await
            .expect("matrix listener");

            // Default relay_protocol is Unspecified; candidate.url supplies UDP.
            let event = ice_candidate_event(
                RTCIceCandidateType::Relay,
                "127.0.0.1",
                6000,
                "127.0.0.1",
                3478,
            );
            assert_eq!(
                format!("{:?}", event.candidate.relay_protocol),
                "Unspecified"
            );
            session.inner.handle_local_candidate(event);
            match session
                .next_signaling_event()
                .await
                .expect("candidate event")
            {
                SignalingEvent::LocalCandidate(candidate) => {
                    assert_eq!(candidate.relay_protocol, Some(RelayProtocol::Udp));
                    assert_eq!(
                        candidate.url.as_deref(),
                        Some("turn:127.0.0.1:3478?transport=udp")
                    );
                }
                other => panic!("unexpected signaling event: {other:?}"),
            }

            // event.url takes precedence over candidate.url for the transport.
            let mut event = ice_candidate_event(
                RTCIceCandidateType::Relay,
                "127.0.0.1",
                6001,
                "127.0.0.1",
                3478,
            );
            event.candidate.url = None;
            event.url = "turns:127.0.0.1:5349?transport=tcp".to_owned();
            session.inner.handle_local_candidate(event);
            match session
                .next_signaling_event()
                .await
                .expect("candidate event")
            {
                SignalingEvent::LocalCandidate(candidate) => {
                    assert_eq!(candidate.relay_protocol, Some(RelayProtocol::Tcp));
                }
                other => panic!("unexpected signaling event: {other:?}"),
            }
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn shutdown_rejects_late_control_and_stream_registration_under_locks() {
            for round in 0..8 {
                // Control registration racing shutdown.
                let session = host_only_session(620 + round, SessionRole::Connector).await;
                fake_verified_admission(&session);
                let old_control = {
                    session
                        .inner
                        .control
                        .lock()
                        .expect("control mutex poisoned")
                        .take()
                };
                if let Some(old) = old_control {
                    let _ = old.close().await;
                }
                let pc = session.inner.pc().expect("peer connection");
                let control_dc = pc
                    .create_data_channel(
                        CONTROL_LABEL,
                        Some(RTCDataChannelInit {
                            ordered: true,
                            ..Default::default()
                        }),
                    )
                    .await
                    .expect("control data channel");
                let barrier = Arc::new(tokio::sync::Barrier::new(2));
                let register = {
                    let session = session.clone();
                    let barrier = Arc::clone(&barrier);
                    tokio::spawn(async move {
                        barrier.wait().await;
                        session.inner.register_control(control_dc).await
                    })
                };
                let close = {
                    let session = session.clone();
                    let barrier = Arc::clone(&barrier);
                    tokio::spawn(async move {
                        barrier.wait().await;
                        session.close().await
                    })
                };
                let register_result = register.await.unwrap();
                close.await.unwrap().expect("close");
                assert!(
                    session
                        .inner
                        .control
                        .lock()
                        .expect("control mutex poisoned")
                        .is_none(),
                    "control channel registered after shutdown round {round}"
                );
                if let Err(error) = register_result {
                    assert!(matches!(error, RtcError::Closed), "{error:?}");
                }

                // Outgoing stream registration racing shutdown.
                let session = host_only_session(630 + round, SessionRole::Connector).await;
                fake_verified_admission(&session);
                let barrier = Arc::new(tokio::sync::Barrier::new(2));
                let create = {
                    let session = session.clone();
                    let barrier = Arc::clone(&barrier);
                    tokio::spawn(async move {
                        barrier.wait().await;
                        session.create_stream_channel(1).await
                    })
                };
                let close = {
                    let session = session.clone();
                    let barrier = Arc::clone(&barrier);
                    tokio::spawn(async move {
                        barrier.wait().await;
                        session.close().await
                    })
                };
                let create_result = create.await.unwrap();
                close.await.unwrap().expect("close");
                let live = session
                    .inner
                    .streams
                    .lock()
                    .expect("stream bookkeeping mutex poisoned")
                    .channels
                    .iter()
                    .filter(|weak| weak.is_alive())
                    .count();
                assert_eq!(
                    live, 0,
                    "live stream registered after shutdown round {round}"
                );
                assert_eq!(session.active_stream_count(), 0);
                match create_result {
                    Ok(channel) => {
                        assert!(channel.is_closed());
                        let _ = channel.close().await;
                    }
                    Err(RtcError::Closed | RtcError::Webrtc(_)) => {}
                    Err(error) => panic!("unexpected stream registration error: {error:?}"),
                }

                // Incoming listener stream registration racing shutdown.
                let listener = host_only_session(640 + round, SessionRole::Listener).await;
                fake_verified_admission(&listener);
                let pc = listener.inner.pc().expect("listener pc");
                let stream_dc = pc
                    .create_data_channel(
                        &stream_label(1),
                        Some(RTCDataChannelInit {
                            ordered: true,
                            ..Default::default()
                        }),
                    )
                    .await
                    .expect("stream data channel");
                let barrier = Arc::new(tokio::sync::Barrier::new(2));
                let incoming = {
                    let listener = listener.clone();
                    let barrier = Arc::clone(&barrier);
                    tokio::spawn(async move {
                        barrier.wait().await;
                        listener.inner.handle_incoming_data_channel(stream_dc).await;
                    })
                };
                let close = {
                    let listener = listener.clone();
                    let barrier = Arc::clone(&barrier);
                    tokio::spawn(async move {
                        barrier.wait().await;
                        listener.close().await
                    })
                };
                incoming.await.unwrap();
                close.await.unwrap().expect("close");
                let live = listener
                    .inner
                    .streams
                    .lock()
                    .expect("stream bookkeeping mutex poisoned")
                    .channels
                    .iter()
                    .filter(|weak| weak.is_alive())
                    .count();
                assert_eq!(
                    live, 0,
                    "incoming stream registered after shutdown round {round}"
                );
                assert_eq!(listener.active_stream_count(), 0);
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn relay_only_restart_gathering_revalidates_zero_relay_candidates() {
            let policy =
                NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, true, IpFamily::Any)
                    .unwrap();
            let session = RtcSession::new_listener(
                AdapterConfig::loopback_for_tests(Generation::new(700), policy)
                    .with_network_consent(true)
                    .with_turn_provider(Arc::new(StaticTurnProvider)),
            )
            .await
            .expect("relay-only listener");

            session.inner.handle_local_candidate(ice_candidate_event(
                RTCIceCandidateType::Relay,
                "127.0.0.1",
                6000,
                "127.0.0.1",
                3478,
            ));
            session
                .inner
                .handle_gathering_state(RTCIceGatheringState::Complete);
            assert_ne!(session.connection_state(), RtcConnectionState::Failed);

            // A restarted gathering with no relay candidate must fail closed even
            // though the previous gathering did produce a relay candidate.
            session
                .inner
                .handle_gathering_state(RTCIceGatheringState::Gathering);
            session
                .inner
                .handle_gathering_state(RTCIceGatheringState::Complete);
            wait_failed_closed(&session).await;
            assert_eq!(session.connection_state(), RtcConnectionState::Failed);
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn strict_local_restart_gathering_revalidates_allowed_candidates() {
            let session = local_loopback_session(701).await;
            session.inner.handle_local_candidate(ice_candidate_event(
                RTCIceCandidateType::Host,
                "127.0.0.1",
                5000,
                "0.0.0.0",
                0,
            ));
            session
                .inner
                .handle_gathering_state(RTCIceGatheringState::Complete);
            assert!(session.inner.local_policy_error().is_none());

            // The restarted gathering has its own zeroed counters, so completing
            // without a fresh allowed host candidate is a strict policy violation.
            session.inner.begin_gathering_cycle();
            assert_eq!(
                {
                    let gathering = session
                        .inner
                        .gathering
                        .lock()
                        .expect("gathering mutex poisoned");
                    (gathering.relay_candidates, gathering.allowed_candidates)
                },
                (0, 0)
            );
            session
                .inner
                .handle_gathering_state(RTCIceGatheringState::Complete);
            assert_eq!(
                session.inner.local_policy_error(),
                Some(LocalPolicyViolation::NoAllowedLocalCandidate)
            );
            assert_eq!(session.connection_state(), RtcConnectionState::Failed);
            wait_failed_closed(&session).await;
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn restarted_gathering_accepts_fresh_allowed_candidate() {
            let session = local_loopback_session(702).await;
            session.inner.handle_local_candidate(ice_candidate_event(
                RTCIceCandidateType::Host,
                "127.0.0.1",
                5000,
                "0.0.0.0",
                0,
            ));
            session
                .inner
                .handle_gathering_state(RTCIceGatheringState::Complete);
            session
                .inner
                .handle_gathering_state(RTCIceGatheringState::Gathering);
            session.inner.handle_local_candidate(ice_candidate_event(
                RTCIceCandidateType::Host,
                "127.0.0.1",
                5001,
                "0.0.0.0",
                0,
            ));
            session
                .inner
                .handle_gathering_state(RTCIceGatheringState::Complete);
            assert!(session.inner.local_policy_error().is_none());
            assert_ne!(session.connection_state(), RtcConnectionState::Failed);
            assert_eq!(
                {
                    let gathering = session
                        .inner
                        .gathering
                        .lock()
                        .expect("gathering mutex poisoned");
                    gathering.allowed_candidates
                },
                1
            );
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn restarted_gathering_emits_candidate_and_second_complete() {
            let session = local_loopback_session(703).await;
            session.inner.handle_local_candidate(ice_candidate_event(
                RTCIceCandidateType::Host,
                "127.0.0.1",
                5000,
                "0.0.0.0",
                0,
            ));
            session
                .inner
                .handle_gathering_state(RTCIceGatheringState::Complete);
            assert!(matches!(
                session.next_signaling_event().await.expect("first event"),
                SignalingEvent::LocalCandidate(_)
            ));
            assert!(matches!(
                session
                    .next_signaling_event()
                    .await
                    .expect("first complete"),
                SignalingEvent::IceGatheringComplete { .. }
            ));
            session
                .inner
                .handle_gathering_state(RTCIceGatheringState::Gathering);
            session.inner.handle_local_candidate(ice_candidate_event(
                RTCIceCandidateType::Host,
                "127.0.0.1",
                5001,
                "0.0.0.0",
                0,
            ));
            session
                .inner
                .handle_gathering_state(RTCIceGatheringState::Complete);
            assert!(matches!(
                session
                    .next_signaling_event()
                    .await
                    .expect("restarted candidate"),
                SignalingEvent::LocalCandidate(_)
            ));
            assert!(matches!(
                session
                    .next_signaling_event()
                    .await
                    .expect("second complete"),
                SignalingEvent::IceGatheringComplete { .. }
            ));
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn dropping_session_cancels_pending_fingerprint_verification() {
            let policy =
                NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::Any)
                    .unwrap();
            let session = RtcSession::new_listener(
                AdapterConfig::loopback_for_tests(Generation::new(710), policy)
                    .with_fingerprint_verify_timeout(Duration::from_secs(60)),
            )
            .await
            .expect("listener");
            let expected = DtlsFingerprint::new(
                "sha-256",
                "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F",
            )
            .unwrap();
            session
                .inner
                .begin_remote_description(&expected)
                .expect("expected fingerprint");
            let weak = Arc::downgrade(&session.inner);
            session.inner.start_verification();
            assert!(session.inner.verification_started.load(Ordering::Acquire));
            // Let the verifier enter its polling loop before dropping the handle.
            tokio::time::sleep(Duration::from_millis(80)).await;
            drop(session);
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if weak.upgrade().is_none() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("session inner must be released promptly after drop");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn overflowing_fingerprint_timeout_fails_closed() {
            let session = host_only_session(760, SessionRole::Listener).await;
            let expected = DtlsFingerprint::new(
                "sha-256",
                "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F",
            )
            .unwrap();
            session
                .inner
                .begin_remote_description(&expected)
                .expect("expected fingerprint");
            session
                .inner
                .set_fingerprint_verify_timeout_for_test(Duration::MAX);
            session.inner.start_verification();
            wait_failed_closed(&session).await;
            assert_eq!(session.connection_state(), RtcConnectionState::Failed);
            assert!(session.inner.closed.load(Ordering::Acquire));
            match session.fingerprint_state() {
                FingerprintState::Failed(message) => {
                    assert!(message.contains("overflows"), "{message}");
                }
                other => panic!("expected failed fingerprint state, got {other:?}"),
            }
            let error = session
                .wait_fingerprint_verified()
                .await
                .expect_err("overflow must fail verification waiters");
            assert!(
                matches!(error, RtcError::FingerprintVerificationFailed(_)),
                "{error:?}"
            );
            session.close().await.expect("close after overflow failure");
            assert_eq!(session.connection_state(), RtcConnectionState::Failed);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn dropping_strict_local_policy_session_releases_inner_during_verification() {
            let session = local_loopback_session(711).await;
            let expected = DtlsFingerprint::new(
                "sha-256",
                "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F",
            )
            .unwrap();
            session
                .inner
                .begin_remote_description(&expected)
                .expect("expected fingerprint");
            let weak = Arc::downgrade(&session.inner);
            session.inner.start_verification();
            assert!(session.inner.verification_started.load(Ordering::Acquire));
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            drop(session);
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if weak.upgrade().is_none() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("strict local-policy session inner must be released promptly after drop");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn remote_description_installs_expected_fingerprint_before_stack_install() {
            let session = host_only_session(650, SessionRole::Listener).await;
            let expected = DtlsFingerprint::new(
                "sha-256",
                "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F",
            )
            .unwrap();
            let candidate = CandidateInit {
                candidate: "candidate:1 1 udp 2122260223 127.0.0.1 5000 typ host".to_owned(),
                ..Default::default()
            };
            assert!(matches!(
                session
                    .add_remote_candidate(&RemoteCandidate {
                        version: SIGNAL_VERSION,
                        generation: session.generation(),
                        candidate: candidate.clone(),
                    })
                    .await
                    .expect("early candidate"),
                CandidateOutcome::Queued
            ));
            session
                .inner
                .begin_remote_description(&expected)
                .expect("begin remote description");
            {
                let remote_state = session
                    .inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned");
                assert_eq!(
                    remote_state.expected_fingerprint.as_ref(),
                    Some(&expected),
                    "expected fingerprint must be installed before stack install"
                );
                assert!(!remote_state.installed);
                assert_eq!(remote_state.early_candidates.len(), 1);
            }
            assert!(matches!(
                session.inner.begin_remote_description(&expected),
                Err(RtcError::UnsolicitedReoffer)
            ));
            // A candidate racing the pending stack install still queues under the
            // same lock and is drained by finish_remote_description.
            let second = CandidateInit {
                candidate: "candidate:2 1 udp 2122260223 127.0.0.1 5001 typ host".to_owned(),
                ..Default::default()
            };
            assert_eq!(
                session
                    .add_remote_candidate(&RemoteCandidate {
                        version: SIGNAL_VERSION,
                        generation: session.generation(),
                        candidate: second,
                    })
                    .await
                    .expect("racing candidate"),
                CandidateOutcome::Queued
            );
            let early = session.inner.finish_remote_description();
            assert_eq!(early.len(), 2);
            {
                let remote_state = session
                    .inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned");
                assert!(remote_state.installed);
                assert!(remote_state.early_candidates.is_empty());
            }
            let _ = session.close().await;

            // Aborting a failed stack install clears the in-progress fingerprint
            // so a later valid attempt can install it.
            let session = host_only_session(651, SessionRole::Listener).await;
            session
                .inner
                .begin_remote_description(&expected)
                .expect("begin");
            session.inner.abort_remote_description(&expected);
            assert!(
                session
                    .inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned")
                    .expected_fingerprint
                    .is_none()
            );
            session
                .inner
                .begin_remote_description(&expected)
                .expect("retry after failed stack install");
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn create_stream_channel_enforces_stream_id_bound() {
            let connector = host_only_session(652, SessionRole::Connector).await;
            fake_verified_admission(&connector);
            for invalid in [0, MAX_STREAM_ID + 1, 5000, u64::MAX] {
                let error = match connector.create_stream_channel(invalid).await {
                    Ok(_) => panic!("out-of-range stream ID must be rejected"),
                    Err(error) => error,
                };
                assert!(
                    matches!(error, RtcError::InvalidStreamId(id) if id == invalid),
                    "{error:?}"
                );
            }
            let valid = connector
                .create_stream_channel(MAX_STREAM_ID)
                .await
                .expect("4096 stream ID must be accepted");
            assert_eq!(valid.label(), stream_label(MAX_STREAM_ID));
            assert_eq!(connector.active_stream_count(), 1);
            valid.close().await.expect("close stream");
            connector.close().await.expect("close connector");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn malformed_incoming_labels_do_not_close_listener_session() {
            let listener = host_only_session(653, SessionRole::Listener).await;
            fake_verified_admission(&listener);
            let pc = listener.inner.pc().expect("listener pc");
            for invalid in [
                "mxcat.v1.tcp.4097",
                "mxcat.v1.tcp.5000",
                "mxcat.v1.tcp.01",
                "mxcat.v1.tcp.",
                "not-a-mxcat-label",
            ] {
                let dc = pc
                    .create_data_channel(
                        invalid,
                        Some(RTCDataChannelInit {
                            ordered: true,
                            ..Default::default()
                        }),
                    )
                    .await
                    .expect("data channel");
                listener.inner.handle_incoming_data_channel(dc).await;
                assert!(
                    !listener.inner.closed.load(Ordering::Acquire),
                    "malformed label {invalid:?} closed the listener session"
                );
                assert_eq!(
                    listener.active_stream_count(),
                    0,
                    "malformed label {invalid:?} reserved a stream"
                );
                assert!(
                    listener
                        .inner
                        .streams
                        .lock()
                        .expect("stream bookkeeping mutex poisoned")
                        .used_ids
                        .is_empty(),
                    "malformed label {invalid:?} leaked a stream ID"
                );
                let accepted =
                    tokio::time::timeout(Duration::from_millis(50), listener.next_stream_channel())
                        .await;
                assert!(
                    accepted.is_err(),
                    "malformed label {invalid:?} was queued for acceptance"
                );
            }

            let valid_dc = pc
                .create_data_channel(
                    &stream_label(1),
                    Some(RTCDataChannelInit {
                        ordered: true,
                        ..Default::default()
                    }),
                )
                .await
                .expect("valid data channel");
            listener.inner.handle_incoming_data_channel(valid_dc).await;
            let accepted =
                tokio::time::timeout(Duration::from_secs(2), listener.next_stream_channel())
                    .await
                    .expect("accept timeout")
                    .expect("valid stream accepted after malformed channels");
            assert_eq!(accepted.label(), stream_label(1));
            assert!(!listener.inner.closed.load(Ordering::Acquire));
            accepted.close().await.expect("close accepted");
            listener.close().await.expect("close listener");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn incoming_channels_require_ordered_reliable_properties() {
            let listener = host_only_session(654, SessionRole::Listener).await;
            fake_verified_admission(&listener);
            let pc = listener.inner.pc().expect("listener pc");
            let invalid_inits = [
                (
                    "unordered",
                    RTCDataChannelInit {
                        ordered: false,
                        ..Default::default()
                    },
                ),
                (
                    "bounded-retransmits",
                    RTCDataChannelInit {
                        ordered: true,
                        max_retransmits: Some(0),
                        ..Default::default()
                    },
                ),
                (
                    "bounded-lifetime",
                    RTCDataChannelInit {
                        ordered: true,
                        max_packet_life_time: Some(100),
                        ..Default::default()
                    },
                ),
            ];
            for label in [CONTROL_LABEL.to_owned(), stream_label(2)] {
                for (case, init) in &invalid_inits {
                    let dc = pc
                        .create_data_channel(&label, Some(init.clone()))
                        .await
                        .expect("invalid data channel");
                    listener.inner.handle_incoming_data_channel(dc).await;
                    assert!(
                        !listener.inner.closed.load(Ordering::Acquire),
                        "{case} {label} closed the listener session"
                    );
                    assert!(
                        listener
                            .inner
                            .control
                            .lock()
                            .expect("control mutex poisoned")
                            .is_none(),
                        "{case} {label} registered a control channel"
                    );
                    assert_eq!(
                        listener.active_stream_count(),
                        0,
                        "{case} {label} reserved stream budget"
                    );
                    assert_eq!(
                        listener.inner.reserved_stream_bytes(),
                        0,
                        "{case} {label} reserved stream bytes"
                    );
                    let streams = listener
                        .inner
                        .streams
                        .lock()
                        .expect("stream bookkeeping mutex poisoned");
                    assert!(
                        streams.used_ids.is_empty(),
                        "{case} {label} leaked a stream ID"
                    );
                    assert!(
                        streams.channels.is_empty(),
                        "{case} {label} tracked a stream channel"
                    );
                }
            }
            let queued =
                tokio::time::timeout(Duration::from_millis(50), listener.next_stream_channel())
                    .await;
            assert!(
                queued.is_err(),
                "rejected channel was queued for acceptance"
            );

            let control_dc = pc
                .create_data_channel(
                    CONTROL_LABEL,
                    Some(RTCDataChannelInit {
                        ordered: true,
                        ..Default::default()
                    }),
                )
                .await
                .expect("valid control channel");
            listener
                .inner
                .handle_incoming_data_channel(control_dc)
                .await;
            assert!(
                listener
                    .inner
                    .control
                    .lock()
                    .expect("control mutex poisoned")
                    .is_some(),
                "ordered reliable control channel must still be accepted"
            );

            let stream_dc = pc
                .create_data_channel(
                    &stream_label(3),
                    Some(RTCDataChannelInit {
                        ordered: true,
                        ..Default::default()
                    }),
                )
                .await
                .expect("valid stream channel");
            listener.inner.handle_incoming_data_channel(stream_dc).await;
            let accepted =
                tokio::time::timeout(Duration::from_secs(2), listener.next_stream_channel())
                    .await
                    .expect("accept timeout")
                    .expect("ordered reliable stream channel must still be accepted");
            assert_eq!(accepted.label(), stream_label(3));
            assert_eq!(listener.active_stream_count(), 1);
            accepted.close().await.expect("close accepted stream");
            let control = listener
                .inner
                .control
                .lock()
                .expect("control mutex poisoned")
                .take();
            if let Some(control) = control {
                control.close().await.expect("close control");
            }
            listener.close().await.expect("close listener");
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn relay_only_rejects_stale_selected_pair_snapshot() {
            let policy =
                NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, true, IpFamily::Any)
                    .unwrap();
            let session = RtcSession::new_listener(
                AdapterConfig::loopback_for_tests(Generation::new(655), policy)
                    .with_network_consent(true)
                    .with_turn_provider(Arc::new(StaticTurnProvider)),
            )
            .await
            .expect("relay-only listener");
            let snapshot = PathSnapshot {
                selected_candidate_pair_id: Some("P".to_owned()),
                pairs: vec![CandidatePairSnapshot {
                    id: "P".to_owned(),
                    transport_id: "T".to_owned(),
                    local_candidate_id: "P-L".to_owned(),
                    remote_candidate_id: "P-R".to_owned(),
                    state: PairState::Succeeded,
                    nominated: true,
                    bytes_sent: 100,
                    bytes_received: 200,
                    packets_sent: 1,
                    packets_received: 2,
                    current_round_trip_time: Some(Duration::from_millis(10)),
                    total_round_trip_time: Some(Duration::from_millis(20)),
                    responses_received: 1,
                }],
                local_candidates: vec![CandidateSnapshot {
                    id: "P-L".to_owned(),
                    candidate_type: CandidateKind::Relay,
                    protocol: "udp".to_owned(),
                    relay_protocol: Some(RelayProtocol::Tls),
                    address: Some("127.0.0.1".to_owned()),
                    port: Some(3478),
                    url: None,
                }],
                remote_candidates: vec![CandidateSnapshot {
                    id: "P-R".to_owned(),
                    candidate_type: CandidateKind::Host,
                    protocol: "udp".to_owned(),
                    relay_protocol: None,
                    address: Some("127.0.0.1".to_owned()),
                    port: Some(5000),
                    url: None,
                }],
            };
            let current_direct = SelectedPairSnapshot {
                local_candidate_id: "Q-L".to_owned(),
                remote_candidate_id: "Q-R".to_owned(),
                local_candidate_type: CandidateKind::Host,
                remote_candidate_type: CandidateKind::Host,
                relay_protocol: None,
                local_address: Some("127.0.0.1".to_owned()),
                local_port: Some(5001),
                local_protocol: Some("udp".to_owned()),
                remote_address: Some("127.0.0.1".to_owned()),
                remote_port: Some(5002),
                remote_protocol: Some("udp".to_owned()),
                local_interface: None,
                local_interface_address: None,
            };
            let stats = PathStats::from_snapshot_with_selected(&snapshot, Some(&current_direct));
            assert!(!stats.verified);
            assert_eq!(stats.path, PathKind::Unknown);
            let error = session
                .inner
                .enforce_selected_path_stats(stats)
                .await
                .expect_err("stale relayed snapshot must fail closed");
            assert!(matches!(error, RtcError::NoIcePath(_)), "{error:?}");
            assert_eq!(session.connection_state(), RtcConnectionState::Failed);
            assert!(session.inner.closed.load(Ordering::Acquire));
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn stream_bookkeeping_prunes_dead_channels_and_bounds_ids() {
            let mut bookkeeping = StreamBookkeeping::new();
            for id in 1..=MAX_TRACKED_STREAM_IDS as u64 {
                bookkeeping.track_id(id).expect("track id within bound");
            }
            assert!(matches!(
                bookkeeping.track_id(MAX_TRACKED_STREAM_IDS as u64 + 1),
                Err(RtcError::StreamLimit { limit }) if limit == MAX_TRACKED_STREAM_IDS
            ));
            assert!(matches!(
                bookkeeping.track_id(1),
                Err(RtcError::InvalidStreamId(1))
            ));
            for _ in 0..16 {
                bookkeeping
                    .channels
                    .push(crate::channels::dead_channel_weak_for_test());
            }
            assert_eq!(bookkeeping.channels.len(), 16);
            bookkeeping.prune_dead();
            assert!(bookkeeping.channels.is_empty());
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn cancelled_stream_creation_releases_reserved_id_and_allows_retry() {
            let session = host_only_session(730, SessionRole::Connector).await;
            fake_verified_admission(&session);
            let pause = Arc::new(StreamCreatePause {
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            });
            *session
                .inner
                .stream_create_pause
                .lock()
                .expect("stream create pause mutex poisoned") = Some(Arc::clone(&pause));

            let create = {
                let session = session.clone();
                tokio::spawn(async move { session.create_stream_channel(7).await })
            };
            tokio::time::timeout(Duration::from_secs(2), pause.entered.notified())
                .await
                .expect("stream creation did not reach the data-channel await");
            {
                let streams = session
                    .inner
                    .streams
                    .lock()
                    .expect("stream bookkeeping mutex poisoned");
                assert!(streams.used_ids.contains(&7));
            }
            assert_eq!(session.active_stream_count(), 1);

            create.abort();
            let _ = create.await;

            {
                let streams = session
                    .inner
                    .streams
                    .lock()
                    .expect("stream bookkeeping mutex poisoned");
                assert!(
                    !streams.used_ids.contains(&7),
                    "cancelled stream creation must release the reserved id"
                );
            }
            assert_eq!(session.active_stream_count(), 0);

            *session
                .inner
                .stream_create_pause
                .lock()
                .expect("stream create pause mutex poisoned") = None;
            let channel = session
                .create_stream_channel(7)
                .await
                .expect("retry the same id after a cancelled creation");
            assert_eq!(channel.label(), "mxcat.v1.tcp.7");
            assert_eq!(session.active_stream_count(), 1);
            channel.close().await.expect("close retried channel");
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn incoming_stream_admission_rejects_shutdown_and_policy_error() {
            let closed = local_loopback_session(502).await;
            fake_verified_admission(&closed);
            closed
                .inner
                .shutdown_with_state(RtcConnectionState::Closed)
                .await
                .expect("shutdown");
            let error = closed
                .inner
                .validate_incoming_stream_admission()
                .await
                .expect_err("shutdown must reject stream admission");
            assert!(matches!(error, RtcError::Closed), "{error}");

            let violated = local_loopback_session(503).await;
            fake_verified_admission(&violated);
            violated
                .inner
                .record_local_violation(LocalPolicyViolation::PeerReflexiveLocalPath);
            let error = violated
                .inner
                .validate_incoming_stream_admission()
                .await
                .expect_err("policy error must reject stream admission");
            assert!(
                matches!(
                    error,
                    RtcError::LocalPolicy(LocalPolicyViolation::PeerReflexiveLocalPath)
                ),
                "{error}"
            );
            assert_eq!(violated.connection_state(), RtcConnectionState::Failed);
            let _ = violated.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn create_offer_failure_allows_retry_and_only_marks_offer_after_success() {
            let session = host_only_session(700, SessionRole::Connector).await;
            let pc = session
                .inner
                .pc
                .lock()
                .expect("peer connection mutex poisoned")
                .take();
            let error = session
                .create_offer()
                .await
                .expect_err("missing peer connection must fail offer creation");
            assert!(matches!(error, RtcError::Closed), "{error}");
            assert!(
                !session.inner.offer_created.load(Ordering::Acquire),
                "failed offer creation must not consume the one-offer state"
            );
            *session
                .inner
                .pc
                .lock()
                .expect("peer connection mutex poisoned") = pc;
            let offer = session
                .create_offer()
                .await
                .expect("retry after failed setup must succeed");
            assert_eq!(offer.sdp_type, SdpType::Offer);
            assert!(session.inner.offer_created.load(Ordering::Acquire));
            assert!(matches!(
                session.create_offer().await,
                Err(RtcError::UnsolicitedReoffer)
            ));
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn turn_refresh_apply_failure_fails_closed() {
            let provider = Arc::new(crate::network::CallbackTurnProvider::new(|| {
                Ok(crate::network::TurnCredentials::new(
                    ["turn:127.0.0.1:3478?transport=udp"],
                    "turn-user",
                    "turn-secret",
                    Duration::from_secs(600),
                ))
            }));
            let config = || {
                let policy = NetworkPolicy::new(
                    StunOption::Disabled,
                    TurnMode::Matrix,
                    false,
                    IpFamily::Any,
                )
                .unwrap();
                AdapterConfig::loopback_for_tests(Generation::new(701), policy)
                    .with_network_consent(true)
                    .with_turn_provider(provider.clone())
            };
            let source = RtcSession::new_listener(config())
                .await
                .expect("source matrix listener");
            let closed_pc = source.inner.pc().expect("source peer connection");
            closed_pc
                .close()
                .await
                .expect("close source peer connection");
            let session = RtcSession::new_listener(config())
                .await
                .expect("matrix listener");
            *session
                .inner
                .pc
                .lock()
                .expect("peer connection mutex poisoned") = Some(closed_pc);
            let error = session
                .refresh_turn_credentials()
                .await
                .expect_err("closed stack must reject refreshed configuration");
            assert!(
                matches!(error, RtcError::TurnRefreshUnsupported(_)),
                "{error}"
            );
            assert_eq!(session.connection_state(), RtcConnectionState::Failed);
            assert!(session.inner.closed.load(Ordering::Acquire));
            let _ = session.close().await;
            let _ = source.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn dropping_session_stops_local_monitor_and_releases_inner() {
            let session = local_loopback_session(710).await;
            session.inner.start_local_monitor();
            assert!(session.inner.local_monitor_started.load(Ordering::Acquire));
            let weak = Arc::downgrade(&session.inner);
            drop(session);
            tokio::time::timeout(Duration::from_secs(2), async {
                while weak.strong_count() != 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("monitor task retained RtcSessionInner after session drop");
            assert!(weak.upgrade().is_none());
        }

        #[test]
        fn sdp_attribute_whitespace_is_normalized_for_validation_candidates_and_fingerprints() {
            let fingerprint_a = "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F";
            let fingerprint_b = "FF:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F";
            let remote_sdp = format!(
                "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=  ice-ufrag:u\r\na=\tice-pwd:p\r\na=  candidate:1 1 udp 2122260223 2001:db8::5 5000 typ host\r\na=  fingerprint:sha-256 {fingerprint_a}\r\n"
            );
            validate_data_only_sdp(&remote_sdp)
                .expect("whitespace-prefixed ICE credentials must validate");
            assert_eq!(
                DtlsFingerprint::parse_sdp(&remote_sdp).expect("whitespace-prefixed fingerprint"),
                DtlsFingerprint::new("sha-256", fingerprint_a).expect("expected fingerprint")
            );

            let v4 = NetworkPolicy::new(StunOption::Disabled, TurnMode::Off, false, IpFamily::V4)
                .unwrap();
            let sanitized = sanitize_sdp(&remote_sdp, &v4, false).expect("sanitize remote SDP");
            assert!(
                !sanitized.contains("2001:db8::5"),
                "whitespace-prefixed candidate must be filtered: {sanitized}"
            );
            let local_sanitized = sanitize_sdp(&remote_sdp, &v4, true).expect("sanitize local SDP");
            assert!(
                !local_sanitized.contains("candidate:"),
                "whitespace-prefixed local candidate must be stripped: {local_sanitized}"
            );

            let subnet = IpSubnet::parse("127.0.0.1/32").unwrap();
            let local = LocalRtcPolicy::loopback_for_tests(
                "127.0.0.1".parse().unwrap(),
                Some("lo".to_owned()),
                [subnet],
                [subnet],
            )
            .unwrap();
            let local_policy = NetworkPolicy::local(local).unwrap();
            let disallowed = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=ice-ufrag:u\r\na=ice-pwd:p\r\na=  candidate:1 1 udp 2122260223 203.0.113.5 5000 typ host\r\n";
            let error = sanitize_sdp(disallowed, &local_policy, false)
                .expect_err("whitespace-prefixed disallowed candidate must fail closed");
            assert!(
                matches!(
                    error,
                    RtcError::LocalPolicy(LocalPolicyViolation::RemoteAddressDisallowed(_))
                ),
                "{error}"
            );

            let conflicting = format!(
                "a=  fingerprint:sha-256 {fingerprint_b}\r\na=fingerprint:sha-256 {fingerprint_a}\r\n"
            );
            let error = DtlsFingerprint::parse_sdp(&conflicting)
                .expect_err("whitespace-prefixed conflicting fingerprint must be rejected");
            assert!(
                matches!(error, RtcError::InvalidFingerprint(ref message) if message.contains("conflicting")),
                "{error}"
            );
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn offer_reservation_guard_releases_pre_mutation_and_fails_closed_post_mutation() {
            let session = host_only_session(720, SessionRole::Connector).await;
            {
                let guard =
                    OfferCreationGuard::reserve(&session.inner).expect("reserve offer creation");
                assert!(
                    session.inner.offer_reserved.load(Ordering::Acquire),
                    "guard must hold an in-progress reservation"
                );
                assert!(
                    !session.inner.offer_created.load(Ordering::Acquire),
                    "reservation must not publish a committed offer"
                );
                drop(guard);
            }
            assert!(
                !session.inner.offer_reserved.load(Ordering::Acquire)
                    && !session.inner.offer_created.load(Ordering::Acquire),
                "dropping a pre-mutation reservation must allow retry"
            );
            {
                let mut guard =
                    OfferCreationGuard::reserve(&session.inner).expect("reserve offer creation");
                guard.enter_mutating();
                drop(guard);
            }
            assert_eq!(session.connection_state(), RtcConnectionState::Failed);
            assert!(session.inner.closed.load(Ordering::Acquire));
            assert!(session.inner.cancel.is_cancelled());
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if session
                        .inner
                        .pc
                        .lock()
                        .expect("peer connection mutex poisoned")
                        .is_none()
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("post-mutation guard drop must run shutdown resource cleanup");
            assert!(matches!(
                session.create_offer().await,
                Err(RtcError::Closed)
            ));
            let expected = DtlsFingerprint::new(
                "sha-256",
                "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F",
            )
            .unwrap();
            let answer = RemoteDescription {
                version: SIGNAL_VERSION,
                generation: session.generation(),
                sdp_type: SdpType::Answer,
                sdp: String::new(),
            };
            assert!(matches!(
                session.accept_remote_description(&answer, &expected).await,
                Err(RtcError::Closed)
            ));
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn cancelled_offer_creation_after_mutation_fails_closed() {
            let session = host_only_session(722, SessionRole::Connector).await;
            let timed_out = tokio::time::timeout(Duration::from_millis(10), async {
                let mut guard =
                    OfferCreationGuard::reserve(&session.inner).expect("reserve offer creation");
                guard.enter_mutating();
                std::future::pending::<()>().await;
            })
            .await;
            assert!(
                timed_out.is_err(),
                "pending post-mutation future must time out"
            );
            assert_eq!(session.connection_state(), RtcConnectionState::Failed);
            assert!(session.inner.closed.load(Ordering::Acquire));
            assert!(session.inner.cancel.is_cancelled());
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn remote_description_guard_clears_pre_mutation_drop_and_fails_closed_post_mutation()
        {
            let connector = host_only_session(721, SessionRole::Connector).await;
            let listener = host_only_session(721, SessionRole::Listener).await;
            let offer = connector.create_offer().await.expect("offer");
            let expected = offer.fingerprint.clone();

            let timed_out = tokio::time::timeout(Duration::from_millis(10), async {
                let _guard = RemoteDescriptionGuard::reserve(&listener.inner, &expected)
                    .expect("reserve remote description");
                std::future::pending::<()>().await;
            })
            .await;
            assert!(
                timed_out.is_err(),
                "pending pre-mutation future must time out"
            );
            {
                let remote_state = listener
                    .inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned");
                assert!(
                    remote_state.expected_fingerprint.is_none(),
                    "dropping before stack mutation must release the reservation"
                );
                assert!(!remote_state.installed);
            }
            assert!(!listener.inner.closed.load(Ordering::Acquire));
            assert_ne!(listener.connection_state(), RtcConnectionState::Failed);

            let timed_out = tokio::time::timeout(Duration::from_millis(10), async {
                let mut guard = RemoteDescriptionGuard::reserve(&listener.inner, &expected)
                    .expect("retry reservation after pre-mutation drop");
                guard.enter_mutating();
                std::future::pending::<()>().await;
            })
            .await;
            assert!(
                timed_out.is_err(),
                "pending post-mutation future must time out"
            );
            wait_failed_closed(&listener).await;
            assert_eq!(listener.connection_state(), RtcConnectionState::Failed);
            assert!(listener.inner.closed.load(Ordering::Acquire));
            {
                let remote_state = listener
                    .inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned");
                assert!(remote_state.expected_fingerprint.is_none());
                assert!(remote_state.early_candidates.is_empty());
                assert!(!remote_state.installed);
            }
            assert!(matches!(
                listener.inner.begin_remote_description(&expected),
                Err(RtcError::Closed)
            ));
            let _ = listener.close().await;
            let _ = connector.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn remote_description_setup_failure_after_stack_install_fails_closed() {
            let connector = host_only_session(740, SessionRole::Connector).await;
            let listener = host_only_session(740, SessionRole::Listener).await;
            let offer = connector.create_offer().await.expect("offer");
            let remote = RemoteDescription {
                version: offer.version,
                generation: offer.generation,
                sdp_type: offer.sdp_type,
                sdp: offer.sdp.clone(),
            };
            let candidate = CandidateInit {
                candidate: "candidate:1 1 udp 2122260223 127.0.0.1 5000 typ host".to_owned(),
                ..Default::default()
            };
            assert_eq!(
                listener
                    .add_remote_candidate(&RemoteCandidate {
                        version: SIGNAL_VERSION,
                        generation: listener.generation(),
                        candidate,
                    })
                    .await
                    .expect("early candidate"),
                CandidateOutcome::Queued
            );
            let sanitized =
                sanitize_sdp(&remote.sdp, &listener.inner.policy, false).expect("sanitize offer");
            let description = RTCSessionDescription::offer(sanitized).expect("offer description");
            let pc = listener.inner.pc().expect("listener pc");
            listener
                .inner
                .begin_remote_description(&offer.fingerprint)
                .expect("begin remote description");
            pc.set_remote_description(description)
                .await
                .expect("set remote offer");
            let error = listener
                .inner
                .fail_remote_description_setup(
                    &offer.fingerprint,
                    RtcError::Webrtc("prepared setup failed".to_owned()),
                )
                .await;
            assert!(matches!(error, RtcError::Webrtc(_)), "{error}");
            assert_eq!(listener.connection_state(), RtcConnectionState::Failed);
            assert!(listener.inner.closed.load(Ordering::Acquire));
            {
                let remote_state = listener
                    .inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned");
                assert!(remote_state.expected_fingerprint.is_none());
                assert!(
                    remote_state.early_candidates.is_empty(),
                    "terminal shutdown must clear queued early candidates"
                );
                assert!(!remote_state.installed);
            }
            assert!(matches!(
                listener
                    .accept_remote_description(&remote, &offer.fingerprint)
                    .await,
                Err(RtcError::Closed)
            ));
            assert!(matches!(
                listener.inner.begin_remote_description(&offer.fingerprint),
                Err(RtcError::Closed)
            ));
            let _ = listener.close().await;
            let _ = connector.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn remote_description_stack_failure_after_partial_apply_fails_closed() {
            let connector = host_only_session(750, SessionRole::Connector).await;
            let listener = host_only_session(750, SessionRole::Listener).await;
            let offer = connector.create_offer().await.expect("offer");
            let mut stripped = String::new();
            let mut removed = 0usize;
            for line in offer.sdp.split_inclusive('\n') {
                if line.trim_start().starts_with("a=mid:") {
                    removed += 1;
                    continue;
                }
                stripped.push_str(line);
            }
            assert!(removed > 0, "offer SDP has no a=mid line: {}", offer.sdp);
            let remote = RemoteDescription {
                version: offer.version,
                generation: offer.generation,
                sdp_type: offer.sdp_type,
                sdp: stripped,
            };
            let candidate = CandidateInit {
                candidate: "candidate:1 1 udp 2122260223 127.0.0.1 5000 typ host".to_owned(),
                ..Default::default()
            };
            assert_eq!(
                listener
                    .add_remote_candidate(&RemoteCandidate {
                        version: SIGNAL_VERSION,
                        generation: listener.generation(),
                        candidate,
                    })
                    .await
                    .expect("early candidate"),
                CandidateOutcome::Queued
            );
            let error = listener
                .accept_remote_description(&remote, &offer.fingerprint)
                .await
                .expect_err("stack must reject offer without mid");
            assert!(matches!(error, RtcError::InvalidSdp(_)), "{error:?}");
            assert_eq!(listener.connection_state(), RtcConnectionState::Failed);
            assert!(listener.inner.closed.load(Ordering::Acquire));
            {
                let remote_state = listener
                    .inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned");
                assert!(remote_state.expected_fingerprint.is_none());
                assert!(
                    remote_state.early_candidates.is_empty(),
                    "terminal shutdown must clear queued early candidates"
                );
                assert!(!remote_state.installed);
            }
            let retry = listener
                .accept_remote_description(&remote, &offer.fingerprint)
                .await;
            assert!(matches!(retry, Err(RtcError::Closed)), "{retry:?}");
            let _ = listener.close().await;
            let _ = connector.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn remote_description_pre_apply_validation_errors_remain_retryable() {
            let connector = host_only_session(751, SessionRole::Connector).await;
            let listener = host_only_session(751, SessionRole::Listener).await;
            let offer = connector.create_offer().await.expect("offer");
            let malformed = RemoteDescription {
                version: offer.version,
                generation: offer.generation,
                sdp_type: offer.sdp_type,
                sdp: "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n".to_owned(),
            };
            let invalid = listener
                .accept_remote_description(&malformed, &offer.fingerprint)
                .await
                .expect_err("missing ICE credentials must fail before stack apply");
            assert!(matches!(invalid, RtcError::InvalidSdp(_)), "{invalid:?}");
            assert_ne!(listener.connection_state(), RtcConnectionState::Failed);
            assert!(!listener.inner.closed.load(Ordering::Acquire));
            assert!(
                listener
                    .inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned")
                    .expected_fingerprint
                    .is_none()
            );

            let mut parts: Vec<String> = offer
                .fingerprint
                .value
                .split(':')
                .map(str::to_owned)
                .collect();
            let first = u8::from_str_radix(&parts[0], 16).expect("hex fingerprint byte");
            parts[0] = format!("{:02X}", first ^ 0xFF);
            let wrong = DtlsFingerprint::new("sha-256", parts.join(":")).expect("wrong fp");
            let remote = RemoteDescription {
                version: offer.version,
                generation: offer.generation,
                sdp_type: offer.sdp_type,
                sdp: offer.sdp.clone(),
            };
            let mismatch = listener.accept_remote_description(&remote, &wrong).await;
            assert!(
                matches!(mismatch, Err(RtcError::FingerprintMismatch)),
                "{mismatch:?}"
            );
            assert_ne!(listener.connection_state(), RtcConnectionState::Failed);
            assert!(!listener.inner.closed.load(Ordering::Acquire));
            assert!(
                listener
                    .inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned")
                    .expected_fingerprint
                    .is_none()
            );

            let answer = listener
                .accept_remote_description(&remote, &offer.fingerprint)
                .await
                .expect("valid retry after pre-apply validation failures")
                .expect("listener answer");
            assert_eq!(answer.sdp_type, SdpType::Answer);
            assert!(!listener.inner.closed.load(Ordering::Acquire));
            let _ = listener.close().await;
            let _ = connector.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn late_gathering_and_candidate_error_after_close_are_ignored() {
            let strict = local_loopback_session(760).await;
            while strict
                .inner
                .signaling_rx
                .try_lock()
                .expect("signaling receiver")
                .try_recv()
                .is_ok()
            {}
            strict.close().await.expect("close strict local");
            assert_eq!(strict.connection_state(), RtcConnectionState::Closed);
            strict
                .inner
                .handle_gathering_state(RTCIceGatheringState::Complete);
            strict
                .inner
                .handle_candidate_error(RTCPeerConnectionIceErrorEvent {
                    error_code: 701,
                    error_text: "late candidate error".to_owned(),
                    url: "stun:127.0.0.1:3478".to_owned(),
                    ..Default::default()
                });
            strict
                .inner
                .record_local_violation(LocalPolicyViolation::PeerReflexiveLocalPath);
            strict.inner.fail_closed("late fail closed after close");
            assert_eq!(strict.connection_state(), RtcConnectionState::Closed);
            assert!(strict.inner.local_policy_error().is_none());
            assert!(
                strict
                    .inner
                    .signaling_rx
                    .try_lock()
                    .expect("signaling receiver")
                    .try_recv()
                    .is_err(),
                "late callbacks after close must not queue signaling events"
            );

            let relay_policy =
                NetworkPolicy::new(StunOption::Disabled, TurnMode::Matrix, true, IpFamily::Any)
                    .unwrap();
            let relay = RtcSession::new_listener(
                AdapterConfig::loopback_for_tests(Generation::new(761), relay_policy)
                    .with_network_consent(true)
                    .with_turn_provider(Arc::new(StaticTurnProvider)),
            )
            .await
            .expect("relay-only listener");
            while relay
                .inner
                .signaling_rx
                .try_lock()
                .expect("signaling receiver")
                .try_recv()
                .is_ok()
            {}
            relay.close().await.expect("close relay-only");
            relay
                .inner
                .handle_gathering_state(RTCIceGatheringState::Complete);
            relay
                .inner
                .handle_candidate_error(RTCPeerConnectionIceErrorEvent {
                    error_code: 701,
                    error_text: "late relay candidate error".to_owned(),
                    url: "turn:127.0.0.1:3478?transport=udp".to_owned(),
                    ..Default::default()
                });
            relay
                .inner
                .fail_closed("late relay fail closed after close");
            assert_eq!(relay.connection_state(), RtcConnectionState::Closed);
            assert!(relay.inner.local_policy_error().is_none());
            assert!(
                relay
                    .inner
                    .signaling_rx
                    .try_lock()
                    .expect("signaling receiver")
                    .try_recv()
                    .is_err(),
                "late relay callbacks after close must not queue signaling events"
            );
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn ensure_control_channel_rejects_terminal_state_with_populated_slot() {
            let session = host_only_session(762, SessionRole::Connector).await;
            let pc = session.inner.pc().expect("connector pc");
            assert!(
                session
                    .inner
                    .control
                    .lock()
                    .expect("control mutex poisoned")
                    .is_some(),
                "connector build populates the control slot"
            );
            session
                .inner
                .record_local_violation(LocalPolicyViolation::PeerReflexiveLocalPath);
            let error = session
                .inner
                .ensure_control_channel(&pc)
                .await
                .expect_err("populated control slot must not hide a terminal policy error");
            assert!(
                matches!(
                    error,
                    RtcError::LocalPolicy(LocalPolicyViolation::PeerReflexiveLocalPath)
                ),
                "{error}"
            );
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn create_offer_aborts_on_close_or_policy_race_after_await() {
            let close_session = host_only_session(763, SessionRole::Connector).await;
            let close_pause = Arc::new(StreamCreatePause {
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            });
            *close_session
                .inner
                .create_offer_pause
                .lock()
                .expect("create offer pause mutex poisoned") = Some(Arc::clone(&close_pause));
            let create = {
                let session = close_session.clone();
                tokio::spawn(async move { session.create_offer().await })
            };
            tokio::time::timeout(Duration::from_secs(2), close_pause.entered.notified())
                .await
                .expect("create_offer did not reach the post-await pause");
            assert!(close_session.inner.offer_reserved.load(Ordering::Acquire));
            assert!(!close_session.inner.offer_created.load(Ordering::Acquire));
            close_session.close().await.expect("close");
            close_pause.release.notify_one();
            let result = create.await.unwrap();
            assert!(matches!(result, Err(RtcError::Closed)), "{result:?}");
            assert_eq!(close_session.connection_state(), RtcConnectionState::Closed);
            assert!(!close_session.inner.offer_created.load(Ordering::Acquire));
            assert!(
                !close_session.inner.offer_reserved.load(Ordering::Acquire),
                "pre-mutation close race must release the offer reservation"
            );

            let policy_session = host_only_session(764, SessionRole::Connector).await;
            let policy_pause = Arc::new(StreamCreatePause {
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            });
            *policy_session
                .inner
                .create_offer_pause
                .lock()
                .expect("create offer pause mutex poisoned") = Some(Arc::clone(&policy_pause));
            let create = {
                let session = policy_session.clone();
                tokio::spawn(async move { session.create_offer().await })
            };
            tokio::time::timeout(Duration::from_secs(2), policy_pause.entered.notified())
                .await
                .expect("create_offer did not reach the policy race pause");
            policy_session
                .inner
                .record_local_violation(LocalPolicyViolation::PeerReflexiveLocalPath);
            policy_pause.release.notify_one();
            let result = create.await.unwrap();
            assert!(
                matches!(
                    result,
                    Err(RtcError::LocalPolicy(
                        LocalPolicyViolation::PeerReflexiveLocalPath
                    ))
                ),
                "{result:?}"
            );
            assert!(policy_session.inner.closed.load(Ordering::Acquire));
            assert!(!policy_session.inner.offer_created.load(Ordering::Acquire));
            assert!(!policy_session.inner.offer_reserved.load(Ordering::Acquire));
            let _ = policy_session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn accept_remote_description_aborts_on_close_and_policy_races_after_stack_install() {
            for close_race in [false, true] {
                let connector = host_only_session(765, SessionRole::Connector).await;
                let listener = local_loopback_session(765).await;
                let offer = connector.create_offer().await.expect("offer");
                let remote = RemoteDescription {
                    version: offer.version,
                    generation: offer.generation,
                    sdp_type: offer.sdp_type,
                    sdp: offer.sdp.clone(),
                };
                let expected = offer.fingerprint.clone();
                let pause = Arc::new(StreamCreatePause {
                    entered: tokio::sync::Notify::new(),
                    release: tokio::sync::Notify::new(),
                });
                *listener
                    .inner
                    .accept_remote_description_pause
                    .lock()
                    .expect("accept remote description pause mutex poisoned") =
                    Some(Arc::clone(&pause));
                let accept = {
                    let listener = listener.clone();
                    tokio::spawn(async move {
                        listener.accept_remote_description(&remote, &expected).await
                    })
                };
                tokio::time::timeout(Duration::from_secs(2), pause.entered.notified())
                    .await
                    .expect("accept_remote_description did not reach the post-await pause");
                {
                    let remote_state = listener
                        .inner
                        .remote
                        .lock()
                        .expect("remote description mutex poisoned");
                    assert!(remote_state.expected_fingerprint.is_some());
                    assert!(!remote_state.installed);
                }
                if close_race {
                    listener.close().await.expect("close listener");
                } else {
                    listener
                        .inner
                        .record_local_violation(LocalPolicyViolation::PeerReflexiveLocalPath);
                }
                pause.release.notify_one();
                let result = accept.await.unwrap();
                if close_race {
                    assert!(matches!(result, Err(RtcError::Closed)), "{result:?}");
                    assert_eq!(listener.connection_state(), RtcConnectionState::Closed);
                } else {
                    assert!(
                        matches!(
                            result,
                            Err(RtcError::LocalPolicy(
                                LocalPolicyViolation::PeerReflexiveLocalPath
                            ))
                        ),
                        "{result:?}"
                    );
                    assert_eq!(listener.connection_state(), RtcConnectionState::Failed);
                }
                assert!(listener.inner.closed.load(Ordering::Acquire));
                assert!(
                    listener.inner.local_policy_error().is_none() == close_race,
                    "close race must not record a local policy error"
                );
                {
                    let remote_state = listener
                        .inner
                        .remote
                        .lock()
                        .expect("remote description mutex poisoned");
                    assert!(remote_state.expected_fingerprint.is_none());
                    assert!(!remote_state.installed);
                }
                let _ = listener.close().await;
                let _ = connector.close().await;
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn answer_rejected_until_offer_commit_succeeds() {
            let session = host_only_session(766, SessionRole::Connector).await;
            let pause = Arc::new(StreamCreatePause {
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            });
            *session
                .inner
                .create_offer_pause
                .lock()
                .expect("create offer pause mutex poisoned") = Some(Arc::clone(&pause));
            let create = {
                let session = session.clone();
                tokio::spawn(async move { session.create_offer().await })
            };
            tokio::time::timeout(Duration::from_secs(2), pause.entered.notified())
                .await
                .expect("create_offer did not reach the reservation pause");
            assert!(session.inner.offer_reserved.load(Ordering::Acquire));
            assert!(
                !session.inner.offer_created.load(Ordering::Acquire),
                "in-progress reservation must not publish offer_created"
            );
            let expected = DtlsFingerprint::new(
                "sha-256",
                "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F",
            )
            .unwrap();
            let answer = RemoteDescription {
                version: SIGNAL_VERSION,
                generation: session.generation(),
                sdp_type: SdpType::Answer,
                sdp: String::new(),
            };
            assert!(matches!(
                session.accept_remote_description(&answer, &expected).await,
                Err(RtcError::OfferNotCreated)
            ));
            pause.release.notify_one();
            let offer = create.await.unwrap().expect("offer after release");
            assert_eq!(offer.sdp_type, SdpType::Offer);
            assert!(session.inner.offer_created.load(Ordering::Acquire));
            let retry = session.accept_remote_description(&answer, &expected).await;
            assert!(
                matches!(retry, Err(RtcError::InvalidSdp(_))),
                "committed offer must move past the offer_created check: {retry:?}"
            );
            let _ = session.close().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn concurrent_close_and_peer_lost_wait_for_full_shutdown() {
            let session = host_only_session(760, SessionRole::Connector).await;
            fake_verified_admission(&session);
            let stream1 = session.create_stream_channel(1).await.expect("stream 1");
            let stream2 = session.create_stream_channel(2).await.expect("stream 2");
            assert_eq!(session.active_stream_count(), 2);
            assert!(session.reserved_stream_bytes() > 0);

            let gate = Arc::new(TestGate::new());
            *session
                .inner
                .shutdown_test_gate
                .lock()
                .expect("shutdown test gate mutex poisoned") = Some(Arc::clone(&gate));

            let closer = {
                let session = session.clone();
                tokio::spawn(async move { session.close().await })
            };
            // The shutdown owner has claimed the resources and is paused before
            // closing them; both callers must wait for the full cleanup.
            gate.reached.wait().await;
            let peer_lost = {
                let session = session.clone();
                tokio::spawn(async move { session.mark_peer_lost().await })
            };
            tokio::task::yield_now().await;
            assert!(
                !closer.is_finished(),
                "close returned before cleanup finished"
            );
            assert!(
                !peer_lost.is_finished(),
                "mark_peer_lost returned before cleanup finished"
            );
            assert!(!stream1.is_closed());
            assert!(!stream2.is_closed());
            assert_eq!(session.active_stream_count(), 2);

            gate.release.wait().await;
            closer.await.unwrap().expect("close");
            peer_lost.await.unwrap().expect("peer lost");
            assert!(stream1.is_closed());
            assert!(stream2.is_closed());
            assert_eq!(session.active_stream_count(), 0);
            assert_eq!(session.reserved_stream_bytes(), 0);
            assert!(
                session
                    .inner
                    .streams
                    .lock()
                    .expect("stream bookkeeping mutex poisoned")
                    .channels
                    .is_empty()
            );
            assert!(
                session
                    .inner
                    .pc
                    .lock()
                    .expect("peer connection mutex poisoned")
                    .is_none()
            );
            assert!(matches!(
                session.connection_state(),
                RtcConnectionState::Failed | RtcConnectionState::Closed
            ));
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn cancelled_shutdown_caller_does_not_orphan_channels() {
            let session = host_only_session(770, SessionRole::Connector).await;
            fake_verified_admission(&session);
            let stream = session.create_stream_channel(3).await.expect("stream");
            assert_eq!(session.active_stream_count(), 1);
            assert!(session.reserved_stream_bytes() > 0);

            let gate = Arc::new(TestGate::new());
            *session
                .inner
                .shutdown_test_gate
                .lock()
                .expect("shutdown test gate mutex poisoned") = Some(Arc::clone(&gate));

            let first = {
                let session = session.clone();
                tokio::spawn(async move { session.close().await })
            };
            gate.reached.wait().await;
            first.abort();
            let join = first.await;
            assert!(join.is_err(), "first caller should be cancelled");
            assert!(
                !stream.is_closed(),
                "cleanup should still be paused before closing resources"
            );

            let second = {
                let session = session.clone();
                tokio::spawn(async move { session.close().await })
            };
            tokio::task::yield_now().await;
            assert!(
                !second.is_finished(),
                "later close returned before the in-flight cleanup completed"
            );
            gate.release.wait().await;
            second.await.unwrap().expect("close");
            assert!(stream.is_closed());
            assert_eq!(session.active_stream_count(), 0);
            assert_eq!(session.reserved_stream_bytes(), 0);
            assert!(
                session
                    .inner
                    .streams
                    .lock()
                    .expect("stream bookkeeping mutex poisoned")
                    .channels
                    .is_empty()
            );
            assert!(
                session
                    .inner
                    .pc
                    .lock()
                    .expect("peer connection mutex poisoned")
                    .is_none()
            );
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn add_remote_candidate_rechecks_closed_under_remote_mutex() {
            let session = host_only_session(780, SessionRole::Listener).await;
            let queued = CandidateInit {
                candidate: "candidate:1 1 udp 2122260223 127.0.0.1 5000 typ host".to_owned(),
                ..Default::default()
            };
            assert_eq!(
                session
                    .add_remote_candidate(&RemoteCandidate {
                        version: SIGNAL_VERSION,
                        generation: session.generation(),
                        candidate: queued,
                    })
                    .await
                    .expect("early candidate"),
                CandidateOutcome::Queued
            );

            let gate = Arc::new(TestGate::new());
            *session
                .inner
                .candidate_pre_lock_gate
                .lock()
                .expect("candidate test gate mutex poisoned") = Some(Arc::clone(&gate));

            let racing_candidate = {
                let session = session.clone();
                tokio::spawn(async move {
                    session
                        .add_remote_candidate(&RemoteCandidate {
                            version: SIGNAL_VERSION,
                            generation: session.generation(),
                            candidate: CandidateInit {
                                candidate: "candidate:2 1 udp 2122260223 127.0.0.1 5001 typ host"
                                    .to_owned(),
                                ..Default::default()
                            },
                        })
                        .await
                })
            };
            // The candidate has passed the early closed check and is paused
            // before acquiring the remote mutex.
            gate.reached.wait().await;
            session.close().await.expect("close");
            assert!(session.inner.closed.load(Ordering::Acquire));
            assert!(
                session
                    .inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned")
                    .early_candidates
                    .is_empty()
            );

            gate.release.wait().await;
            let result = racing_candidate.await.unwrap();
            assert!(matches!(result, Err(RtcError::Closed)), "{result:?}");
            assert!(
                session
                    .inner
                    .remote
                    .lock()
                    .expect("remote description mutex poisoned")
                    .early_candidates
                    .is_empty()
            );
        }
    }
}

#[cfg(feature = "webrtc-backend")]
pub use crate::channels::Channel;
#[cfg(feature = "webrtc-backend")]
pub use backend::RtcSession;
