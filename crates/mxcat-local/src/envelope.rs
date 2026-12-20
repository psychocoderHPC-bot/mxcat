// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Typed direct signaling envelopes and session-level ICE accounting.
//!
//! Envelopes mirror the v1 direct signaling semantics: discovery, offer,
//! reservation, busy/reject, grant, SDP offer/answer (inline or fragmented),
//! ICE candidates/done, cancel and close. Fields are explicit and
//! `deny_unknown_fields` rejects peer-supplied target addresses or other
//! unexpected extensions.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use mxcat_protocol::{
    AttemptId, Availability, DurationMs, IceCandidate, IceGeneration, InstanceId,
    MAX_DTLS_FINGERPRINTS, MAX_HANDSHAKE_LIMIT_MS, MAX_HEARTBEAT_MS, MAX_INLINE_SDP_BYTES,
    MAX_LEASE_TIMEOUT_MS, MAX_RETRY_AFTER_MS, MessageId, PROTOCOL_VERSION, Port, ProtocolError,
    RefusalReason, RequestId, ServiceMode, ServiceName, SessionId, reject_duplicate_json_keys,
    validate_candidate_count, validate_control_payload_len,
};

/// Wiring name of the direct signaling ALPN and protocol version.
pub const PROTOCOL_KIND: &str = "mxcat-direct";

/// Local grant authorization method (certificate mutual TLS identity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocalAuthMethod {
    /// Verified client certificate identity bound to the TLS channel.
    CertificateV1,
}

impl LocalAuthMethod {
    /// Canonical wire identifier shared with `mxcat-protocol` and the local HELLO.
    pub const ID: &'static str = "local-mtls-v1";

    /// Canonical wire name.
    pub const fn as_str(self) -> &'static str {
        Self::ID
    }

    /// Parse the only accepted local grant authorization method.
    ///
    /// Matrix `device-v1`, reserved TOTP identifiers, and the legacy
    /// `certificate-v1` spelling are rejected.
    pub fn parse(value: &str) -> Result<Self, ProtocolError> {
        mxcat_protocol::local::LocalAuthorizationMethod::parse(value)?;
        Ok(Self::CertificateV1)
    }
}

impl Serialize for LocalAuthMethod {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for LocalAuthMethod {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// Direct signaling envelope kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeKind {
    /// Request service availability; exact service required.
    Discover,
    /// Listener availability response; never reserves capacity.
    Offer,
    /// Reserve the selected offer; never carries a target address.
    Reserve,
    /// Exclusive service is busy.
    Busy,
    /// Stable refusal or error response.
    Reject,
    /// Session grant bound to the authenticated TLS stream.
    Grant,
    /// Connector SDP offer bound to a session and attempt.
    RtcOffer,
    /// Listener SDP answer bound to a session and attempt.
    RtcAnswer,
    /// Batched ICE candidates for a session, attempt and generation.
    Ice,
    /// End of ICE candidates for a session, attempt and generation.
    IceDone,
    /// Cancel an in-progress attempt; best effort.
    Cancel,
    /// Close an established session; best effort.
    Close,
}

impl EnvelopeKind {
    /// Stable wire kind name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discover => "discover",
            Self::Offer => "offer",
            Self::Reserve => "reserve",
            Self::Busy => "busy",
            Self::Reject => "reject",
            Self::Grant => "grant",
            Self::RtcOffer => "rtc_offer",
            Self::RtcAnswer => "rtc_answer",
            Self::Ice => "ice",
            Self::IceDone => "ice_done",
            Self::Cancel => "cancel",
            Self::Close => "close",
        }
    }
}

/// Envelope sender role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeRole {
    /// Connector (client certificate, requester).
    Connector,
    /// Listener (server certificate, service owner).
    Listener,
}

/// Typed direct signaling envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// Protocol major version, must be 1.
    pub v: u16,
    /// Envelope kind.
    pub kind: EnvelopeKind,
    /// Unique logical message identifier (128-bit lowercase hex).
    pub id: MessageId,
    /// Exact selected service name.
    pub service: ServiceName,
    /// Correlation identifier referencing the prior envelope id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<RequestId>,
    /// Fresh listener generation identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<InstanceId>,
    /// Fresh connect attempt identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<AttemptId>,
    /// Fresh granted session identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionId>,
    /// Configured service port advertised in an offer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<Port>,
    /// Service sharing mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ServiceMode>,
    /// Listener availability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability: Option<Availability>,
    /// Stable busy or refusal reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<RefusalReason>,
    /// Optional bounded retry delay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<DurationMs>,
    /// Local authorization method marker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<LocalAuthMethod>,
    /// Grant handshake reservation deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_limit_ms: Option<DurationMs>,
    /// Granted heartbeat interval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_ms: Option<DurationMs>,
    /// Granted lease timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_timeout_ms: Option<DurationMs>,
    /// Inline SDP text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdp: Option<mxcat_protocol::SdpText>,
    /// Fragmented SDP part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdp_fragment: Option<mxcat_protocol::SdpFragment>,
    /// DTLS fingerprints matching the SDP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dtls_fingerprints: Option<Vec<mxcat_protocol::DtlsFingerprint>>,
    /// Batched ICE candidates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidates: Option<Vec<IceCandidate>>,
    /// ICE generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ice_generation: Option<IceGeneration>,
}

const ENVELOPE_FIELDS: usize = 18;

impl Envelope {
    /// Start a fresh envelope with a new random message id.
    pub fn new(kind: EnvelopeKind, service: ServiceName) -> Result<Self, crate::error::LocalError> {
        Ok(Self {
            v: PROTOCOL_VERSION,
            kind,
            id: fresh_message_id()?,
            service,
            request_id: None,
            instance: None,
            attempt: None,
            session: None,
            port: None,
            mode: None,
            availability: None,
            reason: None,
            retry_after_ms: None,
            auth_method: None,
            handshake_limit_ms: None,
            heartbeat_ms: None,
            lease_timeout_ms: None,
            sdp: None,
            sdp_fragment: None,
            dtls_fingerprints: None,
            candidates: None,
            ice_generation: None,
        })
    }

    /// Fresh discovery request for an exact service name.
    pub fn discover(service: ServiceName) -> Result<Self, crate::error::LocalError> {
        Self::new(EnvelopeKind::Discover, service)
    }

    fn present_fields(&self) -> [(&'static str, bool); ENVELOPE_FIELDS] {
        [
            ("request_id", self.request_id.is_some()),
            ("instance", self.instance.is_some()),
            ("attempt", self.attempt.is_some()),
            ("session", self.session.is_some()),
            ("port", self.port.is_some()),
            ("mode", self.mode.is_some()),
            ("availability", self.availability.is_some()),
            ("reason", self.reason.is_some()),
            ("retry_after_ms", self.retry_after_ms.is_some()),
            ("auth_method", self.auth_method.is_some()),
            ("handshake_limit_ms", self.handshake_limit_ms.is_some()),
            ("heartbeat_ms", self.heartbeat_ms.is_some()),
            ("lease_timeout_ms", self.lease_timeout_ms.is_some()),
            ("sdp", self.sdp.is_some()),
            ("sdp_fragment", self.sdp_fragment.is_some()),
            ("dtls_fingerprints", self.dtls_fingerprints.is_some()),
            ("candidates", self.candidates.is_some()),
            ("ice_generation", self.ice_generation.is_some()),
        ]
    }

    /// Validate envelope version, ids, per-kind presence, bounds and encoded
    /// logical size.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.v != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.v));
        }
        self.id.validate()?;
        self.service.validate()?;
        if let Some(request_id) = &self.request_id {
            request_id.validate()?;
        }
        if let Some(instance) = &self.instance {
            instance.validate()?;
        }
        if let Some(attempt) = &self.attempt {
            attempt.validate()?;
        }
        if let Some(session) = &self.session {
            session.validate()?;
        }
        let fields = self.present_fields();
        match self.kind {
            EnvelopeKind::Discover => {
                check_presence(&fields, &[], &[])?;
            }
            EnvelopeKind::Offer => {
                check_presence(
                    &fields,
                    &["request_id", "instance", "port", "mode", "availability"],
                    &["request_id", "instance", "port", "mode", "availability"],
                )?;
                self.port
                    .ok_or(ProtocolError::MissingField("port"))?
                    .validate()?;
            }
            EnvelopeKind::Reserve => {
                check_presence(
                    &fields,
                    &["request_id", "instance", "attempt"],
                    &["request_id", "instance", "attempt"],
                )?;
            }
            EnvelopeKind::Busy => {
                check_presence(
                    &fields,
                    &["request_id", "instance", "reason"],
                    &["request_id", "instance", "reason", "retry_after_ms"],
                )?;
                if self.reason != Some(RefusalReason::Busy) {
                    return Err(ProtocolError::InvalidField("reason"));
                }
                self.validate_retry_after()?;
            }
            EnvelopeKind::Reject => {
                check_presence(
                    &fields,
                    &["request_id", "instance", "reason"],
                    &["request_id", "instance", "reason", "retry_after_ms"],
                )?;
                let reason = self.reason.ok_or(ProtocolError::MissingField("reason"))?;
                if reason == RefusalReason::Busy {
                    return Err(ProtocolError::InvalidField("reason"));
                }
                self.validate_retry_after()?;
            }
            EnvelopeKind::Grant => {
                check_presence(
                    &fields,
                    &[
                        "request_id",
                        "instance",
                        "attempt",
                        "session",
                        "auth_method",
                        "handshake_limit_ms",
                        "heartbeat_ms",
                        "lease_timeout_ms",
                    ],
                    &[
                        "request_id",
                        "instance",
                        "attempt",
                        "session",
                        "auth_method",
                        "handshake_limit_ms",
                        "heartbeat_ms",
                        "lease_timeout_ms",
                    ],
                )?;
                if self.auth_method != Some(LocalAuthMethod::CertificateV1) {
                    return Err(ProtocolError::InvalidField("auth_method"));
                }
                let handshake = self
                    .handshake_limit_ms
                    .ok_or(ProtocolError::MissingField("handshake_limit_ms"))?;
                if handshake.as_millis() == 0 || handshake.as_millis() > MAX_HANDSHAKE_LIMIT_MS {
                    return Err(ProtocolError::InvalidField("handshake_limit_ms"));
                }
                let heartbeat = self
                    .heartbeat_ms
                    .ok_or(ProtocolError::MissingField("heartbeat_ms"))?;
                if heartbeat.as_millis() == 0 || heartbeat.as_millis() > MAX_HEARTBEAT_MS {
                    return Err(ProtocolError::InvalidField("heartbeat_ms"));
                }
                let lease = self
                    .lease_timeout_ms
                    .ok_or(ProtocolError::MissingField("lease_timeout_ms"))?;
                if lease.as_millis() == 0
                    || lease.as_millis() > MAX_LEASE_TIMEOUT_MS
                    || heartbeat.as_millis() >= lease.as_millis()
                {
                    return Err(ProtocolError::InvalidField("lease_timeout_ms"));
                }
            }
            EnvelopeKind::RtcOffer | EnvelopeKind::RtcAnswer => {
                check_presence(
                    &fields,
                    &["session", "attempt", "dtls_fingerprints"],
                    &[
                        "session",
                        "attempt",
                        "sdp",
                        "sdp_fragment",
                        "dtls_fingerprints",
                    ],
                )?;
                match (&self.sdp, &self.sdp_fragment) {
                    (Some(sdp), None) => {
                        if sdp.len() > MAX_INLINE_SDP_BYTES {
                            return Err(ProtocolError::Oversized {
                                what: "inline SDP",
                                size: sdp.len(),
                                limit: MAX_INLINE_SDP_BYTES,
                            });
                        }
                    }
                    (None, Some(fragment)) => fragment.validate()?,
                    (Some(_), Some(_)) => {
                        return Err(ProtocolError::ForbiddenField("sdp_fragment"));
                    }
                    (None, None) => return Err(ProtocolError::MissingField("sdp")),
                }
                let fingerprints = self
                    .dtls_fingerprints
                    .as_ref()
                    .ok_or(ProtocolError::MissingField("dtls_fingerprints"))?;
                if fingerprints.is_empty() {
                    return Err(ProtocolError::InvalidField("dtls_fingerprints"));
                }
                if fingerprints.len() > MAX_DTLS_FINGERPRINTS {
                    return Err(ProtocolError::Oversized {
                        what: "dtls_fingerprints",
                        size: fingerprints.len(),
                        limit: MAX_DTLS_FINGERPRINTS,
                    });
                }
                for fingerprint in fingerprints {
                    fingerprint.validate()?;
                }
            }
            EnvelopeKind::Ice => {
                check_presence(
                    &fields,
                    &["session", "attempt", "ice_generation", "candidates"],
                    &["session", "attempt", "ice_generation", "candidates"],
                )?;
                let candidates = self
                    .candidates
                    .as_ref()
                    .ok_or(ProtocolError::MissingField("candidates"))?;
                if candidates.is_empty() {
                    return Err(ProtocolError::InvalidField("candidates"));
                }
                validate_candidate_count(candidates.len())?;
                for candidate in candidates {
                    candidate.validate()?;
                }
            }
            EnvelopeKind::IceDone => {
                check_presence(
                    &fields,
                    &["session", "attempt", "ice_generation"],
                    &["session", "attempt", "ice_generation"],
                )?;
            }
            EnvelopeKind::Cancel => {
                check_presence(&fields, &["attempt"], &["attempt"])?;
            }
            EnvelopeKind::Close => {
                check_presence(&fields, &["session"], &["session"])?;
            }
        }
        let encoded = serde_json::to_vec(self).map_err(|_| ProtocolError::EncodingFailed)?;
        validate_control_payload_len(encoded.len())?;
        Ok(())
    }

    fn validate_retry_after(&self) -> Result<(), ProtocolError> {
        if let Some(retry) = self.retry_after_ms
            && (retry.as_millis() == 0 || retry.as_millis() > MAX_RETRY_AFTER_MS)
        {
            return Err(ProtocolError::InvalidField("retry_after_ms"));
        }
        Ok(())
    }

    /// Check that the sender role may emit this envelope kind.
    pub fn validate_for_role(&self, role: EnvelopeRole) -> Result<(), ProtocolError> {
        self.validate()?;
        let allowed = match role {
            EnvelopeRole::Connector => matches!(
                self.kind,
                EnvelopeKind::Discover
                    | EnvelopeKind::Reserve
                    | EnvelopeKind::RtcOffer
                    | EnvelopeKind::Ice
                    | EnvelopeKind::IceDone
                    | EnvelopeKind::Cancel
                    | EnvelopeKind::Close
            ),
            EnvelopeRole::Listener => matches!(
                self.kind,
                EnvelopeKind::Offer
                    | EnvelopeKind::Busy
                    | EnvelopeKind::Reject
                    | EnvelopeKind::Grant
                    | EnvelopeKind::RtcAnswer
                    | EnvelopeKind::Ice
                    | EnvelopeKind::IceDone
                    | EnvelopeKind::Cancel
                    | EnvelopeKind::Close
            ),
        };
        if allowed {
            Ok(())
        } else {
            Err(ProtocolError::WrongRole)
        }
    }

    /// Encode validated envelope to bounded UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| ProtocolError::EncodingFailed)?;
        validate_control_payload_len(bytes.len())?;
        Ok(bytes)
    }

    /// Parse bounded envelope JSON bytes and validate explicitly.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        validate_control_payload_len(bytes.len())?;
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ProtocolError::MalformedJson("invalid UTF-8".to_string()))?;
        reject_duplicate_json_keys(bytes)?;
        let envelope: Self = serde_json::from_str(text)
            .map_err(|_| ProtocolError::MalformedJson("invalid envelope".to_string()))?;
        envelope.validate()?;
        Ok(envelope)
    }
}

fn check_presence(
    fields: &[(&'static str, bool)],
    required: &[&'static str],
    allowed: &[&'static str],
) -> Result<(), ProtocolError> {
    for &(name, present) in fields {
        if present && !allowed.contains(&name) {
            return Err(ProtocolError::ForbiddenField(name));
        }
    }
    for &name in required {
        let present = fields
            .iter()
            .find(|(field, _)| *field == name)
            .is_some_and(|(_, present)| *present);
        if !present {
            return Err(ProtocolError::MissingField(name));
        }
    }
    Ok(())
}

/// Cumulative per-session, attempt and ICE generation candidate accounting.
#[derive(Debug, Clone)]
pub struct IceTracker {
    session: SessionId,
    attempt: AttemptId,
    generation: Option<IceGeneration>,
    candidates: usize,
    done: bool,
}

impl IceTracker {
    /// Bind a tracker to one session and attempt.
    pub fn new(session: SessionId, attempt: AttemptId) -> Self {
        Self {
            session,
            attempt,
            generation: None,
            candidates: 0,
            done: false,
        }
    }

    /// Account one ICE or ICE_DONE envelope.
    pub fn accept(&mut self, envelope: &Envelope) -> Result<(), ProtocolError> {
        envelope.validate()?;
        if !matches!(envelope.kind, EnvelopeKind::Ice | EnvelopeKind::IceDone) {
            return Err(ProtocolError::WrongMessageKind);
        }
        if envelope.session.as_ref() != Some(&self.session)
            || envelope.attempt.as_ref() != Some(&self.attempt)
        {
            return Err(ProtocolError::FieldMismatch("session"));
        }
        let generation = envelope
            .ice_generation
            .ok_or(ProtocolError::MissingField("ice_generation"))?;
        match self.generation {
            Some(current) if current != generation => {
                return Err(ProtocolError::IceGenerationMismatch);
            }
            None => self.generation = Some(generation),
            Some(_) => {}
        }
        if self.done {
            return Err(ProtocolError::IceAlreadyDone);
        }
        match envelope.kind {
            EnvelopeKind::Ice => {
                let candidates = envelope
                    .candidates
                    .as_ref()
                    .ok_or(ProtocolError::MissingField("candidates"))?;
                let next = self
                    .candidates
                    .checked_add(candidates.len())
                    .ok_or(ProtocolError::CandidateLimitExceeded)?;
                validate_candidate_count(next)?;
                self.candidates = next;
            }
            EnvelopeKind::IceDone => {
                self.done = true;
            }
            _ => unreachable!("kind checked above"),
        }
        Ok(())
    }

    /// Active generation, if any.
    pub fn generation(&self) -> Option<IceGeneration> {
        self.generation
    }

    /// Cumulative accepted candidate count.
    pub fn candidate_count(&self) -> usize {
        self.candidates
    }

    /// Whether ICE_DONE was accepted.
    pub fn is_done(&self) -> bool {
        self.done
    }
}

/// Generate a fresh 128-bit lowercase-hex message id.
pub fn fresh_message_id() -> Result<MessageId, crate::error::LocalError> {
    let id = random_hex_id()?;
    MessageId::new(&id).map_err(|_| crate::error::LocalError::Randomness)
}

/// Generate a fresh 128-bit lowercase-hex request id.
pub fn fresh_request_id() -> Result<RequestId, crate::error::LocalError> {
    let id = random_hex_id()?;
    RequestId::new(&id).map_err(|_| crate::error::LocalError::Randomness)
}

/// Generate a fresh 128-bit lowercase-hex listener instance id.
pub fn fresh_instance_id() -> Result<InstanceId, crate::error::LocalError> {
    let id = random_hex_id()?;
    InstanceId::new(&id).map_err(|_| crate::error::LocalError::Randomness)
}

/// Generate a fresh 128-bit lowercase-hex attempt id.
pub fn fresh_attempt_id() -> Result<AttemptId, crate::error::LocalError> {
    let id = random_hex_id()?;
    AttemptId::new(&id).map_err(|_| crate::error::LocalError::Randomness)
}

/// Generate a fresh 128-bit lowercase-hex session id.
pub fn fresh_session_id() -> Result<SessionId, crate::error::LocalError> {
    let id = random_hex_id()?;
    SessionId::new(&id).map_err(|_| crate::error::LocalError::Randomness)
}

fn random_hex_id() -> Result<String, crate::error::LocalError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| crate::error::LocalError::Randomness)?;
    Ok(hex::encode(bytes))
}
