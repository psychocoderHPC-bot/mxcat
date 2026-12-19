// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Authenticated direct signaling framing and local wire messages.
//!
//! Local direct signaling uses one mutually authenticated TLS stream per
//! connector attempt with ALPN `mxcat-signal/1` and four-byte big-endian
//! length-prefixed UTF-8 JSON frames capped at 32 KiB before allocation. The
//! logical message ceiling remains the 16 KiB control payload limit.
//!
//! [`LocalMessage`] mirrors the versioned service-message semantics without a
//! Matrix recipient device identifier and with an explicit local authorization
//! method. Unknown fields, including a Matrix `to` field, are rejected.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::limits::{
    MAX_CLOCK_SKEW_MS, MAX_DTLS_FINGERPRINTS, MAX_HANDSHAKE_LIMIT_MS, MAX_HEARTBEAT_MS,
    MAX_INLINE_SDP_BYTES, MAX_LEASE_TIMEOUT_MS, MAX_RETRY_AFTER_MS, validate_candidate_count,
    validate_control_payload_len, validate_ttl_ms,
};
use crate::messages::{
    AttemptId, Availability, DurationMs, IceCandidate, IceGeneration, InstanceId, MessageId,
    MessageKind, Port, RefusalReason, RequestId, ServiceMode, ServiceName, SessionId, TimestampMs,
    validate_not_reserved_totp_identifier,
};
use crate::sdp::{DtlsFingerprint, SdpFragment, SdpText};
use crate::{PROTOCOL_VERSION, ProtocolError};

/// ALPN protocol identifier for the authenticated direct signaling stream.
pub const SIGNAL_ALPN: &str = "mxcat-signal/1";
/// ALPN protocol identifier as bytes for TLS configuration.
pub const SIGNAL_ALPN_BYTES: &[u8] = b"mxcat-signal/1";
/// Size of the big-endian frame length prefix in bytes.
pub const SIGNAL_FRAME_LENGTH_BYTES: usize = 4;
/// Maximum signaling frame size before allocation (32 KiB).
pub const MAX_SIGNAL_FRAME_BYTES: usize = 32 * 1024;
/// Maximum concurrent pending local signaling handshakes.
pub const MAX_PENDING_SIGNAL_HANDSHAKES: usize = 8;

/// Default local wire authorization method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LocalAuthorizationMethod {
    /// Mutual TLS certificate identity; never Matrix `device-v1`.
    #[default]
    LocalMtlsV1,
}

impl LocalAuthorizationMethod {
    /// Canonical wire identifier.
    pub const ID: &'static str = "local-mtls-v1";

    /// Parse a local authorization method identifier.
    ///
    /// Reserved TOTP identifiers fail with the existing reserved-TOTP error.
    /// Matrix `device-v1` and unknown methods are unsupported for local mode.
    pub fn parse(value: &str) -> Result<Self, ProtocolError> {
        if value == "totp-v1" {
            return Err(ProtocolError::UnsupportedAuthorizationMethod(
                value.to_owned(),
            ));
        }
        validate_not_reserved_totp_identifier(value)?;
        match value {
            Self::ID => Ok(Self::LocalMtlsV1),
            other => Err(ProtocolError::UnsupportedAuthorizationMethod(
                other.to_owned(),
            )),
        }
    }

    /// Canonical wire identifier string.
    pub const fn as_str(self) -> &'static str {
        Self::ID
    }
}

impl fmt::Display for LocalAuthorizationMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LocalAuthorizationMethod {
    type Err = ProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for LocalAuthorizationMethod {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for LocalAuthorizationMethod {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// Decode a four-byte big-endian signaling frame length prefix.
///
/// Zero-length frames and frames above [`MAX_SIGNAL_FRAME_BYTES`] are rejected
/// before payload allocation.
pub fn decode_signal_length(
    header: [u8; SIGNAL_FRAME_LENGTH_BYTES],
) -> Result<usize, ProtocolError> {
    let len = u32::from_be_bytes(header);
    if len == 0 {
        return Err(ProtocolError::InvalidSignalFrame("zero length"));
    }
    let len = usize::try_from(len).map_err(|_| ProtocolError::Oversized {
        what: "signal frame",
        size: usize::MAX,
        limit: MAX_SIGNAL_FRAME_BYTES,
    })?;
    if len > MAX_SIGNAL_FRAME_BYTES {
        return Err(ProtocolError::Oversized {
            what: "signal frame",
            size: len,
            limit: MAX_SIGNAL_FRAME_BYTES,
        });
    }
    Ok(len)
}

/// Encode one UTF-8 JSON payload as a four-byte length-prefixed frame.
pub fn encode_signal_frame(payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if payload.is_empty() {
        return Err(ProtocolError::InvalidSignalFrame("empty payload"));
    }
    if payload.len() > MAX_SIGNAL_FRAME_BYTES {
        return Err(ProtocolError::Oversized {
            what: "signal frame",
            size: payload.len(),
            limit: MAX_SIGNAL_FRAME_BYTES,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| ProtocolError::Oversized {
        what: "signal frame",
        size: payload.len(),
        limit: MAX_SIGNAL_FRAME_BYTES,
    })?;
    let mut output = Vec::with_capacity(SIGNAL_FRAME_LENGTH_BYTES + payload.len());
    output.extend_from_slice(&len.to_be_bytes());
    output.extend_from_slice(payload);
    Ok(output)
}

/// Validate a complete header and payload pair exactly matching the declared
/// length, returning the payload slice.
pub fn decode_signal_frame(
    header: [u8; SIGNAL_FRAME_LENGTH_BYTES],
    payload: &[u8],
) -> Result<&[u8], ProtocolError> {
    let len = decode_signal_length(header)?;
    if payload.len() < len {
        return Err(ProtocolError::IncompleteSignalFrame);
    }
    if payload.len() > len {
        return Err(ProtocolError::InvalidSignalFrame("trailing bytes"));
    }
    Ok(payload)
}

/// Incremental bounded decoder for length-prefixed signaling frames.
#[derive(Debug, Default)]
pub struct SignalFrameDecoder {
    header: [u8; SIGNAL_FRAME_LENGTH_BYTES],
    header_len: usize,
    expected: Option<usize>,
    payload: Vec<u8>,
}

impl SignalFrameDecoder {
    /// Create an empty frame decoder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of buffered partial-frame bytes.
    pub fn pending(&self) -> usize {
        self.header_len + self.payload.len()
    }

    /// Whether the decoder is between frames.
    pub fn is_idle(&self) -> bool {
        self.header_len == 0 && self.expected.is_none() && self.payload.is_empty()
    }

    /// Feed a chunk of bytes and return all complete frames it finished.
    ///
    /// Frame lengths are validated before payload allocation. Bytes belonging
    /// to a frame that is not yet complete remain buffered.
    pub fn push(&mut self, mut input: &[u8]) -> Result<Vec<Vec<u8>>, ProtocolError> {
        let mut frames = Vec::new();
        while !input.is_empty() {
            if self.expected.is_none() {
                let needed = SIGNAL_FRAME_LENGTH_BYTES - self.header_len;
                let take = needed.min(input.len());
                self.header[self.header_len..self.header_len + take]
                    .copy_from_slice(&input[..take]);
                self.header_len += take;
                input = &input[take..];
                if self.header_len < SIGNAL_FRAME_LENGTH_BYTES {
                    continue;
                }
                let len = match decode_signal_length(self.header) {
                    Ok(len) => len,
                    Err(error) => {
                        self.header = [0; SIGNAL_FRAME_LENGTH_BYTES];
                        self.header_len = 0;
                        self.expected = None;
                        self.payload.clear();
                        return Err(error);
                    }
                };
                self.expected = Some(len);
                self.payload.clear();
                self.payload.reserve(len);
                if input.is_empty() {
                    break;
                }
            }
            let len = self.expected.ok_or(ProtocolError::IncompleteSignalFrame)?;
            let have = self.payload.len();
            let take = (len - have).min(input.len());
            self.payload.extend_from_slice(&input[..take]);
            input = &input[take..];
            if self.payload.len() == len {
                frames.push(std::mem::take(&mut self.payload));
                self.expected = None;
                self.header = [0; SIGNAL_FRAME_LENGTH_BYTES];
                self.header_len = 0;
            }
        }
        Ok(frames)
    }

    /// Reject a partial frame at stream end.
    pub fn finish(&mut self) -> Result<(), ProtocolError> {
        if self.is_idle() {
            Ok(())
        } else {
            Err(ProtocolError::IncompleteSignalFrame)
        }
    }
}

/// Protocol v1 local service signaling message.
///
/// Mirrors the Matrix service-message semantics without a recipient Matrix
/// device identifier and with the local authorization method. Unknown fields
/// (including `to`) are rejected by serde, and [`Self::validate`] enforces
/// per-kind field presence, freshness inputs and the 16 KiB logical ceiling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalMessage {
    /// Major protocol version; must be [`PROTOCOL_VERSION`].
    pub v: u16,
    /// Message kind.
    pub kind: MessageKind,
    /// Unique logical message identifier.
    pub id: MessageId,
    /// Service name; omitted only for list discovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceName>,
    /// Sender wall-clock timestamp.
    pub sent_ms: TimestampMs,
    /// Message TTL in milliseconds (1..=30_000).
    pub ttl_ms: DurationMs,
    /// Correlates a reply to a prior message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<RequestId>,
    /// Listener generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<InstanceId>,
    /// One connect attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<AttemptId>,
    /// Granted session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionId>,
    /// Offer service name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<ServiceName>,
    /// Offer TCP port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<Port>,
    /// Offer sharing mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ServiceMode>,
    /// Offer availability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability: Option<Availability>,
    /// Busy or reject reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<RefusalReason>,
    /// Optional busy/reject retry delay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<DurationMs>,
    /// Required local authorization method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_method: Option<LocalAuthorizationMethod>,
    /// Handshake reservation deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_limit_ms: Option<DurationMs>,
    /// Heartbeat interval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_ms: Option<DurationMs>,
    /// Lease timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_timeout_ms: Option<DurationMs>,
    /// Inline SDP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdp: Option<SdpText>,
    /// Fragmented SDP part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdp_fragment: Option<SdpFragment>,
    /// DTLS fingerprints matching the SDP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dtls_fingerprints: Option<Vec<DtlsFingerprint>>,
    /// Batched ICE candidates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidates: Option<Vec<IceCandidate>>,
    /// ICE generation for candidates or `ice_done`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ice_generation: Option<IceGeneration>,
}

const LOCAL_MESSAGE_FIELDS: usize = 20;

impl LocalMessage {
    fn present_fields(&self) -> [(&'static str, bool); LOCAL_MESSAGE_FIELDS] {
        [
            ("service", self.service.is_some()),
            ("request_id", self.request_id.is_some()),
            ("instance", self.instance.is_some()),
            ("attempt", self.attempt.is_some()),
            ("session", self.session.is_some()),
            ("name", self.name.is_some()),
            ("port", self.port.is_some()),
            ("mode", self.mode.is_some()),
            ("availability", self.availability.is_some()),
            ("reason", self.reason.is_some()),
            ("retry_after_ms", self.retry_after_ms.is_some()),
            ("authorization_method", self.authorization_method.is_some()),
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

    /// Validate version, envelope, per-kind fields, payload values and encoded
    /// logical message size.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.v != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.v));
        }
        self.id.validate()?;
        if let Some(service) = &self.service {
            service.validate()?;
        }
        validate_ttl_ms(self.ttl_ms.as_millis())?;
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
        self.validate_kind()?;
        self.validate_encoded_size()
    }

    fn validate_kind(&self) -> Result<(), ProtocolError> {
        let fields = self.present_fields();
        match self.kind {
            MessageKind::Discover => {
                check_presence(&fields, &[], &["service"])?;
            }
            MessageKind::Offer => {
                check_presence(
                    &fields,
                    &[
                        "service",
                        "request_id",
                        "instance",
                        "name",
                        "port",
                        "mode",
                        "availability",
                    ],
                    &[
                        "service",
                        "request_id",
                        "instance",
                        "name",
                        "port",
                        "mode",
                        "availability",
                    ],
                )?;
                if self.name.as_ref() != self.service.as_ref() {
                    return Err(ProtocolError::FieldMismatch("name"));
                }
                let port = self.port.ok_or(ProtocolError::MissingField("port"))?;
                port.validate()?;
            }
            MessageKind::Reserve => {
                check_presence(
                    &fields,
                    &["service", "request_id", "instance"],
                    &["service", "request_id", "instance"],
                )?;
            }
            MessageKind::Busy => {
                check_presence(
                    &fields,
                    &["service", "request_id", "instance", "reason"],
                    &[
                        "service",
                        "request_id",
                        "instance",
                        "reason",
                        "retry_after_ms",
                    ],
                )?;
                let reason = self.reason.ok_or(ProtocolError::MissingField("reason"))?;
                if reason != RefusalReason::Busy {
                    return Err(ProtocolError::InvalidField("reason"));
                }
                self.validate_retry_after()?;
            }
            MessageKind::Reject => {
                check_presence(
                    &fields,
                    &["service", "request_id", "instance", "reason"],
                    &[
                        "service",
                        "request_id",
                        "instance",
                        "reason",
                        "retry_after_ms",
                    ],
                )?;
                let reason = self.reason.ok_or(ProtocolError::MissingField("reason"))?;
                if reason == RefusalReason::Busy {
                    return Err(ProtocolError::InvalidField("reason"));
                }
                self.validate_retry_after()?;
            }
            MessageKind::Grant => {
                check_presence(
                    &fields,
                    &[
                        "service",
                        "request_id",
                        "instance",
                        "session",
                        "authorization_method",
                        "handshake_limit_ms",
                        "heartbeat_ms",
                        "lease_timeout_ms",
                    ],
                    &[
                        "service",
                        "request_id",
                        "instance",
                        "session",
                        "authorization_method",
                        "handshake_limit_ms",
                        "heartbeat_ms",
                        "lease_timeout_ms",
                    ],
                )?;
                let method = self
                    .authorization_method
                    .ok_or(ProtocolError::MissingField("authorization_method"))?;
                if method != LocalAuthorizationMethod::LocalMtlsV1 {
                    return Err(ProtocolError::UnsupportedAuthorizationMethod(
                        method.to_string(),
                    ));
                }
                let handshake = self
                    .handshake_limit_ms
                    .ok_or(ProtocolError::MissingField("handshake_limit_ms"))?;
                if handshake.is_zero() || handshake.as_millis() > MAX_HANDSHAKE_LIMIT_MS {
                    return Err(ProtocolError::InvalidField("handshake_limit_ms"));
                }
                let heartbeat = self
                    .heartbeat_ms
                    .ok_or(ProtocolError::MissingField("heartbeat_ms"))?;
                if heartbeat.is_zero() || heartbeat.as_millis() > MAX_HEARTBEAT_MS {
                    return Err(ProtocolError::InvalidField("heartbeat_ms"));
                }
                let lease = self
                    .lease_timeout_ms
                    .ok_or(ProtocolError::MissingField("lease_timeout_ms"))?;
                if lease.is_zero()
                    || lease.as_millis() > MAX_LEASE_TIMEOUT_MS
                    || heartbeat.as_millis() >= lease.as_millis()
                {
                    return Err(ProtocolError::InvalidField("lease_timeout_ms"));
                }
            }
            MessageKind::RtcOffer | MessageKind::RtcAnswer => {
                check_presence(
                    &fields,
                    &["service", "session", "attempt", "dtls_fingerprints"],
                    &[
                        "service",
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
            MessageKind::Ice => {
                check_presence(
                    &fields,
                    &[
                        "service",
                        "session",
                        "attempt",
                        "ice_generation",
                        "candidates",
                    ],
                    &[
                        "service",
                        "session",
                        "attempt",
                        "ice_generation",
                        "candidates",
                    ],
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
            MessageKind::IceDone => {
                check_presence(
                    &fields,
                    &["service", "session", "attempt", "ice_generation"],
                    &["service", "session", "attempt", "ice_generation"],
                )?;
            }
            MessageKind::Cancel => {
                check_presence(&fields, &["service", "attempt"], &["service", "attempt"])?;
            }
            MessageKind::Close => {
                check_presence(&fields, &["service", "session"], &["service", "session"])?;
            }
        }
        Ok(())
    }

    fn validate_retry_after(&self) -> Result<(), ProtocolError> {
        if let Some(retry) = self.retry_after_ms
            && (retry.is_zero() || retry.as_millis() > MAX_RETRY_AFTER_MS)
        {
            return Err(ProtocolError::InvalidField("retry_after_ms"));
        }
        Ok(())
    }

    fn validate_encoded_size(&self) -> Result<(), ProtocolError> {
        let bytes = serde_json::to_vec(self).map_err(|_| ProtocolError::EncodingFailed)?;
        validate_control_payload_len(bytes.len())
    }

    /// Validate message constraints and freshness at an injected wall clock.
    pub fn validate_freshness(&self, now_ms: TimestampMs) -> Result<(), ProtocolError> {
        self.validate()?;
        check_freshness(self.sent_ms, self.ttl_ms, now_ms)
    }

    /// Whether the message is fresh at `now_ms`.
    pub fn is_fresh(&self, now_ms: TimestampMs) -> bool {
        self.validate_freshness(now_ms).is_ok()
    }

    /// Validate that `sender` is allowed to send this message kind.
    pub fn validate_for_role(
        &self,
        sender: crate::messages::PeerRole,
    ) -> Result<(), ProtocolError> {
        self.validate()?;
        let allowed = match sender {
            crate::messages::PeerRole::Connector => matches!(
                self.kind,
                MessageKind::Discover
                    | MessageKind::Reserve
                    | MessageKind::RtcOffer
                    | MessageKind::Ice
                    | MessageKind::IceDone
                    | MessageKind::Cancel
                    | MessageKind::Close
            ),
            crate::messages::PeerRole::Listener => matches!(
                self.kind,
                MessageKind::Offer
                    | MessageKind::Busy
                    | MessageKind::Reject
                    | MessageKind::Grant
                    | MessageKind::RtcAnswer
                    | MessageKind::Ice
                    | MessageKind::IceDone
                    | MessageKind::Cancel
                    | MessageKind::Close
            ),
        };
        if allowed {
            Ok(())
        } else {
            Err(ProtocolError::WrongRole)
        }
    }

    /// Parse bounded JSON bytes, then run explicit validation.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        validate_control_payload_len(bytes.len())?;
        let message: Self = serde_json::from_slice(bytes)
            .map_err(|err| ProtocolError::MalformedJson(err.to_string()))?;
        message.validate()?;
        Ok(message)
    }

    /// Parse bounded JSON text, then run explicit validation.
    pub fn from_json_str(text: &str) -> Result<Self, ProtocolError> {
        validate_control_payload_len(text.len())?;
        let message: Self = serde_json::from_str(text)
            .map_err(|err| ProtocolError::MalformedJson(err.to_string()))?;
        message.validate()?;
        Ok(message)
    }

    /// Validate and serialize to bounded control JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| ProtocolError::EncodingFailed)?;
        validate_control_payload_len(bytes.len())?;
        Ok(bytes)
    }

    /// Validate and serialize to bounded control JSON text.
    pub fn to_json_string(&self) -> Result<String, ProtocolError> {
        let bytes = self.to_json_bytes()?;
        String::from_utf8(bytes).map_err(|_| ProtocolError::EncodingFailed)
    }

    /// Validate and encode as one length-prefixed signaling frame.
    pub fn to_signal_frame(&self) -> Result<Vec<u8>, ProtocolError> {
        let json = self.to_json_bytes()?;
        encode_signal_frame(&json)
    }

    /// Decode one complete length-prefixed signaling frame and validate it.
    pub fn from_signal_frame(frame: &[u8]) -> Result<Self, ProtocolError> {
        if frame.len() < SIGNAL_FRAME_LENGTH_BYTES {
            return Err(ProtocolError::IncompleteSignalFrame);
        }
        let header = [frame[0], frame[1], frame[2], frame[3]];
        let payload = decode_signal_frame(header, &frame[SIGNAL_FRAME_LENGTH_BYTES..])?;
        Self::from_json_bytes(payload)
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

fn check_freshness(
    sent_ms: TimestampMs,
    ttl_ms: DurationMs,
    now_ms: TimestampMs,
) -> Result<(), ProtocolError> {
    let sent = sent_ms.as_millis();
    let now = now_ms.as_millis();
    if sent > now && sent - now > MAX_CLOCK_SKEW_MS {
        return Err(ProtocolError::ClockSkew(MAX_CLOCK_SKEW_MS));
    }
    let deadline = sent
        .saturating_add(ttl_ms.as_millis())
        .saturating_add(MAX_CLOCK_SKEW_MS);
    if now > deadline {
        return Err(ProtocolError::Expired);
    }
    Ok(())
}
