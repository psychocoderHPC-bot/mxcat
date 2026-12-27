// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Validated Matrix signaling primitives, service messages and the separate
//! enrollment event family.
//!
//! Wire types implement serde plus an explicit [`Message::validate`] or
//! [`EnrollmentMessage::validate`]. Constraint checks cover field presence per
//! kind, forbidden fields, major versions, TTLs, encoded control payload size
//! and injected-clock freshness/skew.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::limits::{
    MAX_CLOCK_SKEW_MS, MAX_DEVICE_ID_BYTES, MAX_DTLS_FINGERPRINTS, MAX_HANDSHAKE_LIMIT_MS,
    MAX_HEARTBEAT_MS, MAX_ICE_CANDIDATE_BYTES, MAX_INLINE_SDP_BYTES, MAX_LEASE_TIMEOUT_MS,
    MAX_RETRY_AFTER_MS, MAX_SERVICE_NAME_LEN, lease_timeout_covers_heartbeats,
    validate_candidate_count, validate_control_payload_len, validate_enrollment_payload_len,
    validate_enrollment_ttl_ms, validate_ttl_ms,
};
use crate::sdp::{DtlsFingerprint, SdpFragment, SdpText};
use crate::strict_json::reject_duplicate_json_keys;
use crate::{PROTOCOL_VERSION, ProtocolError};

/// TOTP-related identifiers reserved until the deferred TOTP design ships.
pub const RESERVED_TOTP_IDENTIFIERS: [&str; 4] = ["2fa", "totp-v1", "--2fa", "--2fa-stdin"];

/// Deserialize a present optional field while rejecting explicit JSON `null`.
///
/// `Option<T>` maps JSON `null` to `None`, which would make a present key
/// indistinguishable from an absent one. `#[serde(default)]` still supplies
/// `None` when the key is omitted.
pub(crate) fn deserialize_present_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    match Option::<T>::deserialize(deserializer)? {
        Some(value) => Ok(Some(value)),
        None => Err(serde::de::Error::custom("optional field must not be null")),
    }
}

/// Whether a string is one of the reserved TOTP identifiers.
pub fn is_reserved_totp_identifier(value: &str) -> bool {
    RESERVED_TOTP_IDENTIFIERS.contains(&value)
}

/// Reject reserved TOTP identifiers as unsupported in v1.
pub fn validate_not_reserved_totp_identifier(value: &str) -> Result<(), ProtocolError> {
    if is_reserved_totp_identifier(value) {
        Err(ProtocolError::ReservedTotp(value.to_owned()))
    } else {
        Ok(())
    }
}

fn validate_hex_id(kind: &'static str, value: &str) -> Result<(), ProtocolError> {
    if value.len() != 32 {
        return Err(ProtocolError::InvalidId {
            kind,
            reason: "length",
        });
    }
    for byte in value.bytes() {
        match byte {
            b'0'..=b'9' | b'a'..=b'f' => {}
            b'A'..=b'F' => {
                return Err(ProtocolError::InvalidId {
                    kind,
                    reason: "not_lowercase_hex",
                });
            }
            _ => {
                return Err(ProtocolError::InvalidId {
                    kind,
                    reason: "non_hex",
                });
            }
        }
    }
    Ok(())
}

macro_rules! define_hex_id {
    ($name:ident, $kind:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// Parse a 128-bit lowercase hexadecimal identifier (32 characters).
            pub fn new(value: &str) -> Result<Self, ProtocolError> {
                validate_hex_id($kind, value)?;
                Ok(Self(value.to_owned()))
            }

            /// Revalidate the stored identifier.
            pub fn validate(&self) -> Result<(), ProtocolError> {
                validate_hex_id($kind, &self.0)
            }

            /// Borrow the lowercase hexadecimal identifier.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = ProtocolError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = String::deserialize(deserializer)?;
                Self::new(&value).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_hex_id!(
    MessageId,
    "message_id",
    "Logical message identifier (128-bit lowercase hex)."
);
define_hex_id!(
    RequestId,
    "request_id",
    "Correlation identifier for a reply."
);
define_hex_id!(
    TransferId,
    "transfer_id",
    "Common identifier of one SDP fragment transfer."
);
define_hex_id!(SessionId, "session_id", "Granted session identifier.");
define_hex_id!(
    ChallengeId,
    "challenge_id",
    "Enrollment challenge identifier (128-bit)."
);
define_hex_id!(
    InstanceId,
    "instance_id",
    "Listener boot/instance generation identifier."
);
define_hex_id!(
    AttemptId,
    "attempt_id",
    "One WebRTC connect attempt identifier."
);

impl From<&MessageId> for RequestId {
    fn from(value: &MessageId) -> Self {
        Self(value.0.clone())
    }
}

impl From<MessageId> for RequestId {
    fn from(value: MessageId) -> Self {
        Self(value.0)
    }
}

impl From<&MessageId> for TransferId {
    fn from(value: &MessageId) -> Self {
        Self(value.0.clone())
    }
}

/// Validated, case-sensitive service name.
///
/// Grammar: `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`. Reserved TOTP identifiers are
/// rejected explicitly until TOTP is implemented.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceName(String);

impl ServiceName {
    /// Parse and validate a service name.
    pub fn new(value: &str) -> Result<Self, ProtocolError> {
        validate_not_reserved_totp_identifier(value)?;
        validate_service_name(value)?;
        Ok(Self(value.to_owned()))
    }

    /// Revalidate the stored service name.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_not_reserved_totp_identifier(&self.0)?;
        validate_service_name(&self.0)
    }

    /// Borrow the service name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_service_name(value: &str) -> Result<(), ProtocolError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SERVICE_NAME_LEN {
        return Err(ProtocolError::InvalidServiceName);
    }
    let first = bytes[0];
    if !first.is_ascii_alphanumeric() {
        return Err(ProtocolError::InvalidServiceName);
    }
    for &byte in &bytes[1..] {
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')) {
            return Err(ProtocolError::InvalidServiceName);
        }
    }
    Ok(())
}

impl fmt::Display for ServiceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ServiceName {
    type Err = ProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl Serialize for ServiceName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ServiceName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::new(&value).map_err(serde::de::Error::custom)
    }
}

/// Opaque safe Matrix device identifier.
///
/// Accepts 1..=255 ASCII bytes from `[A-Za-z0-9._-:@/+=]`, which covers
/// ordinary Matrix device IDs and MXID-adjacent opaque tokens while rejecting
/// whitespace, control, quotes and non-ASCII input. It is a distinct type from
/// [`ServiceName`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(String);

impl DeviceId {
    /// Parse and validate an opaque device identifier.
    pub fn new(value: &str) -> Result<Self, ProtocolError> {
        validate_device_id(value)?;
        Ok(Self(value.to_owned()))
    }

    /// Revalidate the stored device identifier.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_device_id(&self.0)
    }

    /// Borrow the device identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_device_id(value: &str) -> Result<(), ProtocolError> {
    if value.is_empty() || value.len() > MAX_DEVICE_ID_BYTES {
        return Err(ProtocolError::InvalidDeviceId("length"));
    }
    if value == "*" || value.eq_ignore_ascii_case("AllDevices") {
        return Err(ProtocolError::InvalidDeviceId("wildcard"));
    }
    for byte in value.bytes() {
        let ok = byte.is_ascii_alphanumeric()
            || matches!(byte, b'.' | b'_' | b'-' | b':' | b'@' | b'+' | b'/' | b'=');
        if !ok {
            return Err(ProtocolError::InvalidDeviceId("characters"));
        }
    }
    Ok(())
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for DeviceId {
    type Err = ProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl Serialize for DeviceId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for DeviceId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::new(&value).map_err(serde::de::Error::custom)
    }
}

/// Millisecond duration value serialized as a JSON integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DurationMs(u64);

impl DurationMs {
    /// Zero duration.
    pub const ZERO: Self = Self(0);

    /// Zero milliseconds.
    pub const fn zero() -> Self {
        Self(0)
    }

    /// Construct from milliseconds.
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    /// Return milliseconds.
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Whether the duration is zero.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Checked addition.
    pub const fn checked_add(self, other: Self) -> Option<Self> {
        match self.0.checked_add(other.0) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }
}

/// Wall-clock timestamp in Unix milliseconds serialized as a JSON integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TimestampMs(u64);

impl TimestampMs {
    /// Unix epoch.
    pub const EPOCH: Self = Self(0);

    /// Construct from Unix milliseconds.
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    /// Return Unix milliseconds.
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Checked addition of a duration.
    pub const fn checked_add(self, duration: DurationMs) -> Option<Self> {
        match self.0.checked_add(duration.0) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }
}

/// TCP port in `1..=65535`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Port(u16);

impl Port {
    /// Validate a non-zero port.
    pub fn new(value: u16) -> Result<Self, ProtocolError> {
        if value == 0 {
            Err(ProtocolError::InvalidPort)
        } else {
            Ok(Self(value))
        }
    }

    /// Revalidate the port.
    pub fn validate(self) -> Result<(), ProtocolError> {
        if self.0 == 0 {
            Err(ProtocolError::InvalidPort)
        } else {
            Ok(())
        }
    }

    /// Numeric port value.
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl Serialize for Port {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(self.0)
    }
}

impl<'de> Deserialize<'de> for Port {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u16::deserialize(deserializer)?;
        Port::new(value).map_err(serde::de::Error::custom)
    }
}

/// Service sharing mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceMode {
    /// One client at a time.
    Exclusive,
    /// Multiple concurrent clients.
    Multi,
}

/// Advertised listener availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    /// Capacity is currently available.
    Available,
    /// Capacity is currently exhausted.
    Busy,
}

/// Stable reason codes for `busy` and `reject` replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RefusalReason {
    /// Exclusive service is busy; retry later.
    Busy,
    /// No active listener matches the service.
    NoSuchService,
    /// Peer or policy denied the request.
    Denied,
    /// Requested capability is unsupported.
    Unsupported,
    /// Listener generation is stale.
    StaleInstance,
    /// Session or stream capacity is exhausted.
    Capacity,
    /// Malformed or out-of-sequence request.
    Protocol,
    /// Request was cancelled.
    Cancelled,
    /// Service is temporarily unavailable.
    Unavailable,
}

/// Required session authorization method.
///
/// `device-v1` remains the default. `totp-v1` adds the TOTP factor challenge
/// after the verified device/DTLS checks. Reserved TOTP flags and unknown
/// methods are rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AuthorizationMethod {
    /// Verified, explicitly approved Matrix device bound to DTLS.
    #[default]
    DeviceV1,
    /// Matrix TOTP factor authorization (`totp-v1`).
    TotpV1,
}

impl AuthorizationMethod {
    /// Parse an authorization method identifier.
    pub fn parse(value: &str) -> Result<Self, ProtocolError> {
        match value {
            "device-v1" => Ok(Self::DeviceV1),
            "totp-v1" => Ok(Self::TotpV1),
            _ => {
                validate_not_reserved_totp_identifier(value)?;
                Err(ProtocolError::UnsupportedAuthorizationMethod(
                    value.to_owned(),
                ))
            }
        }
    }

    /// Canonical wire identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeviceV1 => "device-v1",
            Self::TotpV1 => "totp-v1",
        }
    }
}

impl fmt::Display for AuthorizationMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthorizationMethod {
    type Err = ProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for AuthorizationMethod {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for AuthorizationMethod {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// Bounded opaque peer key binding used by enrollment.
///
/// Accepts 1..=256 ASCII bytes from `[A-Za-z0-9+/=._:-]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PeerKey(String);

impl PeerKey {
    /// Validate a peer key token.
    pub fn new(value: &str) -> Result<Self, ProtocolError> {
        validate_peer_key(value)?;
        Ok(Self(value.to_owned()))
    }

    /// Revalidate the stored token.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_peer_key(&self.0)
    }

    /// Borrow the token.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_peer_key(value: &str) -> Result<(), ProtocolError> {
    if value.is_empty() || value.len() > 256 {
        return Err(ProtocolError::InvalidPeerKey);
    }
    for byte in value.bytes() {
        let ok = byte.is_ascii_alphanumeric()
            || matches!(byte, b'+' | b'/' | b'=' | b'.' | b'_' | b':' | b'-');
        if !ok {
            return Err(ProtocolError::InvalidPeerKey);
        }
    }
    Ok(())
}

impl fmt::Display for PeerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for PeerKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PeerKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::new(&value).map_err(serde::de::Error::custom)
    }
}

/// Short human-comparable enrollment confirmation phrase.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConfirmationPhrase(String);

impl ConfirmationPhrase {
    /// Validate a short printable confirmation phrase.
    pub fn new(value: &str) -> Result<Self, ProtocolError> {
        validate_confirmation_phrase(value)?;
        Ok(Self(value.to_owned()))
    }

    /// Revalidate the stored phrase.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_confirmation_phrase(&self.0)
    }

    /// Borrow the phrase.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_confirmation_phrase(value: &str) -> Result<(), ProtocolError> {
    if value.is_empty() || value.len() > 64 {
        return Err(ProtocolError::InvalidConfirmationPhrase);
    }
    if value.trim() != value {
        return Err(ProtocolError::InvalidConfirmationPhrase);
    }
    let mut has_alphanumeric = false;
    for ch in value.chars() {
        if !(ch.is_ascii_graphic() || ch == ' ') {
            return Err(ProtocolError::InvalidConfirmationPhrase);
        }
        if ch.is_ascii_alphanumeric() {
            has_alphanumeric = true;
        }
    }
    if !has_alphanumeric {
        return Err(ProtocolError::InvalidConfirmationPhrase);
    }
    Ok(())
}

impl fmt::Display for ConfirmationPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for ConfirmationPhrase {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ConfirmationPhrase {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::new(&value).map_err(serde::de::Error::custom)
    }
}

/// ICE generation identifier shared by a candidate stream and `ice_done`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IceGeneration(u64);

impl IceGeneration {
    /// Construct a generation value.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Numeric generation value.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// One bounded SDP ICE candidate line.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IceCandidate(String);

impl IceCandidate {
    /// Validate a candidate line.
    pub fn new(value: &str) -> Result<Self, ProtocolError> {
        validate_ice_candidate(value)?;
        Ok(Self(value.to_owned()))
    }

    /// Revalidate the stored candidate.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_ice_candidate(&self.0)
    }

    /// Borrow the candidate line.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_ice_candidate(value: &str) -> Result<(), ProtocolError> {
    if value.is_empty() || value.len() > MAX_ICE_CANDIDATE_BYTES {
        return Err(ProtocolError::InvalidField("ice_candidate"));
    }
    if value.trim() != value {
        return Err(ProtocolError::InvalidField("ice_candidate"));
    }
    if !value.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(ProtocolError::InvalidField("ice_candidate"));
    }
    Ok(())
}

impl fmt::Display for IceCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for IceCandidate {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for IceCandidate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::new(&value).map_err(serde::de::Error::custom)
    }
}

/// Signaling sender role used for wrong-role validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerRole {
    /// Connector (WebRTC offerer, service requester).
    Connector,
    /// Listener (service owner, WebRTC answerer).
    Listener,
}

/// Service-message kinds of protocol v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    /// Discovery request; omits `service` only for list discovery.
    Discover,
    /// Listener availability response to a discovery.
    Offer,
    /// Reserve one selected offer; never carries a target host or port.
    Reserve,
    /// Exclusive service is busy; stable reason and optional retry delay.
    Busy,
    /// Request rejected; stable reason and optional retry delay.
    Reject,
    /// Session grant with authorization method and timers.
    Grant,
    /// Connector SDP offer bound to a session and attempt.
    RtcOffer,
    /// Listener SDP answer bound to a session and attempt.
    RtcAnswer,
    /// Batched ICE candidates for a pair and generation.
    Ice,
    /// End of ICE candidates for a pair and generation.
    IceDone,
    /// Best-effort notification for a matching connect attempt.
    Cancel,
    /// Best-effort notification for a matching session.
    Close,
}

impl MessageKind {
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

/// Protocol v1 service signaling message envelope.
///
/// The struct keeps kind-specific optional fields explicit so serde can deny
/// unknown fields, while [`Message::validate`] enforces exact required and
/// forbidden fields per [`MessageKind`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    /// Major protocol version; must be [`PROTOCOL_VERSION`].
    pub v: u16,
    /// Message kind.
    pub kind: MessageKind,
    /// Unique logical message identifier.
    pub id: MessageId,
    /// Recipient Matrix device identifier.
    pub to: DeviceId,
    /// Service name; omitted only for list discovery.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub service: Option<ServiceName>,
    /// Sender wall-clock timestamp.
    pub sent_ms: TimestampMs,
    /// Message TTL in milliseconds (1..=30_000).
    pub ttl_ms: DurationMs,
    /// Correlates a reply to a prior message.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub request_id: Option<RequestId>,
    /// Listener generation.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub instance: Option<InstanceId>,
    /// One connect attempt.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub attempt: Option<AttemptId>,
    /// Granted session.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub session: Option<SessionId>,
    /// Offer service name.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub name: Option<ServiceName>,
    /// Offer TCP port.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub port: Option<Port>,
    /// Offer sharing mode.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub mode: Option<ServiceMode>,
    /// Offer availability.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub availability: Option<Availability>,
    /// Busy or reject reason.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub reason: Option<RefusalReason>,
    /// Optional busy/reject retry delay.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub retry_after_ms: Option<DurationMs>,
    /// Required authorization method.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub authorization_method: Option<AuthorizationMethod>,
    /// Handshake reservation deadline.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub handshake_limit_ms: Option<DurationMs>,
    /// Heartbeat interval.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub heartbeat_ms: Option<DurationMs>,
    /// Lease timeout.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub lease_timeout_ms: Option<DurationMs>,
    /// Inline SDP.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub sdp: Option<SdpText>,
    /// Fragmented SDP part.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub sdp_fragment: Option<SdpFragment>,
    /// DTLS fingerprints matching the SDP.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub dtls_fingerprints: Option<Vec<DtlsFingerprint>>,
    /// Batched ICE candidates.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub candidates: Option<Vec<IceCandidate>>,
    /// ICE generation for candidates or `ice_done`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub ice_generation: Option<IceGeneration>,
}

const MESSAGE_FIELDS: usize = 20;

impl Message {
    fn present_fields(&self) -> [(&'static str, bool); MESSAGE_FIELDS] {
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

    /// Validate version, envelope, per-kind field presence, payload values and
    /// encoded control payload size.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.v != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.v));
        }
        self.id.validate()?;
        self.to.validate()?;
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
                if !matches!(
                    method,
                    AuthorizationMethod::DeviceV1 | AuthorizationMethod::TotpV1
                ) {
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
                    || !lease_timeout_covers_heartbeats(heartbeat.as_millis(), lease.as_millis())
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
    ///
    /// The sender may be at most [`MAX_CLOCK_SKEW_MS`] ahead of `now_ms`.
    /// Messages remain fresh through `sent_ms + ttl_ms + MAX_CLOCK_SKEW_MS`.
    pub fn validate_freshness(&self, now_ms: TimestampMs) -> Result<(), ProtocolError> {
        self.validate()?;
        check_freshness(self.sent_ms, self.ttl_ms, now_ms)
    }

    /// Whether the message is fresh at `now_ms` (see [`Self::validate_freshness`]).
    pub fn is_fresh(&self, now_ms: TimestampMs) -> bool {
        self.validate_freshness(now_ms).is_ok()
    }

    /// Validate that `sender` is allowed to send this message kind.
    pub fn validate_for_role(&self, sender: PeerRole) -> Result<(), ProtocolError> {
        self.validate()?;
        let allowed = match sender {
            PeerRole::Connector => matches!(
                self.kind,
                MessageKind::Discover
                    | MessageKind::Reserve
                    | MessageKind::RtcOffer
                    | MessageKind::Ice
                    | MessageKind::IceDone
                    | MessageKind::Cancel
                    | MessageKind::Close
            ),
            PeerRole::Listener => matches!(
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
        reject_duplicate_json_keys(bytes)?;
        let message: Self = serde_json::from_slice(bytes)
            .map_err(|err| ProtocolError::MalformedJson(err.to_string()))?;
        message.validate()?;
        Ok(message)
    }

    /// Parse bounded JSON text, then run explicit validation.
    pub fn from_json_str(text: &str) -> Result<Self, ProtocolError> {
        Self::from_json_bytes(text.as_bytes())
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

/// Per-pair ICE batch state enforcing one generation and the 64-candidate cap.
#[derive(Debug, Clone)]
pub struct IceBatchState {
    session: SessionId,
    attempt: AttemptId,
    generation: Option<IceGeneration>,
    candidates: usize,
    done: bool,
}

impl IceBatchState {
    /// Create state bound to one session and attempt pair.
    pub fn new(session: SessionId, attempt: AttemptId) -> Self {
        Self {
            session,
            attempt,
            generation: None,
            candidates: 0,
            done: false,
        }
    }

    /// Validate and account one `ice` or `ice_done` message.
    pub fn accept(&mut self, message: &Message) -> Result<(), ProtocolError> {
        message.validate()?;
        if !matches!(message.kind, MessageKind::Ice | MessageKind::IceDone) {
            return Err(ProtocolError::WrongMessageKind);
        }
        if message.session.as_ref() != Some(&self.session) {
            return Err(ProtocolError::FieldMismatch("session"));
        }
        if message.attempt.as_ref() != Some(&self.attempt) {
            return Err(ProtocolError::FieldMismatch("attempt"));
        }
        let generation = message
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
        match message.kind {
            MessageKind::Ice => {
                let candidates = message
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
            MessageKind::IceDone => {
                self.done = true;
            }
            _ => unreachable!("kind checked above"),
        }
        Ok(())
    }

    /// Active ICE generation, if a message was accepted.
    pub fn generation(&self) -> Option<IceGeneration> {
        self.generation
    }

    /// Cumulative accepted candidate count for the active generation.
    pub fn candidate_count(&self) -> usize {
        self.candidates
    }

    /// Whether `ice_done` was accepted.
    pub fn is_done(&self) -> bool {
        self.done
    }
}

/// Independent enrollment event kinds from the encrypted enrollment family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentKind {
    /// Requester asks a listener for access and names the approver.
    EnrollmentRequest,
    /// Listener challenges both devices with bindings and a confirmation phrase.
    EnrollmentChallenge,
    /// Approver explicitly accepts the challenge.
    EnrollmentApproval,
    /// Approver explicitly declines the challenge.
    EnrollmentDenial,
    /// Listener returns confirmation to the requester after persisting access.
    EnrollmentConfirmed,
    /// Owner designates a listener approver.
    ApproverAdd,
    /// Owner removes a listener approver.
    ApproverRemove,
}

impl EnrollmentKind {
    /// Stable wire kind name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EnrollmentRequest => "enrollment_request",
            Self::EnrollmentChallenge => "enrollment_challenge",
            Self::EnrollmentApproval => "enrollment_approval",
            Self::EnrollmentDenial => "enrollment_denial",
            Self::EnrollmentConfirmed => "enrollment_confirmed",
            Self::ApproverAdd => "approver_add",
            Self::ApproverRemove => "approver_remove",
        }
    }
}

/// Separate encrypted enrollment event family (design section 4.2).
///
/// Enrollment events have independent kinds, no `service` field, a 120-second
/// TTL ceiling, bounded control payload, 128-bit challenge and an explicit
/// `single_use: true` marker for single-use decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentMessage {
    /// Major protocol version; must be [`PROTOCOL_VERSION`].
    pub v: u16,
    /// Enrollment event kind.
    pub kind: EnrollmentKind,
    /// Unique logical message identifier.
    pub id: MessageId,
    /// Recipient Matrix device identifier.
    pub to: DeviceId,
    /// Sender wall-clock timestamp.
    pub sent_ms: TimestampMs,
    /// Enrollment TTL in milliseconds (1..=120_000).
    pub ttl_ms: DurationMs,
    /// Request correlation identifier.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub request_id: Option<RequestId>,
    /// Listener boot generation.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub instance: Option<InstanceId>,
    /// 128-bit enrollment challenge.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub challenge: Option<ChallengeId>,
    /// Requesting Matrix device.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub requester_device: Option<DeviceId>,
    /// Requesting verified device key binding.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub requester_key: Option<PeerKey>,
    /// Named authorized approver or approver being added/removed.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub approver: Option<DeviceId>,
    /// Short confirmation phrase displayed on both devices.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub confirmation_phrase: Option<ConfirmationPhrase>,
    /// Explicit single-use marker; must be `true` for decision-bearing kinds.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub single_use: Option<bool>,
}

const ENROLLMENT_FIELDS: usize = 8;

impl EnrollmentMessage {
    fn present_fields(&self) -> [(&'static str, bool); ENROLLMENT_FIELDS] {
        [
            ("request_id", self.request_id.is_some()),
            ("instance", self.instance.is_some()),
            ("challenge", self.challenge.is_some()),
            ("requester_device", self.requester_device.is_some()),
            ("requester_key", self.requester_key.is_some()),
            ("approver", self.approver.is_some()),
            ("confirmation_phrase", self.confirmation_phrase.is_some()),
            ("single_use", self.single_use.is_some()),
        ]
    }

    /// Validate version, TTL, per-kind fields, single-use semantics and
    /// bounded encoded size.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.v != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.v));
        }
        self.id.validate()?;
        self.to.validate()?;
        validate_enrollment_ttl_ms(self.ttl_ms.as_millis())?;
        if let Some(request_id) = &self.request_id {
            request_id.validate()?;
        }
        if let Some(instance) = &self.instance {
            instance.validate()?;
        }
        if let Some(challenge) = &self.challenge {
            challenge.validate()?;
        }
        if let Some(device) = &self.requester_device {
            device.validate()?;
        }
        if let Some(key) = &self.requester_key {
            key.validate()?;
        }
        if let Some(approver) = &self.approver {
            approver.validate()?;
        }
        if let Some(phrase) = &self.confirmation_phrase {
            phrase.validate()?;
        }

        let fields = self.present_fields();
        match self.kind {
            EnrollmentKind::EnrollmentRequest => {
                check_presence(
                    &fields,
                    &[
                        "requester_device",
                        "requester_key",
                        "approver",
                        "single_use",
                    ],
                    &[
                        "requester_device",
                        "requester_key",
                        "approver",
                        "single_use",
                    ],
                )?;
                self.require_single_use()?;
            }
            EnrollmentKind::EnrollmentChallenge => {
                check_presence(
                    &fields,
                    &[
                        "request_id",
                        "instance",
                        "challenge",
                        "requester_device",
                        "requester_key",
                        "approver",
                        "confirmation_phrase",
                        "single_use",
                    ],
                    &[
                        "request_id",
                        "instance",
                        "challenge",
                        "requester_device",
                        "requester_key",
                        "approver",
                        "confirmation_phrase",
                        "single_use",
                    ],
                )?;
                self.require_single_use()?;
            }
            EnrollmentKind::EnrollmentApproval | EnrollmentKind::EnrollmentDenial => {
                check_presence(
                    &fields,
                    &[
                        "request_id",
                        "instance",
                        "challenge",
                        "requester_device",
                        "requester_key",
                        "approver",
                        "single_use",
                    ],
                    &[
                        "request_id",
                        "instance",
                        "challenge",
                        "requester_device",
                        "requester_key",
                        "approver",
                        "single_use",
                    ],
                )?;
                self.require_single_use()?;
            }
            EnrollmentKind::EnrollmentConfirmed => {
                check_presence(
                    &fields,
                    &[
                        "request_id",
                        "instance",
                        "challenge",
                        "approver",
                        "single_use",
                    ],
                    &[
                        "request_id",
                        "instance",
                        "challenge",
                        "approver",
                        "single_use",
                    ],
                )?;
                self.require_single_use()?;
            }
            EnrollmentKind::ApproverAdd | EnrollmentKind::ApproverRemove => {
                check_presence(&fields, &["approver"], &["approver"])?;
            }
        }

        let bytes = serde_json::to_vec(self).map_err(|_| ProtocolError::EncodingFailed)?;
        validate_enrollment_payload_len(bytes.len())
    }

    fn require_single_use(&self) -> Result<(), ProtocolError> {
        match self.single_use {
            Some(true) => Ok(()),
            _ => Err(ProtocolError::SingleUseRequired),
        }
    }

    /// Validate freshness at an injected wall clock with the same 10-second
    /// skew allowance as service messages.
    pub fn validate_freshness(&self, now_ms: TimestampMs) -> Result<(), ProtocolError> {
        self.validate()?;
        check_freshness(self.sent_ms, self.ttl_ms, now_ms)
    }

    /// Whether the enrollment event is fresh at `now_ms`.
    pub fn is_fresh(&self, now_ms: TimestampMs) -> bool {
        self.validate_freshness(now_ms).is_ok()
    }

    /// Parse bounded JSON bytes, then run explicit validation.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        validate_control_payload_len(bytes.len())?;
        reject_duplicate_json_keys(bytes)?;
        let message: Self = serde_json::from_slice(bytes)
            .map_err(|err| ProtocolError::MalformedJson(err.to_string()))?;
        message.validate()?;
        Ok(message)
    }

    /// Parse bounded JSON text, then run explicit validation.
    pub fn from_json_str(text: &str) -> Result<Self, ProtocolError> {
        Self::from_json_bytes(text.as_bytes())
    }

    /// Validate and serialize to bounded enrollment JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| ProtocolError::EncodingFailed)?;
        validate_enrollment_payload_len(bytes.len())?;
        Ok(bytes)
    }

    /// Validate and serialize to bounded enrollment JSON text.
    pub fn to_json_string(&self) -> Result<String, ProtocolError> {
        let bytes = self.to_json_bytes()?;
        String::from_utf8(bytes).map_err(|_| ProtocolError::EncodingFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_accepts_contract_examples() {
        for value in ["foo", "A", "a.b_c-9", "Z9_-."] {
            assert!(ServiceName::new(value).is_ok(), "{value}");
        }
        assert_ne!(
            ServiceName::new("Foo").expect("valid"),
            ServiceName::new("foo").expect("valid")
        );
    }

    #[test]
    fn hex_ids_require_lowercase() {
        let upper = "536FAE05A3B54712804AD74C829898CE";
        assert!(matches!(
            MessageId::new(upper),
            Err(ProtocolError::InvalidId {
                reason: "not_lowercase_hex",
                ..
            })
        ));
    }

    #[test]
    fn reserved_totp_is_rejected() {
        assert_eq!(
            AuthorizationMethod::parse("totp-v1"),
            Ok(AuthorizationMethod::TotpV1)
        );
        for value in RESERVED_TOTP_IDENTIFIERS {
            assert!(matches!(
                ServiceName::new(value),
                Err(ProtocolError::ReservedTotp(_))
            ));
        }
        for value in ["2fa", "--2fa", "--2fa-stdin"] {
            assert!(matches!(
                AuthorizationMethod::parse(value),
                Err(ProtocolError::ReservedTotp(_))
            ));
        }
    }
}
