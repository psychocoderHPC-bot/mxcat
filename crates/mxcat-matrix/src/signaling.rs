// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Authenticated custom to-device signaling envelopes, recipient policy,
//! deduplication and transport-neutral send handling.
//!
//! Payloads are carried inside SDK-encrypted to-device events. This module
//! operates on decrypted bytes plus cryptographically attested sender metadata;
//! it never trusts the raw `sender` field of an event. Enrollment uses a
//! separate event type family from protocol signaling.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde_json::{Map, Value};
use thiserror::Error;

use crate::identity::{DeviceDirectory, DeviceId, DeviceKey, UserId};
use crate::{RandomError, RandomSource, is_lowercase_hex_32};
pub use mxcat_protocol::{EnrollmentKind, EnrollmentMessage as EnrollmentEnvelope};
use mxcat_protocol::{
    EnrollmentMessage, ProtocolError, TimestampMs as ProtoTimestampMs, reject_duplicate_json_keys,
};

/// Canonical protocol v1 event namespace and event types.
pub use crate::event_namespace::{EVENT_NAMESPACE, EVENT_TYPE_ENROLLMENT, EVENT_TYPE_SIGNAL};

/// Maximum decrypted control payload before encryption.
pub const MAX_CONTROL_PAYLOAD: usize = 16 * 1024;
/// Maximum TTL for protocol signaling.
pub const MAX_TTL_MS: u64 = 30_000;
/// Maximum TTL for enrollment envelopes.
pub const MAX_ENROLLMENT_TTL_MS: u64 = 120_000;
/// Allowed clock skew for wall-time freshness.
pub const MAX_CLOCK_SKEW_MS: u64 = 10_000;
/// Minimum deduplication retention for authenticated messages.
///
/// An enrollment message received at the maximum early clock skew can remain
/// fresh through `now + TTL + 2 * skew`, so entries are retained inclusively
/// through that full validity window (140 s at maximum TTL).
pub const DEDUP_TTL_MS: u64 =
    MAX_ENROLLMENT_TTL_MS + MAX_CLOCK_SKEW_MS + mxcat_protocol::DEDUP_MARGIN_MS;
/// Default bounded deduplication capacity.
pub const DEDUP_CAPACITY: usize = 2048;
const _: () = assert!(DEDUP_TTL_MS >= MAX_ENROLLMENT_TTL_MS + 2 * MAX_CLOCK_SKEW_MS);

/// Event family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventFamily {
    Protocol,
    Enrollment,
}

impl EventFamily {
    /// Maps a custom event type to its family.
    #[must_use]
    pub fn from_event_type(event_type: &str) -> Option<Self> {
        match event_type {
            EVENT_TYPE_SIGNAL => Some(Self::Protocol),
            EVENT_TYPE_ENROLLMENT => Some(Self::Enrollment),
            _ => None,
        }
    }

    /// Returns the event type for this family.
    #[must_use]
    pub fn event_type(self) -> &'static str {
        match self {
            Self::Protocol => EVENT_TYPE_SIGNAL,
            Self::Enrollment => EVENT_TYPE_ENROLLMENT,
        }
    }
}

/// 128-bit logical message identifier as lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(String);

impl MessageId {
    /// Parses a lowercase 32-hex-character identifier.
    pub fn parse(value: &str) -> Result<Self, RejectReason> {
        if !is_lowercase_hex_32(value) {
            return Err(RejectReason::MalformedPayload);
        }
        Ok(Self(value.to_owned()))
    }

    /// Generates a fresh random identifier.
    pub fn random(source: &mut dyn RandomSource) -> Result<Self, RejectReason> {
        let mut bytes = [0u8; 16];
        source
            .fill_bytes(&mut bytes)
            .map_err(|RandomError| RejectReason::MalformedPayload)?;
        Ok(Self(hex::encode(bytes)))
    }

    /// Returns the hex text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Protocol message kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolKind {
    Discover,
    Offer,
    Reserve,
    Busy,
    Reject,
    Grant,
    RtcOffer,
    RtcAnswer,
    Ice,
    IceDone,
    Cancel,
    Close,
}

impl ProtocolKind {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "discover" => Self::Discover,
            "offer" => Self::Offer,
            "reserve" => Self::Reserve,
            "busy" => Self::Busy,
            "reject" => Self::Reject,
            "grant" => Self::Grant,
            "rtc_offer" => Self::RtcOffer,
            "rtc_answer" => Self::RtcAnswer,
            "ice" => Self::Ice,
            "ice_done" => Self::IceDone,
            "cancel" => Self::Cancel,
            "close" => Self::Close,
            _ => return None,
        })
    }

    fn as_str(self) -> &'static str {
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

/// Protocol envelope carrying version, logical id, recipient and freshness.
#[derive(Clone, Debug, PartialEq)]
pub struct ProtocolEnvelope {
    pub v: u32,
    pub kind: ProtocolKind,
    pub id: MessageId,
    pub to: DeviceId,
    pub service: Option<String>,
    pub sent_ms: u64,
    pub ttl_ms: u64,
    pub request_id: Option<String>,
    pub instance: Option<String>,
    pub attempt: Option<String>,
    pub session: Option<String>,
    pub extra: BTreeMap<String, Value>,
}

impl ProtocolEnvelope {
    /// Builds an envelope with no optional correlation fields.
    pub fn new(
        kind: ProtocolKind,
        id: MessageId,
        to: DeviceId,
        service: Option<String>,
        sent_ms: u64,
        ttl_ms: u64,
    ) -> Self {
        Self {
            v: 1,
            kind,
            id,
            to,
            service,
            sent_ms,
            ttl_ms,
            request_id: None,
            instance: None,
            attempt: None,
            session: None,
            extra: BTreeMap::new(),
        }
    }
}

/// Why an incoming event was rejected. Messages never contain payload data.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum RejectReason {
    #[error("cleartext to-device message rejected")]
    Cleartext,
    #[error("missing or unknown encryption metadata")]
    MissingEncryption,
    #[error("unsupported encryption algorithm")]
    UnsupportedAlgorithm,
    #[error("forwarded key encryption metadata rejected")]
    ForwardedKey,
    #[error("unknown custom event type")]
    UnknownEventType,
    #[error("wrong recipient device")]
    WrongRecipient,
    #[error("local device message ignored")]
    LocalDeviceIgnored,
    #[error("sender is not the configured Matrix account")]
    UnknownSenderAccount,
    #[error("sender device is not known or not verified")]
    UntrustedSenderDevice,
    #[error("sender key is not linked to a verified device")]
    UnverifiedSender,
    #[error("sender device is not approved for mxcat signaling")]
    UnapprovedSender,
    #[error("sender key does not match the pinned verified key")]
    SenderKeyMismatch,
    #[error("unknown protocol major version")]
    UnknownMajor,
    #[error("unknown message kind")]
    UnknownKind,
    #[error("service name is required or malformed")]
    InvalidService,
    #[error("payload is too large")]
    PayloadTooLarge,
    #[error("payload is malformed")]
    MalformedPayload,
    #[error("message TTL exceeds policy limit")]
    ExcessTtl,
    #[error("message is expired")]
    ExpiredEvent,
    #[error("message timestamp is too far in the future")]
    FutureEvent,
    #[error("duplicate or replayed message")]
    Replay,
    #[error("deduplication cache is full of unexpired entries")]
    ReplayCacheFull,
    #[error("wrong event family for this operation")]
    WrongFamily,
}

/// Encryption algorithm carried by authenticated metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncryptionAlgorithm {
    OlmV1Curve25519AesSha2,
    Other(String),
}

/// Authenticated encryption metadata from the transport. The transport must
/// derive `verified` from the SDK's cryptographic sender/device linkage, never
/// from the raw event sender string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionMetadata {
    pub algorithm: EncryptionAlgorithm,
    pub sender_user_id: UserId,
    pub sender_device_id: DeviceId,
    pub sender_key: DeviceKey,
    pub verified: bool,
    pub forwarded: bool,
}

/// Transport-neutral incoming to-device event after decryption attempts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingTransportEvent {
    pub event_type: String,
    pub recipient_device_id: DeviceId,
    pub payload: Vec<u8>,
    pub encryption: Option<EncryptionMetadata>,
    /// Raw sender field as claimed by the event. Never used for authorization.
    pub raw_sender_claimed: Option<String>,
}

/// Sender context authenticated by pinned verified device policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedSender {
    user_id: UserId,
    device_id: DeviceId,
    key: DeviceKey,
    key_fingerprint: String,
    approved: bool,
}

impl AuthenticatedSender {
    /// Matrix account of the sender.
    #[must_use]
    pub fn user_id(&self) -> &UserId {
        &self.user_id
    }

    /// Authenticated sending device.
    #[must_use]
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    /// Pinned key material.
    #[must_use]
    pub fn key(&self) -> &DeviceKey {
        &self.key
    }

    /// Short key fingerprint for human-facing diagnostics only.
    #[must_use]
    pub fn key_fingerprint(&self) -> &str {
        &self.key_fingerprint
    }

    /// Full SHA-256 key fingerprint used for authorization, approval and
    /// replay bindings. Sender authentication itself uses full [`DeviceKey`]
    /// equality against the pinned verified directory key.
    #[must_use]
    pub fn key_sha256(&self) -> String {
        self.key.full_fingerprint()
    }

    /// Whether the device currently holds mxcat approval.
    #[must_use]
    pub fn approved(&self) -> bool {
        self.approved
    }
}

/// Authenticated decrypted message before family-specific parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedMessage {
    pub family: EventFamily,
    pub sender: AuthenticatedSender,
    pub payload: Vec<u8>,
}

/// Decoded protocol event.
#[derive(Clone, Debug, PartialEq)]
pub struct DecodedProtocolEvent {
    pub sender: AuthenticatedSender,
    pub envelope: ProtocolEnvelope,
}

/// Decoded enrollment event.
#[derive(Clone, Debug, PartialEq)]
pub struct AuthenticatedEnrollmentEvent {
    pub sender: AuthenticatedSender,
    pub envelope: EnrollmentEnvelope,
}

/// Key for deduplication. Includes the peer key fingerprint so different peer
/// keys cannot collide on logical IDs.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DedupKey {
    peer_device_id: String,
    peer_key_fingerprint: String,
    logical_id: String,
}

impl DedupKey {
    /// Creates a deduplication key including peer device and pinned key.
    #[must_use]
    pub fn new(peer_device_id: &DeviceId, peer_key: &DeviceKey, logical_id: &MessageId) -> Self {
        Self {
            peer_device_id: peer_device_id.as_str().to_owned(),
            peer_key_fingerprint: peer_key.full_fingerprint(),
            logical_id: logical_id.as_str().to_owned(),
        }
    }
}

/// Bounded deduplication cache with retention covering the full enrollment
/// validity window plus a safety margin. Unexpired entries are never evicted;
/// a full cache fails closed.
#[derive(Clone, Debug)]
pub struct DedupCache {
    ttl_ms: u64,
    capacity: usize,
    seen: HashMap<DedupKey, u64>,
}

impl Default for DedupCache {
    fn default() -> Self {
        Self::new(DEDUP_TTL_MS, DEDUP_CAPACITY)
    }
}

impl DedupCache {
    /// Creates a cache; TTL is clamped to at least [`DEDUP_TTL_MS`].
    #[must_use]
    pub fn new(ttl_ms: u64, capacity: usize) -> Self {
        Self {
            ttl_ms: ttl_ms.max(DEDUP_TTL_MS),
            capacity: capacity.max(1),
            seen: HashMap::new(),
        }
    }

    fn prune(&mut self, now_ms: u64) {
        // Prune by expiry rather than insertion order: wall-clock rollback can
        // make a later entry expire before an earlier one. Entries stay live
        // through `expires_at` inclusively: a message accepted at the earliest
        // allowed clock skew is still fresh at the end of the full validity
        // window.
        self.seen.retain(|_, expires_at| *expires_at >= now_ms);
    }

    /// Checks and records a logical id. Returns [`RejectReason::Replay`] for a
    /// duplicate inside the retention window and fails closed with
    /// [`RejectReason::ReplayCacheFull`] instead of evicting unexpired entries.
    pub fn check_and_insert(&mut self, key: DedupKey, now_ms: u64) -> Result<(), RejectReason> {
        self.prune(now_ms);
        if self.seen.contains_key(&key) {
            return Err(RejectReason::Replay);
        }
        if self.seen.len() >= self.capacity {
            return Err(RejectReason::ReplayCacheFull);
        }
        let expires_at = now_ms.saturating_add(self.ttl_ms);
        self.seen.insert(key, expires_at);
        Ok(())
    }

    /// Number of live entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Retention window in milliseconds.
    #[must_use]
    pub fn ttl_ms(&self) -> u64 {
        self.ttl_ms
    }
}

/// Explicit encrypted send request for exactly one approved recipient device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedSendRequest {
    pub event_type: String,
    pub recipient_user: UserId,
    pub recipient_device: DeviceId,
    pub payload: Vec<u8>,
}

impl EncryptedSendRequest {
    /// Explicit per-recipient map with one concrete device and no wildcard.
    #[must_use]
    pub fn explicit_recipient_map(&self) -> BTreeMap<String, Vec<String>> {
        BTreeMap::from([(
            self.recipient_user.as_str().to_owned(),
            vec![self.recipient_device.as_str().to_owned()],
        )])
    }
}

/// Outer SDK success map listing recipients that failed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendFailureMap {
    pub failures: BTreeMap<String, Vec<String>>,
}

impl SendFailureMap {
    /// Builds a failure map.
    #[must_use]
    pub fn new(failures: BTreeMap<String, Vec<String>>) -> Self {
        Self { failures }
    }

    /// Whether every intended recipient was submitted to.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.failures.is_empty()
    }

    /// Whether a specific device is listed as failed.
    #[must_use]
    pub fn contains_failed(&self, user: &UserId, device: &DeviceId) -> bool {
        self.failures
            .get(user.as_str())
            .is_some_and(|devices| devices.iter().any(|d| d == device.as_str()))
    }
}

/// Transport-neutral encrypted to-device backend.
pub trait ToDeviceBackend {
    /// Backend error type.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Sends exactly one encrypted to-device request and returns the outer
    /// failure map. The backend must not broadcast or retry with a wider
    /// recipient set.
    fn send_encrypted(
        &mut self,
        request: &EncryptedSendRequest,
    ) -> Result<SendFailureMap, Self::Error>;
}

/// Result of one send attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendOutcome {
    /// Empty failure map: the SDK submitted to all intended devices. This does
    /// not prove the peer accepted or processed the message.
    Submitted,
}

/// Signaling errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SignalingError {
    #[error(transparent)]
    Reject(#[from] RejectReason),
    #[error("recipient device is unknown")]
    UnknownRecipient,
    #[error("recipient device is not approved and verified for signaling")]
    RecipientNotAuthorized,
    #[error("refusing to send to the local device")]
    LocalRecipient,
    #[error("refusing wildcard recipient")]
    WildcardRecipient,
    #[error("backend error: {0}")]
    Backend(String),
    #[error(
        "outer success map reported failed recipients; caller must report them individually without broadcast retry"
    )]
    RecipientFailed(BTreeMap<String, Vec<String>>),
}

/// Signaling service: incoming authentication and outgoing policy.
#[derive(Clone, Debug)]
pub struct SignalingService {
    own_user: UserId,
    own_device: DeviceId,
    dedup: DedupCache,
}

impl SignalingService {
    /// Creates a service for one Matrix account/device.
    #[must_use]
    pub fn new(own_user: UserId, own_device: DeviceId) -> Self {
        Self {
            own_user,
            own_device,
            dedup: DedupCache::default(),
        }
    }

    /// Configured local device.
    #[must_use]
    pub fn own_device(&self) -> &DeviceId {
        &self.own_device
    }

    /// Dedup cache reference for introspection/tests.
    #[must_use]
    pub fn dedup(&self) -> &DedupCache {
        &self.dedup
    }

    /// Authenticates an incoming to-device event and bytes.
    pub fn authenticate(
        &self,
        directory: &DeviceDirectory,
        event: IncomingTransportEvent,
        _now_ms: u64,
    ) -> Result<AuthenticatedMessage, RejectReason> {
        if event.payload.len() > MAX_CONTROL_PAYLOAD {
            return Err(RejectReason::PayloadTooLarge);
        }
        let family = EventFamily::from_event_type(&event.event_type)
            .ok_or(RejectReason::UnknownEventType)?;
        if event.recipient_device_id != self.own_device {
            return Err(RejectReason::WrongRecipient);
        }
        let metadata = event.encryption.ok_or(RejectReason::Cleartext)?;
        if metadata.algorithm != EncryptionAlgorithm::OlmV1Curve25519AesSha2 {
            return Err(RejectReason::UnsupportedAlgorithm);
        }
        if metadata.forwarded {
            return Err(RejectReason::ForwardedKey);
        }
        if metadata.sender_user_id != self.own_user {
            return Err(RejectReason::UnknownSenderAccount);
        }
        if metadata.sender_device_id == self.own_device {
            return Err(RejectReason::LocalDeviceIgnored);
        }
        if !metadata.verified {
            return Err(RejectReason::MissingEncryption);
        }
        let record = directory
            .get(&metadata.sender_device_id)
            .ok_or(RejectReason::UntrustedSenderDevice)?;
        if !record.is_verified_with_key(&metadata.sender_key) {
            if record.key.as_ref() != Some(&metadata.sender_key) {
                return Err(RejectReason::SenderKeyMismatch);
            }
            return Err(RejectReason::UnverifiedSender);
        }
        let approved = record.is_approved_with_key(&metadata.sender_key);
        match family {
            EventFamily::Protocol => {
                if !approved {
                    if record.approval.is_approved()
                        && record.pinned_key.as_ref() != Some(&metadata.sender_key)
                    {
                        return Err(RejectReason::SenderKeyMismatch);
                    }
                    return Err(RejectReason::UnapprovedSender);
                }
            }
            EventFamily::Enrollment => {
                // Matrix-verified same-account devices may send enrollment
                // requests without prior mxcat approval. Higher layers enforce
                // approver authority and 120s single-use binding.
            }
        }
        Ok(AuthenticatedMessage {
            family,
            sender: AuthenticatedSender {
                user_id: metadata.sender_user_id,
                device_id: metadata.sender_device_id,
                key_fingerprint: metadata.sender_key.short_fingerprint(),
                key: metadata.sender_key,
                approved,
            },
            payload: event.payload,
        })
    }

    fn check_dedup(
        &mut self,
        sender: &AuthenticatedSender,
        logical_id: &str,
        now_ms: u64,
    ) -> Result<(), RejectReason> {
        let key = DedupKey {
            peer_device_id: sender.device_id.as_str().to_owned(),
            peer_key_fingerprint: sender.key_sha256(),
            logical_id: logical_id.to_owned(),
        };
        self.dedup.check_and_insert(key, now_ms)
    }

    /// Authenticates, parses and deduplicates a protocol event.
    pub fn receive_protocol(
        &mut self,
        directory: &DeviceDirectory,
        event: IncomingTransportEvent,
        now_ms: u64,
    ) -> Result<DecodedProtocolEvent, RejectReason> {
        let authenticated = self.authenticate(directory, event, now_ms)?;
        if authenticated.family != EventFamily::Protocol {
            return Err(RejectReason::WrongFamily);
        }
        let envelope = decode_protocol_payload(&authenticated.payload, &self.own_device, now_ms)?;
        self.check_dedup(&authenticated.sender, envelope.id.as_str(), now_ms)?;
        Ok(DecodedProtocolEvent {
            sender: authenticated.sender,
            envelope,
        })
    }

    /// Authenticates, parses and deduplicates an enrollment event.
    pub fn receive_enrollment(
        &mut self,
        directory: &DeviceDirectory,
        event: IncomingTransportEvent,
        now_ms: u64,
    ) -> Result<AuthenticatedEnrollmentEvent, RejectReason> {
        let authenticated = self.authenticate(directory, event, now_ms)?;
        if authenticated.family != EventFamily::Enrollment {
            return Err(RejectReason::WrongFamily);
        }
        let envelope = decode_enrollment_payload(&authenticated.payload, &self.own_device, now_ms)?;
        self.check_dedup(&authenticated.sender, envelope.id.as_str(), now_ms)?;
        Ok(AuthenticatedEnrollmentEvent {
            sender: authenticated.sender,
            envelope,
        })
    }

    /// Sends an envelope to a single explicitly approved or verified recipient.
    ///
    /// One backend call is made. A non-empty outer failure map is returned to
    /// the caller without retry or broadcast.
    pub fn send_protocol<B: ToDeviceBackend>(
        &mut self,
        backend: &mut B,
        directory: &DeviceDirectory,
        envelope: &ProtocolEnvelope,
        now_ms: u64,
    ) -> Result<SendOutcome, SignalingError> {
        let recipient_device = envelope.to.clone();
        encode_protocol_payload(envelope, &recipient_device, now_ms)?;
        self.send_family(
            backend,
            directory,
            &recipient_device,
            EventFamily::Protocol,
            &envelope_bytes(envelope)?,
        )
    }

    /// Sends an enrollment-family envelope to a single verified recipient.
    pub fn send_enrollment<B: ToDeviceBackend>(
        &mut self,
        backend: &mut B,
        directory: &DeviceDirectory,
        envelope: &EnrollmentEnvelope,
        now_ms: u64,
    ) -> Result<SendOutcome, SignalingError> {
        let recipient_device = DeviceId::parse(envelope.to.as_str())
            .map_err(|_| SignalingError::Reject(RejectReason::MalformedPayload))?;
        let bytes = encode_enrollment_payload(envelope, &recipient_device, now_ms)?;
        self.send_family(
            backend,
            directory,
            &recipient_device,
            EventFamily::Enrollment,
            &bytes,
        )
    }

    /// Builds one explicit encrypted send request after verifying recipient
    /// approval, verification and key pinning. Does not perform I/O or retry.
    pub fn prepare_send(
        &self,
        directory: &DeviceDirectory,
        recipient_device: &DeviceId,
        family: EventFamily,
        plaintext: &[u8],
    ) -> Result<EncryptedSendRequest, SignalingError> {
        if plaintext.len() > MAX_CONTROL_PAYLOAD {
            return Err(RejectReason::PayloadTooLarge.into());
        }
        if recipient_device == &self.own_device {
            return Err(SignalingError::LocalRecipient);
        }
        if is_wildcard_device_id(recipient_device.as_str()) {
            return Err(SignalingError::WildcardRecipient);
        }
        let record = directory
            .get(recipient_device)
            .ok_or(SignalingError::UnknownRecipient)?;
        let key = record
            .key
            .as_ref()
            .ok_or(SignalingError::RecipientNotAuthorized)?;
        let authorized = match family {
            EventFamily::Protocol => record.is_approved_with_key(key),
            EventFamily::Enrollment => record.is_verified_with_key(key),
        };
        if !authorized {
            return Err(SignalingError::RecipientNotAuthorized);
        }
        Ok(EncryptedSendRequest {
            event_type: family.event_type().to_owned(),
            recipient_user: self.own_user.clone(),
            recipient_device: recipient_device.clone(),
            payload: plaintext.to_vec(),
        })
    }

    /// Interprets the outer success failure map. A non-empty map is returned
    /// as an per-recipient failure with no broadcast retry or automatic
    /// reissue of a grant.
    pub fn interpret_send_result(failures: SendFailureMap) -> Result<SendOutcome, SignalingError> {
        if !failures.is_empty() {
            return Err(SignalingError::RecipientFailed(failures.failures));
        }
        Ok(SendOutcome::Submitted)
    }

    /// Sends raw plaintext bytes for a family to one concrete recipient.
    pub fn send_family<B: ToDeviceBackend>(
        &mut self,
        backend: &mut B,
        directory: &DeviceDirectory,
        recipient_device: &DeviceId,
        family: EventFamily,
        plaintext: &[u8],
    ) -> Result<SendOutcome, SignalingError> {
        let request = self.prepare_send(directory, recipient_device, family, plaintext)?;
        let failure_map = backend
            .send_encrypted(&request)
            .map_err(|err| SignalingError::Backend(err.to_string()))?;
        Self::interpret_send_result(failure_map)
    }
}

fn envelope_bytes(envelope: &ProtocolEnvelope) -> Result<Vec<u8>, SignalingError> {
    let mut map = Map::new();
    map.insert("v".into(), Value::from(envelope.v));
    map.insert("kind".into(), Value::from(envelope.kind.as_str()));
    map.insert("id".into(), Value::from(envelope.id.as_str()));
    map.insert("to".into(), Value::from(envelope.to.as_str()));
    if let Some(service) = &envelope.service {
        map.insert("service".into(), Value::from(service.clone()));
    }
    map.insert("sent_ms".into(), Value::from(envelope.sent_ms));
    map.insert("ttl_ms".into(), Value::from(envelope.ttl_ms));
    if let Some(value) = &envelope.request_id {
        map.insert("request_id".into(), Value::from(value.clone()));
    }
    if let Some(value) = &envelope.instance {
        map.insert("instance".into(), Value::from(value.clone()));
    }
    if let Some(value) = &envelope.attempt {
        map.insert("attempt".into(), Value::from(value.clone()));
    }
    if let Some(value) = &envelope.session {
        map.insert("session".into(), Value::from(value.clone()));
    }
    for (key, value) in &envelope.extra {
        if map.contains_key(key) {
            return Err(RejectReason::MalformedPayload.into());
        }
        map.insert(key.clone(), value.clone());
    }
    let bytes = serde_json::to_vec(&Value::Object(map))
        .map_err(|_| SignalingError::Reject(RejectReason::MalformedPayload))?;
    if bytes.len() > MAX_CONTROL_PAYLOAD {
        return Err(RejectReason::PayloadTooLarge.into());
    }
    Ok(bytes)
}

/// Validates and encodes a protocol envelope addressed to `recipient_device`.
pub fn encode_protocol_payload(
    envelope: &ProtocolEnvelope,
    recipient_device: &DeviceId,
    now_ms: u64,
) -> Result<Vec<u8>, RejectReason> {
    validate_protocol_envelope(envelope, recipient_device, now_ms)?;
    envelope_bytes(envelope).map_err(|err| match err {
        SignalingError::Reject(reason) => reason,
        _ => RejectReason::MalformedPayload,
    })
}

pub(crate) fn is_wildcard_device_id(value: &str) -> bool {
    value == "*" || value.eq_ignore_ascii_case("AllDevices")
}

fn is_known_enrollment_kind(kind: &str) -> bool {
    matches!(
        kind,
        "enrollment_request"
            | "enrollment_challenge"
            | "enrollment_approval"
            | "enrollment_denial"
            | "enrollment_confirmed"
            | "approver_add"
            | "approver_remove"
    )
}

fn map_enrollment_protocol_error(error: ProtocolError) -> RejectReason {
    match error {
        ProtocolError::UnsupportedVersion(_) => RejectReason::UnknownMajor,
        ProtocolError::InvalidTtl { .. } => RejectReason::ExcessTtl,
        ProtocolError::Expired => RejectReason::ExpiredEvent,
        ProtocolError::ClockSkew(_) => RejectReason::FutureEvent,
        ProtocolError::Oversized { .. } => RejectReason::PayloadTooLarge,
        ProtocolError::MalformedJson(detail) if detail.contains("unknown variant") => {
            RejectReason::UnknownKind
        }
        _ => RejectReason::MalformedPayload,
    }
}

/// Validates and encodes a protocol enrollment message addressed to
/// `recipient_device`.
pub fn encode_enrollment_payload(
    envelope: &EnrollmentEnvelope,
    recipient_device: &DeviceId,
    now_ms: u64,
) -> Result<Vec<u8>, RejectReason> {
    validate_enrollment_envelope(envelope, recipient_device, now_ms)?;
    envelope
        .to_json_bytes()
        .map_err(map_enrollment_protocol_error)
}

fn validate_common_time(
    v: u32,
    sent_ms: u64,
    ttl_ms: u64,
    max_ttl_ms: u64,
    now_ms: u64,
) -> Result<(), RejectReason> {
    if v != 1 {
        return Err(RejectReason::UnknownMajor);
    }
    if ttl_ms == 0 || ttl_ms > max_ttl_ms {
        return Err(RejectReason::ExcessTtl);
    }
    if sent_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(RejectReason::FutureEvent);
    }
    let deadline = sent_ms
        .saturating_add(ttl_ms)
        .saturating_add(MAX_CLOCK_SKEW_MS);
    if now_ms > deadline {
        return Err(RejectReason::ExpiredEvent);
    }
    Ok(())
}

fn validate_service(service: Option<&str>, kind: ProtocolKind) -> Result<(), RejectReason> {
    match service {
        Some(value) => mxcat_protocol::ServiceName::new(value)
            .map(|_| ())
            .map_err(|_| RejectReason::InvalidService),
        None if kind == ProtocolKind::Discover => Ok(()),
        None => Err(RejectReason::InvalidService),
    }
}

fn validate_optional_correlation(value: Option<&String>) -> Result<(), RejectReason> {
    if let Some(text) = value
        && !is_lowercase_hex_32(text)
    {
        return Err(RejectReason::MalformedPayload);
    }
    Ok(())
}

fn validate_protocol_envelope(
    envelope: &ProtocolEnvelope,
    recipient_device: &DeviceId,
    now_ms: u64,
) -> Result<(), RejectReason> {
    validate_common_time(
        envelope.v,
        envelope.sent_ms,
        envelope.ttl_ms,
        MAX_TTL_MS,
        now_ms,
    )?;
    validate_service(envelope.service.as_deref(), envelope.kind)?;
    if is_wildcard_device_id(envelope.to.as_str()) {
        return Err(RejectReason::WrongRecipient);
    }
    if envelope.to != *recipient_device {
        return Err(RejectReason::WrongRecipient);
    }
    validate_optional_correlation(envelope.request_id.as_ref())?;
    validate_optional_correlation(envelope.instance.as_ref())?;
    validate_optional_correlation(envelope.attempt.as_ref())?;
    validate_optional_correlation(envelope.session.as_ref())?;
    for key in envelope.extra.keys() {
        if key.is_empty()
            || key.len() > 128
            || matches!(
                key.as_str(),
                "v" | "kind"
                    | "id"
                    | "to"
                    | "service"
                    | "sent_ms"
                    | "ttl_ms"
                    | "request_id"
                    | "instance"
                    | "attempt"
                    | "session"
            )
        {
            return Err(RejectReason::MalformedPayload);
        }
    }
    Ok(())
}

fn validate_enrollment_envelope(
    envelope: &EnrollmentEnvelope,
    recipient_device: &DeviceId,
    now_ms: u64,
) -> Result<(), RejectReason> {
    if is_wildcard_device_id(envelope.to.as_str()) {
        return Err(RejectReason::WrongRecipient);
    }
    if envelope.to.as_str() != recipient_device.as_str() {
        return Err(RejectReason::WrongRecipient);
    }
    envelope
        .validate_freshness(ProtoTimestampMs::from_millis(now_ms))
        .map_err(map_enrollment_protocol_error)
}

fn take_string<'a>(
    object: &'a Map<String, Value>,
    key: &str,
    required: bool,
) -> Result<Option<&'a str>, RejectReason> {
    match object.get(key) {
        None if !required => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        _ => Err(RejectReason::MalformedPayload),
    }
}

fn take_u64(object: &Map<String, Value>, key: &str) -> Result<u64, RejectReason> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or(RejectReason::MalformedPayload)
}

fn collect_extra(
    object: &Map<String, Value>,
    reserved: &[&str],
) -> Result<BTreeMap<String, Value>, RejectReason> {
    let mut extra = BTreeMap::new();
    for (key, value) in object {
        if !reserved.contains(&key.as_str()) {
            if key.is_empty() || key.len() > 128 {
                return Err(RejectReason::MalformedPayload);
            }
            extra.insert(key.clone(), value.clone());
        }
    }
    Ok(extra)
}

/// Parses and validates a decrypted protocol payload.
pub fn decode_protocol_payload(
    bytes: &[u8],
    recipient_device: &DeviceId,
    now_ms: u64,
) -> Result<ProtocolEnvelope, RejectReason> {
    if bytes.len() > MAX_CONTROL_PAYLOAD {
        return Err(RejectReason::PayloadTooLarge);
    }
    reject_duplicate_json_keys(bytes).map_err(|_| RejectReason::MalformedPayload)?;
    let value: Value = serde_json::from_slice(bytes).map_err(|_| RejectReason::MalformedPayload)?;
    let object = value.as_object().ok_or(RejectReason::MalformedPayload)?;
    let v = object
        .get("v")
        .and_then(Value::as_u64)
        .ok_or(RejectReason::MalformedPayload)?;
    if v != 1 {
        return Err(RejectReason::UnknownMajor);
    }
    let kind_text = take_string(object, "kind", true)?.ok_or(RejectReason::MalformedPayload)?;
    let kind = ProtocolKind::parse(kind_text).ok_or(RejectReason::UnknownKind)?;
    let id_text = take_string(object, "id", true)?.ok_or(RejectReason::MalformedPayload)?;
    let id = MessageId::parse(id_text)?;
    let to_text = take_string(object, "to", true)?.ok_or(RejectReason::MalformedPayload)?;
    let to = DeviceId::parse(to_text).map_err(|_| RejectReason::MalformedPayload)?;
    let service = take_string(object, "service", false)?.map(ToOwned::to_owned);
    let sent_ms = take_u64(object, "sent_ms")?;
    let ttl_ms = take_u64(object, "ttl_ms")?;
    let request_id = take_string(object, "request_id", false)?.map(ToOwned::to_owned);
    let instance = take_string(object, "instance", false)?.map(ToOwned::to_owned);
    let attempt = take_string(object, "attempt", false)?.map(ToOwned::to_owned);
    let session = take_string(object, "session", false)?.map(ToOwned::to_owned);
    let extra = collect_extra(
        object,
        &[
            "v",
            "kind",
            "id",
            "to",
            "service",
            "sent_ms",
            "ttl_ms",
            "request_id",
            "instance",
            "attempt",
            "session",
        ],
    )?;
    let envelope = ProtocolEnvelope {
        v: u32::try_from(v).map_err(|_| RejectReason::UnknownMajor)?,
        kind,
        id,
        to,
        service,
        sent_ms,
        ttl_ms,
        request_id,
        instance,
        attempt,
        session,
        extra,
    };
    validate_protocol_envelope(&envelope, recipient_device, now_ms)?;
    Ok(envelope)
}

/// Parses and validates a decrypted enrollment payload using the unified
/// protocol enrollment schema. Size and version checks run before full
/// serde parsing/validation.
pub fn decode_enrollment_payload(
    bytes: &[u8],
    recipient_device: &DeviceId,
    now_ms: u64,
) -> Result<EnrollmentEnvelope, RejectReason> {
    if bytes.len() > MAX_CONTROL_PAYLOAD {
        return Err(RejectReason::PayloadTooLarge);
    }
    reject_duplicate_json_keys(bytes).map_err(|_| RejectReason::MalformedPayload)?;
    let value: Value = serde_json::from_slice(bytes).map_err(|_| RejectReason::MalformedPayload)?;
    let object = value.as_object().ok_or(RejectReason::MalformedPayload)?;
    match object.get("v") {
        Some(Value::Number(number)) if number.as_u64() == Some(1) => {}
        Some(Value::Number(number)) if number.as_u64().is_some() => {
            return Err(RejectReason::UnknownMajor);
        }
        _ => return Err(RejectReason::MalformedPayload),
    }
    if let Some(kind) = object.get("kind").and_then(Value::as_str)
        && !is_known_enrollment_kind(kind)
    {
        return Err(RejectReason::UnknownKind);
    }
    let envelope =
        EnrollmentMessage::from_json_bytes(bytes).map_err(map_enrollment_protocol_error)?;
    validate_enrollment_envelope(&envelope, recipient_device, now_ms)?;
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SequenceRandom {
        byte: u8,
    }

    impl RandomSource for SequenceRandom {
        fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            for slot in out {
                *slot = self.byte;
                self.byte = self.byte.wrapping_add(1);
            }
            Ok(())
        }
    }

    struct TestBackend {
        sent: Vec<EncryptedSendRequest>,
        failures: SendFailureMap,
        fail_transport: bool,
    }

    #[derive(Debug, Error)]
    #[error("test backend failure")]
    struct BackendError;

    impl TestBackend {
        fn new() -> Self {
            Self {
                sent: Vec::new(),
                failures: SendFailureMap::default(),
                fail_transport: false,
            }
        }
    }

    impl ToDeviceBackend for TestBackend {
        type Error = BackendError;

        fn send_encrypted(
            &mut self,
            request: &EncryptedSendRequest,
        ) -> Result<SendFailureMap, Self::Error> {
            if self.fail_transport {
                return Err(BackendError);
            }
            self.sent.push(request.clone());
            Ok(self.failures.clone())
        }
    }

    fn ids() -> (UserId, DeviceId, DeviceId, DeviceId) {
        (
            UserId::parse("@alice:example.org").unwrap(),
            DeviceId::parse("LOCAL").unwrap(),
            DeviceId::parse("PEER1").unwrap(),
            DeviceId::parse("PEER2").unwrap(),
        )
    }

    fn directory_with_peer(peer: &DeviceId, key: &DeviceKey, approved: bool) -> DeviceDirectory {
        let mut directory = DeviceDirectory::new();
        directory.update_device(
            peer.clone(),
            Some("Peer".into()),
            Some(key.clone()),
            false,
            false,
        );
        directory.mark_verified(peer, key, true).unwrap();
        if approved {
            directory.trust_device(peer, key, 1).unwrap();
        }
        directory
    }

    fn encrypted_event(
        event_type: &str,
        recipient: &DeviceId,
        sender_device: &DeviceId,
        sender_key: &DeviceKey,
        sender_user: &UserId,
        payload: &[u8],
    ) -> IncomingTransportEvent {
        IncomingTransportEvent {
            event_type: event_type.to_owned(),
            recipient_device_id: recipient.clone(),
            payload: payload.to_vec(),
            encryption: Some(EncryptionMetadata {
                algorithm: EncryptionAlgorithm::OlmV1Curve25519AesSha2,
                sender_user_id: sender_user.clone(),
                sender_device_id: sender_device.clone(),
                sender_key: sender_key.clone(),
                verified: true,
                forwarded: false,
            }),
            raw_sender_claimed: Some("@forged:example.org".into()),
        }
    }

    fn random_id(source: &mut SequenceRandom) -> MessageId {
        MessageId::random(source).unwrap()
    }

    fn protocol_envelope(kind: ProtocolKind, service: Option<&str>) -> ProtocolEnvelope {
        ProtocolEnvelope::new(
            kind,
            MessageId::parse("0123456789abcdef0123456789abcdef").unwrap(),
            DeviceId::parse("PEER1").unwrap(),
            service.map(ToOwned::to_owned),
            1_000,
            30_000,
        )
    }

    #[test]
    fn sends_only_explicit_approved_recipient_and_handles_failed_recipient() {
        let (user, local, peer, _peer2) = ids();
        let key = DeviceKey::parse("peer-curve-key").unwrap();
        let directory = directory_with_peer(&peer, &key, true);
        let mut service = SignalingService::new(user.clone(), local.clone());
        let mut random = SequenceRandom { byte: 1 };
        let envelope = ProtocolEnvelope::new(
            ProtocolKind::Grant,
            random_id(&mut random),
            peer.clone(),
            Some("foo".into()),
            1_000,
            30_000,
        );
        let mut backend = TestBackend::new();
        let outcome = service
            .send_protocol(&mut backend, &directory, &envelope, 1_000)
            .unwrap();
        assert_eq!(outcome, SendOutcome::Submitted);
        assert_eq!(backend.sent.len(), 1);
        let request = &backend.sent[0];
        assert_eq!(request.event_type, EVENT_TYPE_SIGNAL);
        let map = request.explicit_recipient_map();
        assert_eq!(
            map,
            BTreeMap::from([(user.as_str().to_owned(), vec![peer.as_str().to_owned()])])
        );
        assert!(
            !map.values()
                .flatten()
                .any(|d| d == "AllDevices" || d == "*")
        );
        assert_eq!(request.recipient_device, peer);
        assert_ne!(request.recipient_device, local);

        // Failed recipient map is reported individually; no broadcast retry.
        backend.failures = SendFailureMap::new(BTreeMap::from([(
            user.as_str().to_owned(),
            vec![peer.as_str().to_owned()],
        )]));
        let err = service
            .send_protocol(&mut backend, &directory, &envelope, 1_000)
            .unwrap_err();
        match err {
            SignalingError::RecipientFailed(failures) => {
                assert_eq!(
                    failures.get(user.as_str()).unwrap(),
                    &vec![peer.as_str().to_owned()]
                );
            }
            other => panic!("unexpected error: {other}"),
        }
        assert_eq!(
            backend.sent.len(),
            2,
            "one call per send attempt, no retry/broadcast"
        );
        assert!(backend.sent.iter().all(|req| {
            req.explicit_recipient_map().len() == 1
                && req.explicit_recipient_map().values().all(|v| v.len() == 1)
        }));
        // A second call with a new intent needs a new logical id.
        let mut new_envelope = envelope.clone();
        new_envelope.id = random_id(&mut random);
        backend.failures = SendFailureMap::default();
        service
            .send_protocol(&mut backend, &directory, &new_envelope, 1_000)
            .unwrap();
        assert_eq!(backend.sent.len(), 3);

        // Unapproved recipient is refused before any backend call.
        let mut unapproved_dir = DeviceDirectory::new();
        unapproved_dir.update_device(peer.clone(), None, Some(key.clone()), false, false);
        unapproved_dir.mark_verified(&peer, &key, true).unwrap();
        let before = backend.sent.len();
        assert_eq!(
            service.send_protocol(&mut backend, &unapproved_dir, &envelope, 1_000),
            Err(SignalingError::RecipientNotAuthorized)
        );
        assert_eq!(backend.sent.len(), before);

        // Local device is ignored.
        let local_envelope = ProtocolEnvelope::new(
            ProtocolKind::Discover,
            random_id(&mut random),
            local.clone(),
            None,
            1_000,
            30_000,
        );
        assert_eq!(
            service.send_protocol(&mut backend, &directory, &local_envelope, 1_000),
            Err(SignalingError::LocalRecipient)
        );
    }

    #[test]
    fn authenticates_mixed_case_server_user_id_but_not_localpart_case() {
        let (_user, local, peer, _peer2) = ids();
        let key = DeviceKey::parse("peer-curve-key").unwrap();
        let directory = directory_with_peer(&peer, &key, true);
        let service =
            SignalingService::new(UserId::parse("@alice:Example.ORG").unwrap(), local.clone());
        let payload = b"payload";
        let matching_sender = UserId::parse("@alice:example.org").unwrap();
        let event = encrypted_event(
            EVENT_TYPE_SIGNAL,
            &local,
            &peer,
            &key,
            &matching_sender,
            payload,
        );
        let authenticated = service.authenticate(&directory, event, 1_000).unwrap();
        assert_eq!(authenticated.sender.user_id(), &matching_sender);

        let different_local = UserId::parse("@Alice:example.org").unwrap();
        let wrong_event = encrypted_event(
            EVENT_TYPE_SIGNAL,
            &local,
            &peer,
            &key,
            &different_local,
            payload,
        );
        assert_eq!(
            service.authenticate(&directory, wrong_event, 1_000),
            Err(RejectReason::UnknownSenderAccount)
        );
    }

    #[test]
    fn rejects_cleartext_wrong_recipient_untrusted_malformed_and_replays() {
        let (user, local, peer, peer2) = ids();
        let key = DeviceKey::parse("peer-curve-key").unwrap();
        let other_key = DeviceKey::parse("other-curve-key").unwrap();
        let directory = directory_with_peer(&peer, &key, true);
        let mut service = SignalingService::new(user.clone(), local.clone());
        let mut random = SequenceRandom { byte: 9 };
        let id = random_id(&mut random);
        let envelope = ProtocolEnvelope::new(
            ProtocolKind::Discover,
            id.clone(),
            local.clone(),
            Some("foo".into()),
            10_000,
            30_000,
        );
        let payload = encode_protocol_payload(&envelope, &local, 10_000).unwrap();

        // Cleartext rejected.
        let mut cleartext =
            encrypted_event(EVENT_TYPE_SIGNAL, &local, &peer, &key, &user, &payload);
        cleartext.encryption = None;
        assert_eq!(
            service.receive_protocol(&directory, cleartext, 10_000),
            Err(RejectReason::Cleartext)
        );

        // Missing encryption metadata verification rejected.
        let mut unverified_meta =
            encrypted_event(EVENT_TYPE_SIGNAL, &local, &peer, &key, &user, &payload);
        unverified_meta.encryption.as_mut().unwrap().verified = false;
        assert!(matches!(
            service.receive_protocol(&directory, unverified_meta, 10_000),
            Err(RejectReason::MissingEncryption | RejectReason::UnverifiedSender)
        ));

        // Wrong recipient rejected.
        let wrong_recipient =
            encrypted_event(EVENT_TYPE_SIGNAL, &peer2, &peer, &key, &user, &payload);
        assert_eq!(
            service.receive_protocol(&directory, wrong_recipient, 10_000),
            Err(RejectReason::WrongRecipient)
        );

        // Unknown sender device/key rejected even with forged raw sender field.
        let unknown_device =
            encrypted_event(EVENT_TYPE_SIGNAL, &local, &peer2, &key, &user, &payload);
        assert_eq!(
            service.receive_protocol(&directory, unknown_device, 10_000),
            Err(RejectReason::UntrustedSenderDevice)
        );
        let forged_key = encrypted_event(
            EVENT_TYPE_SIGNAL,
            &local,
            &peer,
            &other_key,
            &user,
            &payload,
        );
        assert_eq!(
            service.receive_protocol(&directory, forged_key, 10_000),
            Err(RejectReason::SenderKeyMismatch)
        );

        // Local device ignored.
        let local_event = encrypted_event(EVENT_TYPE_SIGNAL, &local, &local, &key, &user, &payload);
        assert_eq!(
            service.receive_protocol(&directory, local_event, 10_000),
            Err(RejectReason::LocalDeviceIgnored)
        );

        // Unknown event type rejected.
        let unknown_type =
            encrypted_event("com.example.chat", &local, &peer, &key, &user, &payload);
        assert_eq!(
            service.receive_protocol(&directory, unknown_type, 10_000),
            Err(RejectReason::UnknownEventType)
        );

        // Valid event accepted once, replay rejected.
        let good = encrypted_event(EVENT_TYPE_SIGNAL, &local, &peer, &key, &user, &payload);
        let decoded = service
            .receive_protocol(&directory, good.clone(), 10_000)
            .unwrap();
        assert_eq!(decoded.envelope.kind, ProtocolKind::Discover);
        assert_eq!(decoded.sender.device_id(), &peer);
        assert_eq!(
            service.receive_protocol(&directory, good, 10_000),
            Err(RejectReason::Replay)
        );

        // Malformed payload, unknown major, expired, future, oversized TTL.
        let malformed = encrypted_event(EVENT_TYPE_SIGNAL, &local, &peer, &key, &user, b"not json");
        assert_eq!(
            service.receive_protocol(&directory, malformed, 10_000),
            Err(RejectReason::MalformedPayload)
        );
        let mut chunk =
            serde_json::to_value(serde_json::from_slice::<Value>(&payload).unwrap()).unwrap();
        chunk["v"] = Value::from(2);
        let unknown_major = encrypted_event(
            EVENT_TYPE_SIGNAL,
            &local,
            &peer,
            &key,
            &user,
            &serde_json::to_vec(&chunk).unwrap(),
        );
        assert_eq!(
            service.receive_protocol(&directory, unknown_major, 10_000),
            Err(RejectReason::UnknownMajor)
        );
        let mut expired_payload = envelope.clone();
        expired_payload.id = random_id(&mut random);
        expired_payload.sent_ms = 1_000;
        expired_payload.ttl_ms = 1_000;
        let expired_bytes = envelope_bytes(&expired_payload).unwrap();
        let expired = encrypted_event(
            EVENT_TYPE_SIGNAL,
            &local,
            &peer,
            &key,
            &user,
            &expired_bytes,
        );
        assert_eq!(
            service.receive_protocol(&directory, expired, 20_000),
            Err(RejectReason::ExpiredEvent)
        );
        let mut future_payload = envelope.clone();
        future_payload.id = random_id(&mut random);
        future_payload.sent_ms = 50_000;
        let future = encrypted_event(
            EVENT_TYPE_SIGNAL,
            &local,
            &peer,
            &key,
            &user,
            &envelope_bytes(&future_payload).unwrap(),
        );
        assert_eq!(
            service.receive_protocol(&directory, future, 10_000),
            Err(RejectReason::FutureEvent)
        );
    }

    #[test]
    fn protocol_freshness_allows_clock_skew_at_boundary_and_saturates() {
        let peer = DeviceId::parse("PEER1").unwrap();
        let envelope = protocol_envelope(ProtocolKind::Discover, Some("foo"));
        let deadline = envelope.sent_ms + envelope.ttl_ms + MAX_CLOCK_SKEW_MS;
        assert!(encode_protocol_payload(&envelope, &peer, deadline).is_ok());
        assert_eq!(
            encode_protocol_payload(&envelope, &peer, deadline + 1),
            Err(RejectReason::ExpiredEvent)
        );
        let payload = encode_protocol_payload(&envelope, &peer, envelope.sent_ms).unwrap();
        assert!(decode_protocol_payload(&payload, &peer, deadline).is_ok());
        assert_eq!(
            decode_protocol_payload(&payload, &peer, deadline + 1),
            Err(RejectReason::ExpiredEvent)
        );

        let mut future = protocol_envelope(ProtocolKind::Discover, Some("foo"));
        future.sent_ms = 50_000;
        assert!(encode_protocol_payload(&future, &peer, 40_000).is_ok());
        assert_eq!(
            encode_protocol_payload(&future, &peer, 39_999),
            Err(RejectReason::FutureEvent)
        );

        let mut maxed = envelope;
        maxed.sent_ms = u64::MAX - 100;
        assert!(encode_protocol_payload(&maxed, &peer, u64::MAX).is_ok());
    }

    #[test]
    fn protocol_service_validation_matches_v1_grammar_and_reserved_totp() {
        let peer = DeviceId::parse("PEER1").unwrap();
        for valid in ["a", "Z", "0", "A1", "a.b_c-9", "foo", &"a".repeat(63)] {
            let envelope = protocol_envelope(ProtocolKind::Grant, Some(valid));
            assert!(
                encode_protocol_payload(&envelope, &peer, 1_000).is_ok(),
                "{valid:?}"
            );
        }
        let too_long = "a".repeat(64);
        let invalid = [
            "",
            ".foo",
            "-foo",
            "_foo",
            "foo bar",
            "foo\n",
            "foo/bar",
            "foo@bar",
            "foo:bar",
            "föö",
            "2fa",
            "totp-v1",
            "--2fa",
            "--2fa-stdin",
            too_long.as_str(),
        ];
        for value in invalid {
            let envelope = protocol_envelope(ProtocolKind::Grant, Some(value));
            assert_eq!(
                encode_protocol_payload(&envelope, &peer, 1_000),
                Err(RejectReason::InvalidService),
                "{value:?}"
            );
            let bytes = envelope_bytes(&envelope).unwrap();
            assert_eq!(
                decode_protocol_payload(&bytes, &peer, 1_000),
                Err(RejectReason::InvalidService),
                "{value:?}"
            );
        }
        assert!(
            encode_protocol_payload(
                &protocol_envelope(ProtocolKind::Discover, None),
                &peer,
                1_000
            )
            .is_ok()
        );
        assert_eq!(
            encode_protocol_payload(&protocol_envelope(ProtocolKind::Grant, None), &peer, 1_000),
            Err(RejectReason::InvalidService)
        );
    }

    #[test]
    fn protocol_correlation_fields_require_32_lowercase_hex() {
        let peer = DeviceId::parse("PEER1").unwrap();
        let valid = "0123456789abcdef0123456789abcdef";
        let fields = ["request_id", "instance", "attempt", "session"];
        let set = |envelope: &mut ProtocolEnvelope, field: &str, value: String| match field {
            "request_id" => envelope.request_id = Some(value),
            "instance" => envelope.instance = Some(value),
            "attempt" => envelope.attempt = Some(value),
            "session" => envelope.session = Some(value),
            _ => unreachable!(),
        };
        for field in fields {
            let mut accepted = protocol_envelope(ProtocolKind::Grant, Some("foo"));
            set(&mut accepted, field, valid.to_owned());
            let bytes = encode_protocol_payload(&accepted, &peer, 1_000).unwrap();
            assert_eq!(
                decode_protocol_payload(&bytes, &peer, 1_000).unwrap(),
                accepted
            );
        }

        let short = "0".repeat(31);
        let long = "0".repeat(33);
        let bad_values = [
            "",
            "abcd",
            short.as_str(),
            long.as_str(),
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcdeg",
            "01234567-89ab-cdef-0123-456789abcdef",
        ];
        for field in fields {
            for bad in bad_values {
                let mut envelope = protocol_envelope(ProtocolKind::Grant, Some("foo"));
                set(&mut envelope, field, bad.to_owned());
                assert_eq!(
                    encode_protocol_payload(&envelope, &peer, 1_000),
                    Err(RejectReason::MalformedPayload),
                    "{field}={bad:?}"
                );
                let bytes = envelope_bytes(&envelope).unwrap();
                assert_eq!(
                    decode_protocol_payload(&bytes, &peer, 1_000),
                    Err(RejectReason::MalformedPayload),
                    "{field}={bad:?}"
                );
            }
        }
    }

    fn proto_id(byte: u8) -> mxcat_protocol::MessageId {
        mxcat_protocol::MessageId::new(&hex::encode([byte; 16])).unwrap()
    }

    fn proto_device(value: &str) -> mxcat_protocol::DeviceId {
        mxcat_protocol::DeviceId::new(value).unwrap()
    }

    fn enrollment_base(kind: EnrollmentKind) -> EnrollmentMessage {
        EnrollmentMessage {
            v: 1,
            kind,
            id: proto_id(1),
            to: proto_device("LOCAL"),
            sent_ms: mxcat_protocol::TimestampMs::from_millis(5_000),
            ttl_ms: mxcat_protocol::DurationMs::from_millis(120_000),
            request_id: None,
            instance: None,
            challenge: None,
            requester_device: None,
            requester_key: None,
            approver: None,
            confirmation_phrase: None,
            single_use: None,
        }
    }

    fn enrollment_request_message() -> EnrollmentMessage {
        let mut message = enrollment_base(EnrollmentKind::EnrollmentRequest);
        message.requester_device = Some(proto_device("PEER1"));
        message.requester_key = Some(mxcat_protocol::PeerKey::new("peer-curve-key").unwrap());
        message.approver = Some(proto_device("ADMIN"));
        message.single_use = Some(true);
        message
    }

    fn enrollment_challenge_message() -> EnrollmentMessage {
        let mut message = enrollment_base(EnrollmentKind::EnrollmentChallenge);
        message.request_id = Some(mxcat_protocol::RequestId::new(&hex::encode([4u8; 16])).unwrap());
        message.instance = Some(mxcat_protocol::InstanceId::new(&hex::encode([5u8; 16])).unwrap());
        message.challenge =
            Some(mxcat_protocol::ChallengeId::new(&hex::encode([6u8; 16])).unwrap());
        message.requester_device = Some(proto_device("PEER1"));
        message.requester_key = Some(mxcat_protocol::PeerKey::new("peer-curve-key").unwrap());
        message.approver = Some(proto_device("ADMIN"));
        message.confirmation_phrase =
            Some(mxcat_protocol::ConfirmationPhrase::new("amber fox river").unwrap());
        message.single_use = Some(true);
        message
    }

    #[test]
    fn enrollment_family_is_separate_and_verified_unapproved_device_can_request() {
        let (user, local, peer, _peer2) = ids();
        let key = DeviceKey::parse("peer-curve-key").unwrap();
        // Verified but not mxcat-approved: allowed for enrollment family only.
        let directory = directory_with_peer(&peer, &key, false);
        let mut service = SignalingService::new(user.clone(), local.clone());
        let envelope = enrollment_request_message();
        let payload = encode_enrollment_payload(&envelope, &local, 5_000).unwrap();
        let event = encrypted_event(EVENT_TYPE_ENROLLMENT, &local, &peer, &key, &user, &payload);
        let decoded = service
            .receive_enrollment(&directory, event.clone(), 5_000)
            .unwrap();
        assert_eq!(decoded.envelope.kind, EnrollmentKind::EnrollmentRequest);
        assert_eq!(decoded.envelope, envelope);
        assert_eq!(
            service.receive_enrollment(&directory, event.clone(), 5_000),
            Err(RejectReason::Replay)
        );
        // The same bytes sent as protocol event are rejected.
        let mut wrong_family = event;
        wrong_family.event_type = EVENT_TYPE_SIGNAL.to_owned();
        assert_eq!(
            service.receive_protocol(&directory, wrong_family, 5_000),
            Err(RejectReason::UnapprovedSender)
        );
        // Protocol envelope sent under enrollment type is rejected as malformed.
        let proto = ProtocolEnvelope::new(
            ProtocolKind::Discover,
            random_id(&mut SequenceRandom { byte: 9 }),
            local.clone(),
            None,
            5_000,
            30_000,
        );
        let proto_bytes = envelope_bytes(&proto).unwrap();
        let mislabeled = encrypted_event(
            EVENT_TYPE_ENROLLMENT,
            &local,
            &peer,
            &key,
            &user,
            &proto_bytes,
        );
        assert!(
            service
                .receive_enrollment(&directory, mislabeled, 5_000)
                .is_err()
        );
        // Ordinary room event types can never become enrollment messages.
        let room_event = encrypted_event("m.room.message", &local, &peer, &key, &user, &payload);
        assert_eq!(
            service.receive_enrollment(&directory, room_event, 5_000),
            Err(RejectReason::UnknownEventType)
        );
    }

    #[test]
    fn enrollment_schema_maps_losslessly_between_protocol_and_matrix_wire() {
        let mut samples = vec![enrollment_request_message(), enrollment_challenge_message()];
        for kind in [
            EnrollmentKind::EnrollmentApproval,
            EnrollmentKind::EnrollmentDenial,
        ] {
            let mut message = enrollment_base(kind);
            message.request_id =
                Some(mxcat_protocol::RequestId::new(&hex::encode([4u8; 16])).unwrap());
            message.instance =
                Some(mxcat_protocol::InstanceId::new(&hex::encode([5u8; 16])).unwrap());
            message.challenge =
                Some(mxcat_protocol::ChallengeId::new(&hex::encode([6u8; 16])).unwrap());
            message.requester_device = Some(proto_device("PEER1"));
            message.requester_key = Some(mxcat_protocol::PeerKey::new("peer-curve-key").unwrap());
            message.approver = Some(proto_device("ADMIN"));
            message.single_use = Some(true);
            samples.push(message);
        }
        let mut confirmed = enrollment_base(EnrollmentKind::EnrollmentConfirmed);
        confirmed.request_id =
            Some(mxcat_protocol::RequestId::new(&hex::encode([4u8; 16])).unwrap());
        confirmed.instance =
            Some(mxcat_protocol::InstanceId::new(&hex::encode([5u8; 16])).unwrap());
        confirmed.challenge =
            Some(mxcat_protocol::ChallengeId::new(&hex::encode([6u8; 16])).unwrap());
        confirmed.approver = Some(proto_device("ADMIN"));
        confirmed.single_use = Some(true);
        samples.push(confirmed);
        for kind in [EnrollmentKind::ApproverAdd, EnrollmentKind::ApproverRemove] {
            let mut message = enrollment_base(kind);
            message.approver = Some(proto_device("ADMIN"));
            samples.push(message);
        }
        for message in samples {
            let recipient = DeviceId::parse(message.to.as_str()).unwrap();
            let encoded = encode_enrollment_payload(&message, &recipient, 5_000).unwrap();
            // Protocol crate and matrix wire representation agree byte-for-byte
            // on the logical field values.
            let protocol_parsed = EnrollmentMessage::from_json_bytes(&encoded).unwrap();
            assert_eq!(protocol_parsed, message);
            let matrix_parsed = decode_enrollment_payload(&encoded, &recipient, 5_000).unwrap();
            assert_eq!(matrix_parsed, message);
            let protocol_bytes = protocol_parsed.to_json_bytes().unwrap();
            assert_eq!(
                decode_enrollment_payload(&protocol_bytes, &recipient, 5_000).unwrap(),
                message
            );
        }
    }

    #[test]
    fn duplicate_json_keys_are_rejected_in_protocol_and_enrollment_payloads() {
        let (user, local, peer, _peer2) = ids();
        let key = DeviceKey::parse("peer-curve-key").unwrap();
        let directory = directory_with_peer(&peer, &key, true);
        let mut service = SignalingService::new(user.clone(), local.clone());
        let mut random = SequenceRandom { byte: 11 };
        let envelope = ProtocolEnvelope::new(
            ProtocolKind::Discover,
            random_id(&mut random),
            local.clone(),
            Some("foo".into()),
            10_000,
            30_000,
        );
        let payload = encode_protocol_payload(&envelope, &local, 10_000).unwrap();
        let text = String::from_utf8(payload).unwrap();
        let duplicate = text.replacen("\"v\":1", "\"v\":1,\"v\":1", 1);
        assert_ne!(duplicate, text);
        assert_eq!(
            decode_protocol_payload(duplicate.as_bytes(), &local, 10_000),
            Err(RejectReason::MalformedPayload)
        );
        let event = encrypted_event(
            EVENT_TYPE_SIGNAL,
            &local,
            &peer,
            &key,
            &user,
            duplicate.as_bytes(),
        );
        assert_eq!(
            service.receive_protocol(&directory, event, 10_000),
            Err(RejectReason::MalformedPayload)
        );

        let message = enrollment_challenge_message();
        let payload = encode_enrollment_payload(&message, &local, 5_000).unwrap();
        let text = String::from_utf8(payload).unwrap();
        let duplicate = text.replacen("\"v\":1", "\"v\":1,\"v\":1", 1);
        assert_eq!(
            decode_enrollment_payload(duplicate.as_bytes(), &local, 5_000),
            Err(RejectReason::MalformedPayload)
        );
    }

    #[test]
    fn enrollment_rejects_invalid_oversized_unknown_expired_and_cleartext() {
        let (user, local, peer, _peer2) = ids();
        let key = DeviceKey::parse("peer-curve-key").unwrap();
        let directory = directory_with_peer(&peer, &key, false);
        let mut service = SignalingService::new(user.clone(), local.clone());
        let message = enrollment_challenge_message();
        let payload = encode_enrollment_payload(&message, &local, 5_000).unwrap();
        let value: Value = serde_json::from_slice(&payload).unwrap();

        // Oversized before parsing.
        let oversized = vec![b' '; MAX_CONTROL_PAYLOAD + 1];
        assert_eq!(
            decode_enrollment_payload(&oversized, &local, 5_000),
            Err(RejectReason::PayloadTooLarge)
        );
        // Unknown major and kind.
        let mut unknown_major = value.clone();
        unknown_major["v"] = Value::from(2);
        assert_eq!(
            decode_enrollment_payload(&serde_json::to_vec(&unknown_major).unwrap(), &local, 5_000),
            Err(RejectReason::UnknownMajor)
        );
        let mut unknown_kind = value.clone();
        unknown_kind["kind"] = Value::from("bogus_kind");
        assert_eq!(
            decode_enrollment_payload(&serde_json::to_vec(&unknown_kind).unwrap(), &local, 5_000),
            Err(RejectReason::UnknownKind)
        );
        assert_eq!(
            decode_enrollment_payload(b"not json", &local, 5_000),
            Err(RejectReason::MalformedPayload)
        );
        // Expiry and future skew.
        assert_eq!(
            decode_enrollment_payload(&payload, &local, 200_000),
            Err(RejectReason::ExpiredEvent)
        );
        let mut future = value.clone();
        future["sent_ms"] = Value::from(50_000);
        assert_eq!(
            decode_enrollment_payload(&serde_json::to_vec(&future).unwrap(), &local, 5_000),
            Err(RejectReason::FutureEvent)
        );
        // TTL over 120 s.
        let mut excess = value.clone();
        excess["ttl_ms"] = Value::from(120_001);
        assert_eq!(
            decode_enrollment_payload(&serde_json::to_vec(&excess).unwrap(), &local, 5_000),
            Err(RejectReason::ExcessTtl)
        );
        // Wrong recipient.
        let other_recipient = DeviceId::parse("PEER2").unwrap();
        assert_eq!(
            decode_enrollment_payload(&payload, &other_recipient, 5_000),
            Err(RejectReason::WrongRecipient)
        );
        // Cleartext rejected before decryption/parsing.
        let mut cleartext =
            encrypted_event(EVENT_TYPE_ENROLLMENT, &local, &peer, &key, &user, &payload);
        cleartext.encryption = None;
        assert_eq!(
            service.receive_enrollment(&directory, cleartext, 5_000),
            Err(RejectReason::Cleartext)
        );
        // Valid accepted once; replay rejected by dedup cache.
        let event = encrypted_event(EVENT_TYPE_ENROLLMENT, &local, &peer, &key, &user, &payload);
        service
            .receive_enrollment(&directory, event.clone(), 5_000)
            .unwrap();
        assert_eq!(
            service.receive_enrollment(&directory, event, 5_000),
            Err(RejectReason::Replay)
        );
    }

    #[test]
    fn enrollment_replay_is_rejected_through_full_ttl_and_skew_boundary() {
        let (user, local, peer, _peer2) = ids();
        let key = DeviceKey::parse("peer-curve-key").unwrap();
        let directory = directory_with_peer(&peer, &key, false);
        let mut service = SignalingService::new(user.clone(), local.clone());
        let envelope = enrollment_request_message();
        let sent = envelope.sent_ms.as_millis();
        let payload = encode_enrollment_payload(&envelope, &local, sent).unwrap();
        let event = encrypted_event(EVENT_TYPE_ENROLLMENT, &local, &peer, &key, &user, &payload);
        service
            .receive_enrollment(&directory, event.clone(), sent)
            .unwrap();
        let validity_end = sent + MAX_ENROLLMENT_TTL_MS + MAX_CLOCK_SKEW_MS;
        assert_eq!(
            service.receive_enrollment(&directory, event.clone(), validity_end),
            Err(RejectReason::Replay),
            "message still valid at 130s must be rejected as replay, not accepted or expired"
        );
        assert_eq!(
            service.receive_enrollment(&directory, event, validity_end + 1),
            Err(RejectReason::ExpiredEvent),
            "message must be rejected after the 130s validity boundary"
        );

        // A message received at the earliest allowed clock skew (sender ahead
        // by MAX_CLOCK_SKEW_MS) stays fresh for 140 s from receipt; replay at
        // that exact boundary must still be rejected.
        let mut early_envelope = enrollment_request_message();
        early_envelope.id = proto_id(2);
        let early_sent = 100_000;
        early_envelope.sent_ms = mxcat_protocol::TimestampMs::from_millis(early_sent);
        let received_at = early_sent - MAX_CLOCK_SKEW_MS;
        let early_payload =
            encode_enrollment_payload(&early_envelope, &local, received_at).unwrap();
        let early_event = encrypted_event(
            EVENT_TYPE_ENROLLMENT,
            &local,
            &peer,
            &key,
            &user,
            &early_payload,
        );
        service
            .receive_enrollment(&directory, early_event.clone(), received_at)
            .unwrap();
        let receipt_deadline = received_at + MAX_ENROLLMENT_TTL_MS + 2 * MAX_CLOCK_SKEW_MS;
        assert_eq!(
            service.receive_enrollment(&directory, early_event.clone(), receipt_deadline),
            Err(RejectReason::Replay),
            "message received at sent-skew must be rejected as replay at 140 s"
        );
        assert_eq!(
            service.receive_enrollment(&directory, early_event, receipt_deadline + 1),
            Err(RejectReason::ExpiredEvent),
            "message must be expired after the inclusive 140 s receipt boundary"
        );
    }

    #[test]
    fn enrollment_send_is_explicit_and_tracks_failed_recipients_without_retry() {
        let (user, local, peer, _peer2) = ids();
        let key = DeviceKey::parse("peer-curve-key").unwrap();
        let directory = directory_with_peer(&peer, &key, false);
        let mut service = SignalingService::new(user.clone(), local.clone());
        let mut request = enrollment_request_message();
        // Send from local -> peer.
        request.to = proto_device(peer.as_str());
        request.requester_device = Some(proto_device(local.as_str()));
        let mut backend = TestBackend::new();
        assert_eq!(
            service
                .send_enrollment(&mut backend, &directory, &request, 5_000)
                .unwrap(),
            SendOutcome::Submitted
        );
        assert_eq!(backend.sent.len(), 1);
        assert_eq!(backend.sent[0].event_type, EVENT_TYPE_ENROLLMENT);
        let map = backend.sent[0].explicit_recipient_map();
        assert_eq!(
            map,
            BTreeMap::from([(user.as_str().to_owned(), vec![peer.as_str().to_owned()])])
        );
        // Failed recipient is reported individually with no broadcast retry.
        backend.failures = SendFailureMap::new(BTreeMap::from([(
            user.as_str().to_owned(),
            vec![peer.as_str().to_owned()],
        )]));
        match service.send_enrollment(&mut backend, &directory, &request, 5_000) {
            Err(SignalingError::RecipientFailed(failures)) => {
                assert_eq!(
                    failures.get(user.as_str()).unwrap(),
                    &vec![peer.as_str().to_owned()]
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(backend.sent.len(), 2, "no retry or broadcast");
        // Wildcard and local recipients rejected before backend I/O.
        backend.failures = SendFailureMap::default();
        assert!(mxcat_protocol::DeviceId::new("*").is_err());
        assert!(mxcat_protocol::DeviceId::new("AllDevices").is_err());
        for wildcard in ["*", "AllDevices"] {
            let wildcard_device = DeviceId::parse(wildcard).unwrap();
            let before = backend.sent.len();
            assert_eq!(
                service.prepare_send(&directory, &wildcard_device, EventFamily::Enrollment, b"{}"),
                Err(SignalingError::WildcardRecipient)
            );
            assert_eq!(backend.sent.len(), before);
        }
        let mut local_message = request.clone();
        local_message.to = proto_device(local.as_str());
        let before = backend.sent.len();
        assert_eq!(
            service.send_enrollment(&mut backend, &directory, &local_message, 5_000),
            Err(SignalingError::LocalRecipient)
        );
        assert_eq!(backend.sent.len(), before);
    }

    #[test]
    fn dedup_cache_is_bounded_retains_two_minutes_and_includes_peer_key() {
        let mut cache = DedupCache::new(1_000, 2);
        assert_eq!(cache.ttl_ms(), DEDUP_TTL_MS);
        let peer = DeviceId::parse("PEER").unwrap();
        let key_a = DeviceKey::parse("key-a").unwrap();
        let key_b = DeviceKey::parse("key-b").unwrap();
        let id = MessageId::parse(&hex::encode([8u8; 16])).unwrap();
        let key1 = DedupKey::new(&peer, &key_a, &id);
        cache.check_and_insert(key1.clone(), 0).unwrap();
        assert_eq!(
            cache.check_and_insert(key1.clone(), 100_000),
            Err(RejectReason::Replay)
        );
        // Peer key is part of the dedup key.
        let key_other = DedupKey::new(&peer, &key_b, &id);
        cache.check_and_insert(key_other, 100_000).unwrap();
        // A full cache of unexpired entries fails closed and keeps prior
        // entries replay-protected instead of evicting the oldest one.
        let mut rng = SequenceRandom { byte: 100 };
        let id3 = random_id(&mut rng);
        let key3 = DedupKey::new(&peer, &key_a, &id3);
        assert_eq!(
            cache.check_and_insert(key3.clone(), 100_001),
            Err(RejectReason::ReplayCacheFull)
        );
        assert_eq!(cache.len(), 2);
        assert_eq!(
            cache.check_and_insert(key1.clone(), 100_001),
            Err(RejectReason::Replay)
        );
        // The oldest entry stays live at its inclusive 140 s boundary.
        assert_eq!(
            cache.check_and_insert(key1, 140_000),
            Err(RejectReason::Replay)
        );
        assert_eq!(
            cache.check_and_insert(key3.clone(), 140_000),
            Err(RejectReason::ReplayCacheFull)
        );
        // One millisecond later it expires and capacity frees.
        cache.check_and_insert(key3, 140_001).unwrap();
        assert_eq!(cache.len(), 2);
        // Expiry after at least two minutes.
        let id4 = random_id(&mut rng);
        let key4 = DedupKey::new(&peer, &key_a, &id4);
        cache.check_and_insert(key4.clone(), 300_000).unwrap();
        assert_eq!(
            cache.check_and_insert(key4, 300_000),
            Err(RejectReason::Replay)
        );
    }

    #[test]
    fn dedup_cache_prunes_expired_entry_after_wall_clock_rollback() {
        let mut cache = DedupCache::new(1_000, 2);
        let peer = DeviceId::parse("PEER").unwrap();
        let key = DeviceKey::parse("key-a").unwrap();
        let id_a = MessageId::parse(&hex::encode([9u8; 16])).unwrap();
        let id_b = MessageId::parse(&hex::encode([10u8; 16])).unwrap();
        let id_c = MessageId::parse(&hex::encode([11u8; 16])).unwrap();
        let key_a = DedupKey::new(&peer, &key, &id_a);
        let key_b = DedupKey::new(&peer, &key, &id_b);
        let key_c = DedupKey::new(&peer, &key, &id_c);
        // A is inserted later on the wall clock than B but expires later.
        cache.check_and_insert(key_a.clone(), 100_000).unwrap();
        cache.check_and_insert(key_b.clone(), 0).unwrap();
        assert_eq!(cache.len(), 2);
        // At 140_001 B has expired even though A, at the front of insertion
        // order, is still live through 240_000.
        cache.check_and_insert(key_c.clone(), 140_001).unwrap();
        assert_eq!(cache.len(), 2);
        assert_eq!(
            cache.check_and_insert(key_a, 140_001),
            Err(RejectReason::Replay)
        );
        assert_eq!(
            cache.check_and_insert(key_c, 140_001),
            Err(RejectReason::Replay)
        );
        // B was pruned and can be accepted again once capacity frees.
        cache.check_and_insert(key_b, 240_001).unwrap();
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn protocol_freshness_allows_documented_clock_skew() {
        let (user, local, peer, _) = ids();
        let key = DeviceKey::parse("peer-curve-key").unwrap();
        let directory = directory_with_peer(&peer, &key, true);
        let mut service = SignalingService::new(user.clone(), local.clone());
        let mut random = SequenceRandom { byte: 11 };
        let envelope = ProtocolEnvelope::new(
            ProtocolKind::Discover,
            random_id(&mut random),
            local.clone(),
            None,
            1_000,
            1_000,
        );
        let payload = envelope_bytes(&envelope).unwrap();
        let event = encrypted_event(EVENT_TYPE_SIGNAL, &local, &peer, &key, &user, &payload);
        let deadline = 1_000 + 1_000 + MAX_CLOCK_SKEW_MS;
        // Receiver clock ahead of sender within allowed skew stays fresh.
        service
            .receive_protocol(&directory, event.clone(), deadline)
            .unwrap();
        let mut late_id = envelope.clone();
        late_id.id = random_id(&mut random);
        let late_payload = envelope_bytes(&late_id).unwrap();
        let late = encrypted_event(EVENT_TYPE_SIGNAL, &local, &peer, &key, &user, &late_payload);
        assert_eq!(
            service.receive_protocol(&directory, late, deadline + 1),
            Err(RejectReason::ExpiredEvent)
        );
        // Sender timestamp ahead of receiver by exactly the skew is accepted;
        // one millisecond beyond is rejected.
        let mut ahead = ProtocolEnvelope::new(
            ProtocolKind::Discover,
            random_id(&mut random),
            local.clone(),
            None,
            20_000,
            1_000,
        );
        let ahead_payload = envelope_bytes(&ahead).unwrap();
        let ahead_event = encrypted_event(
            EVENT_TYPE_SIGNAL,
            &local,
            &peer,
            &key,
            &user,
            &ahead_payload,
        );
        service
            .receive_protocol(&directory, ahead_event, 20_000 - MAX_CLOCK_SKEW_MS)
            .unwrap();
        ahead.id = random_id(&mut random);
        let too_far_payload = envelope_bytes(&ahead).unwrap();
        let too_far = encrypted_event(
            EVENT_TYPE_SIGNAL,
            &local,
            &peer,
            &key,
            &user,
            &too_far_payload,
        );
        assert_eq!(
            service.receive_protocol(&directory, too_far, 20_000 - MAX_CLOCK_SKEW_MS - 1),
            Err(RejectReason::FutureEvent)
        );
    }

    #[test]
    fn rejection_reason_for_forwarded_key_and_unapproved_protocol() {
        let (user, local, peer, _) = ids();
        let key = DeviceKey::parse("peer-curve-key").unwrap();
        let directory = directory_with_peer(&peer, &key, true);
        let mut service = SignalingService::new(user.clone(), local.clone());
        let mut random = SequenceRandom { byte: 7 };
        let envelope = ProtocolEnvelope::new(
            ProtocolKind::Discover,
            random_id(&mut random),
            local.clone(),
            None,
            1_000,
            30_000,
        );
        let bytes = encode_protocol_payload(&envelope, &local, 1_000).unwrap();
        let mut forwarded = encrypted_event(EVENT_TYPE_SIGNAL, &local, &peer, &key, &user, &bytes);
        forwarded.encryption.as_mut().unwrap().forwarded = true;
        assert_eq!(
            service.receive_protocol(&directory, forwarded, 1_000),
            Err(RejectReason::ForwardedKey)
        );
        let mut wrong_algorithm =
            encrypted_event(EVENT_TYPE_SIGNAL, &local, &peer, &key, &user, &bytes);
        wrong_algorithm.encryption.as_mut().unwrap().algorithm =
            EncryptionAlgorithm::Other("m.olm.v2".into());
        assert_eq!(
            service.receive_protocol(&directory, wrong_algorithm, 1_000),
            Err(RejectReason::UnsupportedAlgorithm)
        );
        let unapproved_dir = directory_with_peer(&peer, &key, false);
        assert!(!unapproved_dir.get(&peer).unwrap().approval.is_approved());
        let event = encrypted_event(EVENT_TYPE_SIGNAL, &local, &peer, &key, &user, &bytes);
        assert_eq!(
            service.receive_protocol(&unapproved_dir, event, 1_000),
            Err(RejectReason::UnapprovedSender)
        );
    }
}
