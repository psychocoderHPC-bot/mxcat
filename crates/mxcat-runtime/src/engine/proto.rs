// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Protocol v1 message construction and validation helpers for the engine.
//!
//! Core reducer effects are translated into validated `mxcat-protocol`
//! messages. All identifiers, timestamps and TTLs are validated by the
//! protocol crate before they reach the encrypted transport.

use mxcat_core::{
    self as core, ConnectSpec, DurationMs as CoreDurationMs, IcePolicy as CoreIcePolicy,
    IpFamily as CoreIpFamily, ListenSpec, Mode as CoreMode, ReserveRefusal, StunPolicy,
    TurnMode as CoreTurnMode,
};
use mxcat_matrix::{OsRandom, RandomSource};
use mxcat_protocol::sdp::{DtlsFingerprint as ProtoFingerprint, FingerprintAlgorithm};
use mxcat_protocol::{
    AttemptId as ProtoAttemptId, AuthorizationMethod as ProtoAuthorizationMethod,
    Availability as ProtoAvailability, ChallengeId, ConfirmationPhrase,
    DurationMs as ProtoDurationMs, EnrollmentKind, EnrollmentMessage, IceCandidate, IceGeneration,
    InstanceId, MAX_HANDSHAKE_LIMIT_MS, MAX_HEARTBEAT_MS, MAX_LEASE_TIMEOUT_MS, Message, MessageId,
    MessageKind, PeerKey, Port as ProtoPort, RefusalReason, RequestId as ProtoRequestId,
    ServiceMode, ServiceName, SessionId as ProtoSessionId, TimestampMs,
};
use mxcat_tcp::{
    EndpointSelectors, parse_allow_from, resolve_connect_bind, resolve_listen_target,
    validate_source_policy,
};

use super::EngineError;
use crate::ipc::{
    ConnectRequest, IcePolicyWire, IpFamilyWire, ListenRequest, ListenerModeWire,
    NetworkDisclosureInfo, TurnModeWire,
};

/// Maximum TTL used for service signaling messages (30 s).
pub const DEFAULT_MESSAGE_TTL_MS: u64 = 30_000;
/// Default enrollment TTL (120 s).
pub const DEFAULT_ENROLLMENT_TTL_MS: u64 = 120_000;

/// Current wall clock in milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Generate a fresh 128-bit lowercase hexadecimal identifier.
pub fn random_hex_16() -> Result<String, EngineError> {
    let mut bytes = [0u8; 16];
    OsRandom
        .fill_bytes(&mut bytes)
        .map_err(|_| EngineError::Daemon("randomness source failed".into()))?;
    Ok(hex::encode(bytes))
}

/// Generate a fresh 128-bit namespace mixed into locally generated request IDs.
pub fn random_request_namespace() -> Result<[u8; 16], EngineError> {
    let mut bytes = [0u8; 16];
    OsRandom
        .fill_bytes(&mut bytes)
        .map_err(|_| EngineError::Daemon("randomness source failed".into()))?;
    Ok(bytes)
}

/// Generate a fresh cryptographic listener-instance generation seed.
///
/// The high bit is cleared so subsequent listener restarts remain increments
/// without overflowing `u64`; zero is rejected.
pub fn random_listener_generation() -> Result<core::Generation, EngineError> {
    let mut bytes = [0u8; 8];
    OsRandom
        .fill_bytes(&mut bytes)
        .map_err(|_| EngineError::Daemon("randomness source failed".into()))?;
    let value = (u64::from_be_bytes(bytes) & 0x7fff_ffff_ffff_ffff).max(1);
    core::Generation::new(value).map_err(EngineError::Core)
}

/// Generate a fresh protocol message identifier.
pub fn new_message_id() -> Result<MessageId, EngineError> {
    let hex = random_hex_16()?;
    MessageId::new(&hex).map_err(|err| EngineError::Protocol(err.to_string()))
}

/// Encode a core listener generation into a protocol instance identifier.
pub fn generation_instance(generation: core::Generation) -> InstanceId {
    let mut bytes = [0u8; 16];
    bytes[8..].copy_from_slice(&generation.get().to_be_bytes());
    InstanceId::new(&hex::encode(bytes)).expect("encoded instance is 32 hex characters")
}

/// Decode a protocol instance identifier back into a core generation.
pub fn instance_generation(instance: &InstanceId) -> Result<core::Generation, EngineError> {
    let raw = hex::decode(instance.as_str())
        .map_err(|_| EngineError::Protocol("invalid instance id".into()))?;
    if raw.len() != 16 || raw[..8] != [0u8; 8] {
        return Err(EngineError::Protocol("invalid instance id".into()));
    }
    let value = u64::from_be_bytes(raw[8..].try_into().expect("8 bytes"));
    core::Generation::new(value).map_err(EngineError::Core)
}

/// Convert a core request id into a protocol request id.
pub fn proto_request_id(id: &core::RequestId) -> Result<ProtoRequestId, EngineError> {
    ProtoRequestId::new(id.as_str()).map_err(|err| EngineError::Protocol(err.to_string()))
}

/// Convert a protocol request id into a core request id.
pub fn core_request_id(id: &ProtoRequestId) -> Result<core::RequestId, EngineError> {
    core::RequestId::new(id.as_str()).map_err(EngineError::Core)
}

/// Convert a protocol message id into a core request id (same 128-bit hex).
pub fn core_request_id_from_message(id: &MessageId) -> Result<core::RequestId, EngineError> {
    core::RequestId::new(id.as_str()).map_err(EngineError::Core)
}

/// Convert a core session id into a protocol session id.
pub fn proto_session_id(id: &core::SessionId) -> Result<ProtoSessionId, EngineError> {
    ProtoSessionId::new(id.as_str()).map_err(|err| EngineError::Protocol(err.to_string()))
}

/// Convert a protocol session id into a core session id.
pub fn core_session_id(id: &ProtoSessionId) -> Result<core::SessionId, EngineError> {
    core::SessionId::new(id.as_str()).map_err(EngineError::Core)
}

/// Convert a core attempt id into a protocol attempt id.
pub fn proto_attempt_id(id: &core::AttemptId) -> Result<ProtoAttemptId, EngineError> {
    ProtoAttemptId::new(id.as_str()).map_err(|err| EngineError::Protocol(err.to_string()))
}

/// Convert a protocol attempt id into a core attempt id.
pub fn core_attempt_id(id: &ProtoAttemptId) -> Result<core::AttemptId, EngineError> {
    core::AttemptId::new(id.as_str()).map_err(EngineError::Core)
}

/// Convert a core device id into a protocol device id.
pub fn proto_device(device: &str) -> Result<mxcat_protocol::DeviceId, EngineError> {
    mxcat_protocol::DeviceId::new(device).map_err(|err| EngineError::Protocol(err.to_string()))
}

/// Convert a core service name into a protocol service name.
pub fn proto_service(service: &core::ServiceName) -> Result<ServiceName, EngineError> {
    ServiceName::new(service.as_str()).map_err(|err| EngineError::Protocol(err.to_string()))
}

/// Convert a core target port into a protocol port.
pub fn proto_port(port: core::Port) -> Result<ProtoPort, EngineError> {
    ProtoPort::new(port.get()).map_err(|err| EngineError::Protocol(err.to_string()))
}

/// Convert a core mode into a protocol service mode.
pub fn proto_mode(mode: CoreMode) -> ServiceMode {
    match mode {
        CoreMode::Exclusive => ServiceMode::Exclusive,
        CoreMode::Multi { .. } => ServiceMode::Multi,
    }
}

/// Convert a protocol service mode into a core mode.
pub fn core_mode(mode: ServiceMode) -> CoreMode {
    match mode {
        ServiceMode::Exclusive => CoreMode::exclusive(),
        ServiceMode::Multi => CoreMode::multi(),
    }
}

/// Convert a core refusal reason into a protocol refusal reason.
pub fn proto_refusal(reason: ReserveRefusal) -> RefusalReason {
    match reason {
        ReserveRefusal::Busy => RefusalReason::Busy,
        ReserveRefusal::NoSuchService => RefusalReason::NoSuchService,
        ReserveRefusal::Denied => RefusalReason::Denied,
        ReserveRefusal::Unsupported => RefusalReason::Unsupported,
        ReserveRefusal::StaleInstance => RefusalReason::StaleInstance,
        ReserveRefusal::Capacity => RefusalReason::Capacity,
        ReserveRefusal::Protocol => RefusalReason::Protocol,
        ReserveRefusal::Cancelled => RefusalReason::Cancelled,
        ReserveRefusal::Unavailable => RefusalReason::Unavailable,
    }
}

/// Convert a protocol refusal reason into a core refusal reason.
pub fn core_refusal(reason: RefusalReason) -> ReserveRefusal {
    match reason {
        RefusalReason::Busy => ReserveRefusal::Busy,
        RefusalReason::NoSuchService => ReserveRefusal::NoSuchService,
        RefusalReason::Denied => ReserveRefusal::Denied,
        RefusalReason::Unsupported => ReserveRefusal::Unsupported,
        RefusalReason::StaleInstance => ReserveRefusal::StaleInstance,
        RefusalReason::Capacity => ReserveRefusal::Capacity,
        RefusalReason::Protocol => ReserveRefusal::Protocol,
        RefusalReason::Cancelled => ReserveRefusal::Cancelled,
        RefusalReason::Unavailable => ReserveRefusal::Unavailable,
    }
}

fn base_message(
    kind: MessageKind,
    id: MessageId,
    to: &str,
    service: Option<ServiceName>,
    now_ms: u64,
) -> Result<Message, EngineError> {
    Ok(Message {
        v: mxcat_protocol::PROTOCOL_VERSION,
        kind,
        id,
        to: proto_device(to)?,
        service,
        sent_ms: TimestampMs::from_millis(now_ms),
        ttl_ms: ProtoDurationMs::from_millis(DEFAULT_MESSAGE_TTL_MS),
        request_id: None,
        instance: None,
        attempt: None,
        session: None,
        name: None,
        port: None,
        mode: None,
        availability: None,
        reason: None,
        retry_after_ms: None,
        authorization_method: None,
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

/// Build a `discover` message. The logical id doubles as the discovery
/// correlation id so replies carry it in `request_id`.
pub fn message_discover(
    to: &str,
    service: Option<&core::ServiceName>,
    request_id: &core::RequestId,
    now_ms: u64,
) -> Result<Message, EngineError> {
    let id = MessageId::new(request_id.as_str())
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    let message = base_message(
        MessageKind::Discover,
        id,
        to,
        service.map(proto_service).transpose()?,
        now_ms,
    )?;
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

/// Build an `offer` reply.
#[allow(clippy::too_many_arguments)]
pub fn message_offer(
    to: &str,
    service: &core::ServiceName,
    request_id: &core::RequestId,
    generation: core::Generation,
    port: core::Port,
    mode: CoreMode,
    available: bool,
    now_ms: u64,
) -> Result<Message, EngineError> {
    let proto_service = proto_service(service)?;
    let mut message = base_message(
        MessageKind::Offer,
        new_message_id()?,
        to,
        Some(proto_service.clone()),
        now_ms,
    )?;
    message.request_id = Some(proto_request_id(request_id)?);
    message.instance = Some(generation_instance(generation));
    message.name = Some(proto_service);
    message.port = Some(proto_port(port)?);
    message.mode = Some(proto_mode(mode));
    message.availability = Some(if available {
        ProtoAvailability::Available
    } else {
        ProtoAvailability::Busy
    });
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

/// Build a `reserve` request.
pub fn message_reserve(
    to: &str,
    service: &core::ServiceName,
    request_id: &core::RequestId,
    generation: core::Generation,
    now_ms: u64,
) -> Result<Message, EngineError> {
    let mut message = base_message(
        MessageKind::Reserve,
        new_message_id()?,
        to,
        Some(proto_service(service)?),
        now_ms,
    )?;
    message.request_id = Some(proto_request_id(request_id)?);
    message.instance = Some(generation_instance(generation));
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

/// Build a `busy` or `reject` reply.
pub fn message_refusal(
    to: &str,
    service: &core::ServiceName,
    request_id: &core::RequestId,
    generation: core::Generation,
    reason: ReserveRefusal,
    retry_after: Option<CoreDurationMs>,
    now_ms: u64,
) -> Result<Message, EngineError> {
    let kind = if reason.is_busy() && matches!(reason, ReserveRefusal::Busy) {
        MessageKind::Busy
    } else {
        MessageKind::Reject
    };
    let mut message = base_message(
        kind,
        new_message_id()?,
        to,
        Some(proto_service(service)?),
        now_ms,
    )?;
    message.request_id = Some(proto_request_id(request_id)?);
    message.instance = Some(generation_instance(generation));
    message.reason = Some(proto_refusal(reason));
    message.retry_after_ms =
        retry_after.map(|value| ProtoDurationMs::from_millis(value.as_millis()));
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

/// Build a `grant` reply.
#[allow(clippy::too_many_arguments)]
pub fn message_grant(
    to: &str,
    service: &core::ServiceName,
    request_id: &core::RequestId,
    generation: core::Generation,
    session: &core::SessionId,
    method: &core::AuthorizationMethod,
    handshake_limit: CoreDurationMs,
    heartbeat: CoreDurationMs,
    lease_timeout: CoreDurationMs,
    now_ms: u64,
) -> Result<Message, EngineError> {
    let mut message = base_message(
        MessageKind::Grant,
        new_message_id()?,
        to,
        Some(proto_service(service)?),
        now_ms,
    )?;
    message.request_id = Some(proto_request_id(request_id)?);
    message.instance = Some(generation_instance(generation));
    message.session = Some(proto_session_id(session)?);
    let parsed = ProtoAuthorizationMethod::parse(method.as_str())
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    message.authorization_method = Some(parsed);
    message.handshake_limit_ms = Some(ProtoDurationMs::from_millis(handshake_limit.as_millis()));
    message.heartbeat_ms = Some(ProtoDurationMs::from_millis(heartbeat.as_millis()));
    message.lease_timeout_ms = Some(ProtoDurationMs::from_millis(lease_timeout.as_millis()));
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

/// Convert an RTC DTLS fingerprint into the protocol representation.
pub fn proto_fingerprint(
    fingerprint: &mxcat_rtc::DtlsFingerprint,
) -> Result<ProtoFingerprint, EngineError> {
    let algorithm = match fingerprint.algorithm.as_str() {
        "sha-256" => FingerprintAlgorithm::Sha256,
        "sha-384" => FingerprintAlgorithm::Sha384,
        other => {
            return Err(EngineError::Negotiation(format!(
                "unsupported DTLS fingerprint algorithm {other}"
            )));
        }
    };
    ProtoFingerprint::new(algorithm, &fingerprint.value)
        .map_err(|err| EngineError::Protocol(err.to_string()))
}

/// Convert a protocol fingerprint from authenticated signaling into the RTC
/// adapter representation.
pub fn rtc_fingerprint(
    fingerprint: &ProtoFingerprint,
) -> Result<mxcat_rtc::DtlsFingerprint, EngineError> {
    mxcat_rtc::DtlsFingerprint::new(
        fingerprint.algorithm().as_str(),
        fingerprint.value().as_str(),
    )
    .map_err(|err| EngineError::Negotiation(err.to_string()))
}

/// Build one or more `rtc_offer`/`rtc_answer` messages for a local description.
pub fn messages_rtc_description(
    to: &str,
    kind: MessageKind,
    service: &core::ServiceName,
    session: &core::SessionId,
    attempt: &core::AttemptId,
    local: &mxcat_rtc::LocalDescriptionSignal,
    now_ms: u64,
) -> Result<Vec<Message>, EngineError> {
    let sdp_text = mxcat_protocol::sdp::SdpText::new(local.sdp.clone())
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    let fingerprint = proto_fingerprint(&local.fingerprint)?;
    if !sdp_text.needs_fragmentation() {
        let mut message = base_message(
            kind,
            new_message_id()?,
            to,
            Some(proto_service(service)?),
            now_ms,
        )?;
        message.session = Some(proto_session_id(session)?);
        message.attempt = Some(proto_attempt_id(attempt)?);
        message.sdp = Some(sdp_text.clone());
        message.dtls_fingerprints = Some(vec![fingerprint.clone()]);
        match message.validate() {
            Ok(()) => return Ok(vec![message]),
            Err(mxcat_protocol::ProtocolError::Oversized { .. }) => {}
            Err(err) => return Err(EngineError::Protocol(err.to_string())),
        }
    }
    let transfer = mxcat_protocol::TransferId::new(&random_hex_16()?)
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    let fragments = mxcat_protocol::sdp::fragment_sdp(transfer, &sdp_text)
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    let mut messages = Vec::with_capacity(fragments.len());
    for fragment in fragments {
        let mut message = base_message(
            kind,
            new_message_id()?,
            to,
            Some(proto_service(service)?),
            now_ms,
        )?;
        message.session = Some(proto_session_id(session)?);
        message.attempt = Some(proto_attempt_id(attempt)?);
        message.sdp_fragment = Some(fragment);
        message.dtls_fingerprints = Some(vec![fingerprint.clone()]);
        message
            .validate()
            .map_err(|err| EngineError::Protocol(err.to_string()))?;
        messages.push(message);
    }
    Ok(messages)
}

/// Build an `ice` message carrying one candidate.
pub fn message_ice(
    to: &str,
    service: &core::ServiceName,
    session: &core::SessionId,
    attempt: &core::AttemptId,
    generation: u64,
    candidate: &str,
    now_ms: u64,
) -> Result<Message, EngineError> {
    let candidate =
        IceCandidate::new(candidate).map_err(|err| EngineError::Protocol(err.to_string()))?;
    let mut message = base_message(
        MessageKind::Ice,
        new_message_id()?,
        to,
        Some(proto_service(service)?),
        now_ms,
    )?;
    message.session = Some(proto_session_id(session)?);
    message.attempt = Some(proto_attempt_id(attempt)?);
    message.ice_generation = Some(IceGeneration::new(generation));
    message.candidates = Some(vec![candidate]);
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

/// Build an `ice_done` message.
pub fn message_ice_done(
    to: &str,
    service: &core::ServiceName,
    session: &core::SessionId,
    attempt: &core::AttemptId,
    generation: u64,
    now_ms: u64,
) -> Result<Message, EngineError> {
    let mut message = base_message(
        MessageKind::IceDone,
        new_message_id()?,
        to,
        Some(proto_service(service)?),
        now_ms,
    )?;
    message.session = Some(proto_session_id(session)?);
    message.attempt = Some(proto_attempt_id(attempt)?);
    message.ice_generation = Some(IceGeneration::new(generation));
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

/// Build a `close` notification.
pub fn message_close(
    to: &str,
    service: &core::ServiceName,
    session: &core::SessionId,
    now_ms: u64,
) -> Result<Message, EngineError> {
    let mut message = base_message(
        MessageKind::Close,
        new_message_id()?,
        to,
        Some(proto_service(service)?),
        now_ms,
    )?;
    message.session = Some(proto_session_id(session)?);
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

/// Build a `cancel` notification.
pub fn message_cancel(
    to: &str,
    service: &core::ServiceName,
    attempt: &core::AttemptId,
    now_ms: u64,
) -> Result<Message, EngineError> {
    let mut message = base_message(
        MessageKind::Cancel,
        new_message_id()?,
        to,
        Some(proto_service(service)?),
        now_ms,
    )?;
    message.attempt = Some(proto_attempt_id(attempt)?);
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

/// Build an enrollment request message.
pub fn enrollment_request(
    to: &str,
    requester_device: &str,
    requester_key: &str,
    approver: &str,
    now_ms: u64,
) -> Result<EnrollmentMessage, EngineError> {
    let message = EnrollmentMessage {
        v: mxcat_protocol::PROTOCOL_VERSION,
        kind: EnrollmentKind::EnrollmentRequest,
        id: new_message_id()?,
        to: proto_device(to)?,
        sent_ms: TimestampMs::from_millis(now_ms),
        ttl_ms: ProtoDurationMs::from_millis(DEFAULT_ENROLLMENT_TTL_MS),
        request_id: None,
        instance: None,
        challenge: None,
        requester_device: Some(proto_device(requester_device)?),
        requester_key: Some(
            mxcat_protocol::PeerKey::new(requester_key)
                .map_err(|err| EngineError::Protocol(err.to_string()))?,
        ),
        approver: Some(proto_device(approver)?),
        confirmation_phrase: None,
        single_use: Some(true),
    };
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

/// Encode a listener boot generation into a protocol instance identifier.
pub fn instance_from_boot_generation(value: u64) -> InstanceId {
    let mut bytes = [0u8; 16];
    bytes[8..].copy_from_slice(&value.to_be_bytes());
    InstanceId::new(&hex::encode(bytes)).expect("encoded instance id")
}

/// Decode a listener boot generation from a protocol instance identifier.
pub fn boot_generation_from_instance(instance: &InstanceId) -> Result<u64, EngineError> {
    let raw = hex::decode(instance.as_str())
        .map_err(|_| EngineError::Protocol("invalid instance id".into()))?;
    if raw.len() != 16 || raw[..8] != [0u8; 8] {
        return Err(EngineError::Protocol("invalid instance id".into()));
    }
    Ok(u64::from_be_bytes(raw[8..].try_into().expect("8 bytes")))
}

/// Build an `enrollment_challenge` message bound to a listener boot generation.
#[allow(clippy::too_many_arguments)]
pub fn enrollment_challenge(
    to: &str,
    request_id: &str,
    boot_generation: u64,
    challenge: &str,
    requester_device: &str,
    requester_key: &str,
    approver: &str,
    confirmation_phrase: &str,
    now_ms: u64,
) -> Result<EnrollmentMessage, EngineError> {
    let message = EnrollmentMessage {
        v: mxcat_protocol::PROTOCOL_VERSION,
        kind: EnrollmentKind::EnrollmentChallenge,
        id: new_message_id()?,
        to: proto_device(to)?,
        sent_ms: TimestampMs::from_millis(now_ms),
        ttl_ms: ProtoDurationMs::from_millis(DEFAULT_ENROLLMENT_TTL_MS),
        request_id: Some(
            ProtoRequestId::new(request_id)
                .map_err(|err| EngineError::Protocol(err.to_string()))?,
        ),
        instance: Some(instance_from_boot_generation(boot_generation)),
        challenge: Some(
            ChallengeId::new(challenge).map_err(|err| EngineError::Protocol(err.to_string()))?,
        ),
        requester_device: Some(proto_device(requester_device)?),
        requester_key: Some(
            PeerKey::new(requester_key).map_err(|err| EngineError::Protocol(err.to_string()))?,
        ),
        approver: Some(proto_device(approver)?),
        confirmation_phrase: Some(
            ConfirmationPhrase::new(confirmation_phrase)
                .map_err(|err| EngineError::Protocol(err.to_string()))?,
        ),
        single_use: Some(true),
    };
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

/// Build a signed `enrollment_approval` or `enrollment_denial` decision.
#[allow(clippy::too_many_arguments)]
pub fn enrollment_decision(
    kind: EnrollmentKind,
    to: &str,
    request_id: &str,
    boot_generation: u64,
    challenge: &str,
    requester_device: &str,
    requester_key: &str,
    approver: &str,
    now_ms: u64,
) -> Result<EnrollmentMessage, EngineError> {
    if !matches!(
        kind,
        EnrollmentKind::EnrollmentApproval | EnrollmentKind::EnrollmentDenial
    ) {
        return Err(EngineError::InvalidRequest(
            "enrollment decision kind must be approval or denial".into(),
        ));
    }
    let message = EnrollmentMessage {
        v: mxcat_protocol::PROTOCOL_VERSION,
        kind,
        id: new_message_id()?,
        to: proto_device(to)?,
        sent_ms: TimestampMs::from_millis(now_ms),
        ttl_ms: ProtoDurationMs::from_millis(DEFAULT_ENROLLMENT_TTL_MS),
        request_id: Some(
            ProtoRequestId::new(request_id)
                .map_err(|err| EngineError::Protocol(err.to_string()))?,
        ),
        instance: Some(instance_from_boot_generation(boot_generation)),
        challenge: Some(
            ChallengeId::new(challenge).map_err(|err| EngineError::Protocol(err.to_string()))?,
        ),
        requester_device: Some(proto_device(requester_device)?),
        requester_key: Some(
            PeerKey::new(requester_key).map_err(|err| EngineError::Protocol(err.to_string()))?,
        ),
        approver: Some(proto_device(approver)?),
        confirmation_phrase: None,
        single_use: Some(true),
    };
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

/// Build an `enrollment_confirmed` message returned to the requester after
/// the listener persisted the peer grant.
pub fn enrollment_confirmed(
    to: &str,
    request_id: &str,
    boot_generation: u64,
    challenge: &str,
    approver: &str,
    now_ms: u64,
) -> Result<EnrollmentMessage, EngineError> {
    let message = EnrollmentMessage {
        v: mxcat_protocol::PROTOCOL_VERSION,
        kind: EnrollmentKind::EnrollmentConfirmed,
        id: new_message_id()?,
        to: proto_device(to)?,
        sent_ms: TimestampMs::from_millis(now_ms),
        ttl_ms: ProtoDurationMs::from_millis(DEFAULT_ENROLLMENT_TTL_MS),
        request_id: Some(
            ProtoRequestId::new(request_id)
                .map_err(|err| EngineError::Protocol(err.to_string()))?,
        ),
        instance: Some(instance_from_boot_generation(boot_generation)),
        challenge: Some(
            ChallengeId::new(challenge).map_err(|err| EngineError::Protocol(err.to_string()))?,
        ),
        requester_device: None,
        requester_key: None,
        approver: Some(proto_device(approver)?),
        confirmation_phrase: None,
        single_use: Some(true),
    };
    message
        .validate()
        .map_err(|err| EngineError::Protocol(err.to_string()))?;
    Ok(message)
}

/// Convert wire listener request into a validated core listen specification.
pub fn listen_request_to_spec(request: &ListenRequest) -> Result<ListenSpec, EngineError> {
    if request.heartbeat_ms > MAX_HEARTBEAT_MS {
        return Err(EngineError::Core(core::CoreError::invalid_spec(
            "heartbeat interval exceeds the protocol maximum",
        )));
    }
    if request.timeout_ms > MAX_LEASE_TIMEOUT_MS {
        return Err(EngineError::Core(core::CoreError::invalid_spec(
            "lease timeout exceeds the protocol maximum",
        )));
    }
    if request.handshake_timeout_ms > MAX_HANDSHAKE_LIMIT_MS {
        return Err(EngineError::Core(core::CoreError::invalid_spec(
            "handshake timeout exceeds the protocol maximum",
        )));
    }
    let name = core::ServiceName::new(&request.name).map_err(EngineError::Core)?;
    let target = resolve_listen_target(&EndpointSelectors::listen(
        Some(request.target.as_str()),
        None,
    ))
    .map_err(EngineError::Tcp)?;
    let mode = match request.mode {
        ListenerModeWire::Exclusive => CoreMode::exclusive(),
        ListenerModeWire::Multi => {
            if let Some(limit) = request.max_clients {
                CoreMode::multi_with_limit(limit).map_err(EngineError::Core)?
            } else {
                CoreMode::multi()
            }
        }
    };
    let ice = ice_policy_from_wire(&request.ice)?;
    let mut spec = ListenSpec::new(name, target).map_err(EngineError::Core)?;
    spec.mode = mode;
    spec.heartbeat = CoreDurationMs::from_millis(request.heartbeat_ms);
    spec.timeout = CoreDurationMs::from_millis(request.timeout_ms);
    spec.handshake_timeout = CoreDurationMs::from_millis(request.handshake_timeout_ms);
    spec.ice = ice;
    spec.validate().map_err(EngineError::Core)?;
    Ok(spec)
}

/// Convert wire connector request into a validated core connect specification.
pub fn connect_request_to_spec(request: &ConnectRequest) -> Result<ConnectSpec, EngineError> {
    let name = core::ServiceName::new(&request.name).map_err(EngineError::Core)?;
    let port_text = request.port.map(|port| port.to_string());
    let selectors = EndpointSelectors::connect(
        request.bind.as_deref(),
        request.interface.as_deref(),
        port_text.as_deref(),
    );
    let bind = resolve_connect_bind(&selectors).map_err(EngineError::Tcp)?;
    let sources = parse_allow_from(request.allow_from.iter().map(String::as_str))
        .map_err(EngineError::Tcp)?;
    validate_source_policy(&bind, &sources).map_err(EngineError::Tcp)?;
    let ice = ice_policy_from_wire(&request.ice)?;
    let peer = request
        .device
        .as_deref()
        .map(core::DeviceId::new)
        .transpose()
        .map_err(EngineError::Core)?;
    let mut spec = ConnectSpec::new_with_sources(name, bind, sources).map_err(EngineError::Core)?;
    spec = spec
        .with_peer(peer)
        .map_err(EngineError::Core)?
        .with_wait(CoreDurationMs::from_millis(request.wait_ms))
        .map_err(EngineError::Core)?
        .with_discovery_timeout(CoreDurationMs::from_millis(request.discovery_timeout_ms))
        .map_err(EngineError::Core)?
        .with_ice(ice)
        .map_err(EngineError::Core)?;
    Ok(spec)
}

/// Convert wire ICE policy into a validated core policy.
pub fn ice_policy_from_wire(policy: &IcePolicyWire) -> Result<CoreIcePolicy, EngineError> {
    let stun = if policy.no_stun {
        StunPolicy::Disabled
    } else if policy.stun.is_empty() {
        StunPolicy::Default
    } else {
        StunPolicy::replacement(policy.stun.iter().map(String::as_str))
            .map_err(EngineError::Core)?
    };
    let turn = match policy.turn {
        TurnModeWire::Off => CoreTurnMode::Off,
        TurnModeWire::Matrix => CoreTurnMode::Matrix,
    };
    let family = match policy.ip_family {
        IpFamilyWire::Auto => CoreIpFamily::Any,
        IpFamilyWire::Ipv4 => CoreIpFamily::V4,
        IpFamilyWire::Ipv6 => CoreIpFamily::V6,
    };
    CoreIcePolicy::new(stun, turn, policy.relay_only, family).map_err(EngineError::Core)
}

/// Translate a core ICE policy into the RTC adapter network policy.
pub fn rtc_network_policy(policy: &CoreIcePolicy) -> Result<mxcat_rtc::NetworkPolicy, EngineError> {
    use mxcat_rtc::{IpFamily, StunOption, TurnMode};
    let stun = match policy.stun() {
        StunPolicy::Default => StunOption::Default,
        StunPolicy::Disabled => StunOption::Disabled,
        StunPolicy::Replacement(uris) => {
            StunOption::replacement(uris.iter().map(|uri| uri.as_str().to_owned()))
        }
    };
    let turn = match policy.turn() {
        CoreTurnMode::Off => TurnMode::Off,
        CoreTurnMode::Matrix => TurnMode::Matrix,
    };
    let family = match policy.ip_family() {
        CoreIpFamily::Any => IpFamily::Any,
        CoreIpFamily::V4 => IpFamily::V4,
        CoreIpFamily::V6 => IpFamily::V6,
    };
    mxcat_rtc::NetworkPolicy::new(stun, turn, policy.is_relay_only(), family)
        .map_err(|err| EngineError::Negotiation(err.to_string()))
}

/// Build the safe pre-gathering network disclosure for one wire ICE policy.
pub fn network_disclosure_for_wire(
    policy: &IcePolicyWire,
) -> Result<NetworkDisclosureInfo, EngineError> {
    let core_policy = ice_policy_from_wire(policy)?;
    let network_policy = rtc_network_policy(&core_policy)?;
    Ok(network_disclosure_from_policy(&network_policy))
}

/// Build the safe pre-gathering network disclosure for one validated RTC policy.
pub fn network_disclosure_from_policy(policy: &mxcat_rtc::NetworkPolicy) -> NetworkDisclosureInfo {
    let disclosure = policy.disclosure();
    NetworkDisclosureInfo {
        stun_hosts: disclosure.stun_servers().to_vec(),
        turn_mode: match disclosure.turn_mode() {
            mxcat_rtc::TurnMode::Off => TurnModeWire::Off,
            mxcat_rtc::TurnMode::Matrix => TurnModeWire::Matrix,
        },
        relay_only: disclosure.relay_only(),
        ip_family: match disclosure.ip_family() {
            mxcat_rtc::IpFamily::Any => IpFamilyWire::Auto,
            mxcat_rtc::IpFamily::V4 => IpFamilyWire::Ipv4,
            mxcat_rtc::IpFamily::V6 => IpFamilyWire::Ipv6,
        },
        contacts_external: disclosure.requires_confirmation(),
        observed_metadata: disclosure.observed_metadata(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mxcat_protocol::{MAX_CONTROL_PAYLOAD_BYTES, reassemble_sdp};

    fn escaped_description(sdp: String) -> mxcat_rtc::LocalDescriptionSignal {
        let fingerprint = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
        mxcat_rtc::LocalDescriptionSignal {
            version: mxcat_rtc::SIGNAL_VERSION,
            generation: mxcat_rtc::Generation::new(1),
            sdp_type: mxcat_rtc::SdpType::Offer,
            sdp,
            fingerprint: mxcat_rtc::DtlsFingerprint::new("sha-256", fingerprint)
                .expect("valid fingerprint"),
        }
    }

    #[test]
    fn escaped_inline_sdp_uses_bounded_fragments() {
        let escaped = "\n".repeat(12 * 1024);
        let sdp = mxcat_protocol::SdpText::new(escaped.clone()).expect("valid sdp");
        assert!(sdp.needs_fragmentation());
        let service = core::ServiceName::new("foo").expect("service");
        let session = core::SessionId::new("11111111111111111111111111111111").expect("session");
        let attempt = core::AttemptId::new("22222222222222222222222222222222").expect("attempt");
        let messages = messages_rtc_description(
            "HOME_ID",
            MessageKind::RtcOffer,
            &service,
            &session,
            &attempt,
            &escaped_description(escaped.clone()),
            1_800_000_000_000,
        )
        .expect("fragment messages");
        assert!(messages.len() >= 2);
        let mut fragments = Vec::new();
        for message in &messages {
            message.validate().expect("valid fragment message");
            let bytes = message.to_json_bytes().expect("encodes");
            assert!(bytes.len() <= MAX_CONTROL_PAYLOAD_BYTES);
            assert!(message.sdp.is_none());
            fragments.push(message.sdp_fragment.clone().expect("fragment"));
        }
        assert_eq!(
            reassemble_sdp(&fragments).expect("reassembles").as_str(),
            escaped
        );
    }

    fn minimal_listen_request() -> ListenRequest {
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
    fn matrix_listen_timing_bounds_are_enforced_before_grant() {
        let mut heartbeat = minimal_listen_request();
        heartbeat.heartbeat_ms = mxcat_protocol::MAX_HEARTBEAT_MS + 1;
        heartbeat.timeout_ms = mxcat_protocol::MAX_LEASE_TIMEOUT_MS;
        assert!(listen_request_to_spec(&heartbeat).is_err());

        let mut lease = minimal_listen_request();
        lease.timeout_ms = mxcat_protocol::MAX_LEASE_TIMEOUT_MS + 1;
        assert!(listen_request_to_spec(&lease).is_err());

        let mut handshake = minimal_listen_request();
        handshake.handshake_timeout_ms = mxcat_protocol::MAX_HANDSHAKE_LIMIT_MS + 1;
        assert!(listen_request_to_spec(&handshake).is_err());

        assert!(listen_request_to_spec(&minimal_listen_request()).is_ok());
    }

    #[test]
    fn matrix_listen_timing_is_validated_after_all_durations_are_set() {
        let mut long = minimal_listen_request();
        long.heartbeat_ms = 60_000;
        long.timeout_ms = 180_000;
        let spec = listen_request_to_spec(&long).expect("60s heartbeat needs 180s timeout");
        assert_eq!(spec.heartbeat.as_millis(), 60_000);
        assert_eq!(spec.timeout.as_millis(), 180_000);

        let mut small = minimal_listen_request();
        small.heartbeat_ms = 5_000;
        small.timeout_ms = 15_000;
        let spec = listen_request_to_spec(&small).expect("small valid heartbeat and timeout");
        assert_eq!(spec.heartbeat.as_millis(), 5_000);
        assert_eq!(spec.timeout.as_millis(), 15_000);
    }
}
