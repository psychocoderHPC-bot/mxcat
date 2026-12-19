// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![allow(dead_code)]

use mxcat_protocol::{
    AttemptId, AuthorizationMethod, Availability, ChallengeId, ConfirmationPhrase, DeviceId,
    DtlsFingerprint, DurationMs, EnrollmentKind, EnrollmentMessage, FingerprintAlgorithm,
    IceCandidate, IceGeneration, InstanceId, Message, MessageId, MessageKind, PeerKey, Port,
    RefusalReason, RequestId, SdpText, ServiceMode, ServiceName, SessionId, TimestampMs,
    TransferId,
};

pub const MSG_ID: &str = "0123456789abcdef0123456789abcdef";
pub const REQ_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const INSTANCE_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub const ATTEMPT_ID: &str = "cccccccccccccccccccccccccccccccc";
pub const SESSION_ID: &str = "dddddddddddddddddddddddddddddddd";
pub const CHALLENGE_ID: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
pub const TRANSFER_ID: &str = "ffffffffffffffffffffffffffffffff";
pub const SENT_MS: u64 = 1_800_000_000_000;
pub const TTL_MS: u64 = 30_000;

pub fn msg_id() -> MessageId {
    MessageId::new(MSG_ID).expect("valid message id")
}

pub fn req_id() -> RequestId {
    RequestId::new(REQ_ID).expect("valid request id")
}

pub fn instance_id() -> InstanceId {
    InstanceId::new(INSTANCE_ID).expect("valid instance id")
}

pub fn attempt_id() -> AttemptId {
    AttemptId::new(ATTEMPT_ID).expect("valid attempt id")
}

pub fn session_id() -> SessionId {
    SessionId::new(SESSION_ID).expect("valid session id")
}

pub fn challenge_id() -> ChallengeId {
    ChallengeId::new(CHALLENGE_ID).expect("valid challenge id")
}

pub fn transfer_id() -> TransferId {
    TransferId::new(TRANSFER_ID).expect("valid transfer id")
}

pub fn device(value: &str) -> DeviceId {
    DeviceId::new(value).expect("valid device id")
}

pub fn service(value: &str) -> ServiceName {
    ServiceName::new(value).expect("valid service name")
}

pub fn fingerprint() -> DtlsFingerprint {
    let hash = vec!["AB"; 32].join(":");
    DtlsFingerprint::new(FingerprintAlgorithm::Sha256, &hash).expect("valid fingerprint")
}

pub fn sdp_text() -> SdpText {
    let hash = fingerprint().value().as_str().to_owned();
    SdpText::new(format!(
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\na=fingerprint:sha-256 {hash}\r\n"
    ))
    .expect("valid sdp")
}

pub fn message(kind: MessageKind) -> Message {
    Message {
        v: 1,
        kind,
        id: msg_id(),
        to: device("WORK_ID"),
        service: None,
        sent_ms: TimestampMs::from_millis(SENT_MS),
        ttl_ms: DurationMs::from_millis(TTL_MS),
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
    }
}

pub fn discover_list() -> Message {
    let mut msg = message(MessageKind::Discover);
    msg.to = device("WORK_ID");
    msg
}

pub fn discover_service() -> Message {
    let mut msg = discover_list();
    msg.service = Some(service("foo"));
    msg
}

pub fn offer() -> Message {
    let mut msg = message(MessageKind::Offer);
    msg.to = device("HOME_ID");
    msg.service = Some(service("foo"));
    msg.request_id = Some(req_id());
    msg.instance = Some(instance_id());
    msg.name = Some(service("foo"));
    msg.port = Some(Port::new(8080).expect("port"));
    msg.mode = Some(ServiceMode::Exclusive);
    msg.availability = Some(Availability::Available);
    msg
}

pub fn reserve() -> Message {
    let mut msg = message(MessageKind::Reserve);
    msg.service = Some(service("foo"));
    msg.request_id = Some(req_id());
    msg.instance = Some(instance_id());
    msg
}

pub fn busy() -> Message {
    let mut msg = message(MessageKind::Busy);
    msg.to = device("HOME_ID");
    msg.service = Some(service("foo"));
    msg.request_id = Some(req_id());
    msg.instance = Some(instance_id());
    msg.reason = Some(RefusalReason::Busy);
    msg.retry_after_ms = Some(DurationMs::from_millis(5_000));
    msg
}

pub fn reject() -> Message {
    let mut msg = busy();
    msg.kind = MessageKind::Reject;
    msg.reason = Some(RefusalReason::NoSuchService);
    msg.retry_after_ms = None;
    msg
}

pub fn grant() -> Message {
    let mut msg = message(MessageKind::Grant);
    msg.to = device("HOME_ID");
    msg.service = Some(service("foo"));
    msg.request_id = Some(req_id());
    msg.instance = Some(instance_id());
    msg.session = Some(session_id());
    msg.authorization_method = Some(AuthorizationMethod::DeviceV1);
    msg.handshake_limit_ms = Some(DurationMs::from_millis(30_000));
    msg.heartbeat_ms = Some(DurationMs::from_millis(20_000));
    msg.lease_timeout_ms = Some(DurationMs::from_millis(120_000));
    msg
}

pub fn rtc_offer_inline() -> Message {
    let mut msg = message(MessageKind::RtcOffer);
    msg.service = Some(service("foo"));
    msg.session = Some(session_id());
    msg.attempt = Some(attempt_id());
    msg.sdp = Some(sdp_text());
    msg.dtls_fingerprints = Some(vec![fingerprint()]);
    msg
}

pub fn ice() -> Message {
    let mut msg = message(MessageKind::Ice);
    msg.service = Some(service("foo"));
    msg.session = Some(session_id());
    msg.attempt = Some(attempt_id());
    msg.ice_generation = Some(IceGeneration::new(1));
    msg.candidates = Some(vec![
        IceCandidate::new("candidate:1 1 UDP 2122260223 192.0.2.1 54400 typ host")
            .expect("candidate"),
    ]);
    msg
}

pub fn ice_done() -> Message {
    let mut msg = message(MessageKind::IceDone);
    msg.to = device("HOME_ID");
    msg.service = Some(service("foo"));
    msg.session = Some(session_id());
    msg.attempt = Some(attempt_id());
    msg.ice_generation = Some(IceGeneration::new(1));
    msg
}

pub fn cancel() -> Message {
    let mut msg = message(MessageKind::Cancel);
    msg.service = Some(service("foo"));
    msg.attempt = Some(attempt_id());
    msg
}

pub fn close() -> Message {
    let mut msg = message(MessageKind::Close);
    msg.to = device("HOME_ID");
    msg.service = Some(service("foo"));
    msg.session = Some(session_id());
    msg
}

pub fn enrollment(kind: EnrollmentKind) -> EnrollmentMessage {
    EnrollmentMessage {
        v: 1,
        kind,
        id: msg_id(),
        to: device("WORK_ID"),
        sent_ms: TimestampMs::from_millis(SENT_MS),
        ttl_ms: DurationMs::from_millis(120_000),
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

pub fn enrollment_bindings(kind: EnrollmentKind) -> EnrollmentMessage {
    let mut msg = enrollment(kind);
    msg.request_id = Some(req_id());
    msg.instance = Some(instance_id());
    msg.challenge = Some(challenge_id());
    msg.requester_device = Some(device("HOME_ID"));
    msg.requester_key = Some(PeerKey::new("ed25519:AbCdEf0123456789+/=").expect("key"));
    msg.approver = Some(device("ADMIN_ID"));
    msg.single_use = Some(true);
    msg
}

pub fn enrollment_request() -> EnrollmentMessage {
    let mut msg = enrollment(EnrollmentKind::EnrollmentRequest);
    msg.requester_device = Some(device("HOME_ID"));
    msg.requester_key = Some(PeerKey::new("ed25519:AbCdEf0123456789+/=").expect("key"));
    msg.approver = Some(device("ADMIN_ID"));
    msg.single_use = Some(true);
    msg
}

pub fn enrollment_challenge() -> EnrollmentMessage {
    let mut msg = enrollment_bindings(EnrollmentKind::EnrollmentChallenge);
    msg.confirmation_phrase = Some(ConfirmationPhrase::new("amber fox river").expect("phrase"));
    msg
}
