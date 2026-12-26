// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

use mxcat_protocol::local::{
    LocalAuthorizationMethod, LocalMessage, MAX_PENDING_SIGNAL_HANDSHAKES, MAX_SIGNAL_FRAME_BYTES,
    SIGNAL_ALPN, SIGNAL_ALPN_BYTES, SIGNAL_FRAME_LENGTH_BYTES, SignalFrameDecoder,
    decode_signal_frame, decode_signal_length, encode_signal_frame,
};
use mxcat_protocol::{
    AttemptId, AuthorizationMethod, Availability, DtlsFingerprint, DurationMs,
    FingerprintAlgorithm, InstanceId, MessageId, MessageKind, PROTOCOL_VERSION, PeerRole, Port,
    ProtocolError, RequestId, ServiceMode, ServiceName, SessionId, TransferId,
};

fn message_id() -> MessageId {
    MessageId::new("0123456789abcdef0123456789abcdef").expect("message id")
}

fn request_id() -> RequestId {
    RequestId::new("11111111111111111111111111111111").expect("request id")
}

fn instance_id() -> InstanceId {
    InstanceId::new("22222222222222222222222222222222").expect("instance id")
}

fn attempt_id() -> AttemptId {
    AttemptId::new("33333333333333333333333333333333").expect("attempt id")
}

fn session_id() -> SessionId {
    SessionId::new("44444444444444444444444444444444").expect("session id")
}

fn service(name: &str) -> ServiceName {
    ServiceName::new(name).expect("service")
}

fn fingerprint() -> DtlsFingerprint {
    let value = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
    DtlsFingerprint::new(FingerprintAlgorithm::Sha256, &value).expect("fingerprint")
}

fn local_message(kind: MessageKind) -> LocalMessage {
    LocalMessage {
        v: PROTOCOL_VERSION,
        kind,
        id: message_id(),
        service: service("foo"),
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
    }
}

fn local_offer() -> LocalMessage {
    let mut offer = local_message(MessageKind::Offer);
    offer.request_id = Some(request_id());
    offer.instance = Some(instance_id());
    offer.port = Some(Port::new(18080).expect("port"));
    offer.mode = Some(ServiceMode::Exclusive);
    offer.availability = Some(Availability::Available);
    offer
}

fn local_reserve() -> LocalMessage {
    let mut reserve = local_message(MessageKind::Reserve);
    reserve.request_id = Some(request_id());
    reserve.instance = Some(instance_id());
    reserve.attempt = Some(attempt_id());
    reserve
}

fn local_grant() -> LocalMessage {
    let mut grant = local_message(MessageKind::Grant);
    grant.request_id = Some(request_id());
    grant.instance = Some(instance_id());
    grant.attempt = Some(attempt_id());
    grant.session = Some(session_id());
    grant.auth_method = Some(LocalAuthorizationMethod::LocalMtlsV1);
    grant.handshake_limit_ms = Some(DurationMs::from_millis(30_000));
    grant.heartbeat_ms = Some(DurationMs::from_millis(20_000));
    grant.lease_timeout_ms = Some(DurationMs::from_millis(120_000));
    grant
}

fn local_rtc_offer() -> LocalMessage {
    let mut offer = local_message(MessageKind::RtcOffer);
    offer.session = Some(session_id());
    offer.attempt = Some(attempt_id());
    offer.sdp = Some(mxcat_protocol::SdpText::new("v=0\r\n").expect("sdp"));
    offer.dtls_fingerprints = Some(vec![fingerprint()]);
    offer
}

#[test]
fn signaling_alpn_and_frame_constants_match_contract() {
    assert_eq!(SIGNAL_ALPN, "mxcat-signal/1");
    assert_eq!(SIGNAL_ALPN_BYTES, SIGNAL_ALPN.as_bytes());
    assert_eq!(SIGNAL_FRAME_LENGTH_BYTES, 4);
    assert_eq!(MAX_SIGNAL_FRAME_BYTES, 32 * 1024);
    assert_eq!(MAX_PENDING_SIGNAL_HANDSHAKES, 16);
}

#[test]
fn signal_frames_are_length_prefixed_bounded_and_reject_partial_or_malformed() {
    let payload = br#"{"v":1}"#;
    let frame = encode_signal_frame(payload).expect("encode");
    assert_eq!(&frame[..4], &(payload.len() as u32).to_be_bytes());
    let header: [u8; 4] = frame[..4].try_into().expect("header");
    assert_eq!(decode_signal_length(header).expect("length"), payload.len());
    assert_eq!(
        decode_signal_frame(header, &frame[4..]).expect("frame"),
        payload
    );

    assert!(matches!(
        decode_signal_length([0, 0, 0, 0]),
        Err(ProtocolError::InvalidSignalFrame("zero length"))
    ));
    let oversized = u32::try_from(MAX_SIGNAL_FRAME_BYTES + 1)
        .expect("fits u32")
        .to_be_bytes();
    assert!(matches!(
        decode_signal_length(oversized),
        Err(ProtocolError::Oversized {
            limit: MAX_SIGNAL_FRAME_BYTES,
            ..
        })
    ));
    assert!(matches!(
        decode_signal_frame(header, &frame[4..payload.len()]),
        Err(ProtocolError::IncompleteSignalFrame)
    ));
    let mut trailing = frame[4..].to_vec();
    trailing.push(b' ');
    assert!(matches!(
        decode_signal_frame(header, &trailing),
        Err(ProtocolError::InvalidSignalFrame("trailing bytes"))
    ));

    let max_payload = vec![b'x'; MAX_SIGNAL_FRAME_BYTES];
    let max_frame = encode_signal_frame(&max_payload).expect("max frame");
    assert_eq!(max_frame.len(), 4 + MAX_SIGNAL_FRAME_BYTES);
    let too_large = vec![b'x'; MAX_SIGNAL_FRAME_BYTES + 1];
    assert!(matches!(
        encode_signal_frame(&too_large),
        Err(ProtocolError::Oversized {
            limit: MAX_SIGNAL_FRAME_BYTES,
            ..
        })
    ));
    assert!(encode_signal_frame(b"").is_err());
}

#[test]
fn incremental_decoder_handles_chunks_multiple_frames_and_partial_end() {
    let first = encode_signal_frame(b"first").expect("frame");
    let second = encode_signal_frame(b"second").expect("frame");
    let mut combined = first.clone();
    combined.extend_from_slice(&second);
    let mut decoder = SignalFrameDecoder::new();
    assert!(decoder.is_idle());

    let mut frames = Vec::new();
    for chunk in combined.chunks(3) {
        frames.extend(decoder.push(chunk).expect("push"));
    }
    assert_eq!(frames, vec![b"first".to_vec(), b"second".to_vec()]);
    assert!(decoder.is_idle());
    assert_eq!(decoder.pending(), 0);
    decoder.finish().expect("clean finish");

    let mut partial = SignalFrameDecoder::new();
    let encoded = encode_signal_frame(b"partial").expect("frame");
    assert!(
        partial
            .push(&encoded[..encoded.len() - 1])
            .expect("push")
            .is_empty()
    );
    assert!(!partial.is_idle());
    assert!(matches!(
        partial.finish(),
        Err(ProtocolError::IncompleteSignalFrame)
    ));

    let mut oversize = SignalFrameDecoder::new();
    let oversized = u32::try_from(MAX_SIGNAL_FRAME_BYTES + 1)
        .expect("fits u32")
        .to_be_bytes();
    assert!(matches!(
        oversize.push(&oversized),
        Err(ProtocolError::Oversized {
            limit: MAX_SIGNAL_FRAME_BYTES,
            ..
        })
    ));
    assert_eq!(oversize.pending(), 0);
}

#[test]
fn local_message_has_no_matrix_recipient_or_timestamps_and_rejects_unknown_fields() {
    let discover = local_message(MessageKind::Discover);
    discover.validate().expect("valid discover");
    let json = discover.to_json_string().expect("json");
    for forbidden in ["\"to\"", "\"sent_ms\"", "\"ttl_ms\"", "\"name\""] {
        assert!(
            !json.contains(forbidden),
            "unexpected {forbidden} in {json}"
        );
    }
    let parsed = LocalMessage::from_json_str(&json).expect("roundtrip");
    assert_eq!(parsed, discover);

    let with_recipient = json.replacen('{', r#"{"to":"MATRIXDEVICE","#, 1);
    assert!(matches!(
        LocalMessage::from_json_str(&with_recipient),
        Err(ProtocolError::MalformedJson(_))
    ));
    let with_unknown = json.replacen('{', r#"{"extra":1,"#, 1);
    assert!(matches!(
        LocalMessage::from_json_str(&with_unknown),
        Err(ProtocolError::MalformedJson(_))
    ));
    let matrix_json = json.replace("foo", "@alice:example.org");
    assert!(LocalMessage::from_json_str(&matrix_json).is_err());

    // Known canonical fields remain subject to per-kind presence checks.
    let mut value = serde_json::to_value(&discover).expect("value");
    value["port"] = serde_json::json!(18080);
    assert_eq!(
        LocalMessage::from_json_str(&value.to_string()),
        Err(ProtocolError::ForbiddenField("port"))
    );
    let mut missing = serde_json::to_value(&discover).expect("value");
    missing.as_object_mut().expect("object").remove("service");
    assert!(matches!(
        LocalMessage::from_json_str(&missing.to_string()),
        Err(ProtocolError::MalformedJson(_))
    ));
}

#[test]
fn local_message_rejects_explicit_null_for_optional_fields() {
    let discover = local_message(MessageKind::Discover);
    let mut value = serde_json::to_value(&discover).expect("value");
    value["port"] = serde_json::Value::Null;
    assert!(matches!(
        LocalMessage::from_json_str(&value.to_string()),
        Err(ProtocolError::MalformedJson(_))
    ));

    let offer = local_offer();
    let mut value = serde_json::to_value(&offer).expect("value");
    value["attempt"] = serde_json::Value::Null;
    assert!(matches!(
        LocalMessage::from_json_str(&value.to_string()),
        Err(ProtocolError::MalformedJson(_))
    ));

    let grant = local_grant();
    let mut value = serde_json::to_value(&grant).expect("value");
    value["retry_after_ms"] = serde_json::Value::Null;
    assert!(matches!(
        LocalMessage::from_json_str(&value.to_string()),
        Err(ProtocolError::MalformedJson(_))
    ));

    // Absent optional fields remain valid and serialize without null keys.
    let json = discover.to_json_string().expect("json");
    assert!(!json.contains("null"));
    assert_eq!(
        LocalMessage::from_json_str(&json).expect("roundtrip"),
        discover
    );
    let json = offer.to_json_string().expect("json");
    assert!(!json.contains("null"));
    assert_eq!(
        LocalMessage::from_json_str(&json).expect("roundtrip"),
        offer
    );
}

#[test]
fn local_grant_accepts_only_local_method_and_matrix_rejects_it() {
    assert_eq!(
        LocalAuthorizationMethod::parse("local-mtls-v1").expect("local method"),
        LocalAuthorizationMethod::LocalMtlsV1
    );
    assert_eq!(
        LocalAuthorizationMethod::CertificateV1,
        LocalAuthorizationMethod::LocalMtlsV1
    );
    assert_eq!(
        LocalAuthorizationMethod::parse("device-v1"),
        Err(ProtocolError::UnsupportedAuthorizationMethod(
            "device-v1".to_owned()
        ))
    );
    for reserved in mxcat_protocol::RESERVED_TOTP_IDENTIFIERS {
        assert_eq!(
            LocalAuthorizationMethod::parse(reserved),
            Err(ProtocolError::ReservedTotp(reserved.to_owned())),
            "{reserved}"
        );
    }
    assert_eq!(
        LocalAuthorizationMethod::parse("local-mtls-v2"),
        Err(ProtocolError::UnsupportedAuthorizationMethod(
            "local-mtls-v2".to_owned()
        ))
    );
    assert!(matches!(
        AuthorizationMethod::parse("local-mtls-v1"),
        Err(ProtocolError::UnsupportedAuthorizationMethod(_))
    ));

    let grant = local_grant();
    let encoded = grant.to_signal_frame().expect("framed grant");
    let decoded = LocalMessage::from_signal_frame(&encoded).expect("decode grant");
    assert_eq!(decoded, grant);
    assert!(grant.validate_for_role(PeerRole::Listener).is_ok());
    assert!(matches!(
        grant.validate_for_role(PeerRole::Connector),
        Err(ProtocolError::WrongRole)
    ));

    let json = grant.to_json_string().expect("json");
    assert!(json.contains("\"auth_method\":\"local-mtls-v1\""));
    let replaced = json.replace("local-mtls-v1", "device-v1");
    assert!(LocalMessage::from_json_str(&replaced).is_err());
    let matrix_json = json.replacen('{', r#"{"to":"MATRIXDEVICE","#, 1);
    assert!(mxcat_protocol::Message::from_json_str(&matrix_json).is_err());

    // Duplicate keys are rejected by every LocalMessage decoder path.
    let dup = json.replacen("\"v\":1", "\"v\":1,\"v\":1", 1);
    assert_ne!(dup, json);
    assert!(matches!(
        LocalMessage::from_json_str(&dup),
        Err(ProtocolError::MalformedJson(_))
    ));
    assert!(matches!(
        LocalMessage::from_json_bytes(dup.as_bytes()),
        Err(ProtocolError::MalformedJson(_))
    ));
    let frame = encode_signal_frame(dup.as_bytes()).expect("frame");
    assert!(LocalMessage::from_signal_frame(&frame).is_err());
}

#[test]
fn local_grant_requires_at_least_three_heartbeat_intervals() {
    for (heartbeat_ms, lease_ms, valid) in [
        (20_000, 60_000, true),
        (20_000, 59_999, false),
        (60_000, 180_000, true),
        (60_000, 179_999, false),
        (120_000, 120_001, false),
    ] {
        let mut grant = local_grant();
        grant.heartbeat_ms = Some(DurationMs::from_millis(heartbeat_ms));
        grant.lease_timeout_ms = Some(DurationMs::from_millis(lease_ms));
        if valid {
            grant
                .validate()
                .unwrap_or_else(|err| panic!("{heartbeat_ms}/{lease_ms}: {err}"));
            let json = grant.to_json_string().expect("json");
            LocalMessage::from_json_str(&json).expect("roundtrip");
        } else {
            assert_eq!(
                grant.validate(),
                Err(ProtocolError::InvalidField("lease_timeout_ms")),
                "{heartbeat_ms}/{lease_ms}"
            );
            let json = serde_json::to_string(&grant).expect("json");
            assert_eq!(
                LocalMessage::from_json_str(&json),
                Err(ProtocolError::InvalidField("lease_timeout_ms"))
            );
        }
    }
}

#[test]
fn local_offer_and_grant_forbid_retry_after_ms() {
    let offer = local_offer();
    offer.validate().expect("offer");

    let grant = local_grant();
    grant.validate().expect("grant");

    for mut msg in [offer, grant] {
        msg.retry_after_ms = Some(DurationMs::from_millis(1_000));
        assert_eq!(
            msg.validate(),
            Err(ProtocolError::ForbiddenField("retry_after_ms")),
            "{}",
            msg.kind.as_str()
        );
        let json = serde_json::to_string(&msg).expect("json");
        assert_eq!(
            LocalMessage::from_json_str(&json).unwrap_err(),
            ProtocolError::ForbiddenField("retry_after_ms")
        );
    }
}

#[test]
fn local_offer_reserve_and_rtc_field_rules_match_canonical_schema() {
    let offer = local_offer();
    offer.validate().expect("offer");
    let offer_frame = offer.to_signal_frame().expect("frame");
    assert_eq!(
        LocalMessage::from_signal_frame(&offer_frame).expect("decode"),
        offer
    );

    let mut with_attempt = offer.clone();
    with_attempt.attempt = Some(attempt_id());
    assert_eq!(
        with_attempt.validate(),
        Err(ProtocolError::ForbiddenField("attempt"))
    );

    let mut offer_with_name = serde_json::to_value(&offer).expect("value");
    offer_with_name["name"] = serde_json::json!("foo");
    assert!(matches!(
        LocalMessage::from_json_str(&offer_with_name.to_string()),
        Err(ProtocolError::MalformedJson(_))
    ));

    let reserve = local_reserve();
    reserve.validate().expect("reserve");
    let mut reserve_without_attempt = reserve.clone();
    reserve_without_attempt.attempt = None;
    assert_eq!(
        reserve_without_attempt.validate(),
        Err(ProtocolError::MissingField("attempt"))
    );
    let mut reserve_with_port = reserve;
    reserve_with_port.port = Some(Port::new(18080).expect("port"));
    assert_eq!(
        reserve_with_port.validate(),
        Err(ProtocolError::ForbiddenField("port"))
    );

    let rtc_offer = local_rtc_offer();
    rtc_offer.validate().expect("rtc offer");
    let transfer = TransferId::new("ffffffffffffffffffffffffffffffff").expect("transfer");
    let digest = mxcat_protocol::Sha256Digest::of("v=0\r\n");
    let fragments = mxcat_protocol::fragment_sdp(
        transfer,
        &mxcat_protocol::SdpText::new("v=0\r\n").expect("sdp"),
    )
    .expect("fragments");

    let mut both = rtc_offer.clone();
    both.sdp_fragment = Some(
        mxcat_protocol::SdpFragment::new(
            fragments[0].transfer_id().clone(),
            fragments[0].part_count(),
            fragments[0].part_index(),
            fragments[0].data(),
            digest,
        )
        .expect("fragment"),
    );
    assert_eq!(
        both.validate(),
        Err(ProtocolError::ForbiddenField("sdp_fragment"))
    );
    let mut missing_fingerprints = rtc_offer;
    missing_fingerprints.dtls_fingerprints = None;
    assert_eq!(
        missing_fingerprints.validate(),
        Err(ProtocolError::MissingField("dtls_fingerprints"))
    );
}
