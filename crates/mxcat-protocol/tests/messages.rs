// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod common;

use common::*;
use mxcat_protocol::{
    AttemptId, AuthorizationMethod, Availability, ChallengeId, ConfirmationPhrase, DeviceId,
    DtlsFingerprint, DurationMs, EnrollmentKind, EnrollmentMessage, FingerprintAlgorithm,
    IceBatchState, IceCandidate, IceGeneration, MAX_CLOCK_SKEW_MS, MAX_TTL_MS, Message, MessageId,
    MessageKind, PeerKey, PeerRole, Port, ProtocolError, RefusalReason, RequestId, SdpText,
    ServiceMode, ServiceName, SessionId, TimestampMs,
};

fn all_valid_messages() -> Vec<Message> {
    let mut rtc_answer = rtc_offer_inline();
    rtc_answer.kind = MessageKind::RtcAnswer;
    rtc_answer.to = device("HOME_ID");
    vec![
        discover_list(),
        discover_service(),
        offer(),
        reserve(),
        busy(),
        reject(),
        grant(),
        rtc_offer_inline(),
        rtc_answer,
        ice(),
        ice_done(),
        cancel(),
        close(),
    ]
}

#[test]
fn t19_serde_roundtrips_for_every_service_message_kind() {
    for msg in all_valid_messages() {
        msg.validate().expect("fixture message validates");
        let bytes = msg.to_json_bytes().expect("encodes");
        let decoded = Message::from_json_bytes(&bytes).expect("decodes");
        assert_eq!(decoded, msg);
        let text = msg.to_json_string().expect("string");
        assert_eq!(Message::from_json_str(&text).expect("decodes str"), msg);
        let direct: Message = serde_json::from_slice(&bytes).expect("direct serde");
        direct.validate().expect("direct validate");
        assert_eq!(direct, msg);
    }
}

#[test]
fn r16_present_optional_fields_reject_explicit_null() {
    let reserve_msg = reserve();
    let mut value = serde_json::to_value(&reserve_msg).expect("value");
    value["attempt"] = serde_json::Value::Null;
    assert!(matches!(
        Message::from_json_str(&value.to_string()),
        Err(ProtocolError::MalformedJson(_))
    ));
    let json = reserve_msg.to_json_string().expect("json");
    assert!(!json.contains("\"attempt\""));
    assert_eq!(
        Message::from_json_str(&json).expect("roundtrip"),
        reserve_msg
    );

    let discover_msg = discover_list();
    let mut value = serde_json::to_value(&discover_msg).expect("value");
    value["port"] = serde_json::Value::Null;
    assert!(matches!(
        Message::from_json_str(&value.to_string()),
        Err(ProtocolError::MalformedJson(_))
    ));
    let json = discover_msg.to_json_string().expect("json");
    assert!(!json.contains("\"port\""));
    assert!(!json.contains("null"));
    assert_eq!(
        Message::from_json_str(&json).expect("roundtrip"),
        discover_msg
    );

    let mut approver_add = enrollment(EnrollmentKind::ApproverAdd);
    approver_add.approver = Some(device("ADMIN_ID"));
    approver_add.validate().expect("valid approver_add");
    let mut value = serde_json::to_value(&approver_add).expect("value");
    value["single_use"] = serde_json::Value::Null;
    assert!(matches!(
        EnrollmentMessage::from_json_str(&value.to_string()),
        Err(ProtocolError::MalformedJson(_))
    ));
    let json = approver_add.to_json_string().expect("json");
    assert!(!json.contains("\"single_use\""));
    assert_eq!(
        EnrollmentMessage::from_json_str(&json).expect("roundtrip"),
        approver_add
    );
}

#[test]
fn t19_list_discovery_omits_service_and_targeted_discovery_includes_it() {
    let list = discover_list();
    assert_eq!(list.to.as_str(), "WORK_ID");
    let value: serde_json::Value = serde_json::to_value(&list).expect("json");
    assert!(value.get("service").is_none());
    let targeted = discover_service();
    assert_eq!(targeted.to.as_str(), "WORK_ID");
    let value: serde_json::Value = serde_json::to_value(&targeted).expect("json");
    assert_eq!(value.get("service").and_then(|v| v.as_str()), Some("foo"));
}

#[test]
fn t19_other_kinds_require_service() {
    for mut msg in all_valid_messages() {
        if msg.kind == MessageKind::Discover {
            continue;
        }
        msg.service = None;
        assert_eq!(
            msg.validate(),
            Err(ProtocolError::MissingField("service")),
            "{}",
            msg.kind.as_str()
        );
    }
}

#[test]
fn t19_service_name_matrix_and_boundaries() {
    for valid in ["a", "Z", "0", "a.b_c-9", "A1", &"a".repeat(63)] {
        let name = ServiceName::new(valid).expect(valid);
        assert_eq!(name.as_str(), valid);
        name.validate().expect("revalidates");
        let json = serde_json::to_string(&name).expect("json");
        assert_eq!(
            serde_json::from_str::<ServiceName>(&json).expect("parse"),
            name
        );
    }
    assert_ne!(service("Foo"), service("foo"));
    for invalid in [
        "",
        ".foo",
        "-foo",
        "_foo",
        "foo bar",
        " foo",
        "foo\n",
        "foo/bar",
        "foo@bar",
        "foo:bar",
        "föö",
        &"a".repeat(64),
    ] {
        assert!(
            matches!(
                ServiceName::new(invalid),
                Err(ProtocolError::InvalidServiceName)
            ),
            "{invalid:?}"
        );
    }
}

#[test]
fn t19_hex_id_rules() {
    let valid = "536fae05a3b54712804ad74c829898ce";
    assert_eq!(MessageId::new(valid).expect("id").as_str(), valid);
    for bad in [
        "",
        "abcd",
        "536fae05a3b54712804ad74c829898c",
        "536fae05a3b54712804ad74c829898ce0",
        "536fae05a3b54712804ad74c829898cg",
        "536FAE05A3B54712804AD74C829898CE",
        "536fae05-a3b54712804ad74c829898c",
    ] {
        assert!(MessageId::new(bad).is_err(), "{bad}");
    }
    assert!(RequestId::new(valid).is_ok());
    assert!(AttemptId::new(valid).is_ok());
    assert!(SessionId::new(valid).is_ok());
    assert!(ChallengeId::new(valid).is_ok());
    assert!(matches!(
        MessageId::new("536FAE05A3B54712804AD74C829898CE"),
        Err(ProtocolError::InvalidId {
            reason: "not_lowercase_hex",
            ..
        })
    ));
    let req: RequestId = msg_id().into();
    assert_eq!(req.as_str(), MSG_ID);
}

#[test]
fn t19_device_id_opaque_rules() {
    for valid in [
        "WORK_ID",
        "ADMIN_ID",
        "DEVICE123",
        "@alice:example.org",
        "a.b/c+d=e",
    ] {
        let id = DeviceId::new(valid).expect(valid);
        id.validate().expect("validates");
        assert_eq!(id.as_str(), valid);
    }
    for invalid in [
        "",
        "WORK ID",
        "WORK\nID",
        "WORK\0ID",
        "WORK\"ID",
        "WORK\\ID",
        "werk\u{00e9}",
        &"A".repeat(256),
    ] {
        assert!(DeviceId::new(invalid).is_err(), "{invalid:?}");
    }
    let max = DeviceId::new(&"A".repeat(255)).expect("max length");
    assert_eq!(max.as_str().len(), 255);
}

#[test]
fn t19_ttl_limits_and_invalid_values() {
    let mut msg = discover_list();
    assert!(msg.validate().is_ok());
    msg.ttl_ms = DurationMs::from_millis(MAX_TTL_MS);
    assert!(msg.validate().is_ok());
    msg.ttl_ms = DurationMs::from_millis(MAX_TTL_MS + 1);
    assert_eq!(
        msg.validate(),
        Err(ProtocolError::InvalidTtl {
            ttl_ms: MAX_TTL_MS + 1,
            max_ms: MAX_TTL_MS
        })
    );
    msg.ttl_ms = DurationMs::zero();
    assert!(matches!(
        msg.validate(),
        Err(ProtocolError::InvalidTtl { .. })
    ));
    let bad = r#"{"v":1,"kind":"discover","id":"0123456789abcdef0123456789abcdef","to":"WORK_ID","sent_ms":1,"ttl_ms":-1}"#;
    assert!(Message::from_json_str(bad).is_err());
    let float = r#"{"v":1,"kind":"discover","id":"0123456789abcdef0123456789abcdef","to":"WORK_ID","sent_ms":1,"ttl_ms":1.5}"#;
    assert!(Message::from_json_str(float).is_err());
}

#[test]
fn t19_freshness_ttl_and_clock_skew() {
    let msg = discover_list();
    let sent = msg.sent_ms;
    assert!(msg.validate_freshness(sent).is_ok());
    // Fresh through TTL plus the 10 s skew grace.
    assert!(
        msg.validate_freshness(TimestampMs::from_millis(
            sent.as_millis() + TTL_MS + MAX_CLOCK_SKEW_MS
        ))
        .is_ok()
    );
    assert_eq!(
        msg.validate_freshness(TimestampMs::from_millis(
            sent.as_millis() + TTL_MS + MAX_CLOCK_SKEW_MS + 1
        )),
        Err(ProtocolError::Expired)
    );
    assert!(!msg.is_fresh(TimestampMs::from_millis(
        sent.as_millis() + TTL_MS + MAX_CLOCK_SKEW_MS + 1
    )));

    let mut future = discover_list();
    future.sent_ms = TimestampMs::from_millis(sent.as_millis() + MAX_CLOCK_SKEW_MS);
    assert!(future.validate_freshness(sent).is_ok());
    future.sent_ms = TimestampMs::from_millis(sent.as_millis() + MAX_CLOCK_SKEW_MS + 1);
    assert_eq!(
        future.validate_freshness(sent),
        Err(ProtocolError::ClockSkew(MAX_CLOCK_SKEW_MS))
    );
}

#[test]
fn t19_unknown_version_and_malformed_envelopes() {
    let mut msg = discover_list();
    msg.v = 2;
    assert_eq!(msg.validate(), Err(ProtocolError::UnsupportedVersion(2)));
    msg.v = 0;
    assert_eq!(msg.validate(), Err(ProtocolError::UnsupportedVersion(0)));
    for bad in [
        "",
        "{",
        "null",
        "[]",
        "{}",
        r#"{"v":1,"kind":"discover"}"#,
        r#"{"v":1,"kind":"discover","id":"0123456789abcdef0123456789abcdef","to":"WORK_ID","sent_ms":1,"ttl_ms":1000,"extra":true}"#,
        r#"{"v":1,"kind":"teleport","id":"0123456789abcdef0123456789abcdef","to":"WORK_ID","sent_ms":1,"ttl_ms":1000}"#,
    ] {
        assert!(Message::from_json_str(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn t19_offer_field_requirements_and_port_boundaries() {
    let base = offer();
    base.validate().expect("valid offer");
    for field in ["name", "port", "mode", "availability"] {
        let mut msg = base.clone();
        match field {
            "name" => msg.name = None,
            "port" => msg.port = None,
            "mode" => msg.mode = None,
            "availability" => msg.availability = None,
            _ => unreachable!(),
        }
        assert_eq!(msg.validate(), Err(ProtocolError::MissingField(field)));
    }
    let mut mismatch = base.clone();
    mismatch.name = Some(service("bar"));
    assert_eq!(
        mismatch.validate(),
        Err(ProtocolError::FieldMismatch("name"))
    );

    assert!(Port::new(1).is_ok());
    assert!(Port::new(65535).is_ok());
    assert_eq!(Port::new(0), Err(ProtocolError::InvalidPort));
    let mut max_port = base.clone();
    max_port.port = Some(Port::new(65535).expect("port"));
    max_port.validate().expect("65535 valid");
    let mut json = serde_json::to_value(&base).expect("json");
    json["port"] = serde_json::json!(0);
    assert!(Message::from_json_str(&json.to_string()).is_err());
    json["port"] = serde_json::json!(65536);
    assert!(Message::from_json_str(&json.to_string()).is_err());
    json["port"] = serde_json::json!(-1);
    assert!(Message::from_json_str(&json.to_string()).is_err());
    json["port"] = serde_json::json!("8080");
    assert!(Message::from_json_str(&json.to_string()).is_err());
    let mut modes = base.clone();
    modes.mode = Some(ServiceMode::Multi);
    modes.availability = Some(Availability::Busy);
    assert_eq!(
        serde_json::to_value(modes).expect("json")["mode"],
        serde_json::json!("multi")
    );
}

#[test]
fn t19_reserve_never_carries_destination_host_or_port() {
    let valid = reserve();
    valid.validate().expect("valid reserve");
    let mut with_port = reserve();
    with_port.port = Some(Port::new(22).expect("port"));
    assert_eq!(
        with_port.validate(),
        Err(ProtocolError::ForbiddenField("port"))
    );
    let mut with_name = reserve();
    with_name.name = Some(service("foo"));
    assert_eq!(
        with_name.validate(),
        Err(ProtocolError::ForbiddenField("name"))
    );
    let mut with_attempt = reserve();
    with_attempt.attempt = Some(attempt_id());
    assert_eq!(
        with_attempt.validate(),
        Err(ProtocolError::ForbiddenField("attempt"))
    );
    let mut json = serde_json::to_value(reserve()).expect("json");
    json["port"] = serde_json::json!(22);
    assert_eq!(
        Message::from_json_str(&json.to_string()).unwrap_err(),
        ProtocolError::ForbiddenField("port")
    );
    let mut host_json = serde_json::to_value(reserve()).expect("json");
    host_json["host"] = serde_json::json!("127.0.0.1");
    assert!(Message::from_json_str(&host_json.to_string()).is_err());
    let mut target_port_json = serde_json::to_value(reserve()).expect("json");
    target_port_json["target_port"] = serde_json::json!(22);
    assert!(Message::from_json_str(&target_port_json.to_string()).is_err());
}

#[test]
fn t19_busy_and_reject_reasons_and_retry_delay() {
    busy().validate().expect("valid busy");
    reject().validate().expect("valid reject");
    let mut wrong_busy = busy();
    wrong_busy.reason = Some(RefusalReason::Denied);
    assert_eq!(
        wrong_busy.validate(),
        Err(ProtocolError::InvalidField("reason"))
    );
    let mut wrong_reject = reject();
    wrong_reject.reason = Some(RefusalReason::Busy);
    assert_eq!(
        wrong_reject.validate(),
        Err(ProtocolError::InvalidField("reason"))
    );
    let mut missing_reason = busy();
    missing_reason.reason = None;
    assert_eq!(
        missing_reason.validate(),
        Err(ProtocolError::MissingField("reason"))
    );
    for retry in [0, 150_001] {
        let mut msg = busy();
        msg.retry_after_ms = Some(DurationMs::from_millis(retry));
        assert_eq!(
            msg.validate(),
            Err(ProtocolError::InvalidField("retry_after_ms"))
        );
    }
    let mut no_retry = reject();
    no_retry.retry_after_ms = None;
    no_retry.validate().expect("optional retry");
    let mut with_retry = reject();
    with_retry.retry_after_ms = Some(DurationMs::from_millis(150_000));
    with_retry.validate().expect("max retry");
    let mut json = serde_json::to_value(busy()).expect("json");
    json["host"] = serde_json::json!("198.51.100.2");
    assert!(Message::from_json_str(&json.to_string()).is_err());
}

#[test]
fn c06_grant_accepts_device_v1_and_totp_v1_and_rejects_unknown_methods() {
    grant().validate().expect("valid grant");
    assert_eq!(
        AuthorizationMethod::parse("device-v1"),
        Ok(AuthorizationMethod::DeviceV1)
    );
    assert_eq!(
        AuthorizationMethod::parse("totp-v1"),
        Ok(AuthorizationMethod::TotpV1)
    );
    assert_eq!(AuthorizationMethod::TotpV1.as_str(), "totp-v1");
    assert_eq!(
        AuthorizationMethod::parse("device-v9"),
        Err(ProtocolError::UnsupportedAuthorizationMethod(
            "device-v9".to_owned()
        ))
    );
    for reserved in ["2fa", "totp-v1", "--2fa", "--2fa-stdin"] {
        assert!(mxcat_protocol::is_reserved_totp_identifier(reserved));
        assert!(matches!(
            mxcat_protocol::validate_not_reserved_totp_identifier(reserved),
            Err(ProtocolError::ReservedTotp(_))
        ));
        assert!(ServiceName::new(reserved).is_err());
    }
    for reserved in ["2fa", "--2fa", "--2fa-stdin"] {
        assert!(matches!(
            AuthorizationMethod::parse(reserved),
            Err(ProtocolError::ReservedTotp(_))
        ));
    }
    assert_eq!(
        AuthorizationMethod::parse("totp-v1"),
        Ok(AuthorizationMethod::TotpV1)
    );
    assert!(!mxcat_protocol::is_reserved_totp_identifier("foo"));
    assert_eq!(
        mxcat_protocol::RESERVED_TOTP_IDENTIFIERS,
        ["2fa", "totp-v1", "--2fa", "--2fa-stdin"]
    );

    for field in [
        "request_id",
        "instance",
        "session",
        "authorization_method",
        "handshake_limit_ms",
        "heartbeat_ms",
        "lease_timeout_ms",
    ] {
        let mut msg = grant();
        match field {
            "request_id" => msg.request_id = None,
            "instance" => msg.instance = None,
            "session" => msg.session = None,
            "authorization_method" => msg.authorization_method = None,
            "handshake_limit_ms" => msg.handshake_limit_ms = None,
            "heartbeat_ms" => msg.heartbeat_ms = None,
            "lease_timeout_ms" => msg.lease_timeout_ms = None,
            _ => unreachable!(),
        }
        assert_eq!(msg.validate(), Err(ProtocolError::MissingField(field)));
    }
    let mut attempt = grant();
    attempt.attempt = Some(attempt_id());
    assert_eq!(
        attempt.validate(),
        Err(ProtocolError::ForbiddenField("attempt"))
    );

    for (field, value) in [
        ("handshake_limit_ms", DurationMs::zero()),
        ("handshake_limit_ms", DurationMs::from_millis(300_001)),
        ("heartbeat_ms", DurationMs::zero()),
        ("heartbeat_ms", DurationMs::from_millis(120_001)),
        ("lease_timeout_ms", DurationMs::from_millis(20_000)),
        ("lease_timeout_ms", DurationMs::from_millis(3_600_001)),
    ] {
        let mut msg = grant();
        match field {
            "handshake_limit_ms" => msg.handshake_limit_ms = Some(value),
            "heartbeat_ms" => msg.heartbeat_ms = Some(value),
            "lease_timeout_ms" => msg.lease_timeout_ms = Some(value),
            _ => unreachable!(),
        }
        assert_eq!(msg.validate(), Err(ProtocolError::InvalidField(field)));
    }

    for (heartbeat_ms, lease_ms, valid) in [
        (20_000, 60_000, true),
        (20_000, 59_999, false),
        (60_000, 180_000, true),
        (60_000, 179_999, false),
        (120_000, 120_001, false),
    ] {
        let mut msg = grant();
        msg.heartbeat_ms = Some(DurationMs::from_millis(heartbeat_ms));
        msg.lease_timeout_ms = Some(DurationMs::from_millis(lease_ms));
        if valid {
            msg.validate()
                .unwrap_or_else(|err| panic!("{heartbeat_ms}/{lease_ms}: {err}"));
        } else {
            assert_eq!(
                msg.validate(),
                Err(ProtocolError::InvalidField("lease_timeout_ms")),
                "{heartbeat_ms}/{lease_ms}"
            );
        }
    }

    let mut json = serde_json::to_value(grant()).expect("json");
    json["authorization_method"] = serde_json::json!("totp-v1");
    let totp_grant = Message::from_json_str(&json.to_string()).expect("totp grant");
    totp_grant.validate().expect("valid totp grant");
    assert_eq!(
        totp_grant.authorization_method,
        Some(AuthorizationMethod::TotpV1)
    );
    for forbidden in ["seed", "code", "challenge", "secret", "otp"] {
        let mut with_secret = json.clone();
        with_secret[forbidden] = serde_json::json!("must-not-travel-in-grant");
        assert!(
            Message::from_json_str(&with_secret.to_string()).is_err(),
            "grant must reject {forbidden}"
        );
    }
    json["authorization_method"] = serde_json::json!("device-v9");
    assert!(Message::from_json_str(&json.to_string()).is_err());
}

#[test]
fn t19_rtc_fingerprints_and_sdp_field_requirements() {
    let base = rtc_offer_inline();
    base.validate().expect("valid rtc offer");
    let sdp = base.sdp.as_ref().expect("sdp").as_str();
    let dtls = base.dtls_fingerprints.as_ref().expect("fingerprints")[0]
        .value()
        .as_str();
    assert!(
        sdp.contains(&format!("a=fingerprint:sha-256 {dtls}")),
        "SDP fingerprint must match DTLS fingerprint: {sdp}"
    );

    let mut both = base.clone();
    both.sdp_fragment = Some(
        mxcat_protocol::SdpFragment::new(
            transfer_id(),
            1,
            0,
            "v=0\r\n",
            mxcat_protocol::Sha256Digest::of("v=0\r\n"),
        )
        .expect("fragment"),
    );
    assert_eq!(
        both.validate(),
        Err(ProtocolError::ForbiddenField("sdp_fragment"))
    );
    let mut neither = base.clone();
    neither.sdp = None;
    assert_eq!(neither.validate(), Err(ProtocolError::MissingField("sdp")));

    let mut no_fps = base.clone();
    no_fps.dtls_fingerprints = None;
    assert_eq!(
        no_fps.validate(),
        Err(ProtocolError::MissingField("dtls_fingerprints"))
    );
    let mut empty_fps = base.clone();
    empty_fps.dtls_fingerprints = Some(Vec::new());
    assert_eq!(
        empty_fps.validate(),
        Err(ProtocolError::InvalidField("dtls_fingerprints"))
    );
    let mut too_many_fps = base.clone();
    too_many_fps.dtls_fingerprints = Some(vec![fingerprint(); 5]);
    assert!(matches!(
        too_many_fps.validate(),
        Err(ProtocolError::Oversized {
            what: "dtls_fingerprints",
            ..
        })
    ));

    let mut inline_limit = base.clone();
    inline_limit.sdp = Some(SdpText::new("A".repeat(12 * 1024)).expect("sdp"));
    inline_limit.validate().expect("12 KiB inline allowed");
    let mut inline_too_large = base.clone();
    inline_too_large.sdp = Some(SdpText::new("A".repeat(12 * 1024 + 1)).expect("sdp"));
    assert!(matches!(
        inline_too_large.validate(),
        Err(ProtocolError::Oversized {
            what: "inline SDP",
            ..
        })
    ));

    let hash = vec!["AB"; 32].join(":");
    let normalized = DtlsFingerprint::new(FingerprintAlgorithm::Sha256, &hash.to_lowercase())
        .expect("lowercase input normalizes");
    assert_eq!(normalized.value().as_str(), hash);
    assert_eq!(normalized.algorithm(), FingerprintAlgorithm::Sha256);
    assert!(DtlsFingerprint::new(FingerprintAlgorithm::Sha256, &"AB".repeat(31)).is_err());
    let sha384 = vec!["CD"; 48].join(":");
    assert!(DtlsFingerprint::new(FingerprintAlgorithm::Sha384, &sha384).is_ok());
    assert!(DtlsFingerprint::new(FingerprintAlgorithm::Sha384, &hash).is_err());
    assert!(DtlsFingerprint::new(FingerprintAlgorithm::Sha256, "ZZ").is_err());
    assert!(DtlsFingerprint::new(FingerprintAlgorithm::Sha256, "AB:CD").is_err());
}

#[test]
fn t19_rtc_and_ice_require_session_and_attempt() {
    let base = rtc_offer_inline();
    let mut no_session = base.clone();
    no_session.session = None;
    assert_eq!(
        no_session.validate(),
        Err(ProtocolError::MissingField("session"))
    );
    let mut no_attempt = base.clone();
    no_attempt.attempt = None;
    assert_eq!(
        no_attempt.validate(),
        Err(ProtocolError::MissingField("attempt"))
    );
    let mut request_id = base.clone();
    request_id.request_id = Some(req_id());
    assert_eq!(
        request_id.validate(),
        Err(ProtocolError::ForbiddenField("request_id"))
    );
    let mut instance = base.clone();
    instance.instance = Some(instance_id());
    assert_eq!(
        instance.validate(),
        Err(ProtocolError::ForbiddenField("instance"))
    );

    let mut ice_no_session = ice();
    ice_no_session.session = None;
    assert_eq!(
        ice_no_session.validate(),
        Err(ProtocolError::MissingField("session"))
    );
    let mut ice_no_generation = ice();
    ice_no_generation.ice_generation = None;
    assert_eq!(
        ice_no_generation.validate(),
        Err(ProtocolError::MissingField("ice_generation"))
    );
    let mut empty = ice();
    empty.candidates = Some(Vec::new());
    assert_eq!(
        empty.validate(),
        Err(ProtocolError::InvalidField("candidates"))
    );
    let mut too_many = ice();
    let candidate = IceCandidate::new("candidate:1 1 UDP 1 192.0.2.1 1 typ host").expect("cand");
    too_many.candidates = Some(vec![candidate; 65]);
    assert!(matches!(
        too_many.validate(),
        Err(ProtocolError::CandidateLimitExceeded)
    ));
    let mut done_with_candidates = ice_done();
    done_with_candidates.candidates = Some(Vec::new());
    assert_eq!(
        done_with_candidates.validate(),
        Err(ProtocolError::ForbiddenField("candidates"))
    );
}

#[test]
fn c05_protocol_ice_batch_tracks_pair_generation_and_candidate_cap() {
    let mut state = IceBatchState::new(session_id(), attempt_id());
    let first = ice();
    state.accept(&first).expect("accept first batch");
    assert_eq!(state.generation(), Some(IceGeneration::new(1)));
    assert_eq!(state.candidate_count(), 1);
    assert!(!state.is_done());

    let mut wrong_session = ice();
    wrong_session.session = Some(SessionId::new("11111111111111111111111111111111").expect("id"));
    assert_eq!(
        state.accept(&wrong_session),
        Err(ProtocolError::FieldMismatch("session"))
    );
    let mut wrong_attempt = ice();
    wrong_attempt.attempt = Some(AttemptId::new("22222222222222222222222222222222").expect("id"));
    assert_eq!(
        state.accept(&wrong_attempt),
        Err(ProtocolError::FieldMismatch("attempt"))
    );
    let mut wrong_generation = ice();
    wrong_generation.ice_generation = Some(IceGeneration::new(2));
    assert_eq!(
        state.accept(&wrong_generation),
        Err(ProtocolError::IceGenerationMismatch)
    );
    assert_eq!(state.accept(&close()), Err(ProtocolError::WrongMessageKind));
    let wrong_kind = rtc_offer_inline();
    assert_eq!(
        state.accept(&wrong_kind),
        Err(ProtocolError::WrongMessageKind)
    );

    let candidate = IceCandidate::new("candidate:1 1 UDP 1 192.0.2.1 1 typ host").expect("cand");
    let mut full_batch = ice();
    full_batch.candidates = Some(vec![candidate; 63]);
    state.accept(&full_batch).expect("reaches 64");
    assert_eq!(state.candidate_count(), 64);
    let mut one_more = ice();
    one_more.candidates = Some(vec![
        IceCandidate::new(
            "candidate:2 1 UDP 1 192.0.2.2 2 typ host"
        )
        .expect("cand");
        1
    ]);
    assert_eq!(
        state.accept(&one_more),
        Err(ProtocolError::CandidateLimitExceeded)
    );

    state.accept(&ice_done()).expect("done");
    assert!(state.is_done());
    assert_eq!(state.accept(&ice()), Err(ProtocolError::IceAlreadyDone));
    assert_eq!(
        state.accept(&ice_done()),
        Err(ProtocolError::IceAlreadyDone)
    );
}

#[test]
fn c05_protocol_cancel_close_and_role_boundaries() {
    cancel().validate().expect("valid cancel");
    close().validate().expect("valid close");
    let mut cancel_with_session = cancel();
    cancel_with_session.session = Some(session_id());
    assert_eq!(
        cancel_with_session.validate(),
        Err(ProtocolError::ForbiddenField("session"))
    );
    let mut close_with_attempt = close();
    close_with_attempt.attempt = Some(attempt_id());
    assert_eq!(
        close_with_attempt.validate(),
        Err(ProtocolError::ForbiddenField("attempt"))
    );
    let mut cancel_no_attempt = cancel();
    cancel_no_attempt.attempt = None;
    assert_eq!(
        cancel_no_attempt.validate(),
        Err(ProtocolError::MissingField("attempt"))
    );
    let mut close_no_session = close();
    close_no_session.session = None;
    assert_eq!(
        close_no_session.validate(),
        Err(ProtocolError::MissingField("session"))
    );

    for msg in [
        discover_list(),
        discover_service(),
        offer(),
        reserve(),
        busy(),
        reject(),
        grant(),
        rtc_offer_inline(),
        ice(),
        ice_done(),
        cancel(),
        close(),
    ] {
        msg.validate().expect("valid before role check");
        let connector_allowed = matches!(
            msg.kind,
            MessageKind::Discover
                | MessageKind::Reserve
                | MessageKind::RtcOffer
                | MessageKind::Ice
                | MessageKind::IceDone
                | MessageKind::Cancel
                | MessageKind::Close
        );
        let listener_allowed = matches!(
            msg.kind,
            MessageKind::Offer
                | MessageKind::Busy
                | MessageKind::Reject
                | MessageKind::Grant
                | MessageKind::RtcAnswer
                | MessageKind::Ice
                | MessageKind::IceDone
                | MessageKind::Cancel
                | MessageKind::Close
        );
        assert_eq!(
            msg.validate_for_role(PeerRole::Connector).is_ok(),
            connector_allowed,
            "connector {}",
            msg.kind.as_str()
        );
        assert_eq!(
            msg.validate_for_role(PeerRole::Listener).is_ok(),
            listener_allowed,
            "listener {}",
            msg.kind.as_str()
        );
    }
    let mut answer = rtc_offer_inline();
    answer.kind = MessageKind::RtcAnswer;
    assert_eq!(
        answer.validate_for_role(PeerRole::Connector),
        Err(ProtocolError::WrongRole)
    );
    assert!(answer.validate_for_role(PeerRole::Listener).is_ok());
}

#[test]
fn t19_control_payload_16k_boundary_before_parse() {
    assert!(mxcat_protocol::validate_control_payload_len(16 * 1024).is_ok());
    assert!(matches!(
        mxcat_protocol::validate_control_payload_len(17 * 1024),
        Err(ProtocolError::Oversized { .. })
    ));
    let text = discover_list().to_json_string().expect("json");
    let mut padded = text.clone();
    padded.push_str(&" ".repeat(16 * 1024 - padded.len()));
    assert_eq!(padded.len(), 16 * 1024);
    assert!(Message::from_json_bytes(padded.as_bytes()).is_ok());
    padded.push(' ');
    assert!(matches!(
        Message::from_json_bytes(padded.as_bytes()),
        Err(ProtocolError::Oversized {
            what: "control payload",
            ..
        })
    ));

    // Inline SDP within 12 KiB can still expand beyond 16 KiB when JSON-escaped.
    let mut expanded = rtc_offer_inline();
    expanded.sdp = Some(SdpText::new("\n".repeat(12 * 1024)).expect("sdp"));
    assert!(matches!(
        expanded.validate(),
        Err(ProtocolError::Oversized {
            what: "control payload",
            ..
        })
    ));
}

#[test]
fn t19_embedded_control_characters_rejected() {
    assert!(SdpText::new("v=0\0").is_err());
    assert!(SdpText::new("v=0\x01").is_err());
    assert!(DeviceId::new("WORK\0ID").is_err());
    assert!(IceCandidate::new("candidate:x\ny").is_err());
    assert!(PeerKey::new("key with space").is_err());
    assert!(ConfirmationPhrase::new("").is_err());
    assert!(ConfirmationPhrase::new(" leading").is_err());
    assert!(ConfirmationPhrase::new("line\nbreak").is_err());
    assert!(ConfirmationPhrase::new("!!!").is_err());
    assert!(ConfirmationPhrase::new("amber fox river").is_ok());
    let mut json = serde_json::to_value(discover_list()).expect("json");
    json["id"] = serde_json::json!("0123456789abcdef0123456789abcde\0");
    assert!(Message::from_json_str(&json.to_string()).is_err());
}

#[test]
fn t19_enrollment_schema_expiry_and_challenge() {
    for msg in [
        enrollment_request(),
        enrollment_challenge(),
        enrollment_bindings(EnrollmentKind::EnrollmentApproval),
        enrollment_bindings(EnrollmentKind::EnrollmentDenial),
        {
            let mut m = enrollment(EnrollmentKind::EnrollmentConfirmed);
            m.request_id = Some(req_id());
            m.instance = Some(instance_id());
            m.challenge = Some(challenge_id());
            m.approver = Some(device("ADMIN_ID"));
            m.single_use = Some(true);
            m
        },
        {
            let mut m = enrollment(EnrollmentKind::ApproverAdd);
            m.approver = Some(device("ADMIN_ID"));
            m
        },
        {
            let mut m = enrollment(EnrollmentKind::ApproverRemove);
            m.approver = Some(device("ADMIN_ID"));
            m
        },
    ] {
        msg.validate().expect("valid enrollment kind");
        let bytes = msg.to_json_bytes().expect("encodes");
        let decoded = EnrollmentMessage::from_json_bytes(&bytes).expect("decodes");
        assert_eq!(decoded, msg);
        assert!(!msg.to_json_string().expect("json").contains("\"service\""));
    }

    let mut msg = enrollment_challenge();
    msg.ttl_ms = DurationMs::from_millis(120_000);
    assert!(msg.validate().is_ok());
    msg.ttl_ms = DurationMs::from_millis(120_001);
    assert_eq!(
        msg.validate(),
        Err(ProtocolError::InvalidTtl {
            ttl_ms: 120_001,
            max_ms: 120_000
        })
    );
    let mut challenge = enrollment_challenge();
    challenge.challenge = None;
    assert_eq!(
        challenge.validate(),
        Err(ProtocolError::MissingField("challenge"))
    );
    let mut bad_challenge = serde_json::to_value(enrollment_challenge()).expect("json");
    bad_challenge["challenge"] = serde_json::json!("abcd");
    assert!(EnrollmentMessage::from_json_str(&bad_challenge.to_string()).is_err());
    bad_challenge["challenge"] = serde_json::json!(CHALLENGE_ID.to_uppercase());
    assert!(EnrollmentMessage::from_json_str(&bad_challenge.to_string()).is_err());

    let mut false_single_use = enrollment_challenge();
    false_single_use.single_use = Some(false);
    assert_eq!(
        false_single_use.validate(),
        Err(ProtocolError::SingleUseRequired)
    );
    let mut missing_single_use = enrollment_challenge();
    missing_single_use.single_use = None;
    assert_eq!(
        missing_single_use.validate(),
        Err(ProtocolError::MissingField("single_use"))
    );
    let mut approval_false = enrollment_bindings(EnrollmentKind::EnrollmentApproval);
    approval_false.single_use = Some(false);
    assert_eq!(
        approval_false.validate(),
        Err(ProtocolError::SingleUseRequired)
    );

    let mut with_service = serde_json::to_value(enrollment_request()).expect("json");
    with_service["service"] = serde_json::json!("foo");
    assert!(EnrollmentMessage::from_json_str(&with_service.to_string()).is_err());
    let mut add_single = serde_json::to_value({
        let mut m = enrollment(EnrollmentKind::ApproverAdd);
        m.approver = Some(device("ADMIN_ID"));
        m
    })
    .expect("json");
    add_single["single_use"] = serde_json::json!(true);
    assert!(EnrollmentMessage::from_json_str(&add_single.to_string()).is_err());

    let challenge_msg = enrollment_challenge();
    let sent = challenge_msg.sent_ms;
    assert!(
        challenge_msg
            .validate_freshness(TimestampMs::from_millis(
                sent.as_millis() + 120_000 + MAX_CLOCK_SKEW_MS
            ))
            .is_ok()
    );
    assert_eq!(
        challenge_msg.validate_freshness(TimestampMs::from_millis(
            sent.as_millis() + 120_000 + MAX_CLOCK_SKEW_MS + 1
        )),
        Err(ProtocolError::Expired)
    );

    let mut unknown_version = enrollment_request();
    unknown_version.v = 2;
    assert_eq!(
        unknown_version.validate(),
        Err(ProtocolError::UnsupportedVersion(2))
    );
    let mut missing_approver = enrollment_request();
    missing_approver.approver = None;
    assert_eq!(
        missing_approver.validate(),
        Err(ProtocolError::MissingField("approver"))
    );
    let mut no_phrase = enrollment_challenge();
    no_phrase.confirmation_phrase = None;
    assert_eq!(
        no_phrase.validate(),
        Err(ProtocolError::MissingField("confirmation_phrase"))
    );
    for bad in ["", "{", "null", "[]", "{}"] {
        assert!(EnrollmentMessage::from_json_str(bad).is_err());
    }
}

#[test]
fn r03b_service_name_contract_is_ascii_and_length_bounded() {
    // The grammar accepts 1..=63 ASCII characters; non-ASCII strings are
    // rejected by the character class regardless of their UTF-8 byte length.
    let multibyte = "é".repeat(21);
    assert!(!multibyte.is_ascii());
    assert!(multibyte.len() <= 63);
    assert!(matches!(
        ServiceName::new(&multibyte),
        Err(ProtocolError::InvalidServiceName)
    ));
    let mixed = format!("a{}", "é".repeat(20));
    assert!(mixed.len() <= 63);
    assert!(matches!(
        ServiceName::new(&mixed),
        Err(ProtocolError::InvalidServiceName)
    ));
    assert!(matches!(
        DeviceId::new(&multibyte),
        Err(ProtocolError::InvalidDeviceId("characters"))
    ));
    assert!(matches!(
        PeerKey::new(&multibyte),
        Err(ProtocolError::InvalidPeerKey)
    ));
    assert!(ServiceName::new(&"a".repeat(63)).is_ok());
    assert!(matches!(
        ServiceName::new(&"a".repeat(64)),
        Err(ProtocolError::InvalidServiceName)
    ));
    assert_eq!(
        DeviceId::new(&"A".repeat(255)).expect("max").as_str().len(),
        255
    );
    assert!(DeviceId::new(&"A".repeat(256)).is_err());
    assert!(PeerKey::new(&"A".repeat(256)).is_ok());
    assert!(PeerKey::new(&"A".repeat(257)).is_err());
}

#[test]
fn r03b_duplicate_json_keys_rejected_for_protocol_and_enrollment() {
    let msg_text = discover_list().to_json_string().expect("json");
    let dup_msg = msg_text.replacen("\"v\":1", "\"v\":1,\"v\":1", 1);
    assert_ne!(dup_msg, msg_text);
    assert!(matches!(
        Message::from_json_bytes(dup_msg.as_bytes()),
        Err(ProtocolError::MalformedJson(_))
    ));
    assert!(matches!(
        Message::from_json_str(&dup_msg),
        Err(ProtocolError::MalformedJson(_))
    ));
    let conflicting_msg = msg_text.replacen("\"v\":1", "\"v\":1,\"v\":2", 1);
    assert!(matches!(
        Message::from_json_str(&conflicting_msg),
        Err(ProtocolError::MalformedJson(_))
    ));

    let enrollment_text = enrollment_request().to_json_string().expect("json");
    let dup_enrollment = enrollment_text.replacen("\"v\":1", "\"v\":1,\"v\":1", 1);
    assert_ne!(dup_enrollment, enrollment_text);
    assert!(matches!(
        EnrollmentMessage::from_json_bytes(dup_enrollment.as_bytes()),
        Err(ProtocolError::MalformedJson(_))
    ));
    assert!(matches!(
        EnrollmentMessage::from_json_str(&dup_enrollment),
        Err(ProtocolError::MalformedJson(_))
    ));
}

#[test]
fn r03b_offer_and_grant_forbid_retry_after_ms() {
    for kind in [MessageKind::Offer, MessageKind::Grant] {
        let mut msg = match kind {
            MessageKind::Offer => offer(),
            MessageKind::Grant => grant(),
            _ => unreachable!(),
        };
        msg.retry_after_ms = Some(DurationMs::from_millis(1_000));
        assert_eq!(
            msg.validate(),
            Err(ProtocolError::ForbiddenField("retry_after_ms")),
            "{}",
            kind.as_str()
        );
        let json = serde_json::to_string(&msg).expect("json");
        assert_eq!(
            Message::from_json_str(&json).unwrap_err(),
            ProtocolError::ForbiddenField("retry_after_ms"),
            "{} json",
            kind.as_str()
        );
    }
    busy().validate().expect("busy may carry retry_after_ms");
    reject().validate().expect("reject may omit retry_after_ms");
}

#[test]
fn r03b_ice_batch_post_done_wrong_generation_reports_mismatch() {
    let mut state = IceBatchState::new(session_id(), attempt_id());
    state.accept(&ice_done()).expect("ice_done");
    assert!(state.is_done());
    assert_eq!(
        state.accept(&ice_done()),
        Err(ProtocolError::IceAlreadyDone)
    );
    let mut wrong_generation = ice();
    wrong_generation.ice_generation = Some(IceGeneration::new(2));
    assert_eq!(
        state.accept(&wrong_generation),
        Err(ProtocolError::IceGenerationMismatch)
    );
    let mut wrong_done = ice_done();
    wrong_done.ice_generation = Some(IceGeneration::new(2));
    assert_eq!(
        state.accept(&wrong_done),
        Err(ProtocolError::IceGenerationMismatch)
    );
}

#[test]
fn t19_timestamp_and_duration_serde_validation() {
    let sent = TimestampMs::from_millis(1_800_000_000_000);
    let ttl = DurationMs::from_millis(30_000);
    assert_eq!(sent.as_millis(), 1_800_000_000_000);
    assert_eq!(ttl.as_millis(), 30_000);
    assert_eq!(
        ttl.checked_add(DurationMs::from_millis(1)),
        Some(DurationMs::from_millis(30_001))
    );
    assert_eq!(
        DurationMs::from_millis(u64::MAX).checked_add(DurationMs::from_millis(1)),
        None
    );
    assert_eq!(sent.checked_add(DurationMs::from_millis(u64::MAX)), None);
    assert_eq!(
        serde_json::from_str::<DurationMs>("30000").expect("duration"),
        ttl
    );
    assert_eq!(
        serde_json::from_str::<TimestampMs>("1800000000000").expect("ts"),
        sent
    );
    for bad in ["-1", "1.5", "\"30000\"", "null", "true"] {
        assert!(serde_json::from_str::<DurationMs>(bad).is_err(), "{bad}");
        assert!(serde_json::from_str::<TimestampMs>(bad).is_err(), "{bad}");
    }
    let bad_sent = r#"{"v":1,"kind":"discover","id":"0123456789abcdef0123456789abcdef","to":"WORK_ID","sent_ms":-1,"ttl_ms":1000}"#;
    assert!(Message::from_json_str(bad_sent).is_err());
}
