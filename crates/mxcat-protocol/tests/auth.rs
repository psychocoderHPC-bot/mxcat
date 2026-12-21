// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

use mxcat_protocol::{
    AuthMessage, AuthMessageKind, AuthorizationMethod, ChallengeId, DurationMs,
    MAX_AUTH_CONTROL_FRAME_BYTES, MAX_CONTROL_PAYLOAD_BYTES, MAX_TOTP_AUTHORIZATION_TIMEOUT_MS,
    ProtocolError, SessionId, TotpCode, validate_auth_control_len,
};

fn session() -> SessionId {
    SessionId::new("0123456789abcdef0123456789abcdef").expect("session")
}

fn other_session() -> SessionId {
    SessionId::new("1123456789abcdef0123456789abcdef").expect("session")
}

fn challenge() -> ChallengeId {
    ChallengeId::new("fedcba9876543210fedcba9876543210").expect("challenge")
}

#[test]
fn auth_challenge_response_and_denied_roundtrip_strict_schema() {
    let prompt = AuthMessage::challenge(
        session(),
        challenge(),
        AuthorizationMethod::TotpV1,
        DurationMs::from_millis(60_000),
    )
    .expect("challenge");
    assert_eq!(prompt.kind(), AuthMessageKind::AuthChallenge);
    assert_eq!(prompt.kind().as_str(), "AUTH_CHALLENGE");
    assert_eq!(prompt.session_id(), &session());
    assert_eq!(prompt.challenge_id(), &challenge());
    assert_eq!(prompt.method(), Some(&AuthorizationMethod::TotpV1));
    assert_eq!(prompt.remaining_ms(), Some(DurationMs::from_millis(60_000)));
    assert!(prompt.code().is_none());
    let encoded = prompt.to_json_bytes().expect("encode");
    assert!(encoded.len() <= MAX_AUTH_CONTROL_FRAME_BYTES);
    let text = String::from_utf8(encoded).expect("utf8");
    assert!(text.contains("\"type\":\"AUTH_CHALLENGE\""));
    assert!(text.contains("\"method\":\"totp-v1\""));
    assert!(text.contains("\"remaining_ms\":60000"));
    assert!(!text.contains("seed"));
    assert_eq!(
        AuthMessage::from_json_bytes(text.as_bytes()).expect("decode"),
        prompt
    );

    let code = TotpCode::new("000123").expect("leading zero code");
    assert_eq!(code.expose(), "000123");
    let response = AuthMessage::response(session(), challenge(), code).expect("response");
    assert_eq!(response.kind(), AuthMessageKind::AuthResponse);
    assert_eq!(response.code().expect("code").expose(), "000123");
    let text = response.to_json_string().expect("json");
    assert!(text.contains("\"type\":\"AUTH_RESPONSE\""));
    assert!(text.contains("\"code\":\"000123\""));
    assert_eq!(AuthMessage::from_json_str(&text).expect("decode"), response);
    let debug = format!("{response:?}");
    assert!(!debug.contains("000123"));
    assert!(debug.contains("<redacted>"));

    let denied = AuthMessage::denied(session(), challenge()).expect("denied");
    assert_eq!(denied.kind(), AuthMessageKind::AuthDenied);
    let text = denied.to_json_string().expect("json");
    assert!(text.contains("\"type\":\"AUTH_DENIED\""));
    assert!(!text.contains("reason"));
    assert_eq!(AuthMessage::from_json_str(&text).expect("decode"), denied);
}

#[test]
fn auth_messages_reject_unknown_fields_missing_fields_and_bad_values() {
    let prompt = AuthMessage::challenge(
        session(),
        challenge(),
        AuthorizationMethod::TotpV1,
        DurationMs::from_millis(1),
    )
    .expect("challenge")
    .to_json_string()
    .expect("json");
    let value: serde_json::Value = serde_json::from_str(&prompt).expect("value");
    let mut unknown = value.clone();
    unknown["extra"] = serde_json::json!("x");
    assert!(matches!(
        AuthMessage::from_json_str(&unknown.to_string()),
        Err(ProtocolError::MalformedJson(_))
    ));
    for field in [
        "v",
        "type",
        "session",
        "challenge",
        "method",
        "remaining_ms",
    ] {
        let mut missing = value.clone();
        missing.as_object_mut().expect("object").remove(field);
        assert!(
            AuthMessage::from_json_str(&missing.to_string()).is_err(),
            "missing {field} must fail"
        );
    }

    let response = AuthMessage::response(
        session(),
        challenge(),
        TotpCode::new("123456").expect("code"),
    )
    .expect("response")
    .to_json_string()
    .expect("json");
    let mut value: serde_json::Value = serde_json::from_str(&response).expect("value");
    value["reason"] = serde_json::json!("wrong");
    assert!(AuthMessage::from_json_str(&value.to_string()).is_err());
    value.as_object_mut().expect("object").remove("reason");
    value["method"] = serde_json::json!("totp-v1");
    assert!(AuthMessage::from_json_str(&value.to_string()).is_err());
    for field in ["v", "type", "session", "challenge", "code"] {
        let mut missing = value.clone();
        missing.as_object_mut().expect("object").remove("method");
        missing.as_object_mut().expect("object").remove(field);
        assert!(
            AuthMessage::from_json_str(&missing.to_string()).is_err(),
            "response missing {field} must fail"
        );
    }

    let denied = AuthMessage::denied(session(), challenge())
        .expect("denied")
        .to_json_string()
        .expect("json");
    let mut value: serde_json::Value = serde_json::from_str(&denied).expect("value");
    value["reason"] = serde_json::json!("expired");
    assert!(AuthMessage::from_json_str(&value.to_string()).is_err());
    for field in ["v", "type", "session", "challenge"] {
        let mut missing = value.clone();
        missing.as_object_mut().expect("object").remove("reason");
        missing.as_object_mut().expect("object").remove(field);
        assert!(
            AuthMessage::from_json_str(&missing.to_string()).is_err(),
            "denied missing {field} must fail"
        );
    }
}

#[test]
fn auth_codes_method_deadline_versions_and_ids_are_strict() {
    for invalid in [
        "",
        "12345",
        "1234567",
        "12345 ",
        " 12345",
        "+12345",
        "12a456",
        "١٢٣٤٥٦",
    ] {
        assert!(TotpCode::new(invalid).is_err(), "{invalid:?} must fail");
    }
    for valid in ["000000", "123456", "999999"] {
        assert_eq!(TotpCode::new(valid).expect("code").expose(), valid);
    }
    let code = TotpCode::new("123456").expect("code");
    assert!(!format!("{code:?}").contains("123456"));
    assert!(!format!("{code}").contains("123456"));

    let make_prompt = || {
        AuthMessage::challenge(
            session(),
            challenge(),
            AuthorizationMethod::TotpV1,
            DurationMs::from_millis(60_000),
        )
        .expect("challenge")
    };
    let mut bad_version = make_prompt();
    if let AuthMessage::AuthChallenge { v, .. } = &mut bad_version {
        *v = 2;
    }
    assert_eq!(
        bad_version.validate(),
        Err(ProtocolError::UnsupportedVersion(2))
    );
    let mut bad_method = make_prompt();
    if let AuthMessage::AuthChallenge { method, .. } = &mut bad_method {
        *method = AuthorizationMethod::DeviceV1;
    }
    assert!(matches!(
        bad_method.validate(),
        Err(ProtocolError::UnsupportedAuthorizationMethod(_))
    ));
    let mut zero_remaining = make_prompt();
    if let AuthMessage::AuthChallenge { remaining_ms, .. } = &mut zero_remaining {
        *remaining_ms = DurationMs::zero();
    }
    assert_eq!(
        zero_remaining.validate(),
        Err(ProtocolError::InvalidField("remaining_ms"))
    );
    let mut huge_remaining = make_prompt();
    if let AuthMessage::AuthChallenge { remaining_ms, .. } = &mut huge_remaining {
        *remaining_ms = DurationMs::from_millis(MAX_TOTP_AUTHORIZATION_TIMEOUT_MS + 1);
    }
    assert_eq!(
        huge_remaining.validate(),
        Err(ProtocolError::InvalidField("remaining_ms"))
    );

    let bad_method = format!(
        r#"{{"v":1,"type":"AUTH_CHALLENGE","session":"{}","challenge":"{}","method":"device-v1","remaining_ms":60000}}"#,
        session(),
        challenge()
    );
    assert!(matches!(
        AuthMessage::from_json_str(&bad_method),
        Err(ProtocolError::UnsupportedAuthorizationMethod(_))
    ));
    let bad_code = format!(
        r#"{{"v":1,"type":"AUTH_RESPONSE","session":"{}","challenge":"{}","code":"12345"}}"#,
        session(),
        challenge()
    );
    assert!(AuthMessage::from_json_str(&bad_code).is_err());
    let bad_id = r#"{"v":1,"type":"AUTH_DENIED","session":"0123456789ABCDEF0123456789ABCDEF","challenge":"fedcba9876543210fedcba9876543210"}"#;
    assert!(AuthMessage::from_json_str(bad_id).is_err());
    let short_id = format!(
        r#"{{"v":1,"type":"AUTH_DENIED","session":"short","challenge":"{}"}}"#,
        challenge()
    );
    assert!(AuthMessage::from_json_str(&short_id).is_err());
    let _ = other_session();
}

#[test]
fn auth_control_frame_is_capped_at_one_kib_and_control_ceiling_is_16k() {
    assert_eq!(MAX_AUTH_CONTROL_FRAME_BYTES, 1024);
    assert_eq!(MAX_CONTROL_PAYLOAD_BYTES, 16 * 1024);
    assert!(validate_auth_control_len(0).is_err());
    assert!(validate_auth_control_len(1024).is_ok());
    assert!(validate_auth_control_len(1025).is_err());
    assert!(AuthMessage::from_json_bytes(&vec![b' '; 1025]).is_err());

    let minimized = AuthMessage::denied(session(), challenge())
        .expect("denied")
        .to_json_string()
        .expect("json");
    let mut oversized = minimized.clone();
    let padding = 1025usize.saturating_sub(minimized.len());
    oversized.push_str(&" ".repeat(padding));
    assert!(oversized.len() >= 1025);
    assert!(AuthMessage::from_json_str(&oversized).is_err());
}

#[test]
fn duplicate_json_keys_are_rejected_in_auth_frames() {
    use mxcat_protocol::{AuthMessage, ChallengeId, SessionId};
    let session = SessionId::new(&"11".repeat(16)).unwrap();
    let challenge = ChallengeId::new(&"22".repeat(16)).unwrap();
    let duplicate_challenge = format!(
        r#"{{"type":"AUTH_CHALLENGE","v":1,"session":"{}","challenge":"{}","method":"totp-v1","method":"totp-v1","remaining_ms":1000}}"#,
        session.as_str(),
        challenge.as_str()
    );
    assert!(AuthMessage::decode(duplicate_challenge.as_bytes()).is_err());
    let duplicate_response = format!(
        r#"{{"type":"AUTH_RESPONSE","v":1,"session":"{}","challenge":"{}","code":"123456","code":"123456"}}"#,
        session.as_str(),
        challenge.as_str()
    );
    assert!(AuthMessage::decode(duplicate_response.as_bytes()).is_err());
    assert!(matches!(
        mxcat_protocol::reject_duplicate_json_keys(br#"{"outer":{"a":1,"a":2}}"#),
        Err(mxcat_protocol::ProtocolError::MalformedJson(_))
    ));
    assert!(mxcat_protocol::reject_duplicate_json_keys(br#"{"outer":{"a":1},"b":2}"#).is_ok());
}

#[test]
fn totp_code_zeroizes_and_rejects_escaped_deserialization() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<TotpCode>();

    let code: TotpCode = serde_json::from_str("\"012345\"").expect("deserialize code");
    assert_eq!(code.expose(), "012345");
    for escaped in [
        r#""\u0030\u0031\u0032\u0033\u0034\u0035""#,
        r#""01234\u0035""#,
        r#""01234\t""#,
    ] {
        let error = serde_json::from_str::<TotpCode>(escaped)
            .expect_err("escaped code must not decode through scratch");
        assert!(
            error
                .to_string()
                .contains("escaped TOTP code strings are rejected"),
            "unexpected error for {escaped}: {error}"
        );
    }

    let mut zeroized = code.clone();
    zeroize::Zeroize::zeroize(&mut zeroized);
    assert!(zeroized.validate().is_err());
    assert!(code.validate().is_ok());

    for invalid in ["\"12345\"", "\"12a456\"", "123456", "null"] {
        assert!(
            serde_json::from_str::<TotpCode>(invalid).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn auth_response_escaped_codes_are_rejected_before_string_decoding() {
    for code in [
        r#""\u0031\u0032\u0033\u0034\u0035\u0036""#,
        r#""12345\u0036""#,
        r#""1234\t6""#,
    ] {
        let escaped = format!(
            r#"{{"v":1,"type":"AUTH_RESPONSE","session":"{}","challenge":"{}","code":{code}}}"#,
            session(),
            challenge()
        );
        for result in [
            AuthMessage::from_json_bytes(escaped.as_bytes()),
            AuthMessage::from_json_str(&escaped),
        ] {
            match result {
                Err(ProtocolError::MalformedJson(message)) => assert!(
                    message.contains("escaped TOTP code strings are rejected"),
                    "unexpected error for {code}: {message}"
                ),
                other => panic!("escaped code {code} must fail: {other:?}"),
            }
        }
    }
}
