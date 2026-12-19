// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

use std::fs;
use std::path::Path;

use mxcat_protocol::fixtures::{
    INVALID_ENROLLMENT_FIXTURES, INVALID_FRAME_TRACE, INVALID_MESSAGE_FIXTURES,
    VALID_ENROLLMENT_FIXTURES, VALID_FRAME_TRACE, VALID_MESSAGE_FIXTURES,
};
use mxcat_protocol::{EnrollmentMessage, Message, MessageKind, ProtocolError};

#[test]
fn t19_fixture_valid_service_messages_roundtrip() {
    let mut kinds = Vec::new();
    for fixture in VALID_MESSAGE_FIXTURES {
        let msg = Message::from_json_str(fixture.json)
            .unwrap_or_else(|err| panic!("{}: {err}", fixture.name));
        msg.validate()
            .unwrap_or_else(|err| panic!("{}: {err}", fixture.name));
        let bytes = msg.to_json_bytes().expect("encode");
        let decoded = Message::from_json_bytes(&bytes).expect("decode");
        assert_eq!(decoded, msg, "{}", fixture.name);
        kinds.push(msg.kind);
        if fixture.name == "discover_list" {
            assert_eq!(msg.kind, MessageKind::Discover);
            assert!(msg.service.is_none());
            assert!(!fixture.json.contains("\"service\""));
        }
        if fixture.name == "discover_service" {
            assert_eq!(msg.kind, MessageKind::Discover);
            assert_eq!(msg.service.as_ref().map(|s| s.as_str()), Some("foo"));
        }
        if fixture.json.contains("\"kind\": \"discover\"") {
            assert_eq!(msg.to.as_str(), "WORK_ID", "{}", fixture.name);
        }
    }
    kinds.sort_by_key(|kind| kind.as_str());
    kinds.dedup();
    assert_eq!(kinds.len(), 12, "all service kinds covered");
}

#[test]
fn t19_fixture_invalid_service_messages_rejected() {
    for fixture in INVALID_MESSAGE_FIXTURES {
        let result = Message::from_json_str(fixture.json);
        assert!(result.is_err(), "{} unexpectedly valid", fixture.name);
        if fixture.json.contains("\"kind\": \"discover\"") {
            assert!(
                fixture.json.contains("\"to\": \"WORK_ID\""),
                "{} must address the listener",
                fixture.name
            );
        }
        match fixture.name {
            "unknown_version_v2" => {
                assert_eq!(result, Err(ProtocolError::UnsupportedVersion(2)));
            }
            "ttl_too_large" => {
                assert!(matches!(result, Err(ProtocolError::InvalidTtl { .. })));
            }
            "ttl_zero" => {
                assert!(matches!(result, Err(ProtocolError::InvalidTtl { .. })));
            }
            "reserve_with_port" => {
                assert_eq!(result, Err(ProtocolError::ForbiddenField("port")));
            }
            "reserve_forbidden_attempt" => {
                assert_eq!(result, Err(ProtocolError::ForbiddenField("attempt")));
            }
            "busy_invalid_reason" => {
                assert_eq!(result, Err(ProtocolError::InvalidField("reason")));
            }
            "grant_missing_heartbeat" => {
                assert_eq!(result, Err(ProtocolError::MissingField("heartbeat_ms")));
            }
            "close_missing_session" => {
                assert_eq!(result, Err(ProtocolError::MissingField("session")));
            }
            "ice_empty_candidates" => {
                assert_eq!(result, Err(ProtocolError::InvalidField("candidates")));
            }
            "malformed" => {
                assert!(matches!(result, Err(ProtocolError::MalformedJson(_))));
            }
            _ => {}
        }
    }
}

#[test]
fn t19_fixture_valid_enrollment_roundtrip() {
    for fixture in VALID_ENROLLMENT_FIXTURES {
        let msg = EnrollmentMessage::from_json_str(fixture.json)
            .unwrap_or_else(|err| panic!("{}: {err}", fixture.name));
        msg.validate()
            .unwrap_or_else(|err| panic!("{}: {err}", fixture.name));
        let bytes = msg.to_json_bytes().expect("encode");
        let decoded = EnrollmentMessage::from_json_bytes(&bytes).expect("decode");
        assert_eq!(decoded, msg, "{}", fixture.name);
        assert!(!fixture.json.contains("\"service\""));
    }
}

#[test]
fn t19_fixture_invalid_enrollment_rejected() {
    for fixture in INVALID_ENROLLMENT_FIXTURES {
        let result = EnrollmentMessage::from_json_str(fixture.json);
        assert!(result.is_err(), "{} unexpectedly valid", fixture.name);
        match fixture.name {
            "enrollment_expiry" => {
                assert!(matches!(result, Err(ProtocolError::InvalidTtl { .. })));
            }
            "enrollment_challenge_single_use_false" => {
                assert_eq!(result, Err(ProtocolError::SingleUseRequired));
            }
            "enrollment_challenge_missing_single_use" => {
                assert_eq!(result, Err(ProtocolError::MissingField("single_use")));
            }
            "enrollment_challenge_missing_challenge" => {
                assert_eq!(result, Err(ProtocolError::MissingField("challenge")));
            }
            "enrollment_request_missing_approver" => {
                assert_eq!(result, Err(ProtocolError::MissingField("approver")));
            }
            "enrollment_approval_missing_key" => {
                assert_eq!(result, Err(ProtocolError::MissingField("requester_key")));
            }
            "enrollment_unknown_version" => {
                assert_eq!(result, Err(ProtocolError::UnsupportedVersion(3)));
            }
            "approver_add_missing" => {
                assert_eq!(result, Err(ProtocolError::MissingField("approver")));
            }
            "approver_add_single_use" => {
                assert_eq!(result, Err(ProtocolError::ForbiddenField("single_use")));
            }
            _ => {}
        }
    }
}

// REUSE-IgnoreStart
#[test]
fn t19_fixture_traces_are_spdx_annotated_originals() {
    assert!(VALID_FRAME_TRACE.starts_with(
        "# SPDX-FileCopyrightText: 2026 mxcat contributors\n# SPDX-License-Identifier: MPL-2.0\n"
    ));
    assert!(INVALID_FRAME_TRACE.starts_with(
        "# SPDX-FileCopyrightText: 2026 mxcat contributors\n# SPDX-License-Identifier: MPL-2.0\n"
    ));
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    for dir in [
        "messages/valid",
        "messages/invalid",
        "enrollment/valid",
        "enrollment/invalid",
    ] {
        let entries = fs::read_dir(root.join(dir)).expect("fixture dir");
        let mut seen = 0usize;
        for entry in entries {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            seen += 1;
            let mut license = path.clone().into_os_string();
            license.push(".license");
            let license = fs::read_to_string(license)
                .unwrap_or_else(|_| panic!("missing license sidecar for {}", path.display()));
            assert!(license.contains("SPDX-FileCopyrightText: 2026 mxcat contributors"));
            assert!(license.contains("SPDX-License-Identifier: MPL-2.0"));
        }
        assert!(seen > 0, "{dir} has fixtures");
    }
}
// REUSE-IgnoreEnd
