// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Original synthetic protocol fixtures compiled into the crate.
//!
//! JSON traces are SPDX annotated with companion `.license` files; frame
//! traces carry SPDX headers. Tests exercise both valid and invalid corpora.

use std::fmt;

/// One compiled-in JSON fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonFixture {
    /// Stable fixture name (file stem).
    pub name: &'static str,
    /// JSON source text.
    pub json: &'static str,
}

macro_rules! json_fixtures {
    ($(($name:literal, $path:literal)),* $(,)?) => {
        &[
            $(
                JsonFixture {
                    name: $name,
                    json: include_str!(concat!("../fixtures/", $path)),
                },
            )*
        ]
    };
}

/// Valid service-message JSON fixtures.
pub const VALID_MESSAGE_FIXTURES: &[JsonFixture] = json_fixtures![
    ("discover_list", "messages/valid/discover_list.json"),
    ("discover_service", "messages/valid/discover_service.json"),
    ("offer", "messages/valid/offer.json"),
    ("reserve", "messages/valid/reserve.json"),
    ("busy", "messages/valid/busy.json"),
    ("reject", "messages/valid/reject.json"),
    ("grant", "messages/valid/grant.json"),
    ("rtc_offer_inline", "messages/valid/rtc_offer_inline.json"),
    (
        "rtc_answer_fragment",
        "messages/valid/rtc_answer_fragment.json"
    ),
    ("ice", "messages/valid/ice.json"),
    ("ice_done", "messages/valid/ice_done.json"),
    ("cancel", "messages/valid/cancel.json"),
    ("close", "messages/valid/close.json"),
];

/// Invalid service-message JSON fixtures.
pub const INVALID_MESSAGE_FIXTURES: &[JsonFixture] = json_fixtures![
    (
        "unknown_version_v2",
        "messages/invalid/unknown_version_v2.json"
    ),
    ("ttl_too_large", "messages/invalid/ttl_too_large.json"),
    ("ttl_zero", "messages/invalid/ttl_zero.json"),
    (
        "offer_missing_service",
        "messages/invalid/offer_missing_service.json"
    ),
    (
        "offer_missing_port",
        "messages/invalid/offer_missing_port.json"
    ),
    ("offer_port_zero", "messages/invalid/offer_port_zero.json"),
    (
        "offer_port_too_large",
        "messages/invalid/offer_port_too_large.json"
    ),
    (
        "reserve_with_port",
        "messages/invalid/reserve_with_port.json"
    ),
    (
        "reserve_with_host",
        "messages/invalid/reserve_with_host.json"
    ),
    (
        "reserve_forbidden_attempt",
        "messages/invalid/reserve_forbidden_attempt.json"
    ),
    (
        "busy_invalid_reason",
        "messages/invalid/busy_invalid_reason.json"
    ),
    (
        "busy_with_address",
        "messages/invalid/busy_with_address.json"
    ),
    ("grant_totp", "messages/invalid/grant_totp.json"),
    (
        "grant_unknown_method",
        "messages/invalid/grant_unknown_method.json"
    ),
    (
        "grant_missing_heartbeat",
        "messages/invalid/grant_missing_heartbeat.json"
    ),
    (
        "service_reserved_2fa",
        "messages/invalid/service_reserved_2fa.json"
    ),
    ("service_space", "messages/invalid/service_space.json"),
    (
        "rtc_missing_fingerprints",
        "messages/invalid/rtc_missing_fingerprints.json"
    ),
    (
        "rtc_digest_uppercase",
        "messages/invalid/rtc_digest_uppercase.json"
    ),
    (
        "rtc_fragment_too_many_parts",
        "messages/invalid/rtc_fragment_too_many_parts.json"
    ),
    (
        "close_missing_session",
        "messages/invalid/close_missing_session.json"
    ),
    (
        "ice_empty_candidates",
        "messages/invalid/ice_empty_candidates.json"
    ),
    ("unknown_kind", "messages/invalid/unknown_kind.json"),
    ("id_uppercase", "messages/invalid/id_uppercase.json"),
    ("id_short", "messages/invalid/id_short.json"),
    ("wrong_type_ttl", "messages/invalid/wrong_type_ttl.json"),
    ("malformed", "messages/invalid/malformed.json"),
];

/// Valid enrollment JSON fixtures.
pub const VALID_ENROLLMENT_FIXTURES: &[JsonFixture] = json_fixtures![
    (
        "enrollment_request",
        "enrollment/valid/enrollment_request.json"
    ),
    (
        "enrollment_challenge",
        "enrollment/valid/enrollment_challenge.json"
    ),
    (
        "enrollment_approval",
        "enrollment/valid/enrollment_approval.json"
    ),
    (
        "enrollment_denial",
        "enrollment/valid/enrollment_denial.json"
    ),
    (
        "enrollment_confirmed",
        "enrollment/valid/enrollment_confirmed.json"
    ),
    ("approver_add", "enrollment/valid/approver_add.json"),
    ("approver_remove", "enrollment/valid/approver_remove.json"),
];

/// Invalid enrollment JSON fixtures.
pub const INVALID_ENROLLMENT_FIXTURES: &[JsonFixture] = json_fixtures![
    (
        "enrollment_expiry",
        "enrollment/invalid/enrollment_expiry.json"
    ),
    (
        "enrollment_challenge_missing_challenge",
        "enrollment/invalid/enrollment_challenge_missing_challenge.json"
    ),
    (
        "enrollment_challenge_short_challenge",
        "enrollment/invalid/enrollment_challenge_short_challenge.json"
    ),
    (
        "enrollment_challenge_single_use_false",
        "enrollment/invalid/enrollment_challenge_single_use_false.json"
    ),
    (
        "enrollment_challenge_missing_single_use",
        "enrollment/invalid/enrollment_challenge_missing_single_use.json"
    ),
    (
        "enrollment_with_service",
        "enrollment/invalid/enrollment_with_service.json"
    ),
    (
        "enrollment_request_missing_approver",
        "enrollment/invalid/enrollment_request_missing_approver.json"
    ),
    (
        "enrollment_approval_missing_key",
        "enrollment/invalid/enrollment_approval_missing_key.json"
    ),
    (
        "enrollment_unknown_version",
        "enrollment/invalid/enrollment_unknown_version.json"
    ),
    (
        "approver_add_missing",
        "enrollment/invalid/approver_add_missing.json"
    ),
    (
        "approver_add_single_use",
        "enrollment/invalid/approver_add_single_use.json"
    ),
    (
        "enrollment_wildcard_recipient",
        "enrollment/invalid/enrollment_wildcard_recipient.json"
    ),
];

/// Valid frame trace text (`name hex-bytes` lines, `-` for empty).
pub const VALID_FRAME_TRACE: &str = include_str!("../fixtures/frames/valid.trace");
/// Invalid frame trace text.
pub const INVALID_FRAME_TRACE: &str = include_str!("../fixtures/frames/invalid.trace");

/// Parsed frame-trace row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameTraceEntry {
    /// Row name.
    pub name: String,
    /// Raw frame bytes.
    pub bytes: Vec<u8>,
}

/// Frame-trace parse error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameTraceError {
    /// One-based line number.
    pub line: usize,
    /// Stable description.
    pub message: &'static str,
}

impl fmt::Display for FrameTraceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for FrameTraceError {}

/// Parse a synthetic frame trace. Blank lines and `#` comments are ignored.
pub fn parse_frame_trace(text: &str) -> Result<Vec<FrameTraceEntry>, FrameTraceError> {
    let mut entries = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let name = parts.next().ok_or(FrameTraceError {
            line: line_no,
            message: "missing name",
        })?;
        let hex_token = parts.next().ok_or(FrameTraceError {
            line: line_no,
            message: "missing hex bytes",
        })?;
        if parts.next().is_some() {
            return Err(FrameTraceError {
                line: line_no,
                message: "unexpected extra tokens",
            });
        }
        let bytes = if hex_token == "-" {
            Vec::new()
        } else {
            if !hex_token.len().is_multiple_of(2) {
                return Err(FrameTraceError {
                    line: line_no,
                    message: "odd hex length",
                });
            }
            hex::decode(hex_token).map_err(|_| FrameTraceError {
                line: line_no,
                message: "invalid hex bytes",
            })?
        };
        entries.push(FrameTraceEntry {
            name: name.to_owned(),
            bytes,
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_fixture_traces_parse() {
        let valid = parse_frame_trace(VALID_FRAME_TRACE).expect("valid trace parses");
        assert!(!valid.is_empty());
        let invalid = parse_frame_trace(INVALID_FRAME_TRACE).expect("invalid trace parses");
        assert!(!invalid.is_empty());
    }
}
