// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Protocol size, credit, queue and timing limits from the design.
//!
//! Adapters apply library-specific limits in addition to these absolute
//! ceilings. Helpers reject invalid lengths before a caller allocates based on
//! peer-controlled sizes.

use crate::ProtocolError;

/// Control-plane payload ceiling before encryption (16 KiB).
pub const MAX_CONTROL_PAYLOAD_BYTES: usize = 16 * 1024;
/// Strict ceiling for one authorization control frame (1 KiB).
pub const MAX_AUTH_CONTROL_FRAME_BYTES: usize = 1024;
/// Alias for the authorization control frame ceiling.
pub const MAX_AUTH_FRAME_BYTES: usize = MAX_AUTH_CONTROL_FRAME_BYTES;
/// Maximum remaining authorisation deadline carried by `AUTH_CHALLENGE` (60 s).
pub const MAX_TOTP_AUTHORIZATION_TIMEOUT_MS: u64 = 60_000;
/// Number of ASCII digits in a TOTP response code.
pub const TOTP_CODE_DIGITS: usize = 6;
/// Total SDP ceiling after reassembly (64 KiB).
pub const MAX_SDP_BYTES: usize = 64 * 1024;
/// Raw SDP fragment ceiling (12 KiB).
pub const MAX_SDP_FRAGMENT_BYTES: usize = 12 * 1024;
/// Maximum numbered SDP fragments (nine).
///
/// Nine fragments let a valid 64 KiB SDP made entirely of JSON-escaped
/// characters fit within the 16 KiB per-message control payload ceiling.
pub const MAX_SDP_FRAGMENTS: usize = 9;
/// Largest SDP sent inline in one control message.
///
/// Also bounded by [`MAX_CONTROL_PAYLOAD_BYTES`] after JSON encoding. Larger
/// SDP uses [`MAX_SDP_FRAGMENT_BYTES`] fragments.
pub const MAX_INLINE_SDP_BYTES: usize = 12 * 1024;
/// Candidate count cap per peer and ICE generation.
pub const MAX_CANDIDATES_PER_PEER_GENERATION: usize = 64;
/// Largest validated SDP candidate line accepted by the protocol.
pub const MAX_ICE_CANDIDATE_BYTES: usize = 1024;
/// Maximum DTLS fingerprints carried in one RTC message.
pub const MAX_DTLS_FINGERPRINTS: usize = 4;
/// Initial per-direction receive credit advertised by OPEN and OPEN_OK (64 KiB).
pub const INITIAL_RECEIVE_CREDIT_BYTES: u32 = 64 * 1024;
/// Maximum open streams per session.
pub const MAX_STREAMS_PER_SESSION: usize = 32;
/// Maximum queued application bytes per stream and direction (256 KiB).
pub const MAX_QUEUED_BYTES_PER_STREAM_DIRECTION: usize = 256 * 1024;
/// Maximum application queue per session (8 MiB).
pub const MAX_SESSION_APP_QUEUE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum application queue per daemon (64 MiB).
pub const MAX_DAEMON_APP_QUEUE_BYTES: usize = 64 * 1024 * 1024;
/// Absolute maximum DATA frame payload (16 KiB).
pub const MAX_DATA_FRAME_PAYLOAD_BYTES: usize = 16 * 1024;
/// Maximum local IPC frame (64 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;
/// Maximum service-message TTL in milliseconds (30 s).
pub const MAX_TTL_MS: u64 = 30_000;
/// Maximum enrollment-message TTL in milliseconds (120 s).
pub const MAX_ENROLLMENT_TTL_MS: u64 = 120_000;
/// Enrollment control payload ceiling, matching the general control limit.
pub const MAX_ENROLLMENT_PAYLOAD_BYTES: usize = MAX_CONTROL_PAYLOAD_BYTES;
/// Maximum tolerated wall-clock skew in milliseconds (10 s).
pub const MAX_CLOCK_SKEW_MS: u64 = 10_000;
/// Retention allowance beyond `MAX_ENROLLMENT_TTL_MS + MAX_CLOCK_SKEW_MS`
/// (10 s), supplying the second clock-skew term for messages accepted early.
pub const DEDUP_MARGIN_MS: u64 = 10_000;
/// Minimum authenticated-message deduplication window.
///
/// Enrollment messages remain valid through `sent_ms + ttl_ms + skew`. A
/// message received at the earliest allowed clock skew (`sent_ms = now + skew`)
/// therefore stays valid through `now + ttl_ms + 2 * skew`, which is 140 seconds
/// at the maximum enrollment TTL. Retain entries inclusively through that
/// boundary: 120 s + 10 s + 10 s = 140 seconds.
pub const DEDUP_WINDOW_MS: u64 = MAX_ENROLLMENT_TTL_MS + MAX_CLOCK_SKEW_MS + DEDUP_MARGIN_MS;
const _: () = assert!(DEDUP_MARGIN_MS >= MAX_CLOCK_SKEW_MS);
const _: () = assert!(DEDUP_WINDOW_MS >= MAX_ENROLLMENT_TTL_MS + 2 * MAX_CLOCK_SKEW_MS);
/// Default handshake reservation deadline in milliseconds (30 s).
pub const DEFAULT_HANDSHAKE_LIMIT_MS: u64 = 30_000;
/// Default heartbeat interval in milliseconds (20 s).
pub const DEFAULT_HEARTBEAT_MS: u64 = 20_000;
/// Default lease timeout in milliseconds (120 s).
pub const DEFAULT_LEASE_TIMEOUT_MS: u64 = 120_000;
/// Maximum accepted grant handshake deadline (5 minutes).
pub const MAX_HANDSHAKE_LIMIT_MS: u64 = 300_000;
/// Maximum accepted grant heartbeat interval (2 minutes).
pub const MAX_HEARTBEAT_MS: u64 = 120_000;
/// Maximum accepted grant lease timeout (1 hour).
pub const MAX_LEASE_TIMEOUT_MS: u64 = 3_600_000;
/// Minimum lease timeout expressed in heartbeat intervals.
pub const MIN_LEASE_HEARTBEAT_INTERVALS: u64 = 3;
/// Maximum optional busy/reject retry delay (matching default wait budget).
pub const MAX_RETRY_AFTER_MS: u64 = 150_000;
/// Maximum pending enrollment requests per listener (application cap).
pub const MAX_PENDING_ENROLLMENTS: usize = 16;
/// Maximum opaque Matrix device ID bytes.
pub const MAX_DEVICE_ID_BYTES: usize = 255;
/// Maximum service name length.
pub const MAX_SERVICE_NAME_LEN: usize = 63;

/// Validate a control payload before encryption.
pub fn validate_control_payload_len(len: usize) -> Result<(), ProtocolError> {
    validate_len("control payload", len, MAX_CONTROL_PAYLOAD_BYTES)
}

/// Validate an enrollment control payload before encryption.
pub fn validate_enrollment_payload_len(len: usize) -> Result<(), ProtocolError> {
    validate_len("enrollment payload", len, MAX_ENROLLMENT_PAYLOAD_BYTES)
}

/// Validate an authorization control frame before parsing or allocation.
pub fn validate_auth_control_len(len: usize) -> Result<(), ProtocolError> {
    if len == 0 {
        return Err(ProtocolError::MalformedJson("empty auth message".into()));
    }
    validate_len(
        "authorization control frame",
        len,
        MAX_AUTH_CONTROL_FRAME_BYTES,
    )
}

/// Validate total SDP size before reassembly allocation.
pub fn validate_sdp_len(len: usize) -> Result<(), ProtocolError> {
    validate_len("SDP", len, MAX_SDP_BYTES)
}

/// Validate one raw SDP fragment size before allocation.
pub fn validate_sdp_fragment_len(len: usize) -> Result<(), ProtocolError> {
    if len == 0 {
        return Err(ProtocolError::InvalidSdpFragment("empty"));
    }
    validate_len("SDP fragment", len, MAX_SDP_FRAGMENT_BYTES)
}

/// Validate a fragment count before allocating a reassembly slot table.
pub fn validate_sdp_fragment_count(count: usize) -> Result<(), ProtocolError> {
    if count == 0 {
        return Err(ProtocolError::InvalidSdpFragment("zero_part_count"));
    }
    if count > MAX_SDP_FRAGMENTS {
        return Err(ProtocolError::InvalidSdpFragment("too_many_parts"));
    }
    Ok(())
}

/// Validate candidate count for one peer and generation.
pub fn validate_candidate_count(count: usize) -> Result<(), ProtocolError> {
    if count > MAX_CANDIDATES_PER_PEER_GENERATION {
        return Err(ProtocolError::CandidateLimitExceeded);
    }
    Ok(())
}

/// Validate an open-stream count against the per-session limit.
pub fn validate_stream_count(count: usize) -> Result<(), ProtocolError> {
    if count > MAX_STREAMS_PER_SESSION {
        return Err(oversized("stream count", count, MAX_STREAMS_PER_SESSION));
    }
    Ok(())
}

/// Validate queued bytes for one stream direction.
pub fn validate_stream_queue_bytes(bytes: usize) -> Result<(), ProtocolError> {
    validate_len(
        "stream direction queue",
        bytes,
        MAX_QUEUED_BYTES_PER_STREAM_DIRECTION,
    )
}

/// Validate queued bytes for one session.
pub fn validate_session_queue_bytes(bytes: usize) -> Result<(), ProtocolError> {
    validate_len(
        "session application queue",
        bytes,
        MAX_SESSION_APP_QUEUE_BYTES,
    )
}

/// Validate queued bytes for the daemon.
pub fn validate_daemon_queue_bytes(bytes: usize) -> Result<(), ProtocolError> {
    validate_len(
        "daemon application queue",
        bytes,
        MAX_DAEMON_APP_QUEUE_BYTES,
    )
}

/// Validate a DATA payload length against a negotiated per-frame ceiling.
pub fn validate_data_payload_len(len: usize, negotiated_max: usize) -> Result<(), ProtocolError> {
    if negotiated_max == 0 || negotiated_max > MAX_DATA_FRAME_PAYLOAD_BYTES {
        return Err(ProtocolError::InvalidNegotiatedLimit(negotiated_max));
    }
    let effective = negotiated_max.min(MAX_DATA_FRAME_PAYLOAD_BYTES);
    if len > effective {
        return Err(ProtocolError::DataExceedsLimit {
            len,
            max: effective,
        });
    }
    Ok(())
}

/// Validate an IPC frame length before parsing or allocation.
pub fn validate_ipc_frame_len(len: usize) -> Result<(), ProtocolError> {
    validate_len("IPC frame", len, MAX_IPC_FRAME_BYTES)
}

/// Whether a lease timeout covers at least three heartbeat intervals.
///
/// Overflowing heartbeat multiplication fails closed as `false`.
pub fn lease_timeout_covers_heartbeats(heartbeat_ms: u64, lease_timeout_ms: u64) -> bool {
    heartbeat_ms
        .checked_mul(MIN_LEASE_HEARTBEAT_INTERVALS)
        .is_some_and(|minimum| lease_timeout_ms >= minimum)
}

/// Validate a service-message TTL.
pub fn validate_ttl_ms(ttl_ms: u64) -> Result<(), ProtocolError> {
    validate_ttl(ttl_ms, MAX_TTL_MS)
}

/// Validate an enrollment-message TTL.
pub fn validate_enrollment_ttl_ms(ttl_ms: u64) -> Result<(), ProtocolError> {
    validate_ttl(ttl_ms, MAX_ENROLLMENT_TTL_MS)
}

fn validate_ttl(ttl_ms: u64, max_ms: u64) -> Result<(), ProtocolError> {
    if ttl_ms == 0 || ttl_ms > max_ms {
        return Err(ProtocolError::InvalidTtl { ttl_ms, max_ms });
    }
    Ok(())
}

fn validate_len(what: &'static str, len: usize, limit: usize) -> Result<(), ProtocolError> {
    if len > limit {
        Err(oversized(what, len, limit))
    } else {
        Ok(())
    }
}

fn oversized(what: &'static str, size: usize, limit: usize) -> ProtocolError {
    ProtocolError::Oversized { what, size, limit }
}
