// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

use mxcat_protocol::{
    INITIAL_RECEIVE_CREDIT_BYTES, MAX_CANDIDATES_PER_PEER_GENERATION, MAX_CONTROL_PAYLOAD_BYTES,
    MAX_DAEMON_APP_QUEUE_BYTES, MAX_DATA_FRAME_PAYLOAD_BYTES, MAX_IPC_FRAME_BYTES,
    MAX_QUEUED_BYTES_PER_STREAM_DIRECTION, MAX_SDP_BYTES, MAX_SDP_FRAGMENT_BYTES,
    MAX_SDP_FRAGMENTS, MAX_SESSION_APP_QUEUE_BYTES, MAX_STREAMS_PER_SESSION, MAX_TTL_MS,
    ProtocolError, lease_timeout_covers_heartbeats, validate_candidate_count,
    validate_control_payload_len, validate_daemon_queue_bytes, validate_data_payload_len,
    validate_enrollment_payload_len, validate_enrollment_ttl_ms, validate_ipc_frame_len,
    validate_sdp_fragment_count, validate_sdp_fragment_len, validate_sdp_len,
    validate_session_queue_bytes, validate_stream_count, validate_stream_queue_bytes,
    validate_ttl_ms,
};

#[test]
fn t19_limit_constants_match_design() {
    assert_eq!(MAX_CONTROL_PAYLOAD_BYTES, 16 * 1024);
    assert_eq!(MAX_SDP_BYTES, 64 * 1024);
    assert_eq!(MAX_SDP_FRAGMENT_BYTES, 12 * 1024);
    assert_eq!(MAX_SDP_FRAGMENTS, 9);
    assert_eq!(MAX_CANDIDATES_PER_PEER_GENERATION, 64);
    assert_eq!(INITIAL_RECEIVE_CREDIT_BYTES, 64 * 1024);
    assert_eq!(MAX_STREAMS_PER_SESSION, 32);
    assert_eq!(MAX_QUEUED_BYTES_PER_STREAM_DIRECTION, 256 * 1024);
    assert_eq!(MAX_SESSION_APP_QUEUE_BYTES, 8 * 1024 * 1024);
    assert_eq!(MAX_DAEMON_APP_QUEUE_BYTES, 64 * 1024 * 1024);
    assert_eq!(MAX_DATA_FRAME_PAYLOAD_BYTES, 16 * 1024);
    assert_eq!(MAX_IPC_FRAME_BYTES, 64 * 1024);
    assert_eq!(MAX_TTL_MS, 30_000);
}

#[test]
fn t19_limit_validation_helpers_enforce_boundaries() {
    assert!(validate_control_payload_len(MAX_CONTROL_PAYLOAD_BYTES).is_ok());
    assert!(validate_control_payload_len(MAX_CONTROL_PAYLOAD_BYTES + 1).is_err());
    assert!(validate_enrollment_payload_len(MAX_CONTROL_PAYLOAD_BYTES).is_ok());
    assert!(validate_enrollment_payload_len(MAX_CONTROL_PAYLOAD_BYTES + 1).is_err());

    assert!(validate_sdp_len(MAX_SDP_BYTES).is_ok());
    assert!(validate_sdp_len(MAX_SDP_BYTES + 1).is_err());
    assert!(validate_sdp_fragment_len(1).is_ok());
    assert!(validate_sdp_fragment_len(MAX_SDP_FRAGMENT_BYTES).is_ok());
    assert!(validate_sdp_fragment_len(0).is_err());
    assert!(validate_sdp_fragment_len(MAX_SDP_FRAGMENT_BYTES + 1).is_err());
    assert!(matches!(
        validate_sdp_fragment_count(0),
        Err(ProtocolError::InvalidSdpFragment("zero_part_count"))
    ));
    assert!(validate_sdp_fragment_count(MAX_SDP_FRAGMENTS).is_ok());
    assert!(matches!(
        validate_sdp_fragment_count(MAX_SDP_FRAGMENTS + 1),
        Err(ProtocolError::InvalidSdpFragment("too_many_parts"))
    ));
    assert!(lease_timeout_covers_heartbeats(20_000, 60_000));
    assert!(!lease_timeout_covers_heartbeats(20_000, 59_999));
    assert!(!lease_timeout_covers_heartbeats(u64::MAX, u64::MAX));

    assert!(validate_candidate_count(MAX_CANDIDATES_PER_PEER_GENERATION).is_ok());
    assert_eq!(
        validate_candidate_count(MAX_CANDIDATES_PER_PEER_GENERATION + 1),
        Err(ProtocolError::CandidateLimitExceeded)
    );
    assert!(validate_stream_count(MAX_STREAMS_PER_SESSION).is_ok());
    assert!(validate_stream_count(MAX_STREAMS_PER_SESSION + 1).is_err());
    assert!(validate_stream_queue_bytes(MAX_QUEUED_BYTES_PER_STREAM_DIRECTION).is_ok());
    assert!(validate_stream_queue_bytes(MAX_QUEUED_BYTES_PER_STREAM_DIRECTION + 1).is_err());
    assert!(validate_session_queue_bytes(MAX_SESSION_APP_QUEUE_BYTES).is_ok());
    assert!(validate_session_queue_bytes(MAX_SESSION_APP_QUEUE_BYTES + 1).is_err());
    assert!(validate_daemon_queue_bytes(MAX_DAEMON_APP_QUEUE_BYTES).is_ok());
    assert!(validate_daemon_queue_bytes(MAX_DAEMON_APP_QUEUE_BYTES + 1).is_err());

    assert!(validate_data_payload_len(1, MAX_DATA_FRAME_PAYLOAD_BYTES).is_ok());
    assert!(
        validate_data_payload_len(MAX_DATA_FRAME_PAYLOAD_BYTES, MAX_DATA_FRAME_PAYLOAD_BYTES)
            .is_ok()
    );
    assert!(
        validate_data_payload_len(
            MAX_DATA_FRAME_PAYLOAD_BYTES + 1,
            MAX_DATA_FRAME_PAYLOAD_BYTES
        )
        .is_err()
    );
    assert_eq!(
        validate_data_payload_len(1, 0),
        Err(ProtocolError::InvalidNegotiatedLimit(0))
    );
    assert_eq!(
        validate_data_payload_len(1, MAX_DATA_FRAME_PAYLOAD_BYTES + 1),
        Err(ProtocolError::InvalidNegotiatedLimit(
            MAX_DATA_FRAME_PAYLOAD_BYTES + 1
        ))
    );
    assert!(validate_ipc_frame_len(MAX_IPC_FRAME_BYTES).is_ok());
    assert!(validate_ipc_frame_len(MAX_IPC_FRAME_BYTES + 1).is_err());

    assert!(validate_ttl_ms(1).is_ok());
    assert!(validate_ttl_ms(MAX_TTL_MS).is_ok());
    assert!(validate_ttl_ms(0).is_err());
    assert!(validate_ttl_ms(MAX_TTL_MS + 1).is_err());
    assert!(validate_enrollment_ttl_ms(120_000).is_ok());
    assert!(validate_enrollment_ttl_ms(120_001).is_err());
}
