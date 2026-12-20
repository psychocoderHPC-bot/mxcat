// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Versioned mxcat protocol types, wire codec, validation and fixtures.
//!
//! This crate has no network dependencies. Every wire type exposes serde
//! `Serialize`/`Deserialize` plus an explicit `validate()` method; decoding
//! helpers call `validate()` and enforce bounded sizes before allocating.
//! Constraints are never left to serde alone.

#![forbid(unsafe_code)]

pub mod auth;
pub mod codec;
pub mod fixtures;
pub mod limits;
pub mod local;
pub mod messages;
pub mod sdp;
mod strict_json;

pub use auth::{AuthMessage, AuthMessageKind, TotpCode};
pub use codec::{
    CloseCode, CreditWindow, Frame, FrameOpcode, NegotiatedLimits, validate_data_credit,
    validate_window_update,
};
pub use limits::*;
pub use local::{
    LocalAuthorizationMethod as LocalWireAuthorizationMethod, LocalMessage,
    MAX_PENDING_SIGNAL_HANDSHAKES, MAX_SIGNAL_FRAME_BYTES, SIGNAL_ALPN, SIGNAL_ALPN_BYTES,
    SIGNAL_FRAME_LENGTH_BYTES, SignalFrameDecoder, decode_signal_frame, decode_signal_length,
    encode_signal_frame,
};
pub use messages::{
    AttemptId, AuthorizationMethod, Availability, ChallengeId, ConfirmationPhrase, DeviceId,
    DurationMs, EnrollmentKind, EnrollmentMessage, IceBatchState, IceCandidate, IceGeneration,
    InstanceId, Message, MessageId, MessageKind, PeerKey, PeerRole, Port,
    RESERVED_TOTP_IDENTIFIERS, RefusalReason, RequestId, ServiceMode, ServiceName, SessionId,
    TimestampMs, TransferId, is_reserved_totp_identifier, validate_not_reserved_totp_identifier,
};
pub use sdp::{
    DtlsFingerprint, FingerprintAlgorithm, FingerprintHash, SdpFragment, SdpReassembler, SdpText,
    Sha256Digest, decode_sdp_fragments, encode_sdp_fragments, fragment_sdp, reassemble_sdp,
};
pub use strict_json::reject_duplicate_json_keys;

/// Wire protocol version implemented by this workspace.
pub const PROTOCOL_VERSION: u16 = 1;

/// Protocol validation and codec error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtocolError {
    /// The message declared a major version other than [`PROTOCOL_VERSION`].
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    /// JSON parsing failed (syntax, type, unknown field or primitive invariant).
    #[error("malformed JSON: {0}")]
    MalformedJson(String),
    /// Serialization of a validated value failed or produced invalid UTF-8.
    #[error("encoding failed")]
    EncodingFailed,
    /// A bounded field or payload exceeded its protocol limit.
    #[error("oversized {what}: {size} bytes exceeds limit {limit} bytes")]
    Oversized {
        /// Name of the bounded object.
        what: &'static str,
        /// Observed size.
        size: usize,
        /// Configured maximum.
        limit: usize,
    },
    /// Service name failed its grammar or the reserved-TOTP check.
    #[error("invalid service name")]
    InvalidServiceName,
    /// A reserved TOTP identifier was supplied before TOTP is implemented.
    #[error("reserved TOTP identifier is unsupported: {0}")]
    ReservedTotp(String),
    /// Opaque Matrix device ID failed its safe-character rules.
    #[error("invalid device id: {0}")]
    InvalidDeviceId(&'static str),
    /// A 128-bit lowercase-hex identifier failed validation.
    #[error("invalid {kind} id: {reason}")]
    InvalidId {
        /// Identifier kind, for example `message_id`.
        kind: &'static str,
        /// Stable reason code.
        reason: &'static str,
    },
    /// Port was zero.
    #[error("invalid port")]
    InvalidPort,
    /// A typed field failed validation.
    #[error("invalid field: {0}")]
    InvalidField(&'static str),
    /// A field required by the message kind is absent.
    #[error("missing required field: {0}")]
    MissingField(&'static str),
    /// A field forbidden for the message kind is present.
    #[error("forbidden field for this message kind: {0}")]
    ForbiddenField(&'static str),
    /// Two fields that must agree do not agree.
    #[error("field mismatch: {0}")]
    FieldMismatch(&'static str),
    /// Authorization method is unknown or not implemented.
    #[error("unsupported authorization method: {0}")]
    UnsupportedAuthorizationMethod(String),
    /// TTL is outside the allowed window.
    #[error("invalid TTL {ttl_ms} ms (maximum {max_ms} ms)")]
    InvalidTtl {
        /// Supplied TTL.
        ttl_ms: u64,
        /// Maximum for this message family.
        max_ms: u64,
    },
    /// The event is older than its TTL plus the permitted skew.
    #[error("message expired")]
    Expired,
    /// Sender timestamp is too far in the future relative to the injected clock.
    #[error("clock skew exceeds {0} ms")]
    ClockSkew(u64),
    /// The sender role is not allowed to send this message kind.
    #[error("wrong role for message kind")]
    WrongRole,
    /// Cumulative candidate budget for a peer and generation is exhausted.
    #[error("candidate limit exceeded")]
    CandidateLimitExceeded,
    /// ICE generation does not match the active generation for the pair.
    #[error("ICE generation mismatch")]
    IceGenerationMismatch,
    /// ICE gathering already reached `ice_done` for this pair.
    #[error("ICE already done")]
    IceAlreadyDone,
    /// Inline or reassembled SDP text failed validation.
    #[error("invalid SDP: {0}")]
    InvalidSdp(&'static str),
    /// SDP fragment metadata or payload failed validation.
    #[error("invalid SDP fragment: {0}")]
    InvalidSdpFragment(&'static str),
    /// SHA-256 digest is not 64 lowercase hex characters.
    #[error("invalid SHA-256 digest")]
    InvalidDigest,
    /// DTLS fingerprint is malformed or has the wrong length for its algorithm.
    #[error("invalid DTLS fingerprint")]
    InvalidFingerprint,
    /// Reassembled SDP does not match its advertised digest.
    #[error("SDP digest mismatch")]
    SdpDigestMismatch,
    /// A second transfer ID appeared while another transfer was incomplete.
    #[error("conflicting SDP transfer")]
    SdpConflictingTransfer,
    /// Duplicate part index carried different bytes or metadata.
    #[error("conflicting SDP fragment duplicate")]
    SdpConflictingDuplicate,
    /// Reassembly finished without all declared parts.
    #[error("missing SDP fragment")]
    SdpMissingPart,
    /// A completed session already produced its SDP.
    #[error("SDP reassembly already completed for this session")]
    SdpAlreadyAssembled,
    /// Reassembly deadline has passed.
    #[error("SDP reassembly deadline exceeded")]
    SdpDeadlineExceeded,
    /// Empty WebRTC DataChannel message.
    #[error("empty frame")]
    EmptyFrame,
    /// Unknown binary frame opcode.
    #[error("unknown frame opcode {0}")]
    UnknownOpcode(u8),
    /// Frame length does not match the opcode.
    #[error("malformed frame length")]
    InvalidFrameLength,
    /// DATA frame carried zero payload bytes.
    #[error("empty DATA payload")]
    EmptyData,
    /// OPEN or OPEN_OK advertised zero receive credit.
    #[error("zero credit is invalid")]
    ZeroCredit,
    /// WINDOW_UPDATE carried a zero increment.
    #[error("zero window increment is invalid")]
    ZeroWindowUpdate,
    /// OPEN_ERR or RESET carried an unknown close code.
    #[error("unknown close code {0}")]
    UnknownCloseCode(u16),
    /// DATA payload exceeds the negotiated or absolute limit.
    #[error("DATA payload of {len} bytes exceeds limit {max} bytes")]
    DataExceedsLimit {
        /// Payload length.
        len: usize,
        /// Effective limit.
        max: usize,
    },
    /// DATA payload exceeds remaining receive credit.
    #[error("DATA exceeds remaining receive credit")]
    InsufficientCredit,
    /// Adding a window update would overflow `u32` credit.
    #[error("credit overflow")]
    CreditOverflow,
    /// Negotiated per-frame payload limit is zero or above the absolute limit.
    #[error("invalid negotiated limit: {0}")]
    InvalidNegotiatedLimit(usize),
    /// Enrollment message must carry `single_use: true`.
    #[error("invalid enrollment single-use marker")]
    SingleUseRequired,
    /// Peer key binding is not a safe bounded opaque token.
    #[error("invalid peer key")]
    InvalidPeerKey,
    /// Confirmation phrase failed its bounded display-text rules.
    #[error("invalid confirmation phrase")]
    InvalidConfirmationPhrase,
    /// Message kind is not valid for the called operation.
    #[error("wrong message kind")]
    WrongMessageKind,
    /// Signaling stream frame ended before its declared length.
    #[error("incomplete signaling frame")]
    IncompleteSignalFrame,
    /// Signaling stream frame or length prefix is malformed.
    #[error("invalid signaling frame: {0}")]
    InvalidSignalFrame(&'static str),
}

#[cfg(test)]
mod tests {
    use super::PROTOCOL_VERSION;

    #[test]
    fn protocol_version_is_v1() {
        assert_eq!(PROTOCOL_VERSION, 1);
    }
}
