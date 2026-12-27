// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! WebRTC transport adapter boundary: ICE/STUN/TURN policy, DTLS/SCTP
//! data channels, signaling events and selected-path statistics.
//!
//! The crate is self-contained: it imports no protocol or core types. The
//! pinned `webrtc` dependency is linked only with the non-default
//! `webrtc-backend` feature. Default builds compile the policy, limit and
//! statistics layers without the WebRTC stack.

#![forbid(unsafe_code)]

pub mod adapter;
pub mod channels;
pub mod network;
pub mod stats;

/// Whether this build links the production WebRTC backend.
pub const PRODUCTION_WEBRTC: bool = cfg!(feature = "webrtc-backend");

#[cfg(feature = "webrtc-backend")]
pub use adapter::RtcSession;
pub use adapter::{
    AdapterConfig, CandidateInit, CandidateOutcome, DtlsFingerprint, FingerprintState, Generation,
    LocalCandidateEvent, LocalDescriptionSignal, MAX_FINGERPRINT_VERIFY_TIMEOUT, RemoteCandidate,
    RemoteDescription, RtcConnectionState, RtcError, SIGNAL_VERSION, SdpType, SessionRole,
    SignalingEvent,
};
#[cfg(feature = "webrtc-backend")]
pub use channels::Channel;
pub use channels::{
    CONTROL_LABEL, ChannelConfig, ChannelError, ChannelKind, ConfigError, CreditConfig,
    DEFAULT_MAX_FRAME_BYTES, MAX_STREAM_ID, STREAM_LABEL_PREFIX, SessionLimits, control_label,
    parse_channel_label, stream_label,
};
pub use network::{
    CallbackTurnProvider, DEFAULT_STUN_URI, IceHost, IceServerSpec, IpFamily, IpSubnet,
    LOCAL_POLICY_UNSUPPORTED, LOCAL_POLICY_VIOLATION, LocalPolicyViolation, LocalRtcPolicy,
    NetworkDisclosure, NetworkPolicy, PolicyError, ResolvedIceServers, StunOption, StunServer,
    TurnCredentialProvider, TurnCredentials, TurnMode, TurnProviderError, ValidatedTurnCredentials,
};
pub use stats::{
    CandidateKind, CandidatePairSnapshot, CandidateSnapshot, NO_ICE_PATH, PairState, PathKind,
    PathSnapshot, PathStats, RelayOnlyViolation, RelayProtocol, SelectedPairSnapshot,
};
#[cfg(feature = "webrtc-backend")]
pub use stats::{
    path_snapshot_from_report, path_stats_from_report, path_stats_from_report_with_selected,
    remote_certificate_fingerprint,
};

#[cfg(test)]
mod tests {
    use super::PRODUCTION_WEBRTC;

    #[test]
    fn feature_gate_reports_production_webrtc_truthfully() {
        assert_eq!(PRODUCTION_WEBRTC, cfg!(feature = "webrtc-backend"));
    }
}
