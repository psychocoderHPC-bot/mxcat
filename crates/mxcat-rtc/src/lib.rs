// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! WebRTC transport adapter boundary: ICE, STUN, optional TURN, DTLS/SCTP,
//! control and stream channels and path statistics.
//!
//! The pinned `webrtc` dependency is isolated in this crate and linked only with
//! the non-default `webrtc-backend` feature. Default builds do not claim a
//! production WebRTC backend.

#![forbid(unsafe_code)]

/// Whether this build links the production WebRTC backend.
pub const PRODUCTION_WEBRTC: bool = cfg!(feature = "webrtc-backend");

#[cfg(test)]
mod tests {
    use super::PRODUCTION_WEBRTC;

    #[test]
    fn feature_gate_reports_production_webrtc_truthfully() {
        assert_eq!(PRODUCTION_WEBRTC, cfg!(feature = "webrtc-backend"));
    }
}
