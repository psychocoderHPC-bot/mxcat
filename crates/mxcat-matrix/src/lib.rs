// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Matrix adapter boundary: login, SDK sync, encryption, verified devices,
//! targeted to-device messages and Matrix TURN discovery.
//!
//! The pinned `matrix-sdk` dependency is isolated in this crate and linked only
//! with the non-default `sdk` feature. Default builds expose only the fake
//! adapter surface and must not present themselves as a production Matrix
//! implementation.

#![forbid(unsafe_code)]

/// Whether this build links the production Matrix SDK adapter.
pub const PRODUCTION_MATRIX: bool = cfg!(feature = "sdk");

#[cfg(test)]
mod tests {
    use super::PRODUCTION_MATRIX;

    #[test]
    fn feature_gate_reports_production_matrix_truthfully() {
        assert_eq!(PRODUCTION_MATRIX, cfg!(feature = "sdk"));
    }
}
