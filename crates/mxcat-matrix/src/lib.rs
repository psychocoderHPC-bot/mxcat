// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Matrix adapter boundary: login, SDK sync, encryption, verified devices,
//! targeted to-device messages and Matrix TURN discovery.
//!
//! The pinned `matrix-sdk` dependency is isolated in this crate and linked only
//! with the non-default `sdk` feature. Default builds expose the deterministic,
//! transport-neutral policy interfaces (identity login state, privacy filter,
//! signaling envelopes, delegated enrollment and TURN validation) and must not
//! present themselves as a production Matrix implementation.

#![forbid(unsafe_code)]

pub mod adapter;
pub mod event_namespace;
pub mod identity;
pub mod privacy;
pub mod refresh;
#[cfg(feature = "sdk")]
pub mod sdk;
pub mod secure_store;
pub mod signaling;
pub mod turn;
pub mod verification;

/// Whether this build links the production Matrix SDK adapter.
pub const PRODUCTION_MATRIX: bool = cfg!(feature = "sdk");

/// Returns true for exactly 32 lowercase ASCII hex characters (128-bit IDs).
#[must_use]
pub fn is_lowercase_hex_32(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Injected wall clock for deterministic expiry tests.
pub trait Clock: Send + Sync {
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> u64;
}

/// A fixed clock useful for tests and explicit scheduling.
#[derive(Clone, Copy, Debug)]
pub struct FixedClock(u64);

impl FixedClock {
    /// Creates a clock at `now_ms`.
    #[must_use]
    pub fn new(now_ms: u64) -> Self {
        Self(now_ms)
    }

    /// Advances the clock.
    pub fn advance_ms(&mut self, delta_ms: u64) {
        self.0 = self.0.saturating_add(delta_ms);
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

/// Randomness source. Production code uses [`OsRandom`]; tests can inject a
/// deterministic sequence.
pub trait RandomSource: Send {
    /// Fills `out` with random bytes.
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RandomError>;
}

/// Randomness failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomError;

/// OS randomness backed by `getrandom`.
#[derive(Debug, Default)]
pub struct OsRandom;

impl RandomSource for OsRandom {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        getrandom::fill(out).map_err(|_| RandomError)
    }
}

#[cfg(test)]
mod tests {
    use super::PRODUCTION_MATRIX;

    #[test]
    fn feature_gate_reports_production_matrix_truthfully() {
        assert_eq!(PRODUCTION_MATRIX, cfg!(feature = "sdk"));
    }
}
