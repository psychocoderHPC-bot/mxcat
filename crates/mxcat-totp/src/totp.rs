// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Fixed-profile RFC 6238 TOTP primitives.
//!
//! The profile is HMAC-SHA-1, six digits, Unix epoch seconds and a 30 second
//! step. Token truncation and HMAC computation are delegated to the maintained
//! `totp-rs` crate. Verification checks the current step first, then the
//! previous and next step, comparing every candidate with the vetted
//! `constant_time_eq` operation. The window is never widened.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use constant_time_eq::{constant_time_eq, constant_time_eq_n};
use totp_rs::{Algorithm, Builder, Secret, Totp};
use zeroize::{Zeroize, Zeroizing};

use crate::error::TotpError;

/// Number of seed bytes generated for a TOTP profile (160 bits).
pub const TOTP_SEED_BYTES: usize = 20;
/// Number of decimal digits in a code.
pub const TOTP_DIGITS: u8 = 6;
/// Length of one TOTP step in seconds.
pub const TOTP_STEP_SECS: u64 = 30;
/// Maximum accepted past or future step offset.
pub const TOTP_SKEW_STEPS: u64 = 1;
/// Largest accepted wall-clock timestamp: 9999-12-31T23:59:59Z.
pub const MAX_WALL_TIME_SECS: u64 = 253_402_300_799;

/// Validate a Unix wall-clock timestamp.
///
/// Zero (the epoch) and timestamps beyond year 9999 are rejected as invalid
/// system time.
///
/// # Errors
///
/// Returns [`TotpError::InvalidWallTime`] for zero or out-of-range values.
pub fn validate_wall_time(unix_secs: u64) -> Result<(), TotpError> {
    if unix_secs == 0 || unix_secs > MAX_WALL_TIME_SECS {
        Err(TotpError::InvalidWallTime)
    } else {
        Ok(())
    }
}

/// Convert a [`SystemTime`] to validated Unix epoch seconds.
///
/// Times before the Unix epoch and out-of-range times are rejected.
///
/// # Errors
///
/// Returns [`TotpError::InvalidWallTime`] for invalid system time.
pub fn system_unix_secs(time: SystemTime) -> Result<u64, TotpError> {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| TotpError::InvalidWallTime)?
        .as_secs();
    validate_wall_time(secs)?;
    Ok(secs)
}

/// Injectable wall clock used for TOTP steps.
///
/// TOTP uses wall-clock Unix seconds only. Interactive deadlines use a
/// suspend-aware monotonic clock owned by the runtime.
pub trait WallClock {
    /// Return validated Unix epoch seconds.
    ///
    /// # Errors
    ///
    /// Returns [`TotpError::InvalidWallTime`] when the clock is invalid.
    fn unix_secs(&self) -> Result<u64, TotpError>;
}

/// Wall clock backed by [`SystemTime::now`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemWallClock;

impl WallClock for SystemWallClock {
    fn unix_secs(&self) -> Result<u64, TotpError> {
        system_unix_secs(SystemTime::now())
    }
}

/// 20-byte TOTP seed held in zeroizing memory.
///
/// The type does not implement `Display`, `Serialize` or `Clone`, and `Debug`
/// is redacted.
pub struct TotpSeed {
    bytes: Zeroizing<[u8; TOTP_SEED_BYTES]>,
}

impl TotpSeed {
    /// Generate a fresh 20-byte seed with the operating-system RNG.
    ///
    /// # Errors
    ///
    /// Returns [`TotpError::Randomness`] when OS randomness fails.
    pub fn generate() -> Result<Self, TotpError> {
        let mut bytes = Zeroizing::new([0u8; TOTP_SEED_BYTES]);
        getrandom::fill(&mut bytes[..]).map_err(|_| TotpError::Randomness)?;
        Ok(Self { bytes })
    }

    /// Construct a seed from exactly 20 bytes.
    ///
    /// Used when loading a decrypted stored seed and by synthetic RFC test
    /// fixtures. Callers must not pass user-chosen or low-entropy values for a
    /// real profile.
    pub fn from_bytes(mut bytes: [u8; TOTP_SEED_BYTES]) -> Self {
        let seed = Self {
            bytes: Zeroizing::new(bytes),
        };
        bytes.zeroize();
        seed
    }

    pub(crate) fn as_bytes(&self) -> &[u8; TOTP_SEED_BYTES] {
        &self.bytes
    }

    fn build_totp(&self) -> Result<Totp, TotpError> {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(TOTP_DIGITS)
            .with_skew(u16::try_from(TOTP_SKEW_STEPS).map_err(|_| TotpError::Profile)?)
            .with_step_duration(TOTP_STEP_SECS)
            .with_secret(Secret::from(&self.bytes[..]))
            .build()
            .map_err(|_| TotpError::Profile)
    }

    pub(crate) fn build_enrollment_totp(
        &self,
        issuer: &str,
        account: &str,
    ) -> Result<Totp, TotpError> {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(TOTP_DIGITS)
            .with_skew(u16::try_from(TOTP_SKEW_STEPS).map_err(|_| TotpError::Profile)?)
            .with_step_duration(TOTP_STEP_SECS)
            .with_secret(Secret::from(&self.bytes[..]))
            .with_issuer(Some(issuer))
            .with_account_name(account)
            .build()
            .map_err(|_| TotpError::Profile)
    }

    /// Generate the six-digit code for a validated Unix timestamp.
    ///
    /// This is useful for synthetic tests and local fixtures. Production
    /// enrollment verifies a code entered by the user instead of displaying
    /// one.
    ///
    /// # Errors
    ///
    /// Returns [`TotpError::InvalidWallTime`] for an invalid timestamp or
    /// [`TotpError::Profile`] if the fixed profile cannot be built.
    pub fn generate_code(&self, unix_secs: u64) -> Result<OtpCode, TotpError> {
        validate_wall_time(unix_secs)?;
        let totp = self.build_totp()?;
        let rendered = Zeroizing::new(totp.generate(unix_secs).to_string());
        OtpCode::parse(rendered.as_str())
    }

    /// Verify a parsed code at the supplied Unix timestamp.
    ///
    /// The current step is checked first, followed by the previous and next
    /// step. All three candidates are computed and compared with the vetted
    /// constant-time comparison before the matched step is selected. Replays
    /// are not checked here; combine the result with the replay policy.
    ///
    /// # Errors
    ///
    /// Returns [`TotpError::InvalidWallTime`] for invalid time and
    /// [`TotpError::InvalidCode`] for a non-matching code.
    pub fn verify(&self, code: &OtpCode, unix_secs: u64) -> Result<VerifiedStep, TotpError> {
        validate_wall_time(unix_secs)?;
        let totp = self.build_totp()?;
        let current_step = unix_secs / TOTP_STEP_SECS;
        let previous_step = current_step.checked_sub(1);
        let next_step = current_step
            .checked_add(1)
            .ok_or(TotpError::InvalidWallTime)?;

        let current = Zeroizing::new(totp.generate(current_step * TOTP_STEP_SECS).to_string());
        let previous = previous_step
            .map(|step| Zeroizing::new(totp.generate(step * TOTP_STEP_SECS).to_string()));
        let next = Zeroizing::new(totp.generate(next_step * TOTP_STEP_SECS).to_string());

        let current_match = constant_time_eq(code.as_bytes(), current.as_bytes());
        let previous_match = previous
            .as_ref()
            .is_some_and(|value| constant_time_eq(code.as_bytes(), value.as_bytes()));
        let next_match = constant_time_eq(code.as_bytes(), next.as_bytes());

        let matched_step = if current_match {
            Some(current_step)
        } else if previous_match {
            previous_step
        } else if next_match {
            Some(next_step)
        } else {
            None
        };

        matched_step
            .map(|step| VerifiedStep { step })
            .ok_or(TotpError::InvalidCode)
    }

    /// Parse a strict six-digit ASCII string and verify it.
    ///
    /// # Errors
    ///
    /// Returns [`TotpError::InvalidCode`] for malformed input and propagates
    /// verification errors.
    pub fn verify_str(&self, code: &str, unix_secs: u64) -> Result<VerifiedStep, TotpError> {
        let parsed = OtpCode::parse(code)?;
        self.verify(&parsed, unix_secs)
    }

    /// Verify a parsed code using an injected wall clock.
    ///
    /// # Errors
    ///
    /// Propagates clock and verification errors.
    pub fn verify_now(
        &self,
        code: &OtpCode,
        clock: &impl WallClock,
    ) -> Result<VerifiedStep, TotpError> {
        let unix_secs = clock.unix_secs()?;
        self.verify(code, unix_secs)
    }
}

impl fmt::Debug for TotpSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpSeed([REDACTED])")
    }
}

impl PartialEq for TotpSeed {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq_n(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for TotpSeed {}

/// Parsed six-digit ASCII code stored in zeroizing memory.
///
/// Leading zeros are preserved. `Debug` is redacted and equality uses a
/// constant-time comparison.
pub struct OtpCode {
    digits: Zeroizing<[u8; TOTP_DIGITS as usize]>,
}

impl OtpCode {
    /// Parse exactly six ASCII digits; spaces, signs, Unicode digits, trailing
    /// input and other lengths are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`TotpError::InvalidCode`] when the input is not exactly six
    /// ASCII digits.
    pub fn parse(input: &str) -> Result<Self, TotpError> {
        let bytes = input.as_bytes();
        if bytes.len() != TOTP_DIGITS as usize || !bytes.iter().all(|byte| byte.is_ascii_digit()) {
            return Err(TotpError::InvalidCode);
        }
        let mut digits = Zeroizing::new([0u8; TOTP_DIGITS as usize]);
        digits.copy_from_slice(bytes);
        Ok(Self { digits })
    }

    fn as_bytes(&self) -> &[u8; TOTP_DIGITS as usize] {
        &self.digits
    }
}

impl fmt::Debug for OtpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpCode([REDACTED])")
    }
}

impl PartialEq for OtpCode {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for OtpCode {}

/// The TOTP step matched by a successful local verification.
///
/// The matched step is local verifier metadata. Never send it to the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedStep {
    step: u64,
}

impl VerifiedStep {
    /// The matched TOTP step number (Unix seconds divided by 30).
    pub const fn step(self) -> u64 {
        self.step
    }
}
