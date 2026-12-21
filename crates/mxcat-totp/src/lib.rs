// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Rust TOTP authentication, QR enrollment, encrypted vault and policy adapter.
//!
//! The crate is self-contained and has no CLI, runtime, Matrix, terminal
//! driver or network dependencies. It provides:
//!
//! - fixed-profile RFC 6238 TOTP (HMAC-SHA-1, six digits, 30 second step,
//!   20-byte OS random seed, unpadded uppercase Base32);
//! - `otpauth` URI construction and in-memory Unicode terminal QR rendering;
//! - redacted, zeroizing secret types and strict six-digit code parsing;
//! - a versioned XChaCha20-Poly1305 vault with distinct `matrix` and `totp`
//!   HKDF-SHA256 key namespaces, Argon2id passphrase wrapping, owner-only
//!   atomic storage, backups and fail-closed rollback markers;
//! - optional Linux Secret Service keyring support behind the `keyring`
//!   feature that fails closed to the passphrase vault when unavailable;
//! - pure rate-limit, replay high-water compare-and-update, durable store
//!   contract and rotation invalidation policy types.
//!
//! TOTP verification uses wall-clock Unix seconds only. Interactive deadlines
//! and suspend-aware monotonic time are owned by the runtime.
//!
//! The crate minimizes secret copies and zeroizes owned secret buffers on
//! drop, but cannot erase caller-supplied inputs or claim perfect memory
//! erasure.
//!
//! # Example
//!
//! ```
//! use mxcat_totp::{TotpSeed, OtpCode};
//!
//! // Synthetic fixed seed for documentation; real profiles use `TotpSeed::generate`.
//! let seed = TotpSeed::from_bytes(*b"12345678901234567890");
//! let code = seed.generate_code(59).expect("valid time");
//! assert!(seed.verify(&code, 59).is_ok());
//! assert!(OtpCode::parse("12345").is_err());
//! ```

#![forbid(unsafe_code)]

pub mod enrollment;
pub mod error;
pub mod keyring;
pub mod policy;
pub mod qr;
pub mod totp;
pub mod vault;

pub use enrollment::{DEFAULT_ISSUER, OtpAuthUri};
pub use error::{PolicyError, RateDenied, TotpError, VaultError};
pub use keyring::{
    KEYRING_ACCOUNT, KEYRING_SERVICE, KeyringStatus, KeyringVault, VaultBackend, VaultKeyStore,
    keyring_status, scoped_keyring_identity, select_backend_with, select_vault_backend,
};
pub use policy::{
    CHALLENGE_DEADLINE_MS, CHALLENGE_ID_BYTES, CasOutcome, Cooldown,
    ENROLLMENT_MAX_FAILED_CONFIRMATIONS, ENROLLMENT_PENDING_TTL_SECS, EnrollmentPolicy,
    FailureWindow, HighWaterStore, MAX_AUTH_FRAME_BYTES, MAX_REPLAY_CAS_RETRIES,
    MemoryHighWaterStore, POLICY_SCHEMA_VERSION, RATE_COOLDOWN_SECS, RATE_FACTOR_MAX_FAILURES,
    RATE_FAILURE_WINDOW_SECS, RATE_PEER_FACTOR_MAX_FAILURES, RATE_SESSION_MAX_ATTEMPTS,
    RateAttempt, RateState, ReplayAcceptance, ReplayState, RotationMetadata, SecretGeneration,
    SessionAttempts, accept_step_durable,
};
pub use qr::TerminalQr;
pub use totp::{
    MAX_WALL_TIME_SECS, OtpCode, SystemWallClock, TOTP_DIGITS, TOTP_SEED_BYTES, TOTP_SKEW_STEPS,
    TOTP_STEP_SECS, TotpSeed, VerifiedStep, WallClock, system_unix_secs, validate_wall_time,
};
pub use vault::{
    AEAD_TAG_LEN, ARGON2_SALT_LEN, ARGON2_VERSION, AeadAlgorithm, Argon2Params, DataEnvelope,
    KdfAlgorithm, KeyNamespace, MAX_ARTIFACT_BYTES, PassphraseVault, StoreMarker, StoredData,
    StoredWrappedKey, VAULT_KEY_LEN, VAULT_SCHEMA_VERSION, VaultKey, VaultStore, WrappedVaultKey,
    XNONCE_LEN, benchmark_recommended_derivation, detect_schema_version, migrate_data_envelope,
    migrate_wrapped_key,
};
