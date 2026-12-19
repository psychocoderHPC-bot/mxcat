// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Error types for the TOTP, QR, vault and policy adapters.
//!
//! Every `Display` implementation is a static message. Errors never echo
//! secrets, passphrases, codes, URIs, ciphertext or label input, so they are
//! safe to include in structured diagnostics.

use thiserror::Error;

/// Errors returned by the TOTP and enrollment interfaces.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum TotpError {
    /// The operating-system random number generator failed.
    #[error("OS randomness unavailable")]
    Randomness,
    /// The supplied wall-clock timestamp is outside the accepted range.
    #[error("invalid wall time")]
    InvalidWallTime,
    /// The input is not exactly six ASCII digits.
    #[error("invalid authenticator code")]
    InvalidCode,
    /// The issuer or account label is empty, too long or contains a rejected
    /// character such as a colon or control character.
    #[error("invalid issuer or account label")]
    InvalidLabel,
    /// The fixed SHA-1 profile could not be constructed.
    #[error("failed to construct authenticator profile")]
    Profile,
    /// The `otpauth` URI could not be built.
    #[error("failed to build authenticator URI")]
    Uri,
    /// The QR renderer rejected the payload.
    #[error("failed to render QR code")]
    Qr,
}

/// Errors returned by the vault envelopes, key wrapping and atomic store.
#[derive(Debug, Error)]
pub enum VaultError {
    /// The operating-system random number generator failed.
    #[error("OS randomness unavailable")]
    Randomness,
    /// An empty passphrase was supplied; there is no default password.
    #[error("invalid passphrase")]
    InvalidPassphrase,
    /// A generation number of zero is invalid.
    #[error("invalid generation")]
    InvalidGeneration,
    /// The envelope schema version is not supported.
    #[error("unsupported schema version")]
    UnsupportedSchemaVersion(u32),
    /// The key derivation algorithm is not supported.
    #[error("unsupported KDF algorithm")]
    UnsupportedKdfAlgorithm,
    /// The key derivation algorithm version is not supported.
    #[error("unsupported KDF version")]
    UnsupportedKdfVersion,
    /// Argon2id parameters are outside the accepted bounds.
    #[error("invalid KDF parameters")]
    InvalidKdfParams,
    /// The salt length is invalid.
    #[error("invalid salt")]
    InvalidSalt,
    /// The AEAD algorithm is not supported.
    #[error("unsupported AEAD algorithm")]
    UnsupportedAead,
    /// The nonce length is invalid.
    #[error("invalid nonce")]
    InvalidNonce,
    /// The ciphertext length or encoding is invalid.
    #[error("invalid ciphertext")]
    InvalidCiphertext,
    /// The envelope encoding or field set is invalid.
    #[error("invalid envelope")]
    InvalidEnvelope,
    /// Argon2id derivation failed.
    #[error("key derivation failed")]
    DerivationFailed,
    /// AEAD encryption failed.
    #[error("encryption failed")]
    EncryptionFailed,
    /// AEAD authentication failed; wrong passphrase and tampered ciphertext are
    /// intentionally indistinguishable.
    #[error("authentication failed")]
    AuthenticationFailed,
    /// A write would not advance the durable generation.
    #[error("non-monotonic generation")]
    NonMonotonicGeneration,
    /// The stored envelope is older than the rollback marker.
    #[error("rollback detected")]
    RollbackDetected,
    /// Store files or markers disagree, or a required file is missing.
    #[error("store inconsistent")]
    StoreInconsistent,
    /// A stored file or directory has permissions wider than owner-only.
    #[error("insecure permissions")]
    InsecurePermissions,
    /// The path is a symlink, not a regular file, or otherwise invalid.
    #[error("invalid path")]
    InvalidPath,
    /// The namespace in the envelope does not match the requested namespace.
    #[error("namespace mismatch")]
    NamespaceMismatch,
    /// The OS Secret Service keyring is unavailable or was refused.
    #[error("keyring unavailable")]
    KeyringUnavailable,
    /// The value stored in the OS keyring is not a valid vault key.
    #[error("keyring key invalid")]
    KeyringKeyInvalid,
    /// An I/O operation failed.
    #[error("I/O error")]
    Io(#[from] std::io::Error),
}

/// Errors returned by replay, rotation and durable high-water policy helpers.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// The policy record schema version is not supported.
    #[error("invalid policy schema version")]
    InvalidSchemaVersion,
    /// The policy record is malformed.
    #[error("invalid policy state")]
    InvalidState,
    /// The submission or challenge belongs to an older secret generation.
    #[error("stale secret generation")]
    StaleGeneration,
    /// The TOTP step was already consumed or is older than the high-water mark.
    #[error("verification step already consumed or older")]
    StepAlreadyConsumedOrOlder,
    /// The generation counter overflowed.
    #[error("generation overflow")]
    GenerationOverflow,
    /// Repeated compare-and-swap conflicts prevented a durable update.
    #[error("high-water store contention")]
    Contention,
}

/// Reason a rate policy refuses an attempt.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum RateDenied {
    /// Three attempts were already used in this session.
    #[error("session attempt limit reached")]
    SessionLimit,
    /// Five failures occurred for this peer and factor within five minutes.
    #[error("peer and factor failure limit reached")]
    PeerFactorLimit,
    /// Ten failures occurred for this factor within five minutes.
    #[error("factor failure limit reached")]
    FactorLimit,
    /// The five-minute cooldown is still active.
    #[error("cooldown active")]
    Cooldown,
}
