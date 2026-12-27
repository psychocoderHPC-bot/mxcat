// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Versioned authenticated vault envelopes and atomic local storage.
//!
//! The vault uses a random 32-byte vault key, distinct HKDF-SHA256 subkeys for
//! the `matrix` and `totp` namespaces, XChaCha20-Poly1305 authenticated
//! encryption, and Argon2id v19 passphrase wrapping with a fresh salt per
//! wrap. Vault envelopes are a new versioned format with their own AAD domain,
//! separate from any legacy PBKDF2/HMAC store.
//!
//! The default passphrase parameters are Argon2id v19, `m_cost = 19456 KiB`,
//! `t_cost = 2`, `p_cost = 1` (OWASP baseline). They are validated and bound
//! into the wrapping AAD, so an envelope cannot silently downgrade them.
//!
//! The file store keeps owner-only permissions, writes artifacts atomically
//! with fsync and rename, retains the previous encrypted envelope as a backup
//! at the same protection level, and fails closed when a marker or generation
//! indicates a restored backup or inconsistent state. It is not a substitute
//! for a transactional database when several processes share one generation;
//! the runtime serializes validation and callers must call the store before
//! admitting a session.

use std::fmt;
use std::fs::{self, DirBuilder, File};
#[cfg(unix)]
use std::io::Read;
use std::io::Write;
#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use argon2::{Algorithm as Argon2Algorithm, Argon2, Version as Argon2Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::VaultError;

#[cfg(unix)]
use nix::errno::Errno;
#[cfg(unix)]
use nix::fcntl::{AtFlags, OFlag, open, openat, renameat};
#[cfg(unix)]
use nix::sys::stat::{Mode, fstatat};
#[cfg(unix)]
use nix::unistd::{UnlinkatFlags, geteuid, linkat, unlinkat};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

/// Current vault envelope and marker schema version.
pub const VAULT_SCHEMA_VERSION: u32 = 1;
/// Argon2id version identifier (0x13).
pub const ARGON2_VERSION: u32 = 0x13;
/// Length of a random vault key, wrapping key and namespace subkey in bytes.
pub const VAULT_KEY_LEN: usize = 32;
/// Length of an Argon2id salt in bytes.
pub const ARGON2_SALT_LEN: usize = 16;
/// Length of an XChaCha20-Poly1305 nonce in bytes.
pub const XNONCE_LEN: usize = 24;
/// Length of a Poly1305 authentication tag in bytes.
pub const AEAD_TAG_LEN: usize = 16;
/// Maximum accepted artifact size for loading and storing.
pub const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;

const KEY_DERIVATION_SALT: &[u8] = b"mxcat.crypto.v1.hkdf.salt";
const WRAP_KEY_DOMAIN: &[u8] = b"mxcat.crypto.v1.wrapped-key";
const DATA_DOMAIN: &[u8] = b"mxcat.crypto.v1.data";
const KEY_ARTIFACT: &str = "vault-key";

/// Distinct key namespace inside the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyNamespace {
    /// Matrix credentials and SDK store material.
    Matrix,
    /// TOTP seeds, key generations and replay counters.
    Totp,
    /// Keyed rollback-anchor proof envelope stored outside the TOTP data tree.
    Anchor,
}

impl KeyNamespace {
    /// Stable namespace label used in envelopes and marker artifacts.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Matrix => "matrix",
            Self::Totp => "totp",
            Self::Anchor => "anchor",
        }
    }

    fn hkdf_info(self) -> &'static [u8] {
        match self {
            Self::Matrix => b"mxcat.crypto.v1.data.matrix",
            Self::Totp => b"mxcat.crypto.v1.data.totp",
            Self::Anchor => b"mxcat.crypto.v1.data.anchor",
        }
    }

    fn artifact(self) -> &'static str {
        self.as_str()
    }
}

/// Supported key derivation algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KdfAlgorithm {
    /// Argon2id.
    #[serde(rename = "argon2id")]
    Argon2id,
}

/// Supported AEAD algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AeadAlgorithm {
    /// XChaCha20-Poly1305 with a 24-byte nonce.
    #[serde(rename = "xchacha20poly1305")]
    XChaCha20Poly1305,
}

/// Versioned Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Iteration count.
    pub t_cost: u32,
    /// Degree of parallelism.
    pub p_cost: u32,
}

impl Argon2Params {
    /// Recommended passphrase vault parameters (OWASP baseline).
    pub const RECOMMENDED: Self = Self {
        m_cost_kib: 19 * 1024,
        t_cost: 2,
        p_cost: 1,
    };
    /// Upper bound on memory cost accepted from stored envelopes (256 MiB).
    pub const MAX_M_COST_KIB: u32 = 262_144;
    /// Upper bound on iterations accepted from stored envelopes.
    pub const MAX_T_COST: u32 = 16;
    /// Upper bound on parallelism accepted from stored envelopes.
    pub const MAX_P_COST: u32 = 16;

    /// Return the recommended parameters.
    pub const fn recommended() -> Self {
        Self::RECOMMENDED
    }

    /// Validate the parameters against minimum recommended and maximum DoS
    /// bounds.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidKdfParams`] when any cost is outside the
    /// accepted range.
    pub fn validate(self) -> Result<(), VaultError> {
        if self.m_cost_kib < Self::RECOMMENDED.m_cost_kib
            || self.m_cost_kib > Self::MAX_M_COST_KIB
            || self.t_cost < Self::RECOMMENDED.t_cost
            || self.t_cost > Self::MAX_T_COST
            || self.p_cost < 1
            || self.p_cost > Self::MAX_P_COST
            || self.m_cost_kib < self.p_cost.saturating_mul(8)
        {
            Err(VaultError::InvalidKdfParams)
        } else {
            Ok(())
        }
    }

    fn to_argon2(self) -> Result<Argon2<'static>, VaultError> {
        self.validate()?;
        let params = argon2::Params::new(
            self.m_cost_kib,
            self.t_cost,
            self.p_cost,
            Some(VAULT_KEY_LEN),
        )
        .map_err(|_| VaultError::InvalidKdfParams)?;
        Ok(Argon2::new(
            Argon2Algorithm::Argon2id,
            Argon2Version::V0x13,
            params,
        ))
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::recommended()
    }
}

/// Measure one recommended-parameter derivation with a fixed synthetic
/// passphrase for calibration only.
///
/// The passphrase is public and must never be used as a real credential.
///
/// # Errors
///
/// Returns derivation errors.
pub fn benchmark_recommended_derivation() -> Result<Duration, VaultError> {
    let passphrase = SecretString::from("mxcat-benchmark-only-not-a-secret");
    let salt = [0u8; ARGON2_SALT_LEN];
    let mut output = Zeroizing::new([0u8; VAULT_KEY_LEN]);
    let start = Instant::now();
    derive_wrapping_key(&passphrase, &salt, Argon2Params::recommended(), &mut output)?;
    Ok(start.elapsed())
}

fn derive_wrapping_key(
    passphrase: &SecretString,
    salt: &[u8; ARGON2_SALT_LEN],
    params: Argon2Params,
    output: &mut [u8; VAULT_KEY_LEN],
) -> Result<(), VaultError> {
    let argon = params.to_argon2()?;
    argon
        .hash_password_into(passphrase.expose_secret().as_bytes(), salt, output)
        .map_err(|_| VaultError::DerivationFailed)
}

fn cipher_from_key(key: &[u8]) -> Result<XChaCha20Poly1305, VaultError> {
    XChaCha20Poly1305::new_from_slice(key).map_err(|_| VaultError::DerivationFailed)
}

fn wrap_aad(generation: u64, params: Argon2Params, salt: &[u8; ARGON2_SALT_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(WRAP_KEY_DOMAIN.len() + 32);
    aad.extend_from_slice(WRAP_KEY_DOMAIN);
    aad.push(0);
    aad.extend_from_slice(&VAULT_SCHEMA_VERSION.to_be_bytes());
    aad.extend_from_slice(&ARGON2_VERSION.to_be_bytes());
    aad.extend_from_slice(&params.m_cost_kib.to_be_bytes());
    aad.extend_from_slice(&params.t_cost.to_be_bytes());
    aad.extend_from_slice(&params.p_cost.to_be_bytes());
    aad.extend_from_slice(&generation.to_be_bytes());
    aad.extend_from_slice(salt);
    aad
}

fn data_aad(namespace: KeyNamespace, generation: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DATA_DOMAIN.len() + 40);
    aad.extend_from_slice(DATA_DOMAIN);
    aad.push(0);
    aad.extend_from_slice(&VAULT_SCHEMA_VERSION.to_be_bytes());
    aad.extend_from_slice(namespace.as_str().as_bytes());
    aad.push(0);
    aad.extend_from_slice(&generation.to_be_bytes());
    aad
}

fn decode_b64_exact(value: &str, len: usize) -> Result<Vec<u8>, ()> {
    let bytes = data_encoding::BASE64
        .decode(value.as_bytes())
        .map_err(|_| ())?;
    if bytes.len() != len {
        return Err(());
    }
    Ok(bytes)
}

#[derive(Deserialize)]
struct SchemaVersionPeek {
    schema_version: u32,
}

/// Read only the schema version from a versioned JSON envelope or marker.
///
/// # Errors
///
/// Returns [`VaultError::InvalidEnvelope`] when the input is not a JSON object
/// with an integer `schema_version`.
pub fn detect_schema_version(bytes: &[u8]) -> Result<u32, VaultError> {
    let peek: SchemaVersionPeek =
        serde_json::from_slice(bytes).map_err(|_| VaultError::InvalidEnvelope)?;
    Ok(peek.schema_version)
}

/// Vault key wrapped by an Argon2id passphrase key.
///
/// The envelope contains only public KDF metadata, a salt, a nonce and
/// ciphertext. It has no plaintext key material and no passphrase field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedVaultKey {
    /// Envelope schema version.
    pub schema_version: u32,
    /// Monotonic wrapping generation (starts at 1).
    pub generation: u64,
    /// Key derivation algorithm.
    pub kdf: KdfAlgorithm,
    /// Key derivation algorithm version.
    pub kdf_version: u32,
    /// Key derivation cost parameters.
    pub kdf_params: Argon2Params,
    /// Base64-encoded fresh salt.
    pub salt: String,
    /// Authenticated encryption algorithm.
    pub aead: AeadAlgorithm,
    /// Base64-encoded nonce.
    pub nonce: String,
    /// Base64-encoded wrapped vault key ciphertext.
    pub ciphertext: String,
}

impl WrappedVaultKey {
    /// Wrap a vault key with a fresh Argon2id salt and fresh nonce.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidPassphrase`] for an empty passphrase,
    /// [`VaultError::Randomness`] if OS randomness fails and derivation or
    /// encryption errors otherwise.
    pub fn wrap(
        passphrase: &SecretString,
        key: &VaultKey,
        generation: u64,
    ) -> Result<Self, VaultError> {
        if passphrase.expose_secret().is_empty() {
            return Err(VaultError::InvalidPassphrase);
        }
        if generation == 0 {
            return Err(VaultError::InvalidGeneration);
        }
        let params = Argon2Params::recommended();
        let mut salt = [0u8; ARGON2_SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| VaultError::Randomness)?;
        let mut nonce = [0u8; XNONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| VaultError::Randomness)?;

        let mut derived = Zeroizing::new([0u8; VAULT_KEY_LEN]);
        derive_wrapping_key(passphrase, &salt, params, &mut derived)?;
        let aad = wrap_aad(generation, params, &salt);
        let cipher = cipher_from_key(&derived[..])?;
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: key.as_bytes().as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::EncryptionFailed)?;

        Ok(Self {
            schema_version: VAULT_SCHEMA_VERSION,
            generation,
            kdf: KdfAlgorithm::Argon2id,
            kdf_version: ARGON2_VERSION,
            kdf_params: params,
            salt: data_encoding::BASE64.encode(&salt),
            aead: AeadAlgorithm::XChaCha20Poly1305,
            nonce: data_encoding::BASE64.encode(&nonce),
            ciphertext: data_encoding::BASE64.encode(&ciphertext),
        })
    }

    /// Unwrap the vault key with the passphrase.
    ///
    /// Wrong passphrases and tampered ciphertexts return the same
    /// [`VaultError::AuthenticationFailed`] error.
    ///
    /// # Errors
    ///
    /// Returns validation, derivation or authentication errors.
    pub fn unwrap_key(&self, passphrase: &SecretString) -> Result<VaultKey, VaultError> {
        if passphrase.expose_secret().is_empty() {
            return Err(VaultError::InvalidPassphrase);
        }
        self.validate_metadata()?;
        let salt_vec =
            decode_b64_exact(&self.salt, ARGON2_SALT_LEN).map_err(|()| VaultError::InvalidSalt)?;
        let mut salt = [0u8; ARGON2_SALT_LEN];
        salt.copy_from_slice(&salt_vec);
        let nonce_vec =
            decode_b64_exact(&self.nonce, XNONCE_LEN).map_err(|()| VaultError::InvalidNonce)?;
        let mut nonce = [0u8; XNONCE_LEN];
        nonce.copy_from_slice(&nonce_vec);
        let ciphertext = data_encoding::BASE64
            .decode(self.ciphertext.as_bytes())
            .map_err(|_| VaultError::InvalidCiphertext)?;
        if ciphertext.len() != VAULT_KEY_LEN + AEAD_TAG_LEN {
            return Err(VaultError::InvalidCiphertext);
        }

        let mut derived = Zeroizing::new([0u8; VAULT_KEY_LEN]);
        derive_wrapping_key(passphrase, &salt, self.kdf_params, &mut derived)?;
        let aad = wrap_aad(self.generation, self.kdf_params, &salt);
        let cipher = cipher_from_key(&derived[..])?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| VaultError::AuthenticationFailed)?,
        );
        if plaintext.len() != VAULT_KEY_LEN {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut key_bytes = Zeroizing::new([0u8; VAULT_KEY_LEN]);
        key_bytes.copy_from_slice(&plaintext);
        Ok(VaultKey::from_zeroizing(key_bytes))
    }

    fn validate_metadata(&self) -> Result<(), VaultError> {
        if self.schema_version != VAULT_SCHEMA_VERSION {
            return Err(VaultError::UnsupportedSchemaVersion(self.schema_version));
        }
        if self.generation == 0 {
            return Err(VaultError::InvalidGeneration);
        }
        if !matches!(self.kdf, KdfAlgorithm::Argon2id) {
            return Err(VaultError::UnsupportedKdfAlgorithm);
        }
        if self.kdf_version != ARGON2_VERSION {
            return Err(VaultError::UnsupportedKdfVersion);
        }
        self.kdf_params.validate()?;
        if !matches!(self.aead, AeadAlgorithm::XChaCha20Poly1305) {
            return Err(VaultError::UnsupportedAead);
        }
        Ok(())
    }

    /// Serialize the envelope to JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns validation or encoding errors.
    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        self.validate_metadata()?;
        serde_json::to_vec(self).map_err(|_| VaultError::InvalidEnvelope)
    }

    /// Parse and validate a versioned wrapped-key envelope.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::UnsupportedSchemaVersion`] for an unknown schema
    /// version and [`VaultError::InvalidEnvelope`] for malformed input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        let version = detect_schema_version(bytes)?;
        if version != VAULT_SCHEMA_VERSION {
            return Err(VaultError::UnsupportedSchemaVersion(version));
        }
        let envelope: Self =
            serde_json::from_slice(bytes).map_err(|_| VaultError::InvalidEnvelope)?;
        envelope.validate_metadata()?;
        Ok(envelope)
    }
}

/// Versioned migration entry point for wrapped-key envelopes.
///
/// Version 1 is the only currently supported format; unknown versions fail
/// closed.
///
/// # Errors
///
/// Propagates [`WrappedVaultKey::from_bytes`] errors.
pub fn migrate_wrapped_key(bytes: &[u8]) -> Result<WrappedVaultKey, VaultError> {
    WrappedVaultKey::from_bytes(bytes)
}

/// Random 32-byte vault key held in zeroizing memory.
///
/// `Debug` is redacted. The key derives distinct namespace subkeys with
/// HKDF-SHA256 and never serializes or displays itself.
pub struct VaultKey {
    key: Zeroizing<[u8; VAULT_KEY_LEN]>,
}

impl VaultKey {
    /// Generate a fresh vault key from the operating-system RNG.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Randomness`] if OS randomness fails.
    pub fn generate() -> Result<Self, VaultError> {
        let mut key = Zeroizing::new([0u8; VAULT_KEY_LEN]);
        getrandom::fill(&mut key[..]).map_err(|_| VaultError::Randomness)?;
        Ok(Self::from_zeroizing(key))
    }

    pub(crate) fn from_zeroizing(key: Zeroizing<[u8; VAULT_KEY_LEN]>) -> Self {
        Self { key }
    }

    pub(crate) fn as_bytes(&self) -> &[u8; VAULT_KEY_LEN] {
        &self.key
    }

    fn derive_data_key(
        &self,
        namespace: KeyNamespace,
    ) -> Result<Zeroizing<[u8; VAULT_KEY_LEN]>, VaultError> {
        let hkdf = Hkdf::<Sha256>::new(Some(KEY_DERIVATION_SALT), &self.key[..]);
        let mut output = Zeroizing::new([0u8; VAULT_KEY_LEN]);
        hkdf.expand(namespace.hkdf_info(), &mut output[..])
            .map_err(|_| VaultError::DerivationFailed)?;
        Ok(output)
    }

    /// Seal plaintext for a namespace and generation with a fresh nonce.
    ///
    /// # Errors
    ///
    /// Returns randomness, derivation or encryption errors.
    pub fn seal(
        &self,
        namespace: KeyNamespace,
        generation: u64,
        plaintext: &[u8],
    ) -> Result<DataEnvelope, VaultError> {
        if generation == 0 {
            return Err(VaultError::InvalidGeneration);
        }
        let mut nonce = [0u8; XNONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| VaultError::Randomness)?;
        let derived = self.derive_data_key(namespace)?;
        let aad = data_aad(namespace, generation);
        let cipher = cipher_from_key(&derived[..])?;
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::EncryptionFailed)?;
        Ok(DataEnvelope {
            schema_version: VAULT_SCHEMA_VERSION,
            namespace,
            generation,
            aead: AeadAlgorithm::XChaCha20Poly1305,
            nonce: data_encoding::BASE64.encode(&nonce),
            ciphertext: data_encoding::BASE64.encode(&ciphertext),
        })
    }

    /// Authenticate and decrypt a data envelope.
    ///
    /// The envelope namespace and generation are bound into the AAD, and the
    /// key is derived for the envelope namespace, so a Matrix envelope cannot
    /// be opened for TOTP and vice versa.
    ///
    /// # Errors
    ///
    /// Returns validation, derivation or authentication errors.
    pub fn open(&self, envelope: &DataEnvelope) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        envelope.validate_metadata()?;
        let nonce_vec =
            decode_b64_exact(&envelope.nonce, XNONCE_LEN).map_err(|()| VaultError::InvalidNonce)?;
        let mut nonce = [0u8; XNONCE_LEN];
        nonce.copy_from_slice(&nonce_vec);
        let ciphertext = data_encoding::BASE64
            .decode(envelope.ciphertext.as_bytes())
            .map_err(|_| VaultError::InvalidCiphertext)?;
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(VaultError::InvalidCiphertext);
        }
        let derived = self.derive_data_key(envelope.namespace)?;
        let aad = data_aad(envelope.namespace, envelope.generation);
        let cipher = cipher_from_key(&derived[..])?;
        let plaintext = cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::AuthenticationFailed)?;
        Ok(Zeroizing::new(plaintext))
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey([REDACTED])")
    }
}

/// Authenticated encrypted data envelope for one namespace and generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataEnvelope {
    /// Envelope schema version.
    pub schema_version: u32,
    /// Key namespace.
    pub namespace: KeyNamespace,
    /// Monotonic data generation (starts at 1).
    pub generation: u64,
    /// Authenticated encryption algorithm.
    pub aead: AeadAlgorithm,
    /// Base64-encoded nonce.
    pub nonce: String,
    /// Base64-encoded ciphertext with tag.
    pub ciphertext: String,
}

impl DataEnvelope {
    fn validate_metadata(&self) -> Result<(), VaultError> {
        if self.schema_version != VAULT_SCHEMA_VERSION {
            return Err(VaultError::UnsupportedSchemaVersion(self.schema_version));
        }
        if self.generation == 0 {
            return Err(VaultError::InvalidGeneration);
        }
        if !matches!(self.aead, AeadAlgorithm::XChaCha20Poly1305) {
            return Err(VaultError::UnsupportedAead);
        }
        Ok(())
    }

    /// Serialize the envelope to JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns validation or encoding errors.
    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        self.validate_metadata()?;
        serde_json::to_vec(self).map_err(|_| VaultError::InvalidEnvelope)
    }

    /// Parse and validate a versioned data envelope.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::UnsupportedSchemaVersion`] for an unknown schema
    /// version and [`VaultError::InvalidEnvelope`] for malformed input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        let version = detect_schema_version(bytes)?;
        if version != VAULT_SCHEMA_VERSION {
            return Err(VaultError::UnsupportedSchemaVersion(version));
        }
        let envelope: Self =
            serde_json::from_slice(bytes).map_err(|_| VaultError::InvalidEnvelope)?;
        envelope.validate_metadata()?;
        Ok(envelope)
    }
}

/// Versioned migration entry point for data envelopes.
///
/// Version 1 is the only currently supported format; unknown versions fail
/// closed.
///
/// # Errors
///
/// Propagates [`DataEnvelope::from_bytes`] errors.
pub fn migrate_data_envelope(bytes: &[u8]) -> Result<DataEnvelope, VaultError> {
    DataEnvelope::from_bytes(bytes)
}

/// Passphrase-backed vault pairing the wrapped key envelope with the unlocked
/// vault key.
pub struct PassphraseVault {
    key: VaultKey,
    wrapped: WrappedVaultKey,
}

impl PassphraseVault {
    /// Create a new random vault key and wrap it with a fresh Argon2id salt.
    ///
    /// # Errors
    ///
    /// Rejects empty passphrases and propagates randomness, derivation and
    /// encryption errors.
    pub fn create(passphrase: &SecretString) -> Result<Self, VaultError> {
        let key = VaultKey::generate()?;
        let wrapped = WrappedVaultKey::wrap(passphrase, &key, 1)?;
        Ok(Self { key, wrapped })
    }

    /// Unlock a previous wrapped key envelope.
    ///
    /// # Errors
    ///
    /// Rejects empty passphrases and propagates envelope validation or
    /// authentication errors. Wrong passphrases and tampering both return
    /// [`VaultError::AuthenticationFailed`].
    pub fn unlock(
        passphrase: &SecretString,
        wrapped: &WrappedVaultKey,
    ) -> Result<Self, VaultError> {
        if passphrase.expose_secret().is_empty() {
            return Err(VaultError::InvalidPassphrase);
        }
        let key = wrapped.unwrap_key(passphrase)?;
        Ok(Self {
            key,
            wrapped: wrapped.clone(),
        })
    }

    /// Borrow the current wrapped key envelope.
    pub fn wrapped(&self) -> &WrappedVaultKey {
        &self.wrapped
    }

    /// Seal plaintext using the unlocked vault key.
    ///
    /// # Errors
    ///
    /// Propagates sealing errors.
    pub fn seal_data(
        &self,
        namespace: KeyNamespace,
        generation: u64,
        plaintext: &[u8],
    ) -> Result<DataEnvelope, VaultError> {
        self.key.seal(namespace, generation, plaintext)
    }

    /// Open a data envelope using the unlocked vault key.
    ///
    /// # Errors
    ///
    /// Propagates opening errors.
    pub fn open_data(&self, envelope: &DataEnvelope) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        self.key.open(envelope)
    }

    /// Rewrap the same vault key with a new passphrase and higher generation.
    ///
    /// # Errors
    ///
    /// Rejects non-monotonic generations and propagates wrapping errors.
    pub fn rewrap(
        &self,
        new_passphrase: &SecretString,
        new_generation: u64,
    ) -> Result<WrappedVaultKey, VaultError> {
        if new_generation <= self.wrapped.generation {
            return Err(VaultError::NonMonotonicGeneration);
        }
        WrappedVaultKey::wrap(new_passphrase, &self.key, new_generation)
    }
}

/// Versioned marker stored next to an artifact to detect restored backups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreMarker {
    /// Marker schema version.
    pub schema_version: u32,
    /// Artifact label the marker belongs to.
    pub artifact: String,
    /// Highest committed generation.
    pub generation: u64,
}

struct LoadedArtifact {
    current: Vec<u8>,
    backup: Option<Vec<u8>>,
    marker: StoreMarker,
}

/// Loaded data envelope together with its verified marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredData {
    /// Decrypted-later data envelope.
    pub envelope: DataEnvelope,
    /// Verified rollback marker.
    pub marker: StoreMarker,
}

/// Loaded wrapped-key envelope together with its verified marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredWrappedKey {
    /// Wrapped vault key envelope.
    pub wrapped: WrappedVaultKey,
    /// Verified rollback marker.
    pub marker: StoreMarker,
}

enum AtomicWriteError {
    /// The target path keeps its previous contents (or stays absent).
    Unchanged(VaultError),
    /// The target path was installed and could not be rolled back, or a
    /// committed write could not be rolled back after a directory sync
    /// failure.
    Installed {
        error: VaultError,
        /// Hidden `.tmp-bak` still holding the previous target contents.
        rollback_backup: Option<String>,
    },
}

impl AtomicWriteError {
    fn into_error(self, store: &VaultStore) -> VaultError {
        match self {
            Self::Unchanged(error) => error,
            Self::Installed {
                error,
                rollback_backup,
            } => {
                store.remove_rollback_backup(rollback_backup);
                error
            }
        }
    }
}

#[cfg(all(test, unix))]
mod test_hooks {
    use std::cell::Cell;

    thread_local! {
        static EFFECTIVE_UID: Cell<Option<u32>> = const { Cell::new(None) };
    }

    pub(super) fn set_effective_uid(uid: Option<u32>) {
        EFFECTIVE_UID.with(|slot| slot.set(uid));
    }

    pub(super) fn effective_uid_override() -> Option<u32> {
        EFFECTIVE_UID.with(Cell::get)
    }
}

#[cfg(unix)]
fn effective_uid() -> u32 {
    #[cfg(test)]
    if let Some(uid) = test_hooks::effective_uid_override() {
        return uid;
    }
    geteuid().as_raw()
}

/// Owner-only atomic file store for encrypted vault artifacts.
pub struct VaultStore {
    root: PathBuf,
    #[cfg(unix)]
    root_dir: File,
}

impl VaultStore {
    /// Open or create a vault store directory.
    ///
    /// A new directory is created with mode 0700. An existing directory must
    /// already be owner-only and must not be a symlink. On Unix the directory
    /// is opened once with `O_DIRECTORY|O_NOFOLLOW`, validated using
    /// descriptor metadata and retained so every entry is opened relative to
    /// that descriptor with `O_NOFOLLOW`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidPath`] for a non-directory or symlink,
    /// [`VaultError::InsecurePermissions`] for foreign ownership or wider
    /// permissions and I/O errors on failure.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, VaultError> {
        let root = root.into();
        #[cfg(unix)]
        {
            Self::open_unix(root)
        }
        #[cfg(not(unix))]
        {
            Self::open_portable(root)
        }
    }

    #[cfg(unix)]
    fn open_unix(root: PathBuf) -> Result<Self, VaultError> {
        let (dir_file, created) = match Self::open_root_fd(&root) {
            Ok(file) => (file, false),
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = DirBuilder::new();
                builder.recursive(true);
                builder.mode(0o700);
                builder.create(&root).map_err(VaultError::Io)?;
                (Self::open_root_fd(&root)?, true)
            }
            Err(error) => return Err(error),
        };
        let metadata = dir_file.metadata().map_err(VaultError::Io)?;
        if !metadata.is_dir() {
            return Err(VaultError::InvalidPath);
        }
        Self::check_owner(&metadata)?;
        if created {
            dir_file
                .set_permissions(fs::Permissions::from_mode(0o700))
                .map_err(VaultError::Io)?;
        }
        let metadata = dir_file.metadata().map_err(VaultError::Io)?;
        Self::check_owner(&metadata)?;
        if metadata.mode() & 0o077 != 0 {
            return Err(VaultError::InsecurePermissions);
        }
        Ok(Self {
            root,
            root_dir: dir_file,
        })
    }

    #[cfg(unix)]
    fn open_root_fd(root: &Path) -> Result<File, VaultError> {
        let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let fd = open(root, flags, Mode::empty()).map_err(|errno| match errno {
            Errno::ELOOP | Errno::ENOTDIR => VaultError::InvalidPath,
            other => VaultError::Io(other.into()),
        })?;
        Ok(File::from(fd))
    }

    #[cfg(unix)]
    fn check_owner(metadata: &fs::Metadata) -> Result<(), VaultError> {
        if metadata.uid() != effective_uid() {
            return Err(VaultError::InsecurePermissions);
        }
        Ok(())
    }

    #[cfg(unix)]
    fn validate_private_metadata(metadata: &fs::Metadata) -> Result<(), VaultError> {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(VaultError::InvalidPath);
        }
        Self::check_owner(metadata)?;
        if metadata.mode() & 0o077 != 0 {
            return Err(VaultError::InsecurePermissions);
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn open_portable(root: PathBuf) -> Result<Self, VaultError> {
        match fs::symlink_metadata(&root) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(VaultError::InvalidPath);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = DirBuilder::new();
                builder.recursive(true);
                builder.create(&root).map_err(VaultError::Io)?;
            }
            Err(error) => return Err(VaultError::Io(error)),
        }
        Ok(Self { root })
    }

    /// Store root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn current_name(artifact: &str) -> String {
        format!("{artifact}.vault")
    }

    fn backup_name(artifact: &str) -> String {
        format!("{artifact}.vault.bak")
    }

    fn marker_name(artifact: &str) -> String {
        format!("{artifact}.vault.meta")
    }

    #[cfg(test)]
    fn current_path(&self, artifact: &str) -> PathBuf {
        self.root.join(Self::current_name(artifact))
    }

    #[cfg(test)]
    fn backup_path(&self, artifact: &str) -> PathBuf {
        self.root.join(Self::backup_name(artifact))
    }

    #[cfg(test)]
    fn marker_path(&self, artifact: &str) -> PathBuf {
        self.root.join(Self::marker_name(artifact))
    }

    fn path_exists(&self, name: &str) -> Result<bool, VaultError> {
        #[cfg(unix)]
        {
            match fstatat(self.root_dir.as_fd(), name, AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(_) => Ok(true),
                Err(Errno::ENOENT) => Ok(false),
                Err(errno) => Err(VaultError::Io(errno.into())),
            }
        }
        #[cfg(not(unix))]
        {
            match fs::symlink_metadata(self.root.join(name)) {
                Ok(_) => Ok(true),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(VaultError::Io(error)),
            }
        }
    }

    #[cfg(unix)]
    fn read_private_bytes_at_with<F: FnOnce()>(
        &self,
        name: &str,
        after_validate: F,
    ) -> Result<Vec<u8>, VaultError> {
        let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
        let fd =
            openat(self.root_dir.as_fd(), name, flags, Mode::empty()).map_err(
                |errno| match errno {
                    Errno::ELOOP | Errno::ENOTDIR => VaultError::InvalidPath,
                    other => VaultError::Io(other.into()),
                },
            )?;
        let file = File::from(fd);
        let metadata = file.metadata().map_err(VaultError::Io)?;
        Self::validate_private_metadata(&metadata)?;
        if metadata.len() > MAX_ARTIFACT_BYTES as u64 {
            return Err(VaultError::InvalidEnvelope);
        }
        after_validate();
        let mut out = Vec::new();
        let mut limited = (&file).take(MAX_ARTIFACT_BYTES as u64 + 1);
        limited.read_to_end(&mut out).map_err(VaultError::Io)?;
        if out.len() > MAX_ARTIFACT_BYTES {
            return Err(VaultError::InvalidEnvelope);
        }
        Ok(out)
    }

    fn read_private_bytes(&self, name: &str) -> Result<Vec<u8>, VaultError> {
        #[cfg(unix)]
        {
            self.read_private_bytes_at_with(name, || {})
        }
        #[cfg(not(unix))]
        {
            let path = self.root.join(name);
            let metadata = fs::symlink_metadata(&path).map_err(VaultError::Io)?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(VaultError::InvalidPath);
            }
            let metadata = fs::metadata(&path).map_err(VaultError::Io)?;
            if metadata.len() > MAX_ARTIFACT_BYTES as u64 {
                return Err(VaultError::InvalidEnvelope);
            }
            fs::read(&path).map_err(VaultError::Io)
        }
    }

    fn remove_private_file(&self, name: &str) -> Result<(), VaultError> {
        #[cfg(unix)]
        {
            unlinkat(self.root_dir.as_fd(), name, UnlinkatFlags::NoRemoveDir)
                .map_err(|errno| VaultError::Io(errno.into()))
        }
        #[cfg(not(unix))]
        {
            fs::remove_file(self.root.join(name)).map_err(VaultError::Io)
        }
    }

    fn unlink_name(&self, name: &str) -> Result<(), VaultError> {
        #[cfg(unix)]
        {
            match unlinkat(self.root_dir.as_fd(), name, UnlinkatFlags::NoRemoveDir) {
                Ok(()) => Ok(()),
                Err(Errno::ENOENT) => Ok(()),
                Err(errno) => Err(VaultError::Io(errno.into())),
            }
        }
        #[cfg(not(unix))]
        {
            match fs::remove_file(self.root.join(name)) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(VaultError::Io(error)),
            }
        }
    }

    fn link_name(&self, from: &str, to: &str) -> Result<(), VaultError> {
        #[cfg(unix)]
        {
            linkat(
                self.root_dir.as_fd(),
                from,
                self.root_dir.as_fd(),
                to,
                AtFlags::empty(),
            )
            .map_err(|errno| VaultError::Io(errno.into()))
        }
        #[cfg(not(unix))]
        {
            fs::hard_link(self.root.join(from), self.root.join(to)).map_err(VaultError::Io)
        }
    }

    fn rename_name(&self, from: &str, to: &str) -> Result<(), VaultError> {
        #[cfg(unix)]
        {
            renameat(self.root_dir.as_fd(), from, self.root_dir.as_fd(), to)
                .map_err(|errno| VaultError::Io(errno.into()))
        }
        #[cfg(not(unix))]
        {
            fs::rename(self.root.join(from), self.root.join(to)).map_err(VaultError::Io)
        }
    }

    fn sync_root(&self) -> Result<(), VaultError> {
        #[cfg(unix)]
        {
            self.root_dir.sync_all().map_err(VaultError::Io)
        }
        #[cfg(not(unix))]
        {
            Ok(())
        }
    }

    #[cfg(test)]
    fn sync_dir(path: &Path) -> Result<(), VaultError> {
        #[cfg(unix)]
        {
            let dir = File::open(path).map_err(VaultError::Io)?;
            dir.sync_all().map_err(VaultError::Io)?;
        }
        #[cfg(not(unix))]
        let _ = path;
        Ok(())
    }

    fn sync_root_with<F>(&self, sync_parent: &mut F) -> Result<(), VaultError>
    where
        F: FnMut(&Path) -> Result<(), VaultError>,
    {
        sync_parent(&self.root)
    }

    fn remove_rollback_backup(&self, name: Option<String>) {
        if let Some(name) = name {
            let _ = self.remove_private_file(&name);
        }
    }

    fn write_temp_file(&self, tmp_name: &str, bytes: &[u8]) -> Result<(), AtomicWriteError> {
        #[cfg(unix)]
        {
            let flags = OFlag::O_WRONLY
                | OFlag::O_CREAT
                | OFlag::O_EXCL
                | OFlag::O_NOFOLLOW
                | OFlag::O_CLOEXEC;
            let fd = openat(
                self.root_dir.as_fd(),
                tmp_name,
                flags,
                Mode::from_bits_truncate(0o600),
            )
            .map_err(|errno| match errno {
                Errno::ELOOP | Errno::ENOTDIR => {
                    AtomicWriteError::Unchanged(VaultError::InvalidPath)
                }
                other => AtomicWriteError::Unchanged(VaultError::Io(other.into())),
            })?;
            let mut file = File::from(fd);
            let result = (|| -> Result<(), VaultError> {
                file.write_all(bytes).map_err(VaultError::Io)?;
                file.sync_all().map_err(VaultError::Io)?;
                Ok(())
            })();
            if let Err(error) = result {
                let _ = unlinkat(self.root_dir.as_fd(), tmp_name, UnlinkatFlags::NoRemoveDir);
                return Err(AtomicWriteError::Unchanged(error));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let tmp_path = self.root.join(tmp_name);
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            let mut file = options
                .open(&tmp_path)
                .map_err(|error| AtomicWriteError::Unchanged(VaultError::Io(error)))?;
            let result = (|| -> Result<(), VaultError> {
                file.write_all(bytes).map_err(VaultError::Io)?;
                file.sync_all().map_err(VaultError::Io)?;
                Ok(())
            })();
            if let Err(error) = result {
                let _ = fs::remove_file(&tmp_path);
                return Err(AtomicWriteError::Unchanged(error));
            }
            Ok(())
        }
    }

    #[cfg(test)]
    fn atomic_write(&self, name: &str, bytes: &[u8]) -> Result<(), VaultError> {
        let mut sync_parent = |_path: &Path| self.sync_root();
        self.atomic_write_impl(name, bytes, false, &mut sync_parent)
            .map_err(|error| error.into_error(self))
    }

    fn atomic_write_impl<F>(
        &self,
        name: &str,
        bytes: &[u8],
        keep_committed: bool,
        sync_parent: &mut F,
    ) -> Result<(), AtomicWriteError>
    where
        F: FnMut(&Path) -> Result<(), VaultError>,
    {
        #[cfg(test)]
        if let Err(error) = fault_injection::fail_if_armed(
            &self.root.join(name),
            fault_injection::Stage::BeforeWrite,
        ) {
            return Err(AtomicWriteError::Unchanged(error));
        }
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix)
            .map_err(|_| AtomicWriteError::Unchanged(VaultError::Randomness))?;
        let encoded_suffix = data_encoding::BASE64URL_NOPAD.encode(&suffix);
        let tmp_name = format!(".tmp-{}-{encoded_suffix}", std::process::id());
        let backup_name = format!(".tmp-bak-{}-{encoded_suffix}", std::process::id());
        self.write_temp_file(&tmp_name, bytes)?;
        let target_exists = match self.path_exists(name) {
            Ok(exists) => exists,
            Err(error) => {
                let _ = self.remove_private_file(&tmp_name);
                return Err(AtomicWriteError::Unchanged(error));
            }
        };
        let backup_path = if target_exists {
            if let Err(error) = self.link_name(name, &backup_name) {
                let _ = self.remove_private_file(&tmp_name);
                return Err(AtomicWriteError::Unchanged(error));
            }
            Some(backup_name)
        } else {
            None
        };
        if let Err(error) = self.rename_name(&tmp_name, name) {
            let _ = self.remove_private_file(&tmp_name);
            if let Some(backup) = &backup_path {
                let _ = self.remove_private_file(backup);
            }
            return Err(AtomicWriteError::Unchanged(error));
        }
        #[cfg(test)]
        let injected_after_rename = fault_injection::fail_if_armed(
            &self.root.join(name),
            fault_injection::Stage::AfterRename,
        );
        #[cfg(not(test))]
        let injected_after_rename: Result<(), VaultError> = Ok(());
        let sync_result = match injected_after_rename {
            Err(error) => Err(error),
            Ok(()) => self
                .sync_root_with(sync_parent)
                .or_else(|first| self.sync_root_with(sync_parent).map_err(|_| first)),
        };
        if sync_result.is_ok() {
            if let Some(backup) = backup_path {
                let _ = self.remove_private_file(&backup);
            }
            return Ok(());
        }
        let sync_error = sync_result.expect_err("sync failure checked");
        if keep_committed {
            if let Some(backup) = backup_path {
                let _ = self.remove_private_file(&backup);
            }
            return Err(AtomicWriteError::Installed {
                error: sync_error,
                rollback_backup: None,
            });
        }
        let rollback_result = match &backup_path {
            Some(backup) => self.rename_name(backup, name),
            None => self.unlink_name(name),
        };
        match rollback_result {
            Ok(()) => {
                let _ = self.sync_root_with(sync_parent);
                if let Some(backup) = &backup_path {
                    let _ = self.remove_private_file(backup);
                }
                Err(AtomicWriteError::Unchanged(sync_error))
            }
            Err(rollback_error) => {
                // Keep the `.tmp-bak` hard link until the caller decides
                // whether the new contents are coherently committed or the
                // old contents cannot be restored.
                let _ = self.sync_root_with(sync_parent);
                Err(AtomicWriteError::Installed {
                    error: rollback_error,
                    rollback_backup: backup_path,
                })
            }
        }
    }

    fn parse_marker(bytes: &[u8], expected_artifact: &str) -> Result<StoreMarker, VaultError> {
        let version = detect_schema_version(bytes)?;
        if version != VAULT_SCHEMA_VERSION {
            return Err(VaultError::UnsupportedSchemaVersion(version));
        }
        let marker: StoreMarker =
            serde_json::from_slice(bytes).map_err(|_| VaultError::InvalidEnvelope)?;
        if marker.schema_version != VAULT_SCHEMA_VERSION || marker.generation == 0 {
            return Err(VaultError::InvalidEnvelope);
        }
        if marker.artifact != expected_artifact {
            return Err(VaultError::StoreInconsistent);
        }
        Ok(marker)
    }

    fn read_marker_if_present(&self, artifact: &str) -> Result<Option<StoreMarker>, VaultError> {
        let marker_name = Self::marker_name(artifact);
        if !self.path_exists(&marker_name)? {
            return Ok(None);
        }
        let bytes = self.read_private_bytes(&marker_name)?;
        Ok(Some(Self::parse_marker(&bytes, artifact)?))
    }

    fn load_artifact(&self, artifact: &str) -> Result<Option<LoadedArtifact>, VaultError> {
        let current_name = Self::current_name(artifact);
        let backup_name = Self::backup_name(artifact);
        let marker_name = Self::marker_name(artifact);
        let marker_exists = self.path_exists(&marker_name)?;
        let current_exists = self.path_exists(&current_name)?;
        let backup_exists = self.path_exists(&backup_name)?;
        if !marker_exists {
            if current_exists || backup_exists {
                return Err(VaultError::StoreInconsistent);
            }
            return Ok(None);
        }
        if !current_exists {
            return Err(VaultError::StoreInconsistent);
        }
        let marker_bytes = self.read_private_bytes(&marker_name)?;
        let marker = Self::parse_marker(&marker_bytes, artifact)?;
        let current = self.read_private_bytes(&current_name)?;
        let backup = if backup_exists {
            Some(self.read_private_bytes(&backup_name)?)
        } else {
            None
        };
        Ok(Some(LoadedArtifact {
            current,
            backup,
            marker,
        }))
    }

    fn commit_atomic_with<F, S>(
        &self,
        artifact: &str,
        bytes: &[u8],
        generation: u64,
        retain_backup: bool,
        validate_existing: F,
        sync_parent: &mut S,
    ) -> Result<StoreMarker, VaultError>
    where
        F: FnOnce(&StoreMarker, &[u8], Option<&[u8]>) -> Result<(), VaultError>,
        S: FnMut(&Path) -> Result<(), VaultError>,
    {
        if generation == 0 {
            return Err(VaultError::InvalidGeneration);
        }
        let current_name = Self::current_name(artifact);
        let backup_name = Self::backup_name(artifact);
        let marker_name = Self::marker_name(artifact);
        let existing_marker = self.read_marker_if_present(artifact)?;
        let current_exists = self.path_exists(&current_name)?;
        let backup_exists = self.path_exists(&backup_name)?;
        let (previous, previous_backup) = match &existing_marker {
            Some(marker) => {
                if generation <= marker.generation {
                    return Err(VaultError::NonMonotonicGeneration);
                }
                if !current_exists {
                    return Err(VaultError::StoreInconsistent);
                }
                let current = self.read_private_bytes(&current_name)?;
                let backup = if backup_exists {
                    Some(self.read_private_bytes(&backup_name)?)
                } else {
                    None
                };
                validate_existing(marker, &current, backup.as_deref())?;
                (Some(current), backup)
            }
            None => {
                if current_exists || backup_exists {
                    return Err(VaultError::StoreInconsistent);
                }
                if generation != 1 {
                    return Err(VaultError::NonMonotonicGeneration);
                }
                (None, None)
            }
        };
        if retain_backup {
            if let Some(old) = &previous {
                self.atomic_write_impl(&backup_name, old, false, sync_parent)
                    .map_err(|error| error.into_error(self))?;
            }
        } else {
            // Passphrase rewraps must not leave the old wrapped-key envelope
            // behind: it still unwraps with the superseded passphrase. Remove
            // any retained backup before publishing the new envelope and fail
            // closed if it cannot be removed.
            if backup_exists {
                self.remove_private_file(&backup_name)?;
                self.sync_root_with(sync_parent)?;
            }
        }
        let mut current_rollback_backup = None;
        let current_installed =
            match self.atomic_write_impl(&current_name, bytes, false, sync_parent) {
                Ok(()) => false,
                Err(AtomicWriteError::Unchanged(error)) => {
                    let _ =
                        self.restore_file(&backup_name, previous_backup.as_deref(), sync_parent);
                    return Err(error);
                }
                // The new current artifact is live even though its directory
                // sync failed and rollback did not restore the old contents.
                // Roll forward so current and marker stay coherent instead of
                // returning from a mixed-generation store.
                Err(AtomicWriteError::Installed {
                    error: _,
                    rollback_backup,
                }) => {
                    current_rollback_backup = rollback_backup;
                    true
                }
            };
        let marker = StoreMarker {
            schema_version: VAULT_SCHEMA_VERSION,
            artifact: artifact.to_string(),
            generation,
        };
        let marker_bytes = serde_json::to_vec(&marker).map_err(|_| VaultError::InvalidEnvelope)?;
        match self.atomic_write_impl(&marker_name, &marker_bytes, current_installed, sync_parent) {
            Ok(()) => {
                self.remove_rollback_backup(current_rollback_backup);
                Ok(marker)
            }
            // The marker and current artifact are both live at the new
            // generation; a sync failure that could not be rolled back still
            // leaves a coherent committed store. The hidden backup is safe to
            // remove: retained backups live in `.vault.bak`, and wrapped-key
            // commits must never retain an old wrapped envelope.
            Err(AtomicWriteError::Installed {
                error: _,
                rollback_backup,
            }) => {
                self.remove_rollback_backup(current_rollback_backup);
                self.remove_rollback_backup(rollback_backup);
                Ok(marker)
            }
            Err(AtomicWriteError::Unchanged(error)) => {
                // The marker retained the previous generation (or absence).
                // Restore the previous current artifact so the old marker is
                // paired with old data even under persistent sync failure.
                if self.restore_previous_current(&current_name, previous.as_deref(), sync_parent) {
                    let _ =
                        self.restore_file(&backup_name, previous_backup.as_deref(), sync_parent);
                    self.remove_rollback_backup(current_rollback_backup);
                    return Err(error);
                }
                // The old current artifact could not be restored; publish the
                // new marker so the new generation stays coherent rather than
                // returning an error from a mixed-generation store.
                match self.atomic_write_impl(&marker_name, &marker_bytes, true, sync_parent) {
                    Ok(()) => {
                        self.remove_rollback_backup(current_rollback_backup);
                        Ok(marker)
                    }
                    Err(AtomicWriteError::Installed {
                        error: _,
                        rollback_backup,
                    }) => {
                        self.remove_rollback_backup(current_rollback_backup);
                        self.remove_rollback_backup(rollback_backup);
                        Ok(marker)
                    }
                    Err(AtomicWriteError::Unchanged(retry_error)) => {
                        if self.restore_previous_current(
                            &current_name,
                            previous.as_deref(),
                            sync_parent,
                        ) {
                            let _ = self.restore_file(
                                &backup_name,
                                previous_backup.as_deref(),
                                sync_parent,
                            );
                            self.remove_rollback_backup(current_rollback_backup);
                            Err(error)
                        } else {
                            // Terminal failure: old contents cannot be
                            // restored. Retained-backup data keeps the only
                            // preserved `.tmp-bak` copy; wrapped-key commits
                            // still discard it to preserve the no-old-backup
                            // invariant.
                            if !retain_backup {
                                self.remove_rollback_backup(current_rollback_backup);
                            }
                            Err(retry_error)
                        }
                    }
                }
            }
        }
    }

    fn restore_file<S>(&self, name: &str, previous: Option<&[u8]>, sync_parent: &mut S) -> bool
    where
        S: FnMut(&Path) -> Result<(), VaultError>,
    {
        match previous {
            Some(bytes) => !matches!(
                self.atomic_write_impl(name, bytes, true, sync_parent),
                Err(AtomicWriteError::Unchanged(_))
            ),
            None => match self.unlink_name(name) {
                Ok(()) => {
                    let _ = self.sync_root_with(sync_parent);
                    true
                }
                Err(_) => false,
            },
        }
    }

    fn restore_previous_current<S>(
        &self,
        current_name: &str,
        previous: Option<&[u8]>,
        sync_parent: &mut S,
    ) -> bool
    where
        S: FnMut(&Path) -> Result<(), VaultError>,
    {
        match previous {
            Some(old) => !matches!(
                self.atomic_write_impl(current_name, old, true, sync_parent),
                Err(AtomicWriteError::Unchanged(_))
            ),
            None => match self.unlink_name(current_name) {
                Ok(()) => {
                    let _ = self.sync_root_with(sync_parent);
                    true
                }
                Err(_) => false,
            },
        }
    }

    fn commit_atomic<F>(
        &self,
        artifact: &str,
        bytes: &[u8],
        generation: u64,
        retain_backup: bool,
        validate_existing: F,
    ) -> Result<StoreMarker, VaultError>
    where
        F: FnOnce(&StoreMarker, &[u8], Option<&[u8]>) -> Result<(), VaultError>,
    {
        let mut sync_parent = |_path: &Path| self.sync_root();
        self.commit_atomic_with(
            artifact,
            bytes,
            generation,
            retain_backup,
            validate_existing,
            &mut sync_parent,
        )
    }

    fn validate_data_artifact(
        namespace: KeyNamespace,
        marker: &StoreMarker,
        current: &[u8],
        backup: Option<&[u8]>,
    ) -> Result<DataEnvelope, VaultError> {
        let envelope = DataEnvelope::from_bytes(current)?;
        if envelope.namespace != namespace {
            return Err(VaultError::NamespaceMismatch);
        }
        if envelope.generation < marker.generation {
            return Err(VaultError::RollbackDetected);
        }
        if envelope.generation > marker.generation {
            return Err(VaultError::StoreInconsistent);
        }
        if let Some(backup_bytes) = backup {
            let backup_envelope = DataEnvelope::from_bytes(backup_bytes)?;
            if backup_envelope.namespace != namespace
                || backup_envelope.generation > marker.generation
            {
                return Err(VaultError::StoreInconsistent);
            }
        }
        Ok(envelope)
    }

    fn validate_wrapped_key_artifact(
        marker: &StoreMarker,
        current: &[u8],
        backup: Option<&[u8]>,
    ) -> Result<WrappedVaultKey, VaultError> {
        let wrapped = WrappedVaultKey::from_bytes(current)?;
        if wrapped.generation < marker.generation {
            return Err(VaultError::RollbackDetected);
        }
        if wrapped.generation > marker.generation {
            return Err(VaultError::StoreInconsistent);
        }
        if backup.is_some() {
            return Err(VaultError::StoreInconsistent);
        }
        Ok(wrapped)
    }

    /// Load a data envelope for a namespace after marker and backup rollback
    /// checks.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::RollbackDetected`] when the stored envelope is
    /// older than its marker, [`VaultError::StoreInconsistent`] for missing or
    /// inconsistent files, and validation or I/O errors otherwise.
    pub fn load_data(&self, namespace: KeyNamespace) -> Result<Option<StoredData>, VaultError> {
        let Some(loaded) = self.load_artifact(namespace.artifact())? else {
            return Ok(None);
        };
        let LoadedArtifact {
            current,
            backup,
            marker,
        } = loaded;
        let envelope =
            Self::validate_data_artifact(namespace, &marker, &current, backup.as_deref())?;
        Ok(Some(StoredData { envelope, marker }))
    }

    /// Atomically store a data envelope, retaining the previous envelope as an
    /// encrypted backup and committing the marker last.
    ///
    /// The write is rejected unless the generation advances monotonically and
    /// the first generation is 1.
    ///
    /// # Errors
    ///
    /// Returns validation, non-monotonic, consistency, permission or I/O
    /// errors.
    pub fn store_data_atomic(&self, envelope: &DataEnvelope) -> Result<StoreMarker, VaultError> {
        let mut sync_parent = |_path: &Path| self.sync_root();
        self.store_data_atomic_with(envelope, &mut sync_parent)
    }

    fn store_data_atomic_with<S>(
        &self,
        envelope: &DataEnvelope,
        sync_parent: &mut S,
    ) -> Result<StoreMarker, VaultError>
    where
        S: FnMut(&Path) -> Result<(), VaultError>,
    {
        envelope.validate_metadata()?;
        let bytes = envelope.to_bytes()?;
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(VaultError::InvalidEnvelope);
        }
        let namespace = envelope.namespace;
        self.commit_atomic_with(
            namespace.artifact(),
            &bytes,
            envelope.generation,
            true,
            |marker, current, backup| {
                Self::validate_data_artifact(namespace, marker, current, backup).map(|_| ())
            },
            sync_parent,
        )
    }

    /// Roll back a data artifact one generation to its retained backup.
    ///
    /// This is used when a commit spans this store and an external rollback
    /// anchor: if writing the anchor fails or an interrupted commit leaves the
    /// anchor one generation behind, the newly stored envelope and marker are
    /// reverted so the anchored generation stays usable. A generation-1
    /// artifact is removed because it has no backup and no prior data artifact
    /// existed.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::StoreInconsistent`] when the current artifact and
    /// marker do not match `expected_generation` or the backup is missing or
    /// does not hold the previous generation, and I/O or validation errors
    /// otherwise.
    pub fn rollback_data_generation(
        &self,
        namespace: KeyNamespace,
        expected_generation: u64,
    ) -> Result<(), VaultError> {
        if expected_generation == 0 {
            return Err(VaultError::InvalidGeneration);
        }
        let artifact = namespace.artifact();
        let Some(loaded) = self.load_artifact(artifact)? else {
            return Err(VaultError::StoreInconsistent);
        };
        if loaded.marker.generation != expected_generation {
            return Err(VaultError::StoreInconsistent);
        }
        let current = DataEnvelope::from_bytes(&loaded.current)?;
        if current.namespace != namespace || current.generation != expected_generation {
            return Err(VaultError::StoreInconsistent);
        }
        let current_name = Self::current_name(artifact);
        let backup_name = Self::backup_name(artifact);
        let marker_name = Self::marker_name(artifact);
        let previous_generation = expected_generation - 1;
        if previous_generation == 0 {
            self.remove_private_file(&current_name)?;
            if self.path_exists(&backup_name)? {
                self.remove_private_file(&backup_name)?;
            }
            self.remove_private_file(&marker_name)?;
            self.sync_root()?;
            return Ok(());
        }
        let backup_bytes = loaded.backup.ok_or(VaultError::StoreInconsistent)?;
        let backup = DataEnvelope::from_bytes(&backup_bytes)?;
        if backup.namespace != namespace || backup.generation != previous_generation {
            return Err(VaultError::StoreInconsistent);
        }
        let mut sync_parent = |_path: &Path| self.sync_root();
        let mut sync_error = None;
        match self.atomic_write_impl(&current_name, &backup_bytes, true, &mut sync_parent) {
            Ok(()) => {}
            Err(AtomicWriteError::Unchanged(error)) => return Err(error),
            Err(AtomicWriteError::Installed {
                error,
                rollback_backup,
            }) => {
                self.remove_rollback_backup(rollback_backup);
                sync_error = Some(error);
            }
        }
        let marker = StoreMarker {
            schema_version: VAULT_SCHEMA_VERSION,
            artifact: artifact.to_string(),
            generation: previous_generation,
        };
        let marker_bytes = serde_json::to_vec(&marker).map_err(|_| VaultError::InvalidEnvelope)?;
        match self.atomic_write_impl(&marker_name, &marker_bytes, true, &mut sync_parent) {
            Ok(()) => {}
            Err(AtomicWriteError::Unchanged(error)) => {
                let _ =
                    self.atomic_write_impl(&current_name, &loaded.current, true, &mut sync_parent);
                return Err(error);
            }
            Err(AtomicWriteError::Installed {
                error,
                rollback_backup,
            }) => {
                self.remove_rollback_backup(rollback_backup);
                if sync_error.is_none() {
                    sync_error = Some(error);
                }
            }
        }
        match sync_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Load a wrapped-key envelope after marker and backup rollback checks.
    ///
    /// # Errors
    ///
    /// Returns rollback, consistency, validation or I/O errors.
    pub fn load_wrapped_key(&self) -> Result<Option<StoredWrappedKey>, VaultError> {
        let Some(loaded) = self.load_artifact(KEY_ARTIFACT)? else {
            return Ok(None);
        };
        let LoadedArtifact {
            current,
            backup,
            marker,
        } = loaded;
        let wrapped = Self::validate_wrapped_key_artifact(&marker, &current, backup.as_deref())?;
        Ok(Some(StoredWrappedKey { wrapped, marker }))
    }

    /// Atomically store a wrapped-key envelope with marker rollback
    /// protection and without retaining the superseded envelope as a backup.
    ///
    /// A passphrase rewrap advances the wrapped-key generation with a new
    /// passphrase. Keeping the previous wrapped envelope as `vault-key.vault.bak`
    /// would leave the old passphrase able to unwrap the same vault key, so the
    /// wrapped-key artifact never retains a backup envelope.
    ///
    /// # Errors
    ///
    /// Returns validation, non-monotonic, consistency, permission or I/O
    /// errors.
    pub fn store_wrapped_key_atomic(
        &self,
        wrapped: &WrappedVaultKey,
    ) -> Result<StoreMarker, VaultError> {
        let bytes = wrapped.to_bytes()?;
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(VaultError::InvalidEnvelope);
        }
        self.commit_atomic(
            KEY_ARTIFACT,
            &bytes,
            wrapped.generation,
            false,
            |marker, current, backup| {
                Self::validate_wrapped_key_artifact(marker, current, backup).map(|_| ())
            },
        )
    }
}

#[cfg(test)]
mod fault_injection {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    use crate::error::VaultError;

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) enum Stage {
        BeforeWrite,
        AfterRename,
    }

    thread_local! {
        static PENDING: RefCell<Vec<(PathBuf, Stage)>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn arm(path: &Path, stage: Stage) {
        PENDING.with(|pending| {
            pending.borrow_mut().push((path.to_path_buf(), stage));
        });
    }

    pub(super) fn fail_if_armed(path: &Path, stage: Stage) -> Result<(), VaultError> {
        let armed = PENDING.with(|pending| {
            let mut pending = pending.borrow_mut();
            if let Some(index) = pending
                .iter()
                .position(|(armed_path, armed_stage)| armed_path == path && *armed_stage == stage)
            {
                pending.remove(index);
                true
            } else {
                false
            }
        });
        if armed {
            Err(VaultError::Io(std::io::Error::other(
                "injected atomic write failure",
            )))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(tag: &str) -> Self {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "mxcat-totp-vault-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn test_passphrase() -> SecretString {
        SecretString::from("synthetic vault test passphrase not a secret")
    }

    fn other_passphrase() -> SecretString {
        SecretString::from("synthetic other vault test passphrase not a secret")
    }

    fn assert_no_temp_files(root: &Path) {
        let leftovers: Vec<String> = fs::read_dir(root)
            .expect("read root")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary files leaked: {leftovers:?}"
        );
    }

    fn assert_clean_vault_root(root: &Path) {
        let entries: Vec<String> = fs::read_dir(root)
            .expect("read root")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        for name in &entries {
            assert!(
                matches!(
                    name.as_str(),
                    "totp.lock"
                        | "vault-key.vault"
                        | "vault-key.vault.bak"
                        | "vault-key.vault.meta"
                        | "totp.vault"
                        | "totp.vault.bak"
                        | "totp.vault.meta"
                ),
                "unexpected vault root entry: {name}"
            );
        }
    }

    #[cfg(unix)]
    fn running_as_root(path: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(path).expect("metadata").uid() == 0
    }

    #[cfg(unix)]
    fn set_dir_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    #[test]
    fn injected_post_rename_sync_failure_keeps_marker_and_current_coherent() {
        let dir = TestDir::new("sync-marker");
        let store = VaultStore::open(&dir.path).expect("open");
        let vault = PassphraseVault::create(&test_passphrase()).expect("vault");
        let envelope1 = vault
            .seal_data(KeyNamespace::Totp, 1, b"one")
            .expect("seal1");
        let envelope2 = vault
            .seal_data(KeyNamespace::Totp, 2, b"two")
            .expect("seal2");
        let mut sync = VaultStore::sync_dir;
        store
            .store_data_atomic_with(&envelope1, &mut sync)
            .expect("store gen1");

        // Backup and current writes sync successfully; the marker write and
        // every rollback/retry sync afterwards fail.
        let calls = Cell::new(0usize);
        let mut fail_marker_sync = |path: &Path| {
            let call = calls.get() + 1;
            calls.set(call);
            if call >= 3 {
                Err(VaultError::Io(std::io::Error::other(
                    "injected sync_dir failure",
                )))
            } else {
                VaultStore::sync_dir(path)
            }
        };
        let error = store
            .store_data_atomic_with(&envelope2, &mut fail_marker_sync)
            .expect_err("marker sync failure must fail the commit");
        assert!(matches!(error, VaultError::Io(_)));

        let loaded = store
            .load_data(KeyNamespace::Totp)
            .expect("load")
            .expect("previous generation remains");
        assert_eq!(loaded.envelope, envelope1);
        assert_eq!(loaded.marker.generation, 1);
        assert_eq!(
            fs::read(store.current_path("totp")).expect("current"),
            envelope1.to_bytes().expect("bytes")
        );
        assert_eq!(
            serde_json::from_slice::<StoreMarker>(
                &fs::read(store.marker_path("totp")).expect("marker")
            )
            .expect("marker json")
            .generation,
            1
        );
        assert_no_temp_files(&dir.path);
        assert_clean_vault_root(&dir.path);

        let mut sync = VaultStore::sync_dir;
        store
            .store_data_atomic_with(&envelope2, &mut sync)
            .expect("retry gen2");
        loaded_check(&store, &envelope2, 2);
        assert_no_temp_files(&dir.path);
        assert_clean_vault_root(&dir.path);
    }

    #[test]
    fn injected_post_rename_sync_failure_removes_first_generation_artifacts() {
        let dir = TestDir::new("sync-first");
        let store = VaultStore::open(&dir.path).expect("open");
        let vault = PassphraseVault::create(&test_passphrase()).expect("vault");
        let envelope1 = vault
            .seal_data(KeyNamespace::Totp, 1, b"one")
            .expect("seal1");

        // Current write syncs; marker write and every rollback sync fail.
        let calls = Cell::new(0usize);
        let mut fail_marker_sync = |path: &Path| {
            let call = calls.get() + 1;
            calls.set(call);
            if call >= 2 {
                Err(VaultError::Io(std::io::Error::other(
                    "injected sync_dir failure",
                )))
            } else {
                VaultStore::sync_dir(path)
            }
        };
        let error = store
            .store_data_atomic_with(&envelope1, &mut fail_marker_sync)
            .expect_err("marker sync failure must fail the commit");
        assert!(matches!(error, VaultError::Io(_)));
        assert!(
            store
                .load_data(KeyNamespace::Totp)
                .expect("load empty")
                .is_none()
        );
        assert!(!store.current_path("totp").exists());
        assert!(!store.marker_path("totp").exists());
        assert_no_temp_files(&dir.path);
        assert_clean_vault_root(&dir.path);
    }

    #[cfg(unix)]
    #[test]
    fn injected_current_sync_and_rollback_failure_rolls_forward_marker() {
        let dir = TestDir::new("sync-current-rollback");
        let store = VaultStore::open(&dir.path).expect("open");
        if running_as_root(&dir.path) {
            return;
        }
        let vault = PassphraseVault::create(&test_passphrase()).expect("vault");
        let envelope1 = vault
            .seal_data(KeyNamespace::Totp, 1, b"one")
            .expect("seal1");
        let envelope2 = vault
            .seal_data(KeyNamespace::Totp, 2, b"two")
            .expect("seal2");
        let mut sync = VaultStore::sync_dir;
        store
            .store_data_atomic_with(&envelope1, &mut sync)
            .expect("store gen1");

        // Backup write syncs; the current write's sync fails and the parent
        // directory is read-only for its rollback rename, leaving the new
        // current artifact live with a preserved `.tmp-bak`. The rollback-error
        // sync restores permissions so the marker write can commit forward.
        let calls = Cell::new(0usize);
        let mut fail_current_sync = |path: &Path| {
            let call = calls.get() + 1;
            calls.set(call);
            match call {
                2 => {
                    set_dir_mode(path, 0o500);
                    Err(VaultError::Io(std::io::Error::other(
                        "injected current sync failure",
                    )))
                }
                3 => Err(VaultError::Io(std::io::Error::other(
                    "injected current sync retry failure",
                ))),
                4 => {
                    set_dir_mode(path, 0o700);
                    VaultStore::sync_dir(path)
                }
                _ => VaultStore::sync_dir(path),
            }
        };
        let marker = store
            .store_data_atomic_with(&envelope2, &mut fail_current_sync)
            .expect("current rollback failure must roll forward coherently");
        assert_eq!(marker.generation, 2);
        loaded_check(&store, &envelope2, 2);
        assert_eq!(
            fs::read(store.backup_path("totp")).expect("artifact backup"),
            envelope1.to_bytes().expect("bytes")
        );
        assert_no_temp_files(&dir.path);
        assert_clean_vault_root(&dir.path);
    }

    #[cfg(unix)]
    #[test]
    fn injected_marker_sync_and_rollback_failure_keeps_committed_generation() {
        let dir = TestDir::new("sync-marker-rollback");
        let store = VaultStore::open(&dir.path).expect("open");
        if running_as_root(&dir.path) {
            return;
        }
        let vault = PassphraseVault::create(&test_passphrase()).expect("vault");
        let envelope1 = vault
            .seal_data(KeyNamespace::Totp, 1, b"one")
            .expect("seal1");
        let envelope2 = vault
            .seal_data(KeyNamespace::Totp, 2, b"two")
            .expect("seal2");
        let mut sync = VaultStore::sync_dir;
        store
            .store_data_atomic_with(&envelope1, &mut sync)
            .expect("store gen1");

        // Backup and current writes sync; the marker write's sync fails and
        // the parent directory is read-only for its rollback rename, leaving
        // the new marker live next to the new current artifact.
        let calls = Cell::new(0usize);
        let mut fail_marker_sync = |path: &Path| {
            let call = calls.get() + 1;
            calls.set(call);
            match call {
                3 => {
                    set_dir_mode(path, 0o500);
                    Err(VaultError::Io(std::io::Error::other(
                        "injected marker sync failure",
                    )))
                }
                4 => Err(VaultError::Io(std::io::Error::other(
                    "injected marker sync retry failure",
                ))),
                5 => {
                    set_dir_mode(path, 0o700);
                    VaultStore::sync_dir(path)
                }
                _ => VaultStore::sync_dir(path),
            }
        };
        let marker = store
            .store_data_atomic_with(&envelope2, &mut fail_marker_sync)
            .expect("marker rollback failure must keep committed generation");
        assert_eq!(marker.generation, 2);
        loaded_check(&store, &envelope2, 2);
        assert_eq!(
            fs::read(store.backup_path("totp")).expect("artifact backup"),
            envelope1.to_bytes().expect("bytes")
        );
        assert_no_temp_files(&dir.path);
        assert_clean_vault_root(&dir.path);
    }

    #[cfg(unix)]
    #[test]
    fn injected_wrapped_key_sync_and_rollback_failure_discards_old_envelope() {
        let dir = TestDir::new("sync-wrapped-rollback");
        let store = VaultStore::open(&dir.path).expect("open");
        if running_as_root(&dir.path) {
            return;
        }
        let vault = PassphraseVault::create(&test_passphrase()).expect("vault");
        let wrapped1 = vault.wrapped().clone();
        let wrapped2 = vault.rewrap(&other_passphrase(), 2).expect("rewrap2");
        store
            .store_wrapped_key_atomic(&wrapped1)
            .expect("store key1");

        // No retained artifact backup exists for wrapped keys. The current
        // write's sync and rollback fail, leaving both the new wrapped key and
        // a hidden `.tmp-bak` with the old wrapped key; rolling forward the
        // marker must remove that hidden old passphrase-wrapped envelope.
        let calls = Cell::new(0usize);
        let mut fail_current_sync = |path: &Path| {
            let call = calls.get() + 1;
            calls.set(call);
            match call {
                1 => {
                    set_dir_mode(path, 0o500);
                    Err(VaultError::Io(std::io::Error::other(
                        "injected wrapped-key sync failure",
                    )))
                }
                2 => Err(VaultError::Io(std::io::Error::other(
                    "injected wrapped-key sync retry failure",
                ))),
                3 => {
                    set_dir_mode(path, 0o700);
                    VaultStore::sync_dir(path)
                }
                _ => VaultStore::sync_dir(path),
            }
        };
        let marker = store
            .commit_atomic_with(
                KEY_ARTIFACT,
                &wrapped2.to_bytes().expect("wrapped2 bytes"),
                2,
                false,
                |marker, current, backup| {
                    VaultStore::validate_wrapped_key_artifact(marker, current, backup).map(|_| ())
                },
                &mut fail_current_sync,
            )
            .expect("wrapped-key rollback failure must roll forward coherently");
        assert_eq!(marker.generation, 2);
        let loaded = store
            .load_wrapped_key()
            .expect("load wrapped")
            .expect("present");
        assert_eq!(loaded.wrapped, wrapped2);
        assert_eq!(loaded.marker.generation, 2);
        assert!(matches!(
            PassphraseVault::unlock(&test_passphrase(), &loaded.wrapped),
            Err(VaultError::AuthenticationFailed)
        ));
        PassphraseVault::unlock(&other_passphrase(), &loaded.wrapped)
            .expect("new passphrase unlocks current wrapped key");

        let old_bytes = wrapped1.to_bytes().expect("wrapped1 bytes");
        let mut parsed_wrapped = false;
        for entry in fs::read_dir(&dir.path).expect("read root") {
            let entry = entry.expect("entry");
            let bytes = fs::read(entry.path()).expect("read entry");
            assert_ne!(bytes, old_bytes, "old wrapped key file leaked");
            if let Ok(wrapped) = serde_json::from_slice::<WrappedVaultKey>(&bytes) {
                parsed_wrapped = true;
                assert!(
                    PassphraseVault::unlock(&test_passphrase(), &wrapped).is_err(),
                    "old passphrase still unlocks a vault file"
                );
            }
        }
        assert!(parsed_wrapped, "current wrapped key must be present");
        assert_no_temp_files(&dir.path);
        assert_clean_vault_root(&dir.path);
    }

    #[test]
    fn oversized_data_and_wrapped_key_envelopes_are_rejected_without_changing_store() {
        let dir = TestDir::new("oversized");
        let store = VaultStore::open(&dir.path).expect("open");
        let vault = PassphraseVault::create(&test_passphrase()).expect("vault");
        let envelope1 = vault
            .seal_data(KeyNamespace::Totp, 1, b"one")
            .expect("seal1");
        let wrapped1 = vault.wrapped().clone();
        let mut sync = VaultStore::sync_dir;
        store
            .store_data_atomic_with(&envelope1, &mut sync)
            .expect("store gen1");
        store
            .store_wrapped_key_atomic(&wrapped1)
            .expect("store key1");

        let oversized_envelope = DataEnvelope {
            schema_version: VAULT_SCHEMA_VERSION,
            namespace: KeyNamespace::Totp,
            generation: 2,
            aead: AeadAlgorithm::XChaCha20Poly1305,
            nonce: envelope1.nonce.clone(),
            ciphertext: "A".repeat(MAX_ARTIFACT_BYTES),
        };
        assert!(
            oversized_envelope.to_bytes().expect("bytes").len() > MAX_ARTIFACT_BYTES,
            "test envelope must exceed artifact limit"
        );
        assert!(matches!(
            store.store_data_atomic(&oversized_envelope),
            Err(VaultError::InvalidEnvelope)
        ));

        let oversized_wrapped = WrappedVaultKey {
            generation: 2,
            ciphertext: "A".repeat(MAX_ARTIFACT_BYTES),
            ..wrapped1.clone()
        };
        assert!(
            oversized_wrapped.to_bytes().expect("bytes").len() > MAX_ARTIFACT_BYTES,
            "test wrapped key must exceed artifact limit"
        );
        assert!(matches!(
            store.store_wrapped_key_atomic(&oversized_wrapped),
            Err(VaultError::InvalidEnvelope)
        ));

        loaded_check(&store, &envelope1, 1);
        assert_eq!(
            fs::read(store.current_path("totp")).expect("current"),
            envelope1.to_bytes().expect("bytes")
        );
        assert!(!store.backup_path("totp").exists());
        let loaded_key = store
            .load_wrapped_key()
            .expect("load wrapped")
            .expect("present");
        assert_eq!(loaded_key.wrapped, wrapped1);
        assert_eq!(loaded_key.marker.generation, 1);
        assert_no_temp_files(&dir.path);
        assert_clean_vault_root(&dir.path);
    }

    fn loaded_check(store: &VaultStore, expected: &DataEnvelope, generation: u64) {
        let loaded = store
            .load_data(KeyNamespace::Totp)
            .expect("load")
            .expect("present");
        assert_eq!(loaded.envelope, *expected);
        assert_eq!(loaded.marker.generation, generation);
    }

    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[cfg(unix)]
    fn temp_root(tag: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "mxcat-vault-unit-{}-{}-{}",
            std::process::id(),
            tag,
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).expect("create temp dir");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("chmod temp dir");
        root
    }

    #[cfg(unix)]
    #[test]
    fn owner_and_descriptor_swap_checks_fail_closed() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = temp_root("owner-swap");
        let store = VaultStore::open(&root).expect("open store");
        let name = "probe.vault";
        store
            .atomic_write(name, b"ORIGINAL VALIDATED CONTENT")
            .expect("write probe");

        let real_uid = geteuid().as_raw();
        super::test_hooks::set_effective_uid(Some(real_uid.wrapping_add(1)));
        let open_result = VaultStore::open(&root);
        let read_result = store.read_private_bytes(name);
        super::test_hooks::set_effective_uid(None);
        assert!(matches!(open_result, Err(VaultError::InsecurePermissions)));
        assert!(matches!(read_result, Err(VaultError::InsecurePermissions)));

        let swapped = root.join("swapped-target");
        fs::write(&swapped, b"SWAPPED CONTENT MUST NOT BE READ").expect("write swapped");
        fs::set_permissions(&swapped, fs::Permissions::from_mode(0o600)).expect("chmod swapped");
        let original = store
            .read_private_bytes_at_with(name, || {
                fs::remove_file(root.join(name)).expect("remove original");
                symlink(&swapped, root.join(name)).expect("swap to symlink");
            })
            .expect("read original opened descriptor");
        assert_eq!(&original[..], b"ORIGINAL VALIDATED CONTENT");
        assert!(matches!(
            store.read_private_bytes(name),
            Err(VaultError::InvalidPath)
        ));
        let _ = fs::remove_dir_all(&root);
    }

    fn assert_failed_commit_restores_state(target: &str, stage: fault_injection::Stage) {
        let dir = TestDir::new(target);
        let store = VaultStore::open(&dir.path).expect("open store");
        let key = VaultKey::generate().expect("key");
        let envelope1 = key
            .seal(KeyNamespace::Totp, 1, b"synthetic generation one")
            .expect("seal1");
        let envelope2 = key
            .seal(KeyNamespace::Totp, 2, b"synthetic generation two")
            .expect("seal2");
        let envelope3 = key
            .seal(KeyNamespace::Totp, 3, b"synthetic generation three")
            .expect("seal3");
        store.store_data_atomic(&envelope1).expect("store1");
        store.store_data_atomic(&envelope2).expect("store2");

        let current = store.current_path("totp");
        let backup = store.backup_path("totp");
        let marker = store.marker_path("totp");
        let current_bytes = fs::read(&current).expect("read current");
        let backup_bytes = fs::read(&backup).expect("read backup");
        let marker_bytes = fs::read(&marker).expect("read marker");
        let armed_path = match target {
            "current" => current.clone(),
            "backup" => backup.clone(),
            "marker" => marker.clone(),
            other => panic!("unknown fault target {other}"),
        };
        fault_injection::arm(&armed_path, stage);
        assert!(matches!(
            store.store_data_atomic(&envelope3),
            Err(VaultError::Io(_))
        ));

        assert_eq!(fs::read(&current).expect("read current"), current_bytes);
        assert_eq!(fs::read(&backup).expect("read backup"), backup_bytes);
        assert_eq!(fs::read(&marker).expect("read marker"), marker_bytes);
        let loaded = store
            .load_data(KeyNamespace::Totp)
            .expect("load after failure")
            .expect("present");
        assert_eq!(loaded.envelope, envelope2);
        assert_eq!(loaded.marker.generation, 2);

        store
            .rollback_data_generation(KeyNamespace::Totp, 2)
            .expect("rollback prior generation");
        let rolled_back = store
            .load_data(KeyNamespace::Totp)
            .expect("load after rollback")
            .expect("present");
        assert_eq!(rolled_back.envelope, envelope1);
        assert_eq!(rolled_back.marker.generation, 1);
    }

    #[test]
    fn failed_current_write_restores_backup_and_current() {
        assert_failed_commit_restores_state("current", fault_injection::Stage::BeforeWrite);
        assert_failed_commit_restores_state("current", fault_injection::Stage::AfterRename);
    }

    #[test]
    fn failed_marker_write_restores_backup_current_and_marker() {
        assert_failed_commit_restores_state("marker", fault_injection::Stage::BeforeWrite);
        assert_failed_commit_restores_state("marker", fault_injection::Stage::AfterRename);
    }

    #[test]
    fn failed_backup_write_restores_previous_state() {
        assert_failed_commit_restores_state("backup", fault_injection::Stage::BeforeWrite);
        assert_failed_commit_restores_state("backup", fault_injection::Stage::AfterRename);
    }

    #[test]
    fn transient_commit_failure_restores_backups_coherently() {
        let dir = TestDir::new("transient-commit-backup");
        let store = VaultStore::open(&dir.path).expect("open store");
        let key = VaultKey::generate().expect("key");
        let envelope1 = key
            .seal(KeyNamespace::Totp, 1, b"synthetic generation one")
            .expect("seal1");
        let envelope2 = key
            .seal(KeyNamespace::Totp, 2, b"synthetic generation two")
            .expect("seal2");
        let envelope3 = key
            .seal(KeyNamespace::Totp, 3, b"synthetic generation three")
            .expect("seal3");
        store.store_data_atomic(&envelope1).expect("store1");
        store.store_data_atomic(&envelope2).expect("store2");

        let current = store.current_path("totp");
        let backup = store.backup_path("totp");
        let marker = store.marker_path("totp");
        let current_bytes = fs::read(&current).expect("read current");
        let backup_bytes = fs::read(&backup).expect("read backup");
        let marker_bytes = fs::read(&marker).expect("read marker");
        let calls = Cell::new(0usize);
        let mut transient_sync = |path: &Path| {
            let call = calls.get() + 1;
            calls.set(call);
            match call {
                3 | 4 => Err(VaultError::Io(std::io::Error::other(
                    "injected transient marker sync failure",
                ))),
                5 => {
                    fault_injection::arm(&current, fault_injection::Stage::BeforeWrite);
                    fault_injection::arm(&marker, fault_injection::Stage::BeforeWrite);
                    VaultStore::sync_dir(path)
                }
                _ => VaultStore::sync_dir(path),
            }
        };
        assert!(matches!(
            store.store_data_atomic_with(&envelope3, &mut transient_sync),
            Err(VaultError::Io(_))
        ));

        assert_eq!(fs::read(&current).expect("read current"), current_bytes);
        assert_eq!(fs::read(&backup).expect("read backup"), backup_bytes);
        assert_eq!(fs::read(&marker).expect("read marker"), marker_bytes);
        loaded_check(&store, &envelope2, 2);
        store
            .rollback_data_generation(KeyNamespace::Totp, 2)
            .expect("retained backup must hold the prior generation");
        loaded_check(&store, &envelope1, 1);
    }
}
