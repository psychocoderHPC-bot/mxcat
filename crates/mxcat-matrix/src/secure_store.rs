// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Fail-closed credential storage primitives.
//!
//! Production builds never fall back to plaintext files. The only production
//! backend implemented in this crate is a passphrase-derived encrypted file
//! store with private directories (0700), private files (0600) and atomic
//! replacement. An OS keyring (Linux Secret Service) can be added later behind
//! the [`KeyProvider`] and [`SecureStore`] traits without changing callers.
//!
//! The passphrase construction below uses PBKDF2-HMAC-SHA256 for key
//! derivation, an HMAC-SHA256 counter-mode keystream for confidentiality and
//! encrypt-then-MAC with HMAC-SHA256 for integrity. It is intentionally
//! self-contained because this crate may only use dependencies already present
//! in the workspace lockfile. Prefer an OS-protected random key where a future
//! approved dependency provides Secret Service integration.
//!
//! **Secret Service limitation.** No Linux Secret Service, keyring or TPM
//! dependency is approved in this workspace lockfile, so no keyring backend is
//! implemented here. Production behavior fails closed: a non-empty passphrase
//! must be available at process start (for example through a systemd
//! credential, a protected stdin prompt or an operator-supplied secret file
//! descriptor). The passphrase and derived keys are never accepted on the
//! command line, never persisted in plaintext and never logged. Unattended
//! startup requires provisioning the passphrase through such an OS-protected
//! channel before launching the daemon; when it is unavailable startup fails
//! instead of writing plaintext. The passphrase-based HMAC keystream is a
//! self-contained construction, not a substitute for a reviewed AEAD keyring
//! backend.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};
use thiserror::Error;

/// Minimum PBKDF2 iteration count accepted by the production constructor.
pub const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
/// Maximum PBKDF2 iteration count accepted from providers and stored
/// envelopes. Bounds attacker-controlled header fields so a corrupt envelope
/// cannot trigger unbounded key-derivation CPU work before MAC verification.
pub const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 16;
const TAG_LEN: usize = 32;
const HEADER_LEN: usize = 4 + 1 + 4 + SALT_LEN + NONCE_LEN;
const MAGIC: &[u8; 4] = b"MXC1";
const ENVELOPE_VERSION: u8 = 1;
const ENTRY_SUFFIX: &str = ".enc";
/// Maximum entry name length so `"{name}.enc"` stays within the 128-byte
/// target filename limit enforced by the atomic replacement helper.
const MAX_ENTRY_NAME_BYTES: usize = 128 - ENTRY_SUFFIX.len();
/// Maximum plaintext size accepted for a single encrypted store entry.
pub const MAX_STORE_VALUE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ENVELOPE_BYTES: usize = HEADER_LEN + MAX_STORE_VALUE_BYTES + TAG_LEN;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Storage errors. Messages never include secret material.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StoreError {
    #[error("secure store unavailable: {0}")]
    Unavailable(String),
    #[error("invalid storage name")]
    InvalidName,
    #[error("refusing symlink at storage path")]
    Symlink,
    #[error("unsafe permissions on private storage path")]
    UnsafePermissions,
    #[error("storage path is owned by another user")]
    UnsafeOwner,
    #[error("storage I/O error: {0}")]
    Io(String),
    #[error("atomic replacement committed but directory sync failed: {0}")]
    CommittedAfterSyncFailure(String),
    #[error("stored envelope is corrupt or authentication failed")]
    Corrupt,
    #[error("passphrase must not be empty")]
    EmptyPassphrase,
    #[error("PBKDF2 iteration count is out of range")]
    InvalidIterations,
    #[error("randomness source failed")]
    Randomness,
}

impl From<std::io::Error> for StoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.kind().to_string())
    }
}

/// A secret byte buffer that redacts its `Debug` output.
#[derive(Clone)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Copies bytes into a redacted container.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrows the secret bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// A secret UTF-8 string that redacts its `Debug` output and zeroizes its
/// backing bytes on drop.
#[derive(Clone)]
pub struct SecretString(SecretBytes);

impl SecretString {
    /// Wraps a secret string.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(SecretBytes::new(value.into_bytes()))
    }

    /// Borrows the secret as `&str`.
    #[must_use]
    pub fn expose(&self) -> &str {
        std::str::from_utf8(self.0.expose()).unwrap_or("")
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

/// Trait for a key provider. Derives 64 bytes (encryption key + MAC key) from
/// a per-entry salt. Fail-closed implementations return an error when no
/// protected key material is available.
pub trait KeyProvider: Send + Sync {
    /// Derive encryption and authentication key material using the provider's
    /// current defaults.
    fn derive_keys(&self, salt: &[u8], out: &mut [u8; 64]) -> Result<(), StoreError>;

    /// PBKDF2 iteration count to record in newly written envelopes.
    ///
    /// Providers whose derivation is not parameterized by an iteration count
    /// return `None`; such envelopes record the legacy `0` marker.
    fn kdf_iterations(&self) -> Option<u32> {
        None
    }

    /// Derive keys for an envelope carrying an optional stored iteration count.
    ///
    /// `None` denotes a legacy envelope written before iteration counts were
    /// recorded and derives with the provider's current defaults. Providers
    /// that support multiple recorded counts override this method and use the
    /// stored value so changing their configured cost does not orphan existing
    /// envelopes.
    fn derive_keys_with_iterations(
        &self,
        salt: &[u8],
        iterations: Option<u32>,
        out: &mut [u8; 64],
    ) -> Result<(), StoreError> {
        if let Some(iterations) = iterations
            && let Some(current) = self.kdf_iterations()
            && current != iterations
        {
            return Err(StoreError::InvalidIterations);
        }
        self.derive_keys(salt, out)
    }
}

/// Passphrase-backed key provider using PBKDF2-HMAC-SHA256.
pub struct PassphraseKeyProvider {
    passphrase: SecretBytes,
    iterations: u32,
}

impl PassphraseKeyProvider {
    /// Creates a production provider and enforces the minimum iteration count.
    pub fn new(passphrase: &str) -> Result<Self, StoreError> {
        Self::with_iterations(passphrase, MIN_PBKDF2_ITERATIONS)
    }

    /// Creates a provider with an explicit iteration count.
    ///
    /// Counts below [`MIN_PBKDF2_ITERATIONS`] are only intended for
    /// deterministic tests and are rejected by [`Self::new`]. Counts above
    /// [`MAX_PBKDF2_ITERATIONS`] are always rejected.
    #[doc(hidden)]
    pub fn with_iterations(passphrase: &str, iterations: u32) -> Result<Self, StoreError> {
        if passphrase.is_empty() {
            return Err(StoreError::EmptyPassphrase);
        }
        if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
            return Err(StoreError::InvalidIterations);
        }
        Ok(Self {
            passphrase: SecretBytes::new(passphrase.as_bytes().to_vec()),
            iterations,
        })
    }
}

impl KeyProvider for PassphraseKeyProvider {
    fn derive_keys(&self, salt: &[u8], out: &mut [u8; 64]) -> Result<(), StoreError> {
        self.derive_keys_with_iterations(salt, Some(self.iterations), out)
    }

    fn kdf_iterations(&self) -> Option<u32> {
        Some(self.iterations)
    }

    fn derive_keys_with_iterations(
        &self,
        salt: &[u8],
        iterations: Option<u32>,
        out: &mut [u8; 64],
    ) -> Result<(), StoreError> {
        if salt.len() != SALT_LEN {
            return Err(StoreError::Corrupt);
        }
        let iterations = match iterations {
            Some(0) | None => self.iterations,
            Some(count) => count,
        };
        if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
            return Err(StoreError::InvalidIterations);
        }
        pbkdf2_hmac_sha256(self.passphrase.expose(), salt, iterations, out);
        Ok(())
    }
}

impl fmt::Debug for PassphraseKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassphraseKeyProvider")
            .field("passphrase", &"<redacted>")
            .field("iterations", &self.iterations)
            .finish()
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut normalized = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        normalized[..32].copy_from_slice(&digest);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; 64];
    let mut outer_pad = [0x5cu8; 64];
    for i in 0..64 {
        inner_pad[i] ^= normalized[i];
        outer_pad[i] ^= normalized[i];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let mut block_index: u32 = 1;
    let mut offset = 0;
    while offset < out.len() {
        let mut input = Vec::with_capacity(salt.len() + 4);
        input.extend_from_slice(salt);
        input.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha256(password, &input);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        block_index = block_index.wrapping_add(1);
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn keystream_xor(key: &[u8], nonce: &[u8], data: &mut [u8]) {
    let mut counter: u32 = 0;
    let mut offset = 0;
    while offset < data.len() {
        let mut input = Vec::with_capacity(nonce.len() + 4);
        input.extend_from_slice(nonce);
        input.extend_from_slice(&counter.to_be_bytes());
        let block = hmac_sha256(key, &input);
        let take = (data.len() - offset).min(32);
        for i in 0..take {
            data[offset + i] ^= block[i];
        }
        offset += take;
        counter = counter.wrapping_add(1);
    }
}

fn encrypt_envelope(
    key_provider: &dyn KeyProvider,
    plaintext: &[u8],
) -> Result<Vec<u8>, StoreError> {
    if plaintext.len() > MAX_STORE_VALUE_BYTES {
        return Err(StoreError::Corrupt);
    }
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|_| StoreError::Randomness)?;
    getrandom::fill(&mut nonce).map_err(|_| StoreError::Randomness)?;
    let mut keys = [0u8; 64];
    key_provider.derive_keys(&salt, &mut keys)?;
    let mut ciphertext = plaintext.to_vec();
    keystream_xor(&keys[32..], &nonce, &mut ciphertext);
    let mut envelope = Vec::with_capacity(HEADER_LEN + ciphertext.len() + TAG_LEN);
    envelope.extend_from_slice(MAGIC);
    envelope.push(ENVELOPE_VERSION);
    let iterations = key_provider.kdf_iterations().unwrap_or(0);
    envelope.extend_from_slice(&iterations.to_be_bytes());
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext);
    // The tag covers the complete header (including the iteration field), the
    // salt, the nonce and the ciphertext.
    let tag = hmac_sha256(&keys[..32], &envelope);
    envelope.extend_from_slice(&tag);
    Ok(envelope)
}

fn decrypt_envelope(
    key_provider: &dyn KeyProvider,
    envelope: &[u8],
) -> Result<Vec<u8>, StoreError> {
    if envelope.len() > MAX_ENVELOPE_BYTES || envelope.len() < HEADER_LEN + TAG_LEN {
        return Err(StoreError::Corrupt);
    }
    let header_len = HEADER_LEN;
    if &envelope[..4] != MAGIC || envelope[4] != ENVELOPE_VERSION {
        return Err(StoreError::Corrupt);
    }
    let recorded_iterations =
        u32::from_be_bytes([envelope[5], envelope[6], envelope[7], envelope[8]]);
    // Reject unbounded attacker-controlled iteration fields before any key
    // derivation work; the MAC cannot be checked until keys are derived.
    if recorded_iterations > MAX_PBKDF2_ITERATIONS {
        return Err(StoreError::InvalidIterations);
    }
    // `0` is the legacy marker for envelopes written before the iteration
    // count was recorded. Such envelopes derive with the provider defaults.
    let iterations = (recorded_iterations != 0).then_some(recorded_iterations);
    let salt = &envelope[9..9 + SALT_LEN];
    let nonce = &envelope[9 + SALT_LEN..header_len];
    let (body, tag) = envelope.split_at(envelope.len() - TAG_LEN);
    let ciphertext = &body[header_len..];
    let mut keys = [0u8; 64];
    key_provider.derive_keys_with_iterations(salt, iterations, &mut keys)?;
    let expected_tag = hmac_sha256(&keys[..32], body);
    if !constant_time_eq(&expected_tag, tag) {
        return Err(StoreError::Corrupt);
    }
    let mut plaintext = ciphertext.to_vec();
    keystream_xor(&keys[32..], nonce, &mut plaintext);
    Ok(plaintext)
}

/// Trait for a bounded, fail-closed credential store.
pub trait SecureStore: Send + Sync {
    /// Load a named entry. Missing entries return `Ok(None)`.
    fn load(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError>;
    /// Atomically replace a named entry.
    fn save(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError>;
    /// Remove a named entry.
    fn delete(&self, name: &str) -> Result<(), StoreError>;
}

/// Encrypted file store. Every read and write validates private permissions,
/// refuses symlinks and refuses to fall back to plaintext.
pub struct EncryptedFileStore<K: KeyProvider> {
    root: PathBuf,
    key_provider: K,
    mutation_lock: Mutex<()>,
}

impl<K: KeyProvider> EncryptedFileStore<K> {
    /// Opens or creates a private store directory. Refuses unsafe directories.
    pub fn open(root: impl AsRef<Path>, key_provider: K) -> Result<Self, StoreError> {
        let root = normalize_private_path(root.as_ref())?;
        prepare_private_dir(&root)?;
        Ok(Self {
            root,
            key_provider,
            mutation_lock: Mutex::new(()),
        })
    }

    /// Returns the store directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn entry_path(&self, name: &str) -> Result<PathBuf, StoreError> {
        if name.is_empty()
            || name.len() > MAX_ENTRY_NAME_BYTES
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || name == "."
            || name == ".."
            || name.contains("..")
        {
            return Err(StoreError::InvalidName);
        }
        Ok(self.root.join(format!("{name}{ENTRY_SUFFIX}")))
    }
}

impl<K: KeyProvider + fmt::Debug> fmt::Debug for EncryptedFileStore<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedFileStore")
            .field("root", &self.root)
            .field("key_provider", &self.key_provider)
            .finish()
    }
}

impl<K: KeyProvider> SecureStore for EncryptedFileStore<K> {
    fn load(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let path = self.entry_path(name)?;
        #[cfg(unix)]
        {
            use nix::errno::Errno;
            use nix::fcntl::{OFlag, openat};
            use nix::sys::stat::Mode;

            let Some(root_file) = open_private_root_dir(&self.root)? else {
                return Ok(None);
            };
            let entry_name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(StoreError::InvalidName)?;
            let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
            let fd = match openat(&root_file, entry_name, flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::ENOENT) => return Ok(None),
                Err(Errno::ELOOP) => return Err(StoreError::Symlink),
                Err(errno) => return Err(StoreError::Io(errno.to_string())),
            };
            let file = File::from(fd);
            let meta = file.metadata()?;
            validate_private_file(&path, &meta)?;
            if meta.len() > MAX_ENVELOPE_BYTES as u64 {
                return Err(StoreError::Corrupt);
            }
            let mut envelope = Vec::with_capacity(meta.len() as usize);
            file.take(MAX_ENVELOPE_BYTES as u64 + 1)
                .read_to_end(&mut envelope)?;
            if envelope.len() > MAX_ENVELOPE_BYTES {
                return Err(StoreError::Corrupt);
            }
            let plaintext = decrypt_envelope(&self.key_provider, &envelope)?;
            Ok(Some(plaintext))
        }
        #[cfg(not(unix))]
        {
            if !validate_non_unix_root(&self.root)? {
                return Ok(None);
            }
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err.into()),
            };
            validate_private_file(&path, &meta)?;
            if meta.len() > MAX_ENVELOPE_BYTES as u64 {
                return Err(StoreError::Corrupt);
            }
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err.into()),
            };
            let mut envelope = Vec::with_capacity(meta.len() as usize);
            file.take(MAX_ENVELOPE_BYTES as u64 + 1)
                .read_to_end(&mut envelope)?;
            if envelope.len() > MAX_ENVELOPE_BYTES {
                return Err(StoreError::Corrupt);
            }
            let plaintext = decrypt_envelope(&self.key_provider, &envelope)?;
            Ok(Some(plaintext))
        }
    }

    fn save(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let _mutation = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let path = self.entry_path(name)?;
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.file_type().is_symlink()
        {
            return Err(StoreError::Symlink);
        }
        let envelope = encrypt_envelope(&self.key_provider, bytes)?;
        atomic_private_write(&self.root, &path, &envelope)
    }

    fn delete(&self, name: &str) -> Result<(), StoreError> {
        let _mutation = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let path = self.entry_path(name)?;
        #[cfg(unix)]
        {
            use nix::errno::Errno;
            use nix::fcntl::{OFlag, openat};
            use nix::sys::stat::Mode;
            use nix::unistd::{UnlinkatFlags, unlinkat};

            let Some(root_file) = open_private_root_dir(&self.root)? else {
                return Ok(());
            };
            let entry_name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(StoreError::InvalidName)?;
            let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
            let fd = match openat(&root_file, entry_name, flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::ENOENT) => return Ok(()),
                Err(Errno::ELOOP) => return Err(StoreError::Symlink),
                Err(errno) => return Err(StoreError::Io(errno.to_string())),
            };
            let file = File::from(fd);
            let meta = file.metadata()?;
            validate_private_file(&path, &meta)?;
            use nix::fcntl::{AtFlags, renameat};
            use nix::sys::stat::fstatat;
            use std::os::unix::fs::MetadataExt;
            let named = match fstatat(&root_file, entry_name, AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::ENOENT) => {
                    return Err(StoreError::Unavailable(
                        "store entry disappeared before delete".into(),
                    ));
                }
                Err(Errno::ELOOP) => return Err(StoreError::Symlink),
                Err(errno) => return Err(StoreError::Io(errno.to_string())),
            };
            if named.st_dev as u64 != meta.dev() || named.st_ino as u64 != meta.ino() {
                return Err(StoreError::Unavailable(
                    "store entry changed before delete".into(),
                ));
            }
            #[cfg(test)]
            test_hooks::before_delete_unlink(&path)?;
            // Atomically isolate the directory entry, then prove the captured
            // entry is the validated descriptor before unlinking it.
            let tombstone = unique_temp_name(".delete")?;
            match renameat(&root_file, entry_name, &root_file, tombstone.as_str()) {
                Ok(()) => {}
                Err(Errno::ENOENT) => {
                    return Err(StoreError::Unavailable(
                        "store entry disappeared during delete".into(),
                    ));
                }
                Err(errno) => return Err(StoreError::Io(errno.to_string())),
            }
            let captured =
                match fstatat(&root_file, tombstone.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
                    Ok(stat) => stat,
                    Err(errno) => return Err(StoreError::Io(errno.to_string())),
                };
            if captured.st_dev as u64 != meta.dev() || captured.st_ino as u64 != meta.ino() {
                return Err(StoreError::Unavailable(
                    "store entry changed during delete".into(),
                ));
            }
            match unlinkat(&root_file, tombstone.as_str(), UnlinkatFlags::NoRemoveDir) {
                Ok(()) => {}
                Err(errno) => return Err(StoreError::Io(errno.to_string())),
            }
            drop(file);
            sync_dir_handle(&root_file)?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            if !validate_non_unix_root(&self.root)? {
                return Ok(());
            }
            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(StoreError::Symlink);
                    }
                    fs::remove_file(&path)?;
                    sync_dir(&self.root)?;
                    Ok(())
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err.into()),
            }
        }
    }
}

#[cfg(not(unix))]
fn validate_non_unix_root(root: &Path) -> Result<bool, StoreError> {
    let root = normalize_private_path(root)?;
    check_ancestors_no_symlink(&root)?;
    match fs::symlink_metadata(&root) {
        Ok(meta) => {
            validate_private_directory_meta(&meta)?;
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

/// Opens the store root by walking each path component with
/// `O_DIRECTORY|O_NOFOLLOW`, so neither a symlinked root nor a swapped
/// ancestor can redirect entry operations.
#[cfg(unix)]
fn open_private_root_dir(root: &Path) -> Result<Option<File>, StoreError> {
    use nix::errno::Errno;
    use nix::fcntl::{OFlag, open, openat};
    use nix::sys::stat::Mode;

    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let start = if root.is_absolute() {
        Path::new("/")
    } else {
        Path::new(".")
    };
    let fd = open(start, flags, Mode::empty()).map_err(|errno| match errno {
        Errno::ELOOP => StoreError::Symlink,
        Errno::ENOTDIR => StoreError::Unavailable("store root is not a directory".into()),
        _ => StoreError::Io(errno.to_string()),
    })?;
    let mut current = File::from(fd);
    for component in root.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                return Err(StoreError::Unavailable(
                    "store root must not contain parent traversal".into(),
                ));
            }
            Component::Normal(name) => {
                let next = match openat(&current, name, flags, Mode::empty()) {
                    Ok(fd) => File::from(fd),
                    Err(Errno::ENOENT) => return Ok(None),
                    Err(Errno::ELOOP) => return Err(StoreError::Symlink),
                    Err(Errno::ENOTDIR) => {
                        use nix::fcntl::AtFlags;
                        use nix::sys::stat::{SFlag, fstatat};
                        let is_symlink = fstatat(&current, name, AtFlags::AT_SYMLINK_NOFOLLOW)
                            .ok()
                            .is_some_and(|stat| {
                                SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFLNK)
                            });
                        if is_symlink {
                            return Err(StoreError::Symlink);
                        }
                        return Err(StoreError::Unavailable(
                            "store ancestor is not a directory".into(),
                        ));
                    }
                    Err(errno) => return Err(StoreError::Io(errno.to_string())),
                };
                current = next;
            }
            Component::Prefix(_) => {
                return Err(StoreError::Unavailable(
                    "store root has an unsupported prefix".into(),
                ));
            }
        }
    }
    validate_private_directory_meta(&current.metadata()?)?;
    Ok(Some(current))
}

fn current_uid() -> Option<u32> {
    #[cfg(unix)]
    {
        #[cfg(test)]
        if let Some(uid) = test_hooks::current_uid_override() {
            return Some(uid);
        }
        Some(nix::unistd::geteuid().as_raw())
    }
    #[cfg(not(unix))]
    {
        #[cfg(test)]
        if let Some(uid) = test_hooks::current_uid_override() {
            return Some(uid);
        }
        None
    }
}

/// Ensures `path` is a private directory (0700) owned by the current user.
/// Refuses symlinks (including ancestors), foreign ownership and existing
/// directories with group/other permissions instead of repairing them.
pub fn ensure_private_directory(path: &Path) -> Result<(), StoreError> {
    prepare_private_dir(path)
}

/// Lexically normalizes a private path by removing trailing separators and
/// interior `.` components, while rejecting parent traversal that could walk
/// through a symlink ancestor after the lexical check.
fn normalize_private_path(path: &Path) -> Result<PathBuf, StoreError> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(Component::RootDir.as_os_str()),
            Component::CurDir => {
                if normalized.as_os_str().is_empty() {
                    normalized.push(".");
                }
            }
            Component::ParentDir => {
                return Err(StoreError::Unavailable(
                    "store root must not contain parent traversal".into(),
                ));
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    Ok(normalized)
}

fn check_ancestors_no_symlink(path: &Path) -> Result<(), StoreError> {
    let normalized = normalize_private_path(path)?;
    let mut cursor = normalized.parent();
    while let Some(parent) = cursor {
        if parent.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StoreError::Symlink);
                }
                if !meta.is_dir() {
                    return Err(StoreError::Unavailable(
                        "store ancestor is not a directory".into(),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        cursor = parent.parent();
    }
    Ok(())
}

fn validate_private_directory_meta(meta: &fs::Metadata) -> Result<(), StoreError> {
    if meta.file_type().is_symlink() {
        return Err(StoreError::Symlink);
    }
    if !meta.is_dir() {
        return Err(StoreError::Unavailable(
            "store root is not a directory".into(),
        ));
    }
    enforce_owner(meta)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(StoreError::UnsafePermissions);
        }
    }
    Ok(())
}

fn prepare_private_dir(path: &Path) -> Result<(), StoreError> {
    let path = normalize_private_path(path)?;
    check_ancestors_no_symlink(&path)?;
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            validate_private_directory_meta(&meta)?;
            return Ok(());
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let mut missing = Vec::new();
    let mut cursor = Some(path.as_path());
    while let Some(current) = cursor {
        match fs::symlink_metadata(current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StoreError::Symlink);
                }
                if !meta.is_dir() {
                    return Err(StoreError::Unavailable(
                        "store ancestor is not a directory".into(),
                    ));
                }
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                missing.push(current.to_path_buf());
                cursor = current
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty());
            }
            Err(err) => return Err(err.into()),
        }
    }
    for dir in missing.iter().rev() {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(dir) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
        let meta = fs::symlink_metadata(dir)?;
        validate_private_directory_meta(&meta)?;
    }
    check_ancestors_no_symlink(&path)?;
    let meta = fs::symlink_metadata(&path)?;
    validate_private_directory_meta(&meta)
}

/// Validates an existing private tree before an SDK opens it or writes into
/// it. Refuses symlinks, foreign ownership, unsafe directory modes, unsafe
/// existing file modes and unsupported file types.
#[allow(dead_code)]
pub(crate) fn validate_private_tree(root: &Path) -> Result<(), StoreError> {
    let root = normalize_private_path(root)?;
    check_ancestors_no_symlink(&root)?;
    let meta = fs::symlink_metadata(&root)?;
    validate_private_directory_meta(&meta)?;
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(StoreError::Symlink);
        }
        enforce_owner(&meta)?;
        if meta.is_dir() {
            validate_private_directory_meta(&meta)?;
            validate_private_tree(&path)?;
        } else if meta.is_file() {
            validate_private_file(&path, &meta)?;
        } else {
            return Err(StoreError::Unavailable(
                "unsupported file type in private tree".into(),
            ));
        }
    }
    Ok(())
}

/// Tightens files created by the SDK to 0600 and verifies directory modes stay
/// private (0700-equivalent), refusing symlinks, foreign ownership and
/// unsupported file types.
pub fn harden_private_tree(root: &Path) -> Result<(), StoreError> {
    let root = normalize_private_path(root)?;
    check_ancestors_no_symlink(&root)?;
    harden_private_tree_inner(&root)
}

fn harden_private_tree_inner(root: &Path) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(root)?;
    if meta.file_type().is_symlink() {
        return Err(StoreError::Symlink);
    }
    enforce_owner(&meta)?;
    if meta.is_dir() {
        validate_private_directory_meta(&meta)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
        }
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            harden_private_tree_inner(&entry.path())?;
        }
    } else if meta.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root, fs::Permissions::from_mode(0o600))?;
        }
    } else {
        return Err(StoreError::Unavailable(
            "unsupported file type in private tree".into(),
        ));
    }
    Ok(())
}

fn enforce_owner(meta: &fs::Metadata) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some(uid) = current_uid()
            && meta.uid() != uid
        {
            return Err(StoreError::UnsafeOwner);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
    }
    Ok(())
}

fn validate_private_file(path: &Path, meta: &fs::Metadata) -> Result<(), StoreError> {
    if meta.file_type().is_symlink() {
        return Err(StoreError::Symlink);
    }
    if !meta.is_file() {
        return Err(StoreError::Unavailable(
            "entry is not a regular file".into(),
        ));
    }
    enforce_owner(meta)?;
    let _ = path;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 || mode & 0o111 != 0 {
            return Err(StoreError::UnsafePermissions);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PostRenameSyncPolicy {
    /// Attempt to restore the previous entry (or remove the new entry) when
    /// the post-rename parent-directory fsync fails.
    Rollback,
    /// Keep the newly renamed entry even when directory fsync fails and return
    /// a committed error so security markers remain visible for fail-closed
    /// reopen checks.
    #[allow(dead_code)]
    KeepCommitted,
}

fn rollback_committed_target(backup_path: &Option<PathBuf>, target: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    test_hooks::before_rollback()?;
    match backup_path {
        Some(backup) => fs::rename(backup, target),
        None => match fs::remove_file(target) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        },
    }
}

fn sync_dir(path: &Path) -> Result<(), StoreError> {
    let dir = File::open(path)?;
    sync_dir_handle(&dir)
}

fn sync_dir_handle(dir: &File) -> Result<(), StoreError> {
    #[cfg(test)]
    test_hooks::before_dir_sync()?;
    dir.sync_all()?;
    Ok(())
}

fn unique_temp_name(prefix: &str) -> Result<String, StoreError> {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    Ok(format!(
        "{prefix}-{}-{}-{}.tmp",
        std::process::id(),
        counter,
        hex::encode(random_bytes::<4>()?)
    ))
}

/// Atomically replaces a private file in `parent` using a same-directory temp
/// file, file fsync, backup of the previous entry, rename and parent-directory
/// fsync (with one durable retry). On persistent post-rename sync failure the
/// selected policy either rolls back or reports a committed error.
pub(crate) fn atomic_replace_private_file_with_policy(
    parent: &Path,
    target: &Path,
    bytes: &[u8],
    policy: PostRenameSyncPolicy,
) -> Result<(), StoreError> {
    let parent = normalize_private_path(parent)?;
    let target = normalize_private_path(target)?;
    check_ancestors_no_symlink(&parent)?;
    let parent_meta = fs::symlink_metadata(&parent)?;
    validate_private_directory_meta(&parent_meta)?;
    if target.parent() != Some(parent.as_path()) {
        return Err(StoreError::InvalidName);
    }
    let target_exists = match fs::symlink_metadata(&target) {
        Ok(meta) => {
            validate_private_file(&target, &meta)?;
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(err.into()),
    };
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(StoreError::InvalidName)?;
    if name.is_empty() || name.len() > 128 || name.contains('/') || name == "." || name == ".." {
        return Err(StoreError::InvalidName);
    }
    let tmp_path = parent.join(unique_temp_name(".tmp")?);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp_path)?;
    let write_result = (|| -> Result<(), StoreError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    let backup_path = if target_exists {
        let backup = parent.join(unique_temp_name(".tmp-bak")?);
        if let Err(error) = fs::hard_link(&target, &backup) {
            let _ = fs::remove_file(&tmp_path);
            return Err(error.into());
        }
        Some(backup)
    } else {
        None
    };
    if let Err(error) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        if let Some(backup) = &backup_path {
            let _ = fs::remove_file(backup);
        }
        return Err(error.into());
    }
    #[cfg(test)]
    test_hooks::after_rename();
    let sync_result = sync_dir(&parent).or_else(|first| sync_dir(&parent).map_err(|_| first));
    if sync_result.is_ok() {
        if let Some(backup) = backup_path {
            let _ = fs::remove_file(backup);
        }
        return Ok(());
    }
    let sync_error = sync_result.expect_err("sync failure checked");
    match policy {
        PostRenameSyncPolicy::KeepCommitted => {
            if let Some(backup) = backup_path {
                let _ = fs::remove_file(backup);
            }
            Err(StoreError::CommittedAfterSyncFailure(
                sync_error.to_string(),
            ))
        }
        PostRenameSyncPolicy::Rollback => {
            let rollback_result = rollback_committed_target(&backup_path, &target);
            if rollback_result.is_ok() {
                let _ = sync_dir(&parent);
                if let Some(backup) = &backup_path {
                    let _ = fs::remove_file(backup);
                }
                Err(sync_error)
            } else {
                let rollback_error = rollback_result.expect_err("rollback failure checked");
                if let Some(backup) = &backup_path {
                    let _ = fs::remove_file(backup);
                }
                Err(StoreError::CommittedAfterSyncFailure(format!(
                    "post-rename directory sync failed ({sync_error}); rollback failed ({rollback_error})"
                )))
            }
        }
    }
}

fn atomic_private_write(root: &Path, target: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    atomic_replace_private_file_with_policy(root, target, bytes, PostRenameSyncPolicy::Rollback)
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};

    thread_local! {
        static FAIL_DIR_SYNCS: Cell<usize> = const { Cell::new(0) };
        static DIR_SYNC_CALLS: Cell<usize> = const { Cell::new(0) };
        static BEFORE_DELETE_SWAP: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
        static FAIL_ROLLBACKS: Cell<usize> = const { Cell::new(0) };
        static UID_OVERRIDE: Cell<Option<u32>> = const { Cell::new(None) };
        static AFTER_RENAME_HOOK: RefCell<Option<Box<dyn FnOnce() + Send>>> =
            const { RefCell::new(None) };
    }

    pub(crate) fn set_after_rename_hook(hook: Box<dyn FnOnce() + Send>) {
        AFTER_RENAME_HOOK.with(|slot| *slot.borrow_mut() = Some(hook));
    }

    pub(crate) fn after_rename() {
        let hook = AFTER_RENAME_HOOK.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }

    pub(crate) fn swap_entry_before_delete_unlink(replacement: PathBuf) {
        BEFORE_DELETE_SWAP.with(|slot| *slot.borrow_mut() = Some(replacement));
    }

    pub(crate) fn before_delete_unlink(entry: &Path) -> Result<(), super::StoreError> {
        let replacement = BEFORE_DELETE_SWAP.with(|slot| slot.borrow_mut().take());
        if let Some(replacement) = replacement {
            let moved = entry.with_extension("moved-by-test");
            std::fs::rename(entry, &moved).map_err(super::StoreError::from)?;
            std::fs::rename(&replacement, entry).map_err(super::StoreError::from)?;
        }
        Ok(())
    }

    pub(crate) fn fail_next_dir_syncs(count: usize) {
        FAIL_DIR_SYNCS.with(|value| value.set(count));
        DIR_SYNC_CALLS.with(|value| value.set(0));
    }

    pub(crate) fn dir_sync_calls() -> usize {
        DIR_SYNC_CALLS.with(Cell::get)
    }

    pub(crate) fn before_dir_sync() -> Result<(), super::StoreError> {
        DIR_SYNC_CALLS.with(|value| value.set(value.get().saturating_add(1)));
        let remaining = FAIL_DIR_SYNCS.with(Cell::get);
        if remaining > 0 {
            FAIL_DIR_SYNCS.with(|value| value.set(remaining - 1));
            return Err(super::StoreError::Io(
                "injected directory sync failure".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn fail_next_rollbacks(count: usize) {
        FAIL_ROLLBACKS.with(|value| value.set(count));
    }

    pub(crate) fn before_rollback() -> std::io::Result<()> {
        let remaining = FAIL_ROLLBACKS.with(Cell::get);
        if remaining > 0 {
            FAIL_ROLLBACKS.with(|value| value.set(remaining - 1));
            return Err(std::io::Error::other("injected rollback failure"));
        }
        Ok(())
    }

    pub(crate) fn override_current_uid(uid: Option<u32>) {
        UID_OVERRIDE.with(|value| value.set(uid));
    }

    pub(crate) fn current_uid_override() -> Option<u32> {
        UID_OVERRIDE.with(Cell::get)
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N], StoreError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| StoreError::Randomness)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    static CWD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct MemoryStore {
        entries: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
    }

    impl SecureStore for MemoryStore {
        fn load(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(self.entries.lock().unwrap().get(name).cloned())
        }
        fn save(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
            self.entries
                .lock()
                .unwrap()
                .insert(name.to_owned(), bytes.to_vec());
            Ok(())
        }
        fn delete(&self, name: &str) -> Result<(), StoreError> {
            self.entries.lock().unwrap().remove(name);
            Ok(())
        }
    }

    #[test]
    fn encrypted_file_store_roundtrip_and_atomic_replace() {
        let root = std::env::temp_dir().join(format!(
            "mxcat-store-test-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        let provider = PassphraseKeyProvider::with_iterations("correct horse", 1000).unwrap();
        let store = EncryptedFileStore::open(&root, provider).unwrap();
        assert!(store.load("credentials").unwrap().is_none());
        store.save("credentials", b"secret-one").unwrap();
        assert_eq!(store.load("credentials").unwrap().unwrap(), b"secret-one");
        store.save("credentials", b"secret-two").unwrap();
        assert_eq!(store.load("credentials").unwrap().unwrap(), b"secret-two");
        let raw = fs::read(root.join("credentials.enc")).unwrap();
        assert!(!raw.windows(10).any(|w| w == b"secret-two"));
        store.delete("credentials").unwrap();
        assert!(store.load("credentials").unwrap().is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn encrypted_file_store_opens_bare_relative_path_in_fresh_cwd() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        struct CwdRestore(PathBuf);
        impl Drop for CwdRestore {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }
        let original = std::env::current_dir().unwrap();
        let base = std::env::temp_dir().join(format!(
            "mxcat-store-relative-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        fs::create_dir_all(&base).unwrap();
        std::env::set_current_dir(&base).unwrap();
        let restore = CwdRestore(original);
        let provider = PassphraseKeyProvider::with_iterations("correct horse", 1000).unwrap();
        let store = EncryptedFileStore::open("state", provider).unwrap();
        store.save("credentials", b"relative-secret").unwrap();
        assert_eq!(
            store.load("credentials").unwrap().unwrap(),
            b"relative-secret"
        );
        store.delete("credentials").unwrap();
        assert!(store.load("credentials").unwrap().is_none());
        assert!(Path::new("state").is_dir());
        drop(store);
        drop(restore);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn wrong_passphrase_and_tampering_fail_closed() {
        let root = std::env::temp_dir().join(format!(
            "mxcat-store-tamper-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        let provider = PassphraseKeyProvider::with_iterations("pass-a", 1000).unwrap();
        let store = EncryptedFileStore::open(&root, provider).unwrap();
        store.save("session", b"token-value").unwrap();

        let wrong = PassphraseKeyProvider::with_iterations("pass-b", 1000).unwrap();
        let wrong_store = EncryptedFileStore::open(&root, wrong).unwrap();
        assert!(matches!(
            wrong_store.load("session"),
            Err(StoreError::Corrupt)
        ));

        let path = root.join("session.enc");
        let mut bytes = fs::read(&path).unwrap();
        let idx = bytes.len() / 2;
        bytes[idx] ^= 0x55;
        fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let good = PassphraseKeyProvider::with_iterations("pass-a", 1000).unwrap();
        let good_store = EncryptedFileStore::open(&root, good).unwrap();
        assert!(matches!(
            good_store.load("session"),
            Err(StoreError::Corrupt)
        ));
        let _ = fs::remove_dir_all(&root);
    }

    struct PanicKeyProvider;

    impl KeyProvider for PanicKeyProvider {
        fn derive_keys(&self, _salt: &[u8], _out: &mut [u8; 64]) -> Result<(), StoreError> {
            panic!("key derivation must not run for oversized encrypted entries");
        }
    }

    #[test]
    fn rejects_oversized_entries_before_reading_or_authenticating() {
        let root = std::env::temp_dir().join(format!(
            "mxcat-store-oversized-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        let provider = PassphraseKeyProvider::with_iterations("p", 1000).unwrap();
        let store = EncryptedFileStore::open(&root, provider).unwrap();

        let oversized = vec![0u8; MAX_STORE_VALUE_BYTES + 1];
        assert_eq!(
            store.save("too-large", &oversized),
            Err(StoreError::Corrupt)
        );
        assert!(!root.join("too-large.enc").exists());

        let path = root.join("oversized-file.enc");
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            options.mode(0o600);
            let file = options.open(&path).unwrap();
            file.set_len(MAX_ENVELOPE_BYTES as u64 + 1).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(not(unix))]
        {
            let file = options.open(&path).unwrap();
            file.set_len(MAX_ENVELOPE_BYTES as u64 + 1).unwrap();
        }
        assert_eq!(store.load("oversized-file"), Err(StoreError::Corrupt));
        let spy_store = EncryptedFileStore::open(&root, PanicKeyProvider).unwrap();
        assert_eq!(spy_store.load("oversized-file"), Err(StoreError::Corrupt));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_invalid_names_and_empty_passphrase() {
        assert!(matches!(
            PassphraseKeyProvider::new(""),
            Err(StoreError::EmptyPassphrase)
        ));
        let root = std::env::temp_dir().join(format!("mxcat-store-name-{}", std::process::id()));
        let provider = PassphraseKeyProvider::with_iterations("p", 1000).unwrap();
        let store = EncryptedFileStore::open(&root, provider).unwrap();
        assert!(matches!(
            store.load("../escape"),
            Err(StoreError::InvalidName)
        ));
        assert!(matches!(
            store.save("a/b", b"x"),
            Err(StoreError::InvalidName)
        ));
        let map = MemoryStore {
            entries: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        };
        map.save("x", b"y").unwrap();
        assert_eq!(map.load("x").unwrap().unwrap(), b"y");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_loose_root_and_symlink_ancestors_without_repair() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let base = std::env::temp_dir().join(format!(
            "mxcat-store-dir-safety-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        ensure_private_directory(&base).unwrap();

        let loose = base.join("loose");
        fs::create_dir(&loose).unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            ensure_private_directory(&loose),
            Err(StoreError::UnsafePermissions)
        );
        assert_eq!(
            fs::symlink_metadata(&loose).unwrap().permissions().mode() & 0o777,
            0o777,
            "loose existing directory must be rejected, not repaired"
        );
        let provider = PassphraseKeyProvider::with_iterations("p", 1000).unwrap();
        assert!(matches!(
            EncryptedFileStore::open(&loose, provider),
            Err(StoreError::UnsafePermissions)
        ));
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o700)).unwrap();

        let elsewhere = base.join("elsewhere");
        ensure_private_directory(&elsewhere).unwrap();
        let link = base.join("link");
        symlink(&elsewhere, &link).unwrap();
        let through_link = link.join("child");
        assert_eq!(
            ensure_private_directory(&through_link),
            Err(StoreError::Symlink)
        );
        assert!(
            !elsewhere.join("child").exists(),
            "missing directory must not be created through a symlink ancestor"
        );
        let provider = PassphraseKeyProvider::with_iterations("p", 1000).unwrap();
        assert!(matches!(
            EncryptedFileStore::open(&through_link, provider),
            Err(StoreError::Symlink)
        ));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn private_tree_validation_rejects_symlink_loose_dirs_and_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let base = std::env::temp_dir().join(format!(
            "mxcat-store-tree-safety-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        ensure_private_directory(&base).unwrap();
        let tree = base.join("tree");
        ensure_private_directory(&tree).unwrap();
        validate_private_tree(&tree).unwrap();

        let nested = tree.join("nested");
        fs::create_dir(&nested).unwrap();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            validate_private_tree(&tree),
            Err(StoreError::UnsafePermissions)
        );
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o700)).unwrap();

        let planted = tree.join("planted.db");
        fs::write(&planted, b"planted").unwrap();
        fs::set_permissions(&planted, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            validate_private_tree(&tree),
            Err(StoreError::UnsafePermissions)
        );
        fs::set_permissions(&planted, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&planted).unwrap();

        let outside = base.join("outside");
        fs::write(&outside, b"outside").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
        let link = tree.join("planted-link");
        symlink(&outside, &link).unwrap();
        assert_eq!(validate_private_tree(&tree), Err(StoreError::Symlink));
        fs::remove_file(&link).unwrap();
        validate_private_tree(&tree).unwrap();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn entry_name_boundary_save_load_delete_consistent() {
        let root = std::env::temp_dir().join(format!(
            "mxcat-store-boundary-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        let provider = PassphraseKeyProvider::with_iterations("p", 1000).unwrap();
        let store = EncryptedFileStore::open(&root, provider).unwrap();
        let max_name = "a".repeat(MAX_ENTRY_NAME_BYTES);
        store.save(&max_name, b"boundary").unwrap();
        assert_eq!(store.load(&max_name).unwrap().unwrap(), b"boundary");
        assert!(root.join(format!("{max_name}.enc")).is_file());
        store.delete(&max_name).unwrap();
        assert!(store.load(&max_name).unwrap().is_none());

        let too_long = "a".repeat(MAX_ENTRY_NAME_BYTES + 1);
        assert_eq!(store.save(&too_long, b"x"), Err(StoreError::InvalidName));
        assert_eq!(store.load(&too_long), Err(StoreError::InvalidName));
        assert_eq!(store.delete(&too_long), Err(StoreError::InvalidName));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn harden_private_tree_rejects_symlinked_ancestor_without_chmod() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let base = std::env::temp_dir().join(format!(
            "mxcat-store-harden-ancestor-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        ensure_private_directory(&base).unwrap();
        let outside = base.join("outside");
        let tree = outside.join("tree");
        ensure_private_directory(&tree).unwrap();
        let loose = tree.join("loose.db");
        fs::write(&loose, b"x").unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).unwrap();

        let link = base.join("link");
        symlink(&outside, &link).unwrap();
        assert_eq!(
            harden_private_tree(&link.join("tree")),
            Err(StoreError::Symlink)
        );
        assert_eq!(
            fs::symlink_metadata(&loose).unwrap().permissions().mode() & 0o777,
            0o644,
            "file behind symlinked ancestor must not be chmodded"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn symlinked_root_with_trailing_slash_or_dot_is_rejected() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let base = std::env::temp_dir().join(format!(
            "mxcat-store-root-symlink-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        ensure_private_directory(&base).unwrap();
        let outside = base.join("outside");
        ensure_private_directory(&outside).unwrap();
        let tree = outside.join("tree");
        ensure_private_directory(&tree).unwrap();
        let loose = tree.join("loose.db");
        fs::write(&loose, b"x").unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).unwrap();
        let link = base.join("link");
        symlink(&tree, &link).unwrap();

        let trailing_slash = PathBuf::from(format!("{}/", link.display()));
        let trailing_dot = link.join(".");
        for candidate in [trailing_slash, trailing_dot] {
            assert_eq!(
                ensure_private_directory(&candidate),
                Err(StoreError::Symlink),
                "ensure_private_directory must reject {candidate:?}"
            );
            let provider = PassphraseKeyProvider::with_iterations("p", 1000).unwrap();
            assert!(
                matches!(
                    EncryptedFileStore::open(&candidate, provider),
                    Err(StoreError::Symlink)
                ),
                "open must reject {candidate:?}"
            );
            assert_eq!(
                validate_private_tree(&candidate),
                Err(StoreError::Symlink),
                "validate_private_tree must reject {candidate:?}"
            );
            assert_eq!(
                harden_private_tree(&candidate),
                Err(StoreError::Symlink),
                "harden_private_tree must reject {candidate:?}"
            );
            assert_eq!(
                atomic_replace_private_file_with_policy(
                    &candidate,
                    &candidate.join("entry.enc"),
                    b"x",
                    PostRenameSyncPolicy::Rollback,
                ),
                Err(StoreError::Symlink),
                "atomic replace must reject {candidate:?}"
            );
            assert_eq!(
                fs::symlink_metadata(&loose).unwrap().permissions().mode() & 0o777,
                0o644,
                "file behind symlinked root must not be chmodded"
            );
            assert!(!tree.join("entry.enc").exists());
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn store_load_and_delete_reject_symlinked_ancestor_without_touching_target() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!(
            "mxcat-store-ancestor-safety-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        ensure_private_directory(&base).unwrap();
        let real_parent = base.join("real");
        ensure_private_directory(&real_parent).unwrap();
        let root = real_parent.join("store");
        let provider = PassphraseKeyProvider::with_iterations("p", 1000).unwrap();
        let store = EncryptedFileStore::open(&root, provider).unwrap();
        store.save("credentials", b"secret").unwrap();

        let moved = base.join("moved");
        fs::rename(&real_parent, &moved).unwrap();
        symlink(&moved, &real_parent).unwrap();
        assert_eq!(store.load("credentials"), Err(StoreError::Symlink));
        assert_eq!(store.delete("credentials"), Err(StoreError::Symlink));
        assert!(
            !fs::read(moved.join("store").join("credentials.enc"))
                .unwrap()
                .is_empty(),
            "rejected delete must not touch the symlink target"
        );
        let _ = fs::remove_file(&real_parent);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn store_load_and_delete_reject_fifo_without_blocking() {
        use nix::sys::stat::Mode;
        use nix::unistd::mkfifo;
        let base = std::env::temp_dir().join(format!(
            "mxcat-store-fifo-safety-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        ensure_private_directory(&base).unwrap();
        let root = base.join("store");
        let provider = PassphraseKeyProvider::with_iterations("p", 1000).unwrap();
        let store = EncryptedFileStore::open(&root, provider).unwrap();
        mkfifo(&root.join("credentials.enc"), Mode::S_IRUSR | Mode::S_IWUSR).unwrap();
        assert_eq!(
            store.load("credentials"),
            Err(StoreError::Unavailable(
                "entry is not a regular file".into()
            ))
        );
        assert_eq!(
            store.delete("credentials"),
            Err(StoreError::Unavailable(
                "entry is not a regular file".into()
            ))
        );
        assert!(root.join("credentials.enc").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn store_delete_fails_closed_when_entry_is_swapped_after_identity_check() {
        let base = std::env::temp_dir().join(format!(
            "mxcat-store-delete-race-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        ensure_private_directory(&base).unwrap();
        let root = base.join("store");
        let provider = PassphraseKeyProvider::with_iterations("p", 1000).unwrap();
        let store = EncryptedFileStore::open(&root, provider).unwrap();
        store.save("credentials", b"original").unwrap();
        let original = fs::read(root.join("credentials.enc")).unwrap();
        let replacement = base.join("replacement");
        fs::write(&replacement, b"replacement").unwrap();
        test_hooks::swap_entry_before_delete_unlink(replacement);
        assert_eq!(
            store.delete("credentials"),
            Err(StoreError::Unavailable(
                "store entry changed during delete".into()
            ))
        );
        assert_eq!(
            fs::read(root.join("credentials.moved-by-test")).unwrap(),
            original,
            "validated descriptor must still refer to the original entry"
        );
        let captured: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(".delete-"))
            })
            .collect();
        assert_eq!(captured.len(), 1, "unchecked replacement must be retained");
        assert_eq!(fs::read(&captured[0]).unwrap(), b"replacement");
        assert!(!root.join("credentials.enc").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn atomic_replace_retries_rolls_back_and_reports_committed_failure() {
        let base = std::env::temp_dir().join(format!(
            "mxcat-store-atomic-safety-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        ensure_private_directory(&base).unwrap();
        let target = base.join("entry.enc");
        atomic_private_write(&base, &target, b"old").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"old");

        // One-shot post-rename directory fsync failure is retried durably.
        test_hooks::fail_next_dir_syncs(1);
        atomic_private_write(&base, &target, b"retried").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"retried");
        assert!(test_hooks::dir_sync_calls() >= 2);

        // Persistent post-rename sync failure restores the previous content.
        test_hooks::fail_next_dir_syncs(1_000);
        let error = atomic_private_write(&base, &target, b"rolled-back").unwrap_err();
        assert!(matches!(error, StoreError::Io(_)));
        assert_eq!(fs::read(&target).unwrap(), b"retried");
        test_hooks::fail_next_dir_syncs(0);

        // KeepCommitted policy preserves a security marker and returns a
        // committed error instead of rolling it back.
        test_hooks::fail_next_dir_syncs(1_000);
        let error = atomic_replace_private_file_with_policy(
            &base,
            &target,
            b"committed",
            PostRenameSyncPolicy::KeepCommitted,
        )
        .unwrap_err();
        assert!(matches!(error, StoreError::CommittedAfterSyncFailure(_)));
        assert_eq!(fs::read(&target).unwrap(), b"committed");
        test_hooks::fail_next_dir_syncs(0);

        let leftovers: Vec<_> = fs::read_dir(&base)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary files leaked: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn concurrent_save_and_delete_wait_for_paused_rollback() {
        for delete_b in [false, true] {
            let base = std::env::temp_dir().join(format!(
                "mxcat-store-paused-rollback-{}-{}-{}",
                std::process::id(),
                delete_b,
                hex::encode(random_bytes::<4>().unwrap())
            ));
            ensure_private_directory(&base).unwrap();
            let provider = PassphraseKeyProvider::with_iterations("paused-pass", 1000).unwrap();
            let store = std::sync::Arc::new(EncryptedFileStore::open(&base, provider).unwrap());
            store.save("credentials", b"old-secret").unwrap();

            let (renamed_tx, renamed_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let a_store = std::sync::Arc::clone(&store);
            let a = std::thread::spawn(move || {
                test_hooks::fail_next_dir_syncs(1_000);
                test_hooks::set_after_rename_hook(Box::new(move || {
                    let _ = renamed_tx.send(());
                    let _ = release_rx.recv();
                }));
                let result = a_store.save("credentials", b"new-a");
                test_hooks::fail_next_dir_syncs(0);
                result
            });
            renamed_rx.recv().unwrap();
            assert!(
                store.mutation_lock.try_lock().is_err(),
                "mutation lock must stay held across post-rename sync and rollback"
            );

            let (b_started_tx, b_started_rx) = std::sync::mpsc::channel();
            let (b_done_tx, b_done_rx) = std::sync::mpsc::channel();
            let b_store = std::sync::Arc::clone(&store);
            let b = std::thread::spawn(move || {
                let _ = b_started_tx.send(());
                let result = if delete_b {
                    b_store.delete("credentials")
                } else {
                    b_store.save("credentials", b"new-b")
                };
                let _ = b_done_tx.send(result);
            });
            b_started_rx.recv().unwrap();
            assert!(
                b_done_rx.try_recv().is_err(),
                "concurrent mutation must not finish while rollback is paused"
            );
            release_tx.send(()).unwrap();
            let a_result = a.join().unwrap();
            assert!(
                matches!(a_result, Err(StoreError::Io(_))),
                "paused save must report its injected sync failure, got {a_result:?}"
            );
            b_done_rx.recv().unwrap().unwrap();
            b.join().unwrap();
            if delete_b {
                assert_eq!(
                    store.load("credentials").unwrap(),
                    None,
                    "concurrent delete must win after the paused rollback"
                );
            } else {
                assert_eq!(
                    store.load("credentials").unwrap().unwrap(),
                    b"new-b",
                    "concurrent save must survive the paused rollback"
                );
            }
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn save_propagates_committed_after_sync_and_rollback_failure() {
        let base = std::env::temp_dir().join(format!(
            "mxcat-store-save-committed-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        ensure_private_directory(&base).unwrap();
        let provider = PassphraseKeyProvider::with_iterations("committed-pass", 1000).unwrap();
        let store = EncryptedFileStore::open(&base, provider).unwrap();
        store.save("credentials", b"old-secret").unwrap();

        test_hooks::fail_next_dir_syncs(1_000);
        test_hooks::fail_next_rollbacks(1);
        let error = store.save("credentials", b"new-secret").unwrap_err();
        test_hooks::fail_next_dir_syncs(0);
        test_hooks::fail_next_rollbacks(0);
        assert!(
            matches!(error, StoreError::CommittedAfterSyncFailure(_)),
            "save must propagate committed sync/rollback failure, got {error:?}"
        );
        assert_eq!(
            store.load("credentials").unwrap().unwrap(),
            b"new-secret",
            "committed entry remains visible after failed rollback"
        );
        let leftovers: Vec<_> = fs::read_dir(&base)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary files leaked: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    fn write_legacy_zero_iteration_envelope(
        root: &Path,
        name: &str,
        provider: &PassphraseKeyProvider,
        plaintext: &[u8],
    ) {
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut salt).unwrap();
        getrandom::fill(&mut nonce).unwrap();
        let mut keys = [0u8; 64];
        provider.derive_keys(&salt, &mut keys).unwrap();
        let mut ciphertext = plaintext.to_vec();
        keystream_xor(&keys[32..], &nonce, &mut ciphertext);
        let mut envelope = Vec::new();
        envelope.extend_from_slice(MAGIC);
        envelope.push(ENVELOPE_VERSION);
        envelope.extend_from_slice(&0u32.to_be_bytes());
        envelope.extend_from_slice(&salt);
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(&ciphertext);
        let tag = hmac_sha256(&keys[..32], &envelope);
        envelope.extend_from_slice(&tag);
        let path = root.join(format!("{name}.enc"));
        fs::write(&path, envelope).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn envelope_records_and_uses_kdf_iterations_across_provider_changes() {
        let root = std::env::temp_dir().join(format!(
            "mxcat-store-iterations-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        let old_provider = PassphraseKeyProvider::with_iterations("iteration-pass", 1000).unwrap();
        let store = EncryptedFileStore::open(&root, old_provider).unwrap();
        store.save("session", b"token-value").unwrap();
        let raw = fs::read(root.join("session.enc")).unwrap();
        assert_eq!(u32::from_be_bytes(raw[5..9].try_into().unwrap()), 1000);

        // Raising the configured iteration count must not brick existing
        // envelopes: decrypt uses the count recorded in the envelope.
        let new_provider = PassphraseKeyProvider::with_iterations("iteration-pass", 2000).unwrap();
        let new_store = EncryptedFileStore::open(&root, new_provider).unwrap();
        assert_eq!(new_store.load("session").unwrap().unwrap(), b"token-value");
        new_store.save("session", b"token-two").unwrap();
        let raw = fs::read(root.join("session.enc")).unwrap();
        assert_eq!(u32::from_be_bytes(raw[5..9].try_into().unwrap()), 2000);
        assert_eq!(new_store.load("session").unwrap().unwrap(), b"token-two");

        // Lowering the configured count again still decrypts the envelope
        // written with 2000 iterations via its recorded count.
        let lower_provider =
            PassphraseKeyProvider::with_iterations("iteration-pass", 1000).unwrap();
        let lower_store = EncryptedFileStore::open(&root, lower_provider).unwrap();
        assert_eq!(lower_store.load("session").unwrap().unwrap(), b"token-two");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn envelope_iteration_field_is_mac_protected() {
        let root = std::env::temp_dir().join(format!(
            "mxcat-store-iteration-mac-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        let provider = PassphraseKeyProvider::with_iterations("mac-pass", 1000).unwrap();
        let store = EncryptedFileStore::open(&root, provider).unwrap();
        store.save("session", b"token-value").unwrap();

        // Rewriting the recorded count to the legacy 0 marker keeps the same
        // PBKDF2 cost when the provider defaults to 1000 iterations, so the
        // only difference is the authenticated header bytes: the old MAC must
        // reject it.
        let path = root.join("session.enc");
        let mut raw = fs::read(&path).unwrap();
        raw[5..9].copy_from_slice(&0u32.to_be_bytes());
        fs::write(&path, raw).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let check = PassphraseKeyProvider::with_iterations("mac-pass", 1000).unwrap();
        let check_store = EncryptedFileStore::open(&root, check).unwrap();
        assert!(matches!(
            check_store.load("session"),
            Err(StoreError::Corrupt)
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_zero_iteration_envelope_still_decrypts() {
        let root = std::env::temp_dir().join(format!(
            "mxcat-store-legacy-envelope-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        ensure_private_directory(&root).unwrap();
        let provider = PassphraseKeyProvider::with_iterations("legacy-pass", 1000).unwrap();
        write_legacy_zero_iteration_envelope(&root, "legacy", &provider, b"legacy-secret");
        let raw = fs::read(root.join("legacy.enc")).unwrap();
        assert_eq!(u32::from_be_bytes(raw[5..9].try_into().unwrap()), 0);
        let store = EncryptedFileStore::open(&root, provider).unwrap();
        assert_eq!(
            store.load("legacy").unwrap().unwrap(),
            b"legacy-secret",
            "legacy envelopes with no recorded iteration count use provider defaults"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn oversized_iteration_field_is_rejected_before_pbkdf2() {
        assert!(matches!(
            PassphraseKeyProvider::with_iterations(
                "oversized-pass",
                MAX_PBKDF2_ITERATIONS.saturating_add(1),
            ),
            Err(StoreError::InvalidIterations)
        ));
        let root = std::env::temp_dir().join(format!(
            "mxcat-store-oversized-iterations-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        let provider = PassphraseKeyProvider::with_iterations("oversized-pass", 1000).unwrap();
        let store = EncryptedFileStore::open(&root, provider).unwrap();
        store.save("session", b"token-value").unwrap();
        let path = root.join("session.enc");
        let original = fs::read(&path).unwrap();

        for oversized in [MAX_PBKDF2_ITERATIONS.saturating_add(1), u32::MAX] {
            let mut raw = original.clone();
            raw[5..9].copy_from_slice(&oversized.to_be_bytes());
            fs::write(&path, raw).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let check = PassphraseKeyProvider::with_iterations("oversized-pass", 1000).unwrap();
            let check_store = EncryptedFileStore::open(&root, check).unwrap();
            assert!(
                matches!(
                    check_store.load("session"),
                    Err(StoreError::InvalidIterations)
                ),
                "oversized header iteration field {oversized} must fail before MAC/derivation"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn ownership_checks_use_effective_uid_and_reject_foreign_owner() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!(
            "mxcat-store-owner-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<4>().unwrap())
        ));
        ensure_private_directory(&base).unwrap();
        let real_uid = nix::unistd::geteuid().as_raw();
        assert_eq!(current_uid(), Some(real_uid));
        let entry = base.join("entry.enc");
        fs::write(&entry, b"x").unwrap();
        fs::set_permissions(&entry, fs::Permissions::from_mode(0o600)).unwrap();
        let entry_meta = fs::symlink_metadata(&entry).unwrap();
        assert_eq!(validate_private_file(&entry, &entry_meta), Ok(()));
        validate_private_tree(&base).unwrap();

        test_hooks::override_current_uid(Some(real_uid.wrapping_add(1)));
        let dir_meta = fs::symlink_metadata(&base).unwrap();
        assert_eq!(
            ensure_private_directory(&base),
            Err(StoreError::UnsafeOwner)
        );
        assert_eq!(
            validate_private_directory_meta(&dir_meta),
            Err(StoreError::UnsafeOwner)
        );
        assert_eq!(
            validate_private_file(&entry, &entry_meta),
            Err(StoreError::UnsafeOwner)
        );
        assert_eq!(validate_private_tree(&base), Err(StoreError::UnsafeOwner));
        let provider = PassphraseKeyProvider::with_iterations("owner-pass", 1000).unwrap();
        assert!(matches!(
            EncryptedFileStore::open(&base, provider),
            Err(StoreError::UnsafeOwner)
        ));
        test_hooks::override_current_uid(None);

        ensure_private_directory(&base).unwrap();
        validate_private_tree(&base).unwrap();
        let _ = fs::remove_dir_all(&base);
    }
}
