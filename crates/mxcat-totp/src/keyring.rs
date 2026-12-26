// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Optional Linux Secret Service keyring integration.
//!
//! The keyring dependency is compiled only for Linux with the `keyring`
//! feature. Headless systems and tests do not require D-Bus: a probe that
//! cannot initialize the Secret Service reports [`KeyringStatus::Unavailable`]
//! and [`select_vault_backend`] fails closed to
//! [`VaultBackend::PassphraseRequired`], directing callers to the Argon2id
//! passphrase vault.
//!
//! The OS keyring stores only the random 32-byte vault key. Data envelopes
//! remain encrypted in the local store with namespace subkeys.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};

use constant_time_eq::constant_time_eq;
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::vault::{DataEnvelope, VAULT_KEY_LEN, VaultKey};

/// Serializes keyring first-open load/create/store sequences per
/// service/account slot within the process so concurrent callers cannot
/// observe a missing entry and publish different keys for the same slot.
/// Distinct slots remain independent and can open concurrently. Cross-process
/// serialization uses a per-slot OS `flock` file in the runtime/state
/// directory under the same process-local guard.
type SlotLockMap = BTreeMap<(String, String), Weak<Mutex<()>>>;

static OPEN_OR_CREATE_LOCKS: Mutex<SlotLockMap> = Mutex::new(BTreeMap::new());

fn open_or_create_slot_lock(service: &str, account: &str) -> Arc<Mutex<()>> {
    let key = (service.to_owned(), account.to_owned());
    let mut locks = OPEN_OR_CREATE_LOCKS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(Mutex::new(()));
    locks.insert(key, Arc::downgrade(&lock));
    lock
}

#[cfg(unix)]
type OsSlotLock = nix::fcntl::Flock<std::fs::File>;
#[cfg(not(unix))]
struct OsSlotLock;

#[cfg(unix)]
fn acquire_os_slot_lock(service: &str, account: &str) -> Result<OsSlotLock, VaultError> {
    use std::fs::{self, DirBuilder, OpenOptions};
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::PathBuf;

    use nix::fcntl::{Flock, FlockArg, OFlag};
    use nix::unistd::geteuid;

    let euid = geteuid().as_raw();
    let dir = if let Some(base) = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
    {
        base.join("mxcat").join("keyring-locks")
    } else if let Some(base) = std::env::var_os("XDG_STATE_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
    {
        base.join("mxcat").join("keyring-locks")
    } else {
        std::env::temp_dir().join(format!("mxcat-keyring-locks-{euid}"))
    };
    match fs::symlink_metadata(&dir) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(VaultError::InvalidPath);
            }
            if metadata.uid() != euid || metadata.permissions().mode() & 0o077 != 0 {
                return Err(VaultError::InsecurePermissions);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            builder.mode(0o700);
            builder.create(&dir).map_err(VaultError::Io)?;
            let metadata = fs::symlink_metadata(&dir).map_err(VaultError::Io)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(VaultError::InvalidPath);
            }
            if metadata.uid() != euid || metadata.permissions().mode() & 0o077 != 0 {
                return Err(VaultError::InsecurePermissions);
            }
        }
        Err(error) => return Err(VaultError::Io(error)),
    }
    let mut hasher = Sha256::new();
    hasher.update(service.as_bytes());
    hasher.update([0u8]);
    hasher.update(account.as_bytes());
    let digest = hasher.finalize();
    let path = dir.join(format!("{}.lock", HEXLOWER.encode(&digest)));
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).mode(0o600);
    options.custom_flags(OFlag::O_NOFOLLOW.bits());
    let file = options.open(&path).map_err(VaultError::Io)?;
    let metadata = file.metadata().map_err(VaultError::Io)?;
    if !metadata.is_file() {
        return Err(VaultError::InvalidPath);
    }
    if metadata.uid() != euid || metadata.permissions().mode() & 0o077 != 0 {
        return Err(VaultError::InsecurePermissions);
    }
    Flock::lock(file, FlockArg::LockExclusive)
        .map_err(|(_file, errno)| VaultError::Io(errno.into()))
}

#[cfg(not(unix))]
fn acquire_os_slot_lock(_service: &str, _account: &str) -> Result<OsSlotLock, VaultError> {
    Ok(OsSlotLock)
}

/// Secret Service service name used for the mxcat vault key.
pub const KEYRING_SERVICE: &str = "mxcat.vault";
/// Secret Service account name used for the vault key v1 slot.
pub const KEYRING_ACCOUNT: &str = "vault-key-v1";

/// Derive stable per-profile Secret Service credentials for the TOTP vault.
///
/// The profile name keeps the entry readable for operators and the SHA-256
/// digest of the absolute profile state directory separates XDG roots that
/// happen to use the same profile name. Profiles therefore never share or
/// overwrite one keyring key.
#[must_use]
pub fn scoped_keyring_identity(profile: &str, profile_state_dir: &Path) -> (String, String) {
    let mut hasher = Sha256::new();
    hasher.update(profile_state_dir.as_os_str().as_encoded_bytes());
    let digest = hasher.finalize();
    (
        KEYRING_SERVICE.to_owned(),
        format!("{KEYRING_ACCOUNT}:{profile}:{}", HEXLOWER.encode(&digest)),
    )
}

/// Availability of the OS-backed keyring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyringStatus {
    /// Secret Service initialized and can be used.
    Available,
    /// Secret Service is supported but unavailable or refused access.
    Unavailable,
    /// This build/target does not include the keyring feature.
    Unsupported,
}

/// Selected key management backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultBackend {
    /// Linux Secret Service is available.
    SecretService,
    /// Callers must use the Argon2id passphrase vault.
    PassphraseRequired,
}

/// Abstract storage slot for the vault key.
///
/// The trait exists so fallback behavior can be tested without D-Bus. Every
/// implementation must return key bytes only through zeroizing memory.
pub trait VaultKeyStore {
    /// Whether the backing store is currently usable.
    fn is_available(&self) -> bool;
    /// Load a key, or `None` when no entry exists.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::KeyringUnavailable`] or a store error.
    fn load_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError>;
    /// Store a key.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::KeyringUnavailable`] or a store error.
    fn store_key(&self, service: &str, account: &str, key: &[u8]) -> Result<(), VaultError>;
    /// Delete a key if present.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::KeyringUnavailable`] or a store error.
    fn delete_key(&self, service: &str, account: &str) -> Result<(), VaultError>;
}

/// Probe the OS keyring without logging platform errors.
pub fn keyring_status() -> KeyringStatus {
    #[cfg(all(feature = "keyring", target_os = "linux"))]
    {
        match keyring::Entry::store_status() {
            Ok(()) => KeyringStatus::Available,
            Err(_) => KeyringStatus::Unavailable,
        }
    }
    #[cfg(not(all(feature = "keyring", target_os = "linux")))]
    {
        KeyringStatus::Unsupported
    }
}

/// Select a backend for an injected key store.
pub fn select_backend_with(store: &dyn VaultKeyStore) -> VaultBackend {
    if store.is_available() {
        VaultBackend::SecretService
    } else {
        VaultBackend::PassphraseRequired
    }
}

/// Select the real backend, failing closed to the passphrase vault.
pub fn select_vault_backend() -> VaultBackend {
    match keyring_status() {
        KeyringStatus::Available => VaultBackend::SecretService,
        KeyringStatus::Unavailable | KeyringStatus::Unsupported => VaultBackend::PassphraseRequired,
    }
}

/// Vault unlocked from a key stored in the OS keyring.
pub struct KeyringVault {
    key: VaultKey,
}

impl KeyringVault {
    /// Open an existing keyring key or create and verify a new random key.
    ///
    /// An unavailable store returns [`VaultError::KeyringUnavailable`] without
    /// generating fallback material; callers must switch to the passphrase
    /// vault explicitly. A malformed stored key fails closed instead of
    /// replacing the key.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::KeyringUnavailable`] when the store is
    /// unavailable, [`VaultError::KeyringKeyInvalid`] when stored data is not a
    /// 32-byte key and randomness errors when generating a new key fails.
    pub fn open_or_create_with(
        store: &dyn VaultKeyStore,
        service: &str,
        account: &str,
    ) -> Result<Self, VaultError> {
        if !store.is_available() {
            return Err(VaultError::KeyringUnavailable);
        }
        let slot_lock = open_or_create_slot_lock(service, account);
        let _open_guard = slot_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_slot_guard = acquire_os_slot_lock(service, account)?;
        if !store.is_available() {
            return Err(VaultError::KeyringUnavailable);
        }
        match store
            .load_key(service, account)
            .map_err(|_| VaultError::KeyringUnavailable)?
        {
            Some(bytes) => {
                if bytes.len() != VAULT_KEY_LEN {
                    return Err(VaultError::KeyringKeyInvalid);
                }
                let mut key = Zeroizing::new([0u8; VAULT_KEY_LEN]);
                key.copy_from_slice(&bytes);
                Ok(Self {
                    key: VaultKey::from_zeroizing(key),
                })
            }
            None => {
                let key = VaultKey::generate()?;
                store
                    .store_key(service, account, &key.as_bytes()[..])
                    .map_err(|_| VaultError::KeyringUnavailable)?;
                match store
                    .load_key(service, account)
                    .map_err(|_| VaultError::KeyringUnavailable)?
                {
                    Some(stored)
                        if stored.len() == VAULT_KEY_LEN
                            && constant_time_eq(&stored[..], &key.as_bytes()[..]) =>
                    {
                        Ok(Self { key })
                    }
                    _ => Err(VaultError::KeyringKeyInvalid),
                }
            }
        }
    }

    /// Open an existing keyring key without creating a new one.
    ///
    /// A missing key fails closed so an initialized vault is never rebound to a
    /// newly generated key. An unavailable store returns
    /// [`VaultError::KeyringUnavailable`].
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::KeyringUnavailable`] when the store is
    /// unavailable, [`VaultError::KeyringKeyInvalid`] when no key exists or the
    /// stored data is not a 32-byte key.
    pub fn open_existing_with(
        store: &dyn VaultKeyStore,
        service: &str,
        account: &str,
    ) -> Result<Self, VaultError> {
        if !store.is_available() {
            return Err(VaultError::KeyringUnavailable);
        }
        let slot_lock = open_or_create_slot_lock(service, account);
        let _open_guard = slot_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_slot_guard = acquire_os_slot_lock(service, account)?;
        if !store.is_available() {
            return Err(VaultError::KeyringUnavailable);
        }
        let bytes = store
            .load_key(service, account)
            .map_err(|_| VaultError::KeyringUnavailable)?
            .ok_or(VaultError::KeyringKeyInvalid)?;
        if bytes.len() != VAULT_KEY_LEN {
            return Err(VaultError::KeyringKeyInvalid);
        }
        let mut key = Zeroizing::new([0u8; VAULT_KEY_LEN]);
        key.copy_from_slice(&bytes);
        Ok(Self {
            key: VaultKey::from_zeroizing(key),
        })
    }

    /// Open or create a key in the real Linux Secret Service when compiled in.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::KeyringUnavailable`] when the feature or platform
    /// is absent or Secret Service cannot be reached.
    pub fn open_or_create() -> Result<Self, VaultError> {
        Self::open_or_create_scoped(KEYRING_SERVICE, KEYRING_ACCOUNT)
    }

    /// Open or create a key in the real Linux Secret Service using explicit
    /// service and account identifiers (for per-profile scoping).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::KeyringUnavailable`] when the feature or platform
    /// is absent or Secret Service cannot be reached.
    pub fn open_or_create_scoped(service: &str, account: &str) -> Result<Self, VaultError> {
        #[cfg(all(feature = "keyring", target_os = "linux"))]
        {
            let store = OsSecretStore;
            Self::open_or_create_with(&store, service, account)
        }
        #[cfg(not(all(feature = "keyring", target_os = "linux")))]
        {
            let _ = (service, account);
            Err(VaultError::KeyringUnavailable)
        }
    }

    /// Open an existing key in the real Linux Secret Service without creating
    /// a new entry.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::KeyringUnavailable`] when the feature or platform
    /// is absent or Secret Service cannot be reached, and
    /// [`VaultError::KeyringKeyInvalid`] when the entry is missing or invalid.
    pub fn open_existing() -> Result<Self, VaultError> {
        Self::open_existing_scoped(KEYRING_SERVICE, KEYRING_ACCOUNT)
    }

    /// Open an existing key in the real Linux Secret Service using explicit
    /// service and account identifiers without creating a new entry.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::KeyringUnavailable`] when the feature or platform
    /// is absent or Secret Service cannot be reached, and
    /// [`VaultError::KeyringKeyInvalid`] when the entry is missing or invalid.
    pub fn open_existing_scoped(service: &str, account: &str) -> Result<Self, VaultError> {
        #[cfg(all(feature = "keyring", target_os = "linux"))]
        {
            let store = OsSecretStore;
            Self::open_existing_with(&store, service, account)
        }
        #[cfg(not(all(feature = "keyring", target_os = "linux")))]
        {
            let _ = (service, account);
            Err(VaultError::KeyringUnavailable)
        }
    }

    /// Seal plaintext using the unlocked vault key.
    ///
    /// # Errors
    ///
    /// Propagates sealing errors.
    pub fn seal_data(
        &self,
        namespace: crate::vault::KeyNamespace,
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
}

#[cfg(all(feature = "keyring", target_os = "linux"))]
struct OsSecretStore;

#[cfg(all(feature = "keyring", target_os = "linux"))]
impl VaultKeyStore for OsSecretStore {
    fn is_available(&self) -> bool {
        matches!(keyring::Entry::store_status(), Ok(()))
    }

    fn load_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        let entry =
            keyring::Entry::new(service, account).map_err(|_| VaultError::KeyringUnavailable)?;
        match entry.get_secret() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(VaultError::KeyringUnavailable),
        }
    }

    fn store_key(&self, service: &str, account: &str, key: &[u8]) -> Result<(), VaultError> {
        let entry =
            keyring::Entry::new(service, account).map_err(|_| VaultError::KeyringUnavailable)?;
        entry
            .set_secret(key)
            .map_err(|_| VaultError::KeyringUnavailable)
    }

    fn delete_key(&self, service: &str, account: &str) -> Result<(), VaultError> {
        let entry =
            keyring::Entry::new(service, account).map_err(|_| VaultError::KeyringUnavailable)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(VaultError::KeyringUnavailable),
        }
    }
}
