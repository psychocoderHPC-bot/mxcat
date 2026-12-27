// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Profile path resolution, private file safety and persistent state.
//!
//! State is split by profile under `$XDG_STATE_HOME/mxcat/<profile>` and runtime
//! sockets/locks under `$XDG_RUNTIME_DIR/mxcat/<profile>`. Credentials are
//! encrypted through a fail-closed key provider; approvals and service policy
//! metadata are separate private files. Session ownership is never persisted,
//! so a daemon restart restores credentials and approvals but no stale jobs.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use mxcat_matrix::secure_store::{
    EncryptedFileStore, KeyProvider as MatrixKeyProvider,
    PassphraseKeyProvider as MatrixPassphrase, SecureStore, StoreError as MatrixStoreError,
};
use nix::errno::Errno;
use nix::fcntl::{OFlag, open};
use nix::sys::stat::Mode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default profile name.
pub const DEFAULT_PROFILE: &str = "default";
/// Maximum profile name length matching service-name rules.
pub const MAX_PROFILE_NAME_LEN: usize = 63;
/// State schema version understood by this runtime.
pub const STATE_SCHEMA_VERSION: u32 = 1;
/// Approval metadata schema version. Version 1 stored only the 48-bit short
/// display fingerprint, which is not an authorization binding; version 1
/// approval files are discarded fail-closed on load and require fresh local
/// trust/re-approval. New records persist version 2 with full SHA-256 key
/// fingerprints.
pub const APPROVALS_SCHEMA_VERSION: u32 = 2;
/// Credential record schema version. Version 1 records without SDK OAuth
/// state remain readable for migration; new records persist version 2.
pub const CREDENTIALS_SCHEMA_VERSION: u32 = 2;
/// Encrypted credentials entry name.
pub const CREDENTIALS_ENTRY: &str = "credentials";
/// Approval metadata file name.
pub const APPROVALS_FILE: &str = "approvals.json";
/// Service policy metadata file name.
pub const POLICIES_FILE: &str = "policies.json";
/// Bounded enrollment audit log file name.
pub const AUDIT_FILE: &str = "audit.json";
/// Durable bounded consumed-enrollment replay cache file name.
pub const ENROLLMENT_REPLAY_FILE: &str = "enrollment_replay.json";
/// Device trust continuity metadata file name (keys, verification, resets).
pub const DEVICE_TRUST_FILE: &str = "device_trust.json";
/// Persistent profile account binding independent of credential deletion.
pub const ACCOUNT_BINDING_FILE: &str = "account_binding.json";
/// Durable fail-closed poison marker written after approval persistence fails.
pub const APPROVALS_POISON_FILE: &str = "approvals.poison";
/// Durable fail-closed marker written when credential deletion fails during
/// session clear so stale stored credentials cannot restore on restart.
pub const CREDENTIALS_REVOKED_FILE: &str = "credentials.revoked";
/// Maximum retained audit records in the bounded in-profile audit log.
pub const MAX_AUDIT_RECORDS: usize = 512;
/// Maximum retained consumed-enrollment replay records.
pub const MAX_ENROLLMENT_REPLAY_RECORDS: usize = 2048;
/// Maximum retained device trust continuity records.
pub const MAX_DEVICE_TRUST_RECORDS: usize = 4096;
/// Maximum size in bytes of a private profile metadata file read into memory.
/// Larger files fail closed as corrupt instead of allocating unbounded memory.
/// Matches the 1 MiB metadata/state JSON ceiling used by TOTP storage.
pub const MAX_PRIVATE_STATE_BYTES: u64 = 1024 * 1024;
/// Diagnostics log file name used by helper text.
pub const DEFAULT_LOG_FILE_NAME: &str = "mxcat.log";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Storage, path, permission and schema errors. No variant carries secret
/// material.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum StoreError {
    /// Profile name is invalid for path isolation.
    #[error("invalid profile name")]
    InvalidProfile,
    /// Required XDG runtime/home environment is unavailable.
    #[error("runtime or state directory unavailable: {0}")]
    EnvironmentUnavailable(String),
    /// Path contains a symlink where a private directory or file is required.
    #[error("refusing symlink at private path")]
    Symlink,
    /// Private directory or file permissions are unsafe.
    #[error("unsafe permissions on private path")]
    UnsafePermissions,
    /// Path is owned by another user.
    #[error("private path is owned by another user")]
    UnsafeOwner,
    /// Expected directory was another file type.
    #[error("private path is not a directory")]
    NotDirectory,
    /// Expected regular file was another file type.
    #[error("private path is not a regular file")]
    NotRegularFile,
    /// Underlying filesystem error with a non-secret message.
    #[error("storage I/O error: {0}")]
    Io(String),
    /// Atomic replacement installed the new entry but directory sync failed and
    /// rollback could not be proven. Callers must treat the write as committed.
    #[error("atomic replacement committed but directory sync failed: {0}")]
    CommittedAfterSyncFailure(String),
    /// No protected key material is available; no plaintext fallback exists.
    #[error("secret key provider unavailable: {0}")]
    KeyProviderUnavailable(String),
    /// Encrypted record failed authentication or is corrupt.
    #[error("stored record is corrupt or authentication failed")]
    Corrupt,
    /// State file has a schema version this runtime does not understand.
    #[error("unsupported state schema version {0}")]
    UnsupportedSchema(u32),
    /// Required metadata field is missing or invalid.
    #[error("invalid stored metadata: {0}")]
    InvalidMetadata(&'static str),
    /// Policy requires an unsupported authorization method.
    #[error("unsupported stored policy method")]
    UnsupportedPolicy,
    /// Encrypted credentials exist but the profile key has not been unlocked.
    #[error("profile store is locked; passphrase required")]
    Locked,
    /// The supplied passphrase could not unlock the encrypted profile store.
    #[error("profile store passphrase was rejected")]
    UnlockFailed,
    /// Approval state could not be persisted and was marked unusable.
    #[error("approval state is poisoned after a persistence failure: {0}")]
    ApprovalStatePoisoned(String),
    /// Credentials were cleared locally but deletion failed; stale stored
    /// credentials must never be restored.
    #[error("stored credentials were revoked after deletion failed: {0}")]
    CredentialsRevoked(String),
    /// Platform lacks the required safe primitives.
    #[error("this platform is unsupported")]
    UnsupportedPlatform,
}

impl From<std::io::Error> for StoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.kind().to_string())
    }
}

impl From<MatrixStoreError> for StoreError {
    fn from(err: MatrixStoreError) -> Self {
        match err {
            MatrixStoreError::Symlink => Self::Symlink,
            MatrixStoreError::UnsafePermissions => Self::UnsafePermissions,
            MatrixStoreError::UnsafeOwner => Self::UnsafeOwner,
            MatrixStoreError::Corrupt => Self::Corrupt,
            MatrixStoreError::InvalidName => Self::InvalidMetadata("entry name"),
            MatrixStoreError::EmptyPassphrase => {
                Self::KeyProviderUnavailable("empty passphrase".into())
            }
            MatrixStoreError::InvalidIterations => {
                Self::KeyProviderUnavailable("invalid iteration count".into())
            }
            MatrixStoreError::Randomness => {
                Self::KeyProviderUnavailable("randomness source failed".into())
            }
            MatrixStoreError::Unavailable(message) => Self::KeyProviderUnavailable(message),
            MatrixStoreError::Io(message) => Self::Io(message),
            MatrixStoreError::CommittedAfterSyncFailure(message) => {
                Self::CommittedAfterSyncFailure(message)
            }
        }
    }
}

/// Environment used for XDG path resolution. Tests inject this map instead of
/// mutating process-global environment variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathEnv {
    /// `$HOME` used for conventional XDG defaults.
    pub home: Option<PathBuf>,
    /// `$XDG_CONFIG_HOME`.
    pub xdg_config_home: Option<PathBuf>,
    /// `$XDG_STATE_HOME`.
    pub xdg_state_home: Option<PathBuf>,
    /// `$XDG_RUNTIME_DIR`.
    pub xdg_runtime_dir: Option<PathBuf>,
}

impl PathEnv {
    /// Read the relevant XDG variables from the process environment. The
    /// caller owns the snapshot; no mutation happens.
    pub fn from_process_env() -> Self {
        let non_empty = |key: &str| {
            std::env::var_os(key)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        Self {
            home: std::env::var_os("HOME").map(PathBuf::from),
            xdg_config_home: non_empty("XDG_CONFIG_HOME"),
            xdg_state_home: non_empty("XDG_STATE_HOME"),
            xdg_runtime_dir: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        }
    }

    /// Resolve config, state and runtime paths for one validated profile.
    pub fn resolve(&self, profile: &str) -> Result<ProfilePaths, StoreError> {
        validate_profile_name(profile)?;
        let home = self
            .home
            .as_deref()
            .filter(|p| p.is_absolute())
            .ok_or_else(|| {
                StoreError::EnvironmentUnavailable(
                    "HOME must point to an absolute directory".into(),
                )
            })?;
        let config_home = match self
            .xdg_config_home
            .as_deref()
            .filter(|path| !path.as_os_str().is_empty())
        {
            Some(path) => require_absolute(path, "XDG_CONFIG_HOME")?,
            None => home.join(".config"),
        };
        let state_home = match self
            .xdg_state_home
            .as_deref()
            .filter(|path| !path.as_os_str().is_empty())
        {
            Some(path) => require_absolute(path, "XDG_STATE_HOME")?,
            None => home.join(".local/state"),
        };
        let runtime_base = self
            .xdg_runtime_dir
            .as_deref()
            .filter(|p| p.is_absolute())
            .ok_or_else(|| {
                StoreError::EnvironmentUnavailable(
                    "XDG_RUNTIME_DIR is unavailable; set it to a private user directory (0700) before running the daemon".into(),
                )
            })?;
        let state_root = state_home.join("mxcat");
        let profile_state_dir = state_root.join(profile);
        let runtime_root = runtime_base.join("mxcat");
        let runtime_dir = runtime_root.join(profile);
        Ok(ProfilePaths {
            profile: profile.to_owned(),
            config_path: config_home.join("mxcat/config.toml"),
            state_root,
            profile_state_dir,
            runtime_base: runtime_base.to_path_buf(),
            runtime_root,
            runtime_dir: runtime_dir.clone(),
            socket_path: runtime_dir.join("daemon.sock"),
            lock_path: runtime_dir.join("daemon.lock"),
        })
    }
}

fn require_absolute(path: &Path, key: &str) -> Result<PathBuf, StoreError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Err(StoreError::EnvironmentUnavailable(format!(
            "{key} must be an absolute path"
        )))
    }
}

/// Resolve paths from the current process environment.
pub fn resolve_paths(profile: &str) -> Result<ProfilePaths, StoreError> {
    PathEnv::from_process_env().resolve(profile)
}

/// Validate a profile name using the service-name character rules.
pub fn validate_profile_name(profile: &str) -> Result<(), StoreError> {
    let bytes = profile.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PROFILE_NAME_LEN {
        return Err(StoreError::InvalidProfile);
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(StoreError::InvalidProfile);
    }
    if !bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(StoreError::InvalidProfile);
    }
    Ok(())
}

/// Resolved paths for one profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePaths {
    /// Validated profile name.
    pub profile: String,
    /// `$XDG_CONFIG_HOME/mxcat/config.toml`.
    pub config_path: PathBuf,
    /// `$XDG_STATE_HOME/mxcat`.
    pub state_root: PathBuf,
    /// `$XDG_STATE_HOME/mxcat/<profile>`.
    pub profile_state_dir: PathBuf,
    /// `$XDG_RUNTIME_DIR`.
    pub runtime_base: PathBuf,
    /// `$XDG_RUNTIME_DIR/mxcat`.
    pub runtime_root: PathBuf,
    /// `$XDG_RUNTIME_DIR/mxcat/<profile>`.
    pub runtime_dir: PathBuf,
    /// Unix socket path inside `runtime_dir`.
    pub socket_path: PathBuf,
    /// Startup/singleton lock path inside `runtime_dir`.
    pub lock_path: PathBuf,
}

impl ProfilePaths {
    /// Resolve paths from the process environment.
    pub fn resolve(profile: &str) -> Result<Self, StoreError> {
        resolve_paths(profile)
    }

    /// Create or validate the private runtime directories. The base
    /// `$XDG_RUNTIME_DIR` must already exist as a private user directory.
    pub fn prepare_runtime(&self) -> Result<(), StoreError> {
        validate_runtime_base(&self.runtime_base)?;
        ensure_private_dir(&self.runtime_root)?;
        ensure_private_dir(&self.runtime_dir)?;
        Ok(())
    }

    /// Create or validate the private state directories.
    pub fn prepare_state(&self) -> Result<(), StoreError> {
        ensure_private_dir(&self.state_root)?;
        ensure_private_dir(&self.profile_state_dir)?;
        Ok(())
    }
}

/// Return the current real user ID through a safe wrapper.
pub fn current_uid() -> Result<u32, StoreError> {
    Ok(nix::unistd::getuid().as_raw())
}

/// Return true when `path` is syntactically normalized without parent
/// components. XDG paths are user supplied; refuse `..` before use.
pub fn validate_safe_absolute_path(path: &Path) -> Result<(), StoreError> {
    if !path.is_absolute() {
        return Err(StoreError::InvalidMetadata("path must be absolute"));
    }
    for component in path.components() {
        match component {
            Component::ParentDir | Component::CurDir => {
                return Err(StoreError::InvalidMetadata("path must be normalized"));
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_runtime_base(base: &Path) -> Result<(), StoreError> {
    validate_safe_absolute_path(base)?;
    let meta = fs::symlink_metadata(base).map_err(|_| {
        StoreError::EnvironmentUnavailable(
            "XDG_RUNTIME_DIR is unavailable; set it to a private user directory (0700) before running the daemon".into(),
        )
    })?;
    validate_private_dir_meta(&meta)?;
    Ok(())
}

fn validate_private_dir_meta(meta: &fs::Metadata) -> Result<(), StoreError> {
    if meta.file_type().is_symlink() {
        return Err(StoreError::Symlink);
    }
    if !meta.is_dir() {
        return Err(StoreError::NotDirectory);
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

fn enforce_owner(meta: &fs::Metadata) -> Result<(), StoreError> {
    let uid = current_uid()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != uid {
            return Err(StoreError::UnsafeOwner);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (meta, uid);
    }
    Ok(())
}

fn validate_ancestor_dir_meta(meta: &fs::Metadata) -> Result<(), StoreError> {
    if meta.file_type().is_symlink() {
        return Err(StoreError::Symlink);
    }
    if !meta.is_dir() {
        return Err(StoreError::NotDirectory);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = meta.uid();
        let current = current_uid()?;
        // Conventional ancestors such as / and /home are root-owned; the
        // current user's own ancestors are also allowed, but arbitrary foreign
        // owners are refused.
        if uid != current && uid != 0 {
            return Err(StoreError::UnsafeOwner);
        }
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 {
            // A root-owned sticky temporary root such as /tmp (1777) is a
            // conventional shared ancestor; non-sticky writable directories
            // (for example a 0770 group share) remain refused.
            let root_owned_sticky_temp = uid == 0 && mode & 0o1000 != 0;
            if !root_owned_sticky_temp {
                return Err(StoreError::UnsafePermissions);
            }
        }
    }
    #[cfg(not(unix))]
    {
        enforce_owner(meta)?;
    }
    Ok(())
}

/// Create or validate a private directory (0700) owned by the current user.
/// Missing ancestors are created privately; existing symlinks (including in
/// ancestors), foreign owners, group/other-writable existing ancestors and
/// group/other permissions on the target are refused.
pub fn ensure_private_dir(path: &Path) -> Result<(), StoreError> {
    validate_safe_absolute_path(path)?;
    validate_ancestors(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            validate_private_dir_meta(&meta)?;
            return Ok(());
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let mut missing = Vec::new();
    let mut cursor = Some(path);
    while let Some(current) = cursor {
        match fs::symlink_metadata(current) {
            Ok(meta) => {
                validate_ancestor_dir_meta(&meta)?;
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                missing.push(current.to_path_buf());
                cursor = current.parent();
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
        validate_private_dir_meta(&meta)?;
        set_mode(dir, 0o700)?;
    }
    let meta = fs::symlink_metadata(path)?;
    validate_private_dir_meta(&meta)?;
    Ok(())
}

/// Validate an existing private directory (owner, 0700-equivalent, no symlink
/// and no group/other-writable directory in its ancestors) without creating
/// anything.
pub fn validate_private_dir(path: &Path) -> Result<(), StoreError> {
    validate_safe_absolute_path(path)?;
    validate_ancestors(path)?;
    let meta = fs::symlink_metadata(path)?;
    validate_private_dir_meta(&meta)
}

fn validate_ancestors(path: &Path) -> Result<(), StoreError> {
    let mut cursor = path.parent();
    while let Some(parent) = cursor {
        if parent.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(parent) {
            Ok(meta) => validate_ancestor_dir_meta(&meta)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        cursor = parent.parent();
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        let meta = fs::symlink_metadata(path)?;
        if meta.permissions().mode() & 0o777 != mode {
            return Err(StoreError::UnsafePermissions);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Err(StoreError::UnsupportedPlatform)
    }
}

/// Validate an existing private regular file (0600 with no execute bits).
pub fn validate_private_file(meta: &fs::Metadata) -> Result<(), StoreError> {
    if meta.file_type().is_symlink() {
        return Err(StoreError::Symlink);
    }
    if !meta.is_file() {
        return Err(StoreError::NotRegularFile);
    }
    enforce_owner(meta)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 || mode & 0o111 != 0 || mode != 0o600 {
            return Err(StoreError::UnsafePermissions);
        }
    }
    Ok(())
}

fn map_open_error(err: Errno) -> StoreError {
    match err {
        Errno::ELOOP => StoreError::Symlink,
        Errno::ENOENT => StoreError::Io("not found".into()),
        other => StoreError::Io(other.to_string()),
    }
}

/// Open an existing private regular file for reading without following
/// symlinks or blocking if the path is replaced by a FIFO before open.
pub fn open_private_read(path: &Path) -> Result<Option<File>, StoreError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        match fs::symlink_metadata(parent) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        }
    }
    validate_ancestors(path)?;
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    validate_private_file(&meta)?;
    let flags = OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
    let fd = match open(path, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::ENOENT) => return Ok(None),
        Err(err) => return Err(map_open_error(err)),
    };
    let file = File::from(fd);
    let opened_meta = file.metadata()?;
    validate_private_file(&opened_meta)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != opened_meta.dev() || meta.ino() != opened_meta.ino() {
            return Err(StoreError::Io(
                "private file changed while it was being opened".into(),
            ));
        }
    }
    Ok(Some(file))
}

fn read_private_bytes(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    let Some(mut file) = open_private_read(path)? else {
        return Ok(None);
    };
    if file.metadata()?.len() > MAX_PRIVATE_STATE_BYTES {
        return Err(StoreError::Corrupt);
    }
    let mut bytes = Vec::new();
    // Bound the read even if the file grows after the metadata check.
    std::io::Read::by_ref(&mut file)
        .take(MAX_PRIVATE_STATE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PRIVATE_STATE_BYTES {
        return Err(StoreError::Corrupt);
    }
    Ok(Some(bytes))
}

fn sync_dir(path: &Path) -> Result<(), StoreError> {
    let dir = File::open(path)?;
    dir.sync_all()?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AtomicSyncPolicy {
    /// Restore the previous entry (or remove the new entry) when post-rename
    /// parent-directory fsync fails.
    Rollback,
    /// Keep the newly renamed entry on sync failure so fail-closed markers
    /// stay visible, and return a committed error.
    KeepCommitted,
}

fn sync_dir_with<F>(path: &Path, sync_parent: &mut F) -> Result<(), StoreError>
where
    F: FnMut(&Path) -> Result<(), StoreError>,
{
    sync_parent(path)
}

fn atomic_write_private_impl<F>(
    path: &Path,
    bytes: &[u8],
    policy: AtomicSyncPolicy,
    sync_parent: &mut F,
) -> Result<(), StoreError>
where
    F: FnMut(&Path) -> Result<(), StoreError>,
{
    let parent = path.parent().ok_or(StoreError::InvalidMetadata("parent"))?;
    validate_safe_absolute_path(parent)?;
    crate::store::validate_ancestors(parent)?;
    let parent_meta = fs::symlink_metadata(parent)?;
    validate_private_dir_meta(&parent_meta)?;
    let target_exists = match fs::symlink_metadata(path) {
        Ok(meta) => {
            validate_private_file(&meta)?;
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(err.into()),
    };
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(StoreError::InvalidMetadata("file name"))?;
    if name.is_empty() || name.len() > 128 || name.contains('/') || name == "." || name == ".." {
        return Err(StoreError::InvalidMetadata("file name"));
    }
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let suffix = hex::encode(random_suffix());
    let tmp = parent.join(format!(
        ".tmp-{}-{}-{suffix}-{name}",
        std::process::id(),
        counter,
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let write_result = (|| -> Result<(), StoreError> {
        set_mode(&tmp, 0o600)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    let backup_path = if target_exists {
        let backup = parent.join(format!(
            ".tmp-bak-{}-{}-{suffix}-{name}",
            std::process::id(),
            counter,
        ));
        if let Err(error) = fs::hard_link(path, &backup) {
            let _ = fs::remove_file(&tmp);
            return Err(error.into());
        }
        Some(backup)
    } else {
        None
    };
    if let Err(error) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        if let Some(backup) = &backup_path {
            let _ = fs::remove_file(backup);
        }
        return Err(error.into());
    }
    let sync_result = sync_dir_with(parent, sync_parent)
        .or_else(|first| sync_dir_with(parent, sync_parent).map_err(|_| first));
    if sync_result.is_ok() {
        if let Some(backup) = backup_path {
            let _ = fs::remove_file(backup);
        }
        return Ok(());
    }
    let sync_error = sync_result.expect_err("sync failure checked");
    match policy {
        AtomicSyncPolicy::KeepCommitted => {
            if let Some(backup) = backup_path {
                let _ = fs::remove_file(backup);
            }
            Err(StoreError::CommittedAfterSyncFailure(
                sync_error.to_string(),
            ))
        }
        AtomicSyncPolicy::Rollback => {
            let rollback_result = match &backup_path {
                Some(backup) => fs::rename(backup, path),
                None => match fs::remove_file(path) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err),
                },
            };
            if rollback_result.is_ok() {
                let _ = sync_dir_with(parent, sync_parent);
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

/// Atomically write a private file: temp file with mode 0600 in the same
/// directory, `fsync`, optional backup, rename and directory `fsync` with one
/// durable retry. Persistent post-rename sync failure restores the previous
/// entry (or removes the new entry) before returning an error, so callers do
/// not observe a failed save while new content is live. If rollback itself
/// fails, [`StoreError::CommittedAfterSyncFailure`] reports that the new
/// entry is committed and visible. Symlinks and unsafe targets are refused.
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut sync_parent = sync_dir;
    atomic_write_private_impl(path, bytes, AtomicSyncPolicy::Rollback, &mut sync_parent)
}

fn atomic_write_private_keep_committed(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut sync_parent = sync_dir;
    atomic_write_private_impl(
        path,
        bytes,
        AtomicSyncPolicy::KeepCommitted,
        &mut sync_parent,
    )
}

fn random_suffix() -> [u8; 8] {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let value = COUNTER.fetch_add(1, Ordering::Relaxed)
        ^ ((std::process::id() as u64) << 32)
        ^ std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
    value.to_be_bytes()
}

/// Bounded durable consumed-enrollment replay state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentReplayState {
    /// State schema version.
    pub schema_version: u32,
    /// Consumed enrollment message deduplication records.
    pub entries: Vec<EnrollmentReplayRecord>,
}

impl Default for EnrollmentReplayState {
    fn default() -> Self {
        Self::empty()
    }
}

impl EnrollmentReplayState {
    /// Empty replay state with the current schema version.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            entries: Vec::new(),
        }
    }

    /// Validate schema, bounds, identifiers and duplicate entries.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != STATE_SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchema(self.schema_version));
        }
        if self.entries.len() > MAX_ENROLLMENT_REPLAY_RECORDS {
            return Err(StoreError::InvalidMetadata("enrollment replay entry count"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for entry in &self.entries {
            let valid_device = !entry.sender_device.is_empty()
                && entry.sender_device.len() <= 255
                && !entry.sender_device.chars().any(char::is_control);
            let valid_fingerprint = !entry.sender_key_fingerprint.is_empty()
                && entry.sender_key_fingerprint.len() <= 255
                && !entry
                    .sender_key_fingerprint
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace());
            let valid_message_id = mxcat_matrix::is_lowercase_hex_32(&entry.message_id);
            if !valid_device || !valid_fingerprint || !valid_message_id || entry.expires_at_ms == 0
            {
                return Err(StoreError::InvalidMetadata("enrollment replay entry"));
            }
            if !seen.insert((
                entry.sender_device.as_str(),
                entry.sender_key_fingerprint.as_str(),
                entry.message_id.as_str(),
            )) {
                return Err(StoreError::InvalidMetadata(
                    "duplicate enrollment replay entry",
                ));
            }
        }
        Ok(())
    }

    /// Remove entries expired before `now_ms`; returns whether anything was
    /// removed. Entries expiring exactly at `now_ms` are retained so replay
    /// protection covers the full freshness boundary.
    pub fn prune_expired(&mut self, now_ms: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.expires_at_ms >= now_ms);
        self.entries.len() != before
    }
}

/// One consumed authenticated enrollment message identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentReplayRecord {
    /// Authenticated sender device identifier.
    pub sender_device: String,
    /// Full SHA-256 fingerprint of the authenticated sender key binding.
    pub sender_key_fingerprint: String,
    /// Logical enrollment message identifier (128-bit lowercase hex).
    pub message_id: String,
    /// Wall-clock expiry in milliseconds.
    pub expires_at_ms: u64,
}

/// Open a private append-only diagnostic log file. Refuses symlinks (including
/// ancestors), foreign owners, non-private files and group/world-writable
/// parent or ancestor directories.
pub fn open_private_log_file(path: &Path) -> Result<File, StoreError> {
    validate_safe_absolute_path(path)?;
    validate_ancestors(path)?;
    let parent = path
        .parent()
        .ok_or(StoreError::InvalidMetadata("log parent"))?;
    let parent_meta = fs::symlink_metadata(parent)?;
    validate_private_dir_meta(&parent_meta)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if parent_meta.permissions().mode() & 0o022 != 0 {
            return Err(StoreError::UnsafePermissions);
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        validate_private_file(&meta)?;
    } else if let Err(err) = fs::symlink_metadata(path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        return Err(err.into());
    }
    let flags =
        OFlag::O_WRONLY | OFlag::O_APPEND | OFlag::O_CREAT | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW;
    let fd = open(path, flags, Mode::from_bits_truncate(0o600)).map_err(map_open_error)?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    validate_private_file(&meta)?;
    Ok(file)
}

/// A secret UTF-8 string with redacted formatting and best-effort byte
/// clearing on drop.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretText(Vec<u8>);

impl SecretText {
    /// Wrap a secret string.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into().into_bytes())
    }

    /// Construct from validated UTF-8 secret bytes without an intermediate
    /// unprotected string copy.
    ///
    /// # Errors
    ///
    /// Returns `None` when the bytes are not valid UTF-8.
    pub fn from_bytes(bytes: Vec<u8>) -> Option<Self> {
        std::str::from_utf8(&bytes).ok()?;
        Some(Self(bytes))
    }

    /// Borrow the secret text for a trusted consumer.
    pub fn expose(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }

    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText(<redacted>)")
    }
}

impl fmt::Display for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

// `SecretText` intentionally has no `Serialize` or `Deserialize` implementation
// so serializing an IPC request, event, status or diagnostic cannot emit a
// secret in JSON. The only persisted form is inside the encrypted credential
// store, which uses the explicit private helpers below instead of a general
// serde implementation.
mod stored_secret_serde {
    use super::SecretText;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S: Serializer>(
        value: &SecretText,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.expose())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<SecretText, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = SecretText;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a secret string")
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(SecretText::new(value))
            }
            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(SecretText::new(value))
            }
        }
        deserializer.deserialize_str(Visitor)
    }

    pub(super) fn serialize_option<S: Serializer>(
        value: &Option<SecretText>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(secret) => serializer.serialize_some(&StoredSecretRef(secret)),
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize_option<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<SecretText>, D::Error> {
        let option = Option::<String>::deserialize(deserializer)?;
        Ok(option.map(SecretText::new))
    }

    struct StoredSecretRef<'a>(&'a SecretText);
    impl Serialize for StoredSecretRef<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serialize(self.0, serializer)
        }
    }
}

/// Persistent Matrix credentials. These are encrypted on disk; `Debug` never
/// prints tokens.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredCredentials {
    /// Record schema version.
    pub schema_version: u32,
    /// Matrix account identifier.
    pub user_id: String,
    /// This installation's device identifier.
    pub device_id: String,
    /// Approved homeserver base URL.
    pub homeserver: String,
    /// Access token (secret). Only the encrypted store serializes this field.
    #[serde(
        serialize_with = "stored_secret_serde::serialize",
        deserialize_with = "stored_secret_serde::deserialize"
    )]
    pub access_token: SecretText,
    /// Optional refresh token (secret).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "stored_secret_serde::serialize_option",
        deserialize_with = "stored_secret_serde::deserialize_option"
    )]
    pub refresh_token: Option<SecretText>,
    /// Serialized Matrix SDK OAuth session (contains tokens; secret).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "stored_secret_serde::serialize_option",
        deserialize_with = "stored_secret_serde::deserialize_option"
    )]
    pub oauth_session_json: Option<SecretText>,
    /// Optional modeled access-token expiry in wall milliseconds used only as
    /// a refresh scheduling hint. The Matrix SDK does not currently expose an
    /// authoritative server-provided expiry, so this value never acts as a
    /// hard logout: a past deadline triggers a refresh attempt before any
    /// fail-closed decision. Records written before this field existed remain
    /// readable; the runtime anchors their refresh schedule from `saved_at_ms`
    /// or first observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token_expires_at_ms: Option<u64>,
    /// Saved wall time in milliseconds.
    pub saved_at_ms: u64,
}

impl fmt::Debug for StoredCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCredentials")
            .field("schema_version", &self.schema_version)
            .field("user_id", &self.user_id)
            .field("device_id", &self.device_id)
            .field("homeserver", &self.homeserver)
            .field("access_token", &self.access_token)
            .field("refresh_token", &self.refresh_token)
            .field("oauth_session_json", &self.oauth_session_json)
            .field(
                "access_token_expires_at_ms",
                &self.access_token_expires_at_ms,
            )
            .field("saved_at_ms", &self.saved_at_ms)
            .finish()
    }
}

impl StoredCredentials {
    /// Validate schema and required non-secret fields.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != STATE_SCHEMA_VERSION
            && self.schema_version != CREDENTIALS_SCHEMA_VERSION
        {
            return Err(StoreError::UnsupportedSchema(self.schema_version));
        }
        if self.user_id.is_empty()
            || self.user_id.len() > 255
            || self.device_id.is_empty()
            || self.device_id.len() > 255
            || self.homeserver.is_empty()
            || self.homeserver.len() > 512
            || !self.homeserver.starts_with("https://")
            || self.access_token.is_empty()
        {
            return Err(StoreError::InvalidMetadata("credentials fields"));
        }
        if self.oauth_session_json.as_ref().is_some_and(|session| {
            session.expose().is_empty() || session.expose().len() > 1_048_576
        }) {
            return Err(StoreError::InvalidMetadata("credentials OAuth session"));
        }
        Ok(())
    }

    /// Whether this record carries the SDK OAuth session needed for restore.
    #[must_use]
    pub fn has_oauth_session(&self) -> bool {
        self.oauth_session_json
            .as_ref()
            .is_some_and(|session| !session.is_empty())
    }

    /// Return a copy normalized to the current credential schema version.
    #[must_use]
    pub fn normalized(&self) -> Self {
        let mut value = self.clone();
        value.schema_version = CREDENTIALS_SCHEMA_VERSION;
        value
    }
}

/// One explicitly approved peer device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedDevice {
    /// Peer Matrix device identifier.
    pub device_id: String,
    /// Full SHA-256 fingerprint (64 lowercase hex characters) of the pinned
    /// verified peer device key. The short display fingerprint is never stored
    /// or compared as an authorization binding.
    pub key_fingerprint: String,
    /// Optional approver device provenance for delegated enrollment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_by: Option<String>,
    /// Approval wall time in milliseconds.
    pub approved_at_ms: u64,
}

/// Delegated approver grant metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverRecord {
    /// Approver device identifier.
    pub device_id: String,
    /// Full SHA-256 fingerprint (64 lowercase hex characters) of the pinned
    /// verified approver device key.
    pub key_fingerprint: String,
    /// Granted wall time in milliseconds.
    pub granted_at_ms: u64,
}

/// Persistent approvals, restored across daemon restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalState {
    /// Schema version.
    pub schema_version: u32,
    /// Approved peer devices.
    pub approved_devices: Vec<ApprovedDevice>,
    /// Delegated approvers.
    pub approvers: Vec<ApproverRecord>,
}

impl ApprovalState {
    /// Empty schema-versioned state.
    pub fn empty() -> Self {
        Self {
            schema_version: APPROVALS_SCHEMA_VERSION,
            approved_devices: Vec::new(),
            approvers: Vec::new(),
        }
    }

    /// Validate schema, full SHA-256 key bindings and unique identifiers.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != APPROVALS_SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchema(self.schema_version));
        }
        let mut seen = std::collections::BTreeSet::new();
        for device in &self.approved_devices {
            if device.device_id.is_empty()
                || device.device_id.len() > 255
                || !is_full_sha256_fingerprint(&device.key_fingerprint)
                || device
                    .delegated_by
                    .as_ref()
                    .is_some_and(|id| id.is_empty() || id.len() > 255)
                || !seen.insert(device.device_id.as_str())
            {
                return Err(StoreError::InvalidMetadata("approved device"));
            }
        }
        let mut approvers = std::collections::BTreeSet::new();
        for approver in &self.approvers {
            if approver.device_id.is_empty()
                || approver.device_id.len() > 255
                || !is_full_sha256_fingerprint(&approver.key_fingerprint)
                || !approvers.insert(approver.device_id.as_str())
            {
                return Err(StoreError::InvalidMetadata("approver"));
            }
        }
        Ok(())
    }
}

fn is_full_sha256_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Default for ApprovalState {
    fn default() -> Self {
        Self::empty()
    }
}

/// Enrollment, approval and revocation decision kinds recorded in the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    /// Enrollment request admitted by a listener.
    Requested,
    /// Peer access approved locally or by a delegated approver.
    Approved,
    /// Enrollment request denied.
    Denied,
    /// Peer approval or grant revoked.
    Revoked,
    /// Listener confirmation returned to the requester.
    Confirmed,
    /// Delegated approver explicitly added.
    ApproverAdded,
    /// Delegated approver explicitly removed.
    ApproverRemoved,
    /// Pending enrollment request cancelled or invalidated.
    Cancelled,
    /// Pending enrollment request expired.
    Expired,
}

impl AuditDecision {
    /// Stable lowercase label for diagnostics and tests.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Revoked => "revoked",
            Self::Confirmed => "confirmed",
            Self::ApproverAdded => "approver_added",
            Self::ApproverRemoved => "approver_removed",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
        }
    }
}

/// One bounded audit record. It intentionally carries only timestamps,
/// decision labels and identifiers; secrets, tokens, keys, SDP and payloads
/// are excluded by schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    /// Decision wall time in milliseconds.
    pub timestamp_ms: u64,
    /// Acting Matrix device identifier.
    pub actor_device: String,
    /// Decision kind.
    pub decision: AuditDecision,
    /// Optional enrollment request identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Optional 128-bit challenge identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<String>,
    /// Optional requesting peer device identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_device: Option<String>,
    /// Optional named approver device identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_device: Option<String>,
    /// Optional listener device identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listener_device: Option<String>,
    /// Optional listener boot generation binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_generation: Option<u64>,
}

impl AuditRecord {
    /// Validate bounded identifier fields and hex request/challenge values.
    pub fn validate(&self) -> Result<(), StoreError> {
        validate_audit_device("actor device", &self.actor_device)?;
        if let Some(value) = &self.request_id
            && !mxcat_matrix::is_lowercase_hex_32(value)
        {
            return Err(StoreError::InvalidMetadata("audit request id"));
        }
        if let Some(value) = &self.challenge_id
            && !mxcat_matrix::is_lowercase_hex_32(value)
        {
            return Err(StoreError::InvalidMetadata("audit challenge id"));
        }
        for (what, value) in [
            ("audit requester device", self.requester_device.as_deref()),
            ("audit approver device", self.approver_device.as_deref()),
            ("audit listener device", self.listener_device.as_deref()),
        ] {
            if let Some(value) = value {
                validate_audit_device(what, value)?;
            }
        }
        Ok(())
    }
}

fn validate_audit_device(what: &'static str, value: &str) -> Result<(), StoreError> {
    if value.is_empty()
        || value.len() > 255
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(StoreError::InvalidMetadata(what));
    }
    Ok(())
}

/// Bounded, versioned durable audit log persisted atomically in profile state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditLog {
    /// Schema version.
    pub schema_version: u32,
    /// Retained records ordered oldest to newest, capped at
    /// [`MAX_AUDIT_RECORDS`].
    pub records: Vec<AuditRecord>,
}

impl AuditLog {
    /// Empty schema-versioned audit log.
    pub fn empty() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            records: Vec::new(),
        }
    }

    /// Validate schema, record fields and bounded retention size.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != STATE_SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchema(self.schema_version));
        }
        if self.records.len() > MAX_AUDIT_RECORDS {
            return Err(StoreError::InvalidMetadata("audit retention"));
        }
        for record in &self.records {
            record.validate()?;
        }
        Ok(())
    }

    /// Append one validated record, dropping the oldest entry when the bounded
    /// retention cap is reached.
    pub fn push(&mut self, record: AuditRecord) {
        if self.records.len() >= MAX_AUDIT_RECORDS {
            let overflow = self.records.len() + 1 - MAX_AUDIT_RECORDS;
            self.records.drain(..overflow);
        }
        self.records.push(record);
    }
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::empty()
    }
}

/// Versioned service policy metadata kept separate from credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePolicyRecord {
    /// Policy record schema version.
    pub schema_version: u32,
    /// Service name this policy applies to.
    pub service: String,
    /// Required authorization method identifier (`device-v1` or `totp-v1`).
    pub required_method: String,
    /// Whether verified device approval is mandatory.
    pub require_verified_device: bool,
}

impl ServicePolicyRecord {
    /// Whether the record selects the optional TOTP authorization method.
    pub fn is_totp(&self) -> bool {
        self.required_method == mxcat_core::TOTP_AUTH_METHOD
    }

    /// Validate schema, service name and supported authorization method.
    ///
    /// `totp-v1` is accepted only when this build enables the `totp-v1`
    /// feature. A feature-off runtime therefore rejects stored TOTP policy
    /// records fail-closed instead of treating them as `device-v1`.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != STATE_SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchema(self.schema_version));
        }
        mxcat_core::ServiceName::new(&self.service)
            .map_err(|_| StoreError::InvalidMetadata("service policy name"))?;
        let supported = self.required_method == mxcat_core::AuthorizationMethod::DEVICE_V1_ID
            || (self.required_method == mxcat_core::TOTP_AUTH_METHOD && cfg!(feature = "totp-v1"));
        if !supported {
            return Err(StoreError::UnsupportedPolicy);
        }
        if !self.require_verified_device {
            return Err(StoreError::UnsupportedPolicy);
        }
        Ok(())
    }
}

/// Service policy metadata file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePolicyState {
    /// Schema version.
    pub schema_version: u32,
    /// Per-service policy records.
    pub policies: Vec<ServicePolicyRecord>,
}

impl ServicePolicyState {
    /// Empty schema-versioned state.
    pub fn empty() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            policies: Vec::new(),
        }
    }

    /// Validate schema and every record.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != STATE_SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchema(self.schema_version));
        }
        let mut seen = std::collections::BTreeSet::new();
        for policy in &self.policies {
            policy.validate()?;
            if !seen.insert(policy.service.as_str()) {
                return Err(StoreError::InvalidMetadata("duplicate service policy"));
            }
        }
        Ok(())
    }
}

impl Default for ServicePolicyState {
    fn default() -> Self {
        Self::empty()
    }
}

/// Persisted trust continuity for one same-account device.
///
/// This records only the public key token and verification/reset flags needed
/// to preserve key-change and Matrix-verification-reset semantics across a
/// daemon restart. It never records sessions, message contents or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceTrustRecord {
    /// Matrix device identifier.
    pub device_id: String,
    /// Last observed public device key token, when the directory reported one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Whether the local adapter last held this device as Verified.
    #[serde(default)]
    pub verified: bool,
    /// Whether explicit SAS verification is required before trust.
    #[serde(default)]
    pub verification_reset: bool,
}

impl DeviceTrustRecord {
    /// Validate bounded identifier and public key fields.
    pub fn validate(&self) -> Result<(), StoreError> {
        validate_audit_device("device trust id", &self.device_id)?;
        if let Some(key) = &self.key
            && (key.is_empty()
                || key.len() > 512
                || key.chars().any(|c| c.is_control() || c.is_whitespace())
                || mxcat_matrix::identity::DeviceKey::parse(key).is_err())
        {
            return Err(StoreError::InvalidMetadata("device trust key"));
        }
        Ok(())
    }
}

/// Persisted device trust continuity state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceTrustState {
    /// Schema version.
    pub schema_version: u32,
    /// Per-device continuity records ordered by device id.
    pub devices: Vec<DeviceTrustRecord>,
}

impl DeviceTrustState {
    /// Empty schema-versioned state.
    pub fn empty() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            devices: Vec::new(),
        }
    }

    /// Validate schema, bounds, identifiers, keys and uniqueness.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != STATE_SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchema(self.schema_version));
        }
        if self.devices.len() > MAX_DEVICE_TRUST_RECORDS {
            return Err(StoreError::InvalidMetadata("device trust retention"));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut previous: Option<&str> = None;
        for record in &self.devices {
            record.validate()?;
            if !seen.insert(record.device_id.as_str()) {
                return Err(StoreError::InvalidMetadata("duplicate device trust id"));
            }
            if previous.is_some_and(|id| id >= record.device_id.as_str()) {
                return Err(StoreError::InvalidMetadata("device trust ordering"));
            }
            previous = Some(record.device_id.as_str());
        }
        Ok(())
    }

    /// Look up a device record.
    pub fn get(&self, device_id: &str) -> Option<&DeviceTrustRecord> {
        self.devices
            .binary_search_by(|record| record.device_id.as_str().cmp(device_id))
            .ok()
            .map(|index| &self.devices[index])
    }

    /// Whether the device has an outstanding explicit-verification reset.
    pub fn is_reset(&self, device_id: &str) -> bool {
        self.get(device_id)
            .is_some_and(|record| record.verification_reset)
    }

    /// Insert or replace a device record in deterministic order. Returns true
    /// when any persisted field changed. Validation runs before persistence.
    ///
    /// Inserting a new device at [`MAX_DEVICE_TRUST_RECORDS`] is rejected and
    /// leaves the state unchanged, so the persisted retention bound can never
    /// fail validation and poison approval state. Updating an existing device
    /// is always allowed.
    pub fn upsert(&mut self, record: DeviceTrustRecord) -> bool {
        match self
            .devices
            .binary_search_by(|existing| existing.device_id.cmp(&record.device_id))
        {
            Ok(index) => {
                if self.devices[index] == record {
                    false
                } else {
                    self.devices[index] = record;
                    true
                }
            }
            Err(_) if self.devices.len() >= MAX_DEVICE_TRUST_RECORDS => false,
            Err(index) => {
                self.devices.insert(index, record);
                true
            }
        }
    }
}

impl Default for DeviceTrustState {
    fn default() -> Self {
        Self::empty()
    }
}

/// Persistent profile binding to one Matrix account.
///
/// The record is stored separately from encrypted credentials so `logout`
/// and locked startup still enforce the one-account-per-profile rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountBinding {
    /// Schema version.
    pub schema_version: u32,
    /// Bound Matrix account identifier.
    pub user_id: String,
}

impl AccountBinding {
    /// Build a binding for one validated account identifier.
    pub fn new(user_id: impl Into<String>) -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            user_id: user_id.into(),
        }
    }

    /// Validate schema version and Matrix user identifier.
    pub fn validate(&self) -> Result<(), StoreError> {
        if self.schema_version != STATE_SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchema(self.schema_version));
        }
        if self.user_id.is_empty()
            || self.user_id.len() > 255
            || mxcat_matrix::identity::UserId::parse(&self.user_id).is_err()
        {
            return Err(StoreError::InvalidMetadata("account binding user"));
        }
        Ok(())
    }
}

/// State restored at daemon startup. No session or job ownership is part of
/// this record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredState {
    /// Restored credentials, if present and decryptable.
    pub credentials: Option<StoredCredentials>,
    /// Restored persistent profile account binding, if recorded.
    pub account_binding: Option<AccountBinding>,
    /// Restored approved devices and approvers.
    pub approvals: ApprovalState,
    /// Restored service policy metadata.
    pub policies: ServicePolicyState,
    /// Restored bounded enrollment audit log.
    pub audit_log: AuditLog,
    /// Restored device trust continuity/reset state.
    pub device_trust: DeviceTrustState,
}

impl RestoredState {
    /// Whether credentials were restored.
    pub fn has_credentials(&self) -> bool {
        self.credentials.is_some()
    }

    /// Number of restored approved devices.
    pub fn approved_device_count(&self) -> usize {
        self.approvals.approved_devices.len()
    }
}

/// Secret key provider used for encrypted credential records. Implementations
/// fail closed when protected key material is unavailable; there is no
/// plaintext fallback.
pub trait SecretKeyProvider: Send + Sync {
    /// Derive 64 bytes of key material (encryption key + MAC key) for a
    /// 16-byte salt using the provider's current defaults.
    fn derive_keys(&self, salt: &[u8; 16], out: &mut [u8; 64]) -> Result<(), StoreError>;

    /// PBKDF2 iteration count recorded in newly written envelopes, or `None`
    /// for providers whose derivation is not parameterized by iterations.
    fn kdf_iterations(&self) -> Option<u32> {
        None
    }

    /// Derive keys for an envelope carrying an optional recorded iteration
    /// count. `None` denotes a legacy envelope and uses provider defaults.
    fn derive_keys_with_iterations(
        &self,
        salt: &[u8; 16],
        iterations: Option<u32>,
        out: &mut [u8; 64],
    ) -> Result<(), StoreError> {
        if let Some(iterations) = iterations
            && let Some(current) = self.kdf_iterations()
            && current != iterations
        {
            return Err(StoreError::KeyProviderUnavailable(
                "key provider cannot derive with the recorded iteration count".into(),
            ));
        }
        self.derive_keys(salt, out)
    }

    /// Install a passphrase into a deferred provider. Static providers return
    /// an error; callers must not fall back to plaintext.
    fn unlock(&self, _passphrase: &str) -> Result<(), StoreError> {
        Err(StoreError::KeyProviderUnavailable(
            "key provider does not support runtime unlock".into(),
        ))
    }

    /// Remove any installed runtime passphrase.
    fn lock(&self) {}

    /// Whether a deferred provider currently holds key material.
    fn is_unlocked(&self) -> bool {
        true
    }
}

/// Production passphrase-backed key provider.
pub struct PassphraseKeyProvider {
    inner: MatrixPassphrase,
}

impl PassphraseKeyProvider {
    /// Construct with the production minimum iteration count.
    pub fn new(passphrase: &str) -> Result<Self, StoreError> {
        let inner = MatrixPassphrase::new(passphrase)
            .map_err(|err| StoreError::KeyProviderUnavailable(err.to_string()))?;
        Ok(Self { inner })
    }

    /// Construct with an explicit iteration count for deterministic fixtures.
    #[doc(hidden)]
    pub fn with_iterations(passphrase: &str, iterations: u32) -> Result<Self, StoreError> {
        let inner = MatrixPassphrase::with_iterations(passphrase, iterations)
            .map_err(|err| StoreError::KeyProviderUnavailable(err.to_string()))?;
        Ok(Self { inner })
    }
}

impl SecretKeyProvider for PassphraseKeyProvider {
    fn derive_keys(&self, salt: &[u8; 16], out: &mut [u8; 64]) -> Result<(), StoreError> {
        MatrixKeyProvider::derive_keys(&self.inner, salt, out)
            .map_err(|err| StoreError::KeyProviderUnavailable(err.to_string()))
    }

    fn kdf_iterations(&self) -> Option<u32> {
        MatrixKeyProvider::kdf_iterations(&self.inner)
    }

    fn derive_keys_with_iterations(
        &self,
        salt: &[u8; 16],
        iterations: Option<u32>,
        out: &mut [u8; 64],
    ) -> Result<(), StoreError> {
        MatrixKeyProvider::derive_keys_with_iterations(&self.inner, salt, iterations, out)
            .map_err(|err| StoreError::KeyProviderUnavailable(err.to_string()))
    }
}

impl fmt::Debug for PassphraseKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PassphraseKeyProvider(<redacted>)")
    }
}

/// Deferred passphrase provider for a long-lived daemon. The daemon starts
/// locked so a profile with encrypted credentials can be opened and unlocked
/// over the peer-verified local IPC channel instead of taking the passphrase
/// from argv or the environment.
pub struct UnlockablePassphraseKeyProvider {
    inner: std::sync::RwLock<Option<MatrixPassphrase>>,
    iterations: Option<u32>,
}

impl Default for UnlockablePassphraseKeyProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl UnlockablePassphraseKeyProvider {
    /// Creates a locked provider that will use production PBKDF2 iterations.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: std::sync::RwLock::new(None),
            iterations: None,
        }
    }

    /// Creates a locked provider with an explicit fixture iteration count.
    #[doc(hidden)]
    #[must_use]
    pub fn with_iterations(iterations: u32) -> Self {
        Self {
            inner: std::sync::RwLock::new(None),
            iterations: Some(iterations),
        }
    }

    fn build(&self, passphrase: &str) -> Result<MatrixPassphrase, StoreError> {
        match self.iterations {
            Some(iterations) => MatrixPassphrase::with_iterations(passphrase, iterations),
            None => MatrixPassphrase::new(passphrase),
        }
        .map_err(|err| StoreError::KeyProviderUnavailable(err.to_string()))
    }
}

impl SecretKeyProvider for UnlockablePassphraseKeyProvider {
    fn derive_keys(&self, salt: &[u8; 16], out: &mut [u8; 64]) -> Result<(), StoreError> {
        let guard = self.inner.read().expect("passphrase provider lock");
        let Some(inner) = guard.as_ref() else {
            return Err(StoreError::KeyProviderUnavailable(
                "profile store is locked; passphrase required".into(),
            ));
        };
        MatrixKeyProvider::derive_keys(inner, salt, out)
            .map_err(|err| StoreError::KeyProviderUnavailable(err.to_string()))
    }

    fn kdf_iterations(&self) -> Option<u32> {
        let guard = self.inner.read().expect("passphrase provider lock");
        guard.as_ref().and_then(MatrixKeyProvider::kdf_iterations)
    }

    fn derive_keys_with_iterations(
        &self,
        salt: &[u8; 16],
        iterations: Option<u32>,
        out: &mut [u8; 64],
    ) -> Result<(), StoreError> {
        let guard = self.inner.read().expect("passphrase provider lock");
        let Some(inner) = guard.as_ref() else {
            return Err(StoreError::KeyProviderUnavailable(
                "profile store is locked; passphrase required".into(),
            ));
        };
        MatrixKeyProvider::derive_keys_with_iterations(inner, salt, iterations, out)
            .map_err(|err| StoreError::KeyProviderUnavailable(err.to_string()))
    }

    fn unlock(&self, passphrase: &str) -> Result<(), StoreError> {
        let provider = self.build(passphrase)?;
        let mut guard = self.inner.write().expect("passphrase provider lock");
        *guard = Some(provider);
        Ok(())
    }

    fn lock(&self) {
        if let Ok(mut guard) = self.inner.write() {
            *guard = None;
        }
    }

    fn is_unlocked(&self) -> bool {
        self.inner
            .read()
            .expect("passphrase provider lock")
            .is_some()
    }
}

impl fmt::Debug for UnlockablePassphraseKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnlockablePassphraseKeyProvider(<redacted>)")
    }
}

struct KeyBridge(Arc<dyn SecretKeyProvider>);

impl MatrixKeyProvider for KeyBridge {
    fn derive_keys(&self, salt: &[u8], out: &mut [u8; 64]) -> Result<(), MatrixStoreError> {
        let salt: &[u8; 16] = salt.try_into().map_err(|_| MatrixStoreError::Corrupt)?;
        self.0
            .derive_keys(salt, out)
            .map_err(|err| MatrixStoreError::Unavailable(err.to_string()))
    }

    fn kdf_iterations(&self) -> Option<u32> {
        self.0.kdf_iterations()
    }

    fn derive_keys_with_iterations(
        &self,
        salt: &[u8],
        iterations: Option<u32>,
        out: &mut [u8; 64],
    ) -> Result<(), MatrixStoreError> {
        let salt: &[u8; 16] = salt.try_into().map_err(|_| MatrixStoreError::Corrupt)?;
        self.0
            .derive_keys_with_iterations(salt, iterations, out)
            .map_err(|err| MatrixStoreError::Unavailable(err.to_string()))
    }
}

/// Abstract profile state persistence used by the daemon and engine adapters.
pub trait StateStore: Send + Sync {
    /// Load credentials, or `None` when no credentials are stored.
    fn load_credentials(&self) -> Result<Option<StoredCredentials>, StoreError>;
    /// Atomically save encrypted credentials.
    fn save_credentials(&self, credentials: &StoredCredentials) -> Result<(), StoreError>;
    /// Remove only credentials when the profile is unlocked; approvals and
    /// policies remain. Implementations with runtime lock state preserve
    /// `credentials.enc` while locked.
    fn delete_credentials(&self) -> Result<(), StoreError>;
    /// Remove only credentials when unlocked, returning `false` without
    /// unlinking while locked so Lock-racing cleanup keeps `credentials.enc`
    /// for a later Unlock/restart.
    fn delete_credentials_if_unlocked(&self) -> Result<bool, StoreError> {
        if self.is_locked() {
            return Ok(false);
        }
        self.delete_credentials()?;
        Ok(true)
    }
    /// Remove credentials even while the runtime key store is locked. Reserved
    /// for explicit logout and terminal fail-closed revocation; Lock-racing
    /// cleanup must use [`Self::delete_credentials_if_unlocked`].
    fn delete_credentials_while_locked(&self) -> Result<(), StoreError> {
        self.delete_credentials()
    }
    /// Load approvals, returning empty defaults when no file exists.
    fn load_approvals(&self) -> Result<ApprovalState, StoreError>;
    /// Persist approvals atomically.
    fn save_approvals(&self, approvals: &ApprovalState) -> Result<(), StoreError>;
    /// Load service policy metadata.
    fn load_service_policies(&self) -> Result<ServicePolicyState, StoreError>;
    /// Insert or replace one service policy record.
    fn save_service_policy(&self, record: &ServicePolicyRecord) -> Result<(), StoreError>;
    /// Load the bounded enrollment audit log.
    fn load_audit_log(&self) -> Result<AuditLog, StoreError> {
        Ok(AuditLog::empty())
    }
    /// Persist the bounded enrollment audit log atomically.
    fn save_audit_log(&self, _audit: &AuditLog) -> Result<(), StoreError> {
        Ok(())
    }
    /// Load persisted device trust continuity/reset state.
    fn load_device_trust(&self) -> Result<DeviceTrustState, StoreError> {
        Ok(DeviceTrustState::empty())
    }
    /// Persist device trust continuity/reset state atomically.
    fn save_device_trust(&self, _trust: &DeviceTrustState) -> Result<(), StoreError> {
        Ok(())
    }
    /// Load the persistent profile account binding, if present.
    fn load_account_binding(&self) -> Result<Option<AccountBinding>, StoreError> {
        Ok(None)
    }
    /// Persist the profile account binding atomically.
    fn save_account_binding(&self, binding: &AccountBinding) -> Result<(), StoreError> {
        binding.validate()
    }
    /// Remove any persistent profile account binding.
    fn delete_account_binding(&self) -> Result<(), StoreError> {
        Ok(())
    }
    /// Load durable consumed-enrollment replay state.
    fn load_enrollment_replay(&self) -> Result<EnrollmentReplayState, StoreError> {
        Ok(EnrollmentReplayState::empty())
    }
    /// Persist durable consumed-enrollment replay state atomically.
    fn save_enrollment_replay(&self, replay: &EnrollmentReplayState) -> Result<(), StoreError> {
        replay.validate()
    }
    /// Durable poison reason when approval persistence previously failed.
    fn approval_poison_reason(&self) -> Result<Option<String>, StoreError> {
        Ok(None)
    }
    /// Persist a durable fail-closed approval poison marker.
    fn mark_approvals_poisoned(&self, _reason: &str) -> Result<(), StoreError> {
        Ok(())
    }
    /// Durable reason when credential deletion failed during session clear.
    fn credentials_revoked_reason(&self) -> Result<Option<String>, StoreError> {
        Ok(None)
    }
    /// Persist a durable fail-closed credential revocation marker.
    fn mark_credentials_revoked(&self, _reason: &str) -> Result<(), StoreError> {
        Ok(())
    }
    /// Clear a credential revocation marker after credentials were removed or
    /// replaced by a fresh login.
    fn clear_credentials_revoked(&self) -> Result<(), StoreError> {
        Ok(())
    }
    /// Return a credential revocation reason that must still block restore and
    /// login. Implementations may clear a stale marker only when no encrypted
    /// credential file exists; the default keeps any marker fail-closed.
    fn active_credentials_revoked_reason(&self) -> Result<Option<String>, StoreError> {
        self.credentials_revoked_reason()
    }
    /// Unlock a deferred key provider with a passphrase and verify that any
    /// existing encrypted credentials decrypt. Wrong passphrases fail closed.
    fn unlock(&self, _passphrase: &str) -> Result<(), StoreError> {
        Err(StoreError::KeyProviderUnavailable(
            "profile store does not support runtime unlock".into(),
        ))
    }
    /// Unlock for a fresh login that will replace stale revoked credentials.
    /// Must validate the passphrase but must not restore revoked credentials.
    /// Unlike `unlock`, a durable credential-revocation marker does not block
    /// preparing the key store, because a successful fresh login atomically
    /// replaces the credentials and clears that marker; a failed login leaves
    /// the marker fail-closed.
    fn unlock_for_new_login(&self, passphrase: &str) -> Result<(), StoreError> {
        self.unlock(passphrase)
    }
    /// Lock any runtime-installed key material.
    fn lock(&self) {}
    /// Whether runtime key material is currently unlocked, independent of whether credentials exist.
    fn key_material_unlocked(&self) -> bool {
        !self.is_locked()
    }
    /// Whether encrypted credentials exist but cannot be decrypted yet.
    fn is_locked(&self) -> bool {
        false
    }
    /// Consolidate restored state at daemon startup.
    fn load_restored(&self) -> Result<RestoredState, StoreError> {
        if let Some(reason) = self.approval_poison_reason()? {
            return Err(StoreError::ApprovalStatePoisoned(reason));
        }
        if let Some(reason) = self.active_credentials_revoked_reason()? {
            return Err(StoreError::CredentialsRevoked(reason));
        }
        let account_binding = self.load_account_binding()?;
        if let Some(binding) = &account_binding {
            binding.validate()?;
        }
        Ok(RestoredState {
            credentials: self.load_credentials()?,
            account_binding,
            approvals: self.load_approvals()?,
            policies: self.load_service_policies()?,
            audit_log: self.load_audit_log()?,
            device_trust: self.load_device_trust()?,
        })
    }
}

/// File-backed profile state store.
pub struct ProfileStateStore {
    paths: ProfilePaths,
    root: PathBuf,
    secrets: EncryptedFileStore<KeyBridge>,
    key_provider: Arc<dyn SecretKeyProvider>,
    /// Serializes key-provider installation/removal with credential reads and
    /// writes. `unlock` holds the write side across provider install and
    /// credential verification so a concurrent unlock or lock cannot swap the
    /// provider between those steps; credential operations take the read side
    /// so they cannot derive keys while the provider is being replaced.
    ///
    /// Lock order: this is a leaf lock. Engine callers may hold engine locks
    /// (including `operation_lock`, `login_start_lock`, `refresh_gate`,
    /// `session_restore_lock` and `credential_lock` depending on the path)
    /// before entering store operations, and the store never acquires engine
    /// locks.
    operation_lock: std::sync::RwLock<()>,
}

impl fmt::Debug for ProfileStateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileStateStore")
            .field("profile", &self.paths.profile)
            .field("root", &self.root)
            .finish()
    }
}

impl ProfileStateStore {
    /// Open or create a private state store for `paths`. Requires a secret key
    /// provider; missing or failing key material fails closed.
    pub fn open(
        paths: &ProfilePaths,
        key_provider: Arc<dyn SecretKeyProvider>,
    ) -> Result<Self, StoreError> {
        paths.prepare_state()?;
        ensure_private_dir(&paths.profile_state_dir)?;
        let bridge = KeyBridge(key_provider.clone());
        let secrets = EncryptedFileStore::open(&paths.profile_state_dir, bridge)?;
        Ok(Self {
            paths: paths.clone(),
            root: paths.profile_state_dir.clone(),
            secrets,
            key_provider,
            operation_lock: std::sync::RwLock::new(()),
        })
    }

    /// Profile paths backing this store.
    pub fn paths(&self) -> &ProfilePaths {
        &self.paths
    }

    fn unlink_credentials(&self) -> Result<(), StoreError> {
        self.secrets.delete(CREDENTIALS_ENTRY)?;
        self.clear_credentials_revoked()?;
        Ok(())
    }

    /// Store root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn read_credentials_raw(&self) -> Result<Option<StoredCredentials>, StoreError> {
        let Some(mut bytes) = self.secrets.load(CREDENTIALS_ENTRY)? else {
            return Ok(None);
        };
        let parsed = serde_json::from_slice::<StoredCredentials>(&bytes);
        bytes.fill(0);
        let credentials = parsed.map_err(|_| StoreError::Corrupt)?;
        credentials.validate()?;
        Ok(Some(credentials))
    }

    fn credentials_file_present(&self) -> Result<bool, StoreError> {
        match fs::symlink_metadata(self.root.join("credentials.enc")) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StoreError::Symlink);
                }
                if !meta.is_file() {
                    return Err(StoreError::NotRegularFile);
                }
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn credentials_locked(&self) -> Result<bool, StoreError> {
        Ok(self.credentials_file_present()? && !self.key_provider.is_unlocked())
    }

    fn approvals_path(&self) -> PathBuf {
        self.root.join(APPROVALS_FILE)
    }

    fn policies_path(&self) -> PathBuf {
        self.root.join(POLICIES_FILE)
    }

    fn audit_path(&self) -> PathBuf {
        self.root.join(AUDIT_FILE)
    }

    fn device_trust_path(&self) -> PathBuf {
        self.root.join(DEVICE_TRUST_FILE)
    }

    fn account_binding_path(&self) -> PathBuf {
        self.root.join(ACCOUNT_BINDING_FILE)
    }

    fn enrollment_replay_path(&self) -> PathBuf {
        self.root.join(ENROLLMENT_REPLAY_FILE)
    }

    fn read_json<T: DeserializeOwned>(&self, path: &Path) -> Result<Option<T>, StoreError> {
        let Some(bytes) = read_private_bytes(path)? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| StoreError::Corrupt)
    }

    fn write_json<T: Serialize>(&self, path: &Path, value: &T) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec(value).map_err(|_| StoreError::Corrupt)?;
        if bytes.len() as u64 > MAX_PRIVATE_STATE_BYTES {
            return Err(StoreError::Io(
                "serialized private state exceeds maximum size".into(),
            ));
        }
        match atomic_write_private(path, &bytes) {
            Ok(()) | Err(StoreError::CommittedAfterSyncFailure(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn approval_poison_path(&self) -> PathBuf {
        self.root.join(APPROVALS_POISON_FILE)
    }

    fn credentials_revoked_path(&self) -> PathBuf {
        self.root.join(CREDENTIALS_REVOKED_FILE)
    }
}

impl StateStore for ProfileStateStore {
    fn active_credentials_revoked_reason(&self) -> Result<Option<String>, StoreError> {
        let Some(reason) = self.credentials_revoked_reason()? else {
            return Ok(None);
        };
        if self.credentials_file_present()? {
            return Ok(Some(reason));
        }
        self.clear_credentials_revoked()?;
        Ok(None)
    }

    fn load_credentials(&self) -> Result<Option<StoredCredentials>, StoreError> {
        let _operation = self
            .operation_lock
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(reason) = self.active_credentials_revoked_reason()? {
            return Err(StoreError::CredentialsRevoked(reason));
        }
        if self.credentials_locked()? {
            return Ok(None);
        }
        self.read_credentials_raw()
    }

    fn save_credentials(&self, credentials: &StoredCredentials) -> Result<(), StoreError> {
        credentials.validate()?;
        let credentials = credentials.normalized();
        let mut bytes = serde_json::to_vec(&credentials).map_err(|_| StoreError::Corrupt)?;
        let _operation = self
            .operation_lock
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let result = self
            .secrets
            .save(CREDENTIALS_ENTRY, &bytes)
            .map_err(StoreError::from);
        bytes.fill(0);
        #[cfg(test)]
        let result = test_hooks::after_credentials_save(result);
        match result {
            Ok(()) | Err(StoreError::CommittedAfterSyncFailure(_)) => {
                self.clear_credentials_revoked()?;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn unlock(&self, passphrase: &str) -> Result<(), StoreError> {
        let _operation = self
            .operation_lock
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(reason) = self.active_credentials_revoked_reason()? {
            return Err(StoreError::CredentialsRevoked(reason));
        }
        self.key_provider.unlock(passphrase)?;
        match self.credentials_file_present() {
            Ok(true) => match self.read_credentials_raw() {
                Ok(_) => Ok(()),
                Err(_) => {
                    self.key_provider.lock();
                    Err(StoreError::UnlockFailed)
                }
            },
            Ok(false) => Ok(()),
            Err(_) => {
                self.key_provider.lock();
                Err(StoreError::UnlockFailed)
            }
        }
    }

    fn unlock_for_new_login(&self, passphrase: &str) -> Result<(), StoreError> {
        let _operation = self
            .operation_lock
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.key_provider.unlock(passphrase)?;
        match self.credentials_file_present() {
            Ok(true) => match self.read_credentials_raw() {
                Ok(_) => Ok(()),
                Err(_) => {
                    self.key_provider.lock();
                    Err(StoreError::UnlockFailed)
                }
            },
            Ok(false) => Ok(()),
            Err(_) => {
                self.key_provider.lock();
                Err(StoreError::UnlockFailed)
            }
        }
    }

    fn lock(&self) {
        let _operation = self
            .operation_lock
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.key_provider.lock();
    }

    fn is_locked(&self) -> bool {
        let _operation = self
            .operation_lock
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.credentials_locked().unwrap_or(true)
    }

    fn key_material_unlocked(&self) -> bool {
        let _operation = self
            .operation_lock
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.key_provider.is_unlocked()
    }

    fn delete_credentials(&self) -> Result<(), StoreError> {
        let _operation = self
            .operation_lock
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.credentials_locked().unwrap_or(true) {
            return Ok(());
        }
        self.unlink_credentials()
    }

    fn delete_credentials_if_unlocked(&self) -> Result<bool, StoreError> {
        let _operation = self
            .operation_lock
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.credentials_locked().unwrap_or(true) {
            return Ok(false);
        }
        self.unlink_credentials()?;
        Ok(true)
    }

    fn delete_credentials_while_locked(&self) -> Result<(), StoreError> {
        let _operation = self
            .operation_lock
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.unlink_credentials()
    }

    fn load_approvals(&self) -> Result<ApprovalState, StoreError> {
        if let Some(reason) = self.approval_poison_reason()? {
            return Err(StoreError::ApprovalStatePoisoned(reason));
        }
        let Some(state) = self.read_json::<ApprovalState>(&self.approvals_path())? else {
            return Ok(ApprovalState::empty());
        };
        if state.schema_version == STATE_SCHEMA_VERSION {
            // Earlier records contained only the 48-bit short display
            // fingerprint. It cannot serve as an exact key binding, so fail
            // closed by discarding all legacy approvals/approvers and require
            // fresh local trust and re-approval.
            tracing::warn!(
                "discarding legacy short-fingerprint approval records; local trust must be re-established"
            );
            return Ok(ApprovalState::empty());
        }
        state.validate()?;
        Ok(state)
    }

    fn save_approvals(&self, approvals: &ApprovalState) -> Result<(), StoreError> {
        if let Some(reason) = self.approval_poison_reason()? {
            return Err(StoreError::ApprovalStatePoisoned(reason));
        }
        approvals.validate()?;
        self.write_json(&self.approvals_path(), approvals)
    }

    fn load_service_policies(&self) -> Result<ServicePolicyState, StoreError> {
        let Some(state) = self.read_json::<ServicePolicyState>(&self.policies_path())? else {
            return Ok(ServicePolicyState::empty());
        };
        state.validate()?;
        Ok(state)
    }

    fn save_service_policy(&self, record: &ServicePolicyRecord) -> Result<(), StoreError> {
        record.validate()?;
        let mut state = self.load_service_policies()?;
        state
            .policies
            .retain(|existing| existing.service != record.service);
        state.policies.push(record.clone());
        state.validate()?;
        self.write_json(&self.policies_path(), &state)
    }

    fn load_audit_log(&self) -> Result<AuditLog, StoreError> {
        let Some(log) = self.read_json::<AuditLog>(&self.audit_path())? else {
            return Ok(AuditLog::empty());
        };
        log.validate()?;
        Ok(log)
    }

    fn save_audit_log(&self, audit: &AuditLog) -> Result<(), StoreError> {
        if let Some(reason) = self.approval_poison_reason()? {
            return Err(StoreError::ApprovalStatePoisoned(reason));
        }
        audit.validate()?;
        self.write_json(&self.audit_path(), audit)
    }

    fn load_device_trust(&self) -> Result<DeviceTrustState, StoreError> {
        let Some(state) = self.read_json::<DeviceTrustState>(&self.device_trust_path())? else {
            return Ok(DeviceTrustState::empty());
        };
        state.validate()?;
        Ok(state)
    }

    fn save_device_trust(&self, trust: &DeviceTrustState) -> Result<(), StoreError> {
        if let Some(reason) = self.approval_poison_reason()? {
            return Err(StoreError::ApprovalStatePoisoned(reason));
        }
        trust.validate()?;
        self.write_json(&self.device_trust_path(), trust)
    }

    fn load_account_binding(&self) -> Result<Option<AccountBinding>, StoreError> {
        let Some(binding) = self.read_json::<AccountBinding>(&self.account_binding_path())? else {
            return Ok(None);
        };
        binding.validate()?;
        Ok(Some(binding))
    }

    fn save_account_binding(&self, binding: &AccountBinding) -> Result<(), StoreError> {
        binding.validate()?;
        self.write_json(&self.account_binding_path(), binding)
    }

    fn delete_account_binding(&self) -> Result<(), StoreError> {
        let path = self.account_binding_path();
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StoreError::Symlink);
                }
                if !meta.is_file() {
                    return Err(StoreError::NotRegularFile);
                }
                fs::remove_file(&path)?;
                sync_dir(&self.root)?;
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn load_enrollment_replay(&self) -> Result<EnrollmentReplayState, StoreError> {
        if let Some(reason) = self.approval_poison_reason()? {
            return Err(StoreError::ApprovalStatePoisoned(reason));
        }
        let Some(state) =
            self.read_json::<EnrollmentReplayState>(&self.enrollment_replay_path())?
        else {
            return Ok(EnrollmentReplayState::empty());
        };
        state.validate()?;
        Ok(state)
    }

    fn save_enrollment_replay(&self, replay: &EnrollmentReplayState) -> Result<(), StoreError> {
        if let Some(reason) = self.approval_poison_reason()? {
            return Err(StoreError::ApprovalStatePoisoned(reason));
        }
        replay.validate()?;
        self.write_json(&self.enrollment_replay_path(), replay)
    }

    fn approval_poison_reason(&self) -> Result<Option<String>, StoreError> {
        let Some(bytes) = read_private_bytes(&self.approval_poison_path())? else {
            return Ok(None);
        };
        let reason = String::from_utf8_lossy(&bytes).trim().to_owned();
        Ok(Some(if reason.is_empty() {
            "approval persistence previously failed".to_owned()
        } else {
            reason
        }))
    }

    fn mark_approvals_poisoned(&self, reason: &str) -> Result<(), StoreError> {
        let byte_limit = reason.len().min(512);
        let mut end = byte_limit;
        while end > 0 && !reason.is_char_boundary(end) {
            end -= 1;
        }
        atomic_write_private_keep_committed(&self.approval_poison_path(), &reason.as_bytes()[..end])
    }

    fn credentials_revoked_reason(&self) -> Result<Option<String>, StoreError> {
        let Some(bytes) = read_private_bytes(&self.credentials_revoked_path())? else {
            return Ok(None);
        };
        let reason = String::from_utf8_lossy(&bytes).trim().to_owned();
        Ok(Some(if reason.is_empty() {
            "credential deletion previously failed during session clear".to_owned()
        } else {
            reason
        }))
    }

    fn mark_credentials_revoked(&self, reason: &str) -> Result<(), StoreError> {
        let byte_limit = reason.len().min(512);
        let mut end = byte_limit;
        while end > 0 && !reason.is_char_boundary(end) {
            end -= 1;
        }
        atomic_write_private_keep_committed(
            &self.credentials_revoked_path(),
            &reason.as_bytes()[..end],
        )
    }

    fn clear_credentials_revoked(&self) -> Result<(), StoreError> {
        let path = self.credentials_revoked_path();
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StoreError::Symlink);
                }
                if !meta.is_file() {
                    return Err(StoreError::NotRegularFile);
                }
                fs::remove_file(&path)?;
                sync_dir(&self.root)?;
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

/// In-memory state store used by unit tests and fake engines. It still uses
/// the same validation rules; it is not a plaintext disk fallback.
#[derive(Debug, Default)]
pub struct MemoryStateStore {
    inner: std::sync::Mutex<MemoryState>,
}

#[derive(Debug, Default)]
struct MemoryState {
    credentials: Option<StoredCredentials>,
    account_binding: Option<AccountBinding>,
    approvals: ApprovalState,
    policies: ServicePolicyState,
    audit_log: AuditLog,
    device_trust: DeviceTrustState,
    enrollment_replay: EnrollmentReplayState,
    approval_poison: Option<String>,
    credentials_revoked: Option<String>,
}

impl MemoryStateStore {
    /// Empty in-memory store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl StateStore for MemoryStateStore {
    fn active_credentials_revoked_reason(&self) -> Result<Option<String>, StoreError> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(reason) = guard.credentials_revoked.clone() {
            if guard.credentials.is_some() {
                return Ok(Some(reason));
            }
            guard.credentials_revoked = None;
        }
        Ok(None)
    }

    fn load_credentials(&self) -> Result<Option<StoredCredentials>, StoreError> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(reason) = guard.credentials_revoked.clone() {
            if guard.credentials.is_some() {
                return Err(StoreError::CredentialsRevoked(reason));
            }
            guard.credentials_revoked = None;
        }
        Ok(guard.credentials.clone())
    }

    fn save_credentials(&self, credentials: &StoredCredentials) -> Result<(), StoreError> {
        credentials.validate()?;
        let mut guard = self.inner.lock().unwrap();
        guard.credentials = Some(credentials.clone());
        guard.credentials_revoked = None;
        Ok(())
    }

    fn delete_credentials(&self) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap();
        guard.credentials = None;
        guard.credentials_revoked = None;
        Ok(())
    }

    fn load_approvals(&self) -> Result<ApprovalState, StoreError> {
        let guard = self.inner.lock().unwrap();
        if let Some(reason) = guard.approval_poison.clone() {
            return Err(StoreError::ApprovalStatePoisoned(reason));
        }
        Ok(guard.approvals.clone())
    }

    fn save_approvals(&self, approvals: &ApprovalState) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(reason) = guard.approval_poison.clone() {
            return Err(StoreError::ApprovalStatePoisoned(reason));
        }
        approvals.validate()?;
        guard.approvals = approvals.clone();
        Ok(())
    }

    fn load_service_policies(&self) -> Result<ServicePolicyState, StoreError> {
        Ok(self.inner.lock().unwrap().policies.clone())
    }

    fn save_service_policy(&self, record: &ServicePolicyRecord) -> Result<(), StoreError> {
        record.validate()?;
        let mut guard = self.inner.lock().unwrap();
        guard
            .policies
            .policies
            .retain(|existing| existing.service != record.service);
        guard.policies.policies.push(record.clone());
        guard.policies.validate()?;
        Ok(())
    }

    fn load_audit_log(&self) -> Result<AuditLog, StoreError> {
        Ok(self.inner.lock().unwrap().audit_log.clone())
    }

    fn save_audit_log(&self, audit: &AuditLog) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(reason) = guard.approval_poison.clone() {
            return Err(StoreError::ApprovalStatePoisoned(reason));
        }
        audit.validate()?;
        guard.audit_log = audit.clone();
        Ok(())
    }

    fn load_device_trust(&self) -> Result<DeviceTrustState, StoreError> {
        Ok(self.inner.lock().unwrap().device_trust.clone())
    }

    fn save_device_trust(&self, trust: &DeviceTrustState) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(reason) = guard.approval_poison.clone() {
            return Err(StoreError::ApprovalStatePoisoned(reason));
        }
        trust.validate()?;
        guard.device_trust = trust.clone();
        Ok(())
    }

    fn load_account_binding(&self) -> Result<Option<AccountBinding>, StoreError> {
        Ok(self.inner.lock().unwrap().account_binding.clone())
    }

    fn save_account_binding(&self, binding: &AccountBinding) -> Result<(), StoreError> {
        binding.validate()?;
        self.inner.lock().unwrap().account_binding = Some(binding.clone());
        Ok(())
    }

    fn delete_account_binding(&self) -> Result<(), StoreError> {
        self.inner.lock().unwrap().account_binding = None;
        Ok(())
    }

    fn load_enrollment_replay(&self) -> Result<EnrollmentReplayState, StoreError> {
        let guard = self.inner.lock().unwrap();
        if let Some(reason) = guard.approval_poison.clone() {
            return Err(StoreError::ApprovalStatePoisoned(reason));
        }
        Ok(guard.enrollment_replay.clone())
    }

    fn save_enrollment_replay(&self, replay: &EnrollmentReplayState) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap();
        if let Some(reason) = guard.approval_poison.clone() {
            return Err(StoreError::ApprovalStatePoisoned(reason));
        }
        replay.validate()?;
        guard.enrollment_replay = replay.clone();
        Ok(())
    }

    fn approval_poison_reason(&self) -> Result<Option<String>, StoreError> {
        Ok(self.inner.lock().unwrap().approval_poison.clone())
    }

    fn mark_approvals_poisoned(&self, reason: &str) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap();
        if guard.approval_poison.is_none() {
            guard.approval_poison = Some(reason.to_owned());
        }
        Ok(())
    }

    fn credentials_revoked_reason(&self) -> Result<Option<String>, StoreError> {
        Ok(self.inner.lock().unwrap().credentials_revoked.clone())
    }

    fn mark_credentials_revoked(&self, reason: &str) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap();
        if guard.credentials_revoked.is_none() {
            guard.credentials_revoked = Some(reason.to_owned());
        }
        Ok(())
    }

    fn clear_credentials_revoked(&self) -> Result<(), StoreError> {
        self.inner.lock().unwrap().credentials_revoked = None;
        Ok(())
    }
}

/// Convenience map of profile paths for tests or diagnostics.
pub fn profile_paths_map(
    profiles: &[&str],
    env: &PathEnv,
) -> Result<BTreeMap<String, ProfilePaths>, StoreError> {
    let mut map = BTreeMap::new();
    for profile in profiles {
        map.insert((*profile).to_owned(), env.resolve(profile)?);
    }
    Ok(map)
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::Cell;

    thread_local! {
        static FAIL_CREDENTIALS_SAVE_COMMITTED: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn fail_next_credentials_save_committed(count: usize) {
        FAIL_CREDENTIALS_SAVE_COMMITTED.with(|value| value.set(count));
    }

    pub(crate) fn after_credentials_save(
        result: Result<(), super::StoreError>,
    ) -> Result<(), super::StoreError> {
        if result.is_ok() {
            let remaining = FAIL_CREDENTIALS_SAVE_COMMITTED.with(Cell::get);
            if remaining > 0 {
                FAIL_CREDENTIALS_SAVE_COMMITTED.with(|value| value.set(remaining - 1));
                return Err(super::StoreError::CommittedAfterSyncFailure(
                    "injected post-rename sync and rollback failure".into(),
                ));
            }
        }
        result
    }
}

#[cfg(test)]
mod atomic_write_tests {
    use super::*;
    use std::cell::Cell;

    fn private_test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mxcat-store-atomic-{label}-{}-{}",
            std::process::id(),
            hex::encode(random_suffix())
        ));
        fs::create_dir(&dir).unwrap();
        set_mode(&dir, 0o700).unwrap();
        ensure_private_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn atomic_write_retries_rolls_back_and_reports_committed() {
        let dir = private_test_dir("semantics");
        let target = dir.join("approvals.json");
        atomic_write_private(&target, b"old").unwrap();

        // One-shot directory fsync failure is retried and succeeds.
        let calls = Cell::new(0usize);
        let mut sync = |_path: &Path| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Err(StoreError::Io("injected sync failure".into()))
            } else {
                Ok(())
            }
        };
        atomic_write_private_impl(&target, b"retried", AtomicSyncPolicy::Rollback, &mut sync)
            .unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"retried");
        assert!(calls.get() >= 2);

        // Persistent post-rename sync failure restores old content.
        let mut sync = |_path: &Path| Err(StoreError::Io("injected sync failure".into()));
        let error = atomic_write_private_impl(
            &target,
            b"rolled-back",
            AtomicSyncPolicy::Rollback,
            &mut sync,
        )
        .unwrap_err();
        assert!(matches!(error, StoreError::Io(_)));
        assert_eq!(fs::read(&target).unwrap(), b"retried");

        // Rollback failure reports committed after the new entry was installed.
        let mut sync = |parent: &Path| {
            if let Ok(entries) = fs::read_dir(parent) {
                for entry in entries.flatten() {
                    if entry.file_name().to_string_lossy().starts_with(".tmp-bak-") {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
            Err(StoreError::Io("injected sync failure".into()))
        };
        let error =
            atomic_write_private_impl(&target, b"committed", AtomicSyncPolicy::Rollback, &mut sync)
                .unwrap_err();
        assert!(matches!(error, StoreError::CommittedAfterSyncFailure(_)));
        assert_eq!(fs::read(&target).unwrap(), b"committed");

        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary files leaked: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod unlock_concurrency_tests {
    use super::*;
    use std::sync::{Condvar, Mutex, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    #[derive(Default)]
    struct GateState {
        armed_unlock_pause: bool,
        unlock_paused: bool,
        release_unlock: bool,
        right_unlock_invoked: bool,
        armed_lock_pause: bool,
        lock_paused: bool,
        release_lock: bool,
    }

    struct TestGate {
        state: Mutex<GateState>,
        changed: Condvar,
    }

    impl TestGate {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(GateState::default()),
                changed: Condvar::new(),
            })
        }
    }

    struct GatedKeyProvider {
        inner: UnlockablePassphraseKeyProvider,
        gate: Arc<TestGate>,
    }

    impl SecretKeyProvider for GatedKeyProvider {
        fn derive_keys(&self, salt: &[u8; 16], out: &mut [u8; 64]) -> Result<(), StoreError> {
            self.inner.derive_keys(salt, out)
        }

        fn kdf_iterations(&self) -> Option<u32> {
            self.inner.kdf_iterations()
        }

        fn derive_keys_with_iterations(
            &self,
            salt: &[u8; 16],
            iterations: Option<u32>,
            out: &mut [u8; 64],
        ) -> Result<(), StoreError> {
            self.inner
                .derive_keys_with_iterations(salt, iterations, out)
        }

        fn unlock(&self, passphrase: &str) -> Result<(), StoreError> {
            let result = self.inner.unlock(passphrase);
            let mut state = self.gate.state.lock().unwrap();
            if state.armed_unlock_pause {
                if passphrase == "wrong-passphrase" {
                    state.unlock_paused = true;
                    self.gate.changed.notify_all();
                    while !state.release_unlock {
                        state = self.gate.changed.wait(state).unwrap();
                    }
                } else {
                    state.right_unlock_invoked = true;
                    self.gate.changed.notify_all();
                }
            }
            drop(state);
            result
        }

        fn lock(&self) {
            let mut state = self.gate.state.lock().unwrap();
            if state.armed_lock_pause {
                state.lock_paused = true;
                self.gate.changed.notify_all();
                while !state.release_lock {
                    state = self.gate.changed.wait(state).unwrap();
                }
            }
            drop(state);
            self.inner.lock();
        }

        fn is_unlocked(&self) -> bool {
            self.inner.is_unlocked()
        }
    }

    fn wait_until(gate: &Arc<TestGate>, predicate: impl Fn(&GateState) -> bool) {
        let mut state = gate.state.lock().unwrap();
        while !predicate(&state) {
            state = gate.changed.wait(state).unwrap();
        }
    }

    fn wait_until_timeout(
        gate: &Arc<TestGate>,
        predicate: impl Fn(&GateState) -> bool,
        timeout: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = gate.state.lock().unwrap();
        loop {
            if predicate(&state) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = gate.changed.wait_timeout(state, deadline - now).unwrap();
            state = next;
        }
    }

    fn private_test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mxcat-store-unlock-{label}-{}-{}",
            std::process::id(),
            hex::encode(random_suffix())
        ));
        fs::create_dir(&dir).unwrap();
        set_mode(&dir, 0o700).unwrap();
        ensure_private_dir(&dir).unwrap();
        dir
    }

    fn sample_credentials() -> StoredCredentials {
        StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: "@user:example.org".into(),
            device_id: "TESTDEVICE".into(),
            homeserver: "https://matrix.example.org".into(),
            access_token: SecretText::new("ACCESS-TOKEN"),
            refresh_token: None,
            oauth_session_json: None,
            access_token_expires_at_ms: None,
            saved_at_ms: 1,
        }
    }

    fn seed_locked_store(label: &str, gate: Arc<TestGate>) -> (Arc<ProfileStateStore>, PathBuf) {
        let base = private_test_dir(label);
        let state_root = base.join("state");
        let profile_state_dir = state_root.join("default");
        let runtime_base = base.join("runtime");
        let runtime_root = runtime_base.join("mxcat");
        let runtime_dir = runtime_root.join("default");
        let socket_path = runtime_dir.join("daemon.sock");
        let lock_path = runtime_dir.join("daemon.lock");
        let paths = ProfilePaths {
            profile: "default".into(),
            config_path: base.join("config.toml"),
            state_root,
            profile_state_dir,
            runtime_base,
            runtime_root,
            runtime_dir,
            socket_path,
            lock_path,
        };
        let provider = Arc::new(GatedKeyProvider {
            inner: UnlockablePassphraseKeyProvider::with_iterations(1),
            gate,
        });
        let store = Arc::new(ProfileStateStore::open(&paths, provider).unwrap());
        store.unlock("correct-passphrase").unwrap();
        store.save_credentials(&sample_credentials()).unwrap();
        store.lock();
        assert!(store.is_locked());
        assert!(!store.key_material_unlocked());
        (store, base)
    }

    #[test]
    fn concurrent_unlock_serializes_provider_install_and_verification() {
        let gate = TestGate::new();
        let (store, dir) = seed_locked_store("install-verify", Arc::clone(&gate));
        gate.state.lock().unwrap().armed_unlock_pause = true;

        let wrong_store = Arc::clone(&store);
        let wrong_handle = thread::spawn(move || wrong_store.unlock("wrong-passphrase"));
        wait_until(&gate, |state| state.unlock_paused);

        let right_store = Arc::clone(&store);
        let (started_tx, started_rx) = mpsc::channel();
        let right_handle = thread::spawn(move || {
            let _ = started_tx.send(());
            right_store.unlock("correct-passphrase")
        });
        started_rx.recv().unwrap();
        let right_swapped_while_wrong_paused = wait_until_timeout(
            &gate,
            |state| state.right_unlock_invoked,
            Duration::from_millis(500),
        );
        {
            let mut state = gate.state.lock().unwrap();
            state.release_unlock = true;
            gate.changed.notify_all();
        }

        let wrong_result = wrong_handle.join().unwrap();
        let right_result = right_handle.join().unwrap();
        assert_eq!(wrong_result, Err(StoreError::UnlockFailed));
        assert_eq!(right_result, Ok(()));
        assert!(
            !right_swapped_while_wrong_paused,
            "concurrent correct unlock installed a provider while wrong unlock held the store"
        );
        assert!(store.key_material_unlocked());
        let loaded = store
            .load_credentials()
            .unwrap()
            .expect("credentials remain readable");
        assert_eq!(loaded.access_token.expose(), "ACCESS-TOKEN");
        drop(store);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn failed_wrong_unlock_lock_does_not_clear_concurrent_correct_provider() {
        let gate = TestGate::new();
        let (store, dir) = seed_locked_store("failed-lock", Arc::clone(&gate));
        gate.state.lock().unwrap().armed_lock_pause = true;

        let wrong_store = Arc::clone(&store);
        let wrong_handle = thread::spawn(move || wrong_store.unlock("wrong-passphrase"));
        wait_until(&gate, |state| state.lock_paused);

        let right_store = Arc::clone(&store);
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let right_handle = thread::spawn(move || {
            let _ = started_tx.send(());
            let result = right_store.unlock("correct-passphrase");
            let _ = done_tx.send(result.is_ok());
            result
        });
        started_rx.recv().unwrap();
        let right_completed_while_wrong_lock_paused =
            done_rx.recv_timeout(Duration::from_millis(500)).is_ok();
        {
            let mut state = gate.state.lock().unwrap();
            state.release_lock = true;
            gate.changed.notify_all();
        }

        let wrong_result = wrong_handle.join().unwrap();
        let right_result = right_handle.join().unwrap();
        assert_eq!(wrong_result, Err(StoreError::UnlockFailed));
        assert_eq!(right_result, Ok(()));
        assert!(
            !right_completed_while_wrong_lock_paused,
            "concurrent correct unlock completed while wrong unlock held the store"
        );
        assert!(
            store.key_material_unlocked(),
            "failed wrong unlock lock() cleared the concurrent correct provider"
        );
        let loaded = store
            .load_credentials()
            .unwrap()
            .expect("correct provider remains readable");
        assert_eq!(loaded.access_token.expose(), "ACCESS-TOKEN");
        drop(store);
        let _ = fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod credentials_save_tests {
    use super::*;

    fn fixture(label: &str) -> (PathBuf, ProfilePaths) {
        let base = std::env::temp_dir().join(format!(
            "mxcat-store-credentials-{label}-{}-{}",
            std::process::id(),
            hex::encode(random_suffix())
        ));
        fs::create_dir(&base).unwrap();
        set_mode(&base, 0o700).unwrap();
        for name in ["home", "config", "state", "runtime"] {
            let path = base.join(name);
            fs::create_dir(&path).unwrap();
            set_mode(&path, 0o700).unwrap();
        }
        let env = PathEnv {
            home: Some(base.join("home")),
            xdg_config_home: Some(base.join("config")),
            xdg_state_home: Some(base.join("state")),
            xdg_runtime_dir: Some(base.join("runtime")),
        };
        let paths = env.resolve("default").expect("paths");
        (base, paths)
    }

    fn sample_credentials(token: &str) -> StoredCredentials {
        StoredCredentials {
            schema_version: CREDENTIALS_SCHEMA_VERSION,
            user_id: "@user:example.test".to_owned(),
            device_id: "DEVICE".to_owned(),
            homeserver: "https://example.test".to_owned(),
            access_token: SecretText::new(token.to_owned()),
            refresh_token: None,
            oauth_session_json: None,
            access_token_expires_at_ms: None,
            saved_at_ms: 1,
        }
    }

    #[test]
    fn committed_credentials_save_is_ok_and_clears_revocation_marker() {
        let (base, paths) = fixture("committed");
        let provider = Arc::new(
            PassphraseKeyProvider::with_iterations("test-passphrase", 1000).expect("provider"),
        );
        let store = ProfileStateStore::open(&paths, provider).expect("store");
        store
            .save_credentials(&sample_credentials("old-token"))
            .expect("initial save");
        store
            .mark_credentials_revoked("previous deletion failure")
            .expect("mark revoked");
        let marker_path = paths.profile_state_dir.join(CREDENTIALS_REVOKED_FILE);
        assert!(marker_path.exists());

        test_hooks::fail_next_credentials_save_committed(1);
        let result = store.save_credentials(&sample_credentials("new-token"));
        test_hooks::fail_next_credentials_save_committed(0);
        assert_eq!(result, Ok(()));
        assert!(!marker_path.exists());
        assert!(store.credentials_revoked_reason().unwrap().is_none());
        let loaded = store
            .load_credentials()
            .expect("load credentials")
            .expect("credentials present");
        assert_eq!(loaded.access_token.expose(), "new-token");

        // Pre-commit validation failures remain errors and keep the marker.
        store
            .mark_credentials_revoked("previous deletion failure")
            .expect("mark revoked again");
        let mut invalid = sample_credentials("unused");
        invalid.access_token = SecretText::new(String::new());
        assert!(store.save_credentials(&invalid).is_err());
        assert!(store.credentials_revoked_reason().unwrap().is_some());
        let _ = fs::remove_dir_all(&base);
    }
}
